"""Orchestrator for Stage 3 log normalization (interim JSONL -> data/processed/events.jsonl)."""

from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from scripts.collector.models import CaseCollectionSummary, CollectedRawRecord
from scripts.normalizer.dedup import deduplicate_events
from scripts.normalizer.mapper import MappedCandidate, map_raw_record
from scripts.normalizer.models import (
    CaseNormalizationStats,
    NormalizationIssue,
    NormalizationReport,
    NormalizerConfig,
)
from scripts.schemas import NormalizedEvent


def _atomic_write_text(path: Path, content: str) -> None:
    """Atomically write UTF-8 text using a sibling .part file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    part_path = path.with_name(f".{path.name}.part")
    part_path.write_text(content, encoding="utf-8")
    part_path.replace(path)


def _atomic_write_jsonl(path: Path, lines: list[str]) -> None:
    """Atomically write JSONL lines (creating an empty file if lines is empty)."""
    content = "".join(f"{line}\n" for line in lines)
    _atomic_write_text(path, content)


def _load_case_summaries(summaries_path: Path) -> dict[str, CaseNormalizationStats]:
    """Load Stage 2 case summaries to initialize per-case accounting (including 0-alert cases)."""
    stats: dict[str, CaseNormalizationStats] = {}
    if not summaries_path.is_file():
        return stats

    for raw_line in summaries_path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        summary = CaseCollectionSummary.model_validate_json(raw_line)
        stats[summary.case_id] = CaseNormalizationStats(
            case_id=summary.case_id,
            collector_status=summary.status,
            is_zero_alert_control=summary.is_zero_alert_control,
            tool_fail=summary.tool_fail,
        )
    return stats


def _write_events_output(
    output_path: Path,
    events: list[NormalizedEvent],
    append_output: bool,
) -> None:
    """Write normalized events atomically, supporting idempotent --append merges."""
    if not append_output or not output_path.is_file():
        _atomic_write_jsonl(output_path, [ev.model_dump_json() for ev in events])
        return

    merged: dict[tuple[str, str, str], NormalizedEvent] = {}
    for raw_line in output_path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        existing = NormalizedEvent.model_validate_json(raw_line)
        merged[(existing.run_id, existing.case_id, existing.source_record_id)] = existing

    for ev in events:
        merged[(ev.run_id, ev.case_id, ev.source_record_id)] = ev

    _atomic_write_jsonl(output_path, [ev.model_dump_json() for ev in merged.values()])


def normalize_run(config: NormalizerConfig) -> NormalizationReport:
    """Normalize Stage 2 interim records for config.run_id into NormalizedEvent JSONL."""
    run_dir = config.interim_root / config.run_id
    collected_path = run_dir / "collected_records.jsonl"
    summaries_path = run_dir / "case_summaries.jsonl"
    issues_path = run_dir / "normalization_issues.jsonl"
    report_path = run_dir / "normalization_report.json"

    if not collected_path.is_file():
        raise FileNotFoundError(
            f"Stage 2 collected records file not found: {collected_path}"
        )

    per_case = _load_case_summaries(summaries_path)
    issues: list[NormalizationIssue] = []
    candidates: list[MappedCandidate] = []

    total_raw_records = 0
    non_alert_eve_skipped = 0
    error_records = 0

    raw_lines = collected_path.read_text(encoding="utf-8").splitlines()
    for line_no, raw_line in enumerate(raw_lines, start=1):
        if not raw_line.strip():
            continue

        total_raw_records += 1
        try:
            collected = CollectedRawRecord.model_validate_json(raw_line)
        except (ValidationError, ValueError) as exc:
            error_records += 1
            issues.append(
                NormalizationIssue(
                    timestamp=datetime.now(UTC),
                    run_id=config.run_id,
                    line_number=line_no,
                    severity="ERROR",
                    error_code="MALFORMED_COLLECTED_RECORD",
                    message=(
                        f"Invalid CollectedRawRecord at {collected_path.name}:{line_no}: {exc}"
                    ),
                    details={"snippet": raw_line[:200]},
                )
            )
            continue

        case_stat = per_case.setdefault(
            collected.case_id,
            CaseNormalizationStats(case_id=collected.case_id),
        )
        case_stat.raw_records += 1

        mapped = map_raw_record(
            collected,
            line_number=line_no,
            max_evidence_chars=config.max_evidence_chars,
        )
        if mapped.status == "skipped_non_alert":
            non_alert_eve_skipped += 1
            case_stat.non_alert_skipped += 1
        elif mapped.status == "error":
            error_records += 1
            case_stat.error_records += 1
            if mapped.issue is not None:
                issues.append(mapped.issue)
        elif mapped.candidate is not None:
            candidates.append(mapped.candidate)

    dedup_result = deduplicate_events(
        candidates,
        mode=config.dedup_mode,
        cross_source_tolerance_sec=config.cross_source_tolerance_sec,
        intra_case_window_sec=config.intra_case_window_sec,
    )

    for ev in dedup_result.events:
        case_stat = per_case.setdefault(
            ev.case_id,
            CaseNormalizationStats(case_id=ev.case_id),
        )
        case_stat.events_written += 1

    for case_id, removed in dedup_result.per_case_removed.items():
        case_stat = per_case.setdefault(
            case_id,
            CaseNormalizationStats(case_id=case_id),
        )
        case_stat.duplicates_removed += removed

    _write_events_output(
        output_path=config.output_path,
        events=dedup_result.events,
        append_output=config.append_output,
    )

    _atomic_write_jsonl(issues_path, [issue.model_dump_json() for issue in issues])

    report = NormalizationReport(
        run_id=config.run_id,
        generated_at=datetime.now(UTC),
        dedup_mode=config.dedup_mode,
        output_path=config.output_path.as_posix(),
        total_raw_records=total_raw_records,
        valid_alerts_mapped=len(candidates),
        non_alert_eve_skipped=non_alert_eve_skipped,
        error_records=error_records,
        events_written=len(dedup_result.events),
        duplicates_removed=dedup_result.duplicates_removed,
        merged_pairs=dedup_result.merged_pairs,
        per_case=per_case,
    )
    _atomic_write_text(report_path, report.model_dump_json(indent=2) + "\n")

    return report
