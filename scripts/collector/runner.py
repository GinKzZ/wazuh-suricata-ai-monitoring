"""Orchestrator for Stage 2 log collection runs (data/interim/<run_id>/)."""

import json
import time
from datetime import UTC, datetime
from pathlib import Path

from scripts.collector.models import (
    CaseCollectionStatus,
    CaseCollectionSummary,
    CollectedRawRecord,
    CollectorRunConfig,
    IngestLogEntry,
    LogChannel,
)
from scripts.collector.reader import read_channel_slice, verify_case_evidence
from scripts.collector.state import CursorTruncatedError, OffsetStateManager
from scripts.schemas import ManifestBundle, ManifestCase


def _append_jsonl(path: Path, lines: list[str]) -> None:
    """Append serialized JSON lines to a UTF-8 JSONL file (creating it if absent)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for line in lines:
            handle.write(line + "\n")


def _select_cases(bundle: ManifestBundle, config: CollectorRunConfig) -> list[ManifestCase]:
    """Filter manifest cases by split_filter and/or explicit case_ids."""
    cases = list(bundle.cases)
    if config.split_filter is not None:
        cases = [c for c in cases if c.split == config.split_filter]

    if config.case_ids:
        by_id = {c.case_id: c for c in cases}
        missing = [cid for cid in config.case_ids if cid not in by_id]
        if missing:
            raise ValueError(
                f"Requested case_id(s) not found in filtered manifest: {', '.join(missing)}"
            )
        cases = [by_id[cid] for cid in config.case_ids]

    return cases


def _resolve_case_eve_file(eve_dir: Path, case_id: str) -> Path:
    """Resolve per-case Suricata EVE path (<dir>/<case_id>/eve.json or <dir>/<case_id>.json)."""
    nested = eve_dir / case_id / "eve.json"
    if nested.is_file():
        return nested
    flat = eve_dir / f"{case_id}.json"
    if flat.is_file():
        return flat
    return nested


def _resolve_channels_for_case(
    config: CollectorRunConfig,
    case: ManifestCase,
) -> list[tuple[LogChannel, str, Path, bool]]:
    """Return list of (channel, channel_key, file_path, stop_at_window_end) for a case."""
    channels: list[tuple[LogChannel, str, Path, bool]] = []

    if config.wazuh_alerts_path is not None:
        channels.append(
            ("wazuh_alerts", "wazuh_alerts", config.wazuh_alerts_path, config.stop_at_window_end)
        )

    if config.suricata_eve_path is not None:
        channels.append(
            ("suricata_eve", "suricata_eve", config.suricata_eve_path, config.stop_at_window_end)
        )
    elif config.suricata_eve_dir is not None and case.family in ("N1", "N2"):
        eve_file = _resolve_case_eve_file(config.suricata_eve_dir, case.case_id)
        channels.append(("suricata_eve", f"suricata_eve:{case.case_id}", eve_file, False))

    return channels


def collect_run(config: CollectorRunConfig) -> list[CaseCollectionSummary]:
    """Execute a complete Stage 2 collection run and write interim JSONL artifacts."""
    if not config.manifest_path.is_file():
        raise FileNotFoundError(f"Manifest file not found: {config.manifest_path}")

    raw_manifest = json.loads(config.manifest_path.read_text(encoding="utf-8"))
    bundle = ManifestBundle.model_validate(raw_manifest)
    selected_cases = _select_cases(bundle, config)

    run_dir = config.interim_root / config.run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    records_path = run_dir / "collected_records.jsonl"
    summaries_path = run_dir / "case_summaries.jsonl"
    audit_path = run_dir / "ingest_audit.jsonl"
    state_manager = OffsetStateManager(run_dir / "offset_state.json", run_id=config.run_id)

    # Ensure core output files exist even if a run has zero alerts.
    records_path.touch(exist_ok=True)
    summaries_path.touch(exist_ok=True)
    audit_path.touch(exist_ok=True)

    summaries: list[CaseCollectionSummary] = []

    for case in selected_cases:
        t0 = time.perf_counter()
        ingest_time = datetime.now(UTC)

        case_records: list[CollectedRawRecord] = []
        case_audits: list[IngestLogEntry] = []
        offsets_before: dict[str, int] = {}
        offsets_after: dict[str, int] = {}
        lines_scanned = 0
        out_of_window_skipped = 0
        malformed_lines = 0
        control_marker_id: str | None = None
        tool_fail = False
        failure_reasons: list[str] = []

        evidence_check = verify_case_evidence(case, config.repo_root)
        if not evidence_check.verified:
            tool_fail = True
            err_code = evidence_check.error_code or "EVIDENCE_ERROR"
            err_msg = evidence_check.error_message or "Evidence verification failed"
            failure_reasons.append(err_code)
            case_audits.append(
                IngestLogEntry(
                    timestamp=datetime.now(UTC),
                    run_id=config.run_id,
                    case_id=case.case_id,
                    severity="ERROR",
                    event_code=err_code,
                    message=err_msg,
                    details={
                        "evidence_path": case.evidence_path,
                        "expected_sha256": case.sha256,
                        "actual_sha256": evidence_check.actual_sha256,
                    },
                )
            )
        else:
            channels = _resolve_channels_for_case(config, case)
            for channel, channel_key, file_path, stop_at_end in channels:
                if not file_path.is_file():
                    tool_fail = True
                    reason = f"CHANNEL_FILE_MISSING:{channel_key}"
                    failure_reasons.append(reason)
                    case_audits.append(
                        IngestLogEntry(
                            timestamp=datetime.now(UTC),
                            run_id=config.run_id,
                            case_id=case.case_id,
                            severity="ERROR",
                            event_code="CHANNEL_FILE_MISSING",
                            message=(
                                f"{case.case_id}: missing log file for {channel_key}: {file_path}"
                            ),
                            details={"channel_key": channel_key, "file_path": str(file_path)},
                        )
                    )
                    continue

                try:
                    cursor = state_manager.get_cursor(
                        channel_key=channel_key,
                        file_path=file_path,
                        reset_on_truncate=config.reset_on_truncate,
                    )
                except CursorTruncatedError as exc:
                    tool_fail = True
                    failure_reasons.append(f"OFFSET_OUT_OF_RANGE:{channel_key}")
                    case_audits.append(
                        IngestLogEntry(
                            timestamp=datetime.now(UTC),
                            run_id=config.run_id,
                            case_id=case.case_id,
                            severity="ERROR",
                            event_code="OFFSET_OUT_OF_RANGE",
                            message=str(exc),
                            details={
                                "channel_key": channel_key,
                                "expected_offset": exc.expected_offset,
                                "actual_size": exc.actual_size,
                            },
                        )
                    )
                    continue

                offsets_before[channel_key] = cursor.byte_offset

                slice_result = read_channel_slice(
                    file_path=file_path,
                    repo_root=config.repo_root,
                    channel=channel,
                    run_id=config.run_id,
                    config_profile=config.config_profile,
                    collector_mode=config.collector_mode,
                    case=case,
                    ingest_time=ingest_time,
                    start_byte_offset=cursor.byte_offset,
                    start_line_offset=cursor.line_offset,
                    window_time_source=config.window_time_source,
                    stop_at_window_end=stop_at_end,
                    control_rule_ids=config.control_rule_ids,
                )

                state_manager.update_cursor(
                    channel_key=channel_key,
                    file_path=file_path,
                    byte_offset=slice_result.new_byte_offset,
                    line_offset=slice_result.new_line_offset,
                )
                offsets_after[channel_key] = slice_result.new_byte_offset

                case_records.extend(slice_result.records)
                case_audits.extend(slice_result.audit_entries)
                lines_scanned += slice_result.lines_scanned
                out_of_window_skipped += slice_result.out_of_window_skipped
                malformed_lines += slice_result.malformed_lines
                if slice_result.control_marker_id is not None:
                    control_marker_id = slice_result.control_marker_id
                if slice_result.tool_fail:
                    tool_fail = True
                    failure_reasons.extend(slice_result.failure_reasons)

        processing_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        status: CaseCollectionStatus
        is_zero_alert_control = False
        if tool_fail:
            status = "TOOL_FAIL"
        elif len(case_records) == 0:
            status = "ZERO_ALERT_CONTROL"
            is_zero_alert_control = True
            case_audits.append(
                IngestLogEntry(
                    timestamp=datetime.now(UTC),
                    run_id=config.run_id,
                    case_id=case.case_id,
                    severity="INFO",
                    event_code="ZERO_ALERT_CONTROL",
                    message=(
                        f"{case.case_id}: verified evidence and scanned window "
                        f"with 0 alerts recorded"
                    ),
                    details={
                        "offsets_before": offsets_before,
                        "offsets_after": offsets_after,
                        "lines_scanned": lines_scanned,
                    },
                )
            )
        else:
            status = "COLLECTED"

        summary = CaseCollectionSummary(
            run_id=config.run_id,
            config_profile=config.config_profile,
            case_id=case.case_id,
            family=case.family,
            split=case.split,
            collector_mode=config.collector_mode,
            status=status,
            is_zero_alert_control=is_zero_alert_control,
            evidence_path=case.evidence_path,
            expected_sha256=case.sha256,
            actual_sha256=evidence_check.actual_sha256,
            sha256_verified=evidence_check.verified,
            ingest_window=case.ingest_window,
            ingest_time=ingest_time,
            offsets_before=offsets_before,
            offsets_after=offsets_after,
            lines_scanned=lines_scanned,
            records_in_window=len(case_records),
            out_of_window_skipped=out_of_window_skipped,
            malformed_lines=malformed_lines,
            correlation_reset_verified=True,
            control_marker_id=control_marker_id,
            tool_fail=tool_fail,
            failure_reasons=failure_reasons,
            processing_ms=processing_ms,
        )

        if case_records:
            _append_jsonl(records_path, [r.model_dump_json() for r in case_records])
        _append_jsonl(summaries_path, [summary.model_dump_json()])
        if case_audits:
            _append_jsonl(audit_path, [a.model_dump_json() for a in case_audits])
        state_manager.save()

        summaries.append(summary)

    return summaries
