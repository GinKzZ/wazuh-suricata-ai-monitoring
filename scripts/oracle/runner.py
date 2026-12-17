"""Orchestrator for Stage 4 Oracle scoring (cases.csv) and B0 vs B1 comparison reports."""

import csv
import io
import json
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from scripts.collector.models import CaseCollectionSummary
from scripts.oracle.evaluator import ALL_FAMILIES, build_family_rule_index, evaluate_case
from scripts.oracle.metrics import compare_reports, compute_metrics, format_metric_value
from scripts.oracle.models import (
    B0B1ComparisonReport,
    FamilyComparisonDelta,
    OracleCompareConfig,
    OracleReport,
    OracleRunConfig,
    OutOfScopeAlert,
)
from scripts.schemas import (
    CaseEvaluation,
    ManifestBundle,
    ManifestCase,
    NormalizedEvent,
)

CASES_CSV_FIELDNAMES: tuple[str, ...] = (
    "run_id",
    "config_profile",
    "case_id",
    "family",
    "split",
    "expected_alert",
    "detected",
    "outcome",
    "tool_fail",
    "matched_event_ids",
    "processing_ms",
)

COMPARISON_CSV_FIELDNAMES: tuple[str, ...] = (
    "scope",
    "b0_run_id",
    "b1_run_id",
    "total_cases",
    "positive_cases",
    "negative_cases",
    "b0_tp",
    "b0_fp",
    "b0_fn_total",
    "b0_tn_verified",
    "b0_tool_fail",
    "b0_precision",
    "b0_recall_e2e",
    "b0_recall_clean",
    "b0_f1_e2e",
    "b0_fpr",
    "b0_neg_pass_rate_e2e",
    "b0_mean_ms",
    "b0_p95_ms",
    "b1_tp",
    "b1_fp",
    "b1_fn_total",
    "b1_tn_verified",
    "b1_tool_fail",
    "b1_precision",
    "b1_recall_e2e",
    "b1_recall_clean",
    "b1_f1_e2e",
    "b1_fpr",
    "b1_neg_pass_rate_e2e",
    "b1_mean_ms",
    "b1_p95_ms",
    "delta_tp",
    "delta_fp",
    "delta_precision",
    "delta_recall_e2e",
    "delta_f1_e2e",
    "delta_fpr",
    "delta_mean_ms",
    "delta_p95_ms",
)


class RunMetadataMismatchError(ValueError):
    """Raised when case_summaries.jsonl run_id or config_profile mismatches config."""


class DuplicateCaseSummaryError(ValueError):
    """Raised when case_summaries.jsonl contains duplicate entries for the same case_id."""


class MissingCaseSummaryError(ValueError):
    """Raised when required manifest cases are missing from case_summaries.jsonl."""


class UnknownEventCaseError(ValueError):
    """Raised when summaries or events reference a case_id absent from manifest.json."""


def _atomic_write_text(path: Path, content: str) -> None:
    """Atomically write UTF-8 text via a sibling .part file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    part_path = path.with_name(f".{path.name}.part")
    part_path.write_text(content, encoding="utf-8")
    part_path.replace(path)


def _parse_bool(raw: str) -> bool:
    """Parse strict boolean string from CSV."""
    lowered = raw.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    raise ValueError(f"Invalid boolean value in CSV: {raw!r}")


def read_cases_csv(path: Path) -> list[CaseEvaluation]:
    """Read data/processed/cases.csv back into validated CaseEvaluation objects."""
    rows: list[CaseEvaluation] = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            raw_ids = (row.get("matched_event_ids") or "").strip()
            matched_ids = [item for item in raw_ids.split(";") if item] if raw_ids else []
            rows.append(
                CaseEvaluation.model_validate(
                    {
                        "run_id": row["run_id"],
                        "config_profile": row["config_profile"],
                        "case_id": row["case_id"],
                        "family": row["family"],
                        "split": row["split"],
                        "expected_alert": _parse_bool(row["expected_alert"]),
                        "detected": _parse_bool(row["detected"]),
                        "outcome": row["outcome"],
                        "tool_fail": _parse_bool(row["tool_fail"]),
                        "matched_event_ids": matched_ids,
                        "processing_ms": float(row["processing_ms"]),
                    }
                )
            )
    return rows


def write_cases_csv(
    path: Path,
    evaluations: list[CaseEvaluation],
    append: bool = False,
) -> None:
    """Write CaseEvaluation rows to CSV atomically, supporting idempotent --append."""
    merged: dict[tuple[str, str, str], CaseEvaluation] = {}
    if append and path.is_file():
        for existing in read_cases_csv(path):
            merged[(existing.run_id, existing.config_profile, existing.case_id)] = existing

    for ev in evaluations:
        merged[(ev.run_id, ev.config_profile, ev.case_id)] = ev

    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(CASES_CSV_FIELDNAMES))
    writer.writeheader()
    for ev in merged.values():
        writer.writerow(
            {
                "run_id": ev.run_id,
                "config_profile": ev.config_profile,
                "case_id": ev.case_id,
                "family": ev.family,
                "split": ev.split,
                "expected_alert": str(ev.expected_alert),
                "detected": str(ev.detected),
                "outcome": ev.outcome,
                "tool_fail": str(ev.tool_fail),
                "matched_event_ids": ";".join(ev.matched_event_ids),
                "processing_ms": f"{ev.processing_ms:.3f}",
            }
        )
    _atomic_write_text(path, buffer.getvalue())


def _load_summaries(
    summaries_path: Path,
    run_id: str,
    config_profile: str,
) -> dict[str, CaseCollectionSummary]:
    """Load and validate Stage 2 case_summaries.jsonl against run_id and config_profile."""
    if not summaries_path.is_file():
        raise FileNotFoundError(f"Stage 2 case summaries not found: {summaries_path}")

    by_case: dict[str, CaseCollectionSummary] = {}
    for raw_line in summaries_path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        summary = CaseCollectionSummary.model_validate_json(raw_line)
        if summary.run_id != run_id:
            raise RunMetadataMismatchError(
                f"Summary run_id mismatch for {summary.case_id}: "
                f"expected '{run_id}', got '{summary.run_id}'"
            )
        if summary.config_profile != config_profile:
            raise RunMetadataMismatchError(
                f"Summary config_profile mismatch for {summary.case_id}: "
                f"expected '{config_profile}', got '{summary.config_profile}'"
            )
        if summary.case_id in by_case:
            raise DuplicateCaseSummaryError(
                f"Duplicate case_id '{summary.case_id}' in {summaries_path}"
            )
        by_case[summary.case_id] = summary
    return by_case


def _load_events_for_run(
    events_path: Path,
    run_id: str,
    valid_case_ids: set[str],
) -> dict[str, list[NormalizedEvent]]:
    """Load Stage 3 NormalizedEvent rows matching run_id, grouped by case_id."""
    if not events_path.is_file():
        raise FileNotFoundError(f"Stage 3 normalized events file not found: {events_path}")

    grouped: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for raw_line in events_path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        ev = NormalizedEvent.model_validate_json(raw_line)
        if ev.run_id != run_id:
            continue
        if ev.case_id not in valid_case_ids:
            raise UnknownEventCaseError(
                f"NormalizedEvent {ev.source_record_id} references unknown "
                f"case_id '{ev.case_id}' not present in manifest"
            )
        grouped[ev.case_id].append(ev)
    return grouped


def _synthesize_missing_summary(
    case: ManifestCase,
    run_id: str,
    config_profile: str,
) -> CaseCollectionSummary:
    """Synthesize a tool_fail summary when --missing-as-tool-fail is explicitly enabled."""
    return CaseCollectionSummary(
        run_id=run_id,
        config_profile=config_profile,  # type: ignore[arg-type]
        case_id=case.case_id,
        family=case.family,
        split=case.split,
        collector_mode="batch",
        status="TOOL_FAIL",
        is_zero_alert_control=False,
        evidence_path=case.evidence_path,
        expected_sha256=case.sha256,
        actual_sha256=None,
        sha256_verified=False,
        ingest_window=case.ingest_window,
        ingest_time=datetime.now(UTC),
        tool_fail=True,
        failure_reasons=["MISSING_CASE_SUMMARY"],
        processing_ms=0.0,
    )


def evaluate_run(config: OracleRunConfig) -> OracleReport:
    """Evaluate a complete Stage 2 + Stage 3 run and write cases.csv + oracle_report.json."""
    if not config.manifest_path.is_file():
        raise FileNotFoundError(f"Manifest file not found: {config.manifest_path}")

    bundle = ManifestBundle.model_validate(
        json.loads(config.manifest_path.read_text(encoding="utf-8"))
    )
    manifest_by_id = {c.case_id: c for c in bundle.cases}
    family_rule_index, all_manifest_rules = build_family_rule_index(bundle)

    run_dir = config.interim_root / config.run_id
    summaries_path = run_dir / "case_summaries.jsonl"
    report_path = run_dir / "oracle_report.json"

    summaries = _load_summaries(
        summaries_path=summaries_path,
        run_id=config.run_id,
        config_profile=config.config_profile,
    )

    unknown_summaries = [cid for cid in summaries if cid not in manifest_by_id]
    if unknown_summaries:
        raise UnknownEventCaseError(
            "case_summaries.jsonl contains case_id(s) absent from manifest: "
            + ", ".join(unknown_summaries)
        )

    warnings: list[str] = []
    if config.split_filter is not None:
        target_cases = [c for c in bundle.cases if c.split == config.split_filter]
    else:
        if not summaries:
            raise MissingCaseSummaryError(
                f"No case summaries found in {summaries_path} for run_id='{config.run_id}'"
            )
        target_cases = [manifest_by_id[cid] for cid in summaries]

    missing_case_ids = [c.case_id for c in target_cases if c.case_id not in summaries]
    if missing_case_ids:
        if not config.missing_as_tool_fail:
            raise MissingCaseSummaryError(
                f"Missing {len(missing_case_ids)} case(s) in {summaries_path}: "
                + ", ".join(missing_case_ids)
            )
        for cid in missing_case_ids:
            summaries[cid] = _synthesize_missing_summary(
                case=manifest_by_id[cid],
                run_id=config.run_id,
                config_profile=config.config_profile,
            )
            warnings.append(
                f"MISSING_CASE_SUMMARY: synthesized tool_fail=True for {cid}"
            )

    events_by_case = _load_events_for_run(
        events_path=config.events_path,
        run_id=config.run_id,
        valid_case_ids=set(manifest_by_id),
    )

    evaluations: list[CaseEvaluation] = []
    out_of_scope_alerts: list[OutOfScopeAlert] = []

    for case in target_cases:
        res = evaluate_case(
            run_id=config.run_id,
            config_profile=config.config_profile,
            case=case,
            summary=summaries[case.case_id],
            events=events_by_case.get(case.case_id, []),
            family_rule_ids=family_rule_index[case.family],
            all_manifest_rule_ids=all_manifest_rules,
            negative_rule_scope=config.negative_rule_scope,
        )
        evaluations.append(res.evaluation)
        out_of_scope_alerts.extend(res.out_of_scope)

    metrics_overall, metrics_by_family = compute_metrics(evaluations)

    write_cases_csv(
        path=config.cases_csv_path,
        evaluations=evaluations,
        append=config.append_cases_csv,
    )

    report = OracleReport(
        run_id=config.run_id,
        config_profile=config.config_profile,
        generated_at=datetime.now(UTC),
        split_filter=config.split_filter,
        negative_rule_scope=config.negative_rule_scope,
        cases_csv_path=config.cases_csv_path.as_posix(),
        evaluations=evaluations,
        metrics_overall=metrics_overall,
        metrics_by_family=metrics_by_family,
        out_of_scope_alerts=out_of_scope_alerts,
        warnings=warnings,
    )
    _atomic_write_text(report_path, report.model_dump_json(indent=2) + "\n")
    return report


def _comparison_csv_row(
    b0_run_id: str,
    b1_run_id: str,
    delta: FamilyComparisonDelta,
) -> dict[str, str]:
    """Serialize one FamilyComparisonDelta row for reports/metrics_b0_b1.csv."""
    b0 = delta.b0
    b1 = delta.b1
    return {
        "scope": delta.scope,
        "b0_run_id": b0_run_id,
        "b1_run_id": b1_run_id,
        "total_cases": str(b0.total_cases),
        "positive_cases": str(b0.positive_cases),
        "negative_cases": str(b0.negative_cases),
        "b0_tp": str(b0.tp),
        "b0_fp": str(b0.fp),
        "b0_fn_total": str(b0.fn_total),
        "b0_tn_verified": str(b0.tn_verified),
        "b0_tool_fail": str(b0.tool_fail_total),
        "b0_precision": format_metric_value(b0.precision),
        "b0_recall_e2e": format_metric_value(b0.recall_e2e),
        "b0_recall_clean": format_metric_value(b0.recall_clean),
        "b0_f1_e2e": format_metric_value(b0.f1_e2e),
        "b0_fpr": format_metric_value(b0.fpr),
        "b0_neg_pass_rate_e2e": format_metric_value(b0.negative_pass_rate_e2e),
        "b0_mean_ms": format_metric_value(b0.mean_processing_ms, digits=3),
        "b0_p95_ms": format_metric_value(b0.p95_processing_ms, digits=3),
        "b1_tp": str(b1.tp),
        "b1_fp": str(b1.fp),
        "b1_fn_total": str(b1.fn_total),
        "b1_tn_verified": str(b1.tn_verified),
        "b1_tool_fail": str(b1.tool_fail_total),
        "b1_precision": format_metric_value(b1.precision),
        "b1_recall_e2e": format_metric_value(b1.recall_e2e),
        "b1_recall_clean": format_metric_value(b1.recall_clean),
        "b1_f1_e2e": format_metric_value(b1.f1_e2e),
        "b1_fpr": format_metric_value(b1.fpr),
        "b1_neg_pass_rate_e2e": format_metric_value(b1.negative_pass_rate_e2e),
        "b1_mean_ms": format_metric_value(b1.mean_processing_ms, digits=3),
        "b1_p95_ms": format_metric_value(b1.p95_processing_ms, digits=3),
        "delta_tp": str(delta.delta_tp),
        "delta_fp": str(delta.delta_fp),
        "delta_precision": format_metric_value(delta.delta_precision),
        "delta_recall_e2e": format_metric_value(delta.delta_recall_e2e),
        "delta_f1_e2e": format_metric_value(delta.delta_f1_e2e),
        "delta_fpr": format_metric_value(delta.delta_fpr),
        "delta_mean_ms": format_metric_value(delta.delta_mean_processing_ms, digits=3),
        "delta_p95_ms": format_metric_value(delta.delta_p95_processing_ms, digits=3),
    }


def compare_runs(config: OracleCompareConfig) -> B0B1ComparisonReport:
    """Load B0 and B1 OracleReports and write metrics_b0_b1.csv + comparison_b0_b1.json."""
    if not config.b0_report_path.is_file():
        raise FileNotFoundError(f"B0 oracle report not found: {config.b0_report_path}")
    if not config.b1_report_path.is_file():
        raise FileNotFoundError(f"B1 oracle report not found: {config.b1_report_path}")

    b0_report = OracleReport.model_validate_json(
        config.b0_report_path.read_text(encoding="utf-8")
    )
    b1_report = OracleReport.model_validate_json(
        config.b1_report_path.read_text(encoding="utf-8")
    )

    comparison = compare_reports(b0_report, b1_report)

    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(COMPARISON_CSV_FIELDNAMES))
    writer.writeheader()
    writer.writerow(
        _comparison_csv_row(comparison.b0_run_id, comparison.b1_run_id, comparison.overall)
    )
    for fam in ALL_FAMILIES:
        writer.writerow(
            _comparison_csv_row(
                comparison.b0_run_id,
                comparison.b1_run_id,
                comparison.by_family[fam],
            )
        )

    _atomic_write_text(config.metrics_csv_path, buffer.getvalue())
    _atomic_write_text(
        config.comparison_json_path,
        comparison.model_dump_json(indent=2) + "\n",
    )
    return comparison
