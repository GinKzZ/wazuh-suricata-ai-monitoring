"""Stage 5 end-to-end pipeline orchestrator (Manifest -> Collector -> Normalizer -> Oracle)."""

import argparse
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from scripts.collector.models import CollectorRunConfig, ConfigProfile, WindowTimeSource
from scripts.collector.reader import verify_case_evidence
from scripts.collector.runner import collect_run
from scripts.normalizer.models import DedupMode, NormalizerConfig
from scripts.normalizer.runner import normalize_run
from scripts.oracle.models import (
    B0B1ComparisonReport,
    NegativeRuleScope,
    OracleCompareConfig,
    OracleReport,
    OracleRunConfig,
)
from scripts.oracle.runner import compare_runs, evaluate_run
from scripts.schemas import CollectorMode, ManifestBundle, ManifestCase, SplitType
from scripts.validate_manifest import validate_manifest

EventsLayout = Literal["profile_prefix", "run_prefix", "shared"]
StageName = Literal[
    "manifest_validation",
    "collector",
    "normalizer",
    "oracle",
    "comparison",
]
StageStatus = Literal["SUCCESS", "WARNING", "FAILED"]
PipelineOverallStatus = Literal["SUCCESS", "COMPLETED_WITH_WARNINGS", "FAILED"]


class StageExecutionRecord(BaseModel):
    """Timing, status, warnings, and summary counters for one pipeline stage."""

    stage: StageName
    status: StageStatus
    started_at: datetime
    completed_at: datetime
    duration_ms: float = Field(..., ge=0.0)
    warnings: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class PipelineRunSummary(BaseModel):
    """QA audit record written to data/interim/<run_id>/pipeline_summary.json."""

    run_id: str = Field(..., min_length=1)
    config_profile: ConfigProfile
    collector_mode: CollectorMode
    split_filter: SplitType | None = None
    overall_status: PipelineOverallStatus
    started_at: datetime
    completed_at: datetime
    total_duration_ms: float = Field(..., ge=0.0)
    cli_args: list[str] = Field(default_factory=list)
    resolved_paths: dict[str, str] = Field(default_factory=dict)
    stages: list[StageExecutionRecord] = Field(default_factory=list)


class PipelineSingleConfig(BaseModel):
    """Configuration for executing Stages 1-4 (and optional Step 5 compare) for one run."""

    run_id: str = Field(..., min_length=1)
    config_profile: ConfigProfile
    collector_mode: CollectorMode = "batch"
    manifest_path: Path = Path("manifests/manifest.json")
    repo_root: Path = Path(".")
    interim_root: Path = Path("data/interim")
    processed_root: Path = Path("data/processed")
    reports_root: Path = Path("reports")
    wazuh_alerts_path: Path | None = None
    suricata_eve_path: Path | None = None
    suricata_eve_dir: Path | None = None
    split_filter: SplitType | None = None
    case_ids: list[str] = Field(default_factory=list)
    strict_48: bool = False
    abort_on_evidence_error: bool = False
    window_time_source: WindowTimeSource = "auto"
    stop_at_window_end: bool = True
    reset_on_truncate: bool = False
    resume_offsets: bool = False
    control_rule_ids: set[str] = Field(default_factory=set)
    events_layout: EventsLayout = "profile_prefix"
    events_output: Path | None = None
    dedup_mode: DedupMode = "cross_and_burst"
    cross_source_tolerance_sec: float = Field(default=2.0, ge=0.0)
    intra_case_window_sec: float = Field(default=5.0, ge=0.0)
    max_evidence_chars: int = Field(default=500, ge=32)
    cases_csv_path: Path | None = None
    overwrite_cases_csv: bool = False
    negative_rule_scope: NegativeRuleScope = "family_rules"
    missing_as_tool_fail: bool = False
    compare_with_run: str | None = None
    metrics_csv_path: Path | None = None
    comparison_json_path: Path | None = None
    cli_args: list[str] = Field(default_factory=list)


class PipelinePairConfig(BaseModel):
    """Configuration for running paired B0 + B1 pipelines and generating comparison reports."""

    b0_run_id: str = Field(..., min_length=1)
    b1_run_id: str = Field(..., min_length=1)
    collector_mode: CollectorMode = "batch"
    manifest_path: Path = Path("manifests/manifest.json")
    repo_root: Path = Path(".")
    interim_root: Path = Path("data/interim")
    processed_root: Path = Path("data/processed")
    reports_root: Path = Path("reports")
    b0_wazuh_alerts_path: Path | None = None
    b0_suricata_eve_path: Path | None = None
    b0_suricata_eve_dir: Path | None = None
    b1_wazuh_alerts_path: Path | None = None
    b1_suricata_eve_path: Path | None = None
    b1_suricata_eve_dir: Path | None = None
    split_filter: SplitType | None = None
    case_ids: list[str] = Field(default_factory=list)
    strict_48: bool = False
    abort_on_evidence_error: bool = False
    window_time_source: WindowTimeSource = "auto"
    stop_at_window_end: bool = True
    reset_on_truncate: bool = False
    control_rule_ids: set[str] = Field(default_factory=set)
    events_layout: EventsLayout = "profile_prefix"
    dedup_mode: DedupMode = "cross_and_burst"
    cross_source_tolerance_sec: float = Field(default=2.0, ge=0.0)
    intra_case_window_sec: float = Field(default=5.0, ge=0.0)
    max_evidence_chars: int = Field(default=500, ge=32)
    cases_csv_path: Path | None = None
    overwrite_cases_csv: bool = False
    negative_rule_scope: NegativeRuleScope = "family_rules"
    missing_as_tool_fail: bool = False
    metrics_csv_path: Path | None = None
    comparison_json_path: Path | None = None
    cli_args: list[str] = Field(default_factory=list)


def _atomic_write_text(path: Path, content: str) -> None:
    """Atomically write UTF-8 text via a sibling .part file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    part_path = path.with_name(f".{path.name}.part")
    part_path.write_text(content, encoding="utf-8")
    part_path.replace(path)


def _resolve_events_path(config: PipelineSingleConfig) -> Path:
    """Resolve Stage 3 events output path from explicit override or --events-layout."""
    if config.events_output is not None:
        return config.events_output
    if config.events_layout == "profile_prefix":
        prefix = config.config_profile.lower()
        return config.processed_root / f"{prefix}_events.jsonl"
    if config.events_layout == "run_prefix":
        return config.processed_root / f"{config.run_id}_events.jsonl"
    return config.processed_root / "events.jsonl"


def _select_manifest_cases(
    bundle: ManifestBundle,
    split_filter: SplitType | None,
    case_ids: list[str],
) -> list[ManifestCase]:
    """Filter ManifestBundle cases identically to Stage 2 collector."""
    cases = list(bundle.cases)
    if split_filter is not None:
        cases = [c for c in cases if c.split == split_filter]
    if case_ids:
        by_id = {c.case_id: c for c in cases}
        missing = [cid for cid in case_ids if cid not in by_id]
        if missing:
            raise ValueError(
                f"Requested case_id(s) not found in manifest: {', '.join(missing)}"
            )
        cases = [by_id[cid] for cid in case_ids]
    return cases


def _reset_run_interim_files(run_dir: Path) -> None:
    """Clear ephemeral Stage 2 files for idempotent full-run re-execution."""
    for name in (
        "collected_records.jsonl",
        "case_summaries.jsonl",
        "ingest_audit.jsonl",
        "offset_state.json",
    ):
        target = run_dir / name
        if target.is_file():
            target.unlink()


def _resolve_comparison_pair(
    current_report_path: Path,
    current_profile: ConfigProfile,
    peer_report_path: Path,
) -> tuple[Path, Path]:
    """Identify which report path is B0 and which is B1 for two-way comparison."""
    if not peer_report_path.is_file():
        raise FileNotFoundError(f"Peer oracle report not found: {peer_report_path}")
    peer_report = OracleReport.model_validate_json(
        peer_report_path.read_text(encoding="utf-8")
    )
    if peer_report.config_profile == current_profile:
        raise ValueError(
            f"Cannot compare two runs with the same profile '{current_profile}': "
            f"{current_report_path} vs {peer_report_path}"
        )
    if current_profile == "B0":
        return current_report_path, peer_report_path
    return peer_report_path, current_report_path


def _write_pipeline_summary(run_dir: Path, summary: PipelineRunSummary) -> Path:
    """Persist data/interim/<run_id>/pipeline_summary.json atomically."""
    summary_path = run_dir / "pipeline_summary.json"
    _atomic_write_text(summary_path, summary.model_dump_json(indent=2) + "\n")
    return summary_path


def execute_single_pipeline(config: PipelineSingleConfig) -> PipelineRunSummary:
    """Execute Stages 1 -> 2 -> 3 -> 4 (and optional Step 5 compare) for one run."""
    pipeline_t0 = time.perf_counter()
    started_at = datetime.now(UTC)

    run_dir = config.interim_root / config.run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    events_path = _resolve_events_path(config)
    cases_csv_path = config.cases_csv_path or (config.processed_root / "cases.csv")
    oracle_report_path = run_dir / "oracle_report.json"
    metrics_csv_path = config.metrics_csv_path or (config.reports_root / "metrics_b0_b1.csv")
    comparison_json_path = config.comparison_json_path or (
        config.reports_root / "comparison_b0_b1.json"
    )

    resolved_paths: dict[str, str] = {
        "manifest_path": config.manifest_path.as_posix(),
        "interim_dir": run_dir.as_posix(),
        "events_jsonl_path": events_path.as_posix(),
        "cases_csv_path": cases_csv_path.as_posix(),
        "oracle_report_path": oracle_report_path.as_posix(),
    }
    if config.compare_with_run is not None:
        resolved_paths["metrics_csv_path"] = metrics_csv_path.as_posix()
        resolved_paths["comparison_json_path"] = comparison_json_path.as_posix()

    stages: list[StageExecutionRecord] = []

    def _finalize(overall_status: PipelineOverallStatus) -> PipelineRunSummary:
        completed_at = datetime.now(UTC)
        summary = PipelineRunSummary(
            run_id=config.run_id,
            config_profile=config.config_profile,
            collector_mode=config.collector_mode,
            split_filter=config.split_filter,
            overall_status=overall_status,
            started_at=started_at,
            completed_at=completed_at,
            total_duration_ms=round((time.perf_counter() - pipeline_t0) * 1000.0, 3),
            cli_args=list(config.cli_args),
            resolved_paths=resolved_paths,
            stages=stages,
        )
        _write_pipeline_summary(run_dir, summary)
        return summary

    # ------------------------------------------------------------------
    # Step 1: Manifest & Evidence SHA-256 Pre-flight Validation
    # ------------------------------------------------------------------
    s1_start = datetime.now(UTC)
    s1_t0 = time.perf_counter()
    schema_errors = validate_manifest(
        manifest_path=config.manifest_path,
        repo_root=config.repo_root,
        check_files=False,
        strict_full_dataset=config.strict_48,
    )
    if schema_errors:
        stages.append(
            StageExecutionRecord(
                stage="manifest_validation",
                status="FAILED",
                started_at=s1_start,
                completed_at=datetime.now(UTC),
                duration_ms=round((time.perf_counter() - s1_t0) * 1000.0, 3),
                warnings=schema_errors,
                details={"strict_48": config.strict_48, "schema_errors": len(schema_errors)},
            )
        )
        _finalize("FAILED")
        raise ValueError("Manifest validation failed: " + "; ".join(schema_errors))

    bundle = ManifestBundle.model_validate(
        json.loads(config.manifest_path.read_text(encoding="utf-8"))
    )
    try:
        selected_cases = _select_manifest_cases(bundle, config.split_filter, config.case_ids)
    except ValueError as exc:
        stages.append(
            StageExecutionRecord(
                stage="manifest_validation",
                status="FAILED",
                started_at=s1_start,
                completed_at=datetime.now(UTC),
                duration_ms=round((time.perf_counter() - s1_t0) * 1000.0, 3),
                warnings=[str(exc)],
            )
        )
        _finalize("FAILED")
        raise

    evidence_warnings: list[str] = []
    for case in selected_cases:
        check = verify_case_evidence(case, config.repo_root)
        if not check.verified:
            evidence_warnings.append(
                check.error_message or f"{case.case_id}: {check.error_code}"
            )

    if evidence_warnings and config.abort_on_evidence_error:
        stages.append(
            StageExecutionRecord(
                stage="manifest_validation",
                status="FAILED",
                started_at=s1_start,
                completed_at=datetime.now(UTC),
                duration_ms=round((time.perf_counter() - s1_t0) * 1000.0, 3),
                warnings=evidence_warnings,
                details={
                    "total_manifest_cases": len(bundle.cases),
                    "selected_cases": len(selected_cases),
                    "evidence_errors": len(evidence_warnings),
                    "abort_on_evidence_error": True,
                },
            )
        )
        _finalize("FAILED")
        raise ValueError(
            "Evidence SHA-256 pre-flight failed (--abort-on-evidence-error): "
            + "; ".join(evidence_warnings)
        )

    stages.append(
        StageExecutionRecord(
            stage="manifest_validation",
            status="WARNING" if evidence_warnings else "SUCCESS",
            started_at=s1_start,
            completed_at=datetime.now(UTC),
            duration_ms=round((time.perf_counter() - s1_t0) * 1000.0, 3),
            warnings=evidence_warnings,
            details={
                "total_manifest_cases": len(bundle.cases),
                "selected_cases": len(selected_cases),
                "strict_48": config.strict_48,
                "evidence_errors": len(evidence_warnings),
            },
        )
    )

    # ------------------------------------------------------------------
    # Step 2: Collector
    # ------------------------------------------------------------------
    s2_start = datetime.now(UTC)
    s2_t0 = time.perf_counter()
    if not config.resume_offsets:
        _reset_run_interim_files(run_dir)
    try:
        collector_cfg = CollectorRunConfig(
            run_id=config.run_id,
            config_profile=config.config_profile,
            collector_mode=config.collector_mode,
            manifest_path=config.manifest_path,
            repo_root=config.repo_root,
            interim_root=config.interim_root,
            wazuh_alerts_path=config.wazuh_alerts_path,
            suricata_eve_path=config.suricata_eve_path,
            suricata_eve_dir=config.suricata_eve_dir,
            split_filter=config.split_filter,
            case_ids=config.case_ids,
            window_time_source=config.window_time_source,
            stop_at_window_end=config.stop_at_window_end,
            reset_on_truncate=config.reset_on_truncate,
            control_rule_ids=config.control_rule_ids,
        )
        col_summaries = collect_run(collector_cfg)
    except Exception as exc:
        stages.append(
            StageExecutionRecord(
                stage="collector",
                status="FAILED",
                started_at=s2_start,
                completed_at=datetime.now(UTC),
                duration_ms=round((time.perf_counter() - s2_t0) * 1000.0, 3),
                warnings=[str(exc)],
            )
        )
        _finalize("FAILED")
        raise

    col_tool_fails = sum(1 for s in col_summaries if s.tool_fail)
    col_zero_controls = sum(1 for s in col_summaries if s.is_zero_alert_control)
    col_records = sum(s.records_in_window for s in col_summaries)
    col_warnings = [
        f"{s.case_id}: {', '.join(s.failure_reasons)}" for s in col_summaries if s.tool_fail
    ]
    stages.append(
        StageExecutionRecord(
            stage="collector",
            status="WARNING" if col_tool_fails > 0 else "SUCCESS",
            started_at=s2_start,
            completed_at=datetime.now(UTC),
            duration_ms=round((time.perf_counter() - s2_t0) * 1000.0, 3),
            warnings=col_warnings,
            details={
                "cases_collected": len(col_summaries),
                "records_in_window": col_records,
                "zero_alert_controls": col_zero_controls,
                "tool_fails": col_tool_fails,
            },
        )
    )

    # ------------------------------------------------------------------
    # Step 3: Normalizer
    # ------------------------------------------------------------------
    s3_start = datetime.now(UTC)
    s3_t0 = time.perf_counter()
    try:
        norm_cfg = NormalizerConfig(
            run_id=config.run_id,
            interim_root=config.interim_root,
            output_path=events_path,
            dedup_mode=config.dedup_mode,
            cross_source_tolerance_sec=config.cross_source_tolerance_sec,
            intra_case_window_sec=config.intra_case_window_sec,
            max_evidence_chars=config.max_evidence_chars,
            append_output=(config.events_layout == "shared" and config.events_output is None),
        )
        norm_report = normalize_run(norm_cfg)
    except Exception as exc:
        stages.append(
            StageExecutionRecord(
                stage="normalizer",
                status="FAILED",
                started_at=s3_start,
                completed_at=datetime.now(UTC),
                duration_ms=round((time.perf_counter() - s3_t0) * 1000.0, 3),
                warnings=[str(exc)],
            )
        )
        _finalize("FAILED")
        raise

    norm_warnings = (
        [f"{norm_report.error_records} normalization error record(s) logged"]
        if norm_report.error_records > 0
        else []
    )
    stages.append(
        StageExecutionRecord(
            stage="normalizer",
            status="WARNING" if norm_report.error_records > 0 else "SUCCESS",
            started_at=s3_start,
            completed_at=datetime.now(UTC),
            duration_ms=round((time.perf_counter() - s3_t0) * 1000.0, 3),
            warnings=norm_warnings,
            details={
                "dedup_mode": norm_report.dedup_mode,
                "total_raw_records": norm_report.total_raw_records,
                "events_written": norm_report.events_written,
                "duplicates_removed": norm_report.duplicates_removed,
                "non_alert_eve_skipped": norm_report.non_alert_eve_skipped,
                "error_records": norm_report.error_records,
            },
        )
    )

    # ------------------------------------------------------------------
    # Step 4: Oracle Case Evaluation
    # ------------------------------------------------------------------
    s4_start = datetime.now(UTC)
    s4_t0 = time.perf_counter()
    # When explicit case_ids are passed for a subset smoke run, let Oracle score
    # the exact collected cases rather than enforcing the entire split.
    oracle_split = None if config.case_ids else config.split_filter
    try:
        oracle_cfg = OracleRunConfig(
            run_id=config.run_id,
            config_profile=config.config_profile,
            manifest_path=config.manifest_path,
            interim_root=config.interim_root,
            events_path=events_path,
            cases_csv_path=cases_csv_path,
            split_filter=oracle_split,
            negative_rule_scope=config.negative_rule_scope,
            missing_as_tool_fail=config.missing_as_tool_fail,
            append_cases_csv=not config.overwrite_cases_csv,
        )
        oracle_report = evaluate_run(oracle_cfg)
    except Exception as exc:
        stages.append(
            StageExecutionRecord(
                stage="oracle",
                status="FAILED",
                started_at=s4_start,
                completed_at=datetime.now(UTC),
                duration_ms=round((time.perf_counter() - s4_t0) * 1000.0, 3),
                warnings=[str(exc)],
            )
        )
        _finalize("FAILED")
        raise

    m = oracle_report.metrics_overall
    oracle_warnings = list(oracle_report.warnings)
    if m.tool_fail_total > 0:
        oracle_warnings.append(f"{m.tool_fail_total} evaluated case(s) marked tool_fail=True")
    stages.append(
        StageExecutionRecord(
            stage="oracle",
            status="WARNING" if oracle_warnings else "SUCCESS",
            started_at=s4_start,
            completed_at=datetime.now(UTC),
            duration_ms=round((time.perf_counter() - s4_t0) * 1000.0, 3),
            warnings=oracle_warnings,
            details={
                "total_cases": m.total_cases,
                "tp": m.tp,
                "fp": m.fp,
                "fn_total": m.fn_total,
                "tn_verified": m.tn_verified,
                "tool_fail_total": m.tool_fail_total,
                "precision": m.precision,
                "recall_e2e": m.recall_e2e,
                "f1_e2e": m.f1_e2e,
                "fpr": m.fpr,
                "out_of_scope_count": len(oracle_report.out_of_scope_alerts),
            },
        )
    )

    # ------------------------------------------------------------------
    # Step 5 (Optional): Two-way B0 vs B1 Comparison
    # ------------------------------------------------------------------
    if config.compare_with_run is not None:
        s5_start = datetime.now(UTC)
        s5_t0 = time.perf_counter()
        peer_report_path = config.interim_root / config.compare_with_run / "oracle_report.json"
        try:
            b0_path, b1_path = _resolve_comparison_pair(
                current_report_path=oracle_report_path,
                current_profile=config.config_profile,
                peer_report_path=peer_report_path,
            )
            comp = compare_runs(
                OracleCompareConfig(
                    b0_report_path=b0_path,
                    b1_report_path=b1_path,
                    metrics_csv_path=metrics_csv_path,
                    comparison_json_path=comparison_json_path,
                )
            )
        except Exception as exc:
            stages.append(
                StageExecutionRecord(
                    stage="comparison",
                    status="FAILED",
                    started_at=s5_start,
                    completed_at=datetime.now(UTC),
                    duration_ms=round((time.perf_counter() - s5_t0) * 1000.0, 3),
                    warnings=[str(exc)],
                )
            )
            _finalize("FAILED")
            raise

        stages.append(
            StageExecutionRecord(
                stage="comparison",
                status="SUCCESS",
                started_at=s5_start,
                completed_at=datetime.now(UTC),
                duration_ms=round((time.perf_counter() - s5_t0) * 1000.0, 3),
                details={
                    "b0_run_id": comp.b0_run_id,
                    "b1_run_id": comp.b1_run_id,
                    "case_count": comp.case_count,
                    "delta_tp": comp.overall.delta_tp,
                    "delta_fp": comp.overall.delta_fp,
                    "delta_precision": comp.overall.delta_precision,
                    "delta_recall_e2e": comp.overall.delta_recall_e2e,
                    "improved_fn_to_tp": comp.improved_fn_to_tp,
                    "improved_fp_to_tn": comp.improved_fp_to_tn,
                },
            )
        )

    has_warnings = any(st.status == "WARNING" for st in stages)
    return _finalize("COMPLETED_WITH_WARNINGS" if has_warnings else "SUCCESS")


def execute_paired_pipeline(
    config: PipelinePairConfig,
) -> tuple[PipelineRunSummary, PipelineRunSummary, B0B1ComparisonReport]:
    """Execute paired B0 -> B1 pipelines and write B0 vs B1 comparison artifacts."""
    b0_cfg = PipelineSingleConfig(
        run_id=config.b0_run_id,
        config_profile="B0",
        collector_mode=config.collector_mode,
        manifest_path=config.manifest_path,
        repo_root=config.repo_root,
        interim_root=config.interim_root,
        processed_root=config.processed_root,
        reports_root=config.reports_root,
        wazuh_alerts_path=config.b0_wazuh_alerts_path,
        suricata_eve_path=config.b0_suricata_eve_path,
        suricata_eve_dir=config.b0_suricata_eve_dir,
        split_filter=config.split_filter,
        case_ids=config.case_ids,
        strict_48=config.strict_48,
        abort_on_evidence_error=config.abort_on_evidence_error,
        window_time_source=config.window_time_source,
        stop_at_window_end=config.stop_at_window_end,
        reset_on_truncate=config.reset_on_truncate,
        control_rule_ids=config.control_rule_ids,
        events_layout=config.events_layout,
        dedup_mode=config.dedup_mode,
        cross_source_tolerance_sec=config.cross_source_tolerance_sec,
        intra_case_window_sec=config.intra_case_window_sec,
        max_evidence_chars=config.max_evidence_chars,
        cases_csv_path=config.cases_csv_path,
        overwrite_cases_csv=config.overwrite_cases_csv,
        negative_rule_scope=config.negative_rule_scope,
        missing_as_tool_fail=config.missing_as_tool_fail,
        cli_args=config.cli_args,
    )
    b0_summary = execute_single_pipeline(b0_cfg)

    b1_cfg = PipelineSingleConfig(
        run_id=config.b1_run_id,
        config_profile="B1",
        collector_mode=config.collector_mode,
        manifest_path=config.manifest_path,
        repo_root=config.repo_root,
        interim_root=config.interim_root,
        processed_root=config.processed_root,
        reports_root=config.reports_root,
        wazuh_alerts_path=config.b1_wazuh_alerts_path,
        suricata_eve_path=config.b1_suricata_eve_path,
        suricata_eve_dir=config.b1_suricata_eve_dir,
        split_filter=config.split_filter,
        case_ids=config.case_ids,
        strict_48=config.strict_48,
        abort_on_evidence_error=config.abort_on_evidence_error,
        window_time_source=config.window_time_source,
        stop_at_window_end=config.stop_at_window_end,
        reset_on_truncate=config.reset_on_truncate,
        control_rule_ids=config.control_rule_ids,
        events_layout=config.events_layout,
        dedup_mode=config.dedup_mode,
        cross_source_tolerance_sec=config.cross_source_tolerance_sec,
        intra_case_window_sec=config.intra_case_window_sec,
        max_evidence_chars=config.max_evidence_chars,
        cases_csv_path=config.cases_csv_path,
        overwrite_cases_csv=False,
        negative_rule_scope=config.negative_rule_scope,
        missing_as_tool_fail=config.missing_as_tool_fail,
        compare_with_run=config.b0_run_id,
        metrics_csv_path=config.metrics_csv_path,
        comparison_json_path=config.comparison_json_path,
        cli_args=config.cli_args,
    )
    b1_summary = execute_single_pipeline(b1_cfg)

    comp_path = config.comparison_json_path or (config.reports_root / "comparison_b0_b1.json")
    comparison = B0B1ComparisonReport.model_validate_json(
        comp_path.read_text(encoding="utf-8")
    )
    return b0_summary, b1_summary, comparison


def _add_shared_args(parser: argparse.ArgumentParser) -> None:
    """Attach shared manifest, collector, normalizer, and oracle arguments."""
    parser.add_argument(
        "--mode",
        default="batch",
        choices=["live_agent", "batch"],
        help="Collector ingestion mode (default: batch)",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path("manifests/manifest.json"),
        help="Path to manifest.json",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Repository root for resolving evidence_path",
    )
    parser.add_argument(
        "--interim-root",
        type=Path,
        default=Path("data/interim"),
        help="Base interim artifacts directory (default: data/interim)",
    )
    parser.add_argument(
        "--processed-root",
        type=Path,
        default=Path("data/processed"),
        help="Base processed outputs directory (default: data/processed)",
    )
    parser.add_argument(
        "--reports-root",
        type=Path,
        default=Path("reports"),
        help="Base comparison reports directory (default: reports)",
    )
    parser.add_argument(
        "--split",
        choices=["dev", "test"],
        default=None,
        help="Filter manifest cases by dataset split (dev or test)",
    )
    parser.add_argument(
        "--case-id",
        action="append",
        default=[],
        help="Optional subset case_id to execute (repeatable)",
    )
    parser.add_argument(
        "--strict-48",
        action="store_true",
        help="Enforce full 48-case (16 dev / 32 test) manifest distribution at Step 1",
    )
    parser.add_argument(
        "--abort-on-evidence-error",
        action="store_true",
        help="Abort immediately at Step 1 if any evidence file is missing or fails SHA-256",
    )
    parser.add_argument(
        "--window-time-source",
        choices=["auto", "event_time", "alert_time"],
        default="auto",
        help="Timestamp source matched against ingest_window (default: auto)",
    )
    parser.add_argument(
        "--no-stop-at-window-end",
        action="store_true",
        help="Scan through EOF instead of stopping at first record past ingest_window.end",
    )
    parser.add_argument(
        "--reset-on-truncate",
        action="store_true",
        help="Reset offset to 0 instead of raising tool_fail if log file size shrinks",
    )
    parser.add_argument(
        "--control-rule-id",
        action="append",
        default=[],
        help="Rule ID for inter-case correlation control markers (repeatable)",
    )
    parser.add_argument(
        "--events-layout",
        choices=["profile_prefix", "run_prefix", "shared"],
        default="profile_prefix",
        help="Output naming layout for events JSONL (default: profile_prefix)",
    )
    parser.add_argument(
        "--dedup-mode",
        choices=["cross_and_burst", "cross_source", "exact_only", "off"],
        default="cross_and_burst",
        help="Stage 3 deduplication mode (default: cross_and_burst)",
    )
    parser.add_argument(
        "--cases-csv",
        type=Path,
        default=None,
        help="Destination cases.csv path (default: <processed-root>/cases.csv)",
    )
    parser.add_argument(
        "--overwrite-cases-csv",
        action="store_true",
        help="Overwrite cases.csv instead of idempotently appending",
    )
    parser.add_argument(
        "--negative-rule-scope",
        choices=["family_rules", "all_manifest_rules", "any_alert"],
        default="family_rules",
        help="Oracle rule scope counting as FP on negative cases (default: family_rules)",
    )
    parser.add_argument(
        "--missing-as-tool-fail",
        action="store_true",
        help="Synthesize tool_fail=True for missing split summaries in Oracle",
    )
    parser.add_argument(
        "--metrics-csv",
        type=Path,
        default=None,
        help="Comparison CSV path (default: <reports-root>/metrics_b0_b1.csv)",
    )
    parser.add_argument(
        "--comparison-json",
        type=Path,
        default=None,
        help="Comparison JSON path (default: <reports-root>/comparison_b0_b1.json)",
    )
    parser.add_argument(
        "--strict-exit",
        action="store_true",
        help="Return exit code 2 if pipeline finishes with warnings/tool_fail",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser with 'run' and 'pair' subcommands."""
    parser = argparse.ArgumentParser(
        description="End-to-end Wazuh-Suricata-AI pipeline runner (Stages 1 to 4)."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_cmd = subparsers.add_parser(
        "run",
        help="Run Stages 1->4 for a single B0 or B1 run (with optional --compare-with-run)",
    )
    run_cmd.add_argument("--run-id", required=True, help="Unique run identifier")
    run_cmd.add_argument(
        "--profile",
        required=True,
        choices=["B0", "B1"],
        help="Rule configuration profile (B0 or B1)",
    )
    run_cmd.add_argument("--wazuh-alerts", type=Path, default=None, help="Wazuh alerts.json path")
    run_cmd.add_argument("--suricata-eve", type=Path, default=None, help="Shared eve.json path")
    run_cmd.add_argument(
        "--suricata-eve-dir",
        type=Path,
        default=None,
        help="Directory of per-case Suricata EVE files",
    )
    run_cmd.add_argument(
        "--events-output",
        type=Path,
        default=None,
        help="Explicit events.jsonl output path overriding --events-layout",
    )
    run_cmd.add_argument(
        "--resume-offsets",
        action="store_true",
        help="Keep existing offset_state.json instead of resetting run interim files",
    )
    run_cmd.add_argument(
        "--compare-with-run",
        default=None,
        help="Existing peer run_id (opposite profile) to compare against after Oracle step",
    )
    _add_shared_args(run_cmd)

    pair_cmd = subparsers.add_parser(
        "pair",
        help="Run paired B0 and B1 pipelines end-to-end and generate B0 vs B1 comparison reports",
    )
    pair_cmd.add_argument("--b0-run-id", required=True, help="Run ID for B0 baseline")
    pair_cmd.add_argument("--b1-run-id", required=True, help="Run ID for B1 tuned")
    pair_cmd.add_argument("--b0-wazuh-alerts", type=Path, default=None)
    pair_cmd.add_argument("--b0-suricata-eve", type=Path, default=None)
    pair_cmd.add_argument("--b0-suricata-eve-dir", type=Path, default=None)
    pair_cmd.add_argument("--b1-wazuh-alerts", type=Path, default=None)
    pair_cmd.add_argument("--b1-suricata-eve", type=Path, default=None)
    pair_cmd.add_argument("--b1-suricata-eve-dir", type=Path, default=None)
    _add_shared_args(pair_cmd)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for `python -m scripts.run_pipeline`."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(raw_argv)

    try:
        if args.command == "run":
            cfg = PipelineSingleConfig(
                run_id=args.run_id,
                config_profile=args.profile,
                collector_mode=args.mode,
                manifest_path=args.manifest,
                repo_root=args.repo_root,
                interim_root=args.interim_root,
                processed_root=args.processed_root,
                reports_root=args.reports_root,
                wazuh_alerts_path=args.wazuh_alerts,
                suricata_eve_path=args.suricata_eve,
                suricata_eve_dir=args.suricata_eve_dir,
                split_filter=args.split,
                case_ids=args.case_id,
                strict_48=args.strict_48,
                abort_on_evidence_error=args.abort_on_evidence_error,
                window_time_source=args.window_time_source,
                stop_at_window_end=not args.no_stop_at_window_end,
                reset_on_truncate=args.reset_on_truncate,
                resume_offsets=args.resume_offsets,
                control_rule_ids=set(args.control_rule_id),
                events_layout=args.events_layout,
                events_output=args.events_output,
                dedup_mode=args.dedup_mode,
                cases_csv_path=args.cases_csv,
                overwrite_cases_csv=args.overwrite_cases_csv,
                negative_rule_scope=args.negative_rule_scope,
                missing_as_tool_fail=args.missing_as_tool_fail,
                compare_with_run=args.compare_with_run,
                metrics_csv_path=args.metrics_csv,
                comparison_json_path=args.comparison_json,
                cli_args=raw_argv,
            )
            summary = execute_single_pipeline(cfg)
            print(
                f"OK: pipeline run_id={summary.run_id} profile={summary.config_profile} "
                f"status={summary.overall_status} stages={len(summary.stages)} "
                f"duration_ms={summary.total_duration_ms:.3f}"
            )
            if args.strict_exit and summary.overall_status != "SUCCESS":
                return 2
            return 0

        pair_cfg = PipelinePairConfig(
            b0_run_id=args.b0_run_id,
            b1_run_id=args.b1_run_id,
            collector_mode=args.mode,
            manifest_path=args.manifest,
            repo_root=args.repo_root,
            interim_root=args.interim_root,
            processed_root=args.processed_root,
            reports_root=args.reports_root,
            b0_wazuh_alerts_path=args.b0_wazuh_alerts,
            b0_suricata_eve_path=args.b0_suricata_eve,
            b0_suricata_eve_dir=args.b0_suricata_eve_dir,
            b1_wazuh_alerts_path=args.b1_wazuh_alerts,
            b1_suricata_eve_path=args.b1_suricata_eve,
            b1_suricata_eve_dir=args.b1_suricata_eve_dir,
            split_filter=args.split,
            case_ids=args.case_id,
            strict_48=args.strict_48,
            abort_on_evidence_error=args.abort_on_evidence_error,
            window_time_source=args.window_time_source,
            stop_at_window_end=not args.no_stop_at_window_end,
            reset_on_truncate=args.reset_on_truncate,
            control_rule_ids=set(args.control_rule_id),
            events_layout=args.events_layout,
            dedup_mode=args.dedup_mode,
            cases_csv_path=args.cases_csv,
            overwrite_cases_csv=args.overwrite_cases_csv,
            negative_rule_scope=args.negative_rule_scope,
            missing_as_tool_fail=args.missing_as_tool_fail,
            metrics_csv_path=args.metrics_csv,
            comparison_json_path=args.comparison_json,
            cli_args=raw_argv,
        )
        b0_sum, b1_sum, comp = execute_paired_pipeline(pair_cfg)
        print(
            f"OK: paired pipeline B0({b0_sum.run_id}) vs B1({b1_sum.run_id}) "
            f"cases={comp.case_count} delta_TP={comp.overall.delta_tp:+d} "
            f"delta_FP={comp.overall.delta_fp:+d}"
        )
        if args.strict_exit and (
            b0_sum.overall_status != "SUCCESS" or b1_sum.overall_status != "SUCCESS"
        ):
            return 2
        return 0
    except (FileNotFoundError, ValueError, ValidationError) as exc:
        print(f"PIPELINE ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
