"""Pydantic v2 models for Stage 4 Oracle case evaluation, metrics, and B0/B1 comparison."""

from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from scripts.schemas import CaseEvaluation, FamilyType, SourceType, SplitType

ConfigProfile = Literal["B0", "B1"]
NegativeRuleScope = Literal["family_rules", "all_manifest_rules", "any_alert"]
MetricScope = Literal["ALL", "N1", "N2", "H1", "H2"]
OutOfScopeReason = Literal[
    "rule_not_in_expected",
    "outside_negative_eval_scope",
    "missing_evidence",
]


class OracleRunConfig(BaseModel):
    """Configuration for scoring a single B0 or B1 pipeline run."""

    run_id: str = Field(..., min_length=1)
    config_profile: ConfigProfile
    manifest_path: Path = Path("manifests/manifest.json")
    interim_root: Path = Path("data/interim")
    events_path: Path = Path("data/processed/events.jsonl")
    cases_csv_path: Path = Path("data/processed/cases.csv")
    split_filter: SplitType | None = None
    negative_rule_scope: NegativeRuleScope = "family_rules"
    missing_as_tool_fail: bool = False
    append_cases_csv: bool = False


class OracleCompareConfig(BaseModel):
    """Configuration for comparing a B0 OracleReport against a B1 OracleReport."""

    b0_report_path: Path
    b1_report_path: Path
    metrics_csv_path: Path = Path("reports/metrics_b0_b1.csv")
    comparison_json_path: Path = Path("reports/comparison_b0_b1.json")


class OutOfScopeAlert(BaseModel):
    """Alert observed during a case that did not count as a valid target detection."""

    run_id: str = Field(..., min_length=1)
    case_id: str = Field(..., min_length=1)
    family: FamilyType
    expected_alert: bool
    source_record_id: str
    source_type: SourceType
    rule_id: str
    reason: OutOfScopeReason


class MetricSlice(BaseModel):
    """Aggregated detection metrics and processing latency for ALL or one scenario family."""

    scope: MetricScope
    total_cases: int = Field(default=0, ge=0)
    positive_cases: int = Field(default=0, ge=0)
    negative_cases: int = Field(default=0, ge=0)
    tp: int = Field(default=0, ge=0)
    fn_total: int = Field(default=0, ge=0)
    fn_clean: int = Field(default=0, ge=0)
    pos_tool_fail: int = Field(default=0, ge=0)
    fp: int = Field(default=0, ge=0)
    tn_raw: int = Field(default=0, ge=0)
    tn_verified: int = Field(default=0, ge=0)
    neg_tool_fail: int = Field(default=0, ge=0)
    tool_fail_total: int = Field(default=0, ge=0)
    clean_positive_denominator: int = Field(default=0, ge=0)
    clean_negative_denominator: int = Field(default=0, ge=0)
    precision: float | None = None
    recall_e2e: float | None = None
    recall_clean: float | None = None
    f1_e2e: float | None = None
    fpr: float | None = None
    negative_pass_rate_e2e: float | None = None
    latency_sample_count: int = Field(default=0, ge=0)
    mean_processing_ms: float | None = None
    p95_processing_ms: float | None = None
    max_processing_ms: float | None = None


class OracleReport(BaseModel):
    """Complete audit and metrics report for one evaluated run (oracle_report.json)."""

    run_id: str = Field(..., min_length=1)
    config_profile: ConfigProfile
    generated_at: datetime
    split_filter: SplitType | None = None
    negative_rule_scope: NegativeRuleScope
    cases_csv_path: str = Field(..., min_length=1)
    evaluations: list[CaseEvaluation] = Field(default_factory=list)
    metrics_overall: MetricSlice
    metrics_by_family: dict[FamilyType, MetricSlice]
    out_of_scope_alerts: list[OutOfScopeAlert] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class FamilyComparisonDelta(BaseModel):
    """Side-by-side B0 vs B1 metrics and B1 - B0 deltas for one scope."""

    scope: MetricScope
    b0: MetricSlice
    b1: MetricSlice
    delta_tp: int
    delta_fp: int
    delta_fn_total: int
    delta_tn_verified: int
    delta_precision: float | None = None
    delta_recall_e2e: float | None = None
    delta_f1_e2e: float | None = None
    delta_fpr: float | None = None
    delta_mean_processing_ms: float | None = None
    delta_p95_processing_ms: float | None = None


class B0B1ComparisonReport(BaseModel):
    """Structured B0 vs B1 experimental comparison report (comparison_b0_b1.json)."""

    generated_at: datetime
    b0_run_id: str = Field(..., min_length=1)
    b1_run_id: str = Field(..., min_length=1)
    case_count: int = Field(..., ge=0)
    overall: FamilyComparisonDelta
    by_family: dict[FamilyType, FamilyComparisonDelta]
    improved_fn_to_tp: list[str] = Field(default_factory=list)
    improved_fp_to_tn: list[str] = Field(default_factory=list)
    regressed_tp_to_fn: list[str] = Field(default_factory=list)
    regressed_tn_to_fp: list[str] = Field(default_factory=list)
    persistent_fn: list[str] = Field(default_factory=list)
    persistent_fp: list[str] = Field(default_factory=list)
