"""Pydantic v2 models for Stage 3 log normalizer configuration and audit reports."""

from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

DedupMode = Literal["cross_and_burst", "cross_source", "exact_only", "off"]
IssueSeverity = Literal["WARNING", "ERROR"]


class NormalizerConfig(BaseModel):
    """Configuration parameters for a Stage 3 normalization run."""

    run_id: str = Field(..., min_length=1)
    interim_root: Path = Path("data/interim")
    output_path: Path = Path("data/processed/events.jsonl")
    dedup_mode: DedupMode = "cross_and_burst"
    cross_source_tolerance_sec: float = Field(default=2.0, ge=0.0)
    intra_case_window_sec: float = Field(default=5.0, ge=0.0)
    max_evidence_chars: int = Field(default=500, ge=32)
    append_output: bool = False


class NormalizationIssue(BaseModel):
    """Structured error or warning recorded during normalization."""

    timestamp: datetime
    run_id: str = Field(..., min_length=1)
    case_id: str | None = None
    source_record_id: str | None = None
    line_number: int | None = None
    severity: IssueSeverity = "ERROR"
    error_code: str = Field(..., min_length=1)
    message: str = Field(..., min_length=1)
    details: dict[str, Any] = Field(default_factory=dict)


class MergedDuplicatePair(BaseModel):
    """Audit link recording which duplicate record was merged into a kept event."""

    run_id: str = Field(..., min_length=1)
    case_id: str = Field(..., min_length=1)
    kept_source_record_id: str = Field(..., min_length=1)
    dropped_source_record_id: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1)


class CaseNormalizationStats(BaseModel):
    """Per-case normalization counters cross-referenced with Stage 2 summaries."""

    case_id: str = Field(..., min_length=1)
    collector_status: str | None = None
    is_zero_alert_control: bool = False
    tool_fail: bool = False
    raw_records: int = Field(default=0, ge=0)
    non_alert_skipped: int = Field(default=0, ge=0)
    error_records: int = Field(default=0, ge=0)
    events_written: int = Field(default=0, ge=0)
    duplicates_removed: int = Field(default=0, ge=0)


class NormalizationReport(BaseModel):
    """Run-level normalization accounting report written to normalization_report.json."""

    run_id: str = Field(..., min_length=1)
    generated_at: datetime
    dedup_mode: DedupMode
    output_path: str = Field(..., min_length=1)
    total_raw_records: int = Field(default=0, ge=0)
    valid_alerts_mapped: int = Field(default=0, ge=0)
    non_alert_eve_skipped: int = Field(default=0, ge=0)
    error_records: int = Field(default=0, ge=0)
    events_written: int = Field(default=0, ge=0)
    duplicates_removed: int = Field(default=0, ge=0)
    merged_pairs: list[MergedDuplicatePair] = Field(default_factory=list)
    per_case: dict[str, CaseNormalizationStats] = Field(default_factory=dict)
