"""Pydantic v2 models for Stage 2 log collector interim artifacts and offset state."""

from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from scripts.schemas import (
    CollectorMode,
    FamilyType,
    IngestWindow,
    SourceType,
    SplitType,
)

ConfigProfile = Literal["B0", "B1"]
LogChannel = Literal["wazuh_alerts", "suricata_eve"]
WindowTimeSource = Literal["auto", "event_time", "alert_time"]
CaseCollectionStatus = Literal["COLLECTED", "ZERO_ALERT_CONTROL", "TOOL_FAIL"]
IngestSeverity = Literal["INFO", "WARNING", "ERROR"]


class FileCursor(BaseModel):
    """Byte and line offset checkpoint for a single log file."""

    source_file: str = Field(..., min_length=1)
    inode: int | None = None
    byte_offset: int = Field(default=0, ge=0)
    line_offset: int = Field(default=0, ge=0)
    updated_at: datetime


class OffsetState(BaseModel):
    """Persisted offset state across sequential case ingestions within a run."""

    run_id: str = Field(..., min_length=1)
    cursors: dict[str, FileCursor] = Field(default_factory=dict)


class CollectedRawRecord(BaseModel):
    """Single raw alert/EVE JSONL record sliced for a specific case (label-free)."""

    run_id: str = Field(..., min_length=1)
    config_profile: ConfigProfile
    case_id: str = Field(..., min_length=3)
    collector_mode: CollectorMode
    log_channel: LogChannel
    source_type_hint: SourceType
    source_file: str = Field(..., min_length=1)
    byte_offset: int = Field(..., ge=0)
    line_number: int = Field(..., ge=1)
    source_record_id: str = Field(..., min_length=1)
    event_time: datetime
    alert_time: datetime | None = None
    ingest_time: datetime
    raw_json: dict[str, Any]
    raw_line: str = Field(..., min_length=2)


class CaseCollectionSummary(BaseModel):
    """Per-case collection summary & control record (always 1 row per executed case)."""

    run_id: str = Field(..., min_length=1)
    config_profile: ConfigProfile
    case_id: str = Field(..., min_length=3)
    family: FamilyType
    split: SplitType
    collector_mode: CollectorMode
    status: CaseCollectionStatus
    is_zero_alert_control: bool = False
    evidence_path: str = Field(..., min_length=1)
    expected_sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$")
    actual_sha256: str | None = None
    sha256_verified: bool = False
    ingest_window: IngestWindow
    ingest_time: datetime
    offsets_before: dict[str, int] = Field(default_factory=dict)
    offsets_after: dict[str, int] = Field(default_factory=dict)
    lines_scanned: int = Field(default=0, ge=0)
    records_in_window: int = Field(default=0, ge=0)
    out_of_window_skipped: int = Field(default=0, ge=0)
    malformed_lines: int = Field(default=0, ge=0)
    correlation_reset_verified: bool = True
    control_marker_id: str | None = None
    tool_fail: bool = False
    failure_reasons: list[str] = Field(default_factory=list)
    processing_ms: float = Field(..., ge=0.0)

    @model_validator(mode="after")
    def validate_status_consistency(self) -> "CaseCollectionSummary":
        if self.tool_fail and self.status != "TOOL_FAIL":
            raise ValueError("tool_fail=True requires status='TOOL_FAIL'")
        if self.is_zero_alert_control and (
            self.tool_fail or self.records_in_window != 0 or self.status != "ZERO_ALERT_CONTROL"
        ):
            raise ValueError(
                "is_zero_alert_control=True requires status='ZERO_ALERT_CONTROL', "
                "tool_fail=False, and records_in_window=0"
            )
        return self


class IngestLogEntry(BaseModel):
    """Structured audit log entry written to ingest_audit.jsonl."""

    timestamp: datetime
    run_id: str = Field(..., min_length=1)
    case_id: str | None = None
    severity: IngestSeverity
    event_code: str = Field(..., min_length=1)
    message: str = Field(..., min_length=1)
    details: dict[str, Any] = Field(default_factory=dict)


class CollectorRunConfig(BaseModel):
    """Configuration parameters for a single collector invocation."""

    run_id: str = Field(..., min_length=1)
    config_profile: ConfigProfile
    collector_mode: CollectorMode
    manifest_path: Path
    repo_root: Path = Path(".")
    interim_root: Path = Path("data/interim")
    wazuh_alerts_path: Path | None = None
    suricata_eve_path: Path | None = None
    suricata_eve_dir: Path | None = None
    split_filter: SplitType | None = None
    case_ids: list[str] = Field(default_factory=list)
    window_time_source: WindowTimeSource = "auto"
    stop_at_window_end: bool = True
    reset_on_truncate: bool = False
    control_rule_ids: set[str] = Field(default_factory=set)

    @model_validator(mode="after")
    def validate_eve_sources(self) -> "CollectorRunConfig":
        if self.suricata_eve_path is not None and self.suricata_eve_dir is not None:
            raise ValueError(
                "Specify either suricata_eve_path or suricata_eve_dir, not both"
            )
        return self
