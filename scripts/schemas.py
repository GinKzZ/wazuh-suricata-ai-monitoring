"""Core Pydantic v2 schemas for the Wazuh-Suricata-AI monitoring pipeline."""

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

FamilyType = Literal["N1", "N2", "H1", "H2"]
SplitType = Literal["dev", "test"]
SourceType = Literal["suricata_eve", "wazuh_alert", "wazuh_fim", "ssh_auth"]
CollectorMode = Literal["live_agent", "batch"]
OutcomeType = Literal["TP", "FP", "FN", "TN"]


class IngestWindow(BaseModel):
    """Time window defining when a test case was executed and ingested."""

    start: datetime
    end: datetime

    @model_validator(mode="after")
    def validate_order(self) -> "IngestWindow":
        if self.end < self.start:
            raise ValueError("ingest_window.end must be greater than or equal to start")
        return self


class ManifestCase(BaseModel):
    """Single test case entry in manifest.json (1 of 48 total cases)."""

    case_id: str = Field(..., min_length=3, description="Unique case identifier, e.g., N1-POS-01")
    family: FamilyType = Field(..., description="Scenario family: N1, N2, H1, or H2")
    split: SplitType = Field(..., description="Dataset split: dev (16) or test (32)")
    expected_alert: bool = Field(..., description="Ground truth: True for positive, False for negative")
    evidence_path: str = Field(..., min_length=1, description="Relative path to raw PCAP/log file")
    sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$", description="SHA-256 hex digest of raw evidence")
    source_origin: str = Field(..., min_length=1, description="Generator source, e.g., vm2-http-lab")
    ingest_window: IngestWindow
    expected_rule_ids: list[str] = Field(
        default_factory=list,
        description="Valid rule IDs for positive cases (empty for negative cases)",
    )
    notes: Optional[str] = Field(default=None, description="Optional scenario description")

    @model_validator(mode="after")
    def validate_rules_consistency(self) -> "ManifestCase":
        if self.expected_alert and not self.expected_rule_ids:
            raise ValueError(f"{self.case_id}: positive case must specify at least one expected_rule_id")
        return self


class ManifestBundle(BaseModel):
    """Top-level manifest container tracking dataset version, tool versions, and cases."""

    manifest_version: str = Field(..., min_length=1)
    suricata_version: str = Field(..., min_length=1)
    wazuh_version: str = Field(..., min_length=1)
    cases: list[ManifestCase]

    @field_validator("cases")
    @classmethod
    def validate_unique_case_ids(cls, cases: list[ManifestCase]) -> list[ManifestCase]:
        seen: set[str] = set()
        for c in cases:
            if c.case_id in seen:
                raise ValueError(f"Duplicate case_id detected: {c.case_id}")
            seen.add(c.case_id)
        return cases


class NormalizedEvent(BaseModel):
    """Standardized alert/event record written to data/processed/events.jsonl."""

    run_id: str = Field(..., min_length=1)
    case_id: str = Field(..., min_length=1)
    source_record_id: str = Field(..., min_length=1, description="Original ID/offset from EVE or Wazuh alert")
    source_type: SourceType
    rule_id: str = Field(..., min_length=1)
    event_time: datetime
    ingest_time: datetime
    src_ip: Optional[str] = None
    evidence: str = Field(..., min_length=1, description="Raw snippet or payload excerpt for grounding")
    collector_mode: CollectorMode


class CaseEvaluation(BaseModel):
    """Case-level evaluation row written to data/processed/cases.csv for B0/B1 comparison."""

    run_id: str = Field(..., min_length=1)
    config_profile: Literal["B0", "B1"]
    case_id: str = Field(..., min_length=1)
    family: FamilyType
    split: SplitType
    expected_alert: bool
    detected: bool
    outcome: OutcomeType
    tool_fail: bool = False
    matched_event_ids: list[str] = Field(default_factory=list)
    processing_ms: float = Field(..., ge=0.0)
