"""Shared Pydantic v2 models for AI triage, verification, and reporting."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from scripts.schemas import CollectorMode, SourceType

FORBIDDEN_LABEL_KEYS: frozenset[str] = frozenset(
    {
        "expected_alert",
        "ground_truth",
        "label",
        "is_positive",
        "expected_result",
    }
)

# Strict allowlist of telemetry fields permitted inside untrusted LLM INPUT_LOG_DATA.
# Excludes case_id/profile_id (may encode POS/NEG), run_id (b0/b1), and family.
PROMPT_EVENT_FIELDS: tuple[str, ...] = (
    "source_record_id",
    "source_type",
    "rule_id",
    "event_time",
    "ingest_time",
    "src_ip",
    "evidence",
    "collector_mode",
)


def strip_forbidden_labels(obj: Any) -> Any:
    """Recursively remove ground-truth label keys before building prompts."""
    if isinstance(obj, dict):
        return {k: strip_forbidden_labels(v) for k, v in obj.items() if k not in FORBIDDEN_LABEL_KEYS}
    if isinstance(obj, list):
        return [strip_forbidden_labels(item) for item in obj]
    return obj


class AlertEvent(BaseModel):
    """Normalized alert record aligned with scripts.schemas.NormalizedEvent."""

    model_config = ConfigDict(extra="ignore")

    run_id: str = ""
    case_id: str = ""
    family: str = ""
    source_record_id: str = ""
    source_type: SourceType | None = None
    rule_id: str = ""
    event_time: str = ""
    ingest_time: str = ""
    src_ip: str | None = None
    evidence: str = ""
    collector_mode: CollectorMode | None = None

    def to_prompt_dict(self) -> dict[str, Any]:
        """Return only allowlisted telemetry fields safe to expose to the LLM."""
        data: dict[str, Any] = self.model_dump(mode="json")
        return {
            key: data[key]
            for key in PROMPT_EVENT_FIELDS
            if key in data and data[key] not in ("", None)
        }


class RunbookEntry(BaseModel):
    """Single scenario remediation guide loaded from ai/runbook.yaml."""

    family: str = ""
    title: str = ""
    rule_ids: list[str] = Field(default_factory=list)
    technical_meaning: str = ""
    verification_checks: list[str] = Field(default_factory=list)
    manual_remediation: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)

    def to_yaml_dict(self) -> dict[str, Any]:
        return {self.family: self.model_dump(exclude={"family"}, mode="json")}


class IncidentProfile(BaseModel):
    """Condensed single-case input packet fed to the AI assistant."""

    profile_id: str = ""
    case_id: str = "unknown"
    family: str = ""
    collector_mode: CollectorMode | None = None
    allowed_evidence_ids: list[str] = Field(default_factory=list)
    events: list[AlertEvent] = Field(default_factory=list)
    missing_evidence: bool = False

    @model_validator(mode="after")
    def _populate_defaults(self) -> IncidentProfile:
        if not self.profile_id:
            self.profile_id = self.case_id or "unknown"
        if self.case_id == "unknown" and self.profile_id:
            self.case_id = self.profile_id
        if not self.allowed_evidence_ids and self.events:
            self.allowed_evidence_ids = list(
                dict.fromkeys(ev.source_record_id for ev in self.events if ev.source_record_id)
            )
        return self

    def to_prompt_dict(self) -> dict[str, Any]:
        """Serialize sanitized event telemetry only (no IDs/labels/run metadata)."""
        payload: dict[str, Any] = {"events": [ev.to_prompt_dict() for ev in self.events]}
        if self.missing_evidence:
            payload["missing_evidence"] = True
        return payload

    def evidence_texts(self) -> list[str]:
        """Return raw event evidence strings used for strict verbatim quote verification."""
        return [ev.evidence for ev in self.events if ev.evidence]


class TriageResponse(BaseModel):
    """Strict 6-field JSON response expected from the Cloud LLM."""

    model_config = ConfigDict(extra="forbid")

    summary_vi: str = Field(min_length=1)
    evidence_ids: list[str]
    evidence_quotes: list[str]
    verification_steps: list[str]
    suggested_fix: list[str]
    unknowns: list[str]


class LLMResult(BaseModel):
    """Raw completion text and token counts returned by an LLM provider."""

    raw_text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0


class VerificationResult(BaseModel):
    """Structured audit outcome for a single AI triage response."""

    profile_id: str
    passed: bool
    schema_valid: bool
    ids_valid: bool
    quotes_valid: bool
    parsed_response: TriageResponse | None = None
    invalid_ids: list[str] = Field(default_factory=list)
    unmatched_quotes: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class VerificationSummary(BaseModel):
    """Aggregate pass/error rates across a batch of verified AI responses."""

    total: int
    passed: int
    pass_rate: float
    schema_error_rate: float
    invalid_id_rate: float
    fabricated_quote_rate: float


class TriageOutputRecord(BaseModel):
    """Single source of truth for one AI triage run (output, tokens, latency, audit)."""

    profile_id: str
    case_id: str
    family: str
    runbook_key: str
    run_index: int
    provider: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: int = 0
    api_error: str | None = None
    allowed_evidence_ids: list[str] = Field(default_factory=list)
    evidence_texts: list[str] = Field(default_factory=list)
    input_text: str = ""
    raw_response: str = ""
    response: TriageResponse | None = None
    verification: VerificationResult
    created_at_utc: str = ""
