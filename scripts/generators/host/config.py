"""Pydantic v2 models and shared helpers for Member L host lab generators (H1, H2)."""

from __future__ import annotations

import hashlib
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, model_validator

from scripts.schemas import IngestWindow, SplitType

HostFamilyType = Literal["H1", "H2"]
ProfileSlug = Literal["b0", "b1"]
ResetMethodType = Literal["restart_wazuh_manager", "cooldown", "none"]


class HostPaths(BaseModel):
    """Canonical VM1 paths used across FIM, SSH, and Wazuh batch ingestion."""

    fim_monitored_dir: str = Field(..., min_length=1)
    fim_outside_dir: str = Field(..., min_length=1)
    ssh_auth_log: str = Field(..., min_length=1)
    suricata_batch_ingest_log: str = Field(..., min_length=1)
    wazuh_alerts_json: str = Field(..., min_length=1)


class ManifestStrategy(BaseModel):
    """Profile-separated manifest and evidence path naming convention."""

    evidence_dir: str = Field(..., min_length=1)
    evidence_path_template: str = Field(..., min_length=1)
    profile_manifests: dict[str, str]
    pipeline_invocation: str = Field(..., min_length=1)


class RuleContracts(BaseModel):
    """Locked Wazuh rule ID contracts shared with K (pipeline) and H (AI runbook)."""

    control_rule_id: str = Field(..., min_length=1)
    control_log_tag: str = Field(..., min_length=1)
    control_log_token: str = Field(..., min_length=1)
    expected_rule_ids_by_family: dict[HostFamilyType, list[str]]


class SshFallbackCooldown(BaseModel):
    """Profile-specific fallback cooldown durations (seconds) when not restarting manager."""

    b0: int = Field(..., ge=120)
    b1: int = Field(..., ge=60)


class SshPolicy(BaseModel):
    """SSH failure burst thresholds, target endpoint, and state-reset configuration."""

    target_host: str = Field(..., min_length=1)
    target_port: int = Field(default=22, ge=1, le=65535)
    burst_threshold_attempts: int = Field(..., ge=2)
    correlation_timeframe_sec: int = Field(..., ge=1)
    reset_method: ResetMethodType
    fallback_cooldown_sec: SshFallbackCooldown
    lab_accounts: dict[str, str]


class FimBaselineFile(BaseModel):
    """Single deterministic baseline file seeded inside the monitored FIM directory."""

    path: str = Field(..., min_length=1)
    mode: str = Field(..., pattern=r"^0[0-7]{3}$")
    initial_content: str


class SshClusterSpec(BaseModel):
    """Single attempt cluster inside a split-burst SSH boundary test case."""

    attempts: int = Field(..., ge=1)
    interval_sec: float = Field(default=0.0, ge=0.0)


class HostCaseSpec(BaseModel):
    """Single H1 or H2 scenario entry loaded from configs/wazuh/host_scenarios.yaml."""

    case_id: str = Field(..., min_length=3)
    family: HostFamilyType
    split: SplitType
    expected_alert: bool
    evidence_filename: str = Field(..., min_length=1)
    source_origin: str = Field(..., min_length=1)
    expected_rule_ids: list[str] = Field(default_factory=list)
    action: dict[str, Any]
    notes: str | None = None

    @model_validator(mode="after")
    def validate_rule_consistency(self) -> HostCaseSpec:
        if self.expected_alert and not self.expected_rule_ids:
            raise ValueError(f"{self.case_id}: positive case requires expected_rule_ids")
        if not self.expected_alert and self.expected_rule_ids:
            raise ValueError(f"{self.case_id}: negative case must have empty expected_rule_ids")
        if "type" not in self.action or not str(self.action["type"]).strip():
            raise ValueError(f"{self.case_id}: action must define non-empty 'type'")
        return self


class HostScenarioCatalog(BaseModel):
    """Top-level host scenario specification loaded from host_scenarios.yaml."""

    schema_version: str = Field(..., min_length=1)
    wazuh_version: str = Field(..., min_length=1)
    vm_host: str = Field(..., min_length=1)
    paths: HostPaths
    manifest_strategy: ManifestStrategy
    rule_contracts: RuleContracts
    ssh_policy: SshPolicy
    fim_baseline_files: list[FimBaselineFile]
    cases: list[HostCaseSpec]

    @model_validator(mode="after")
    def validate_unique_cases(self) -> HostScenarioCatalog:
        seen: set[str] = set()
        for case in self.cases:
            if case.case_id in seen:
                raise ValueError(f"Duplicate case_id in host_scenarios.yaml: {case.case_id}")
            seen.add(case.case_id)
        return self

    def resolve_evidence_path(self, profile: ProfileSlug, evidence_filename: str) -> str:
        """Resolve profile-prefixed repo-relative evidence path."""
        return self.manifest_strategy.evidence_path_template.format(
            profile=profile.lower(),
            evidence_filename=evidence_filename,
        )

    def filter_cases(
        self,
        *,
        family: HostFamilyType | None = None,
        split: SplitType | None = None,
        case_ids: list[str] | None = None,
    ) -> list[HostCaseSpec]:
        """Return matching cases preserving catalog order."""
        selected_ids = set(case_ids) if case_ids else None
        matched: list[HostCaseSpec] = []
        for case in self.cases:
            if family is not None and case.family != family:
                continue
            if split is not None and case.split != split:
                continue
            if selected_ids is not None and case.case_id not in selected_ids:
                continue
            matched.append(case)

        if selected_ids is not None:
            found_ids = {c.case_id for c in matched}
            missing = sorted(selected_ids - found_ids)
            if missing:
                raise ValueError(f"Unknown case_id(s) for filter: {', '.join(missing)}")
        return matched


class FileSnapshot(BaseModel):
    """Filesystem metadata and SHA-256 snapshot for FIM evidence records."""

    path: str = Field(..., min_length=1)
    exists: bool
    is_dir: bool = False
    mode: str | None = None
    size: int | None = None
    sha256: str | None = None


class HostCaseExecutionRecord(BaseModel):
    """Execution metadata persisted per case to build profile-specific manifest JSON."""

    case_id: str = Field(..., min_length=3)
    family: HostFamilyType
    split: SplitType
    profile: ProfileSlug
    expected_alert: bool
    evidence_path: str = Field(..., min_length=1)
    sha256: str | None = None
    source_origin: str = Field(..., min_length=1)
    ingest_window: IngestWindow
    expected_rule_ids: list[str] = Field(default_factory=list)
    notes: str | None = None
    dry_run: bool = False
    executed_at: datetime
    details: dict[str, Any] = Field(default_factory=dict)


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(UTC)


def format_utc_iso(dt: datetime) -> str:
    """Format a datetime as UTC ISO-8601 string with trailing Z."""
    normalized = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return normalized.strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_profile(raw_profile: str) -> ProfileSlug:
    """Normalize profile argument ('B0'/'b0'/'B1'/'b1') into lowercase ProfileSlug."""
    lowered = raw_profile.strip().lower()
    if lowered not in ("b0", "b1"):
        raise ValueError(f"Invalid profile '{raw_profile}'; expected 'b0' or 'b1'")
    return lowered  # type: ignore[return-value]


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a regular file."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def capture_file_snapshot(target: Path, *, logical_path: str | None = None) -> FileSnapshot:
    """Capture existence, permissions (octal), size, and SHA-256 for a path."""
    label_path = logical_path if logical_path is not None else target.as_posix()
    if not target.exists():
        return FileSnapshot(path=label_path, exists=False)

    st = target.stat()
    octal_mode = f"0{stat.S_IMODE(st.st_mode):03o}"
    if target.is_dir():
        return FileSnapshot(
            path=label_path,
            exists=True,
            is_dir=True,
            mode=octal_mode,
            size=st.st_size,
            sha256=None,
        )

    return FileSnapshot(
        path=label_path,
        exists=True,
        is_dir=False,
        mode=octal_mode,
        size=st.st_size,
        sha256=compute_file_sha256(target),
    )


def remap_host_path(
    canonical_path: str,
    *,
    fim_dir: Path,
    outside_dir: Path,
    canonical_fim_dir: str = "/opt/lab_fim",
    canonical_outside_dir: str = "/opt/lab_outside",
) -> Path:
    """Map canonical VM1 FIM/outside paths onto configurable local directories."""
    norm_fim = canonical_fim_dir.rstrip("/")
    norm_outside = canonical_outside_dir.rstrip("/")

    if canonical_path == norm_fim:
        return fim_dir
    if canonical_path.startswith(norm_fim + "/"):
        rel = canonical_path[len(norm_fim) + 1 :]
        return fim_dir / rel

    if canonical_path == norm_outside:
        return outside_dir
    if canonical_path.startswith(norm_outside + "/"):
        rel = canonical_path[len(norm_outside) + 1 :]
        return outside_dir / rel

    return Path(canonical_path)


def load_host_scenarios(
    scenarios_path: Path = Path("configs/wazuh/host_scenarios.yaml"),
) -> HostScenarioCatalog:
    """Load and validate configs/wazuh/host_scenarios.yaml."""
    if not scenarios_path.is_file():
        raise FileNotFoundError(f"Host scenarios file not found: {scenarios_path}")
    raw = yaml.safe_load(scenarios_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(f"Invalid YAML root in {scenarios_path}; expected mapping")
    return HostScenarioCatalog.model_validate(raw)


def append_execution_record(run_log_path: Path, record: HostCaseExecutionRecord) -> None:
    """Append a single HostCaseExecutionRecord JSON line to run_log_path."""
    run_log_path.parent.mkdir(parents=True, exist_ok=True)
    with run_log_path.open("a", encoding="utf-8") as handle:
        handle.write(record.model_dump_json() + "\n")
