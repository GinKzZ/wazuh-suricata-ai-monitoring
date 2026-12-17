"""Evidence SHA-256 verification and offset-based JSONL slicing for Wazuh & Suricata."""

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from scripts.collector.models import (
    CollectedRawRecord,
    ConfigProfile,
    IngestLogEntry,
    LogChannel,
    WindowTimeSource,
)
from scripts.schemas import CollectorMode, ManifestCase, SourceType
from scripts.validate_manifest import compute_sha256

_TZ_OFFSET_NO_COLON_RE = re.compile(r"([+-]\d{2})(\d{2})$")


@dataclass(slots=True)
class EvidenceCheckResult:
    """Result of verifying a case's raw evidence file against its manifest SHA-256."""

    verified: bool
    actual_sha256: str | None = None
    error_code: str | None = None
    error_message: str | None = None


@dataclass(slots=True)
class ChannelSliceResult:
    """Result of scanning a single log channel from a starting byte/line offset."""

    records: list[CollectedRawRecord] = field(default_factory=list)
    audit_entries: list[IngestLogEntry] = field(default_factory=list)
    new_byte_offset: int = 0
    new_line_offset: int = 0
    lines_scanned: int = 0
    out_of_window_skipped: int = 0
    malformed_lines: int = 0
    control_marker_id: str | None = None
    tool_fail: bool = False
    failure_reasons: list[str] = field(default_factory=list)


def _to_utc(dt: datetime) -> datetime:
    """Normalize any datetime to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def parse_log_timestamp(raw_ts: str) -> datetime:
    """Parse ISO-8601 timestamps from Suricata EVE or Wazuh alerts into UTC."""
    text = raw_ts.strip()
    if not text:
        raise ValueError("Empty timestamp string")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    else:
        text = _TZ_OFFSET_NO_COLON_RE.sub(r"\1:\2", text)
    parsed = datetime.fromisoformat(text)
    return _to_utc(parsed)


def verify_case_evidence(case: ManifestCase, repo_root: Path) -> EvidenceCheckResult:
    """Verify that case.evidence_path exists inside repo_root and matches SHA-256."""
    resolved_root = repo_root.resolve()
    target = (resolved_root / case.evidence_path).resolve()

    if not target.is_relative_to(resolved_root):
        return EvidenceCheckResult(
            verified=False,
            error_code="EVIDENCE_PATH_OUTSIDE_REPO",
            error_message=(
                f"{case.case_id}: evidence_path escapes repo root: {case.evidence_path}"
            ),
        )

    if not target.is_file():
        return EvidenceCheckResult(
            verified=False,
            error_code="EVIDENCE_MISSING",
            error_message=f"{case.case_id}: evidence file not found at {case.evidence_path}",
        )

    actual_hash = compute_sha256(target)
    if actual_hash.lower() != case.sha256.lower():
        return EvidenceCheckResult(
            verified=False,
            actual_sha256=actual_hash,
            error_code="SHA256_MISMATCH",
            error_message=(
                f"{case.case_id}: SHA-256 mismatch for {case.evidence_path} "
                f"(expected={case.sha256}, actual={actual_hash})"
            ),
        )

    return EvidenceCheckResult(verified=True, actual_sha256=actual_hash)


def extract_timestamps(
    channel: LogChannel,
    payload: dict[str, Any],
) -> tuple[datetime, datetime | None]:
    """Extract (event_time, alert_time) in UTC from a Suricata EVE or Wazuh alert."""
    top_ts = payload.get("timestamp")
    if not isinstance(top_ts, str):
        raise TypeError("Missing or non-string top-level 'timestamp' field")

    if channel == "suricata_eve":
        return parse_log_timestamp(top_ts), None

    alert_time = parse_log_timestamp(top_ts)
    nested_data = payload.get("data")
    if isinstance(nested_data, dict):
        nested_ts = nested_data.get("timestamp")
        if isinstance(nested_ts, str) and nested_ts.strip():
            return parse_log_timestamp(nested_ts), alert_time

    return alert_time, alert_time


def extract_rule_id(channel: LogChannel, payload: dict[str, Any]) -> str | None:
    """Extract rule/signature identifier from a raw Wazuh or Suricata JSON payload."""
    if channel == "wazuh_alerts":
        rule_obj = payload.get("rule")
        if isinstance(rule_obj, dict) and rule_obj.get("id") is not None:
            return str(rule_obj["id"])
        return None

    alert_obj = payload.get("alert")
    if isinstance(alert_obj, dict) and alert_obj.get("signature_id") is not None:
        return str(alert_obj["signature_id"])
    return None


def infer_source_type_and_id(
    channel: LogChannel,
    payload: dict[str, Any],
    line_no: int,
    byte_offset: int,
) -> tuple[SourceType, str]:
    """Infer SourceType hint and stable source_record_id from a raw log record."""
    if channel == "suricata_eve":
        flow_id = payload.get("flow_id")
        record_id = (
            f"eve-{flow_id}-{byte_offset}"
            if flow_id is not None
            else f"eve-{line_no}-{byte_offset}"
        )
        return "suricata_eve", record_id

    raw_id = payload.get("id")
    if raw_id is not None and str(raw_id).strip():
        record_id = f"wazuh-{raw_id}"
    else:
        record_id = f"wazuh-{line_no}-{byte_offset}"

    rule_obj = payload.get("rule")
    groups: set[str] = set()
    if isinstance(rule_obj, dict) and isinstance(rule_obj.get("groups"), list):
        groups = {str(g).lower() for g in rule_obj["groups"]}

    decoder_obj = payload.get("decoder")
    decoder_name = (
        str(decoder_obj.get("name", "")).lower() if isinstance(decoder_obj, dict) else ""
    )

    if "syscheck" in payload or "syscheck" in groups:
        return "wazuh_fim", record_id
    if "suricata" in groups or (
        decoder_name == "json"
        and isinstance(payload.get("data"), dict)
        and "event_type" in payload["data"]
    ):
        return "suricata_eve", record_id
    if "sshd" in groups or "authentication_failed" in groups or decoder_name == "sshd":
        return "ssh_auth", record_id
    return "wazuh_alert", record_id


def _window_match_status(
    event_time: datetime,
    alert_time: datetime | None,
    window_start: datetime,
    window_end: datetime,
    window_time_source: WindowTimeSource,
) -> str:
    """Return 'in_window', 'before', or 'after' according to window_time_source."""
    if window_time_source == "event_time":
        candidates = [event_time]
    elif window_time_source == "alert_time":
        candidates = [alert_time if alert_time is not None else event_time]
    else:
        candidates = [event_time]
        if alert_time is not None and alert_time != event_time:
            candidates.append(alert_time)

    if any(window_start <= ts <= window_end for ts in candidates):
        return "in_window"
    if all(ts > window_end for ts in candidates):
        return "after"
    return "before"


def _format_source_file(file_path: Path, repo_root: Path) -> str:
    """Return repo-relative POSIX path if possible, else POSIX path string."""
    resolved_root = repo_root.resolve()
    resolved_file = file_path.resolve()
    if resolved_file.is_relative_to(resolved_root):
        return resolved_file.relative_to(resolved_root).as_posix()
    return file_path.as_posix()


def read_channel_slice(
    *,
    file_path: Path,
    repo_root: Path,
    channel: LogChannel,
    run_id: str,
    config_profile: ConfigProfile,
    collector_mode: CollectorMode,
    case: ManifestCase,
    ingest_time: datetime,
    start_byte_offset: int,
    start_line_offset: int,
    window_time_source: WindowTimeSource,
    stop_at_window_end: bool,
    control_rule_ids: set[str],
) -> ChannelSliceResult:
    """Read JSONL lines from start_byte_offset, filtering by ingest_window and control rules."""
    result = ChannelSliceResult(
        new_byte_offset=start_byte_offset,
        new_line_offset=start_line_offset,
    )
    source_file_str = _format_source_file(file_path, repo_root)
    win_start = _to_utc(case.ingest_window.start)
    win_end = _to_utc(case.ingest_window.end)

    current_byte = start_byte_offset
    current_line = start_line_offset

    with file_path.open("rb") as handle:
        handle.seek(start_byte_offset)

        while True:
            line_start_offset = current_byte
            raw_bytes = handle.readline()
            if not raw_bytes:
                break

            next_byte = line_start_offset + len(raw_bytes)
            next_line = current_line + 1

            if not raw_bytes.strip():
                current_byte = next_byte
                current_line = next_line
                result.new_byte_offset = current_byte
                result.new_line_offset = current_line
                continue

            result.lines_scanned += 1
            has_newline = raw_bytes.endswith(b"\n")

            try:
                decoded = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                result.malformed_lines += 1
                result.tool_fail = True
                reason = f"MALFORMED_UTF8 at {source_file_str}:{next_line}"
                result.failure_reasons.append(reason)
                result.audit_entries.append(
                    IngestLogEntry(
                        timestamp=datetime.now(UTC),
                        run_id=run_id,
                        case_id=case.case_id,
                        severity="ERROR",
                        event_code="MALFORMED_UTF8",
                        message=f"UTF-8 decode error in {source_file_str} line {next_line}: {exc}",
                        details={
                            "source_file": source_file_str,
                            "line_number": next_line,
                            "byte_offset": line_start_offset,
                        },
                    )
                )
                current_byte = next_byte
                current_line = next_line
                result.new_byte_offset = current_byte
                result.new_line_offset = current_line
                continue

            raw_line = decoded.rstrip("\r\n")

            try:
                payload = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                event_code = "TRUNCATED_LINE" if not has_newline else "MALFORMED_JSON"
                result.malformed_lines += 1
                result.tool_fail = True
                reason = f"{event_code} at {source_file_str}:{next_line}"
                result.failure_reasons.append(reason)
                result.audit_entries.append(
                    IngestLogEntry(
                        timestamp=datetime.now(UTC),
                        run_id=run_id,
                        case_id=case.case_id,
                        severity="ERROR",
                        event_code=event_code,
                        message=f"{event_code} in {source_file_str} line {next_line}: {exc}",
                        details={
                            "source_file": source_file_str,
                            "line_number": next_line,
                            "byte_offset": line_start_offset,
                            "snippet": raw_line[:200],
                        },
                    )
                )
                current_byte = next_byte
                current_line = next_line
                result.new_byte_offset = current_byte
                result.new_line_offset = current_line
                continue

            if not isinstance(payload, dict):
                result.malformed_lines += 1
                result.tool_fail = True
                reason = f"MALFORMED_JSON_OBJECT at {source_file_str}:{next_line}"
                result.failure_reasons.append(reason)
                result.audit_entries.append(
                    IngestLogEntry(
                        timestamp=datetime.now(UTC),
                        run_id=run_id,
                        case_id=case.case_id,
                        severity="ERROR",
                        event_code="MALFORMED_JSON_OBJECT",
                        message=(
                            f"Expected JSON object in {source_file_str} line {next_line}, "
                            f"got {type(payload).__name__}"
                        ),
                        details={
                            "source_file": source_file_str,
                            "line_number": next_line,
                            "byte_offset": line_start_offset,
                        },
                    )
                )
                current_byte = next_byte
                current_line = next_line
                result.new_byte_offset = current_byte
                result.new_line_offset = current_line
                continue

            try:
                event_time, alert_time = extract_timestamps(channel, payload)
            except (ValueError, TypeError) as exc:
                result.malformed_lines += 1
                result.tool_fail = True
                reason = f"INVALID_TIMESTAMP at {source_file_str}:{next_line}"
                result.failure_reasons.append(reason)
                result.audit_entries.append(
                    IngestLogEntry(
                        timestamp=datetime.now(UTC),
                        run_id=run_id,
                        case_id=case.case_id,
                        severity="ERROR",
                        event_code="INVALID_TIMESTAMP",
                        message=f"Invalid timestamp in {source_file_str} line {next_line}: {exc}",
                        details={
                            "source_file": source_file_str,
                            "line_number": next_line,
                            "byte_offset": line_start_offset,
                        },
                    )
                )
                current_byte = next_byte
                current_line = next_line
                result.new_byte_offset = current_byte
                result.new_line_offset = current_line
                continue

            source_type_hint, source_record_id = infer_source_type_and_id(
                channel=channel,
                payload=payload,
                line_no=next_line,
                byte_offset=line_start_offset,
            )

            rule_id = extract_rule_id(channel, payload)
            if rule_id is not None and rule_id in control_rule_ids:
                result.control_marker_id = source_record_id
                result.audit_entries.append(
                    IngestLogEntry(
                        timestamp=datetime.now(UTC),
                        run_id=run_id,
                        case_id=case.case_id,
                        severity="INFO",
                        event_code="CORRELATION_CONTROL_MARKER",
                        message=(
                            f"Filtered correlation control marker rule_id={rule_id} "
                            f"({source_record_id}) from collected records"
                        ),
                        details={
                            "source_file": source_file_str,
                            "line_number": next_line,
                            "byte_offset": line_start_offset,
                            "rule_id": rule_id,
                            "control_marker_id": source_record_id,
                        },
                    )
                )
                current_byte = next_byte
                current_line = next_line
                result.new_byte_offset = current_byte
                result.new_line_offset = current_line
                continue

            status = _window_match_status(
                event_time=event_time,
                alert_time=alert_time,
                window_start=win_start,
                window_end=win_end,
                window_time_source=window_time_source,
            )

            if status == "after" and stop_at_window_end:
                # Preserve cursor at line_start_offset for the next sequential case.
                result.new_byte_offset = line_start_offset
                result.new_line_offset = current_line
                break

            current_byte = next_byte
            current_line = next_line
            result.new_byte_offset = current_byte
            result.new_line_offset = current_line

            if status != "in_window":
                result.out_of_window_skipped += 1
                continue

            record = CollectedRawRecord(
                run_id=run_id,
                config_profile=config_profile,
                case_id=case.case_id,
                collector_mode=collector_mode,
                log_channel=channel,
                source_type_hint=source_type_hint,
                source_file=source_file_str,
                byte_offset=line_start_offset,
                line_number=next_line,
                source_record_id=source_record_id,
                event_time=event_time,
                alert_time=alert_time,
                ingest_time=ingest_time,
                raw_json=payload,
                raw_line=raw_line,
            )
            result.records.append(record)

    return result
