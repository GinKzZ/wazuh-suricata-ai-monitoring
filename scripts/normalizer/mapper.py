"""Mapping rules from Stage 2 CollectedRawRecord to locked NormalizedEvent schema."""

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import ValidationError

from scripts.collector.models import CollectedRawRecord, LogChannel
from scripts.normalizer.models import NormalizationIssue
from scripts.schemas import NormalizedEvent, SourceType

WAZUH_SURICATA_WRAPPER_IDS: frozenset[str] = frozenset({"86600", "86601", "86602", "86603"})
NON_ALERT_EVE_TYPES: frozenset[str] = frozenset(
    {
        "anomaly",
        "dhcp",
        "dns",
        "fileinfo",
        "flow",
        "ftp",
        "http",
        "icmp",
        "netflow",
        "smb",
        "smtp",
        "ssh",
        "stats",
        "tcp",
        "tls",
        "udp",
    }
)
_IP_PLACEHOLDERS: frozenset[str] = frozenset(
    {"", "-", "none", "null", "unknown", "any", "n/a"}
)
_FORBIDDEN_LABEL_KEYS: tuple[str, ...] = ("expected_alert", "expected_rule_ids")
_SSH_FROM_IP_RE = re.compile(r"\bfrom\s+([0-9a-fA-F:.]+)\s+port\s+\d+")


@dataclass(slots=True)
class MappedCandidate:
    """NormalizedEvent paired with auxiliary metadata used during deduplication."""

    event: NormalizedEvent
    log_channel: LogChannel
    flow_id: str | None = None
    http_url: str | None = None
    action_target: str | None = None


@dataclass(slots=True)
class MapResult:
    """Outcome of mapping a single CollectedRawRecord."""

    status: Literal["mapped", "skipped_non_alert", "error"]
    candidate: MappedCandidate | None = None
    issue: NormalizationIssue | None = None


def _to_utc(dt: datetime) -> datetime:
    """Ensure datetime is timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _clean_text(value: Any) -> str:
    """Convert scalar value to stripped single-line text."""
    if value is None:
        return ""
    text = str(value).strip()
    return re.sub(r"\s*\r?\n\s*", " | ", text)


def _normalize_ip(raw_val: Any) -> str | None:
    """Validate and normalize an IPv4/IPv6 string while preserving loopback addresses."""
    if not isinstance(raw_val, str):
        return None
    candidate = raw_val.strip()
    if candidate.lower() in _IP_PLACEHOLDERS:
        return None

    # Handle IPv4:port form (only when exactly one colon is present).
    if candidate.count(":") == 1 and "." in candidate:
        host_part, port_part = candidate.rsplit(":", 1)
        if port_part.isdigit():
            candidate = host_part

    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    return str(parsed)


def _get_nested(payload: dict[str, Any], *keys: str) -> Any:
    """Safely traverse nested dictionary keys."""
    cur: Any = payload
    for key in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def classify_source_type(record: CollectedRawRecord) -> tuple[SourceType | None, bool]:
    """Return (SourceType, is_non_alert_eve) for a CollectedRawRecord."""
    payload = record.raw_json

    if record.log_channel == "suricata_eve":
        event_type = str(payload.get("event_type", "")).strip().lower()
        has_alert_obj = isinstance(payload.get("alert"), dict)
        if event_type == "alert" or has_alert_obj:
            return "suricata_eve", False
        if event_type in NON_ALERT_EVE_TYPES or event_type:
            return None, True
        return "suricata_eve", False

    # Wazuh alerts.json classification
    rule_obj = payload.get("rule")
    groups: set[str] = set()
    if isinstance(rule_obj, dict) and isinstance(rule_obj.get("groups"), list):
        groups = {str(g).strip().lower() for g in rule_obj["groups"]}

    decoder_name = str(_get_nested(payload, "decoder", "name") or "").strip().lower()
    predecoder_prog = str(_get_nested(payload, "predecoder", "program_name") or "").strip().lower()
    location = str(payload.get("location") or "").strip().lower()

    if "syscheck" in payload or "syscheck" in groups or decoder_name.startswith("syscheck"):
        return "wazuh_fim", False

    nested_data = payload.get("data")
    has_suricata_data = isinstance(nested_data, dict) and (
        isinstance(nested_data.get("alert"), dict)
        or str(nested_data.get("event_type", "")).strip().lower() == "alert"
    )
    if "suricata" in groups or has_suricata_data:
        return "suricata_eve", False

    if (
        "sshd" in groups
        or "authentication_failed" in groups
        or "authentication_failures" in groups
        or decoder_name == "sshd"
        or predecoder_prog == "sshd"
        or location.endswith("auth.log")
    ):
        return "ssh_auth", False

    return "wazuh_alert", False


def extract_rule_id(record: CollectedRawRecord, source_type: SourceType) -> str | None:
    """Extract normalized rule_id, unwrapping Suricata signature_id from Wazuh wrappers."""
    payload = record.raw_json

    if record.log_channel == "suricata_eve":
        sig_id = _get_nested(payload, "alert", "signature_id")
        if sig_id is not None and str(sig_id).strip():
            return str(sig_id).strip()
        return None

    # Wazuh alerts.json
    wazuh_rule_raw = _get_nested(payload, "rule", "id")
    wazuh_rule_id = (
        str(wazuh_rule_raw).strip()
        if wazuh_rule_raw is not None and str(wazuh_rule_raw).strip()
        else None
    )

    if source_type == "suricata_eve":
        nested_sig = _get_nested(payload, "data", "alert", "signature_id")
        nested_sig_str = (
            str(nested_sig).strip()
            if nested_sig is not None and str(nested_sig).strip()
            else None
        )
        if nested_sig_str is not None and (
            wazuh_rule_id is None or wazuh_rule_id in WAZUH_SURICATA_WRAPPER_IDS
        ):
            return nested_sig_str

    return wazuh_rule_id


def extract_src_ip(raw_json: dict[str, Any], source_type: SourceType) -> str | None:
    """Extract and validate src_ip across nested Suricata/Wazuh payload fields."""
    candidates: list[Any] = [
        raw_json.get("src_ip"),
        _get_nested(raw_json, "data", "srcip"),
        _get_nested(raw_json, "data", "src_ip"),
        raw_json.get("srcip"),
        _get_nested(raw_json, "alert", "source", "ip"),
        _get_nested(raw_json, "data", "alert", "source", "ip"),
    ]
    for candidate in candidates:
        normalized = _normalize_ip(candidate)
        if normalized is not None:
            return normalized

    if source_type == "ssh_auth":
        full_log = raw_json.get("full_log")
        if isinstance(full_log, str):
            match = _SSH_FROM_IP_RE.search(full_log)
            if match:
                return _normalize_ip(match.group(1))

    return None


def _build_suricata_evidence(record: CollectedRawRecord) -> str:
    """Build verbatim HTTP/payload/signature evidence for Suricata EVE records."""
    payload = record.raw_json
    eve_obj = (
        payload
        if record.log_channel == "suricata_eve"
        else (payload.get("data") if isinstance(payload.get("data"), dict) else {})
    )

    parts: list[str] = []

    http_obj = eve_obj.get("http")
    if isinstance(http_obj, dict):
        method = str(http_obj.get("http_method") or "").strip()
        url = str(http_obj.get("url") or "").strip()
        proto = str(http_obj.get("protocol") or "").strip()
        req_tokens = [tok for tok in (method, url, proto) if tok]
        if req_tokens:
            parts.append(" ".join(req_tokens))

    if not parts:
        printable = eve_obj.get("payload_printable")
        if isinstance(printable, str):
            for line in printable.splitlines():
                cleaned = line.strip()
                if cleaned:
                    parts.append(cleaned)
                    break

    signature = _get_nested(eve_obj, "alert", "signature")
    if isinstance(signature, str) and signature.strip():
        parts.append(signature.strip())
    elif record.log_channel == "wazuh_alerts":
        rule_desc = _get_nested(payload, "rule", "description")
        if isinstance(rule_desc, str) and rule_desc.strip():
            parts.append(rule_desc.strip())

    if not parts:
        full_log = payload.get("full_log")
        if isinstance(full_log, str) and full_log.strip():
            parts.append(_clean_text(full_log))

    return " | ".join(parts)


def _build_fim_evidence(payload: dict[str, Any]) -> str:
    """Build verbatim FIM evidence preserving monitored path, action, and checksum."""
    full_log = payload.get("full_log")
    if isinstance(full_log, str) and full_log.strip():
        return _clean_text(full_log)

    parts: list[str] = []
    rule_desc = _get_nested(payload, "rule", "description")
    if isinstance(rule_desc, str) and rule_desc.strip():
        parts.append(rule_desc.strip())

    syscheck = payload.get("syscheck")
    if isinstance(syscheck, dict):
        event_kind = syscheck.get("event")
        if isinstance(event_kind, str) and event_kind.strip():
            parts.append(event_kind.strip())
        path_val = syscheck.get("path")
        if isinstance(path_val, str) and path_val.strip():
            parts.append(path_val.strip())
        sha_after = syscheck.get("sha256_after")
        if isinstance(sha_after, str) and sha_after.strip():
            parts.append(f"sha256_after={sha_after.strip()}")
        elif isinstance(syscheck.get("md5_after"), str) and syscheck["md5_after"].strip():
            parts.append(f"md5_after={syscheck['md5_after'].strip()}")

    return " | ".join(parts)


def _build_host_evidence(payload: dict[str, Any]) -> str:
    """Build verbatim evidence for SSH auth and generic Wazuh host alerts."""
    full_log = payload.get("full_log")
    rule_desc = _get_nested(payload, "rule", "description")
    desc_text = rule_desc.strip() if isinstance(rule_desc, str) and rule_desc.strip() else ""
    log_text = _clean_text(full_log) if isinstance(full_log, str) and full_log.strip() else ""

    if desc_text and log_text:
        if desc_text in log_text:
            return log_text
        return f"{desc_text} | {log_text}"
    if log_text:
        return log_text
    if desc_text:
        dstuser = _get_nested(payload, "data", "dstuser")
        if isinstance(dstuser, str) and dstuser.strip():
            return f"{desc_text} | user={dstuser.strip()}"
        return desc_text
    return ""


def build_evidence(
    record: CollectedRawRecord,
    source_type: SourceType,
    max_chars: int = 500,
) -> str:
    """Construct concise, verbatim technical evidence string for a record."""
    if source_type == "suricata_eve":
        evidence = _build_suricata_evidence(record)
    elif source_type == "wazuh_fim":
        evidence = _build_fim_evidence(record.raw_json)
    else:
        evidence = _build_host_evidence(record.raw_json)

    evidence = evidence.strip()
    if len(evidence) > max_chars:
        evidence = evidence[:max_chars].rstrip()
    return evidence


def _extract_dedup_metadata(
    record: CollectedRawRecord,
    source_type: SourceType,
) -> tuple[str | None, str | None, str | None]:
    """Return (flow_id, http_url, action_target) for deduplication."""
    payload = record.raw_json
    if source_type == "suricata_eve":
        eve_obj = (
            payload
            if record.log_channel == "suricata_eve"
            else (payload.get("data") if isinstance(payload.get("data"), dict) else {})
        )
        raw_flow = eve_obj.get("flow_id")
        flow_id = str(raw_flow).strip() if raw_flow is not None and str(raw_flow).strip() else None
        raw_url = _get_nested(eve_obj, "http", "url")
        http_url = str(raw_url).strip() if isinstance(raw_url, str) and raw_url.strip() else None
        return flow_id, http_url, http_url

    if source_type == "wazuh_fim":
        path_val = _get_nested(payload, "syscheck", "path")
        target = str(path_val).strip() if isinstance(path_val, str) and path_val.strip() else None
        return None, None, target

    if source_type == "ssh_auth":
        user_val = _get_nested(payload, "data", "dstuser")
        target = str(user_val).strip() if isinstance(user_val, str) and user_val.strip() else None
        return None, None, target

    return None, None, None


def map_raw_record(
    record: CollectedRawRecord,
    *,
    line_number: int | None = None,
    max_evidence_chars: int = 500,
) -> MapResult:
    """Map one CollectedRawRecord into a validated NormalizedEvent or issue/skip."""
    source_type, is_non_alert = classify_source_type(record)
    if is_non_alert or source_type is None:
        return MapResult(status="skipped_non_alert")

    rule_id = extract_rule_id(record, source_type)
    if not rule_id:
        return MapResult(
            status="error",
            issue=NormalizationIssue(
                timestamp=datetime.now(UTC),
                run_id=record.run_id,
                case_id=record.case_id,
                source_record_id=record.source_record_id,
                line_number=line_number,
                severity="ERROR",
                error_code="MISSING_RULE_ID",
                message=(
                    f"{record.case_id}: unable to extract rule_id from "
                    f"{record.log_channel} record {record.source_record_id}"
                ),
                details={"log_channel": record.log_channel, "source_type": source_type},
            ),
        )

    evidence = build_evidence(record, source_type, max_chars=max_evidence_chars)
    if not evidence:
        return MapResult(
            status="error",
            issue=NormalizationIssue(
                timestamp=datetime.now(UTC),
                run_id=record.run_id,
                case_id=record.case_id,
                source_record_id=record.source_record_id,
                line_number=line_number,
                severity="ERROR",
                error_code="EMPTY_EVIDENCE",
                message=(
                    f"{record.case_id}: unable to extract non-empty evidence from "
                    f"{record.source_record_id}"
                ),
                details={"log_channel": record.log_channel, "rule_id": rule_id},
            ),
        )

    lowered_evidence = evidence.lower()
    if any(forbidden in lowered_evidence for forbidden in _FORBIDDEN_LABEL_KEYS):
        return MapResult(
            status="error",
            issue=NormalizationIssue(
                timestamp=datetime.now(UTC),
                run_id=record.run_id,
                case_id=record.case_id,
                source_record_id=record.source_record_id,
                line_number=line_number,
                severity="ERROR",
                error_code="LABEL_LEAKAGE_DETECTED",
                message=(
                    f"{record.case_id}: blocked record {record.source_record_id} due to "
                    "ground-truth label key detected in evidence"
                ),
                details={"source_record_id": record.source_record_id},
            ),
        )

    src_ip = extract_src_ip(record.raw_json, source_type)
    flow_id, http_url, action_target = _extract_dedup_metadata(record, source_type)

    try:
        event = NormalizedEvent(
            run_id=record.run_id,
            case_id=record.case_id,
            source_record_id=record.source_record_id,
            source_type=source_type,
            rule_id=rule_id,
            event_time=_to_utc(record.event_time),
            ingest_time=_to_utc(record.ingest_time),
            src_ip=src_ip,
            evidence=evidence,
            collector_mode=record.collector_mode,
        )
    except ValidationError as exc:
        return MapResult(
            status="error",
            issue=NormalizationIssue(
                timestamp=datetime.now(UTC),
                run_id=record.run_id,
                case_id=record.case_id,
                source_record_id=record.source_record_id,
                line_number=line_number,
                severity="ERROR",
                error_code="SCHEMA_VALIDATION_ERROR",
                message=f"{record.case_id}: NormalizedEvent validation failed: {exc}",
                details={"source_record_id": record.source_record_id},
            ),
        )

    return MapResult(
        status="mapped",
        candidate=MappedCandidate(
            event=event,
            log_channel=record.log_channel,
            flow_id=flow_id,
            http_url=http_url,
            action_target=action_target,
        ),
    )
