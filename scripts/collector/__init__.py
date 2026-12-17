"""Stage 2 log collector package for Wazuh alerts and Suricata EVE JSONL."""

from scripts.collector.models import (
    CaseCollectionStatus,
    CaseCollectionSummary,
    CollectedRawRecord,
    CollectorRunConfig,
    ConfigProfile,
    FileCursor,
    IngestLogEntry,
    IngestSeverity,
    LogChannel,
    OffsetState,
    WindowTimeSource,
)
from scripts.collector.reader import (
    ChannelSliceResult,
    EvidenceCheckResult,
    extract_rule_id,
    extract_timestamps,
    infer_source_type_and_id,
    parse_log_timestamp,
    read_channel_slice,
    verify_case_evidence,
)
from scripts.collector.runner import collect_run
from scripts.collector.state import CursorTruncatedError, OffsetStateManager

__all__ = [
    "CaseCollectionStatus",
    "CaseCollectionSummary",
    "ChannelSliceResult",
    "CollectedRawRecord",
    "CollectorRunConfig",
    "ConfigProfile",
    "CursorTruncatedError",
    "EvidenceCheckResult",
    "FileCursor",
    "IngestLogEntry",
    "IngestSeverity",
    "LogChannel",
    "OffsetState",
    "OffsetStateManager",
    "WindowTimeSource",
    "collect_run",
    "extract_rule_id",
    "extract_timestamps",
    "infer_source_type_and_id",
    "parse_log_timestamp",
    "read_channel_slice",
    "verify_case_evidence",
]
