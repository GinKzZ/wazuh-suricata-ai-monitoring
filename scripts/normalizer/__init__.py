"""Stage 3 log normalizer package producing locked NormalizedEvent records."""

from scripts.normalizer.dedup import DedupResult, deduplicate_events
from scripts.normalizer.mapper import (
    WAZUH_SURICATA_WRAPPER_IDS,
    MappedCandidate,
    MapResult,
    build_evidence,
    classify_source_type,
    extract_rule_id,
    extract_src_ip,
    map_raw_record,
)
from scripts.normalizer.models import (
    CaseNormalizationStats,
    DedupMode,
    IssueSeverity,
    MergedDuplicatePair,
    NormalizationIssue,
    NormalizationReport,
    NormalizerConfig,
)
from scripts.normalizer.runner import normalize_run

__all__ = [
    "WAZUH_SURICATA_WRAPPER_IDS",
    "CaseNormalizationStats",
    "DedupMode",
    "DedupResult",
    "IssueSeverity",
    "MapResult",
    "MappedCandidate",
    "MergedDuplicatePair",
    "NormalizationIssue",
    "NormalizationReport",
    "NormalizerConfig",
    "build_evidence",
    "classify_source_type",
    "deduplicate_events",
    "extract_rule_id",
    "extract_src_ip",
    "map_raw_record",
    "normalize_run",
]
