"""Cross-source and intra-case alert deduplication for Stage 3 normalizer."""

from collections import defaultdict
from dataclasses import dataclass, field

from scripts.normalizer.mapper import MappedCandidate
from scripts.normalizer.models import DedupMode, MergedDuplicatePair
from scripts.schemas import NormalizedEvent


@dataclass(slots=True)
class DedupResult:
    """Output of deduplicating a list of MappedCandidate records."""

    events: list[NormalizedEvent] = field(default_factory=list)
    merged_pairs: list[MergedDuplicatePair] = field(default_factory=list)
    duplicates_removed: int = 0
    per_case_removed: dict[str, int] = field(default_factory=dict)


def _ips_compatible(ip_a: str | None, ip_b: str | None) -> bool:
    """Return True if two IPs match or one side is missing."""
    if ip_a is None or ip_b is None:
        return True
    return ip_a == ip_b


def _is_cross_source_match(
    a: MappedCandidate,
    b: MappedCandidate,
    tolerance_sec: float,
) -> bool:
    """Check if two candidates represent the same network event across EVE and Wazuh."""
    if a.log_channel == b.log_channel:
        return False
    if a.event.source_type != "suricata_eve" or b.event.source_type != "suricata_eve":
        return False
    if a.event.rule_id != b.event.rule_id:
        return False
    if not _ips_compatible(a.event.src_ip, b.event.src_ip):
        return False

    time_diff = abs((a.event.event_time - b.event.event_time).total_seconds())
    if time_diff > tolerance_sec:
        return False

    if a.flow_id is not None and b.flow_id is not None:
        return a.flow_id == b.flow_id

    if a.http_url is not None and b.http_url is not None:
        return a.http_url == b.http_url

    return int(a.event.event_time.timestamp()) == int(b.event.event_time.timestamp())


def _merge_cross_source(
    existing: MappedCandidate,
    incoming: MappedCandidate,
) -> tuple[MappedCandidate, MergedDuplicatePair]:
    """Keep Wazuh candidate as primary and enrich missing/truncated fields from Suricata EVE."""
    if existing.log_channel == "wazuh_alerts":
        primary, secondary = existing, incoming
    else:
        primary, secondary = incoming, existing

    merged_src_ip = primary.event.src_ip or secondary.event.src_ip
    merged_evidence = (
        secondary.event.evidence
        if len(secondary.event.evidence) > len(primary.event.evidence)
        else primary.event.evidence
    )
    # Prefer microsecond-accurate event_time from Suricata EVE if Wazuh rounded it.
    merged_event_time = (
        secondary.event.event_time
        if secondary.event.event_time.microsecond and not primary.event.event_time.microsecond
        else primary.event.event_time
    )

    merged_event = primary.event.model_copy(
        update={
            "src_ip": merged_src_ip,
            "evidence": merged_evidence,
            "event_time": merged_event_time,
        }
    )
    merged_candidate = MappedCandidate(
        event=merged_event,
        log_channel=primary.log_channel,
        flow_id=primary.flow_id or secondary.flow_id,
        http_url=primary.http_url or secondary.http_url,
        action_target=primary.action_target or secondary.action_target,
    )
    pair = MergedDuplicatePair(
        run_id=primary.event.run_id,
        case_id=primary.event.case_id,
        kept_source_record_id=primary.event.source_record_id,
        dropped_source_record_id=secondary.event.source_record_id,
        reason="cross_source_suricata_wazuh",
    )
    return merged_candidate, pair


def _is_intra_case_repeat(
    a: MappedCandidate,
    b: MappedCandidate,
    window_sec: float,
) -> bool:
    """Check if two candidates in the same case are repeated alerts for the same action."""
    if a.event.source_type != b.event.source_type:
        return False
    if a.event.rule_id != b.event.rule_id:
        return False
    if a.event.src_ip != b.event.src_ip:
        return False

    time_diff = abs((a.event.event_time - b.event.event_time).total_seconds())
    if time_diff > window_sec:
        return False

    if a.action_target is not None and b.action_target is not None:
        return a.action_target == b.action_target

    return a.event.evidence == b.event.evidence


def _dedup_case_group(
    group: list[MappedCandidate],
    *,
    mode: DedupMode,
    cross_source_tolerance_sec: float,
    intra_case_window_sec: float,
) -> tuple[list[MappedCandidate], list[MergedDuplicatePair]]:
    """Run staged deduplication within a single (run_id, case_id) group."""
    merged_pairs: list[MergedDuplicatePair] = []

    # Stage 1: Exact duplicate elimination
    after_exact: list[MappedCandidate] = []
    seen_ids: set[str] = set()
    seen_fingerprints: dict[tuple[object, ...], str] = {}
    for cand in group:
        ev = cand.event
        if ev.source_record_id in seen_ids:
            merged_pairs.append(
                MergedDuplicatePair(
                    run_id=ev.run_id,
                    case_id=ev.case_id,
                    kept_source_record_id=ev.source_record_id,
                    dropped_source_record_id=ev.source_record_id,
                    reason="exact_source_record_id",
                )
            )
            continue

        fp = (
            cand.log_channel,
            ev.source_type,
            ev.rule_id,
            ev.event_time,
            ev.src_ip,
            ev.evidence,
        )
        if fp in seen_fingerprints:
            merged_pairs.append(
                MergedDuplicatePair(
                    run_id=ev.run_id,
                    case_id=ev.case_id,
                    kept_source_record_id=seen_fingerprints[fp],
                    dropped_source_record_id=ev.source_record_id,
                    reason="exact_content_duplicate",
                )
            )
            continue

        seen_ids.add(ev.source_record_id)
        seen_fingerprints[fp] = ev.source_record_id
        after_exact.append(cand)

    if mode == "exact_only":
        return after_exact, merged_pairs

    # Stage 2: Cross-source deduplication (suricata_eve <-> wazuh_alerts)
    after_cross: list[MappedCandidate] = []
    for cand in after_exact:
        matched_idx: int | None = None
        for idx, existing in enumerate(after_cross):
            if _is_cross_source_match(existing, cand, cross_source_tolerance_sec):
                matched_idx = idx
                break

        if matched_idx is not None:
            merged_cand, pair = _merge_cross_source(after_cross[matched_idx], cand)
            after_cross[matched_idx] = merged_cand
            merged_pairs.append(pair)
        else:
            after_cross.append(cand)

    if mode == "cross_source":
        return after_cross, merged_pairs

    # Stage 3: Intra-case burst/repeat collapsing
    after_burst: list[MappedCandidate] = []
    for cand in after_cross:
        matched_idx = None
        for idx, existing in enumerate(after_burst):
            if _is_intra_case_repeat(existing, cand, intra_case_window_sec):
                matched_idx = idx
                break

        if matched_idx is not None:
            kept = after_burst[matched_idx]
            merged_pairs.append(
                MergedDuplicatePair(
                    run_id=kept.event.run_id,
                    case_id=kept.event.case_id,
                    kept_source_record_id=kept.event.source_record_id,
                    dropped_source_record_id=cand.event.source_record_id,
                    reason="intra_case_burst_repeat",
                )
            )
        else:
            after_burst.append(cand)

    return after_burst, merged_pairs


def deduplicate_events(
    candidates: list[MappedCandidate],
    *,
    mode: DedupMode = "cross_and_burst",
    cross_source_tolerance_sec: float = 2.0,
    intra_case_window_sec: float = 5.0,
) -> DedupResult:
    """Deduplicate MappedCandidate events strictly within each (run_id, case_id)."""
    if mode == "off":
        return DedupResult(events=[c.event for c in candidates])

    grouped: dict[tuple[str, str], list[MappedCandidate]] = defaultdict(list)
    for cand in candidates:
        grouped[(cand.event.run_id, cand.event.case_id)].append(cand)

    result = DedupResult()
    for (_run_id, case_id), group in grouped.items():
        kept_list, pairs = _dedup_case_group(
            group,
            mode=mode,
            cross_source_tolerance_sec=cross_source_tolerance_sec,
            intra_case_window_sec=intra_case_window_sec,
        )
        removed_count = len(group) - len(kept_list)
        result.events.extend(c.event for c in kept_list)
        result.merged_pairs.extend(pairs)
        result.duplicates_removed += removed_count
        if removed_count > 0:
            result.per_case_removed[case_id] = (
                result.per_case_removed.get(case_id, 0) + removed_count
            )

    return result
