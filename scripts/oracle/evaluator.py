"""Case-level Oracle scoring rules producing locked CaseEvaluation records."""

from dataclasses import dataclass, field

from scripts.collector.models import CaseCollectionSummary
from scripts.oracle.models import ConfigProfile, NegativeRuleScope, OutOfScopeAlert
from scripts.schemas import (
    CaseEvaluation,
    FamilyType,
    ManifestBundle,
    ManifestCase,
    NormalizedEvent,
    OutcomeType,
)

ALL_FAMILIES: tuple[FamilyType, ...] = ("N1", "N2", "H1", "H2")


@dataclass(slots=True)
class CaseEvalResult:
    """CaseEvaluation plus any non-matching or evidence-deficient alerts observed."""

    evaluation: CaseEvaluation
    out_of_scope: list[OutOfScopeAlert] = field(default_factory=list)


def build_family_rule_index(
    bundle: ManifestBundle,
) -> tuple[dict[FamilyType, set[str]], set[str]]:
    """Aggregate expected_rule_ids per scenario family and across the full manifest."""
    by_family: dict[FamilyType, set[str]] = {fam: set() for fam in ALL_FAMILIES}
    all_rules: set[str] = set()

    for case in bundle.cases:
        cleaned = {rule_id.strip() for rule_id in case.expected_rule_ids if rule_id.strip()}
        by_family[case.family].update(cleaned)
        all_rules.update(cleaned)

    return by_family, all_rules


def _dedup_preserve_order(items: list[str]) -> list[str]:
    """Deduplicate strings while preserving first-seen order."""
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def _resolve_negative_eval_rules(
    case: ManifestCase,
    family_rule_ids: set[str],
    all_manifest_rule_ids: set[str],
    scope: NegativeRuleScope,
) -> set[str] | None:
    """Return rule set that counts as FP on a negative case, or None for 'any alert'."""
    if scope == "any_alert":
        return None

    case_rules = {r.strip() for r in case.expected_rule_ids if r.strip()}
    if scope == "all_manifest_rules":
        combined = set(all_manifest_rule_ids) | case_rules
        return combined if combined else None

    # Default: family_rules
    combined = set(family_rule_ids) | case_rules
    return combined if combined else None


def evaluate_case(
    *,
    run_id: str,
    config_profile: ConfigProfile,
    case: ManifestCase,
    summary: CaseCollectionSummary,
    events: list[NormalizedEvent],
    family_rule_ids: set[str],
    all_manifest_rule_ids: set[str],
    negative_rule_scope: NegativeRuleScope = "family_rules",
) -> CaseEvalResult:
    """Score a single manifest case against its Stage 2 summary and Stage 3 events."""
    out_of_scope: list[OutOfScopeAlert] = []
    valid_events: list[NormalizedEvent] = []

    for ev in events:
        if not ev.source_record_id.strip() or not ev.evidence.strip():
            out_of_scope.append(
                OutOfScopeAlert(
                    run_id=run_id,
                    case_id=case.case_id,
                    family=case.family,
                    expected_alert=case.expected_alert,
                    source_record_id=ev.source_record_id,
                    source_type=ev.source_type,
                    rule_id=ev.rule_id,
                    reason="missing_evidence",
                )
            )
            continue
        valid_events.append(ev)

    detected = False
    outcome: OutcomeType
    matched_event_ids: list[str] = []

    if case.expected_alert:
        if summary.tool_fail:
            # Strict pipeline integrity rule: positive tool_fail is always FN on 16-case denom.
            detected = False
            outcome = "FN"
            matched_event_ids = []
        else:
            target_rules = {r.strip() for r in case.expected_rule_ids if r.strip()}
            matched_raw: list[str] = []
            for ev in valid_events:
                if ev.rule_id.strip() in target_rules:
                    matched_raw.append(ev.source_record_id)
                else:
                    out_of_scope.append(
                        OutOfScopeAlert(
                            run_id=run_id,
                            case_id=case.case_id,
                            family=case.family,
                            expected_alert=True,
                            source_record_id=ev.source_record_id,
                            source_type=ev.source_type,
                            rule_id=ev.rule_id,
                            reason="rule_not_in_expected",
                        )
                    )
            matched_event_ids = _dedup_preserve_order(matched_raw)
            if matched_event_ids:
                detected = True
                outcome = "TP"
            else:
                detected = False
                outcome = "FN"
    else:
        eval_rules = _resolve_negative_eval_rules(
            case=case,
            family_rule_ids=family_rule_ids,
            all_manifest_rule_ids=all_manifest_rule_ids,
            scope=negative_rule_scope,
        )
        matched_raw = []
        for ev in valid_events:
            if eval_rules is None or ev.rule_id.strip() in eval_rules:
                matched_raw.append(ev.source_record_id)
            else:
                out_of_scope.append(
                    OutOfScopeAlert(
                        run_id=run_id,
                        case_id=case.case_id,
                        family=case.family,
                        expected_alert=False,
                        source_record_id=ev.source_record_id,
                        source_type=ev.source_type,
                        rule_id=ev.rule_id,
                        reason="outside_negative_eval_scope",
                    )
                )
        matched_event_ids = _dedup_preserve_order(matched_raw)
        if matched_event_ids:
            detected = True
            outcome = "FP"
        else:
            # Keep outcome="TN" with tool_fail preserved; metrics.py excludes tool_fail
            # from tn_verified so negative tool_fail never inflates TN or lowers FPR.
            detected = False
            outcome = "TN"

    evaluation = CaseEvaluation(
        run_id=run_id,
        config_profile=config_profile,
        case_id=case.case_id,
        family=case.family,
        split=case.split,
        expected_alert=case.expected_alert,
        detected=detected,
        outcome=outcome,
        tool_fail=summary.tool_fail,
        matched_event_ids=matched_event_ids,
        processing_ms=summary.processing_ms,
    )
    return CaseEvalResult(evaluation=evaluation, out_of_scope=out_of_scope)
