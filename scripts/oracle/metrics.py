"""Aggregate detection metrics, latency statistics, and B0 vs B1 comparison."""

import math
from datetime import UTC, datetime

from scripts.oracle.evaluator import ALL_FAMILIES
from scripts.oracle.models import (
    B0B1ComparisonReport,
    FamilyComparisonDelta,
    MetricScope,
    MetricSlice,
    OracleReport,
)
from scripts.schemas import CaseEvaluation, FamilyType


def _safe_div(numerator: float, denominator: float) -> float | None:
    """Return rounded quotient or None when denominator is zero."""
    if denominator <= 0:
        return None
    return round(numerator / denominator, 6)


def _safe_delta(b1_val: float | None, b0_val: float | None, digits: int = 6) -> float | None:
    """Return rounded (b1_val - b0_val) when both values are present."""
    if b1_val is None or b0_val is None:
        return None
    return round(b1_val - b0_val, digits)


def _percentile(sorted_values: list[float], pct: float) -> float | None:
    """Compute linear-interpolation percentile on a sorted non-empty list."""
    if not sorted_values:
        return None
    if len(sorted_values) == 1:
        return round(sorted_values[0], 3)

    rank = (len(sorted_values) - 1) * pct
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return round(sorted_values[low], 3)
    weight = rank - low
    interpolated = sorted_values[low] + weight * (sorted_values[high] - sorted_values[low])
    return round(interpolated, 3)


def format_metric_value(value: float | None, digits: int = 4) -> str:
    """Format a float metric for CSV output, returning 'N/A' when undefined."""
    if value is None:
        return "N/A"
    return f"{value:.{digits}f}"


def compute_metric_slice(
    evaluations: list[CaseEvaluation],
    scope: MetricScope,
) -> MetricSlice:
    """Compute confusion counts, rates, and clean processing latency for a slice."""
    total_cases = len(evaluations)
    positive_cases = sum(1 for e in evaluations if e.expected_alert)
    negative_cases = sum(1 for e in evaluations if not e.expected_alert)

    tp = sum(1 for e in evaluations if e.outcome == "TP")
    fn_total = sum(1 for e in evaluations if e.outcome == "FN")
    pos_tool_fail = sum(1 for e in evaluations if e.expected_alert and e.tool_fail)
    fn_clean = sum(1 for e in evaluations if e.outcome == "FN" and not e.tool_fail)

    fp = sum(1 for e in evaluations if e.outcome == "FP")
    tn_raw = sum(1 for e in evaluations if e.outcome == "TN")
    tn_verified = sum(1 for e in evaluations if e.outcome == "TN" and not e.tool_fail)
    neg_tool_fail = sum(1 for e in evaluations if not e.expected_alert and e.tool_fail)
    tool_fail_total = pos_tool_fail + neg_tool_fail

    clean_pos_denom = positive_cases - pos_tool_fail
    clean_neg_denom = fp + tn_verified

    precision = _safe_div(tp, tp + fp)
    recall_e2e = _safe_div(tp, positive_cases)
    recall_clean = _safe_div(tp, clean_pos_denom)

    f1_e2e: float | None = None
    if precision is not None and recall_e2e is not None and (precision + recall_e2e) > 0:
        f1_e2e = round((2.0 * precision * recall_e2e) / (precision + recall_e2e), 6)

    # FPR uses clean verified negatives so tool_fail on negative cases never inflates TN.
    fpr = _safe_div(fp, clean_neg_denom)
    negative_pass_rate_e2e = _safe_div(tn_verified, negative_cases)

    clean_latencies = sorted(e.processing_ms for e in evaluations if not e.tool_fail)
    mean_ms = (
        round(sum(clean_latencies) / len(clean_latencies), 3) if clean_latencies else None
    )
    p95_ms = _percentile(clean_latencies, 0.95)
    max_ms = round(clean_latencies[-1], 3) if clean_latencies else None

    return MetricSlice(
        scope=scope,
        total_cases=total_cases,
        positive_cases=positive_cases,
        negative_cases=negative_cases,
        tp=tp,
        fn_total=fn_total,
        fn_clean=fn_clean,
        pos_tool_fail=pos_tool_fail,
        fp=fp,
        tn_raw=tn_raw,
        tn_verified=tn_verified,
        neg_tool_fail=neg_tool_fail,
        tool_fail_total=tool_fail_total,
        clean_positive_denominator=clean_pos_denom,
        clean_negative_denominator=clean_neg_denom,
        precision=precision,
        recall_e2e=recall_e2e,
        recall_clean=recall_clean,
        f1_e2e=f1_e2e,
        fpr=fpr,
        negative_pass_rate_e2e=negative_pass_rate_e2e,
        latency_sample_count=len(clean_latencies),
        mean_processing_ms=mean_ms,
        p95_processing_ms=p95_ms,
        max_processing_ms=max_ms,
    )


def compute_metrics(
    evaluations: list[CaseEvaluation],
) -> tuple[MetricSlice, dict[FamilyType, MetricSlice]]:
    """Compute overall ALL metrics and per-family (N1, N2, H1, H2) breakdown."""
    overall = compute_metric_slice(evaluations, scope="ALL")
    by_family: dict[FamilyType, MetricSlice] = {
        fam: compute_metric_slice([e for e in evaluations if e.family == fam], scope=fam)
        for fam in ALL_FAMILIES
    }
    return overall, by_family


def _build_delta(scope: MetricScope, b0: MetricSlice, b1: MetricSlice) -> FamilyComparisonDelta:
    """Build B1 - B0 comparison delta for one metric slice."""
    return FamilyComparisonDelta(
        scope=scope,
        b0=b0,
        b1=b1,
        delta_tp=b1.tp - b0.tp,
        delta_fp=b1.fp - b0.fp,
        delta_fn_total=b1.fn_total - b0.fn_total,
        delta_tn_verified=b1.tn_verified - b0.tn_verified,
        delta_precision=_safe_delta(b1.precision, b0.precision),
        delta_recall_e2e=_safe_delta(b1.recall_e2e, b0.recall_e2e),
        delta_f1_e2e=_safe_delta(b1.f1_e2e, b0.f1_e2e),
        delta_fpr=_safe_delta(b1.fpr, b0.fpr),
        delta_mean_processing_ms=_safe_delta(
            b1.mean_processing_ms, b0.mean_processing_ms, digits=3
        ),
        delta_p95_processing_ms=_safe_delta(
            b1.p95_processing_ms, b0.p95_processing_ms, digits=3
        ),
    )


def compare_reports(b0: OracleReport, b1: OracleReport) -> B0B1ComparisonReport:
    """Compare paired B0 and B1 OracleReports over the exact same set of cases."""
    if b0.config_profile != "B0":
        raise ValueError(f"Expected B0 report profile='B0', got '{b0.config_profile}'")
    if b1.config_profile != "B1":
        raise ValueError(f"Expected B1 report profile='B1', got '{b1.config_profile}'")

    b0_by_case = {e.case_id: e for e in b0.evaluations}
    b1_by_case = {e.case_id: e for e in b1.evaluations}
    if set(b0_by_case) != set(b1_by_case):
        only_b0 = sorted(set(b0_by_case) - set(b1_by_case))
        only_b1 = sorted(set(b1_by_case) - set(b0_by_case))
        raise ValueError(
            "B0 and B1 reports must evaluate the exact same case_id set "
            f"(only_in_b0={only_b0}, only_in_b1={only_b1})"
        )

    overall_delta = _build_delta("ALL", b0.metrics_overall, b1.metrics_overall)
    by_family_delta: dict[FamilyType, FamilyComparisonDelta] = {
        fam: _build_delta(fam, b0.metrics_by_family[fam], b1.metrics_by_family[fam])
        for fam in ALL_FAMILIES
    }

    improved_fn_to_tp: list[str] = []
    improved_fp_to_tn: list[str] = []
    regressed_tp_to_fn: list[str] = []
    regressed_tn_to_fp: list[str] = []
    persistent_fn: list[str] = []
    persistent_fp: list[str] = []

    for case_id in sorted(b0_by_case):
        ev0 = b0_by_case[case_id]
        ev1 = b1_by_case[case_id]
        if ev0.outcome == "FN" and ev1.outcome == "TP":
            improved_fn_to_tp.append(case_id)
        elif ev0.outcome == "FP" and ev1.outcome == "TN" and not ev1.tool_fail:
            improved_fp_to_tn.append(case_id)
        elif ev0.outcome == "TP" and ev1.outcome == "FN":
            regressed_tp_to_fn.append(case_id)
        elif ev0.outcome == "TN" and not ev0.tool_fail and ev1.outcome == "FP":
            regressed_tn_to_fp.append(case_id)
        elif ev0.outcome == "FN" and ev1.outcome == "FN":
            persistent_fn.append(case_id)
        elif ev0.outcome == "FP" and ev1.outcome == "FP":
            persistent_fp.append(case_id)

    return B0B1ComparisonReport(
        generated_at=datetime.now(UTC),
        b0_run_id=b0.run_id,
        b1_run_id=b1.run_id,
        case_count=len(b0_by_case),
        overall=overall_delta,
        by_family=by_family_delta,
        improved_fn_to_tp=improved_fn_to_tp,
        improved_fp_to_tn=improved_fp_to_tn,
        regressed_tp_to_fn=regressed_tp_to_fn,
        regressed_tn_to_fp=regressed_tn_to_fp,
        persistent_fn=persistent_fn,
        persistent_fp=persistent_fp,
    )
