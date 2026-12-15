"""Unit tests for Stage 4 Oracle evaluator, metrics, and B0 vs B1 comparison."""

import csv
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from scripts.collector.models import CaseCollectionSummary
from scripts.oracle.cli import main as cli_main
from scripts.oracle.evaluator import evaluate_case
from scripts.oracle.metrics import compare_reports, compute_metrics, format_metric_value
from scripts.oracle.models import OracleCompareConfig, OracleRunConfig
from scripts.oracle.runner import (
    MissingCaseSummaryError,
    RunMetadataMismatchError,
    compare_runs,
    evaluate_run,
    read_cases_csv,
)
from scripts.schemas import (
    CaseEvaluation,
    FamilyType,
    IngestWindow,
    ManifestCase,
    NormalizedEvent,
    SplitType,
)


def _window() -> IngestWindow:
    return IngestWindow(
        start=datetime(2026, 12, 9, 10, 0, 0, tzinfo=UTC),
        end=datetime(2026, 12, 9, 10, 1, 0, tzinfo=UTC),
    )


def _make_case(
    *,
    case_id: str,
    family: FamilyType,
    split: SplitType = "test",
    expected_alert: bool,
    expected_rule_ids: list[str] | None = None,
) -> ManifestCase:
    return ManifestCase(
        case_id=case_id,
        family=family,
        split=split,
        expected_alert=expected_alert,
        evidence_path=f"data/raw/{case_id}.bin",
        sha256="a" * 64,
        source_origin="vm-lab",
        ingest_window=_window(),
        expected_rule_ids=expected_rule_ids if expected_rule_ids is not None else [],
    )


def _make_summary(
    *,
    run_id: str,
    config_profile: str,
    case: ManifestCase,
    tool_fail: bool = False,
    records_in_window: int = 0,
    processing_ms: float = 12.5,
) -> CaseCollectionSummary:
    if tool_fail:
        status = "TOOL_FAIL"
        is_zero = False
    elif records_in_window == 0:
        status = "ZERO_ALERT_CONTROL"
        is_zero = True
    else:
        status = "COLLECTED"
        is_zero = False

    return CaseCollectionSummary(
        run_id=run_id,
        config_profile=config_profile,  # type: ignore[arg-type]
        case_id=case.case_id,
        family=case.family,
        split=case.split,
        collector_mode="batch",
        status=status,  # type: ignore[arg-type]
        is_zero_alert_control=is_zero,
        evidence_path=case.evidence_path,
        expected_sha256=case.sha256,
        actual_sha256=None if tool_fail else case.sha256,
        sha256_verified=not tool_fail,
        ingest_window=case.ingest_window,
        ingest_time=datetime(2026, 12, 15, 9, 0, 0, tzinfo=UTC),
        records_in_window=records_in_window,
        tool_fail=tool_fail,
        failure_reasons=["SHA256_MISMATCH"] if tool_fail else [],
        processing_ms=processing_ms,
    )


def _make_event(
    *,
    run_id: str,
    case_id: str,
    source_record_id: str,
    rule_id: str,
    source_type: str = "suricata_eve",
    evidence: str = "GET /download?file=../../canary.txt HTTP/1.1",
) -> NormalizedEvent:
    return NormalizedEvent(
        run_id=run_id,
        case_id=case_id,
        source_record_id=source_record_id,
        source_type=source_type,  # type: ignore[arg-type]
        rule_id=rule_id,
        event_time=datetime(2026, 12, 9, 10, 0, 10, tzinfo=UTC),
        ingest_time=datetime(2026, 12, 15, 9, 0, 0, tzinfo=UTC),
        src_ip="10.0.0.2",
        evidence=evidence,
        collector_mode="batch",
    )


def _write_run_fixtures(
    tmp_path: Path,
    *,
    run_id: str,
    cases: list[ManifestCase],
    summaries: list[CaseCollectionSummary],
    events: list[NormalizedEvent],
) -> tuple[Path, Path]:
    """Write manifest.json, case_summaries.jsonl, and events.jsonl under tmp_path."""
    manifest_path = tmp_path / "manifest.json"
    manifest_payload: dict[str, Any] = {
        "manifest_version": "1.0.0",
        "suricata_version": "7.0.8",
        "wazuh_version": "4.9.2",
        "cases": [c.model_dump(mode="json") for c in cases],
    }
    manifest_path.write_text(json.dumps(manifest_payload, indent=2), encoding="utf-8")

    run_dir = tmp_path / "data" / "interim" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "case_summaries.jsonl").write_text(
        "".join(f"{s.model_dump_json()}\n" for s in summaries),
        encoding="utf-8",
    )

    events_path = tmp_path / "data" / "processed" / f"{run_id}_events.jsonl"
    events_path.parent.mkdir(parents=True, exist_ok=True)
    events_path.write_text(
        "".join(f"{e.model_dump_json()}\n" for e in events),
        encoding="utf-8",
    )
    return manifest_path, events_path


def test_positive_case_matching_rule_scores_tp() -> None:
    case = _make_case(
        case_id="N1-POS-01", family="N1", expected_alert=True, expected_rule_ids=["9100001"]
    )
    summary = _make_summary(
        run_id="r1", config_profile="B1", case=case, records_in_window=1, processing_ms=42.5
    )
    ev = _make_event(
        run_id="r1", case_id="N1-POS-01", source_record_id="wazuh-101", rule_id="9100001"
    )

    res = evaluate_case(
        run_id="r1",
        config_profile="B1",
        case=case,
        summary=summary,
        events=[ev],
        family_rule_ids={"9100001"},
        all_manifest_rule_ids={"9100001"},
    )
    assert res.evaluation.outcome == "TP"
    assert res.evaluation.detected is True
    assert res.evaluation.matched_event_ids == ["wazuh-101"]
    assert res.evaluation.processing_ms == 42.5
    assert res.out_of_scope == []


def test_positive_case_partial_rule_match_keeps_only_matching_event_ids() -> None:
    case = _make_case(
        case_id="N1-POS-01", family="N1", expected_alert=True, expected_rule_ids=["9100001"]
    )
    summary = _make_summary(run_id="r1", config_profile="B1", case=case, records_in_window=2)
    ev_match = _make_event(
        run_id="r1", case_id="N1-POS-01", source_record_id="wazuh-101", rule_id="9100001"
    )
    ev_noise = _make_event(
        run_id="r1", case_id="N1-POS-01", source_record_id="wazuh-999", rule_id="55555"
    )

    res = evaluate_case(
        run_id="r1",
        config_profile="B1",
        case=case,
        summary=summary,
        events=[ev_noise, ev_match],
        family_rule_ids={"9100001"},
        all_manifest_rule_ids={"9100001"},
    )
    assert res.evaluation.outcome == "TP"
    assert res.evaluation.matched_event_ids == ["wazuh-101"]
    assert len(res.out_of_scope) == 1
    assert res.out_of_scope[0].rule_id == "55555"
    assert res.out_of_scope[0].reason == "rule_not_in_expected"


def test_positive_case_wrong_rule_id_scores_fn_and_logs_out_of_scope() -> None:
    case = _make_case(
        case_id="N2-POS-01", family="N2", expected_alert=True, expected_rule_ids=["9100002"]
    )
    summary = _make_summary(run_id="r1", config_profile="B0", case=case, records_in_window=1)
    ev_wrong = _make_event(
        run_id="r1", case_id="N2-POS-01", source_record_id="wazuh-300", rule_id="12345"
    )

    res = evaluate_case(
        run_id="r1",
        config_profile="B0",
        case=case,
        summary=summary,
        events=[ev_wrong],
        family_rule_ids={"9100002"},
        all_manifest_rule_ids={"9100002"},
    )
    assert res.evaluation.outcome == "FN"
    assert res.evaluation.detected is False
    assert res.evaluation.matched_event_ids == []
    assert len(res.out_of_scope) == 1
    assert res.out_of_scope[0].reason == "rule_not_in_expected"


def test_positive_case_zero_alerts_scores_fn() -> None:
    case = _make_case(
        case_id="N1-POS-02", family="N1", expected_alert=True, expected_rule_ids=["9100001"]
    )
    summary = _make_summary(run_id="r1", config_profile="B0", case=case, records_in_window=0)

    res = evaluate_case(
        run_id="r1",
        config_profile="B0",
        case=case,
        summary=summary,
        events=[],
        family_rule_ids={"9100001"},
        all_manifest_rule_ids={"9100001"},
    )
    assert res.evaluation.outcome == "FN"
    assert res.evaluation.detected is False
    assert res.evaluation.tool_fail is False


def test_positive_case_with_empty_whitespace_evidence_rejected_as_fn() -> None:
    case = _make_case(
        case_id="N1-POS-03", family="N1", expected_alert=True, expected_rule_ids=["9100001"]
    )
    summary = _make_summary(run_id="r1", config_profile="B1", case=case, records_in_window=1)
    ev_blank = _make_event(
        run_id="r1",
        case_id="N1-POS-03",
        source_record_id="wazuh-400",
        rule_id="9100001",
        evidence="   ",
    )

    res = evaluate_case(
        run_id="r1",
        config_profile="B1",
        case=case,
        summary=summary,
        events=[ev_blank],
        family_rule_ids={"9100001"},
        all_manifest_rule_ids={"9100001"},
    )
    assert res.evaluation.outcome == "FN"
    assert res.evaluation.detected is False
    assert len(res.out_of_scope) == 1
    assert res.out_of_scope[0].reason == "missing_evidence"


def test_negative_case_zero_alerts_scores_verified_tn() -> None:
    case = _make_case(case_id="N1-NEG-01", family="N1", expected_alert=False)
    summary = _make_summary(run_id="r1", config_profile="B1", case=case, records_in_window=0)

    res = evaluate_case(
        run_id="r1",
        config_profile="B1",
        case=case,
        summary=summary,
        events=[],
        family_rule_ids={"9100001"},
        all_manifest_rule_ids={"9100001"},
    )
    assert res.evaluation.outcome == "TN"
    assert res.evaluation.detected is False
    assert res.evaluation.tool_fail is False

    overall, _ = compute_metrics([res.evaluation])
    assert overall.tn_verified == 1
    assert overall.neg_tool_fail == 0


def test_negative_case_matching_family_target_rule_scores_fp() -> None:
    case = _make_case(case_id="H2-NEG-01", family="H2", expected_alert=False)
    summary = _make_summary(run_id="r1", config_profile="B0", case=case, records_in_window=1)
    ev_burst = _make_event(
        run_id="r1",
        case_id="H2-NEG-01",
        source_record_id="wazuh-5763-1",
        source_type="ssh_auth",
        rule_id="5763",
        evidence="sshd: brute force trying to get access to the system.",
    )

    res = evaluate_case(
        run_id="r1",
        config_profile="B0",
        case=case,
        summary=summary,
        events=[ev_burst],
        family_rule_ids={"5763", "100201"},
        all_manifest_rule_ids={"5763", "100201"},
    )
    assert res.evaluation.outcome == "FP"
    assert res.evaluation.detected is True
    assert res.evaluation.matched_event_ids == ["wazuh-5763-1"]


def test_negative_case_single_ssh_failure_outside_family_rules_scores_tn() -> None:
    case = _make_case(case_id="H2-NEG-01", family="H2", expected_alert=False)
    summary = _make_summary(run_id="r1", config_profile="B1", case=case, records_in_window=1)
    ev_single = _make_event(
        run_id="r1",
        case_id="H2-NEG-01",
        source_record_id="wazuh-5716-1",
        source_type="ssh_auth",
        rule_id="5716",
        evidence="Failed password for lab from 10.0.0.5 port 51234 ssh2",
    )

    res = evaluate_case(
        run_id="r1",
        config_profile="B1",
        case=case,
        summary=summary,
        events=[ev_single],
        family_rule_ids={"5763", "100201"},
        all_manifest_rule_ids={"5763", "100201"},
        negative_rule_scope="family_rules",
    )
    assert res.evaluation.outcome == "TN"
    assert res.evaluation.detected is False
    assert res.evaluation.matched_event_ids == []
    assert len(res.out_of_scope) == 1
    assert res.out_of_scope[0].rule_id == "5716"
    assert res.out_of_scope[0].reason == "outside_negative_eval_scope"


def test_positive_tool_fail_forced_to_fn_preserving_16_denominator() -> None:
    pos_cases = [
        _make_case(
            case_id=f"N1-POS-{i:02d}",
            family="N1",
            expected_alert=True,
            expected_rule_ids=["9100001"],
        )
        for i in range(1, 17)
    ]
    evals: list[CaseEvaluation] = []
    for idx, case in enumerate(pos_cases):
        is_fail = idx == 0
        summary = _make_summary(
            run_id="r-b0",
            config_profile="B0",
            case=case,
            tool_fail=is_fail,
            records_in_window=1,
        )
        # Even if a stray event existed on the tool_fail case, it must still be FN.
        ev = _make_event(
            run_id="r-b0",
            case_id=case.case_id,
            source_record_id=f"wazuh-{idx}",
            rule_id="9100001",
        )
        res = evaluate_case(
            run_id="r-b0",
            config_profile="B0",
            case=case,
            summary=summary,
            events=[ev],
            family_rule_ids={"9100001"},
            all_manifest_rule_ids={"9100001"},
        )
        evals.append(res.evaluation)

    assert evals[0].tool_fail is True
    assert evals[0].outcome == "FN"
    assert evals[0].detected is False
    assert evals[0].matched_event_ids == []

    overall, _ = compute_metrics(evals)
    assert overall.positive_cases == 16
    assert overall.tp == 15
    assert overall.fn_total == 1
    assert overall.pos_tool_fail == 1
    assert overall.clean_positive_denominator == 15
    assert overall.recall_e2e == round(15 / 16, 6)
    assert overall.recall_clean == 1.0


def test_negative_tool_fail_excluded_from_verified_tn_no_tn_inflation() -> None:
    c1 = _make_case(case_id="N1-NEG-01", family="N1", expected_alert=False)
    c2 = _make_case(case_id="N1-NEG-02", family="N1", expected_alert=False)

    # Case 1: clean FP; Case 2: tool_fail with 0 alerts
    r1 = evaluate_case(
        run_id="r1",
        config_profile="B0",
        case=c1,
        summary=_make_summary(run_id="r1", config_profile="B0", case=c1, records_in_window=1),
        events=[
            _make_event(
                run_id="r1", case_id="N1-NEG-01", source_record_id="w-1", rule_id="9100001"
            )
        ],
        family_rule_ids={"9100001"},
        all_manifest_rule_ids={"9100001"},
    ).evaluation
    r2 = evaluate_case(
        run_id="r1",
        config_profile="B0",
        case=c2,
        summary=_make_summary(run_id="r1", config_profile="B0", case=c2, tool_fail=True),
        events=[],
        family_rule_ids={"9100001"},
        all_manifest_rule_ids={"9100001"},
    ).evaluation

    assert r2.outcome == "TN"
    assert r2.tool_fail is True

    overall, _ = compute_metrics([r1, r2])
    assert overall.tn_raw == 1
    assert overall.tn_verified == 0
    assert overall.neg_tool_fail == 1
    # FPR = 1 / (1 + 0) = 1.0 (not diluted by tool_fail TN)
    assert overall.fpr == 1.0
    assert overall.negative_pass_rate_e2e == 0.0

    # If ALL negative cases are tool_fail -> FPR is None ("N/A")
    only_fail, _ = compute_metrics([r2])
    assert only_fail.fpr is None
    assert format_metric_value(only_fail.fpr) == "N/A"


def test_zero_denominator_metrics_return_none_and_na_in_csv() -> None:
    c_pos = _make_case(
        case_id="N1-POS-01", family="N1", expected_alert=True, expected_rule_ids=["9100001"]
    )
    c_neg = _make_case(case_id="N1-NEG-01", family="N1", expected_alert=False)
    e_fn = evaluate_case(
        run_id="r0",
        config_profile="B0",
        case=c_pos,
        summary=_make_summary(run_id="r0", config_profile="B0", case=c_pos),
        events=[],
        family_rule_ids={"9100001"},
        all_manifest_rule_ids={"9100001"},
    ).evaluation
    e_tn = evaluate_case(
        run_id="r0",
        config_profile="B0",
        case=c_neg,
        summary=_make_summary(run_id="r0", config_profile="B0", case=c_neg),
        events=[],
        family_rule_ids={"9100001"},
        all_manifest_rule_ids={"9100001"},
    ).evaluation

    overall, _ = compute_metrics([e_fn, e_tn])
    assert overall.tp == 0
    assert overall.fp == 0
    assert overall.precision is None
    assert overall.f1_e2e is None
    assert format_metric_value(overall.precision) == "N/A"
    assert format_metric_value(overall.f1_e2e) == "N/A"


def test_latency_mean_and_p95_computed_on_clean_cases() -> None:
    latencies = [10.0, 20.0, 30.0, 40.0, 50.0]
    evals: list[CaseEvaluation] = []
    for idx, ms in enumerate(latencies, start=1):
        case = _make_case(case_id=f"N1-NEG-{idx:02d}", family="N1", expected_alert=False)
        evals.append(
            CaseEvaluation(
                run_id="r1",
                config_profile="B1",
                case_id=case.case_id,
                family="N1",
                split="test",
                expected_alert=False,
                detected=False,
                outcome="TN",
                tool_fail=False,
                matched_event_ids=[],
                processing_ms=ms,
            )
        )
    # Add a tool_fail outlier that must be excluded from clean latency stats.
    evals.append(
        CaseEvaluation(
            run_id="r1",
            config_profile="B1",
            case_id="N1-NEG-99",
            family="N1",
            split="test",
            expected_alert=False,
            detected=False,
            outcome="TN",
            tool_fail=True,
            matched_event_ids=[],
            processing_ms=9999.0,
        )
    )

    overall, _ = compute_metrics(evals)
    assert overall.latency_sample_count == 5
    assert overall.mean_processing_ms == 30.0
    assert overall.p95_processing_ms == 48.0
    assert overall.max_processing_ms == 50.0


def test_per_family_breakdown_n1_n2_h1_h2() -> None:
    evals = [
        CaseEvaluation(
            run_id="r1",
            config_profile="B1",
            case_id="N1-POS-01",
            family="N1",
            split="test",
            expected_alert=True,
            detected=True,
            outcome="TP",
            tool_fail=False,
            matched_event_ids=["w1"],
            processing_ms=10.0,
        ),
        CaseEvaluation(
            run_id="r1",
            config_profile="B1",
            case_id="N2-POS-01",
            family="N2",
            split="test",
            expected_alert=True,
            detected=False,
            outcome="FN",
            tool_fail=False,
            matched_event_ids=[],
            processing_ms=12.0,
        ),
        CaseEvaluation(
            run_id="r1",
            config_profile="B1",
            case_id="H1-NEG-01",
            family="H1",
            split="test",
            expected_alert=False,
            detected=True,
            outcome="FP",
            tool_fail=False,
            matched_event_ids=["w2"],
            processing_ms=15.0,
        ),
        CaseEvaluation(
            run_id="r1",
            config_profile="B1",
            case_id="H2-NEG-01",
            family="H2",
            split="test",
            expected_alert=False,
            detected=False,
            outcome="TN",
            tool_fail=False,
            matched_event_ids=[],
            processing_ms=20.0,
        ),
    ]
    overall, by_family = compute_metrics(evals)

    assert sum(m.tp for m in by_family.values()) == overall.tp == 1
    assert sum(m.fn_total for m in by_family.values()) == overall.fn_total == 1
    assert sum(m.fp for m in by_family.values()) == overall.fp == 1
    assert sum(m.tn_verified for m in by_family.values()) == overall.tn_verified == 1


def test_b0_vs_b1_comparison_report_and_csv_generation(tmp_path: Path) -> None:
    cases = [
        _make_case(
            case_id="N1-POS-01", family="N1", expected_alert=True, expected_rule_ids=["9100001"]
        ),
        _make_case(case_id="N1-NEG-01", family="N1", expected_alert=False),
        _make_case(
            case_id="H1-POS-01", family="H1", expected_alert=True, expected_rule_ids=["550"]
        ),
    ]
    # B0: N1-POS-01=FN, N1-NEG-01=FP, H1-POS-01=TP
    b0_summaries = [
        _make_summary(run_id="b0-test", config_profile="B0", case=cases[0], processing_ms=20.0),
        _make_summary(
            run_id="b0-test",
            config_profile="B0",
            case=cases[1],
            records_in_window=1,
            processing_ms=22.0,
        ),
        _make_summary(
            run_id="b0-test",
            config_profile="B0",
            case=cases[2],
            records_in_window=1,
            processing_ms=24.0,
        ),
    ]
    b0_events = [
        _make_event(
            run_id="b0-test", case_id="N1-NEG-01", source_record_id="w-fp", rule_id="9100001"
        ),
        _make_event(
            run_id="b0-test",
            case_id="H1-POS-01",
            source_record_id="w-fim",
            source_type="wazuh_fim",
            rule_id="550",
        ),
    ]
    m_path, b0_ev_path = _write_run_fixtures(
        tmp_path, run_id="b0-test", cases=cases, summaries=b0_summaries, events=b0_events
    )

    # B1: N1-POS-01=TP (improved), N1-NEG-01=TN (improved), H1-POS-01=FN (regressed)
    b1_summaries = [
        _make_summary(
            run_id="b1-test",
            config_profile="B1",
            case=cases[0],
            records_in_window=1,
            processing_ms=18.0,
        ),
        _make_summary(run_id="b1-test", config_profile="B1", case=cases[1], processing_ms=19.0),
        _make_summary(run_id="b1-test", config_profile="B1", case=cases[2], processing_ms=21.0),
    ]
    b1_events = [
        _make_event(
            run_id="b1-test", case_id="N1-POS-01", source_record_id="w-tp", rule_id="9100001"
        ),
    ]
    _, b1_ev_path = _write_run_fixtures(
        tmp_path, run_id="b1-test", cases=cases, summaries=b1_summaries, events=b1_events
    )

    cases_csv = tmp_path / "data" / "processed" / "cases.csv"
    b0_rep = evaluate_run(
        OracleRunConfig(
            run_id="b0-test",
            config_profile="B0",
            manifest_path=m_path,
            interim_root=tmp_path / "data" / "interim",
            events_path=b0_ev_path,
            cases_csv_path=cases_csv,
            split_filter="test",
        )
    )
    b1_rep = evaluate_run(
        OracleRunConfig(
            run_id="b1-test",
            config_profile="B1",
            manifest_path=m_path,
            interim_root=tmp_path / "data" / "interim",
            events_path=b1_ev_path,
            cases_csv_path=cases_csv,
            split_filter="test",
            append_cases_csv=True,
        )
    )

    metrics_csv = tmp_path / "reports" / "metrics_b0_b1.csv"
    comp_json = tmp_path / "reports" / "comparison_b0_b1.json"
    comp = compare_runs(
        OracleCompareConfig(
            b0_report_path=tmp_path / "data" / "interim" / "b0-test" / "oracle_report.json",
            b1_report_path=tmp_path / "data" / "interim" / "b1-test" / "oracle_report.json",
            metrics_csv_path=metrics_csv,
            comparison_json_path=comp_json,
        )
    )

    assert comp.case_count == 3
    assert comp.improved_fn_to_tp == ["N1-POS-01"]
    assert comp.improved_fp_to_tn == ["N1-NEG-01"]
    assert comp.regressed_tp_to_fn == ["H1-POS-01"]
    assert comp.overall.delta_fp == -1
    assert comp.overall.delta_precision == 0.5

    with metrics_csv.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert [r["scope"] for r in rows] == ["ALL", "N1", "N2", "H1", "H2"]
    assert rows[0]["b0_precision"] == "0.5000"
    assert rows[0]["b1_precision"] == "1.0000"
    assert rows[2]["b0_precision"] == "N/A"

    # Verify mismatched case sets raise ValueError
    b1_trimmed = b1_rep.model_copy(update={"evaluations": b1_rep.evaluations[:-1]})
    with pytest.raises(ValueError, match="exact same case_id set"):
        compare_reports(b0_rep, b1_trimmed)


def test_consistency_errors_missing_summary_and_profile_mismatch(tmp_path: Path) -> None:
    c1 = _make_case(
        case_id="N1-POS-01", family="N1", expected_alert=True, expected_rule_ids=["9100001"]
    )
    c2 = _make_case(case_id="N1-NEG-01", family="N1", expected_alert=False)
    s1 = _make_summary(run_id="r-miss", config_profile="B0", case=c1)
    m_path, ev_path = _write_run_fixtures(
        tmp_path, run_id="r-miss", cases=[c1, c2], summaries=[s1], events=[]
    )

    # 1. Missing N1-NEG-01 in split="test" raises MissingCaseSummaryError by default
    with pytest.raises(MissingCaseSummaryError, match="N1-NEG-01"):
        evaluate_run(
            OracleRunConfig(
                run_id="r-miss",
                config_profile="B0",
                manifest_path=m_path,
                interim_root=tmp_path / "data" / "interim",
                events_path=ev_path,
                cases_csv_path=tmp_path / "cases.csv",
                split_filter="test",
            )
        )

    # 2. Profile mismatch (B1 requested on B0 summaries) raises RunMetadataMismatchError
    with pytest.raises(RunMetadataMismatchError, match="config_profile mismatch"):
        evaluate_run(
            OracleRunConfig(
                run_id="r-miss",
                config_profile="B1",
                manifest_path=m_path,
                interim_root=tmp_path / "data" / "interim",
                events_path=ev_path,
                cases_csv_path=tmp_path / "cases.csv",
            )
        )

    # 3. With missing_as_tool_fail=True, missing case is synthesized as tool_fail=True
    rep = evaluate_run(
        OracleRunConfig(
            run_id="r-miss",
            config_profile="B0",
            manifest_path=m_path,
            interim_root=tmp_path / "data" / "interim",
            events_path=ev_path,
            cases_csv_path=tmp_path / "cases.csv",
            split_filter="test",
            missing_as_tool_fail=True,
        )
    )
    assert len(rep.evaluations) == 2
    assert rep.metrics_overall.neg_tool_fail == 1
    assert any("MISSING_CASE_SUMMARY" in w for w in rep.warnings)


def test_cli_score_append_64_rows_and_compare_end_to_end(tmp_path: Path) -> None:
    cases = [
        _make_case(
            case_id="N1-POS-01", family="N1", expected_alert=True, expected_rule_ids=["9100001"]
        ),
        _make_case(case_id="H2-NEG-01", family="H2", expected_alert=False),
    ]
    b0_s = [_make_summary(run_id="cli-b0", config_profile="B0", case=c) for c in cases]
    b1_s = [
        _make_summary(
            run_id="cli-b1", config_profile="B1", case=cases[0], records_in_window=2
        ),
        _make_summary(run_id="cli-b1", config_profile="B1", case=cases[1]),
    ]
    b1_events = [
        _make_event(
            run_id="cli-b1", case_id="N1-POS-01", source_record_id="w-1", rule_id="9100001"
        ),
        _make_event(
            run_id="cli-b1", case_id="N1-POS-01", source_record_id="w-2", rule_id="9100001"
        ),
    ]

    m_path, b0_ev = _write_run_fixtures(
        tmp_path, run_id="cli-b0", cases=cases, summaries=b0_s, events=[]
    )
    _, b1_ev = _write_run_fixtures(
        tmp_path, run_id="cli-b1", cases=cases, summaries=b1_s, events=b1_events
    )

    cases_csv = tmp_path / "data" / "processed" / "cases.csv"

    rc_b0 = cli_main(
        [
            "score",
            "--run-id",
            "cli-b0",
            "--profile",
            "B0",
            "--manifest",
            str(m_path),
            "--interim-root",
            str(tmp_path / "data" / "interim"),
            "--events",
            str(b0_ev),
            "--cases-csv",
            str(cases_csv),
            "--append",
        ]
    )
    assert rc_b0 == 0

    b1_argv = [
        "score",
        "--run-id",
        "cli-b1",
        "--profile",
        "B1",
        "--manifest",
        str(m_path),
        "--interim-root",
        str(tmp_path / "data" / "interim"),
        "--events",
        str(b1_ev),
        "--cases-csv",
        str(cases_csv),
        "--append",
    ]
    # Run B1 twice to verify idempotent --append (no duplicate rows)
    assert cli_main(b1_argv) == 0
    assert cli_main(b1_argv) == 0

    parsed_rows = read_cases_csv(cases_csv)
    assert len(parsed_rows) == 4
    b1_pos = next(r for r in parsed_rows if r.run_id == "cli-b1" and r.case_id == "N1-POS-01")
    assert b1_pos.matched_event_ids == ["w-1", "w-2"]

    metrics_csv = tmp_path / "reports" / "metrics_b0_b1.csv"
    comp_json = tmp_path / "reports" / "comparison_b0_b1.json"
    rc_cmp = cli_main(
        [
            "compare",
            "--b0-report",
            str(tmp_path / "data" / "interim" / "cli-b0" / "oracle_report.json"),
            "--b1-report",
            str(tmp_path / "data" / "interim" / "cli-b1" / "oracle_report.json"),
            "--metrics-csv",
            str(metrics_csv),
            "--comparison-json",
            str(comp_json),
        ]
    )
    assert rc_cmp == 0
    assert metrics_csv.is_file()
    assert comp_json.is_file()
