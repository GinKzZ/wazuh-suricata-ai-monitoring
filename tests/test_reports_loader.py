"""Unit tests for reports.loader."""

from pathlib import Path

from ai.models import TriageOutputRecord, VerificationResult
from reports.loader import (
    build_b0_b1_overview,
    build_family_chart_df,
    load_report_bundle,
    summarize_ai_outputs,
)


def test_load_report_bundle_falls_back_to_sample_when_real_empty(tmp_path: Path) -> None:
    bundle = load_report_bundle(
        events_path=tmp_path / "missing_events.jsonl",
        metrics_path=tmp_path / "missing_metrics.csv",
        manifests_dir=tmp_path / "manifests",
        outputs_dir=tmp_path / "outputs",
        sample_dir=Path("tests/fixtures"),
    )
    assert bundle.is_sample_mode is True
    assert not bundle.events_df.empty
    assert not bundle.metrics_df.empty
    assert "scope" in bundle.metrics_df.columns
    assert "b0_tp" in bundle.metrics_df.columns
    assert "b1_tp" in bundle.metrics_df.columns
    assert len(bundle.ai_outputs) == 1


def test_load_report_bundle_prefers_real_data_when_present(tmp_path: Path) -> None:
    events_file = tmp_path / "events.jsonl"
    events_file.write_text('{"case_id": "REAL_01", "rule_id": "100101"}\n', encoding="utf-8")

    bundle = load_report_bundle(
        events_path=events_file,
        metrics_path=tmp_path / "missing_metrics.csv",
        manifests_dir=tmp_path / "manifests",
        outputs_dir=tmp_path / "outputs",
        sample_dir=Path("tests/fixtures"),
    )
    assert bundle.is_sample_mode is False
    assert list(bundle.events_df["case_id"]) == ["REAL_01"]


def test_streamlit_app_renders_without_error() -> None:
    from streamlit.testing.v1 import AppTest

    app_path = Path(__file__).resolve().parent.parent / "reports" / "app.py"
    at = AppTest.from_file(app_path)
    at.run(timeout=15)
    assert not at.exception
    assert len(at.title) == 1
    assert "Wazuh, Suricata" in at.title[0].value


def test_summarize_ai_outputs_groups_by_model() -> None:
    summary, per_model_df = summarize_ai_outputs(
        [
            TriageOutputRecord(
                profile_id="p1",
                case_id="c1",
                family="N1",
                runbook_key="full_runbook",
                run_index=1,
                provider="openai",
                model="gpt-6-luna",
                prompt_tokens=100,
                completion_tokens=20,
                latency_ms=400,
                verification=VerificationResult(
                    profile_id="p1",
                    passed=True,
                    schema_valid=True,
                    ids_valid=True,
                    quotes_valid=True,
                ),
            ),
            TriageOutputRecord(
                profile_id="p2",
                case_id="c2",
                family="N1",
                runbook_key="full_runbook",
                run_index=1,
                provider="gemini",
                model="gemini-3.5-flash-lite",
                prompt_tokens=100,
                completion_tokens=20,
                latency_ms=0,
                verification=VerificationResult(
                    profile_id="p2",
                    passed=False,
                    schema_valid=True,
                    ids_valid=False,
                    quotes_valid=True,
                ),
            ),
        ]
    )
    assert summary["total"] == 2
    assert summary["passed"] == 1
    assert summary["invalid_id_rate"] == 0.5
    assert list(per_model_df["model"]) == ["gemini-3.5-flash-lite", "gpt-6-luna"]


def test_load_report_bundle_preserves_pipeline_wide_metrics_csv(tmp_path: Path) -> None:
    metrics_file = tmp_path / "metrics_b0_b1.csv"
    metrics_file.write_text(
        "\n".join(
            [
                "scope,b0_run_id,b1_run_id,b0_tp,b0_fp,b0_fn_total,b0_tn_verified,b1_tp,b1_fp,b1_fn_total,b1_tn_verified",
                "ALL,b0-test-001,b1-test-001,10,3,6,13,16,0,0,16",
                "N1,b0-test-001,b1-test-001,3,1,1,3,4,0,0,4",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    bundle = load_report_bundle(
        events_path=tmp_path / "missing.jsonl",
        metrics_path=metrics_file,
        manifests_dir=tmp_path / "manifests",
        outputs_dir=tmp_path / "outputs",
        sample_dir=Path("tests/fixtures"),
    )
    assert bundle.is_sample_mode is False
    assert "scope" in bundle.metrics_df.columns
    assert "b0_tp" in bundle.metrics_df.columns
    assert "TP" not in bundle.metrics_df.columns

    overview = build_b0_b1_overview(bundle.metrics_df)
    assert overview["B0"]["tp"] == 10
    assert overview["B1"]["tp"] == 16
    assert overview["B1"]["precision"] == 1.0

    chart_df = build_family_chart_df(bundle.metrics_df)
    assert list(chart_df.index) == ["N1"]
    assert chart_df.loc["N1", "B1 Precision (%)"] == 100.0


def test_load_report_bundle_skips_corrupt_ai_output(tmp_path: Path) -> None:
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir()
    (outputs_dir / "broken.json").write_text("{not valid json", encoding="utf-8")

    bundle = load_report_bundle(
        events_path=tmp_path / "missing.jsonl",
        metrics_path=tmp_path / "missing.csv",
        manifests_dir=tmp_path / "manifests",
        outputs_dir=outputs_dir,
        sample_dir=Path("tests/fixtures"),
    )
    assert bundle.is_sample_mode is False
    assert bundle.ai_outputs == []
    assert len(bundle.load_errors) == 1
    assert "broken.json" in bundle.load_errors[0]
