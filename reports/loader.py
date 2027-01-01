"""Artifact loader for the Streamlit reporting dashboard."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd
from pydantic import ValidationError

from ai.models import TriageOutputRecord


@dataclass
class ReportBundle:
    """Loaded project artifacts for the reporting dashboard."""

    is_sample_mode: bool
    events_df: pd.DataFrame
    metrics_df: pd.DataFrame
    manifests_by_case: dict[str, dict[str, Any]]
    ai_outputs: list[TriageOutputRecord]
    cases_df: pd.DataFrame = field(default_factory=pd.DataFrame)
    comparison_data: dict[str, Any] | None = None
    load_errors: list[str] = field(default_factory=list)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _read_manifests(manifests_dir: Path) -> dict[str, dict[str, Any]]:
    if not manifests_dir.exists():
        return {}
    result: dict[str, dict[str, Any]] = {}
    for mfile in sorted(manifests_dir.glob("*.json")):
        data: Any = json.loads(mfile.read_text(encoding="utf-8"))
        for item in data if isinstance(data, list) else data.get("cases", [data]):
            if isinstance(item, dict) and item.get("case_id"):
                result[str(item["case_id"])] = item
    return result


def _read_ai_outputs(outputs_dir: Path) -> tuple[list[TriageOutputRecord], list[str]]:
    if not outputs_dir.exists():
        return [], []
    records: list[TriageOutputRecord] = []
    errors: list[str] = []
    for ofile in sorted(outputs_dir.glob("*.json")):
        try:
            records.append(TriageOutputRecord.model_validate_json(ofile.read_text(encoding="utf-8")))
        except (ValidationError, json.JSONDecodeError, OSError) as exc:
            errors.append(f"{ofile.name}: {exc}")
    return records, errors


def _read_csv_df(path: Path) -> pd.DataFrame:
    if not path.exists() or path.stat().st_size == 0:
        return pd.DataFrame()
    return pd.read_csv(path)


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    if not path.exists() or path.stat().st_size == 0:
        return None
    data: Any = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else None


def _row_stats(row: pd.Series, prefix: str) -> dict[str, float | int]:
    tp = int(row.get(f"{prefix}_tp", 0))
    fp = int(row.get(f"{prefix}_fp", 0))
    fn = int(row.get(f"{prefix}_fn_total", 0))
    tn = int(row.get(f"{prefix}_tn_verified", 0))
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": prec, "recall": rec, "f1": f1}


def build_b0_b1_overview(metrics_df: pd.DataFrame) -> dict[str, dict[str, float | int]]:
    """Extract overall B0 and B1 stats from K's wide oracle comparison CSV."""
    empty: dict[str, float | int] = {
        "tp": 0,
        "fp": 0,
        "fn": 0,
        "tn": 0,
        "precision": 0.0,
        "recall": 0.0,
        "f1": 0.0,
    }
    if metrics_df.empty or "scope" not in metrics_df.columns:
        return {"B0": dict(empty), "B1": dict(empty)}

    all_rows = metrics_df[metrics_df["scope"].astype(str).str.upper() == "ALL"]
    if all_rows.empty:
        return {"B0": dict(empty), "B1": dict(empty)}
    src = all_rows.iloc[0]
    return {"B0": _row_stats(src, "b0"), "B1": _row_stats(src, "b1")}


def build_family_chart_df(metrics_df: pd.DataFrame) -> pd.DataFrame:
    """Build family-indexed B0 vs B1 Precision/Recall (%) DataFrame for charting."""
    if metrics_df.empty or "scope" not in metrics_df.columns:
        return pd.DataFrame()
    rows: list[dict[str, Any]] = []
    for _, r in metrics_df.iterrows():
        scope = str(r["scope"])
        if scope.upper() == "ALL":
            continue
        b0, b1 = _row_stats(r, "b0"), _row_stats(r, "b1")
        rows.append(
            {
                "family": scope,
                "B0 Precision (%)": round(float(b0["precision"]) * 100, 1),
                "B1 Precision (%)": round(float(b1["precision"]) * 100, 1),
                "B0 Recall (%)": round(float(b0["recall"]) * 100, 1),
                "B1 Recall (%)": round(float(b1["recall"]) * 100, 1),
            }
        )
    return pd.DataFrame(rows).set_index("family") if rows else pd.DataFrame()


def summarize_ai_outputs(
    ai_outputs: list[TriageOutputRecord],
) -> tuple[dict[str, Any], pd.DataFrame]:
    """Compute overall verifier error rates, token totals, and per-model summary."""
    total = len(ai_outputs)
    if total == 0:
        return {
            "total": 0,
            "passed": 0,
            "pass_rate": 0.0,
            "schema_error_rate": 0.0,
            "invalid_id_rate": 0.0,
            "fabricated_quote_rate": 0.0,
            "api_error_count": 0,
            "total_tokens": 0,
        }, pd.DataFrame()

    passed = schema_fails = id_fails = quote_fails = api_errors = total_tokens = 0
    by_model: dict[str, dict[str, Any]] = {}
    for rec in ai_outputs:
        ver = rec.verification
        tokens = rec.prompt_tokens + rec.completion_tokens
        passed += int(ver.passed)
        schema_fails += int(not ver.schema_valid)
        id_fails += int(not ver.ids_valid)
        quote_fails += int(not ver.quotes_valid)
        api_errors += int(bool(rec.api_error))
        total_tokens += tokens

        bucket = by_model.setdefault(
            rec.model or "unknown",
            {
                "model": rec.model or "unknown",
                "runs": 0,
                "passed": 0,
                "schema_errors": 0,
                "id_errors": 0,
                "quote_errors": 0,
                "total_tokens": 0,
                "total_latency_ms": 0,
            },
        )
        bucket["runs"] += 1
        bucket["passed"] += int(ver.passed)
        bucket["schema_errors"] += int(not ver.schema_valid)
        bucket["id_errors"] += int(not ver.ids_valid)
        bucket["quote_errors"] += int(not ver.quotes_valid)
        bucket["total_tokens"] += tokens
        bucket["total_latency_ms"] += rec.latency_ms

    summary: dict[str, Any] = {
        "total": total,
        "passed": passed,
        "pass_rate": round(passed / total, 4),
        "schema_error_rate": round(schema_fails / total, 4),
        "invalid_id_rate": round(id_fails / total, 4),
        "fabricated_quote_rate": round(quote_fails / total, 4),
        "api_error_count": api_errors,
        "total_tokens": total_tokens,
    }
    rows = [
        {
            "model": b["model"],
            "runs": b["runs"],
            "passed": b["passed"],
            "pass_rate": f"{b['passed'] / b['runs']:.1%}",
            "schema_errors": b["schema_errors"],
            "id_errors": b["id_errors"],
            "quote_errors": b["quote_errors"],
            "total_tokens": b["total_tokens"],
            "avg_latency_ms": round(b["total_latency_ms"] / b["runs"], 1),
        }
        for b in sorted(by_model.values(), key=lambda x: x["model"])
    ]
    return summary, pd.DataFrame(rows)


def load_report_bundle(
    *,
    events_path: Path = Path("data/processed/events.jsonl"),
    metrics_path: Path = Path("reports/metrics_b0_b1.csv"),
    comparison_path: Path = Path("reports/comparison_b0_b1.json"),
    cases_path: Path = Path("data/processed/cases.csv"),
    manifests_dir: Path = Path("manifests"),
    outputs_dir: Path = Path("ai/outputs"),
    sample_dir: Path = Path("tests/fixtures"),
    prefer_sample: bool = False,
) -> ReportBundle:
    """Load real pipeline outputs, falling back to sample fixtures when none exist."""
    real_events = _read_jsonl(events_path)
    real_metrics = _read_csv_df(metrics_path)
    real_comparison = _read_json_dict(comparison_path)
    real_cases = _read_csv_df(cases_path)
    real_outputs, real_errors = _read_ai_outputs(outputs_dir)
    real_manifests = _read_manifests(manifests_dir)

    has_real = bool(
        real_events or not real_metrics.empty or not real_cases.empty or real_outputs or real_errors
    )
    if prefer_sample or (not has_real and sample_dir.exists()):
        sample_outputs, sample_errors = _read_ai_outputs(sample_dir / "ai_outputs")
        return ReportBundle(
            is_sample_mode=True,
            events_df=pd.DataFrame(_read_jsonl(sample_dir / "sample_events.jsonl")),
            metrics_df=_read_csv_df(sample_dir / "sample_metrics_b0_b1.csv"),
            manifests_by_case=_read_manifests(sample_dir / "manifests"),
            ai_outputs=sample_outputs,
            load_errors=sample_errors,
        )

    return ReportBundle(
        is_sample_mode=False,
        events_df=pd.DataFrame(real_events),
        metrics_df=real_metrics,
        manifests_by_case=real_manifests,
        ai_outputs=real_outputs,
        cases_df=real_cases,
        comparison_data=real_comparison,
        load_errors=real_errors,
    )
