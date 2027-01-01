"""Streamlit SOC Evaluation & Grounded AI Triage Dashboard."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import streamlit as st  # noqa: E402

from ai.models import TriageOutputRecord  # noqa: E402
from reports.loader import (  # noqa: E402
    build_b0_b1_overview,
    build_family_chart_df,
    load_report_bundle,
    summarize_ai_outputs,
)


def _render_triage_card(rec: TriageOutputRecord) -> None:
    ver = rec.verification

    with st.container(border=True):
        meta_cols = st.columns([2, 1, 2, 2])
        meta_cols[0].markdown(f"**Model:** `{rec.model}`")
        meta_cols[1].markdown(f"**Lần chạy:** `{rec.run_index}`")
        meta_cols[2].markdown(f"**Provider:** `{rec.provider}`")
        meta_cols[3].markdown(
            f"**Tokens:** `{rec.prompt_tokens + rec.completion_tokens}` · **Độ trễ:** `{rec.latency_ms} ms`"
        )

        if rec.api_error:
            st.error(f"Lỗi gọi API: {rec.api_error}")
        elif ver.passed:
            st.success("Kiểm định trích dẫn & Schema: ĐẠT (100% khớp nguyên văn)")
        else:
            st.error(f"Kiểm định trích dẫn & Schema: KHÔNG ĐẠT — {ver.errors}")

        if rec.response is not None:
            resp = rec.response
            st.markdown(f"**Tóm tắt sự cố:** {resp.summary_vi}")

            c_ev, c_steps = st.columns(2)
            with c_ev:
                st.markdown("**ID bằng chứng đã viện dẫn**")
                if resp.evidence_ids:
                    st.markdown(", ".join(f"`{eid}`" for eid in resp.evidence_ids))
                else:
                    st.caption("Không có.")

                st.markdown("**Trích dẫn nguyên văn**")
                if resp.evidence_quotes:
                    for quote in resp.evidence_quotes:
                        st.code(quote, language="text")
                else:
                    st.caption("Không có.")

            with c_steps:
                st.markdown("**Các bước xác minh**")
                for step in resp.verification_steps:
                    st.markdown(f"- {step}")

                st.markdown("**Đề xuất khắc phục thủ công**")
                for fix in resp.suggested_fix:
                    st.markdown(f"- {fix}")

                st.markdown("**Điểm chưa rõ / giới hạn**")
                for unk in resp.unknowns:
                    st.markdown(f"- {unk}")

            with st.expander("Xem JSON phản hồi gốc"):
                st.json(resp.model_dump())
        elif rec.raw_response:
            st.code(rec.raw_response, language="text")


def _render_comparison_changes(comp: dict[str, Any]) -> None:
    sections = [
        ("Cải thiện FN → TP", comp.get("improved_fn_to_tp", [])),
        ("Cải thiện FP → TN", comp.get("improved_fp_to_tn", [])),
        ("Suy giảm TP → FN", comp.get("regressed_tp_to_fn", [])),
        ("Suy giảm TN → FP", comp.get("regressed_tn_to_fp", [])),
    ]
    if not any(items for _, items in sections):
        return
    st.markdown("**Biến động từng ca giữa B0 và B1 (`comparison_b0_b1.json`)**")
    cols = st.columns(4)
    for col, (label, items) in zip(cols, sections, strict=True):
        with col:
            st.metric(label, len(items))
            if items:
                st.caption(", ".join(str(cid) for cid in items))


def main() -> None:
    st.set_page_config(
        page_title="Wazuh + Suricata + AI SOC Report",
        layout="wide",
    )
    st.title("Giám sát Cảnh báo An ninh: Wazuh, Suricata & Trợ lý AI")

    with st.sidebar:
        st.header("Nguồn dữ liệu")
        prefer_sample = st.checkbox(
            "Dùng dữ liệu mẫu phát triển (Sample Dev Fixtures)",
            value=False,
            help="Chỉ dùng để kiểm tra giao diện trước khi có dữ liệu thực từ VM1/VM2/VM3.",
        )

    bundle = load_report_bundle(prefer_sample=prefer_sample)

    if bundle.is_sample_mode:
        st.warning(
            "Đang hiển thị **DỮ LIỆU MẪU PHÁT TRIỂN** (`tests/fixtures/`). "
            "Không dùng dữ liệu mẫu này thay cho kết quả Wazuh/Suricata/API thật khi nộp báo cáo."
        )
    else:
        st.success("Đang hiển thị dữ liệu thực tế từ `data/processed/`, `reports/`, và `ai/outputs/`.")

    if bundle.load_errors:
        st.warning("Bỏ qua tệp JSON lỗi khi tải `ai/outputs/`:\n- " + "\n- ".join(bundle.load_errors))

    tab_metrics, tab_cases, tab_ai = st.tabs(
        ["Đối chứng B0 vs B1", "Chi tiết Ca & Bằng chứng", "Kiểm định AI & Chi phí"]
    )

    with tab_metrics:
        st.subheader("Bảng chỉ số phát hiện B0 (Baseline) vs B1 (Tuned)")
        if bundle.metrics_df.empty:
            st.info("Chưa có tệp `reports/metrics_b0_b1.csv` từ Oracle.")
        else:
            overview = build_b0_b1_overview(bundle.metrics_df)
            b0, b1 = overview["B0"], overview["B1"]

            k1, k2, k3, k4, k5, k6 = st.columns(6)
            k1.metric("TP (B1)", int(b1["tp"]), delta=int(b1["tp"]) - int(b0["tp"]))
            k2.metric(
                "FP (B1)",
                int(b1["fp"]),
                delta=int(b1["fp"]) - int(b0["fp"]),
                delta_color="inverse",
            )
            k3.metric(
                "FN (B1)",
                int(b1["fn"]),
                delta=int(b1["fn"]) - int(b0["fn"]),
                delta_color="inverse",
            )
            k4.metric(
                "Precision (B1)",
                f"{b1['precision']:.1%}",
                delta=f"{(b1['precision'] - b0['precision']) * 100:+.1f} pp",
            )
            k5.metric(
                "Recall (B1)",
                f"{b1['recall']:.1%}",
                delta=f"{(b1['recall'] - b0['recall']) * 100:+.1f} pp",
            )
            k6.metric(
                "F1 (B1)",
                f"{b1['f1']:.1%}",
                delta=f"{(b1['f1'] - b0['f1']) * 100:+.1f} pp",
            )

            chart_df = build_family_chart_df(bundle.metrics_df)
            if not chart_df.empty:
                c_left, c_right = st.columns(2)
                with c_left:
                    st.markdown("**Precision theo họ kịch bản (%)**")
                    st.bar_chart(
                        chart_df[["B0 Precision (%)", "B1 Precision (%)"]],
                        stack=False,
                        height=260,
                    )
                with c_right:
                    st.markdown("**Recall theo họ kịch bản (%)**")
                    st.bar_chart(
                        chart_df[["B0 Recall (%)", "B1 Recall (%)"]],
                        stack=False,
                        height=260,
                    )

            st.markdown("**Bảng số liệu chi tiết (`metrics_b0_b1.csv`)**")
            st.dataframe(bundle.metrics_df, width="stretch")

            if bundle.comparison_data:
                _render_comparison_changes(bundle.comparison_data)

    with tab_cases:
        st.subheader("Tra cứu từng ca kiểm thử (`case_id`)")
        case_ids: set[str] = set(bundle.manifests_by_case.keys())
        if not bundle.events_df.empty and "case_id" in bundle.events_df.columns:
            case_ids.update(str(x) for x in bundle.events_df["case_id"].dropna().unique())
        if not bundle.cases_df.empty and "case_id" in bundle.cases_df.columns:
            case_ids.update(str(x) for x in bundle.cases_df["case_id"].dropna().unique())
        for rec in bundle.ai_outputs:
            if rec.case_id:
                case_ids.add(rec.case_id)

        if not case_ids:
            st.info("Chưa có dữ liệu `case_id` nào để hiển thị.")
        else:
            sorted_ids = sorted(case_ids)
            ai_case_ids = sorted(r.case_id for r in bundle.ai_outputs if r.case_id in case_ids)
            default_idx = sorted_ids.index(ai_case_ids[0]) if ai_case_ids else 0
            selected_case = st.selectbox("Chọn case_id", sorted_ids, index=default_idx)

            manifest = bundle.manifests_by_case.get(selected_case)
            if manifest:
                with st.expander("Nhãn chuẩn & Checksum (Manifest)", expanded=False):
                    st.json(manifest)

            if not bundle.cases_df.empty and "case_id" in bundle.cases_df.columns:
                eval_rows = bundle.cases_df[bundle.cases_df["case_id"] == selected_case]
                if not eval_rows.empty:
                    st.markdown("**Kết quả chấm điểm Oracle (`cases.csv`)**")
                    st.dataframe(eval_rows, width="stretch")

            st.markdown("**Sự kiện đã chuẩn hóa (`events.jsonl`)**")
            if not bundle.events_df.empty and "case_id" in bundle.events_df.columns:
                sub_df = bundle.events_df[bundle.events_df["case_id"] == selected_case]
                if sub_df.empty:
                    st.info("Không có cảnh báo nào được ghi nhận cho ca này.")
                else:
                    st.dataframe(sub_df, width="stretch")
            else:
                st.info("Chưa có `events.jsonl`.")

            st.markdown("**Phân tích của Trợ lý AI & Kiểm định trích dẫn**")
            matching_ai = sorted(
                (r for r in bundle.ai_outputs if r.case_id == selected_case),
                key=lambda r: (r.model, r.run_index),
            )
            if not matching_ai:
                st.info("Chưa có phản hồi AI cho ca này.")
            else:
                for rec in matching_ai:
                    _render_triage_card(rec)

    with tab_ai:
        st.subheader("Tổng hợp kiểm định dẫn chứng & Tokens")
        if bundle.ai_outputs:
            summary, per_model_df = summarize_ai_outputs(bundle.ai_outputs)

            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Tổng phản hồi AI", summary["total"])
            c2.metric("Đạt kiểm định", f"{summary['passed']}/{summary['total']} ({summary['pass_rate']:.1%})")
            c3.metric("Tổng Tokens", f"{summary['total_tokens']:,}")
            c4.metric("Lỗi API", summary["api_error_count"])

            e1, e2, e3 = st.columns(3)
            e1.metric("Lỗi Schema", f"{summary['schema_error_rate']:.1%}")
            e2.metric("ID không hợp lệ", f"{summary['invalid_id_rate']:.1%}")
            e3.metric("Bịa trích dẫn", f"{summary['fabricated_quote_rate']:.1%}")

            if not per_model_df.empty:
                st.markdown("**So sánh theo Model**")
                st.dataframe(per_model_df, width="stretch")
        else:
            st.info("Chưa có kết quả phản hồi AI.")


if __name__ == "__main__":
    main()
