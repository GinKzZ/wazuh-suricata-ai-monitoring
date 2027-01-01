"""Unit tests for ai.verifier."""

import json

from ai.verifier import summarize_verifications, verify_response

SAMPLE_LOG = (
    '{"source_record_id": "alert_101", "evidence": "GET /../../etc/passwd HTTP/1.1", "src_ip": "10.10.0.20"}'
)


def _valid_payload() -> dict:
    return {
        "summary_vi": "Phát hiện yêu cầu vượt thư mục qua HTTP.",
        "evidence_ids": ["alert_101"],
        "evidence_quotes": ["GET /../../etc/passwd HTTP/1.1"],
        "verification_steps": ["Kiểm tra eve.json và PCAP gốc."],
        "suggested_fix": ["Chặn chuỗi ../ tại web server."],
        "unknowns": ["Chưa có mã trạng thái phản hồi từ backend."],
    }


def test_verify_response_passes_exact_match() -> None:
    res = verify_response(_valid_payload(), SAMPLE_LOG, ["alert_101"], profile_id="N1_POS_01")
    assert res.passed is True
    assert res.schema_valid is True
    assert res.ids_valid is True
    assert res.quotes_valid is True
    assert res.errors == []


def test_verify_response_handles_markdown_fences() -> None:
    fenced = f"```json\n{json.dumps(_valid_payload(), ensure_ascii=False)}\n```"
    res = verify_response(fenced, SAMPLE_LOG, ["alert_101"], profile_id="N1_POS_01")
    assert res.passed is True


def test_verify_response_matches_unescaped_quotes_and_backslashes() -> None:
    raw_evidence = r'GET /search?q="OR 1=1" ..\etc\passwd HTTP/1.1'
    serialized_log = json.dumps({"source_record_id": "alert_esc", "evidence": raw_evidence})
    payload = _valid_payload()
    payload["evidence_ids"] = ["alert_esc"]
    payload["evidence_quotes"] = [raw_evidence]
    res = verify_response(
        payload,
        serialized_log,
        ["alert_esc"],
        profile_id="N2_ESC",
        evidence_texts=[raw_evidence],
    )
    assert res.passed is True


def test_verify_response_rejects_empty_citations_on_alert_profile() -> None:
    empty = _valid_payload()
    empty["evidence_ids"] = []
    empty["evidence_quotes"] = []
    res = verify_response(
        empty,
        SAMPLE_LOG,
        ["alert_101"],
        profile_id="N1_EMPTY",
        evidence_texts=["GET /../../etc/passwd HTTP/1.1"],
    )
    assert res.passed is False
    assert res.ids_valid is False
    assert res.quotes_valid is False


def test_verify_response_rejects_short_or_metadata_only_quote() -> None:
    bad = _valid_payload()
    bad["evidence_quotes"] = ["GET"]
    res_short = verify_response(
        bad,
        SAMPLE_LOG,
        ["alert_101"],
        profile_id="N1_SHORT",
        evidence_texts=["GET /../../etc/passwd HTTP/1.1"],
    )
    assert res_short.passed is False
    assert res_short.quotes_valid is False

    meta = _valid_payload()
    meta["evidence_quotes"] = ["10.10.0.20"]
    res_meta = verify_response(
        meta,
        SAMPLE_LOG,
        ["alert_101"],
        profile_id="N1_META",
        evidence_texts=["GET /../../etc/passwd HTTP/1.1"],
    )
    assert res_meta.passed is False
    assert res_meta.quotes_valid is False


def test_verify_response_allows_empty_citations_for_no_alert_profile() -> None:
    no_alert = _valid_payload()
    no_alert["evidence_ids"] = []
    no_alert["evidence_quotes"] = []
    res = verify_response(no_alert, '{"events": []}', [], profile_id="EMPTY_01", evidence_texts=[])
    assert res.passed is True


def test_verify_response_rejects_missing_field_and_extra_field() -> None:
    bad = _valid_payload()
    del bad["unknowns"]
    bad["extra"] = "not allowed"
    res = verify_response(bad, SAMPLE_LOG, ["alert_101"], profile_id="N1_BAD")
    assert res.passed is False
    assert res.schema_valid is False


def test_verify_response_rejects_fabricated_id() -> None:
    bad = _valid_payload()
    bad["evidence_ids"] = ["alert_101", "fake_999"]
    res = verify_response(bad, SAMPLE_LOG, ["alert_101"], profile_id="N1_FAKE_ID")
    assert res.passed is False
    assert res.ids_valid is False
    assert res.invalid_ids == ["fake_999"]


def test_verify_response_rejects_non_verbatim_quote() -> None:
    bad = _valid_payload()
    bad["evidence_quotes"] = ["GET /../../../etc/shadow HTTP/1.1"]
    res = verify_response(bad, SAMPLE_LOG, ["alert_101"], profile_id="N1_FAKE_QUOTE")
    assert res.passed is False
    assert res.quotes_valid is False
    assert res.unmatched_quotes == ["GET /../../../etc/shadow HTTP/1.1"]


def test_summarize_verifications_rates() -> None:
    r1 = verify_response(_valid_payload(), SAMPLE_LOG, ["alert_101"], profile_id="p1")
    bad_q = _valid_payload()
    bad_q["evidence_quotes"] = ["nonexistent"]
    r2 = verify_response(bad_q, SAMPLE_LOG, ["alert_101"], profile_id="p2")

    summary = summarize_verifications([r1, r2])
    assert summary.total == 2
    assert summary.passed == 1
    assert summary.pass_rate == 0.5
    assert summary.fabricated_quote_rate == 0.5
    assert summary.invalid_id_rate == 0.0
