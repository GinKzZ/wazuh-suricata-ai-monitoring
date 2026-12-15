"""Unit tests for Stage 3 log normalizer (scripts/normalizer/)."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from scripts.collector.models import (
    CaseCollectionSummary,
    CollectedRawRecord,
    LogChannel,
)
from scripts.normalizer.cli import main as cli_main
from scripts.normalizer.dedup import deduplicate_events
from scripts.normalizer.mapper import extract_src_ip, map_raw_record
from scripts.normalizer.models import NormalizationIssue, NormalizationReport, NormalizerConfig
from scripts.normalizer.runner import normalize_run
from scripts.schemas import IngestWindow, NormalizedEvent, SourceType


def _make_collected(
    *,
    run_id: str = "run-b1-001",
    case_id: str = "N1-POS-01",
    log_channel: LogChannel = "wazuh_alerts",
    source_type_hint: SourceType = "suricata_eve",
    source_record_id: str = "wazuh-1733738405.100",
    event_time: datetime | None = None,
    ingest_time: datetime | None = None,
    raw_json: dict[str, Any],
    collector_mode: str = "batch",
) -> CollectedRawRecord:
    """Create a valid Stage 2 CollectedRawRecord fixture."""
    ev_ts = event_time or datetime(2026, 12, 9, 10, 0, 5, tzinfo=UTC)
    ing_ts = ingest_time or datetime(2026, 12, 14, 9, 0, 0, tzinfo=UTC)
    return CollectedRawRecord(
        run_id=run_id,
        config_profile="B1",
        case_id=case_id,
        collector_mode=collector_mode,  # type: ignore[arg-type]
        log_channel=log_channel,
        source_type_hint=source_type_hint,
        source_file="data/raw/sample.json",
        byte_offset=0,
        line_number=1,
        source_record_id=source_record_id,
        event_time=ev_ts,
        alert_time=ev_ts if log_channel == "wazuh_alerts" else None,
        ingest_time=ing_ts,
        raw_json=raw_json,
        raw_line=json.dumps(raw_json),
    )


def _write_interim_run(
    tmp_path: Path,
    run_id: str,
    records: list[CollectedRawRecord | str],
    summaries: list[CaseCollectionSummary] | None = None,
) -> Path:
    """Write Stage 2 interim files under tmp_path/data/interim/<run_id>/."""
    run_dir = tmp_path / "data" / "interim" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    rec_lines = [
        item if isinstance(item, str) else item.model_dump_json() for item in records
    ]
    (run_dir / "collected_records.jsonl").write_text(
        "".join(f"{line}\n" for line in rec_lines),
        encoding="utf-8",
    )

    if summaries is not None:
        (run_dir / "case_summaries.jsonl").write_text(
            "".join(f"{s.model_dump_json()}\n" for s in summaries),
            encoding="utf-8",
        )
    return run_dir


def _read_events(path: Path) -> list[NormalizedEvent]:
    """Read and validate NormalizedEvent lines from events.jsonl."""
    return [
        NormalizedEvent.model_validate_json(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_map_suricata_eve_alert_extracts_all_10_fields() -> None:
    raw = {
        "timestamp": "2026-12-09T10:00:05.123456+0000",
        "flow_id": 8821,
        "event_type": "alert",
        "src_ip": "10.0.0.2",
        "http": {
            "http_method": "GET",
            "url": "/download?file=../../canary.txt",
            "protocol": "HTTP/1.1",
        },
        "alert": {
            "signature_id": 9100001,
            "signature": "Lab N1 HTTP Path Traversal",
        },
    }
    rec = _make_collected(
        log_channel="suricata_eve",
        source_record_id="eve-8821-0",
        raw_json=raw,
    )
    res = map_raw_record(rec)

    assert res.status == "mapped"
    assert res.candidate is not None
    ev = res.candidate.event
    assert ev.run_id == "run-b1-001"
    assert ev.case_id == "N1-POS-01"
    assert ev.source_record_id == "eve-8821-0"
    assert ev.source_type == "suricata_eve"
    assert ev.rule_id == "9100001"
    assert ev.src_ip == "10.0.0.2"
    assert ev.event_time != ev.ingest_time
    assert "GET /download?file=../../canary.txt HTTP/1.1" in ev.evidence
    assert "Lab N1 HTTP Path Traversal" in ev.evidence
    assert ev.collector_mode == "batch"


def test_skip_non_alert_suricata_eve_telemetry() -> None:
    for ev_type in ("flow", "http", "stats", "dns"):
        rec = _make_collected(
            case_id="N1-NEG-01",
            log_channel="suricata_eve",
            source_record_id=f"eve-{ev_type}-0",
            raw_json={"timestamp": "2026-12-09T10:00:05+0000", "event_type": ev_type},
        )
        res = map_raw_record(rec)
        assert res.status == "skipped_non_alert"
        assert res.candidate is None
        assert res.issue is None


def test_map_wazuh_forwarded_suricata_unwraps_signature_id() -> None:
    raw = {
        "timestamp": "2026-12-14T08:00:00.000+0000",
        "id": "1733738405.202",
        "rule": {"id": "86601", "groups": ["ids", "suricata"], "description": "Suricata: Alert"},
        "data": {
            "timestamp": "2026-12-09T10:01:05.000000+0000",
            "event_type": "alert",
            "src_ip": "10.0.0.7",
            "http": {"http_method": "GET", "url": "/search?q=' OR 1=1--", "protocol": "HTTP/1.1"},
            "alert": {"signature_id": 9100002, "signature": "Lab N2 SQLi Pattern"},
        },
    }
    rec = _make_collected(
        case_id="N2-POS-01",
        log_channel="wazuh_alerts",
        source_record_id="wazuh-1733738405.202",
        raw_json=raw,
    )
    res = map_raw_record(rec)

    assert res.status == "mapped"
    assert res.candidate is not None
    assert res.candidate.event.source_type == "suricata_eve"
    assert res.candidate.event.rule_id == "9100002"
    assert res.candidate.event.src_ip == "10.0.0.7"
    assert "/search?q=' OR 1=1--" in res.candidate.event.evidence


def test_map_wazuh_custom_rule_preserves_custom_rule_id() -> None:
    raw = {
        "timestamp": "2026-12-14T08:00:00.000+0000",
        "id": "1733738405.303",
        "rule": {
            "id": "100301",
            "groups": ["ids", "suricata", "custom"],
            "description": "Custom Wazuh Suricata correlation",
        },
        "data": {
            "event_type": "alert",
            "src_ip": "10.0.0.8",
            "alert": {"signature_id": 9100001, "signature": "Lab N1"},
        },
    }
    rec = _make_collected(
        log_channel="wazuh_alerts",
        source_record_id="wazuh-1733738405.303",
        raw_json=raw,
    )
    res = map_raw_record(rec)

    assert res.status == "mapped"
    assert res.candidate is not None
    assert res.candidate.event.rule_id == "100301"


def test_map_wazuh_fim_event_without_src_ip() -> None:
    raw = {
        "timestamp": "2026-12-09T10:03:00.000+0000",
        "id": "1733738580.550",
        "rule": {
            "id": "550",
            "groups": ["ossec", "syscheck"],
            "description": "Integrity checksum changed.",
        },
        "syscheck": {
            "event": "modified",
            "path": "/opt/lab_fim/secret.conf",
            "sha256_after": "9f86d081884c7d659a2feaa0c55ad015",
        },
    }
    rec = _make_collected(
        case_id="H1-POS-01",
        log_channel="wazuh_alerts",
        source_type_hint="wazuh_fim",
        source_record_id="wazuh-1733738580.550",
        raw_json=raw,
    )
    res = map_raw_record(rec)

    assert res.status == "mapped"
    assert res.candidate is not None
    ev = res.candidate.event
    assert ev.source_type == "wazuh_fim"
    assert ev.rule_id == "550"
    assert ev.src_ip is None
    assert "/opt/lab_fim/secret.conf" in ev.evidence
    assert "Integrity checksum changed." in ev.evidence


def test_map_wazuh_ssh_auth_extracts_nested_and_fallback_src_ip() -> None:
    # Branch 1: data.srcip present
    raw_nested = {
        "timestamp": "2026-12-09T10:05:12.000+0000",
        "id": "1733738712.1",
        "rule": {
            "id": "5763",
            "groups": ["syslog", "sshd", "authentication_failures"],
            "description": "sshd: brute force trying to get access to the system.",
        },
        "data": {"srcip": "10.0.0.5", "dstuser": "labuser"},
        "full_log": (
            "Dec  9 10:05:12 vm1 sshd[2140]: Failed password for labuser "
            "from 10.0.0.5 port 51234 ssh2"
        ),
    }
    res1 = map_raw_record(
        _make_collected(
            case_id="H2-POS-01",
            source_type_hint="ssh_auth",
            source_record_id="wazuh-1733738712.1",
            raw_json=raw_nested,
        )
    )
    assert res1.status == "mapped"
    assert res1.candidate is not None
    assert res1.candidate.event.source_type == "ssh_auth"
    assert res1.candidate.event.src_ip == "10.0.0.5"
    assert "Failed password for labuser from 10.0.0.5" in res1.candidate.event.evidence

    # Branch 2: data.srcip missing, fallback regex from full_log
    raw_fallback = {
        "timestamp": "2026-12-09T10:05:15.000+0000",
        "id": "1733738715.2",
        "rule": {"id": "100201", "groups": ["sshd"], "description": "Lab H2 SSH burst"},
        "full_log": (
            "Dec  9 10:05:15 vm1 sshd[2155]: Failed password for lab "
            "from 10.0.0.9 port 42222 ssh2"
        ),
    }
    res2 = map_raw_record(
        _make_collected(
            case_id="H2-POS-01",
            source_type_hint="ssh_auth",
            source_record_id="wazuh-1733738715.2",
            raw_json=raw_fallback,
        )
    )
    assert res2.status == "mapped"
    assert res2.candidate is not None
    assert res2.candidate.event.src_ip == "10.0.0.9"


def test_src_ip_preserves_loopback_and_rejects_placeholders() -> None:
    assert extract_src_ip({"src_ip": "127.0.0.1"}, "suricata_eve") == "127.0.0.1"
    assert extract_src_ip({"src_ip": "::1"}, "suricata_eve") == "::1"
    assert extract_src_ip({"data": {"srcip": "10.0.0.4:55123"}}, "wazuh_alert") == "10.0.0.4"
    for bad in ("", "-", "none", "null", "unknown", "not-an-ip"):
        assert extract_src_ip({"src_ip": bad}, "suricata_eve") is None


def test_cross_source_dedup_keeps_wazuh_and_enriches_from_suricata_eve(tmp_path: Path) -> None:
    eve_rec = _make_collected(
        log_channel="suricata_eve",
        source_record_id="eve-8821-0",
        event_time=datetime(2026, 12, 9, 10, 0, 5, 123456, tzinfo=UTC),
        raw_json={
            "timestamp": "2026-12-09T10:00:05.123456+0000",
            "flow_id": 8821,
            "event_type": "alert",
            "src_ip": "10.0.0.2",
            "http": {
                "http_method": "GET",
                "url": "/download?file=../../canary.txt",
                "protocol": "HTTP/1.1",
            },
            "alert": {"signature_id": 9100001, "signature": "Lab N1 HTTP Path Traversal"},
        },
    )
    wazuh_rec = _make_collected(
        log_channel="wazuh_alerts",
        source_record_id="wazuh-1733738405.10",
        event_time=datetime(2026, 12, 9, 10, 0, 5, 0, tzinfo=UTC),
        raw_json={
            "timestamp": "2026-12-14T09:00:00.000+0000",
            "id": "1733738405.10",
            "rule": {"id": "86601", "groups": ["ids", "suricata"], "description": "Suricata"},
            "data": {
                "timestamp": "2026-12-09T10:00:05.000000+0000",
                "flow_id": 8821,
                "event_type": "alert",
                "alert": {"signature_id": 9100001, "signature": "Lab N1"},
            },
        },
    )

    _write_interim_run(tmp_path, "run-xsrc", [eve_rec, wazuh_rec])
    out_path = tmp_path / "data" / "processed" / "events.jsonl"
    report = normalize_run(
        NormalizerConfig(
            run_id="run-xsrc",
            interim_root=tmp_path / "data" / "interim",
            output_path=out_path,
        )
    )

    assert report.events_written == 1
    assert report.duplicates_removed == 1
    assert len(report.merged_pairs) == 1
    assert report.merged_pairs[0].kept_source_record_id == "wazuh-1733738405.10"
    assert report.merged_pairs[0].dropped_source_record_id == "eve-8821-0"
    assert report.merged_pairs[0].reason == "cross_source_suricata_wazuh"

    events = _read_events(out_path)
    assert len(events) == 1
    assert events[0].source_record_id == "wazuh-1733738405.10"
    assert events[0].src_ip == "10.0.0.2"
    assert "GET /download?file=../../canary.txt HTTP/1.1" in events[0].evidence
    assert events[0].event_time.microsecond == 123456


def test_intra_case_burst_dedup_collapses_repeated_same_target_alerts() -> None:
    fim_1 = map_raw_record(
        _make_collected(
            case_id="H1-POS-01",
            source_type_hint="wazuh_fim",
            source_record_id="wazuh-fim-1",
            event_time=datetime(2026, 12, 9, 10, 3, 0, 0, tzinfo=UTC),
            raw_json={
                "rule": {"id": "550", "groups": ["syscheck"], "description": "FIM modified"},
                "syscheck": {"event": "modified", "path": "/opt/lab_fim/a.txt"},
            },
        )
    ).candidate
    fim_2 = map_raw_record(
        _make_collected(
            case_id="H1-POS-01",
            source_type_hint="wazuh_fim",
            source_record_id="wazuh-fim-2",
            event_time=datetime(2026, 12, 9, 10, 3, 0, 400000, tzinfo=UTC),
            raw_json={
                "rule": {"id": "550", "groups": ["syscheck"], "description": "FIM modified"},
                "syscheck": {"event": "modified", "path": "/opt/lab_fim/a.txt"},
            },
        )
    ).candidate

    ssh_single = map_raw_record(
        _make_collected(
            case_id="H2-POS-01",
            source_type_hint="ssh_auth",
            source_record_id="wazuh-ssh-1",
            event_time=datetime(2026, 12, 9, 10, 5, 0, tzinfo=UTC),
            raw_json={
                "rule": {"id": "5716", "groups": ["sshd"], "description": "SSH auth failed"},
                "data": {"srcip": "10.0.0.5", "dstuser": "lab"},
                "full_log": "Failed password for lab from 10.0.0.5 port 1111 ssh2",
            },
        )
    ).candidate
    ssh_burst = map_raw_record(
        _make_collected(
            case_id="H2-POS-01",
            source_type_hint="ssh_auth",
            source_record_id="wazuh-ssh-2",
            event_time=datetime(2026, 12, 9, 10, 5, 1, tzinfo=UTC),
            raw_json={
                "rule": {"id": "5763", "groups": ["sshd"], "description": "SSH brute force"},
                "data": {"srcip": "10.0.0.5", "dstuser": "lab"},
                "full_log": "Failed password for lab from 10.0.0.5 port 1112 ssh2",
            },
        )
    ).candidate

    assert fim_1 and fim_2 and ssh_single and ssh_burst
    res = deduplicate_events(
        [fim_1, fim_2, ssh_single, ssh_burst],
        mode="cross_and_burst",
        intra_case_window_sec=5.0,
    )

    assert len(res.events) == 3
    assert res.duplicates_removed == 1
    assert [e.rule_id for e in res.events] == ["550", "5716", "5763"]


def test_dedup_does_not_merge_across_different_cases() -> None:
    c1 = map_raw_record(
        _make_collected(
            case_id="N1-POS-01",
            log_channel="suricata_eve",
            source_record_id="eve-1-0",
            raw_json={
                "event_type": "alert",
                "src_ip": "10.0.0.2",
                "http": {"http_method": "GET", "url": "/../canary.txt", "protocol": "HTTP/1.1"},
                "alert": {"signature_id": 9100001, "signature": "Traversal"},
            },
        )
    ).candidate
    c2 = map_raw_record(
        _make_collected(
            case_id="N1-POS-02",
            log_channel="suricata_eve",
            source_record_id="eve-2-0",
            raw_json={
                "event_type": "alert",
                "src_ip": "10.0.0.2",
                "http": {"http_method": "GET", "url": "/../canary.txt", "protocol": "HTTP/1.1"},
                "alert": {"signature_id": 9100001, "signature": "Traversal"},
            },
        )
    ).candidate

    assert c1 and c2
    res = deduplicate_events([c1, c2], mode="cross_and_burst")
    assert len(res.events) == 2
    assert res.duplicates_removed == 0


def test_dedup_mode_off_and_exact_only_toggles() -> None:
    # 1) Exact duplicate (same source_record_id)
    # 2) Cross-source duplicate (EVE + Wazuh same flow_id)
    # 3) Intra-case repeat (same URL 1s later)
    eve_1 = map_raw_record(
        _make_collected(
            log_channel="suricata_eve",
            source_record_id="eve-10-0",
            event_time=datetime(2026, 12, 9, 10, 0, 5, tzinfo=UTC),
            raw_json={
                "flow_id": 10,
                "event_type": "alert",
                "src_ip": "10.0.0.2",
                "http": {"http_method": "GET", "url": "/../canary.txt"},
                "alert": {"signature_id": 9100001, "signature": "N1"},
            },
        )
    ).candidate
    eve_1_dup = map_raw_record(
        _make_collected(
            log_channel="suricata_eve",
            source_record_id="eve-10-0",
            event_time=datetime(2026, 12, 9, 10, 0, 5, tzinfo=UTC),
            raw_json={
                "flow_id": 10,
                "event_type": "alert",
                "src_ip": "10.0.0.2",
                "http": {"http_method": "GET", "url": "/../canary.txt"},
                "alert": {"signature_id": 9100001, "signature": "N1"},
            },
        )
    ).candidate
    wazuh_1 = map_raw_record(
        _make_collected(
            log_channel="wazuh_alerts",
            source_record_id="wazuh-10",
            event_time=datetime(2026, 12, 9, 10, 0, 5, tzinfo=UTC),
            raw_json={
                "id": "10",
                "rule": {"id": "86601", "groups": ["suricata"]},
                "data": {
                    "flow_id": 10,
                    "event_type": "alert",
                    "src_ip": "10.0.0.2",
                    "http": {"http_method": "GET", "url": "/../canary.txt"},
                    "alert": {"signature_id": 9100001, "signature": "N1"},
                },
            },
        )
    ).candidate
    wazuh_repeat = map_raw_record(
        _make_collected(
            log_channel="wazuh_alerts",
            source_record_id="wazuh-11",
            event_time=datetime(2026, 12, 9, 10, 0, 6, tzinfo=UTC),
            raw_json={
                "id": "11",
                "rule": {"id": "86601", "groups": ["suricata"]},
                "data": {
                    "flow_id": 11,
                    "event_type": "alert",
                    "src_ip": "10.0.0.2",
                    "http": {"http_method": "GET", "url": "/../canary.txt"},
                    "alert": {"signature_id": 9100001, "signature": "N1"},
                },
            },
        )
    ).candidate

    assert eve_1 and eve_1_dup and wazuh_1 and wazuh_repeat
    batch = [eve_1, eve_1_dup, wazuh_1, wazuh_repeat]

    assert len(deduplicate_events(batch, mode="off").events) == 4
    assert len(deduplicate_events(batch, mode="exact_only").events) == 3
    assert len(deduplicate_events(batch, mode="cross_source").events) == 2
    assert len(deduplicate_events(batch, mode="cross_and_burst").events) == 1


def test_missing_rule_id_or_malformed_record_logged_to_issues_without_crash(
    tmp_path: Path,
) -> None:
    good = _make_collected(
        source_record_id="wazuh-ok-1",
        raw_json={
            "id": "ok-1",
            "rule": {"id": "550", "groups": ["syscheck"], "description": "FIM changed"},
            "syscheck": {"event": "modified", "path": "/opt/lab_fim/x.txt"},
        },
    )
    missing_rule = _make_collected(
        source_record_id="wazuh-bad-2",
        raw_json={"id": "bad-2", "full_log": "orphan log without rule object"},
    )
    malformed_line = "{not valid json"

    run_dir = _write_interim_run(tmp_path, "run-errors", [good, missing_rule, malformed_line])
    out_path = tmp_path / "data" / "processed" / "events.jsonl"

    report = normalize_run(
        NormalizerConfig(
            run_id="run-errors",
            interim_root=tmp_path / "data" / "interim",
            output_path=out_path,
        )
    )

    assert report.total_raw_records == 3
    assert report.valid_alerts_mapped == 1
    assert report.error_records == 2
    assert report.events_written == 1
    assert (
        report.total_raw_records
        == report.valid_alerts_mapped + report.non_alert_eve_skipped + report.error_records
    )

    issues = [
        NormalizationIssue.model_validate_json(line)
        for line in (run_dir / "normalization_issues.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    codes = {i.error_code for i in issues}
    assert codes == {"MISSING_RULE_ID", "MALFORMED_COLLECTED_RECORD"}


def test_label_leakage_guardrail_blocks_expected_alert_keys() -> None:
    leaky = _make_collected(
        source_record_id="wazuh-leak-1",
        raw_json={
            "id": "leak-1",
            "rule": {"id": "100101", "groups": ["sshd"], "description": "SSH test"},
            "full_log": "Failed password expected_alert=true from 10.0.0.5 port 22",
        },
    )
    res = map_raw_record(leaky)

    assert res.status == "error"
    assert res.candidate is None
    assert res.issue is not None
    assert res.issue.error_code == "LABEL_LEAKAGE_DETECTED"


def test_zero_alert_run_produces_empty_events_jsonl_and_tracks_case_summaries(
    tmp_path: Path,
) -> None:
    summary = CaseCollectionSummary(
        run_id="run-zero-norm",
        config_profile="B0",
        case_id="H2-NEG-01",
        family="H2",
        split="dev",
        collector_mode="batch",
        status="ZERO_ALERT_CONTROL",
        is_zero_alert_control=True,
        evidence_path="data/raw/host/h2_neg_01.log",
        expected_sha256="a" * 64,
        actual_sha256="a" * 64,
        sha256_verified=True,
        ingest_window=IngestWindow(
            start=datetime(2026, 12, 9, 10, 5, 0, tzinfo=UTC),
            end=datetime(2026, 12, 9, 10, 6, 0, tzinfo=UTC),
        ),
        ingest_time=datetime(2026, 12, 14, 9, 0, 0, tzinfo=UTC),
        processing_ms=2.5,
    )
    run_dir = _write_interim_run(tmp_path, "run-zero-norm", [], summaries=[summary])
    out_path = tmp_path / "data" / "processed" / "events.jsonl"

    report = normalize_run(
        NormalizerConfig(
            run_id="run-zero-norm",
            interim_root=tmp_path / "data" / "interim",
            output_path=out_path,
        )
    )

    assert out_path.is_file()
    assert _read_events(out_path) == []
    assert report.events_written == 0
    assert report.per_case["H2-NEG-01"].is_zero_alert_control is True
    assert report.per_case["H2-NEG-01"].collector_status == "ZERO_ALERT_CONTROL"

    persisted = NormalizationReport.model_validate_json(
        (run_dir / "normalization_report.json").read_text(encoding="utf-8")
    )
    assert persisted.run_id == "run-zero-norm"


def test_cli_end_to_end_and_idempotent_rerun(tmp_path: Path) -> None:
    rec = _make_collected(
        run_id="run-cli",
        case_id="N1-POS-01",
        log_channel="suricata_eve",
        source_record_id="eve-555-0",
        raw_json={
            "event_type": "alert",
            "flow_id": 555,
            "src_ip": "127.0.0.1",
            "http": {"http_method": "GET", "url": "/../canary.txt", "protocol": "HTTP/1.1"},
            "alert": {"signature_id": 9100001, "signature": "Traversal"},
        },
    )
    _write_interim_run(tmp_path, "run-cli", [rec])
    out_path = tmp_path / "data" / "processed" / "events.jsonl"

    argv = [
        "--run-id",
        "run-cli",
        "--interim-root",
        str(tmp_path / "data" / "interim"),
        "--output",
        str(out_path),
        "--append",
        "--strict-exit",
    ]
    assert cli_main(argv) == 0
    assert cli_main(argv) == 0

    events = _read_events(out_path)
    assert len(events) == 1
    assert events[0].source_record_id == "eve-555-0"

    # Strict exit returns 2 when normalization error occurs
    _write_interim_run(tmp_path, "run-cli-err", ["{broken json"])
    rc_err = cli_main(
        [
            "--run-id",
            "run-cli-err",
            "--interim-root",
            str(tmp_path / "data" / "interim"),
            "--output",
            str(tmp_path / "data" / "processed" / "err_events.jsonl"),
            "--strict-exit",
        ]
    )
    assert rc_err == 2
