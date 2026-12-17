"""Unit tests for Stage 2 Wazuh/Suricata log collector (scripts/collector/)."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from scripts.collector.cli import main as cli_main
from scripts.collector.models import (
    CaseCollectionSummary,
    CollectedRawRecord,
    CollectorRunConfig,
    IngestLogEntry,
)
from scripts.collector.runner import collect_run


def _write_evidence(repo_root: Path, rel_path: str, content: bytes) -> str:
    """Create a raw evidence file under repo_root and return its SHA-256 hex digest."""
    target = repo_root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    return hashlib.sha256(content).hexdigest()


def _make_case(
    *,
    case_id: str,
    family: str,
    split: str,
    expected_alert: bool,
    evidence_path: str,
    sha256: str,
    start: str,
    end: str,
    expected_rule_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Build a valid ManifestCase dictionary."""
    return {
        "case_id": case_id,
        "family": family,
        "split": split,
        "expected_alert": expected_alert,
        "evidence_path": evidence_path,
        "sha256": sha256,
        "source_origin": "vm2-http-lab" if family in ("N1", "N2") else "vm1-host-lab",
        "ingest_window": {"start": start, "end": end},
        "expected_rule_ids": expected_rule_ids if expected_rule_ids is not None else (
            ["9100001"] if expected_alert else []
        ),
    }


def _write_manifest(manifest_path: Path, cases: list[dict[str, Any]]) -> Path:
    """Write a valid ManifestBundle JSON file."""
    payload = {
        "manifest_version": "1.0.0",
        "suricata_version": "7.0.8",
        "wazuh_version": "4.9.2",
        "cases": cases,
    }
    manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return manifest_path


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    """Read non-empty JSONL lines from path."""
    if not path.is_file():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_sha256_verification_passes_valid_evidence(tmp_path: Path) -> None:
    digest = _write_evidence(tmp_path, "data/raw/network/n1_pos_01.pcap", b"valid-pcap-bytes")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="N1-POS-01",
                family="N1",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/n1_pos_01.pcap",
                sha256=digest,
                start="2026-12-09T10:00:00Z",
                end="2026-12-09T10:00:30Z",
            )
        ],
    )
    alerts_file = tmp_path / "alerts.json"
    alert_obj = {
        "timestamp": "2026-12-09T10:00:05.000+0000",
        "id": "1733738405.100",
        "rule": {"id": "86601", "groups": ["ids", "suricata"]},
        "data": {"timestamp": "2026-12-09T10:00:04.000000+0000", "event_type": "alert"},
    }
    alerts_file.write_text(json.dumps(alert_obj) + "\n", encoding="utf-8")

    cfg = CollectorRunConfig(
        run_id="run-sha-ok",
        config_profile="B0",
        collector_mode="batch",
        manifest_path=manifest,
        repo_root=tmp_path,
        interim_root=tmp_path / "data" / "interim",
        wazuh_alerts_path=alerts_file,
    )
    summaries = collect_run(cfg)

    assert len(summaries) == 1
    assert summaries[0].sha256_verified is True
    assert summaries[0].actual_sha256 == digest
    assert summaries[0].tool_fail is False
    assert summaries[0].status == "COLLECTED"
    assert summaries[0].records_in_window == 1


def test_missing_evidence_file_marks_tool_fail_without_aborting_run(tmp_path: Path) -> None:
    good_digest = _write_evidence(tmp_path, "data/raw/network/n2_pos_01.pcap", b"good-pcap")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="N1-POS-01",
                family="N1",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/missing.pcap",
                sha256="a" * 64,
                start="2026-12-09T10:00:00Z",
                end="2026-12-09T10:00:30Z",
            ),
            _make_case(
                case_id="N2-POS-01",
                family="N2",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/n2_pos_01.pcap",
                sha256=good_digest,
                start="2026-12-09T10:01:00Z",
                end="2026-12-09T10:01:30Z",
            ),
        ],
    )
    alerts_file = tmp_path / "alerts.json"
    alert_2 = {
        "timestamp": "2026-12-09T10:01:10.000+0000",
        "id": "1733738470.200",
        "rule": {"id": "86602", "groups": ["ids", "suricata"]},
    }
    alerts_file.write_text(json.dumps(alert_2) + "\n", encoding="utf-8")

    cfg = CollectorRunConfig(
        run_id="run-missing-ev",
        config_profile="B0",
        collector_mode="batch",
        manifest_path=manifest,
        repo_root=tmp_path,
        interim_root=tmp_path / "data" / "interim",
        wazuh_alerts_path=alerts_file,
    )
    summaries = collect_run(cfg)

    assert len(summaries) == 2
    assert summaries[0].case_id == "N1-POS-01"
    assert summaries[0].tool_fail is True
    assert summaries[0].status == "TOOL_FAIL"
    assert "EVIDENCE_MISSING" in summaries[0].failure_reasons

    assert summaries[1].case_id == "N2-POS-01"
    assert summaries[1].tool_fail is False
    assert summaries[1].status == "COLLECTED"
    assert summaries[1].records_in_window == 1

    audits = _read_jsonl(tmp_path / "data" / "interim" / "run-missing-ev" / "ingest_audit.jsonl")
    assert any(
        a["case_id"] == "N1-POS-01" and a["event_code"] == "EVIDENCE_MISSING" for a in audits
    )


def test_sha256_mismatch_marks_tool_fail_and_skips_records(tmp_path: Path) -> None:
    digest = _write_evidence(tmp_path, "data/raw/network/n1_pos_01.pcap", b"original-bytes")
    # Tamper 1 byte after computing manifest digest.
    (tmp_path / "data/raw/network/n1_pos_01.pcap").write_bytes(b"original-byteX")

    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="N1-POS-01",
                family="N1",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/n1_pos_01.pcap",
                sha256=digest,
                start="2026-12-09T10:00:00Z",
                end="2026-12-09T10:00:30Z",
            )
        ],
    )
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text(
        json.dumps({"timestamp": "2026-12-09T10:00:05Z", "id": "1"}) + "\n",
        encoding="utf-8",
    )

    cfg = CollectorRunConfig(
        run_id="run-bad-sha",
        config_profile="B1",
        collector_mode="batch",
        manifest_path=manifest,
        repo_root=tmp_path,
        interim_root=tmp_path / "data" / "interim",
        wazuh_alerts_path=alerts_file,
    )
    summaries = collect_run(cfg)

    assert len(summaries) == 1
    assert summaries[0].tool_fail is True
    assert summaries[0].sha256_verified is False
    assert summaries[0].actual_sha256 is not None
    assert summaries[0].actual_sha256 != digest
    assert summaries[0].records_in_window == 0
    assert "SHA256_MISMATCH" in summaries[0].failure_reasons


def test_sequential_offset_reading_across_two_invocations(tmp_path: Path) -> None:
    d1 = _write_evidence(tmp_path, "data/raw/network/n1.pcap", b"n1")
    d2 = _write_evidence(tmp_path, "data/raw/network/n2.pcap", b"n2")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="N1-POS-01",
                family="N1",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/n1.pcap",
                sha256=d1,
                start="2026-12-09T10:00:00Z",
                end="2026-12-09T10:00:30Z",
            ),
            _make_case(
                case_id="N2-POS-01",
                family="N2",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/n2.pcap",
                sha256=d2,
                start="2026-12-09T10:01:00Z",
                end="2026-12-09T10:01:30Z",
            ),
        ],
    )
    alerts_file = tmp_path / "alerts.json"
    line1 = json.dumps({"timestamp": "2026-12-09T10:00:05Z", "id": "a1"}) + "\n"
    alerts_file.write_text(line1, encoding="utf-8")

    # Invocation 1: collect N1-POS-01
    s1 = collect_run(
        CollectorRunConfig(
            run_id="run-seq",
            config_profile="B0",
            collector_mode="batch",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            wazuh_alerts_path=alerts_file,
            case_ids=["N1-POS-01"],
        )
    )

    # Append new alert for N2-POS-01
    line2 = json.dumps({"timestamp": "2026-12-09T10:01:05Z", "id": "a2"}) + "\n"
    with alerts_file.open("a", encoding="utf-8") as handle:
        handle.write(line2)

    # Invocation 2: collect N2-POS-01 with same run_id
    s2 = collect_run(
        CollectorRunConfig(
            run_id="run-seq",
            config_profile="B0",
            collector_mode="batch",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            wazuh_alerts_path=alerts_file,
            case_ids=["N2-POS-01"],
        )
    )

    assert s1[0].offsets_before["wazuh_alerts"] == 0
    assert s1[0].offsets_after["wazuh_alerts"] == len(line1.encode("utf-8"))
    assert s2[0].offsets_before["wazuh_alerts"] == s1[0].offsets_after["wazuh_alerts"]
    assert s2[0].offsets_after["wazuh_alerts"] == len((line1 + line2).encode("utf-8"))

    records = _read_jsonl(tmp_path / "data" / "interim" / "run-seq" / "collected_records.jsonl")
    assert len(records) == 2
    assert [r["case_id"] for r in records] == ["N1-POS-01", "N2-POS-01"]
    assert [r["source_record_id"] for r in records] == ["wazuh-a1", "wazuh-a2"]


def test_shared_log_lookahead_stops_at_window_end(tmp_path: Path) -> None:
    d1 = _write_evidence(tmp_path, "data/raw/network/n1.pcap", b"n1")
    d2 = _write_evidence(tmp_path, "data/raw/network/n2.pcap", b"n2")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="N1-POS-01",
                family="N1",
                split="test",
                expected_alert=True,
                evidence_path="data/raw/network/n1.pcap",
                sha256=d1,
                start="2026-12-09T10:00:00Z",
                end="2026-12-09T10:00:30Z",
            ),
            _make_case(
                case_id="N2-POS-01",
                family="N2",
                split="test",
                expected_alert=True,
                evidence_path="data/raw/network/n2.pcap",
                sha256=d2,
                start="2026-12-09T10:02:00Z",
                end="2026-12-09T10:02:30Z",
            ),
        ],
    )
    alerts_file = tmp_path / "alerts.json"
    lines = [
        json.dumps({"timestamp": "2026-12-09T10:00:10Z", "id": "c1-1"}),
        json.dumps({"timestamp": "2026-12-09T10:00:20Z", "id": "c1-2"}),
        json.dumps({"timestamp": "2026-12-09T10:02:05Z", "id": "c2-1"}),
    ]
    alerts_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    summaries = collect_run(
        CollectorRunConfig(
            run_id="run-shared",
            config_profile="B1",
            collector_mode="batch",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            wazuh_alerts_path=alerts_file,
        )
    )

    assert summaries[0].records_in_window == 2
    assert summaries[1].records_in_window == 1
    assert summaries[1].offsets_before["wazuh_alerts"] == summaries[0].offsets_after["wazuh_alerts"]

    records = _read_jsonl(tmp_path / "data" / "interim" / "run-shared" / "collected_records.jsonl")
    assert [(r["case_id"], r["source_record_id"]) for r in records] == [
        ("N1-POS-01", "wazuh-c1-1"),
        ("N1-POS-01", "wazuh-c1-2"),
        ("N2-POS-01", "wazuh-c2-1"),
    ]


def test_ingest_window_inclusive_boundaries_and_timezone_normalization(tmp_path: Path) -> None:
    digest = _write_evidence(tmp_path, "data/raw/network/n1.pcap", b"tz-test")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="N1-POS-01",
                family="N1",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/n1.pcap",
                sha256=digest,
                start="2026-12-09T10:00:00Z",
                end="2026-12-09T10:00:30Z",
            )
        ],
    )
    eve_file = tmp_path / "eve.json"
    lines = [
        # Before window: 09:59:59Z
        json.dumps({"timestamp": "2026-12-09T09:59:59.000000+0000", "flow_id": 1}),
        # Exact start boundary in +0700 (17:00:00+0700 == 10:00:00Z)
        json.dumps({"timestamp": "2026-12-09T17:00:00.000000+0700", "flow_id": 2}),
        # Exact end boundary in Z
        json.dumps({"timestamp": "2026-12-09T10:00:30Z", "flow_id": 3}),
        # After window: 10:00:31Z
        json.dumps({"timestamp": "2026-12-09T10:00:31+0000", "flow_id": 4}),
    ]
    eve_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    summaries = collect_run(
        CollectorRunConfig(
            run_id="run-tz",
            config_profile="B0",
            collector_mode="batch",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            suricata_eve_path=eve_file,
        )
    )

    assert summaries[0].records_in_window == 2
    assert summaries[0].out_of_window_skipped == 1

    records = [
        CollectedRawRecord.model_validate(r)
        for r in _read_jsonl(tmp_path / "data" / "interim" / "run-tz" / "collected_records.jsonl")
    ]
    assert [r.raw_json["flow_id"] for r in records] == [2, 3]
    assert records[0].event_time == datetime(2026, 12, 9, 10, 0, 0, tzinfo=UTC)
    assert records[1].event_time == datetime(2026, 12, 9, 10, 0, 30, tzinfo=UTC)


def test_event_time_vs_ingest_time_and_pcap_replay_timestamp(tmp_path: Path) -> None:
    digest = _write_evidence(tmp_path, "data/raw/network/n1.pcap", b"pcap-replay")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="N1-POS-01",
                family="N1",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/n1.pcap",
                sha256=digest,
                start="2026-12-09T10:00:00Z",
                end="2026-12-09T10:00:30Z",
            )
        ],
    )
    alerts_file = tmp_path / "alerts.json"
    # PCAP event_time is Dec 9 (in manifest window), Wazuh alert_time is Dec 15 (replay day).
    replay_alert = {
        "timestamp": "2026-12-15T14:20:03.000+0000",
        "id": "replay-01",
        "rule": {"id": "86601", "groups": ["ids", "suricata"]},
        "data": {
            "timestamp": "2026-12-09T10:00:12.000000+0000",
            "event_type": "alert",
        },
    }
    alerts_file.write_text(json.dumps(replay_alert) + "\n", encoding="utf-8")

    # 1. Default 'auto' mode matches via event_time
    s_auto = collect_run(
        CollectorRunConfig(
            run_id="run-replay-auto",
            config_profile="B0",
            collector_mode="batch",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            wazuh_alerts_path=alerts_file,
            window_time_source="auto",
        )
    )
    assert s_auto[0].records_in_window == 1
    assert s_auto[0].processing_ms >= 0.0

    rec_path = tmp_path / "data" / "interim" / "run-replay-auto" / "collected_records.jsonl"
    rec = CollectedRawRecord.model_validate(_read_jsonl(rec_path)[0])
    assert rec.event_time == datetime(2026, 12, 9, 10, 0, 12, tzinfo=UTC)
    assert rec.alert_time == datetime(2026, 12, 15, 14, 20, 3, tzinfo=UTC)
    assert rec.ingest_time != rec.event_time
    assert rec.source_type_hint == "suricata_eve"

    # 2. Strict 'alert_time' mode excludes Dec 15 alert from Dec 9 window
    s_alert_only = collect_run(
        CollectorRunConfig(
            run_id="run-replay-alert-only",
            config_profile="B0",
            collector_mode="batch",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            wazuh_alerts_path=alerts_file,
            window_time_source="alert_time",
        )
    )
    assert s_alert_only[0].records_in_window == 0
    assert s_alert_only[0].is_zero_alert_control is True


def test_zero_alert_case_emits_control_summary_record(tmp_path: Path) -> None:
    digest = _write_evidence(tmp_path, "data/raw/host/h2_neg_01.log", b"2 failed ssh logins")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="H2-NEG-01",
                family="H2",
                split="dev",
                expected_alert=False,
                evidence_path="data/raw/host/h2_neg_01.log",
                sha256=digest,
                start="2026-12-09T10:05:00Z",
                end="2026-12-09T10:06:00Z",
            )
        ],
    )
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text("", encoding="utf-8")

    summaries = collect_run(
        CollectorRunConfig(
            run_id="run-zero",
            config_profile="B0",
            collector_mode="live_agent",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            wazuh_alerts_path=alerts_file,
        )
    )

    assert len(summaries) == 1
    summary = summaries[0]
    assert summary.status == "ZERO_ALERT_CONTROL"
    assert summary.is_zero_alert_control is True
    assert summary.tool_fail is False
    assert summary.records_in_window == 0
    assert summary.sha256_verified is True

    run_dir = tmp_path / "data" / "interim" / "run-zero"
    assert _read_jsonl(run_dir / "collected_records.jsonl") == []
    persisted_summaries = _read_jsonl(run_dir / "case_summaries.jsonl")
    assert len(persisted_summaries) == 1
    parsed = CaseCollectionSummary.model_validate(persisted_summaries[0])
    assert parsed.is_zero_alert_control is True


def test_malformed_json_line_logged_and_marks_tool_fail_while_continuing(tmp_path: Path) -> None:
    digest = _write_evidence(tmp_path, "data/raw/network/n1.pcap", b"malformed-test")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="N1-POS-01",
                family="N1",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/n1.pcap",
                sha256=digest,
                start="2026-12-09T10:00:00Z",
                end="2026-12-09T10:00:30Z",
            )
        ],
    )
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text(
        json.dumps({"timestamp": "2026-12-09T10:00:05Z", "id": "ok-1"})
        + "\n"
        + "{corrupted json line without closing brace\n"
        + json.dumps({"timestamp": "2026-12-09T10:00:15Z", "id": "ok-2"})
        + "\n",
        encoding="utf-8",
    )

    summaries = collect_run(
        CollectorRunConfig(
            run_id="run-malformed",
            config_profile="B0",
            collector_mode="batch",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            wazuh_alerts_path=alerts_file,
        )
    )

    assert summaries[0].records_in_window == 2
    assert summaries[0].malformed_lines == 1
    assert summaries[0].tool_fail is True
    assert summaries[0].status == "TOOL_FAIL"

    audits = [
        IngestLogEntry.model_validate(a)
        for a in _read_jsonl(tmp_path / "data" / "interim" / "run-malformed" / "ingest_audit.jsonl")
    ]
    bad_entries = [a for a in audits if a.event_code == "MALFORMED_JSON"]
    assert len(bad_entries) == 1
    assert bad_entries[0].details["line_number"] == 2
    assert bad_entries[0].details["byte_offset"] > 0


def test_truncated_eof_line_marks_tool_fail(tmp_path: Path) -> None:
    digest = _write_evidence(tmp_path, "data/raw/network/n1.pcap", b"trunc-eof")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="N1-POS-01",
                family="N1",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/n1.pcap",
                sha256=digest,
                start="2026-12-09T10:00:00Z",
                end="2026-12-09T10:00:30Z",
            )
        ],
    )
    alerts_file = tmp_path / "alerts.json"
    # Truncated final line with no closing brace and no trailing newline.
    alerts_file.write_text('{"timestamp": "2026-12-09T10:00:05Z", "id": "cut', encoding="utf-8")

    summaries = collect_run(
        CollectorRunConfig(
            run_id="run-trunc-eof",
            config_profile="B0",
            collector_mode="batch",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            wazuh_alerts_path=alerts_file,
        )
    )

    assert summaries[0].tool_fail is True
    assert summaries[0].malformed_lines == 1
    audits = _read_jsonl(tmp_path / "data" / "interim" / "run-trunc-eof" / "ingest_audit.jsonl")
    assert any(a["event_code"] == "TRUNCATED_LINE" for a in audits)


def test_log_file_truncation_detected_by_offset_manager(tmp_path: Path) -> None:
    d1 = _write_evidence(tmp_path, "data/raw/network/n1.pcap", b"n1")
    d2 = _write_evidence(tmp_path, "data/raw/network/n2.pcap", b"n2")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="N1-POS-01",
                family="N1",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/n1.pcap",
                sha256=d1,
                start="2026-12-09T10:00:00Z",
                end="2026-12-09T10:00:30Z",
            ),
            _make_case(
                case_id="N2-POS-01",
                family="N2",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/n2.pcap",
                sha256=d2,
                start="2026-12-09T10:01:00Z",
                end="2026-12-09T10:01:30Z",
            ),
        ],
    )
    alerts_file = tmp_path / "alerts.json"
    big_line = json.dumps(
        {"timestamp": "2026-12-09T10:00:05Z", "id": "big-1", "pad": "x" * 400}
    )
    alerts_file.write_text(big_line + "\n", encoding="utf-8")

    collect_run(
        CollectorRunConfig(
            run_id="run-trunc-file",
            config_profile="B0",
            collector_mode="batch",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            wazuh_alerts_path=alerts_file,
            case_ids=["N1-POS-01"],
        )
    )

    # Shrink the log file smaller than stored byte_offset.
    alerts_file.write_text(
        '{"timestamp": "2026-12-09T10:01:05Z", "id": "small"}\n',
        encoding="utf-8",
    )

    s2 = collect_run(
        CollectorRunConfig(
            run_id="run-trunc-file",
            config_profile="B0",
            collector_mode="batch",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            wazuh_alerts_path=alerts_file,
            case_ids=["N2-POS-01"],
        )
    )

    assert s2[0].tool_fail is True
    assert any("OFFSET_OUT_OF_RANGE" in r for r in s2[0].failure_reasons)
    audits = _read_jsonl(tmp_path / "data" / "interim" / "run-trunc-file" / "ingest_audit.jsonl")
    assert any(a["event_code"] == "OFFSET_OUT_OF_RANGE" for a in audits)


def test_correlation_control_marker_filtered_from_collected_records(tmp_path: Path) -> None:
    digest = _write_evidence(tmp_path, "data/raw/host/h2_neg_01.log", b"single ssh fail")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="H2-NEG-01",
                family="H2",
                split="dev",
                expected_alert=False,
                evidence_path="data/raw/host/h2_neg_01.log",
                sha256=digest,
                start="2026-12-09T10:05:00Z",
                end="2026-12-09T10:06:00Z",
            )
        ],
    )
    alerts_file = tmp_path / "alerts.json"
    marker_alert = {
        "timestamp": "2026-12-09T10:05:10Z",
        "id": "ctrl-999",
        "rule": {"id": "999999", "groups": ["lab_control"]},
    }
    alerts_file.write_text(json.dumps(marker_alert) + "\n", encoding="utf-8")

    summaries = collect_run(
        CollectorRunConfig(
            run_id="run-ctrl-marker",
            config_profile="B1",
            collector_mode="live_agent",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            wazuh_alerts_path=alerts_file,
            control_rule_ids={"999999"},
        )
    )

    assert summaries[0].records_in_window == 0
    assert summaries[0].is_zero_alert_control is True
    assert summaries[0].control_marker_id == "wazuh-ctrl-999"

    run_dir = tmp_path / "data" / "interim" / "run-ctrl-marker"
    assert _read_jsonl(run_dir / "collected_records.jsonl") == []
    audits = _read_jsonl(run_dir / "ingest_audit.jsonl")
    assert any(a["event_code"] == "CORRELATION_CONTROL_MARKER" for a in audits)


def test_no_ground_truth_label_leakage_in_interim_files(tmp_path: Path) -> None:
    digest = _write_evidence(tmp_path, "data/raw/network/n1.pcap", b"label-check")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="N1-POS-01",
                family="N1",
                split="test",
                expected_alert=True,
                evidence_path="data/raw/network/n1.pcap",
                sha256=digest,
                start="2026-12-09T10:00:00Z",
                end="2026-12-09T10:00:30Z",
                expected_rule_ids=["9100001"],
            )
        ],
    )
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text(
        json.dumps({"timestamp": "2026-12-09T10:00:05Z", "id": "lbl-1"}) + "\n",
        encoding="utf-8",
    )

    collect_run(
        CollectorRunConfig(
            run_id="run-no-leak",
            config_profile="B0",
            collector_mode="batch",
            manifest_path=manifest,
            repo_root=tmp_path,
            interim_root=tmp_path / "data" / "interim",
            wazuh_alerts_path=alerts_file,
        )
    )

    run_dir = tmp_path / "data" / "interim" / "run-no-leak"
    for filename in (
        "collected_records.jsonl",
        "case_summaries.jsonl",
        "ingest_audit.jsonl",
        "offset_state.json",
    ):
        text = (run_dir / filename).read_text(encoding="utf-8")
        assert "expected_alert" not in text
        assert "expected_rule_ids" not in text


def test_cli_end_to_end_execution_and_exit_codes(tmp_path: Path) -> None:
    d_net = _write_evidence(tmp_path, "data/raw/network/n1_pos_01.pcap", b"http-traversal")
    d_host = _write_evidence(tmp_path, "data/raw/host/h1_neg_01.log", b"read-only-fim")
    manifest = _write_manifest(
        tmp_path / "manifest.json",
        [
            _make_case(
                case_id="N1-POS-01",
                family="N1",
                split="dev",
                expected_alert=True,
                evidence_path="data/raw/network/n1_pos_01.pcap",
                sha256=d_net,
                start="2026-12-09T10:00:00Z",
                end="2026-12-09T10:00:30Z",
            ),
            _make_case(
                case_id="H1-NEG-01",
                family="H1",
                split="dev",
                expected_alert=False,
                evidence_path="data/raw/host/h1_neg_01.log",
                sha256=d_host,
                start="2026-12-09T10:05:00Z",
                end="2026-12-09T10:06:00Z",
            ),
        ],
    )

    # Per-case Suricata EVE directory only has N1-POS-01 (H1-NEG-01 is Host and needs no eve.json)
    eve_dir = tmp_path / "runs" / "b1"
    (eve_dir / "N1-POS-01").mkdir(parents=True)
    (eve_dir / "N1-POS-01" / "eve.json").write_text(
        json.dumps(
            {
                "timestamp": "2026-12-09T10:00:08.000000+0000",
                "flow_id": 777,
                "event_type": "alert",
                "alert": {"signature_id": 9100001},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text("", encoding="utf-8")

    rc_ok = cli_main(
        [
            "--run-id",
            "cli-run-ok",
            "--profile",
            "B1",
            "--mode",
            "batch",
            "--manifest",
            str(manifest),
            "--repo-root",
            str(tmp_path),
            "--interim-root",
            str(tmp_path / "data" / "interim"),
            "--wazuh-alerts",
            str(alerts_file),
            "--suricata-eve-dir",
            str(eve_dir),
            "--split",
            "dev",
            "--strict-exit",
        ]
    )
    assert rc_ok == 0

    summaries = _read_jsonl(
        tmp_path / "data" / "interim" / "cli-run-ok" / "case_summaries.jsonl"
    )
    assert len(summaries) == 2
    assert summaries[0]["status"] == "COLLECTED"
    assert summaries[1]["status"] == "ZERO_ALERT_CONTROL"

    # Now tamper evidence and verify default exit 0 vs --strict-exit 2
    (tmp_path / "data/raw/network/n1_pos_01.pcap").write_bytes(b"corrupted")
    rc_default = cli_main(
        [
            "--run-id",
            "cli-run-fail-default",
            "--profile",
            "B1",
            "--manifest",
            str(manifest),
            "--repo-root",
            str(tmp_path),
            "--interim-root",
            str(tmp_path / "data" / "interim"),
            "--wazuh-alerts",
            str(alerts_file),
            "--case-id",
            "N1-POS-01",
        ]
    )
    assert rc_default == 0

    rc_strict = cli_main(
        [
            "--run-id",
            "cli-run-fail-strict",
            "--profile",
            "B1",
            "--manifest",
            str(manifest),
            "--repo-root",
            str(tmp_path),
            "--interim-root",
            str(tmp_path / "data" / "interim"),
            "--wazuh-alerts",
            str(alerts_file),
            "--case-id",
            "N1-POS-01",
            "--strict-exit",
        ]
    )
    assert rc_strict == 2
