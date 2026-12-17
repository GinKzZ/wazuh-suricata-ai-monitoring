"""End-to-end integration tests for Stage 5 pipeline orchestrator (scripts/run_pipeline.py)."""

import csv
import hashlib
import json
from pathlib import Path
from typing import Any

from scripts.oracle.models import B0B1ComparisonReport
from scripts.oracle.runner import read_cases_csv
from scripts.run_pipeline import PipelineRunSummary
from scripts.run_pipeline import main as pipeline_main
from scripts.schemas import NormalizedEvent


def _write_evidence(repo_root: Path, rel_path: str, payload: bytes) -> str:
    target = repo_root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()


def _build_four_family_lab(tmp_path: Path) -> dict[str, Path]:
    """Create a realistic 4-family (N1, N2, H1, H2) B0 vs B1 lab fixture under tmp_path."""
    specs = [
        (
            "N1-POS-01",
            "N1",
            True,
            "data/raw/network/n1_pos_01.pcap",
            b"pcap-n1-pos",
            "2026-12-09T10:00:00Z",
            "2026-12-09T10:00:30Z",
            ["2001219", "9100001"],
        ),
        (
            "N1-NEG-01",
            "N1",
            False,
            "data/raw/network/n1_neg_01.pcap",
            b"pcap-n1-neg",
            "2026-12-09T10:01:00Z",
            "2026-12-09T10:01:30Z",
            [],
        ),
        (
            "N2-POS-01",
            "N2",
            True,
            "data/raw/network/n2_pos_01.pcap",
            b"pcap-n2-pos",
            "2026-12-09T10:02:00Z",
            "2026-12-09T10:02:30Z",
            ["2006445", "9100002"],
        ),
        (
            "N2-NEG-01",
            "N2",
            False,
            "data/raw/network/n2_neg_01.pcap",
            b"pcap-n2-neg",
            "2026-12-09T10:03:00Z",
            "2026-12-09T10:03:30Z",
            [],
        ),
        (
            "H1-POS-01",
            "H1",
            True,
            "data/raw/host/h1_pos_01.log",
            b"fim-modified",
            "2026-12-09T10:04:00Z",
            "2026-12-09T10:04:30Z",
            ["550", "100101"],
        ),
        (
            "H1-NEG-01",
            "H1",
            False,
            "data/raw/host/h1_neg_01.log",
            b"fim-readonly",
            "2026-12-09T10:05:00Z",
            "2026-12-09T10:05:30Z",
            [],
        ),
        (
            "H2-POS-01",
            "H2",
            True,
            "data/raw/host/h2_pos_01.log",
            b"ssh-6-failures",
            "2026-12-09T10:06:00Z",
            "2026-12-09T10:06:30Z",
            ["5763", "100201"],
        ),
        (
            "H2-NEG-01",
            "H2",
            False,
            "data/raw/host/h2_neg_01.log",
            b"ssh-1-failure",
            "2026-12-09T10:07:00Z",
            "2026-12-09T10:07:30Z",
            [],
        ),
    ]

    cases: list[dict[str, Any]] = []
    for cid, fam, exp, ev_path, raw_bytes, start, end, rules in specs:
        digest = _write_evidence(tmp_path, ev_path, raw_bytes)
        cases.append(
            {
                "case_id": cid,
                "family": fam,
                "split": "test",
                "expected_alert": exp,
                "evidence_path": ev_path,
                "sha256": digest,
                "source_origin": "vm2-http-lab" if fam in ("N1", "N2") else "vm1-host-lab",
                "ingest_window": {"start": start, "end": end},
                "expected_rule_ids": rules,
            }
        )

    manifest_path = tmp_path / "manifests" / "manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(
            {
                "manifest_version": "1.0.0",
                "suricata_version": "7.0.8",
                "wazuh_version": "4.9.2",
                "cases": cases,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # --- B0 per-case Suricata EVE directory (N1-POS missed, N2-POS TP, N2-NEG FP) ---
    b0_eve_dir = tmp_path / "data" / "runs" / "b0"
    for cid in ("N1-POS-01", "N1-NEG-01", "N2-POS-01", "N2-NEG-01"):
        (b0_eve_dir / cid).mkdir(parents=True, exist_ok=True)

    (b0_eve_dir / "N1-POS-01" / "eve.json").write_text("", encoding="utf-8")
    (b0_eve_dir / "N1-NEG-01" / "eve.json").write_text(
        json.dumps(
            {
                "timestamp": "2026-12-09T10:01:05.000000+0000",
                "event_type": "http",
                "src_ip": "127.0.0.1",
                "http": {"http_method": "GET", "url": "/docs/about.html"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (b0_eve_dir / "N2-POS-01" / "eve.json").write_text(
        json.dumps(
            {
                "timestamp": "2026-12-09T10:02:05.000000+0000",
                "flow_id": 2001,
                "event_type": "alert",
                "src_ip": "127.0.0.1",
                "http": {
                    "http_method": "GET",
                    "url": "/search?q=' OR 1=1--",
                    "protocol": "HTTP/1.1",
                },
                "alert": {"signature_id": 2006445, "signature": "ET SQLi default"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (b0_eve_dir / "N2-NEG-01" / "eve.json").write_text(
        json.dumps(
            {
                "timestamp": "2026-12-09T10:03:05.000000+0000",
                "flow_id": 2002,
                "event_type": "alert",
                "src_ip": "127.0.0.1",
                "http": {
                    "http_method": "GET",
                    "url": "/search?q=War+OR+Peace",
                    "protocol": "HTTP/1.1",
                },
                "alert": {"signature_id": 2006445, "signature": "ET SQLi broad OR"},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    # --- B0 Wazuh alerts.json (H1-POS missed, H2-POS TP, H2-NEG single 5716 TN) ---
    b0_alerts = tmp_path / "data" / "raw" / "b0_alerts.json"
    b0_alerts.parent.mkdir(parents=True, exist_ok=True)
    b0_alert_lines = [
        # Forwarded N2-POS-01
        {
            "timestamp": "2026-12-15T08:00:02.000+0000",
            "id": "b0-n2-pos",
            "rule": {"id": "86601", "groups": ["ids", "suricata"], "description": "Suricata"},
            "data": {
                "timestamp": "2026-12-09T10:02:05.000000+0000",
                "flow_id": 2001,
                "event_type": "alert",
                "src_ip": "127.0.0.1",
                "alert": {"signature_id": 2006445, "signature": "ET SQLi default"},
            },
        },
        # Forwarded N2-NEG-01 FP
        {
            "timestamp": "2026-12-15T08:00:03.000+0000",
            "id": "b0-n2-neg-fp",
            "rule": {"id": "86601", "groups": ["ids", "suricata"], "description": "Suricata"},
            "data": {
                "timestamp": "2026-12-09T10:03:05.000000+0000",
                "flow_id": 2002,
                "event_type": "alert",
                "src_ip": "127.0.0.1",
                "alert": {"signature_id": 2006445, "signature": "ET SQLi broad OR"},
            },
        },
        # H2-POS-01 burst TP + correlation reset control marker 999999
        {
            "timestamp": "2026-12-09T10:06:10.000+0000",
            "id": "b0-h2-pos",
            "rule": {
                "id": "5763",
                "groups": ["syslog", "sshd", "authentication_failures"],
                "description": "sshd: brute force trying to get access to the system.",
            },
            "data": {"srcip": "10.0.0.5", "dstuser": "lab"},
            "full_log": "Failed password for lab from 10.0.0.5 port 51200 ssh2",
        },
        {
            "timestamp": "2026-12-09T10:06:20.000+0000",
            "id": "b0-ctrl-999",
            "rule": {"id": "999999", "groups": ["lab_control"]},
        },
        # H2-NEG-01 single failure 5716 (must NOT count as FP!)
        {
            "timestamp": "2026-12-09T10:07:10.000+0000",
            "id": "b0-h2-neg-5716",
            "rule": {
                "id": "5716",
                "groups": ["syslog", "sshd", "authentication_failed"],
                "description": "sshd: authentication failed.",
            },
            "data": {"srcip": "10.0.0.5", "dstuser": "lab"},
            "full_log": "Failed password for lab from 10.0.0.5 port 51299 ssh2",
        },
    ]
    b0_alerts.write_text(
        "".join(json.dumps(row) + "\n" for row in b0_alert_lines),
        encoding="utf-8",
    )

    # --- B1 per-case Suricata EVE directory (N1-POS TP, N2-POS TP, N2-NEG TN!) ---
    b1_eve_dir = tmp_path / "data" / "runs" / "b1"
    for cid in ("N1-POS-01", "N1-NEG-01", "N2-POS-01", "N2-NEG-01"):
        (b1_eve_dir / cid).mkdir(parents=True, exist_ok=True)

    (b1_eve_dir / "N1-POS-01" / "eve.json").write_text(
        json.dumps(
            {
                "timestamp": "2026-12-09T10:00:08.123456+0000",
                "flow_id": 1001,
                "event_type": "alert",
                "src_ip": "127.0.0.1",
                "http": {
                    "http_method": "GET",
                    "url": "/download?file=../../canary.txt",
                    "protocol": "HTTP/1.1",
                },
                "alert": {"signature_id": 9100001, "signature": "Lab N1 Path Traversal"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (b1_eve_dir / "N1-NEG-01" / "eve.json").write_text(
        json.dumps(
            {
                "timestamp": "2026-12-09T10:01:05.000000+0000",
                "event_type": "http",
                "src_ip": "127.0.0.1",
                "http": {"http_method": "GET", "url": "/docs/about.html"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (b1_eve_dir / "N2-POS-01" / "eve.json").write_text(
        json.dumps(
            {
                "timestamp": "2026-12-09T10:02:05.000000+0000",
                "flow_id": 2101,
                "event_type": "alert",
                "src_ip": "127.0.0.1",
                "http": {
                    "http_method": "GET",
                    "url": "/search?q=' OR 1=1--",
                    "protocol": "HTTP/1.1",
                },
                "alert": {"signature_id": 9100002, "signature": "Lab N2 Tuned SQLi"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (b1_eve_dir / "N2-NEG-01" / "eve.json").write_text("", encoding="utf-8")

    # --- B1 Wazuh alerts.json (all 4 POS TP, all 4 NEG TN) ---
    b1_alerts = tmp_path / "data" / "raw" / "b1_alerts.json"
    b1_alert_lines = [
        # Forwarded N1-POS-01 (cross-source deduped with eve.json!)
        {
            "timestamp": "2026-12-15T09:00:01.000+0000",
            "id": "b1-n1-pos",
            "rule": {"id": "86601", "groups": ["ids", "suricata"], "description": "Suricata"},
            "data": {
                "timestamp": "2026-12-09T10:00:08.000000+0000",
                "flow_id": 1001,
                "event_type": "alert",
                "alert": {"signature_id": 9100001, "signature": "Lab N1"},
            },
        },
        # Forwarded N2-POS-01
        {
            "timestamp": "2026-12-15T09:00:02.000+0000",
            "id": "b1-n2-pos",
            "rule": {"id": "86601", "groups": ["ids", "suricata"], "description": "Suricata"},
            "data": {
                "timestamp": "2026-12-09T10:02:05.000000+0000",
                "flow_id": 2101,
                "event_type": "alert",
                "src_ip": "127.0.0.1",
                "alert": {"signature_id": 9100002, "signature": "Lab N2 Tuned SQLi"},
            },
        },
        # H1-POS-01 FIM: 2 rapid inotify alerts collapsed by intra-case burst dedup!
        {
            "timestamp": "2026-12-09T10:04:05.000+0000",
            "id": "b1-h1-pos-1",
            "rule": {
                "id": "100101",
                "groups": ["ossec", "syscheck"],
                "description": "Lab H1 realtime FIM modified",
            },
            "syscheck": {"event": "modified", "path": "/opt/lab_fim/secret.conf"},
        },
        {
            "timestamp": "2026-12-09T10:04:05.300+0000",
            "id": "b1-h1-pos-2",
            "rule": {
                "id": "100101",
                "groups": ["ossec", "syscheck"],
                "description": "Lab H1 realtime FIM modified",
            },
            "syscheck": {"event": "modified", "path": "/opt/lab_fim/secret.conf"},
        },
        # H2-POS-01 custom burst rule 100201 + control marker 999999
        {
            "timestamp": "2026-12-09T10:06:12.000+0000",
            "id": "b1-h2-pos",
            "rule": {
                "id": "100201",
                "groups": ["syslog", "sshd", "authentication_failures"],
                "description": "Lab H2 SSH burst",
            },
            "data": {"srcip": "10.0.0.5", "dstuser": "lab"},
            "full_log": "Failed password for lab from 10.0.0.5 port 51200 ssh2",
        },
        {
            "timestamp": "2026-12-09T10:06:22.000+0000",
            "id": "b1-ctrl-999",
            "rule": {"id": "999999", "groups": ["lab_control"]},
        },
        # H2-NEG-01 single failure 5716 (out-of-scope, TN)
        {
            "timestamp": "2026-12-09T10:07:10.000+0000",
            "id": "b1-h2-neg-5716",
            "rule": {
                "id": "5716",
                "groups": ["syslog", "sshd", "authentication_failed"],
                "description": "sshd: authentication failed.",
            },
            "data": {"srcip": "10.0.0.5", "dstuser": "lab"},
            "full_log": "Failed password for lab from 10.0.0.5 port 51299 ssh2",
        },
    ]
    b1_alerts.write_text(
        "".join(json.dumps(row) + "\n" for row in b1_alert_lines),
        encoding="utf-8",
    )

    return {
        "manifest": manifest_path,
        "b0_alerts": b0_alerts,
        "b0_eve_dir": b0_eve_dir,
        "b1_alerts": b1_alerts,
        "b1_eve_dir": b1_eve_dir,
        "interim": tmp_path / "data" / "interim",
        "processed": tmp_path / "data" / "processed",
        "reports": tmp_path / "reports",
    }


def test_paired_b0_b1_full_four_families_single_command_e2e(tmp_path: Path) -> None:
    lab = _build_four_family_lab(tmp_path)

    rc = pipeline_main(
        [
            "pair",
            "--b0-run-id",
            "b0-e2e-test",
            "--b1-run-id",
            "b1-e2e-test",
            "--mode",
            "batch",
            "--manifest",
            str(lab["manifest"]),
            "--repo-root",
            str(tmp_path),
            "--interim-root",
            str(lab["interim"]),
            "--processed-root",
            str(lab["processed"]),
            "--reports-root",
            str(lab["reports"]),
            "--b0-wazuh-alerts",
            str(lab["b0_alerts"]),
            "--b0-suricata-eve-dir",
            str(lab["b0_eve_dir"]),
            "--b1-wazuh-alerts",
            str(lab["b1_alerts"]),
            "--b1-suricata-eve-dir",
            str(lab["b1_eve_dir"]),
            "--split",
            "test",
            "--control-rule-id",
            "999999",
            "--strict-exit",
        ]
    )
    assert rc == 0

    # Verify profile-prefixed events JSONL files exist and have zero label leakage
    b0_events_path = lab["processed"] / "b0_events.jsonl"
    b1_events_path = lab["processed"] / "b1_events.jsonl"
    assert b0_events_path.is_file()
    assert b1_events_path.is_file()
    for p in (b0_events_path, b1_events_path):
        raw_text = p.read_text(encoding="utf-8")
        assert "expected_alert" not in raw_text
        assert "expected_rule_ids" not in raw_text

    b1_events = [
        NormalizedEvent.model_validate_json(line)
        for line in b1_events_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    # N1-POS (deduped to 1 wazuh), N2-POS (1), H1-POS (burst deduped to 1), H2-POS (1), H2-NEG 5716
    assert len(b1_events) == 5
    n1_ev = next(e for e in b1_events if e.case_id == "N1-POS-01")
    assert n1_ev.source_record_id == "wazuh-b1-n1-pos"
    assert n1_ev.src_ip == "127.0.0.1"
    assert "GET /download?file=../../canary.txt HTTP/1.1" in n1_ev.evidence

    # Verify cases.csv has all 16 rows (8 B0 + 8 B1)
    cases_rows = read_cases_csv(lab["processed"] / "cases.csv")
    assert len(cases_rows) == 16

    # Verify B0 vs B1 comparison artifacts
    comp = B0B1ComparisonReport.model_validate_json(
        (lab["reports"] / "comparison_b0_b1.json").read_text(encoding="utf-8")
    )
    assert comp.case_count == 8
    assert comp.improved_fn_to_tp == ["H1-POS-01", "N1-POS-01"]
    assert comp.improved_fp_to_tn == ["N2-NEG-01"]
    assert comp.regressed_tp_to_fn == []
    assert comp.regressed_tn_to_fp == []
    assert comp.overall.b0.tp == 2
    assert comp.overall.b0.fp == 1
    assert comp.overall.b1.tp == 4
    assert comp.overall.b1.fp == 0
    assert comp.overall.b1.precision == 1.0
    assert comp.overall.b1.recall_e2e == 1.0
    assert comp.overall.b1.fpr == 0.0

    with (lab["reports"] / "metrics_b0_b1.csv").open("r", encoding="utf-8", newline="") as f:
        metric_rows = list(csv.DictReader(f))
    assert [r["scope"] for r in metric_rows] == ["ALL", "N1", "N2", "H1", "H2"]

    # Verify QA pipeline_summary.json for both B0 (4 stages) and B1 (5 stages incl. comparison)
    b0_sum = PipelineRunSummary.model_validate_json(
        (lab["interim"] / "b0-e2e-test" / "pipeline_summary.json").read_text(encoding="utf-8")
    )
    b1_sum = PipelineRunSummary.model_validate_json(
        (lab["interim"] / "b1-e2e-test" / "pipeline_summary.json").read_text(encoding="utf-8")
    )
    assert b0_sum.overall_status == "SUCCESS"
    assert [s.stage for s in b0_sum.stages] == [
        "manifest_validation",
        "collector",
        "normalizer",
        "oracle",
    ]
    assert b1_sum.overall_status == "SUCCESS"
    assert [s.stage for s in b1_sum.stages] == [
        "manifest_validation",
        "collector",
        "normalizer",
        "oracle",
        "comparison",
    ]


def test_single_run_then_compare_with_run_flag(tmp_path: Path) -> None:
    lab = _build_four_family_lab(tmp_path)

    # Run B1 first, then B0 with --compare-with-run b1-solo (reverse order auto-resolution)
    rc_b1 = pipeline_main(
        [
            "run",
            "--run-id",
            "b1-solo",
            "--profile",
            "B1",
            "--manifest",
            str(lab["manifest"]),
            "--repo-root",
            str(tmp_path),
            "--interim-root",
            str(lab["interim"]),
            "--processed-root",
            str(lab["processed"]),
            "--reports-root",
            str(lab["reports"]),
            "--wazuh-alerts",
            str(lab["b1_alerts"]),
            "--suricata-eve-dir",
            str(lab["b1_eve_dir"]),
            "--split",
            "test",
            "--control-rule-id",
            "999999",
        ]
    )
    assert rc_b1 == 0

    rc_b0 = pipeline_main(
        [
            "run",
            "--run-id",
            "b0-solo",
            "--profile",
            "B0",
            "--manifest",
            str(lab["manifest"]),
            "--repo-root",
            str(tmp_path),
            "--interim-root",
            str(lab["interim"]),
            "--processed-root",
            str(lab["processed"]),
            "--reports-root",
            str(lab["reports"]),
            "--wazuh-alerts",
            str(lab["b0_alerts"]),
            "--suricata-eve-dir",
            str(lab["b0_eve_dir"]),
            "--split",
            "test",
            "--control-rule-id",
            "999999",
            "--compare-with-run",
            "b1-solo",
        ]
    )
    assert rc_b0 == 0

    comp = B0B1ComparisonReport.model_validate_json(
        (lab["reports"] / "comparison_b0_b1.json").read_text(encoding="utf-8")
    )
    assert comp.b0_run_id == "b0-solo"
    assert comp.b1_run_id == "b1-solo"
    assert comp.overall.delta_tp == 2


def test_single_case_subset_smoke_run_with_split_and_case_id(tmp_path: Path) -> None:
    lab = _build_four_family_lab(tmp_path)

    rc = pipeline_main(
        [
            "run",
            "--run-id",
            "smoke-n1",
            "--profile",
            "B1",
            "--manifest",
            str(lab["manifest"]),
            "--repo-root",
            str(tmp_path),
            "--interim-root",
            str(lab["interim"]),
            "--processed-root",
            str(lab["processed"]),
            "--wazuh-alerts",
            str(lab["b1_alerts"]),
            "--suricata-eve-dir",
            str(lab["b1_eve_dir"]),
            "--split",
            "test",
            "--case-id",
            "N1-POS-01",
            "--events-layout",
            "run_prefix",
        ]
    )
    assert rc == 0
    assert (lab["processed"] / "smoke-n1_events.jsonl").is_file()

    rows = read_cases_csv(lab["processed"] / "cases.csv")
    assert len(rows) == 1
    assert rows[0].case_id == "N1-POS-01"
    assert rows[0].outcome == "TP"


def test_fault_tolerant_tool_fail_propagates_to_oracle_and_pipeline_warnings(
    tmp_path: Path,
) -> None:
    lab = _build_four_family_lab(tmp_path)
    # Tamper one positive case evidence file to trigger SHA-256 mismatch
    (tmp_path / "data" / "raw" / "network" / "n1_pos_01.pcap").write_bytes(b"corrupted!")

    base_argv = [
        "run",
        "--run-id",
        "b1-tampered",
        "--profile",
        "B1",
        "--manifest",
        str(lab["manifest"]),
        "--repo-root",
        str(tmp_path),
        "--interim-root",
        str(lab["interim"]),
        "--processed-root",
        str(lab["processed"]),
        "--wazuh-alerts",
        str(lab["b1_alerts"]),
        "--suricata-eve-dir",
        str(lab["b1_eve_dir"]),
        "--split",
        "test",
        "--control-rule-id",
        "999999",
    ]
    assert pipeline_main(base_argv) == 0
    assert pipeline_main([*base_argv, "--strict-exit"]) == 2

    summary = PipelineRunSummary.model_validate_json(
        (lab["interim"] / "b1-tampered" / "pipeline_summary.json").read_text(encoding="utf-8")
    )
    assert summary.overall_status == "COMPLETED_WITH_WARNINGS"
    assert summary.stages[0].status == "WARNING"
    assert summary.stages[1].status == "WARNING"

    rows = read_cases_csv(lab["processed"] / "cases.csv")
    n1_row = next(r for r in rows if r.case_id == "N1-POS-01")
    assert n1_row.tool_fail is True
    assert n1_row.outcome == "FN"


def test_abort_on_evidence_error_halts_at_stage_1(tmp_path: Path) -> None:
    lab = _build_four_family_lab(tmp_path)
    (tmp_path / "data" / "raw" / "network" / "n1_pos_01.pcap").unlink()

    rc = pipeline_main(
        [
            "run",
            "--run-id",
            "b1-abort",
            "--profile",
            "B1",
            "--manifest",
            str(lab["manifest"]),
            "--repo-root",
            str(tmp_path),
            "--interim-root",
            str(lab["interim"]),
            "--processed-root",
            str(lab["processed"]),
            "--wazuh-alerts",
            str(lab["b1_alerts"]),
            "--split",
            "test",
            "--abort-on-evidence-error",
        ]
    )
    assert rc == 1

    summary = PipelineRunSummary.model_validate_json(
        (lab["interim"] / "b1-abort" / "pipeline_summary.json").read_text(encoding="utf-8")
    )
    assert summary.overall_status == "FAILED"
    assert len(summary.stages) == 1
    assert summary.stages[0].stage == "manifest_validation"
    assert summary.stages[0].status == "FAILED"
    assert not (lab["processed"] / "cases.csv").exists()


def test_idempotent_pipeline_rerun_does_not_duplicate_cases_or_events(tmp_path: Path) -> None:
    lab = _build_four_family_lab(tmp_path)

    argv = [
        "run",
        "--run-id",
        "b1-idem",
        "--profile",
        "B1",
        "--manifest",
        str(lab["manifest"]),
        "--repo-root",
        str(tmp_path),
        "--interim-root",
        str(lab["interim"]),
        "--processed-root",
        str(lab["processed"]),
        "--wazuh-alerts",
        str(lab["b1_alerts"]),
        "--suricata-eve-dir",
        str(lab["b1_eve_dir"]),
        "--split",
        "test",
        "--events-layout",
        "shared",
        "--control-rule-id",
        "999999",
    ]
    assert pipeline_main(argv) == 0
    assert pipeline_main(argv) == 0

    shared_events = [
        NormalizedEvent.model_validate_json(line)
        for line in (lab["processed"] / "events.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    cases_rows = read_cases_csv(lab["processed"] / "cases.csv")
    assert len(shared_events) == 5
    assert len(cases_rows) == 8
