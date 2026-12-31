"""Unit and end-to-end integration tests for Member L Host Lab (Packages 1-4)."""

from __future__ import annotations

import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from scripts.collector.models import CaseCollectionSummary
from scripts.generators.host.config import (
    HostCaseExecutionRecord,
    append_execution_record,
    compute_file_sha256,
    load_host_scenarios,
)
from scripts.generators.host.export_host_manifest import (
    build_host_manifest,
    write_manifest_bundle,
)
from scripts.generators.host.export_host_manifest import main as export_manifest_main
from scripts.generators.host.export_wazuh_alerts import export_wazuh_alerts
from scripts.generators.host.export_wazuh_alerts import main as export_alerts_main
from scripts.generators.host.publish_results import (
    PublishConfig,
    collect_and_validate_publish_files,
    publish_results,
)
from scripts.generators.host.publish_results import main as publish_results_main
from scripts.generators.host.run_h1_fim import main as run_h1_main
from scripts.generators.host.run_h1_fim import run_h1_cases
from scripts.generators.host.run_h2_ssh import (
    build_ssh_attempt_command,
    run_h2_cases,
    validate_ssh_attempt_stderr,
)
from scripts.generators.host.run_h2_ssh import main as run_h2_main
from scripts.generators.host.setup_fim_lab import main as setup_fim_main
from scripts.generators.host.setup_fim_lab import setup_fim_lab
from scripts.oracle.models import B0B1ComparisonReport
from scripts.run_pipeline import main as pipeline_main
from scripts.schemas import IngestWindow, ManifestBundle, NormalizedEvent
from scripts.validate_manifest import validate_manifest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCENARIOS_PATH = REPO_ROOT / "configs" / "wazuh" / "host_scenarios.yaml"


class _SteppingClock:
    """Deterministic UTC clock advancing by step_sec on each call."""

    def __init__(self, start: datetime, step_sec: int = 10) -> None:
        self._current = start
        self._step = timedelta(seconds=step_sec)

    def now(self) -> datetime:
        val = self._current
        self._current = self._current + self._step
        return val

    def advance(self, seconds: float) -> None:
        self._current = self._current + timedelta(seconds=seconds)


# ---------------------------------------------------------------------------
# Package 1 & 2 Static Contract Verification
# ---------------------------------------------------------------------------


def test_host_scenarios_catalog_balance_and_zero_leakage() -> None:
    catalog = load_host_scenarios(SCENARIOS_PATH)
    assert catalog.wazuh_version == "4.9.2"
    assert catalog.ssh_policy.target_host == "127.0.0.1"
    assert catalog.ssh_policy.reset_method == "restart_wazuh_manager"
    assert catalog.ssh_policy.fallback_cooldown_sec.b0 >= 120
    assert catalog.ssh_policy.fallback_cooldown_sec.b1 >= 60
    assert len(catalog.cases) == 24

    counts = Counter((c.family, c.split, c.expected_alert) for c in catalog.cases)
    for family in ("H1", "H2"):
        for split_name, expected_n in (("dev", 2), ("test", 4)):
            for label in (True, False):
                assert counts[(family, split_name, label)] == expected_n

    h2_test_attempts = [
        c.action["attempts"]
        for c in catalog.cases
        if c.family == "H2" and c.split == "test" and c.expected_alert
    ]
    assert h2_test_attempts == [5, 6, 8, 9]

    h2_neg_06 = next(c for c in catalog.cases if c.case_id == "H2-NEG-06")
    assert h2_neg_06.action["type"] == "ssh_failed_burst_split"
    assert sum(cl["attempts"] for cl in h2_neg_06.action["clusters"]) == 6
    assert h2_neg_06.action["inter_cluster_sleep_sec"] == 65

    forbidden = ("POS", "NEG", "expected_alert", "H1-", "H2-")
    for case in catalog.cases:
        if case.family == "H2" and case.expected_alert:
            assert "5763" in case.expected_rule_ids
            assert "100202" in case.expected_rule_ids
            for single_rule in ("5710", "5716", "5760"):
                assert single_rule not in case.expected_rule_ids

        resolved_b0 = catalog.resolve_evidence_path("b0", case.evidence_filename)
        resolved_b1 = catalog.resolve_evidence_path("b1", case.evidence_filename)
        assert resolved_b0.startswith("data/raw/host/b0_") and resolved_b0.endswith(".log")
        assert resolved_b1.startswith("data/raw/host/b1_") and resolved_b1.endswith(".log")

        action_str = json.dumps(case.action)
        for token in forbidden:
            assert token not in action_str, f"Label leakage '{token}' in {case.case_id}"


def test_wazuh_xml_configs_and_b1_rules_valid() -> None:
    lf_xml = (REPO_ROOT / "configs/wazuh/b0_suricata_localfile.xml").read_text(encoding="utf-8")
    lf_root = ET.fromstring(lf_xml)
    localfiles = lf_root.findall("localfile")
    assert len(localfiles) == 1
    assert localfiles[0].findtext("location") == "/var/log/lab_ingest/suricata_eve.json"

    b0_fim = ET.fromstring(
        (REPO_ROOT / "configs/wazuh/b0_fim_syscheck.xml").read_text(encoding="utf-8")
    )
    b1_fim = ET.fromstring(
        (REPO_ROOT / "configs/wazuh/b1_fim_syscheck.xml").read_text(encoding="utf-8")
    )
    b0_dir = b0_fim.find(".//directories")
    b1_dir = b1_fim.find(".//directories")
    assert b0_dir is not None and b1_dir is not None
    assert b0_dir.text == b1_dir.text == "/opt/lab_fim"
    assert b0_fim.findtext(".//alert_new_files") == "yes"
    assert b1_fim.findtext(".//alert_new_files") == "yes"
    assert "realtime" not in b0_dir.attrib
    assert b1_dir.attrib.get("realtime") == "yes"
    assert b1_dir.attrib.get("report_changes") == "yes"

    rules_text = (REPO_ROOT / "rules/b1_tuned/wazuh/local_rules.xml").read_text(encoding="utf-8")
    assert "ossec-control" not in rules_text
    assert "wazuh-analysisd -t" in rules_text
    wrapped = ET.fromstring(f"<wazuh_rules>{rules_text}</wazuh_rules>")
    rules = {int(r.attrib["id"]): r for r in wrapped.findall(".//rule")}
    assert set(rules.keys()) == {100201, 100202, 100999}
    assert all(100000 <= rid <= 120000 for rid in rules)
    assert all(int(r.attrib["level"]) >= 3 for r in rules.values())

    r202 = rules[100202]
    assert r202.attrib["frequency"] == "5"
    assert r202.attrib["timeframe"] == "60"
    assert r202.findtext("if_matched_sid") == "5760"
    assert r202.find("same_source_ip") is not None


# ---------------------------------------------------------------------------
# Package 3 Unit Tests (setup_fim_lab, run_h1_fim, run_h2_ssh, exporters)
# ---------------------------------------------------------------------------


def test_setup_fim_lab_deterministic_and_dry_run(tmp_path: Path) -> None:
    catalog = load_host_scenarios(SCENARIOS_PATH)
    fim_dir = tmp_path / "lab_fim"
    outside_dir = tmp_path / "lab_outside"
    baseline_out = tmp_path / "baseline.json"

    dry_report = setup_fim_lab(
        catalog=catalog,
        fim_dir=fim_dir,
        outside_dir=outside_dir,
        dry_run=True,
        baseline_out=baseline_out,
    )
    assert dry_report.dry_run is True
    assert not fim_dir.exists()
    assert not baseline_out.exists()

    report1 = setup_fim_lab(
        catalog=catalog,
        fim_dir=fim_dir,
        outside_dir=outside_dir,
        reset=True,
        baseline_out=baseline_out,
    )
    assert len(report1.files) == 5
    assert baseline_out.is_file()
    (fim_dir / "extra_stale_file.txt").write_text("stale", encoding="utf-8")

    report2 = setup_fim_lab(
        catalog=catalog,
        fim_dir=fim_dir,
        outside_dir=outside_dir,
        reset=True,
    )
    assert not (fim_dir / "extra_stale_file.txt").exists()
    assert [f.sha256 for f in report1.files] == [f.sha256 for f in report2.files]


def test_run_h1_fim_all_12_cases_and_overwrite_run_log(tmp_path: Path) -> None:
    catalog = load_host_scenarios(SCENARIOS_PATH)
    fim_dir = tmp_path / "lab_fim"
    outside_dir = tmp_path / "lab_outside"
    run_log = tmp_path / "data" / "interim" / "b1_h1_runs.jsonl"

    setup_fim_lab(catalog=catalog, fim_dir=fim_dir, outside_dir=outside_dir, reset=True)

    dry_records = run_h1_cases(
        catalog=catalog,
        profile="b1",
        repo_root=tmp_path,
        fim_dir=fim_dir,
        outside_dir=outside_dir,
        run_log_path=run_log,
        post_action_wait_sec=0.0,
        dry_run=True,
    )
    assert len(dry_records) == 12
    assert not run_log.exists()
    assert not (tmp_path / "data" / "raw" / "host").exists()

    clock = _SteppingClock(datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC), step_sec=5)
    records = run_h1_cases(
        catalog=catalog,
        profile="b1",
        repo_root=tmp_path,
        fim_dir=fim_dir,
        outside_dir=outside_dir,
        run_log_path=run_log,
        post_action_wait_sec=0.0,
        sleep_fn=lambda _: None,
        now_fn=clock.now,
    )
    assert len(records) == 12
    by_id = {r.case_id: r for r in records}

    # chmod preserves content SHA-256 while changing mode
    chmod_det = by_id["H1-POS-02"].details
    assert chmod_det["before"]["sha256"] == chmod_det["after"]["sha256"]
    assert chmod_det["before"]["mode"] == "0644"
    assert chmod_det["after"]["mode"] == "0600"

    # create_file: before.exists=False -> after.exists=True with SHA-256
    create_det = by_id["H1-POS-04"].details
    assert create_det["before"]["exists"] is False
    assert create_det["after"]["exists"] is True
    assert create_det["after"]["sha256"] is not None

    # delete_file: before.exists=True -> after.exists=False
    del_det = by_id["H1-POS-05"].details
    assert del_det["before"]["exists"] is True
    assert del_det["after"]["exists"] is False
    assert del_det["after"]["sha256"] is None

    # read_only: no content or mode modification
    ro_det = by_id["H1-NEG-01"].details
    assert ro_det["before"]["sha256"] == ro_det["after"]["sha256"]
    assert ro_det["before"]["mode"] == ro_det["after"]["mode"]

    # Every evidence file exists, matches SHA-256, and contains zero label leakage
    forbidden = ("expected_alert", "expected_rule_ids", "H1-POS", "H1-NEG")
    for rec in records:
        ev_file = tmp_path / rec.evidence_path
        assert ev_file.is_file()
        assert rec.sha256 == compute_file_sha256(ev_file)
        content = ev_file.read_text(encoding="utf-8")
        for token in forbidden:
            assert token not in content

    # overwrite_run_log removes stale records when re-running a subset
    setup_fim_lab(catalog=catalog, fim_dir=fim_dir, outside_dir=outside_dir, reset=True)
    subset_records = run_h1_cases(
        catalog=catalog,
        profile="b1",
        repo_root=tmp_path,
        fim_dir=fim_dir,
        outside_dir=outside_dir,
        split="test",
        run_log_path=run_log,
        overwrite_run_log=True,
        post_action_wait_sec=0.0,
        sleep_fn=lambda _: None,
        now_fn=clock.now,
    )
    assert len(subset_records) == 8
    written_lines = [ln for ln in run_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(written_lines) == 8


def test_run_h2_ssh_pre_case_reset_split_cluster_and_fail_fast(tmp_path: Path) -> None:
    assert "paramiko" not in sys.modules
    cmd = build_ssh_attempt_command(
        target_host="127.0.0.1",
        target_port=22,
        target_user="labuser2",
    )
    assert cmd[0] == "ssh"
    assert "-4" in cmd
    assert "NumberOfPasswordPrompts=1" in cmd
    assert "PreferredAuthentications=password" in cmd
    assert "PubkeyAuthentication=no" in cmd
    assert "labuser2@127.0.0.1" in cmd

    # Fail-fast stderr checks for sshd misconfiguration
    validate_ssh_attempt_stderr(
        "Permission denied, please try again.",
        target_host="127.0.0.1",
        target_port=22,
        target_user="labuser1",
    )
    with pytest.raises(RuntimeError, match="password authentication appears disabled"):
        validate_ssh_attempt_stderr(
            "labuser1@127.0.0.1: Permission denied (publickey).",
            target_host="127.0.0.1",
            target_port=22,
            target_user="labuser1",
        )
    with pytest.raises(RuntimeError, match="connection refused"):
        validate_ssh_attempt_stderr(
            "ssh: connect to host 127.0.0.1 port 22: Connection refused",
            target_host="127.0.0.1",
            target_port=22,
            target_user="labuser1",
        )

    catalog = load_host_scenarios(SCENARIOS_PATH)
    auth_log = tmp_path / "auth.log"
    auth_log.write_text("", encoding="utf-8")
    run_log = tmp_path / "data" / "interim" / "b1_h2_runs.jsonl"

    # Fail-fast when 0 lines are captured in auth.log (unless allow_empty_auth_slice=True)
    with pytest.raises(RuntimeError, match="captured 0 lines"):
        run_h2_cases(
            catalog=catalog,
            profile="b1",
            repo_root=tmp_path,
            auth_log_path=auth_log,
            case_ids=["H2-NEG-01"],
            reset_mode="none",
            post_action_wait_sec=0.0,
            attempt_executor=lambda _h, _p, _u, _pw: 255,
            sleep_fn=lambda _: None,
        )

    # Dry-run makes 0 attempts and writes 0 files
    dry_calls: list[tuple[str, int, str]] = []
    dry_records = run_h2_cases(
        catalog=catalog,
        profile="b1",
        repo_root=tmp_path,
        auth_log_path=auth_log,
        run_log_path=run_log,
        dry_run=True,
        attempt_executor=lambda h, p, u, _pw: (dry_calls.append((h, p, u)) or 255),
    )
    assert len(dry_records) == 12
    assert dry_calls == []
    assert not run_log.exists()

    # Verify strict Pre-case Reset -> win_start -> 100999 -> SSH attempts -> win_end ordering
    clock = _SteppingClock(datetime(2026, 12, 22, 11, 10, 0, tzinfo=UTC), step_sec=1)
    timeline: list[tuple[str, datetime]] = []
    sleeps: list[float] = []

    def fake_sleep(sec: float) -> None:
        sleeps.append(sec)
        clock.advance(sec)

    def fake_reset(mode: str, prof: str, use_sudo: bool) -> None:
        assert (mode, prof, use_sudo) == ("restart_wazuh_manager", "b1", False)
        timeline.append(("reset", clock.now()))
        clock.advance(6.0)

    def fake_marker(tag: str, tok: str, seq: int) -> None:
        assert tag == "lab_control"
        assert tok == "LAB_CORRELATION_CONTROL_MARKER"
        timeline.append((f"marker-{seq}", clock.now()))

    def fake_attempt(host: str, _port: int, user: str, _pw: str) -> int:
        assert host == "127.0.0.1"
        ts = clock.now()
        timeline.append(("ssh", ts))
        with auth_log.open("a", encoding="utf-8") as handle:
            handle.write(
                f"{ts.strftime('%b %d %H:%M:%S')} vm1-wazuh sshd[2026]: "
                f"Failed password for {user} from {host} port 54321 ssh2\n"
            )
        return 255

    records = run_h2_cases(
        catalog=catalog,
        profile="b1",
        repo_root=tmp_path,
        auth_log_path=auth_log,
        run_log_path=run_log,
        reset_mode="auto",
        control_marker_wait_sec=1.0,
        post_action_wait_sec=5.0,
        attempt_executor=fake_attempt,
        reset_executor=fake_reset,
        control_marker_emitter=fake_marker,
        sleep_fn=fake_sleep,
        now_fn=clock.now,
    )

    assert len(records) == 12
    # Check Pre-case Reset precedes win_start and control marker sits inside [win_start, win_end]
    reset_times = [ts for kind, ts in timeline if kind == "reset"]
    marker_times = [ts for kind, ts in timeline if kind.startswith("marker-")]
    assert len(reset_times) == 12
    assert len(marker_times) == 12
    for rec, r_ts, m_ts in zip(records, reset_times, marker_times, strict=True):
        assert r_ts < rec.ingest_window.start
        assert rec.ingest_window.start <= m_ts <= rec.ingest_window.end
        assert rec.details["reset_timing"] == "pre_case"
        assert rec.details["control_marker_emitted"] is True

    by_id = {r.case_id: r for r in records}
    neg6 = by_id["H2-NEG-06"]
    assert neg6.details["action_type"] == "ssh_failed_burst_split"
    assert neg6.details["planned_attempts"] == 6
    assert neg6.details["executed_attempts"] == 6
    assert neg6.details["cluster_count"] == 2
    assert neg6.details["inter_cluster_sleep_sec"] == 65.0
    assert (neg6.ingest_window.end - neg6.ingest_window.start).total_seconds() >= 80.0
    assert 65.0 in sleeps

    for rec in records:
        ev_file = tmp_path / rec.evidence_path
        assert ev_file.is_file()
        assert rec.sha256 == compute_file_sha256(ev_file)
        lines = [ln for ln in ev_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(lines) == rec.details["planned_attempts"]


def test_export_host_manifest_guards_and_48_case_merge(tmp_path: Path) -> None:
    catalog = load_host_scenarios(SCENARIOS_PATH)
    fim_dir = tmp_path / "lab_fim"
    outside_dir = tmp_path / "lab_outside"
    auth_log = tmp_path / "auth.log"
    auth_log.write_text("", encoding="utf-8")

    setup_fim_lab(catalog=catalog, fim_dir=fim_dir, outside_dir=outside_dir, reset=True)
    h1_log = tmp_path / "data" / "interim" / "b1_h1_runs.jsonl"
    h2_log = tmp_path / "data" / "interim" / "b1_h2_runs.jsonl"
    clock = _SteppingClock(datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC), step_sec=5)

    run_h1_cases(
        catalog=catalog,
        profile="b1",
        repo_root=tmp_path,
        fim_dir=fim_dir,
        outside_dir=outside_dir,
        run_log_path=h1_log,
        post_action_wait_sec=0.0,
        sleep_fn=lambda _: None,
        now_fn=clock.now,
    )
    run_h2_cases(
        catalog=catalog,
        profile="b1",
        repo_root=tmp_path,
        auth_log_path=auth_log,
        run_log_path=h2_log,
        reset_mode="none",
        post_action_wait_sec=0.0,
        attempt_executor=lambda host, _p, user, _pw: (
            auth_log.open("a", encoding="utf-8").write(
                f"Dec 22 11:05:00 vm1 sshd[1]: Failed password for {user} from {host} port 2222 ssh2\n"
            )
            and 255
        ),
        sleep_fn=lambda _: None,
        now_fn=clock.now,
    )

    # Guard 1: reject dry_run records in run log
    dry_log = tmp_path / "dry_runs.jsonl"
    append_execution_record(
        dry_log,
        HostCaseExecutionRecord(
            case_id="H1-POS-01",
            family="H1",
            split="dev",
            profile="b1",
            expected_alert=True,
            evidence_path="data/raw/host/b1_h1_pos_01_fim.log",
            sha256=None,
            source_origin="vm1-fim-host",
            ingest_window=IngestWindow(
                start=datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC),
                end=datetime(2026, 12, 22, 11, 0, 5, tzinfo=UTC),
            ),
            expected_rule_ids=["550", "100201"],
            dry_run=True,
            executed_at=datetime(2026, 12, 22, 11, 0, 5, tzinfo=UTC),
        ),
    )
    with pytest.raises(ValueError, match="Refusing to export dry_run"):
        build_host_manifest(run_log_paths=[dry_log], repo_root=tmp_path)

    # Guard 2: reject mixed b0 + b1 profiles
    b0_h1_log = tmp_path / "data" / "interim" / "b0_h1_runs.jsonl"
    setup_fim_lab(catalog=catalog, fim_dir=fim_dir, outside_dir=outside_dir, reset=True)
    run_h1_cases(
        catalog=catalog,
        profile="b0",
        repo_root=tmp_path,
        fim_dir=fim_dir,
        outside_dir=outside_dir,
        case_ids=["H1-NEG-01"],
        run_log_path=b0_h1_log,
        post_action_wait_sec=0.0,
        sleep_fn=lambda _: None,
        now_fn=clock.now,
    )
    with pytest.raises(ValueError, match="Refusing to mix multiple profiles"):
        build_host_manifest(run_log_paths=[b0_h1_log, h2_log], repo_root=tmp_path)

    # Guard 3: split_filter works cleanly
    test_only_bundle = build_host_manifest(
        run_log_paths=[h1_log, h2_log],
        repo_root=tmp_path,
        split_filter="test",
    )
    assert len(test_only_bundle.cases) == 16
    assert all(c.split == "test" for c in test_only_bundle.cases)

    # Guard 4: SHA-256 drift detected when evidence file is modified post-run
    ev_target = tmp_path / "data" / "raw" / "host" / "b0_h1_neg_01_fim.log"
    original_text = ev_target.read_text(encoding="utf-8")
    ev_target.write_text(original_text + "tampered\n", encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256 drift detected"):
        build_host_manifest(run_log_paths=[b0_h1_log], repo_root=tmp_path)
    ev_target.write_text(original_text, encoding="utf-8")

    # Full 48-case merge with 24 mock network cases passes validate_manifest(--strict-48)
    net_cases: list[dict[str, Any]] = []
    net_clock = _SteppingClock(datetime(2026, 12, 22, 9, 0, 0, tzinfo=UTC), step_sec=10)
    for fam in ("N1", "N2"):
        for split_name, count_per_class in (("dev", 2), ("test", 4)):
            for idx in range(1, count_per_class + 1):
                for is_pos in (True, False):
                    tag = "POS" if is_pos else "NEG"
                    suffix = f"{idx if split_name == 'dev' else idx + 2:02d}"
                    cid = f"{fam}-{tag}-{suffix}"
                    ev_rel = f"data/raw/network/{cid.lower().replace('-', '_')}.pcap"
                    ev_abs = tmp_path / ev_rel
                    ev_abs.parent.mkdir(parents=True, exist_ok=True)
                    ev_abs.write_bytes(f"mock-pcap-{cid}".encode())
                    st = net_clock.now()
                    en = net_clock.now()
                    net_cases.append(
                        {
                            "case_id": cid,
                            "family": fam,
                            "split": split_name,
                            "expected_alert": is_pos,
                            "evidence_path": ev_rel,
                            "sha256": compute_file_sha256(ev_abs),
                            "source_origin": "vm2-http-lab",
                            "ingest_window": {"start": st.isoformat(), "end": en.isoformat()},
                            "expected_rule_ids": ["9100001"] if is_pos else [],
                        }
                    )

    net_manifest_path = tmp_path / "manifests" / "manifest_network.json"
    net_manifest_path.parent.mkdir(parents=True, exist_ok=True)
    net_bundle = ManifestBundle.model_validate(
        {
            "manifest_version": "1.0.0",
            "suricata_version": "7.0.8",
            "wazuh_version": "4.9.2",
            "cases": net_cases,
        }
    )
    write_manifest_bundle(net_bundle, net_manifest_path)

    full_manifest_path = tmp_path / "manifests" / "manifest_b1.json"
    full_bundle = build_host_manifest(
        run_log_paths=[h1_log, h2_log],
        repo_root=tmp_path,
        merge_network_manifest=net_manifest_path,
    )
    write_manifest_bundle(full_bundle, full_manifest_path)
    assert (
        validate_manifest(
            manifest_path=full_manifest_path,
            repo_root=tmp_path,
            check_files=True,
            strict_full_dataset=True,
        )
        == []
    )


def test_export_wazuh_alerts_atomic_write_and_cli_entrypoints(tmp_path: Path) -> None:
    raw_alerts = tmp_path / "alerts.json"
    raw_alerts.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "timestamp": "2026-12-22T09:59:59+0000",
                        "id": "old-1",
                        "rule": {"id": "550", "level": 7},
                    }
                ),
                json.dumps(
                    {
                        "timestamp": "2026-12-22T11:00:05+0000",
                        "id": "fim-1",
                        "rule": {"id": "100201", "level": 10},
                    }
                ),
                json.dumps(
                    {
                        "timestamp": "2026-12-22T11:01:00+0000",
                        "id": "ssh-1",
                        "rule": {"id": "100202", "level": 10},
                    }
                ),
                json.dumps(
                    {
                        "timestamp": "2026-12-22T11:01:10+0000",
                        "id": "ctrl-1",
                        "rule": {"id": "100999", "level": 3},
                    }
                ),
                "{truncated-json-line",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # Atomic write: malformed JSON must NOT leave a partial output file behind
    out_alerts = tmp_path / "data" / "raw" / "b1_alerts.json"
    with pytest.raises(ValueError, match="Malformed JSON"):
        export_wazuh_alerts(source_path=raw_alerts, output_path=out_alerts, skip_malformed=False)
    assert not out_alerts.exists()
    assert not out_alerts.with_name(out_alerts.name + ".part").exists()

    summary = export_wazuh_alerts(
        source_path=raw_alerts,
        output_path=out_alerts,
        since=datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC),
        until=datetime(2026, 12, 22, 11, 5, 0, tzinfo=UTC),
        skip_malformed=True,
    )
    assert out_alerts.is_file()
    assert summary.exported_alerts == 3
    assert summary.skipped_out_of_range == 1
    assert summary.malformed_lines == 1
    assert summary.tracked_rule_counts == {"100201": 1, "100202": 1, "100999": 1}

    # Direct CLI main(argv) exit code checks (0 on valid, 1 on invalid)
    fim_dir = tmp_path / "cli_fim"
    outside_dir = tmp_path / "cli_outside"
    assert (
        setup_fim_main(
            [
                "--scenarios",
                str(SCENARIOS_PATH),
                "--fim-dir",
                str(fim_dir),
                "--outside-dir",
                str(outside_dir),
                "--reset",
                "--baseline-out",
                str(tmp_path / "cli_baseline.json"),
            ]
        )
        == 0
    )
    assert setup_fim_main(["--scenarios", str(tmp_path / "missing.yaml")]) == 1

    h1_cli_log = tmp_path / "cli_h1.jsonl"
    assert (
        run_h1_main(
            [
                "--profile",
                "b1",
                "--scenarios",
                str(SCENARIOS_PATH),
                "--repo-root",
                str(tmp_path),
                "--fim-dir",
                str(fim_dir),
                "--outside-dir",
                str(outside_dir),
                "--case-id",
                "H1-NEG-01",
                "--run-log",
                str(h1_cli_log),
                "--overwrite-run-log",
                "--post-action-wait-sec",
                "0",
            ]
        )
        == 0
    )
    assert run_h1_main(["--profile", "b1", "--case-id", "H1-DOES-NOT-EXIST"]) == 1

    assert (
        run_h2_main(
            [
                "--profile",
                "b1",
                "--scenarios",
                str(SCENARIOS_PATH),
                "--split",
                "test",
                "--dry-run",
            ]
        )
        == 0
    )
    assert run_h2_main(["--profile", "b1", "--scenarios", str(tmp_path / "missing.yaml")]) == 1

    cli_manifest = tmp_path / "cli_manifest.json"
    assert (
        export_manifest_main(
            [
                "--run-log",
                str(h1_cli_log),
                "--output",
                str(cli_manifest),
                "--repo-root",
                str(tmp_path),
            ]
        )
        == 0
    )
    assert (
        export_manifest_main(
            [
                "--run-log",
                str(tmp_path / "no_such.jsonl"),
                "--output",
                str(cli_manifest),
            ]
        )
        == 1
    )

    cli_alerts_out = tmp_path / "cli_alerts.json"
    assert (
        export_alerts_main(
            [
                "--source",
                str(raw_alerts),
                "--output",
                str(cli_alerts_out),
                "--skip-malformed",
                "--summary-json",
                str(tmp_path / "cli_alerts_summary.json"),
            ]
        )
        == 0
    )
    assert export_alerts_main(["--source", str(raw_alerts), "--output", str(cli_alerts_out)]) == 1


# ---------------------------------------------------------------------------
# Package 4 E2E Integration with Khánh's Real scripts/run_pipeline.py
# ---------------------------------------------------------------------------


def _make_fim_alert(
    *,
    alert_id: str,
    timestamp: datetime,
    rule_id: str,
    path: str,
    event_kind: str,
    sha256_after: str,
) -> dict[str, Any]:
    return {
        "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S+0000"),
        "id": alert_id,
        "rule": {
            "id": rule_id,
            "level": 10 if rule_id == "100201" else 7,
            "description": f"Lab FIM alert ({event_kind}) on {path}",
            "groups": ["ossec", "syscheck", "lab_fim"],
        },
        "decoder": {"name": "syscheck_integrity_changed"},
        "location": "syscheck",
        "syscheck": {
            "path": path,
            "event": event_kind,
            "sha256_after": sha256_after,
        },
    }


def _make_ssh_alert(
    *,
    alert_id: str,
    timestamp: datetime,
    rule_id: str,
    user: str,
    src_ip: str = "127.0.0.1",
) -> dict[str, Any]:
    return {
        "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S+0000"),
        "id": alert_id,
        "rule": {
            "id": rule_id,
            "level": 10 if rule_id in ("5763", "100202") else 5,
            "description": f"sshd alert rule {rule_id}",
            "groups": ["syslog", "sshd", "authentication_failed", "authentication_failures"],
        },
        "decoder": {"name": "sshd"},
        "location": "/var/log/auth.log",
        "data": {"srcip": src_ip, "dstuser": user},
        "full_log": (
            f"Dec 22 11:00:00 vm1-wazuh sshd[4242]: Failed password for {user} "
            f"from {src_ip} port 54321 ssh2"
        ),
    }


def _make_wazuh_started_502_alert(*, alert_id: str, timestamp: datetime) -> dict[str, Any]:
    """Simulate real Wazuh Rule 502 emitted on every `systemctl restart wazuh-manager`."""
    return {
        "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S+0000"),
        "id": alert_id,
        "rule": {
            "id": "502",
            "level": 3,
            "description": "Wazuh server started.",
            "groups": ["ossec"],
        },
        "decoder": {"name": "ossec"},
        "location": "wazuh-monitord",
        "full_log": "ossec: Ossec started.",
    }


def _make_control_marker_alert(*, alert_id: str, timestamp: datetime, seq: int) -> dict[str, Any]:
    return {
        "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S+0000"),
        "id": alert_id,
        "rule": {
            "id": "100999",
            "level": 3,
            "description": "Lab pipeline correlation reset control marker.",
            "groups": ["syslog", "lab_control"],
        },
        "decoder": {"name": "syslog"},
        "location": "/var/log/syslog",
        "full_log": (
            f"Dec 22 11:00:00 vm1-wazuh lab_control: "
            f"LAB_CORRELATION_CONTROL_MARKER seq={seq} status=reset_ok"
        ),
    }


def _run_host_profile_simulation(
    *,
    tmp_path: Path,
    profile: str,
    start_time: datetime,
) -> tuple[Path, Path]:
    """Run all 16 test host cases (H1 + H2) for a profile at a distinct live wall-clock hour."""
    catalog = load_host_scenarios(SCENARIOS_PATH)
    fim_dir = tmp_path / f"{profile}_fim"
    outside_dir = tmp_path / f"{profile}_outside"
    auth_log = tmp_path / f"{profile}_auth.log"
    auth_log.write_text("", encoding="utf-8")

    setup_fim_lab(catalog=catalog, fim_dir=fim_dir, outside_dir=outside_dir, reset=True)

    clock = _SteppingClock(start_time, step_sec=10)
    h1_log = tmp_path / "data" / "interim" / "host_runs" / f"{profile}_h1.jsonl"
    h2_log = tmp_path / "data" / "interim" / "host_runs" / f"{profile}_h2.jsonl"

    h1_records = run_h1_cases(
        catalog=catalog,
        profile=profile,  # type: ignore[arg-type]
        repo_root=tmp_path,
        fim_dir=fim_dir,
        outside_dir=outside_dir,
        split="test",
        run_log_path=h1_log,
        overwrite_run_log=True,
        post_action_wait_sec=0.0,
        sleep_fn=lambda _: None,
        now_fn=clock.now,
    )

    reset_timestamps: list[datetime] = []
    marker_timestamps: list[datetime] = []

    def sim_reset(_mode: str, _prof: str, _use_sudo: bool) -> None:
        # Advance clock and record exact moment Rule 502 fires BEFORE win_start
        clock.advance(2.0)
        reset_timestamps.append(clock.now())
        clock.advance(6.0)

    def sim_marker(_tag: str, _tok: str, _seq: int) -> None:
        marker_timestamps.append(clock.now())

    h2_records = run_h2_cases(
        catalog=catalog,
        profile=profile,  # type: ignore[arg-type]
        repo_root=tmp_path,
        auth_log_path=auth_log,
        split="test",
        run_log_path=h2_log,
        overwrite_run_log=True,
        reset_mode="auto",
        control_marker_wait_sec=1.0,
        post_action_wait_sec=5.0,
        attempt_executor=lambda host, _p, user, _pw: (
            auth_log.open("a", encoding="utf-8").write(
                f"Dec 22 10:00:00 vm1 sshd[99]: Failed password for {user} from {host} port 50000 ssh2\n"
            )
            and 255
        ),
        reset_executor=sim_reset,
        control_marker_emitter=sim_marker,
        sleep_fn=lambda sec: clock.advance(sec),
        now_fn=clock.now,
    )

    manifest_path = tmp_path / "manifests" / f"manifest_{profile}.json"
    bundle = build_host_manifest(run_log_paths=[h1_log, h2_log], repo_root=tmp_path)
    write_manifest_bundle(bundle, manifest_path)

    # Synthesize realistic Wazuh 4.9.2 alerts following the exact live timeline
    fim_event_map = {
        "H1-POS-03": ("modified", "550"),
        "H1-POS-04": ("added", "554"),
        "H1-POS-05": ("deleted", "553"),
        "H1-POS-06": ("modified", "550"),
    }
    alerts: list[dict[str, Any]] = []
    for rec in h1_records:
        mid_ts = rec.ingest_window.start + (rec.ingest_window.end - rec.ingest_window.start) / 2
        if rec.expected_alert and profile == "b1":
            ev_kind, _b0_rid = fim_event_map[rec.case_id]
            alerts.append(
                _make_fim_alert(
                    alert_id=f"{profile}-{rec.case_id}",
                    timestamp=mid_ts,
                    rule_id="100201",
                    path=str(rec.details["target_path"]),
                    event_kind=ev_kind,
                    sha256_after=str(rec.details["after"].get("sha256") or "deleted"),
                )
            )
        elif rec.expected_alert and profile == "b0" and rec.case_id in ("H1-POS-04",):
            # Simulate B0 periodic scan catching 1 added file (rule 554) inside window
            ev_kind, b0_rid = fim_event_map[rec.case_id]
            alerts.append(
                _make_fim_alert(
                    alert_id=f"{profile}-{rec.case_id}",
                    timestamp=mid_ts,
                    rule_id=b0_rid,
                    path=str(rec.details["target_path"]),
                    event_kind=ev_kind,
                    sha256_after=str(rec.details["after"].get("sha256") or "none"),
                )
            )

    for seq, (rec, r_ts, m_ts) in enumerate(
        zip(h2_records, reset_timestamps, marker_timestamps, strict=True),
        start=1,
    ):
        # Real Wazuh Rule 502 fires on Pre-case Reset (< win_start)!
        alerts.append(
            _make_wazuh_started_502_alert(
                alert_id=f"{profile}-{rec.case_id}-start502",
                timestamp=r_ts,
            )
        )
        # Real control marker 100999 fires right after win_start (inside [win_start, win_end])!
        alerts.append(
            _make_control_marker_alert(
                alert_id=f"{profile}-{rec.case_id}-ctrl",
                timestamp=m_ts,
                seq=seq,
            )
        )

        mid_ts = rec.ingest_window.start + (rec.ingest_window.end - rec.ingest_window.start) / 2
        user = str(rec.details["target_user"])
        attempts = int(rec.details["planned_attempts"])

        # Isolated single-attempt 5760 fires on EVERY SSH case (including all H2 negatives!)
        alerts.append(
            _make_ssh_alert(
                alert_id=f"{profile}-{rec.case_id}-single",
                timestamp=m_ts + timedelta(seconds=1),
                rule_id="5760",
                user=user,
            )
        )

        # Burst correlation firing logic matching B0 (5763 >= 8) vs B1 (100202 >= 5)
        if rec.expected_alert:
            if profile == "b0" and attempts >= 8:
                alerts.append(
                    _make_ssh_alert(
                        alert_id=f"{profile}-{rec.case_id}-burst",
                        timestamp=mid_ts,
                        rule_id="5763",
                        user=user,
                    )
                )
            elif profile == "b1" and attempts >= 5:
                alerts.append(
                    _make_ssh_alert(
                        alert_id=f"{profile}-{rec.case_id}-burst",
                        timestamp=mid_ts,
                        rule_id="100202",
                        user=user,
                    )
                )

    alerts.sort(key=lambda a: a["timestamp"])
    alerts_path = tmp_path / "data" / "raw" / f"{profile}_alerts.json"
    alerts_path.parent.mkdir(parents=True, exist_ok=True)
    alerts_path.write_text(
        "\n".join(json.dumps(a) for a in alerts) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return manifest_path, alerts_path


def test_e2e_host_b0_vs_b1_with_rule_502_and_khanh_pipeline(tmp_path: Path) -> None:
    """Verify B0 (10:00Z) vs B1 (11:00Z) live host runs + Rule 502 via Khánh's run_pipeline.py."""
    b0_manifest, b0_alerts = _run_host_profile_simulation(
        tmp_path=tmp_path,
        profile="b0",
        start_time=datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC),
    )
    b1_manifest, b1_alerts = _run_host_profile_simulation(
        tmp_path=tmp_path,
        profile="b1",
        start_time=datetime(2026, 12, 22, 11, 0, 0, tzinfo=UTC),
    )

    rc_b0 = pipeline_main(
        [
            "run",
            "--run-id",
            "b0-host-e2e",
            "--profile",
            "B0",
            "--mode",
            "batch",
            "--manifest",
            str(b0_manifest),
            "--repo-root",
            str(tmp_path),
            "--interim-root",
            str(tmp_path / "data" / "interim"),
            "--processed-root",
            str(tmp_path / "data" / "processed"),
            "--reports-root",
            str(tmp_path / "reports"),
            "--wazuh-alerts",
            str(b0_alerts),
            "--split",
            "test",
            "--control-rule-id",
            "100999",
            "--abort-on-evidence-error",
        ]
    )
    assert rc_b0 == 0

    rc_b1 = pipeline_main(
        [
            "run",
            "--run-id",
            "b1-host-e2e",
            "--profile",
            "B1",
            "--mode",
            "batch",
            "--manifest",
            str(b1_manifest),
            "--repo-root",
            str(tmp_path),
            "--interim-root",
            str(tmp_path / "data" / "interim"),
            "--processed-root",
            str(tmp_path / "data" / "processed"),
            "--reports-root",
            str(tmp_path / "reports"),
            "--wazuh-alerts",
            str(b1_alerts),
            "--split",
            "test",
            "--control-rule-id",
            "100999",
            "--compare-with-run",
            "b0-host-e2e",
            "--abort-on-evidence-error",
        ]
    )
    assert rc_b1 == 0

    comp_path = tmp_path / "reports" / "comparison_b0_b1.json"
    comp = B0B1ComparisonReport.model_validate_json(comp_path.read_text(encoding="utf-8"))
    assert comp.case_count == 16
    # B0: 1/4 H1 (554) + 2/4 H2 (5763 on 8,9 attempts) = 3 TP, 0 FP, 5 FN, 8 TN
    assert comp.overall.b0.tp == 3
    assert comp.overall.b0.fp == 0
    assert comp.overall.b0.fn_total == 5
    assert comp.overall.b0.tn_verified == 8
    # B1: 4/4 H1 (100201) + 4/4 H2 (100202 on 5,6,8,9 attempts) = 8 TP, 0 FP, 0 FN, 8 TN
    assert comp.overall.b1.tp == 8
    assert comp.overall.b1.fp == 0
    assert comp.overall.b1.fn_total == 0
    assert comp.overall.b1.tn_verified == 8
    assert comp.overall.b1.precision == 1.0
    assert comp.overall.b1.recall_e2e == 1.0
    assert comp.overall.b1.fpr == 0.0

    # Verify Rule 502 before win_start NEVER shifts or drops control_marker_id on any H2 case!
    for run_id, prefix in (("b0-host-e2e", "b0"), ("b1-host-e2e", "b1")):
        summaries_path = tmp_path / "data" / "interim" / run_id / "case_summaries.jsonl"
        summaries = [
            CaseCollectionSummary.model_validate_json(line)
            for line in summaries_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        h2_summaries = [s for s in summaries if s.family == "H2"]
        assert len(h2_summaries) == 8
        for h2_sum in h2_summaries:
            assert h2_sum.control_marker_id == f"wazuh-{prefix}-{h2_sum.case_id}-ctrl"
            assert h2_sum.tool_fail is False

        collected_text = (
            tmp_path / "data" / "interim" / run_id / "collected_records.jsonl"
        ).read_text(encoding="utf-8")
        assert '"100999"' not in collected_text
        assert '"502"' not in collected_text

    b1_events_path = tmp_path / "data" / "processed" / "b1_events.jsonl"
    b1_events = [
        NormalizedEvent.model_validate_json(line)
        for line in b1_events_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert all(ev.rule_id not in ("100999", "502") for ev in b1_events)
    fim_events = [ev for ev in b1_events if ev.case_id.startswith("H1-")]
    assert len(fim_events) == 4
    assert all(ev.source_type == "wazuh_fim" and "/opt/lab_fim/" in ev.evidence for ev in fim_events)


# ---------------------------------------------------------------------------
# Publish-to-GitHub CI Helper Tests (publish_results.py)
# ---------------------------------------------------------------------------


def _write_single_case_manifest(repo: Path, *, evidence_text: str = "fim evidence\n") -> Path:
    ev_rel = "data/raw/host/b1_h1_pos_01_fim.log"
    ev_abs = repo / ev_rel
    ev_abs.parent.mkdir(parents=True, exist_ok=True)
    ev_abs.write_text(evidence_text, encoding="utf-8")
    digest = compute_file_sha256(ev_abs)

    manifest_path = repo / "manifests" / "manifest_b1.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    bundle = ManifestBundle.model_validate(
        {
            "manifest_version": "1.0.0",
            "suricata_version": "7.0.8",
            "wazuh_version": "4.9.2",
            "cases": [
                {
                    "case_id": "H1-POS-01",
                    "family": "H1",
                    "split": "dev",
                    "expected_alert": True,
                    "evidence_path": ev_rel,
                    "sha256": digest,
                    "source_origin": "vm1-fim-host",
                    "ingest_window": {
                        "start": "2026-12-31T10:00:00Z",
                        "end": "2026-12-31T10:00:30Z",
                    },
                    "expected_rule_ids": ["550", "100201"],
                }
            ],
        }
    )
    write_manifest_bundle(bundle, manifest_path)
    return manifest_path


def test_publish_results_security_size_and_validation_gates(tmp_path: Path) -> None:
    manifest_path = _write_single_case_manifest(tmp_path)
    alerts_path = tmp_path / "data" / "raw" / "b1_alerts.json"
    alerts_path.write_text('{"timestamp":"2026-12-31T10:00:10+0000"}\n', encoding="utf-8")

    # 1. Empty inputs rejected
    with pytest.raises(ValueError, match="Specify at least one"):
        collect_and_validate_publish_files(PublishConfig(repo_root=tmp_path))

    # 2. Disallowed paths outside Member L publish scope rejected
    other_file = tmp_path / "scripts" / "schemas.py"
    other_file.parent.mkdir(parents=True, exist_ok=True)
    other_file.write_text("# untouched\n", encoding="utf-8")
    with pytest.raises(ValueError, match="outside allowed paths"):
        collect_and_validate_publish_files(
            PublishConfig(repo_root=tmp_path, extra_paths=[Path("scripts/schemas.py")])
        )

    # 3. Secret filenames (.env / .key) rejected even under allowed prefix
    secret_env = tmp_path / "configs" / "wazuh" / ".env"
    secret_env.parent.mkdir(parents=True, exist_ok=True)
    secret_env.write_text("LLM_API_KEY=your_api_key_here\n", encoding="utf-8")
    with pytest.raises(ValueError, match="sensitive filename"):
        collect_and_validate_publish_files(
            PublishConfig(repo_root=tmp_path, extra_paths=[Path("configs/wazuh/.env")])
        )

    # 4. Secret content (API token / private key / Tailscale IP in configs) rejected
    bad_cfg = tmp_path / "configs" / "wazuh" / "leaked.conf"
    bad_cfg.write_text("host=100.64.0.42\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Private Tailscale IP"):
        collect_and_validate_publish_files(
            PublishConfig(repo_root=tmp_path, extra_paths=[Path("configs/wazuh/leaked.conf")])
        )
    bad_cfg.write_text("token=ghp_1234567890abcdefghijklmnop\n", encoding="utf-8")
    with pytest.raises(ValueError, match="GITHUB_TOKEN"):
        collect_and_validate_publish_files(
            PublishConfig(repo_root=tmp_path, extra_paths=[Path("configs/wazuh/leaked.conf")])
        )

    # 5. File size cap enforced
    with pytest.raises(ValueError, match="exceeding max_file_mb"):
        collect_and_validate_publish_files(
            PublishConfig(
                repo_root=tmp_path,
                alerts_paths=[Path("data/raw/b1_alerts.json")],
                max_file_mb=0.00001,
            )
        )

    # 6. Happy path auto-includes referenced evidence_path from manifest
    files = collect_and_validate_publish_files(
        PublishConfig(
            repo_root=tmp_path,
            manifest_paths=[manifest_path],
            alerts_paths=[alerts_path],
        )
    )
    assert files == [
        "manifests/manifest_b1.json",
        "data/raw/host/b1_h1_pos_01_fim.log",
        "data/raw/b1_alerts.json",
    ]


def test_publish_results_dry_run_no_push_and_bare_remote_push(tmp_path: Path) -> None:
    remote_dir = tmp_path / "remote.git"
    repo_dir = tmp_path / "repo"
    subprocess.run(["git", "init", "--bare", str(remote_dir)], check=True, capture_output=True)
    subprocess.run(["git", "init", "-b", "dev", str(repo_dir)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.name", "Test User"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "remote", "add", "origin", str(remote_dir)],
        check=True,
        capture_output=True,
    )
    (repo_dir / "README.md").write_text("init\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "README.md"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-m", "chore: init"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "push", "-u", "origin", "dev"],
        check=True,
        capture_output=True,
    )

    manifest_path = _write_single_case_manifest(repo_dir)
    alerts_path = repo_dir / "data" / "raw" / "b1_alerts.json"
    alerts_path.write_text('{"timestamp":"2026-12-31T10:00:10+0000"}\n', encoding="utf-8")
    # Unrelated untracked secret file must NEVER be staged
    (repo_dir / ".env").write_text("LLM_API_KEY=sk-proj-secret1234567890123456\n", encoding="utf-8")

    # 1. Dry-run CLI makes zero commits
    rc_dry = publish_results_main(
        [
            "--repo-root",
            str(repo_dir),
            "--branch",
            "dev",
            "--manifest",
            str(manifest_path),
            "--alerts",
            str(alerts_path),
            "--dry-run",
        ]
    )
    assert rc_dry == 0

    # 2. Human-gate mode (--no-push): commits locally without pushing
    res_local = publish_results(
        PublishConfig(
            repo_root=repo_dir,
            branch="dev",
            manifest_paths=[manifest_path],
            alerts_paths=[alerts_path],
            pull_before_commit=True,
            push=False,
        )
    )
    assert res_local.committed is True
    assert res_local.pushed is False
    assert res_local.commit_sha is not None

    # 3. Idempotent re-run when nothing changed
    res_noop = publish_results(
        PublishConfig(
            repo_root=repo_dir,
            branch="dev",
            manifest_paths=[manifest_path],
            alerts_paths=[alerts_path],
            pull_before_commit=False,
            push=False,
        )
    )
    assert res_noop.committed is False

    # 4. Update alerts and push cleanly to bare remote `origin/dev`
    alerts_path.write_text(
        '{"timestamp":"2026-12-31T10:00:10+0000","rule":{"id":"100201"}}\n',
        encoding="utf-8",
    )
    rc_push = publish_results_main(
        [
            "--repo-root",
            str(repo_dir),
            "--branch",
            "dev",
            "--manifest",
            str(manifest_path),
            "--alerts",
            str(alerts_path),
        ]
    )
    assert rc_push == 0

    remote_tree = subprocess.run(
        ["git", "--git-dir", str(remote_dir), "ls-tree", "-r", "--name-only", "dev"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.splitlines()
    assert "manifests/manifest_b1.json" in remote_tree
    assert "data/raw/host/b1_h1_pos_01_fim.log" in remote_tree
    assert "data/raw/b1_alerts.json" in remote_tree
    assert ".env" not in remote_tree

    # 5. CLI error exit code 1 on missing file
    assert (
        publish_results_main(
            ["--repo-root", str(repo_dir), "--alerts", "data/raw/missing_alerts.json"]
        )
        == 1
    )
