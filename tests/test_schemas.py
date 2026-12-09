"""Unit tests for Pydantic schemas and manifest validator."""

import hashlib
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from scripts.schemas import CaseEvaluation, ManifestBundle, NormalizedEvent
from scripts.validate_manifest import validate_manifest


def test_valid_example_manifest() -> None:
    manifest_file = Path("manifests/manifest.example.json")
    data = json.loads(manifest_file.read_text(encoding="utf-8"))
    bundle = ManifestBundle.model_validate(data)
    assert len(bundle.cases) == 2
    assert bundle.cases[0].case_id == "N1-POS-01"


def test_positive_case_requires_rule_ids() -> None:
    bad_case = {
        "manifest_version": "1.0.0",
        "suricata_version": "7.0.8",
        "wazuh_version": "4.9.2",
        "cases": [
            {
                "case_id": "N2-POS-01",
                "family": "N2",
                "split": "dev",
                "expected_alert": True,
                "evidence_path": "data/raw/network/n2_pos_01.pcap",
                "sha256": "a" * 64,
                "source_origin": "vm2-http-lab",
                "ingest_window": {
                    "start": "2026-12-09T10:00:00Z",
                    "end": "2026-12-09T10:00:10Z",
                },
                "expected_rule_ids": [],
            }
        ],
    }
    with pytest.raises(ValidationError):
        ManifestBundle.model_validate(bad_case)


def test_normalized_event_schema() -> None:
    ev = NormalizedEvent(
        run_id="run-b0-001",
        case_id="N1-POS-01",
        source_record_id="eve-1042",
        source_type="suricata_eve",
        rule_id="9100001",
        event_time="2026-12-09T10:00:05Z",
        ingest_time="2026-12-09T10:00:08Z",
        src_ip="10.0.0.2",
        evidence="GET /download?file=../../canary.txt HTTP/1.1",
        collector_mode="batch",
    )
    assert ev.collector_mode == "batch"


def test_case_evaluation_schema() -> None:
    row = CaseEvaluation(
        run_id="run-b1-001",
        config_profile="B1",
        case_id="H1-POS-01",
        family="H1",
        split="test",
        expected_alert=True,
        detected=True,
        outcome="TP",
        tool_fail=False,
        matched_event_ids=["wazuh-550-01"],
        processing_ms=145.2,
    )
    assert row.outcome == "TP"


def test_validate_manifest_with_file_checksum(tmp_path: Path) -> None:
    raw_dir = tmp_path / "data" / "raw" / "network"
    raw_dir.mkdir(parents=True)
    pcap_file = raw_dir / "sample.pcap"
    payload = b"dummy-pcap-bytes"
    pcap_file.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    manifest_path = tmp_path / "manifest.json"
    manifest_payload = {
        "manifest_version": "1.0.0",
        "suricata_version": "7.0.8",
        "wazuh_version": "4.9.2",
        "cases": [
            {
                "case_id": "N1-POS-01",
                "family": "N1",
                "split": "dev",
                "expected_alert": True,
                "evidence_path": "data/raw/network/sample.pcap",
                "sha256": digest,
                "source_origin": "vm2-http-lab",
                "ingest_window": {
                    "start": "2026-12-09T10:00:00Z",
                    "end": "2026-12-09T10:00:10Z",
                },
                "expected_rule_ids": ["9100001"],
            }
        ],
    }
    manifest_path.write_text(json.dumps(manifest_payload), encoding="utf-8")

    errors = validate_manifest(manifest_path, repo_root=tmp_path, check_files=True)
    assert errors == []
