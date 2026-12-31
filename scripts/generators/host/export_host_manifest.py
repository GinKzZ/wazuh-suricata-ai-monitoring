"""Build profile-specific host manifests and optionally merge with network manifest (Member L)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from scripts.generators.host.config import (
    HostCaseExecutionRecord,
    compute_file_sha256,
)
from scripts.schemas import ManifestBundle, ManifestCase, SplitType
from scripts.validate_manifest import validate_manifest


def load_execution_records(run_log_paths: list[Path]) -> list[HostCaseExecutionRecord]:
    """Load HostCaseExecutionRecord entries from one or more JSONL run logs."""
    latest_by_case: dict[str, HostCaseExecutionRecord] = {}
    for log_path in run_log_paths:
        if not log_path.is_file():
            raise FileNotFoundError(f"Host execution run log not found: {log_path}")
        for line_no, raw_line in enumerate(
            log_path.read_text(encoding="utf-8").splitlines(),
            start=1,
        ):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                rec = HostCaseExecutionRecord.model_validate_json(stripped)
            except Exception as exc:
                raise ValueError(f"Invalid record in {log_path}:{line_no}: {exc}") from exc
            if rec.dry_run:
                raise ValueError(
                    f"Refusing to export dry_run record for {rec.case_id} from {log_path}:{line_no}"
                )
            latest_by_case[rec.case_id] = rec

    return list(latest_by_case.values())


def build_host_manifest(
    *,
    run_log_paths: list[Path],
    repo_root: Path = Path("."),
    manifest_version: str = "1.0.0",
    suricata_version: str = "7.0.8",
    wazuh_version: str = "4.9.2",
    split_filter: SplitType | None = None,
    merge_network_manifest: Path | None = None,
    sort_by_window: bool = True,
) -> ManifestBundle:
    """Build a schema-validated ManifestBundle from host run logs and optional network manifest."""
    records = load_execution_records(run_log_paths)
    if split_filter is not None:
        records = [rec for rec in records if rec.split == split_filter]
    if not records:
        raise ValueError("No host execution records found to export.")

    distinct_profiles = sorted({rec.profile for rec in records})
    if len(distinct_profiles) > 1:
        raise ValueError(
            "Refusing to mix multiple profiles in one manifest: "
            f"{', '.join(distinct_profiles)}"
        )

    host_cases: list[ManifestCase] = []
    for rec in records:
        evidence_file = (repo_root / rec.evidence_path).resolve()
        if not evidence_file.is_file():
            raise FileNotFoundError(
                f"{rec.case_id}: evidence file missing at {rec.evidence_path}"
            )
        actual_sha = compute_file_sha256(evidence_file)
        if rec.sha256 is not None and rec.sha256.lower() != actual_sha.lower():
            raise ValueError(
                f"{rec.case_id}: SHA-256 drift detected for {rec.evidence_path} "
                f"(recorded={rec.sha256}, actual={actual_sha})"
            )
        host_cases.append(
            ManifestCase(
                case_id=rec.case_id,
                family=rec.family,
                split=rec.split,
                expected_alert=rec.expected_alert,
                evidence_path=rec.evidence_path,
                sha256=actual_sha,
                source_origin=rec.source_origin,
                ingest_window=rec.ingest_window,
                expected_rule_ids=list(rec.expected_rule_ids),
                notes=rec.notes,
            )
        )

    all_cases: list[ManifestCase] = []
    if merge_network_manifest is not None:
        if not merge_network_manifest.is_file():
            raise FileNotFoundError(
                f"Network manifest file not found: {merge_network_manifest}"
            )
        net_raw = json.loads(merge_network_manifest.read_text(encoding="utf-8"))
        net_bundle = ManifestBundle.model_validate(net_raw)
        suricata_version = net_bundle.suricata_version
        all_cases.extend(net_bundle.cases)

    all_cases.extend(host_cases)
    if sort_by_window:
        all_cases.sort(key=lambda c: (c.ingest_window.start, c.case_id))

    return ManifestBundle(
        manifest_version=manifest_version,
        suricata_version=suricata_version,
        wazuh_version=wazuh_version,
        cases=all_cases,
    )


def write_manifest_bundle(bundle: ManifestBundle, output_path: Path) -> None:
    """Serialize ManifestBundle to pretty-printed UTF-8 JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = bundle.model_dump(mode="json")
    output_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build CLI parser for host manifest export and optional network manifest merge."""
    parser = argparse.ArgumentParser(
        description="Export profile-specific manifest JSON validated against scripts/schemas.py."
    )
    parser.add_argument(
        "--run-log",
        action="append",
        required=True,
        type=Path,
        help="Path to host execution JSONL log from run_h1_fim.py / run_h2_ssh.py (repeatable)",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Output manifest JSON path (e.g., manifests/manifest_b0.json or manifests/manifest_b1.json)",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Repository root directory for resolving evidence_path and verifying SHA-256",
    )
    parser.add_argument(
        "--merge-network-manifest",
        type=Path,
        default=None,
        help="Optional network manifest JSON (N1, N2 from Member P) to merge into a 48-case manifest",
    )
    parser.add_argument(
        "--manifest-version",
        default="1.0.0",
        help="Manifest schema/dataset version string (default: 1.0.0)",
    )
    parser.add_argument(
        "--suricata-version",
        default="7.0.8",
        help="Suricata version metadata (default: 7.0.8)",
    )
    parser.add_argument(
        "--wazuh-version",
        default="4.9.2",
        help="Wazuh version metadata (default: 4.9.2)",
    )
    parser.add_argument(
        "--split",
        choices=["dev", "test"],
        default=None,
        help="Optional split filter applied to host execution records before export",
    )
    parser.add_argument(
        "--strict-48",
        action="store_true",
        help="Require full 48-case validation (16 dev + 32 test across N1, N2, H1, H2)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `python -m scripts.generators.host.export_host_manifest`."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        bundle = build_host_manifest(
            run_log_paths=args.run_log,
            repo_root=args.repo_root,
            manifest_version=args.manifest_version,
            suricata_version=args.suricata_version,
            wazuh_version=args.wazuh_version,
            split_filter=args.split,
            merge_network_manifest=args.merge_network_manifest,
        )
        write_manifest_bundle(bundle, args.output)
        errors = validate_manifest(
            manifest_path=args.output,
            repo_root=args.repo_root,
            check_files=True,
            strict_full_dataset=args.strict_48,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"MANIFEST EXPORT ERROR: {exc}", file=sys.stderr)
        return 1

    if errors:
        print("EXPORTED MANIFEST FAILED VALIDATION:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"OK: exported {len(bundle.cases)} verified cases to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
