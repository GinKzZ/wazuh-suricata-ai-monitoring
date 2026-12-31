"""Execute H1 (FIM) host scenarios and record factual before/after evidence (Member L)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from scripts.generators.host.config import (
    FileSnapshot,
    HostCaseExecutionRecord,
    HostCaseSpec,
    HostScenarioCatalog,
    ProfileSlug,
    append_execution_record,
    capture_file_snapshot,
    compute_file_sha256,
    format_utc_iso,
    load_host_scenarios,
    normalize_profile,
    remap_host_path,
    utc_now,
)
from scripts.schemas import IngestWindow, SplitType

SleepFn = Callable[[float], None]
NowFn = Callable[[], datetime]


def _execute_h1_action(
    *,
    action: dict[str, Any],
    resolved_target: Path,
    canonical_target: str,
) -> dict[str, Any]:
    """Execute one H1 filesystem action and return factual operation metadata (label-free)."""
    action_type = str(action["type"]).strip()

    if action_type == "append_line":
        content = str(action["content"])
        if not resolved_target.is_file():
            raise FileNotFoundError(f"FIM target missing before append_line: {resolved_target}")
        with resolved_target.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        return {"bytes_appended": len(content.encode("utf-8"))}

    if action_type == "chmod":
        new_mode = str(action["new_mode"])
        if not resolved_target.exists():
            raise FileNotFoundError(f"FIM target missing before chmod: {resolved_target}")
        resolved_target.chmod(int(new_mode, 8))
        return {"applied_mode": new_mode}

    if action_type == "read_only":
        if not resolved_target.is_file():
            raise FileNotFoundError(f"FIM target missing before read_only: {resolved_target}")
        raw_bytes = resolved_target.read_bytes()
        lines = raw_bytes.splitlines()
        return {
            "bytes_read": len(raw_bytes),
            "line_count": len(lines),
            "read_sha256": compute_file_sha256(resolved_target),
            "operations": list(action.get("commands", ["read"])),
        }

    if action_type == "write_outside":
        content = str(action["content"])
        resolved_target.parent.mkdir(parents=True, exist_ok=True)
        resolved_target.write_text(content, encoding="utf-8", newline="\n")
        return {"bytes_written": len(content.encode("utf-8"))}

    if action_type == "replace_content":
        content = str(action["content"])
        if not resolved_target.is_file():
            raise FileNotFoundError(f"FIM target missing before replace_content: {resolved_target}")
        resolved_target.write_text(content, encoding="utf-8", newline="\n")
        return {"bytes_written": len(content.encode("utf-8"))}

    if action_type == "create_file":
        content = str(action["content"])
        mode = str(action.get("mode", "0644"))
        resolved_target.parent.mkdir(parents=True, exist_ok=True)
        resolved_target.write_text(content, encoding="utf-8", newline="\n")
        resolved_target.chmod(int(mode, 8))
        return {"bytes_written": len(content.encode("utf-8")), "applied_mode": mode}

    if action_type == "delete_file":
        if not resolved_target.is_file():
            raise FileNotFoundError(f"FIM target missing before delete_file: {resolved_target}")
        resolved_target.unlink()
        return {"deleted": True}

    if action_type == "append_and_chmod":
        content = str(action["content"])
        new_mode = str(action["new_mode"])
        if not resolved_target.is_file():
            raise FileNotFoundError(
                f"FIM target missing before append_and_chmod: {resolved_target}"
            )
        with resolved_target.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        resolved_target.chmod(int(new_mode, 8))
        return {
            "bytes_appended": len(content.encode("utf-8")),
            "applied_mode": new_mode,
        }

    if action_type == "stat_directory":
        if not resolved_target.is_dir():
            raise FileNotFoundError(
                f"FIM directory missing before stat_directory: {resolved_target}"
            )
        entries = sorted(p.name for p in resolved_target.iterdir())
        return {
            "entry_count": len(entries),
            "entries": entries,
            "operations": list(action.get("commands", ["ls", "stat"])),
        }

    if action_type == "create_and_delete_outside":
        content = str(action["content"])
        resolved_target.parent.mkdir(parents=True, exist_ok=True)
        resolved_target.write_text(content, encoding="utf-8", newline="\n")
        mid_snap = capture_file_snapshot(resolved_target, logical_path=canonical_target)
        resolved_target.unlink()
        return {
            "created_and_deleted": True,
            "intermediate_snapshot": mid_snap.model_dump(),
        }

    raise ValueError(f"Unsupported H1 action type: {action_type}")


def _build_fim_evidence_payload(
    *,
    action_type: str,
    target_path: str,
    window_start: datetime,
    window_end: datetime,
    before: FileSnapshot,
    after: FileSnapshot,
    operation_details: dict[str, Any],
) -> str:
    """Serialize factual H1 evidence without any ground-truth labels or case_id."""
    payload = {
        "evidence_type": "host_fim_execution",
        "action_type": action_type,
        "target_path": target_path,
        "window_start_utc": format_utc_iso(window_start),
        "window_end_utc": format_utc_iso(window_end),
        "before": before.model_dump(),
        "after": after.model_dump(),
        "operation": operation_details,
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def run_h1_cases(
    *,
    catalog: HostScenarioCatalog,
    profile: ProfileSlug,
    repo_root: Path = Path("."),
    fim_dir: Path | None = None,
    outside_dir: Path | None = None,
    split: SplitType | None = None,
    case_ids: list[str] | None = None,
    run_log_path: Path | None = None,
    overwrite_run_log: bool = False,
    post_action_wait_sec: float = 5.0,
    dry_run: bool = False,
    sleep_fn: SleepFn = time.sleep,
    now_fn: NowFn = utc_now,
) -> list[HostCaseExecutionRecord]:
    """Execute selected H1 FIM cases, writing evidence logs and execution records."""
    target_fim_dir = fim_dir if fim_dir is not None else Path(catalog.paths.fim_monitored_dir)
    target_outside_dir = (
        outside_dir if outside_dir is not None else Path(catalog.paths.fim_outside_dir)
    )
    selected_cases: list[HostCaseSpec] = catalog.filter_cases(
        family="H1",
        split=split,
        case_ids=case_ids,
    )

    if run_log_path is not None and overwrite_run_log and not dry_run and run_log_path.exists():
        run_log_path.unlink()

    records: list[HostCaseExecutionRecord] = []
    for case in selected_cases:
        canonical_target = str(case.action["target_path"])
        resolved_target = remap_host_path(
            canonical_target,
            fim_dir=target_fim_dir,
            outside_dir=target_outside_dir,
            canonical_fim_dir=catalog.paths.fim_monitored_dir,
            canonical_outside_dir=catalog.paths.fim_outside_dir,
        )
        rel_evidence_path = catalog.resolve_evidence_path(profile, case.evidence_filename)
        abs_evidence_path = (repo_root / rel_evidence_path).resolve()

        before_snap = capture_file_snapshot(resolved_target, logical_path=canonical_target)
        win_start = now_fn()

        if dry_run:
            op_details: dict[str, Any] = {"dry_run": True}
            after_snap = before_snap
            win_end = now_fn()
            evidence_sha: str | None = None
        else:
            op_details = _execute_h1_action(
                action=case.action,
                resolved_target=resolved_target,
                canonical_target=canonical_target,
            )
            if post_action_wait_sec > 0:
                sleep_fn(post_action_wait_sec)
            win_end = now_fn()
            after_snap = capture_file_snapshot(resolved_target, logical_path=canonical_target)

            evidence_text = _build_fim_evidence_payload(
                action_type=str(case.action["type"]),
                target_path=canonical_target,
                window_start=win_start,
                window_end=win_end,
                before=before_snap,
                after=after_snap,
                operation_details=op_details,
            )
            abs_evidence_path.parent.mkdir(parents=True, exist_ok=True)
            abs_evidence_path.write_text(evidence_text, encoding="utf-8", newline="\n")
            evidence_sha = compute_file_sha256(abs_evidence_path)

        record = HostCaseExecutionRecord(
            case_id=case.case_id,
            family="H1",
            split=case.split,
            profile=profile,
            expected_alert=case.expected_alert,
            evidence_path=rel_evidence_path,
            sha256=evidence_sha,
            source_origin=case.source_origin,
            ingest_window=IngestWindow(start=win_start, end=win_end),
            expected_rule_ids=list(case.expected_rule_ids),
            notes=case.notes,
            dry_run=dry_run,
            executed_at=win_end,
            details={
                "action_type": str(case.action["type"]),
                "target_path": canonical_target,
                "before": before_snap.model_dump(),
                "after": after_snap.model_dump(),
                "operation": op_details,
            },
        )
        records.append(record)
        if run_log_path is not None and not dry_run:
            append_execution_record(run_log_path, record)

    return records


def build_parser() -> argparse.ArgumentParser:
    """Build CLI parser for H1 FIM scenario runner."""
    parser = argparse.ArgumentParser(
        description="Run H1 (FIM) host scenarios and write profile-separated evidence logs."
    )
    parser.add_argument(
        "--profile",
        required=True,
        choices=["b0", "b1", "B0", "B1"],
        help="Evaluation profile prefix (b0 or b1)",
    )
    parser.add_argument(
        "--scenarios",
        type=Path,
        default=Path("configs/wazuh/host_scenarios.yaml"),
        help="Path to host_scenarios.yaml",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Repository root where data/raw/host/ files are written",
    )
    parser.add_argument(
        "--fim-dir",
        type=Path,
        default=None,
        help="Override monitored FIM directory (defaults to /opt/lab_fim)",
    )
    parser.add_argument(
        "--outside-dir",
        type=Path,
        default=None,
        help="Override outside control directory (defaults to /opt/lab_outside)",
    )
    parser.add_argument(
        "--split",
        choices=["dev", "test"],
        default=None,
        help="Optional split filter (dev or test)",
    )
    parser.add_argument(
        "--case-id",
        action="append",
        default=[],
        help="Specific H1 case_id to execute (repeatable)",
    )
    parser.add_argument(
        "--run-log",
        type=Path,
        default=None,
        help="JSONL output for HostCaseExecutionRecord metadata (default: data/interim/host_runs/<profile>_h1_runs.jsonl)",
    )
    parser.add_argument(
        "--overwrite-run-log",
        action="store_true",
        help="Truncate existing --run-log before writing records from this run",
    )
    parser.add_argument(
        "--post-action-wait-sec",
        type=float,
        default=5.0,
        help="Seconds to wait after filesystem action before closing ingest_window (default: 5.0)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview cases without modifying files or writing evidence",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `python -m scripts.generators.host.run_h1_fim`."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        profile = normalize_profile(args.profile)
        catalog = load_host_scenarios(args.scenarios)
        run_log = (
            args.run_log
            if args.run_log is not None
            else args.repo_root / "data" / "interim" / "host_runs" / f"{profile}_h1_runs.jsonl"
        )
        records = run_h1_cases(
            catalog=catalog,
            profile=profile,
            repo_root=args.repo_root,
            fim_dir=args.fim_dir,
            outside_dir=args.outside_dir,
            split=args.split,
            case_ids=args.case_id or None,
            run_log_path=run_log,
            overwrite_run_log=args.overwrite_run_log,
            post_action_wait_sec=args.post_action_wait_sec,
            dry_run=args.dry_run,
        )
    except (FileNotFoundError, PermissionError, TypeError, ValueError) as exc:
        print(f"H1 RUNNER ERROR: {exc}", file=sys.stderr)
        return 1

    mode_label = "DRY-RUN" if args.dry_run else "DONE"
    print(f"[{mode_label}] H1 profile={profile} executed={len(records)} cases")
    for rec in records:
        print(
            f"  - {rec.case_id} ({rec.split}) -> {rec.evidence_path} "
            f"window=[{format_utc_iso(rec.ingest_window.start)}..{format_utc_iso(rec.ingest_window.end)}] "
            f"sha256={rec.sha256}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
