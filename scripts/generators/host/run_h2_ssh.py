"""Execute H2 (SSH Failure Burst) host scenarios using POSIX ssh + SSH_ASKPASS (Member L)."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Literal

from scripts.generators.host.config import (
    HostCaseExecutionRecord,
    HostCaseSpec,
    HostScenarioCatalog,
    ProfileSlug,
    SshClusterSpec,
    append_execution_record,
    compute_file_sha256,
    format_utc_iso,
    load_host_scenarios,
    normalize_profile,
    utc_now,
)
from scripts.schemas import IngestWindow, SplitType

ResetModeArg = Literal["auto", "restart", "cooldown", "none"]
AttemptExecutor = Callable[[str, int, str, str], int]
ResetExecutor = Callable[[str, ProfileSlug, bool], None]
ControlMarkerEmitter = Callable[[str, str, int], None]
SleepFn = Callable[[float], None]
NowFn = Callable[[], datetime]

DEFAULT_WRONG_PASSWORD = "InvalidLabPassword!2026"
DEFAULT_POST_RESTART_WAIT_SEC = 6.0


def build_ssh_attempt_command(
    *,
    target_host: str,
    target_port: int,
    target_user: str,
    connect_timeout_sec: int = 5,
) -> list[str]:
    """Build a single-attempt IPv4 SSH command avoiding MaxAuthTries and host-key prompts."""
    return [
        "ssh",
        "-4",
        "-p",
        str(target_port),
        "-o",
        "NumberOfPasswordPrompts=1",
        "-o",
        "PreferredAuthentications=password",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        f"ConnectTimeout={connect_timeout_sec}",
        f"{target_user}@{target_host}",
        "exit",
    ]


def validate_ssh_attempt_stderr(
    stderr_text: str,
    *,
    target_host: str,
    target_port: int,
    target_user: str,
) -> None:
    """Fail fast on sshd/network misconfiguration that prevents Failed password logging."""
    lowered = stderr_text.lower()
    if "connection refused" in lowered:
        raise RuntimeError(
            f"SSH connection refused at {target_host}:{target_port}. "
            "Verify sshd is running on VM1."
        )
    if "permission denied (publickey)" in lowered or (
        "permission denied (" in lowered and "password" not in lowered
    ):
        raise RuntimeError(
            f"SSH password authentication appears disabled for {target_user}@{target_host} "
            f"(stderr={stderr_text.strip()!r}). Configure loopback Match block in "
            "/etc/ssh/sshd_config for 127.0.0.1 and labuser1..3 so sshd logs Failed password."
        )


def execute_ssh_failed_attempt(
    target_host: str,
    target_port: int,
    target_user: str,
    wrong_password: str = DEFAULT_WRONG_PASSWORD,
) -> int:
    """Run one failed password SSH login via SSH_ASKPASS (no paramiko or third-party deps)."""
    cmd = build_ssh_attempt_command(
        target_host=target_host,
        target_port=target_port,
        target_user=target_user,
    )
    fd, askpass_raw = tempfile.mkstemp(prefix="lab_ssh_askpass_", suffix=".sh")
    askpass_path = Path(askpass_raw)
    try:
        escaped_pw = wrong_password.replace("'", "'\"'\"'")
        script_body = f"#!/bin/sh\nprintf '%s\\n' '{escaped_pw}'\n"
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(script_body)
        askpass_path.chmod(0o700)

        env = os.environ.copy()
        env["SSH_ASKPASS"] = str(askpass_path)
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env.setdefault("DISPLAY", ":0")

        completed = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        validate_ssh_attempt_stderr(
            completed.stderr or "",
            target_host=target_host,
            target_port=target_port,
            target_user=target_user,
        )
        return completed.returncode
    finally:
        if askpass_path.exists():
            askpass_path.unlink()


def default_reset_wazuh_state(
    mode: str,
    profile: ProfileSlug,
    use_sudo: bool,
    *,
    cooldown_sec: int,
    post_restart_wait_sec: float = DEFAULT_POST_RESTART_WAIT_SEC,
    sleep_fn: SleepFn = time.sleep,
) -> None:
    """Reset Wazuh correlation counters via manager restart or profile cooldown."""
    if mode == "none":
        return
    if mode == "cooldown":
        if cooldown_sec > 0:
            sleep_fn(float(cooldown_sec))
        return
    if mode in ("restart", "restart_wazuh_manager"):
        cmd = ["systemctl", "restart", "wazuh-manager"]
        if use_sudo:
            cmd = ["sudo", *cmd]
        subprocess.run(cmd, check=True, timeout=60)
        if post_restart_wait_sec > 0:
            sleep_fn(post_restart_wait_sec)
        return
    raise ValueError(f"Unsupported reset mode: {mode}")


def default_emit_control_marker(tag: str, token: str, sequence_num: int) -> None:
    """Emit a label-free correlation-reset control marker into syslog (rule 100999)."""
    message = f"{token} seq={sequence_num} status=reset_ok"
    subprocess.run(["logger", "-t", tag, message], check=True, timeout=10)


def _get_file_size_safe(path: Path) -> int:
    """Return current byte size of path, or 0 if it does not exist."""
    if not path.is_file():
        return 0
    return path.stat().st_size


def read_auth_log_slice(auth_log_path: Path, start_offset: int) -> str:
    """Read bytes appended to auth_log_path since start_offset as UTF-8 text."""
    if not auth_log_path.is_file():
        return ""
    current_size = auth_log_path.stat().st_size
    effective_offset = 0 if current_size < start_offset else start_offset
    with auth_log_path.open("rb") as handle:
        handle.seek(effective_offset)
        raw = handle.read()
    return raw.decode("utf-8", errors="replace")


def _parse_h2_clusters(case: HostCaseSpec) -> tuple[list[SshClusterSpec], float]:
    """Normalize both ssh_failed_attempts and ssh_failed_burst_split into clusters."""
    action = case.action
    action_type = str(action["type"]).strip()

    if action_type == "ssh_failed_attempts":
        cluster = SshClusterSpec(
            attempts=int(action["attempts"]),
            interval_sec=float(action.get("interval_sec", 0.0)),
        )
        return [cluster], 0.0

    if action_type == "ssh_failed_burst_split":
        raw_clusters = action.get("clusters", [])
        if not isinstance(raw_clusters, list) or not raw_clusters:
            raise ValueError(f"{case.case_id}: ssh_failed_burst_split requires non-empty clusters")
        clusters = [SshClusterSpec.model_validate(item) for item in raw_clusters]
        inter_sleep = float(action.get("inter_cluster_sleep_sec", 0.0))
        return clusters, inter_sleep

    raise ValueError(f"{case.case_id}: unsupported H2 action type '{action_type}'")


def run_h2_cases(
    *,
    catalog: HostScenarioCatalog,
    profile: ProfileSlug,
    repo_root: Path = Path("."),
    auth_log_path: Path | None = None,
    target_host: str | None = None,
    target_port: int | None = None,
    split: SplitType | None = None,
    case_ids: list[str] | None = None,
    run_log_path: Path | None = None,
    overwrite_run_log: bool = False,
    reset_mode: ResetModeArg = "auto",
    use_sudo: bool = False,
    emit_control_marker: bool = True,
    control_marker_wait_sec: float = 1.0,
    post_action_wait_sec: float = 5.0,
    allow_empty_auth_slice: bool = False,
    wrong_password: str = DEFAULT_WRONG_PASSWORD,
    dry_run: bool = False,
    attempt_executor: AttemptExecutor = execute_ssh_failed_attempt,
    reset_executor: ResetExecutor | None = None,
    control_marker_emitter: ControlMarkerEmitter = default_emit_control_marker,
    sleep_fn: SleepFn = time.sleep,
    now_fn: NowFn = utc_now,
) -> list[HostCaseExecutionRecord]:
    """Execute selected H2 SSH scenarios using Pre-case Reset + in-window control marker.

    Execution order per case (prevents Wazuh Rule 502 from blocking control_marker_id):
      1. Reset Wazuh correlation state BEFORE opening ingest_window (Rule 502 falls < win_start).
      2. Open ingest_window (`win_start = now_fn()`) and capture auth.log byte offset.
      3. Emit syslog control marker (rule 100999) inside the case window, then wait briefly.
      4. Execute SSH failure attempts / split clusters.
      5. Wait `post_action_wait_sec`, close `win_end`, and slice /var/log/auth.log.
    """
    resolved_auth_log = (
        auth_log_path if auth_log_path is not None else Path(catalog.paths.ssh_auth_log)
    )
    resolved_host = target_host if target_host is not None else catalog.ssh_policy.target_host
    resolved_port = target_port if target_port is not None else catalog.ssh_policy.target_port
    effective_reset = (
        catalog.ssh_policy.reset_method if reset_mode == "auto" else reset_mode
    )
    cooldown_sec = (
        catalog.ssh_policy.fallback_cooldown_sec.b0
        if profile == "b0"
        else catalog.ssh_policy.fallback_cooldown_sec.b1
    )

    selected_cases = catalog.filter_cases(family="H2", split=split, case_ids=case_ids)

    if run_log_path is not None and overwrite_run_log and not dry_run and run_log_path.exists():
        run_log_path.unlink()

    records: list[HostCaseExecutionRecord] = []

    for seq_idx, case in enumerate(selected_cases, start=1):
        clusters, inter_cluster_sleep_sec = _parse_h2_clusters(case)
        target_user = str(case.action["target_user"])
        total_planned_attempts = sum(c.attempts for c in clusters)
        rel_evidence_path = catalog.resolve_evidence_path(profile, case.evidence_filename)
        abs_evidence_path = (repo_root / rel_evidence_path).resolve()
        needs_reset = bool(
            case.action.get(
                "require_reset_before",
                case.action.get("require_reset_after", True),
            )
        )

        return_codes: list[int] = []
        auth_lines_captured = 0
        evidence_sha: str | None = None
        control_marker_emitted = False

        if dry_run:
            win_start = now_fn()
            win_end = now_fn()
        else:
            # Step 1: Pre-case reset BEFORE opening ingest_window so Wazuh Rule 502
            # ("Wazuh server started.") lands before win_start and is cleanly skipped.
            if needs_reset and effective_reset != "none":
                if reset_executor is not None:
                    reset_executor(effective_reset, profile, use_sudo)
                else:
                    default_reset_wazuh_state(
                        effective_reset,
                        profile,
                        use_sudo,
                        cooldown_sec=cooldown_sec,
                        sleep_fn=sleep_fn,
                    )

            # Step 2: Open ingest_window and record auth.log starting offset.
            start_offset = _get_file_size_safe(resolved_auth_log)
            win_start = now_fn()

            # Step 3: Emit rule 100999 control marker INSIDE the case window after restart.
            if needs_reset and effective_reset != "none" and emit_control_marker:
                control_marker_emitter(
                    catalog.rule_contracts.control_log_tag,
                    catalog.rule_contracts.control_log_token,
                    seq_idx,
                )
                control_marker_emitted = True
                if control_marker_wait_sec > 0:
                    sleep_fn(control_marker_wait_sec)

            # Step 4: Execute SSH attempts / split clusters.
            for c_idx, cluster in enumerate(clusters):
                if c_idx > 0 and inter_cluster_sleep_sec > 0:
                    sleep_fn(inter_cluster_sleep_sec)
                for a_idx in range(cluster.attempts):
                    if a_idx > 0 and cluster.interval_sec > 0:
                        sleep_fn(cluster.interval_sec)
                    rc = attempt_executor(
                        resolved_host,
                        resolved_port,
                        target_user,
                        wrong_password,
                    )
                    return_codes.append(rc)

            # Step 5: Wait for Wazuh analysis flush, close window, and slice auth.log.
            if post_action_wait_sec > 0:
                sleep_fn(post_action_wait_sec)
            win_end = now_fn()

            auth_slice = read_auth_log_slice(resolved_auth_log, start_offset)
            auth_lines_captured = len([ln for ln in auth_slice.splitlines() if ln.strip()])
            if auth_lines_captured == 0:
                if not allow_empty_auth_slice:
                    raise RuntimeError(
                        f"{case.case_id}: captured 0 lines from {resolved_auth_log.as_posix()} "
                        f"after {len(return_codes)} SSH attempt(s). Verify: "
                        "(1) rsyslog is installed/active so /var/log/auth.log receives sshd logs, "
                        "and (2) sshd_config enables PasswordAuthentication for 127.0.0.1 lab users."
                    )
                auth_slice = (
                    f"# Allowed empty slice: 0 new lines in {resolved_auth_log.as_posix()} "
                    f"between {format_utc_iso(win_start)} and {format_utc_iso(win_end)}\n"
                )

            abs_evidence_path.parent.mkdir(parents=True, exist_ok=True)
            abs_evidence_path.write_text(auth_slice, encoding="utf-8", newline="\n")
            evidence_sha = compute_file_sha256(abs_evidence_path)

        record = HostCaseExecutionRecord(
            case_id=case.case_id,
            family="H2",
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
                "target_host": resolved_host,
                "target_port": resolved_port,
                "target_user": target_user,
                "planned_attempts": total_planned_attempts,
                "executed_attempts": len(return_codes),
                "cluster_count": len(clusters),
                "inter_cluster_sleep_sec": inter_cluster_sleep_sec,
                "auth_lines_captured": auth_lines_captured,
                "reset_mode": effective_reset,
                "reset_timing": "pre_case",
                "control_marker_emitted": control_marker_emitted,
            },
        )
        records.append(record)
        if run_log_path is not None and not dry_run:
            append_execution_record(run_log_path, record)

    return records


def build_parser() -> argparse.ArgumentParser:
    """Build CLI parser for H2 SSH failure burst scenario runner."""
    parser = argparse.ArgumentParser(
        description="Run H2 (SSH Failure Burst) scenarios using POSIX ssh + SSH_ASKPASS."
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
        "--auth-log",
        type=Path,
        default=None,
        help="Override SSH auth.log path (defaults to /var/log/auth.log)",
    )
    parser.add_argument(
        "--target-host",
        default=None,
        help="Override SSH target IPv4 address (defaults to 127.0.0.1 from YAML)",
    )
    parser.add_argument(
        "--target-port",
        type=int,
        default=None,
        help="Override SSH target port (defaults to 22)",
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
        help="Specific H2 case_id to execute (repeatable)",
    )
    parser.add_argument(
        "--run-log",
        type=Path,
        default=None,
        help="JSONL output for HostCaseExecutionRecord metadata",
    )
    parser.add_argument(
        "--overwrite-run-log",
        action="store_true",
        help="Truncate existing --run-log before writing records from this run",
    )
    parser.add_argument(
        "--reset-mode",
        choices=["auto", "restart", "cooldown", "none"],
        default="auto",
        help="Pre-case correlation state reset strategy (default: auto from YAML)",
    )
    parser.add_argument(
        "--use-sudo",
        action="store_true",
        help="Prefix `systemctl restart wazuh-manager` with sudo (explicit opt-in on VM1)",
    )
    parser.add_argument(
        "--no-control-marker",
        action="store_true",
        help="Disable emitting syslog control marker (rule 100999) inside case window",
    )
    parser.add_argument(
        "--control-marker-wait-sec",
        type=float,
        default=1.0,
        help="Seconds to wait after emitting rule 100999 marker before SSH attempts (default: 1.0)",
    )
    parser.add_argument(
        "--post-action-wait-sec",
        type=float,
        default=5.0,
        help="Seconds to wait after last SSH attempt before slicing auth.log (default: 5.0)",
    )
    parser.add_argument(
        "--allow-empty-auth-slice",
        action="store_true",
        help="Allow 0 captured lines from auth.log instead of failing fast (debug only)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview cases without opening SSH connections or writing files",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `python -m scripts.generators.host.run_h2_ssh`."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        profile = normalize_profile(args.profile)
        catalog = load_host_scenarios(args.scenarios)
        run_log = (
            args.run_log
            if args.run_log is not None
            else args.repo_root / "data" / "interim" / "host_runs" / f"{profile}_h2_runs.jsonl"
        )
        records = run_h2_cases(
            catalog=catalog,
            profile=profile,
            repo_root=args.repo_root,
            auth_log_path=args.auth_log,
            target_host=args.target_host,
            target_port=args.target_port,
            split=args.split,
            case_ids=args.case_id or None,
            run_log_path=run_log,
            overwrite_run_log=args.overwrite_run_log,
            reset_mode=args.reset_mode,
            use_sudo=args.use_sudo,
            emit_control_marker=not args.no_control_marker,
            control_marker_wait_sec=args.control_marker_wait_sec,
            post_action_wait_sec=args.post_action_wait_sec,
            allow_empty_auth_slice=args.allow_empty_auth_slice,
            dry_run=args.dry_run,
        )
    except (
        FileNotFoundError,
        PermissionError,
        RuntimeError,
        TypeError,
        ValueError,
        subprocess.CalledProcessError,
    ) as exc:
        print(f"H2 RUNNER ERROR: {exc}", file=sys.stderr)
        return 1

    mode_label = "DRY-RUN" if args.dry_run else "DONE"
    print(f"[{mode_label}] H2 profile={profile} executed={len(records)} cases")
    for rec in records:
        print(
            f"  - {rec.case_id} ({rec.split}) attempts={rec.details['planned_attempts']} "
            f"-> {rec.evidence_path} "
            f"window=[{format_utc_iso(rec.ingest_window.start)}..{format_utc_iso(rec.ingest_window.end)}] "
            f"sha256={rec.sha256}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
