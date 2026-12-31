"""Safely validate and publish Wazuh alerts/manifests to GitHub for CI/CD pipeline runs (Member L)."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from pydantic import BaseModel, Field

from scripts.schemas import ManifestBundle
from scripts.validate_manifest import validate_manifest

ALLOWED_PUBLISH_PREFIXES: tuple[str, ...] = (
    "manifests/",
    "data/raw/",
    "configs/wazuh/",
    "rules/b0_baseline/wazuh/",
    "rules/b1_tuned/wazuh/",
)

FORBIDDEN_FILENAME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|/)\.env($|\.)"),
    re.compile(r"\.(pem|key|p12|pfx)$", re.IGNORECASE),
    re.compile(r"(^|/)id_ed25519", re.IGNORECASE),
    re.compile(r"(^|/)id_rsa", re.IGNORECASE),
    re.compile(r"(^|/)secrets\.ya?ml$", re.IGNORECASE),
)

SECRET_CONTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("OPENAI_OR_OPENROUTER_KEY", re.compile(r"\bsk-(?:or-v1-|proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    (
        "HARDCODED_API_KEY_ENV",
        re.compile(r"LLM_API_KEY\s*=\s*(?!your_api_key_here\b)\S{12,}"),
    ),
)

TAILSCALE_IP_RE = re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")


class PublishConfig(BaseModel):
    """Configuration for publishing verified Wazuh run outputs to a Git branch."""

    repo_root: Path = Path(".")
    branch: str = Field(default="dev", min_length=1)
    remote: str = Field(default="origin", min_length=1)
    manifest_paths: list[Path] = Field(default_factory=list)
    alerts_paths: list[Path] = Field(default_factory=list)
    extra_paths: list[Path] = Field(default_factory=list)
    strict_48: bool = False
    max_file_mb: float = Field(default=50.0, gt=0.0, le=95.0)
    commit_message: str | None = None
    pull_before_commit: bool = True
    push: bool = True
    dry_run: bool = False


class PublishResult(BaseModel):
    """Structured outcome of a publish_results run."""

    branch: str
    remote: str
    staged_files: list[str] = Field(default_factory=list)
    commit_message: str
    committed: bool = False
    pushed: bool = False
    commit_sha: str | None = None
    dry_run: bool = False
    planned_commands: list[str] = Field(default_factory=list)


def _to_repo_rel_posix(path: Path, repo_root: Path) -> str:
    """Resolve path inside repo_root and return POSIX relative path."""
    resolved_root = repo_root.resolve()
    candidate = path if path.is_absolute() else (resolved_root / path)
    resolved = candidate.resolve()
    if not resolved.is_relative_to(resolved_root):
        raise ValueError(f"Path escapes repository root: {path}")
    return resolved.relative_to(resolved_root).as_posix()


def _check_path_allowed(rel_posix: str) -> None:
    """Ensure only Member L publish paths are staged and secret filenames are blocked."""
    for pattern in FORBIDDEN_FILENAME_PATTERNS:
        if pattern.search(rel_posix):
            raise ValueError(f"Refusing to publish sensitive filename: {rel_posix}")
    if not any(rel_posix.startswith(prefix) for prefix in ALLOWED_PUBLISH_PREFIXES):
        raise ValueError(
            f"Refusing to publish file outside allowed paths {ALLOWED_PUBLISH_PREFIXES}: "
            f"{rel_posix}"
        )


def _scan_file_for_secrets(file_path: Path, rel_posix: str) -> None:
    """Scan UTF-8 text files for private keys, API tokens, or Tailscale IPs in configs."""
    if file_path.suffix.lower() in (".pcap", ".pcapng", ".gz", ".tar", ".zip"):
        return

    try:
        text = file_path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return

    for label, pattern in SECRET_CONTENT_PATTERNS:
        if pattern.search(text):
            raise ValueError(
                f"Secret pattern ({label}) detected in {rel_posix}; aborting publish."
            )

    if rel_posix.startswith(("configs/", "rules/", "manifests/")) and TAILSCALE_IP_RE.search(text):
        raise ValueError(
            f"Private Tailscale IP detected in {rel_posix}; scrub internal IPs before publishing."
        )


def collect_and_validate_publish_files(config: PublishConfig) -> list[str]:
    """Validate manifests, gather referenced evidence + alerts, and enforce all safety gates."""
    repo_root = config.repo_root.resolve()
    if not config.manifest_paths and not config.alerts_paths and not config.extra_paths:
        raise ValueError("Specify at least one --manifest, --alerts, or --extra-path to publish.")

    ordered_rel_paths: list[str] = []
    seen: set[str] = set()

    def _add_path(raw_path: Path) -> None:
        rel_posix = _to_repo_rel_posix(raw_path, repo_root)
        _check_path_allowed(rel_posix)
        abs_file = (repo_root / rel_posix).resolve()
        if not abs_file.is_file():
            raise FileNotFoundError(f"Publish target file not found: {rel_posix}")
        if rel_posix not in seen:
            seen.add(rel_posix)
            ordered_rel_paths.append(rel_posix)

    for manifest_arg in config.manifest_paths:
        rel_manifest = _to_repo_rel_posix(manifest_arg, repo_root)
        abs_manifest = (repo_root / rel_manifest).resolve()
        errors = validate_manifest(
            manifest_path=abs_manifest,
            repo_root=repo_root,
            check_files=True,
            strict_full_dataset=config.strict_48,
        )
        if errors:
            joined = "; ".join(errors)
            raise ValueError(f"Manifest validation failed for {rel_manifest}: {joined}")
        _add_path(abs_manifest)

        raw_bundle = json.loads(abs_manifest.read_text(encoding="utf-8"))
        bundle = ManifestBundle.model_validate(raw_bundle)
        for case in bundle.cases:
            _add_path(repo_root / case.evidence_path)

    for alerts_arg in config.alerts_paths:
        _add_path(alerts_arg)

    for extra_arg in config.extra_paths:
        rel_extra = _to_repo_rel_posix(extra_arg, repo_root)
        abs_extra = (repo_root / rel_extra).resolve()
        if abs_extra.is_dir():
            for child in sorted(p for p in abs_extra.rglob("*") if p.is_file()):
                _add_path(child)
        else:
            _add_path(abs_extra)

    max_bytes = int(config.max_file_mb * 1024 * 1024)
    for rel_posix in ordered_rel_paths:
        abs_file = (repo_root / rel_posix).resolve()
        size_bytes = abs_file.stat().st_size
        if size_bytes > max_bytes:
            size_mb = size_bytes / (1024 * 1024)
            raise ValueError(
                f"File {rel_posix} is {size_mb:.2f} MiB, exceeding max_file_mb={config.max_file_mb}"
            )
        _scan_file_for_secrets(abs_file, rel_posix)

    return ordered_rel_paths


def _run_git(repo_root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Execute a git command inside repo_root and raise RuntimeError on non-zero exit."""
    completed = subprocess.run(
        ["git", "-C", str(repo_root), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        stderr_msg = completed.stderr.strip() or completed.stdout.strip()
        raise RuntimeError(
            f"git {' '.join(args)} failed (rc={completed.returncode}): {stderr_msg}"
        )
    return completed


def _default_commit_message(staged_files: list[str]) -> str:
    """Build a clear Conventional Commit message describing published artifacts."""
    manifest_names = [Path(p).name for p in staged_files if p.startswith("manifests/")]
    alert_names = [Path(p).name for p in staged_files if p.endswith("alerts.json")]
    summary_parts: list[str] = []
    if manifest_names:
        summary_parts.append(f"manifests ({', '.join(manifest_names)})")
    if alert_names:
        summary_parts.append(f"alerts ({', '.join(alert_names)})")
    if not summary_parts:
        summary_parts.append(f"{len(staged_files)} host artifacts")
    return f"data(wazuh): publish {' and '.join(summary_parts)} for CI pipeline"


def publish_results(config: PublishConfig) -> PublishResult:
    """Validate outputs and optionally commit & push them to target Git branch for CI."""
    repo_root = config.repo_root.resolve()
    staged_files = collect_and_validate_publish_files(config)
    commit_msg = (
        config.commit_message.strip()
        if config.commit_message and config.commit_message.strip()
        else _default_commit_message(staged_files)
    )

    planned: list[str] = [
        f"git checkout {config.branch}",
        f"git add -- {' '.join(staged_files)}",
        f"git commit -m {commit_msg!r}",
    ]
    if config.pull_before_commit:
        planned.append(f"git pull --rebase {config.remote} {config.branch}")
    if config.push:
        planned.append(f"git push {config.remote} {config.branch}")

    if config.dry_run:
        return PublishResult(
            branch=config.branch,
            remote=config.remote,
            staged_files=staged_files,
            commit_message=commit_msg,
            committed=False,
            pushed=False,
            dry_run=True,
            planned_commands=planned,
        )

    staged_set = set(staged_files)
    dirty_tracked = [
        line.strip()
        for line in _run_git(repo_root, "diff", "--name-only").stdout.splitlines()
        if line.strip()
    ]
    unrelated_dirty = [path for path in dirty_tracked if path not in staged_set]
    if unrelated_dirty:
        raise RuntimeError(
            "Unrelated tracked files have uncommitted edits; resolve before publishing: "
            f"{', '.join(unrelated_dirty)}"
        )

    current_branch = _run_git(repo_root, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
    if current_branch != config.branch:
        if dirty_tracked:
            raise RuntimeError(
                f"Cannot switch from '{current_branch}' to '{config.branch}' with modified "
                f"tracked files: {', '.join(dirty_tracked)}"
            )
        _run_git(repo_root, "checkout", config.branch)

    # Stage ONLY the explicitly validated file list (never `git add -A`)
    _run_git(repo_root, "add", "--", *staged_files)

    diff_cached = subprocess.run(
        ["git", "-C", str(repo_root), "diff", "--cached", "--quiet"],
        check=False,
    )
    if diff_cached.returncode == 0:
        if config.pull_before_commit:
            _run_git(repo_root, "pull", "--rebase", config.remote, config.branch)
        head_sha = _run_git(repo_root, "rev-parse", "--short", "HEAD").stdout.strip()
        return PublishResult(
            branch=config.branch,
            remote=config.remote,
            staged_files=staged_files,
            commit_message=commit_msg,
            committed=False,
            pushed=False,
            commit_sha=head_sha,
            dry_run=False,
            planned_commands=planned,
        )

    _run_git(repo_root, "commit", "-m", commit_msg)

    # Rebase cleanly onto remote AFTER committing so overwriting tracked manifests/alerts works
    if config.pull_before_commit:
        _run_git(repo_root, "pull", "--rebase", config.remote, config.branch)

    commit_sha = _run_git(repo_root, "rev-parse", "--short", "HEAD").stdout.strip()

    pushed = False
    if config.push:
        _run_git(repo_root, "push", config.remote, config.branch)
        pushed = True

    return PublishResult(
        branch=config.branch,
        remote=config.remote,
        staged_files=staged_files,
        commit_message=commit_msg,
        committed=True,
        pushed=pushed,
        commit_sha=commit_sha,
        dry_run=False,
        planned_commands=planned,
    )


def build_parser() -> argparse.ArgumentParser:
    """Build CLI parser for publishing validated Wazuh artifacts to GitHub."""
    parser = argparse.ArgumentParser(
        description=(
            "Validate Wazuh alerts/manifests and safely commit/push them to a Git branch "
            "to trigger automated CI/CD pipeline runs."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Repository root directory (default: .)",
    )
    parser.add_argument(
        "--branch",
        default="dev",
        help="Target Git branch to commit and push to (default: dev)",
    )
    parser.add_argument(
        "--remote",
        default="origin",
        help="Git remote name (default: origin)",
    )
    parser.add_argument(
        "--manifest",
        action="append",
        default=[],
        type=Path,
        help="Manifest JSON path to validate and publish (auto-includes evidence_path files)",
    )
    parser.add_argument(
        "--alerts",
        action="append",
        default=[],
        type=Path,
        help="Exported Wazuh alerts JSON path to publish (e.g., data/raw/b1_alerts.json)",
    )
    parser.add_argument(
        "--extra-path",
        action="append",
        default=[],
        type=Path,
        help="Optional extra allowed file/dir under configs/wazuh/ or rules/ (repeatable)",
    )
    parser.add_argument(
        "--strict-48",
        action="store_true",
        help="Enforce full 48-case dataset distribution during manifest validation",
    )
    parser.add_argument(
        "--max-file-mb",
        type=float,
        default=50.0,
        help="Maximum allowed single file size in MiB (default: 50.0)",
    )
    parser.add_argument(
        "-m",
        "--commit-message",
        default=None,
        help="Optional custom Git commit message",
    )
    parser.add_argument(
        "--no-pull",
        action="store_true",
        help="Skip `git pull --rebase` before committing",
    )
    parser.add_argument(
        "--no-push",
        action="store_true",
        help="Commit locally without pushing (human-gate mode)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate files and print planned Git actions without modifying Git state",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `python -m scripts.generators.host.publish_results`."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = PublishConfig(
            repo_root=args.repo_root,
            branch=args.branch,
            remote=args.remote,
            manifest_paths=args.manifest,
            alerts_paths=args.alerts,
            extra_paths=args.extra_path,
            strict_48=args.strict_48,
            max_file_mb=args.max_file_mb,
            commit_message=args.commit_message,
            pull_before_commit=not args.no_pull,
            push=not args.no_push,
            dry_run=args.dry_run,
        )
        result = publish_results(config)
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"PUBLISH ERROR: {exc}", file=sys.stderr)
        return 1

    if result.dry_run:
        print(
            f"[DRY-RUN] Validated {len(result.staged_files)} file(s) for "
            f"{result.remote}/{result.branch}:"
        )
        for path in result.staged_files:
            print(f"  + {path}")
        for cmd in result.planned_commands:
            print(f"  $ {cmd}")
        return 0

    if not result.committed:
        print(
            f"NO-OP: All {len(result.staged_files)} validated file(s) already match "
            f"{result.branch} ({result.commit_sha})."
        )
        return 0

    push_state = (
        f"pushed to {result.remote}/{result.branch}"
        if result.pushed
        else "local commit only (--no-push)"
    )
    print(
        f"OK: committed {len(result.staged_files)} file(s) as {result.commit_sha} "
        f"({push_state}): {result.commit_message}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
