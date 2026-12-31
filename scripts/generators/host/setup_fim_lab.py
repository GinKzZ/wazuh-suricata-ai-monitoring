"""Initialize deterministic FIM lab baseline directories and files (Member L - H1)."""

from __future__ import annotations

import argparse
import shutil
import sys
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field

from scripts.generators.host.config import (
    FileSnapshot,
    HostScenarioCatalog,
    capture_file_snapshot,
    load_host_scenarios,
    remap_host_path,
    utc_now,
)


class FimBaselineReport(BaseModel):
    """Structured report of initialized FIM baseline files and checksums."""

    created_at_utc: datetime
    fim_dir: str
    outside_dir: str
    reset_applied: bool
    dry_run: bool
    files: list[FileSnapshot] = Field(default_factory=list)


def _clear_directory_contents(directory: Path) -> None:
    """Remove all files and subdirectories inside an existing directory."""
    if not directory.is_dir():
        return
    for child in directory.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()


def setup_fim_lab(
    *,
    catalog: HostScenarioCatalog,
    fim_dir: Path | None = None,
    outside_dir: Path | None = None,
    reset: bool = False,
    dry_run: bool = False,
    baseline_out: Path | None = None,
) -> FimBaselineReport:
    """Create monitored and outside FIM directories and seed deterministic baseline files."""
    target_fim_dir = fim_dir if fim_dir is not None else Path(catalog.paths.fim_monitored_dir)
    target_outside_dir = (
        outside_dir if outside_dir is not None else Path(catalog.paths.fim_outside_dir)
    )

    snapshots: list[FileSnapshot] = []

    if not dry_run:
        target_fim_dir.mkdir(parents=True, exist_ok=True)
        target_outside_dir.mkdir(parents=True, exist_ok=True)
        if reset:
            _clear_directory_contents(target_fim_dir)
            _clear_directory_contents(target_outside_dir)

    for item in catalog.fim_baseline_files:
        resolved = remap_host_path(
            item.path,
            fim_dir=target_fim_dir,
            outside_dir=target_outside_dir,
            canonical_fim_dir=catalog.paths.fim_monitored_dir,
            canonical_outside_dir=catalog.paths.fim_outside_dir,
        )
        if dry_run:
            snapshots.append(
                FileSnapshot(
                    path=item.path,
                    exists=resolved.exists(),
                    mode=item.mode,
                    size=len(item.initial_content.encode("utf-8")),
                    sha256=None,
                )
            )
            continue

        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(item.initial_content, encoding="utf-8", newline="\n")
        resolved.chmod(int(item.mode, 8))
        snapshots.append(capture_file_snapshot(resolved, logical_path=item.path))

    report = FimBaselineReport(
        created_at_utc=utc_now(),
        fim_dir=target_fim_dir.as_posix(),
        outside_dir=target_outside_dir.as_posix(),
        reset_applied=reset,
        dry_run=dry_run,
        files=snapshots,
    )

    if baseline_out is not None and not dry_run:
        baseline_out.parent.mkdir(parents=True, exist_ok=True)
        baseline_out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")

    return report


def build_parser() -> argparse.ArgumentParser:
    """Build CLI parser for FIM lab baseline setup."""
    parser = argparse.ArgumentParser(
        description="Seed deterministic FIM baseline files from configs/wazuh/host_scenarios.yaml."
    )
    parser.add_argument(
        "--scenarios",
        type=Path,
        default=Path("configs/wazuh/host_scenarios.yaml"),
        help="Path to host_scenarios.yaml",
    )
    parser.add_argument(
        "--fim-dir",
        type=Path,
        default=None,
        help="Override monitored FIM directory (defaults to /opt/lab_fim from YAML)",
    )
    parser.add_argument(
        "--outside-dir",
        type=Path,
        default=None,
        help="Override outside control directory (defaults to /opt/lab_outside from YAML)",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Clear existing files in FIM and outside directories before seeding baseline",
    )
    parser.add_argument(
        "--baseline-out",
        type=Path,
        default=Path("data/interim/host_runs/fim_baseline.json"),
        help="Output JSON path for baseline checksum report",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Plan operations without modifying the filesystem",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `python -m scripts.generators.host.setup_fim_lab`."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        catalog = load_host_scenarios(args.scenarios)
        report = setup_fim_lab(
            catalog=catalog,
            fim_dir=args.fim_dir,
            outside_dir=args.outside_dir,
            reset=args.reset,
            dry_run=args.dry_run,
            baseline_out=args.baseline_out,
        )
    except (FileNotFoundError, PermissionError, TypeError, ValueError) as exc:
        print(f"SETUP FIM ERROR: {exc}", file=sys.stderr)
        return 1

    mode_label = "DRY-RUN" if report.dry_run else "READY"
    print(
        f"[{mode_label}] FIM baseline initialized: dir={report.fim_dir} "
        f"outside={report.outside_dir} files={len(report.files)}"
    )
    for snap in report.files:
        print(f"  - {snap.path} mode={snap.mode} size={snap.size} sha256={snap.sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
