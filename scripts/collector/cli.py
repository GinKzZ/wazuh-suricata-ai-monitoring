"""Command-line interface for Stage 2 Wazuh/Suricata log collector."""

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError

from scripts.collector.models import CollectorRunConfig
from scripts.collector.runner import collect_run


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for the Stage 2 collector CLI."""
    parser = argparse.ArgumentParser(
        description="Collect offset-sliced Wazuh alerts and Suricata EVE logs per manifest case."
    )
    parser.add_argument("--run-id", required=True, help="Unique run identifier, e.g., b0-dev-001")
    parser.add_argument(
        "--profile",
        required=True,
        choices=["B0", "B1"],
        help="Evaluation rule configuration profile (B0 or B1)",
    )
    parser.add_argument(
        "--mode",
        default="batch",
        choices=["live_agent", "batch"],
        help="Collector ingestion mode (default: batch)",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path("manifests/manifest.json"),
        help="Path to manifest.json",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Repository root directory for resolving evidence_path",
    )
    parser.add_argument(
        "--interim-root",
        type=Path,
        default=Path("data/interim"),
        help="Base output directory for interim run artifacts (default: data/interim)",
    )
    parser.add_argument(
        "--wazuh-alerts",
        type=Path,
        default=None,
        help="Path to copied Wazuh alerts.json file",
    )
    parser.add_argument(
        "--suricata-eve",
        type=Path,
        default=None,
        help="Path to shared Suricata eve.json file",
    )
    parser.add_argument(
        "--suricata-eve-dir",
        type=Path,
        default=None,
        help="Directory containing per-case EVE files (<dir>/<case_id>/eve.json or <case_id>.json)",
    )
    parser.add_argument(
        "--split",
        choices=["dev", "test"],
        default=None,
        help="Filter manifest cases by dataset split (dev or test)",
    )
    parser.add_argument(
        "--case-id",
        action="append",
        default=[],
        help="Specific case_id to collect (may be passed multiple times)",
    )
    parser.add_argument(
        "--window-time-source",
        choices=["auto", "event_time", "alert_time"],
        default="auto",
        help="Timestamp field(s) matched against ingest_window (default: auto)",
    )
    parser.add_argument(
        "--no-stop-at-window-end",
        action="store_true",
        help="Scan through EOF instead of stopping at the first record past ingest_window.end",
    )
    parser.add_argument(
        "--reset-on-truncate",
        action="store_true",
        help="Reset offset to 0 instead of raising tool_fail if log file size shrinks",
    )
    parser.add_argument(
        "--control-rule-id",
        action="append",
        default=[],
        help="Rule ID for correlation reset control markers (filtered out of collected records)",
    )
    parser.add_argument(
        "--strict-exit",
        action="store_true",
        help="Return exit code 2 if any case encounters tool_fail",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for `python -m scripts.collector.cli`."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = CollectorRunConfig(
            run_id=args.run_id,
            config_profile=args.profile,
            collector_mode=args.mode,
            manifest_path=args.manifest,
            repo_root=args.repo_root,
            interim_root=args.interim_root,
            wazuh_alerts_path=args.wazuh_alerts,
            suricata_eve_path=args.suricata_eve,
            suricata_eve_dir=args.suricata_eve_dir,
            split_filter=args.split,
            case_ids=args.case_id,
            window_time_source=args.window_time_source,
            stop_at_window_end=not args.no_stop_at_window_end,
            reset_on_truncate=args.reset_on_truncate,
            control_rule_ids=set(args.control_rule_id),
        )
        summaries = collect_run(config)
    except (FileNotFoundError, ValueError, ValidationError) as exc:
        print(f"COLLECTOR ERROR: {exc}", file=sys.stderr)
        return 1

    tool_fails = sum(1 for s in summaries if s.tool_fail)
    zero_controls = sum(1 for s in summaries if s.is_zero_alert_control)
    total_records = sum(s.records_in_window for s in summaries)

    print(
        f"OK: run_id={config.run_id} profile={config.config_profile} "
        f"cases={len(summaries)} records={total_records} "
        f"zero_alert_controls={zero_controls} tool_fails={tool_fails}"
    )

    if args.strict_exit and tool_fails > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
