"""Command-line interface for Stage 3 log normalizer."""

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError

from scripts.normalizer.models import NormalizerConfig
from scripts.normalizer.runner import normalize_run


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for `python -m scripts.normalizer.cli`."""
    parser = argparse.ArgumentParser(
        description="Normalize Stage 2 collected records into data/processed/events.jsonl."
    )
    parser.add_argument("--run-id", required=True, help="Run identifier from Stage 2 collector")
    parser.add_argument(
        "--interim-root",
        type=Path,
        default=Path("data/interim"),
        help="Base directory containing <run_id>/collected_records.jsonl (default: data/interim)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/processed/events.jsonl"),
        help="Destination JSONL path for NormalizedEvent rows (default: data/processed/events.jsonl)",
    )
    parser.add_argument(
        "--dedup-mode",
        choices=["cross_and_burst", "cross_source", "exact_only", "off"],
        default="cross_and_burst",
        help="Deduplication strategy within each case (default: cross_and_burst)",
    )
    parser.add_argument(
        "--cross-source-tolerance-sec",
        type=float,
        default=2.0,
        help="Timestamp tolerance in seconds for Suricata-to-Wazuh dedup (default: 2.0)",
    )
    parser.add_argument(
        "--intra-case-window-sec",
        type=float,
        default=5.0,
        help="Window in seconds for collapsing repeated alerts in the same case (default: 5.0)",
    )
    parser.add_argument(
        "--max-evidence-chars",
        type=int,
        default=500,
        help="Maximum character length of NormalizedEvent.evidence (default: 500)",
    )
    parser.add_argument(
        "--append",
        action="store_true",
        help="Idempotently merge into existing --output file instead of overwriting",
    )
    parser.add_argument(
        "--strict-exit",
        action="store_true",
        help="Return exit code 2 if any normalization error records occur",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for `python -m scripts.normalizer.cli`."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = NormalizerConfig(
            run_id=args.run_id,
            interim_root=args.interim_root,
            output_path=args.output,
            dedup_mode=args.dedup_mode,
            cross_source_tolerance_sec=args.cross_source_tolerance_sec,
            intra_case_window_sec=args.intra_case_window_sec,
            max_evidence_chars=args.max_evidence_chars,
            append_output=args.append,
        )
        report = normalize_run(config)
    except (FileNotFoundError, ValueError, ValidationError) as exc:
        print(f"NORMALIZER ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"OK: run_id={report.run_id} dedup_mode={report.dedup_mode} "
        f"raw={report.total_raw_records} events={report.events_written} "
        f"deduped={report.duplicates_removed} skipped_non_alert={report.non_alert_eve_skipped} "
        f"errors={report.error_records}"
    )

    if args.strict_exit and report.error_records > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
