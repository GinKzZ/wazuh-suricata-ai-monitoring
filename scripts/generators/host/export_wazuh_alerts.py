"""Safely export Wazuh alerts.json per profile with rule-ID diagnostics (Member L)."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from scripts.collector.reader import parse_log_timestamp
from scripts.generators.host.config import compute_file_sha256

TRACKED_RULE_IDS: tuple[str, ...] = (
    "550",
    "553",
    "554",
    "100201",
    "5710",
    "5712",
    "5716",
    "5720",
    "5760",
    "5763",
    "100202",
    "100999",
    "86600",
    "86601",
    "86602",
    "86603",
)


class WazuhAlertsExportSummary(BaseModel):
    """Summary of an exported Wazuh alerts.json slice for B0 or B1."""

    source_path: str
    output_path: str
    output_sha256: str
    total_lines_read: int = Field(..., ge=0)
    exported_alerts: int = Field(..., ge=0)
    skipped_out_of_range: int = Field(..., ge=0)
    malformed_lines: int = Field(..., ge=0)
    earliest_timestamp: datetime | None = None
    latest_timestamp: datetime | None = None
    rule_counts: dict[str, int] = Field(default_factory=dict)
    tracked_rule_counts: dict[str, int] = Field(default_factory=dict)


def _normalize_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def export_wazuh_alerts(
    *,
    source_path: Path,
    output_path: Path,
    since: datetime | None = None,
    until: datetime | None = None,
    skip_malformed: bool = False,
) -> WazuhAlertsExportSummary:
    """Copy and optionally time-filter Wazuh alerts.json while gathering rule counts."""
    if not source_path.is_file():
        raise FileNotFoundError(f"Wazuh alerts source file not found: {source_path}")

    since_utc = _normalize_utc(since)
    until_utc = _normalize_utc(until)
    if since_utc is not None and until_utc is not None and until_utc < since_utc:
        raise ValueError("until timestamp must be greater than or equal to since timestamp")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_output = output_path.with_name(output_path.name + ".part")
    rule_counter: Counter[str] = Counter()
    total_lines = 0
    exported = 0
    skipped_range = 0
    malformed = 0
    earliest: datetime | None = None
    latest: datetime | None = None

    try:
        with (
            source_path.open("r", encoding="utf-8", errors="strict") as src_handle,
            tmp_output.open("w", encoding="utf-8", newline="\n") as out_handle,
        ):
            for line_no, raw_line in enumerate(src_handle, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                total_lines += 1

                try:
                    payload = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    malformed += 1
                    if skip_malformed:
                        continue
                    raise ValueError(
                        f"Malformed JSON at {source_path}:{line_no}: {exc}"
                    ) from exc

                if not isinstance(payload, dict):
                    malformed += 1
                    if skip_malformed:
                        continue
                    raise ValueError(
                        f"Non-object JSON value at {source_path}:{line_no}: "
                        f"{type(payload).__name__}"
                    )

                ts_raw = payload.get("timestamp")
                alert_ts: datetime | None = None
                if isinstance(ts_raw, str) and ts_raw.strip():
                    try:
                        alert_ts = parse_log_timestamp(ts_raw)
                    except ValueError as exc:
                        malformed += 1
                        if skip_malformed:
                            continue
                        raise ValueError(
                            f"Invalid timestamp at {source_path}:{line_no}: {exc}"
                        ) from exc

                if since_utc is not None or until_utc is not None:
                    if alert_ts is None:
                        skipped_range += 1
                        continue
                    if since_utc is not None and alert_ts < since_utc:
                        skipped_range += 1
                        continue
                    if until_utc is not None and alert_ts > until_utc:
                        skipped_range += 1
                        continue

                out_handle.write(stripped + "\n")
                exported += 1

                if alert_ts is not None:
                    if earliest is None or alert_ts < earliest:
                        earliest = alert_ts
                    if latest is None or alert_ts > latest:
                        latest = alert_ts

                rule_obj = payload.get("rule")
                if isinstance(rule_obj, dict) and rule_obj.get("id") is not None:
                    rule_id = str(rule_obj["id"]).strip()
                    if rule_id:
                        rule_counter[rule_id] += 1
        tmp_output.replace(output_path)
    except Exception:
        if tmp_output.exists():
            tmp_output.unlink()
        raise

    output_sha = compute_file_sha256(output_path)
    tracked_counts = {rid: rule_counter[rid] for rid in TRACKED_RULE_IDS if rule_counter[rid] > 0}

    return WazuhAlertsExportSummary(
        source_path=source_path.as_posix(),
        output_path=output_path.as_posix(),
        output_sha256=output_sha,
        total_lines_read=total_lines,
        exported_alerts=exported,
        skipped_out_of_range=skipped_range,
        malformed_lines=malformed,
        earliest_timestamp=earliest,
        latest_timestamp=latest,
        rule_counts=dict(sorted(rule_counter.items())),
        tracked_rule_counts=tracked_counts,
    )


def build_parser() -> argparse.ArgumentParser:
    """Build CLI parser for exporting Wazuh alerts.json."""
    parser = argparse.ArgumentParser(
        description="Export Wazuh alerts.json for a B0/B1 run with SHA-256 and rule-ID diagnostics."
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=Path("/var/ossec/logs/alerts/alerts.json"),
        help="Path to Wazuh alerts.json (default: /var/ossec/logs/alerts/alerts.json)",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Destination path (e.g., data/raw/b0_alerts.json or data/raw/b1_alerts.json)",
    )
    parser.add_argument(
        "--since",
        default=None,
        help="Optional inclusive UTC ISO-8601 start timestamp filter",
    )
    parser.add_argument(
        "--until",
        default=None,
        help="Optional inclusive UTC ISO-8601 end timestamp filter",
    )
    parser.add_argument(
        "--skip-malformed",
        action="store_true",
        help="Skip malformed/truncated JSON lines instead of failing",
    )
    parser.add_argument(
        "--summary-json",
        type=Path,
        default=None,
        help="Optional output path to save WazuhAlertsExportSummary JSON",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `python -m scripts.generators.host.export_wazuh_alerts`."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        since_dt = parse_log_timestamp(args.since) if args.since else None
        until_dt = parse_log_timestamp(args.until) if args.until else None
        summary = export_wazuh_alerts(
            source_path=args.source,
            output_path=args.output,
            since=since_dt,
            until=until_dt,
            skip_malformed=args.skip_malformed,
        )
        if args.summary_json is not None:
            args.summary_json.parent.mkdir(parents=True, exist_ok=True)
            args.summary_json.write_text(
                summary.model_dump_json(indent=2) + "\n",
                encoding="utf-8",
                newline="\n",
            )
    except (FileNotFoundError, PermissionError, ValueError) as exc:
        print(f"ALERTS EXPORT ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"OK: exported {summary.exported_alerts}/{summary.total_lines_read} alerts "
        f"to {summary.output_path} (sha256={summary.output_sha256})"
    )
    if summary.tracked_rule_counts:
        print("Tracked rule counts:", json.dumps(summary.tracked_rule_counts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
