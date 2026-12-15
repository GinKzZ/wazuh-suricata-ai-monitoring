"""Command-line interface for Stage 4 Oracle scoring and B0 vs B1 comparison."""

import argparse
import sys
from pathlib import Path

from pydantic import ValidationError

from scripts.oracle.metrics import format_metric_value
from scripts.oracle.models import OracleCompareConfig, OracleRunConfig
from scripts.oracle.runner import compare_runs, evaluate_run


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser with 'score' and 'compare' subcommands."""
    parser = argparse.ArgumentParser(
        description="Stage 4 Oracle evaluator for case-level scoring and B0 vs B1 metrics."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    score_cmd = subparsers.add_parser(
        "score",
        help="Score a single B0 or B1 run into data/processed/cases.csv and oracle_report.json",
    )
    score_cmd.add_argument("--run-id", required=True, help="Run identifier from Stage 2/3")
    score_cmd.add_argument(
        "--profile",
        required=True,
        choices=["B0", "B1"],
        help="Rule configuration profile (B0 or B1)",
    )
    score_cmd.add_argument(
        "--manifest",
        type=Path,
        default=Path("manifests/manifest.json"),
        help="Path to manifest.json",
    )
    score_cmd.add_argument(
        "--interim-root",
        type=Path,
        default=Path("data/interim"),
        help="Directory containing <run_id>/case_summaries.jsonl (default: data/interim)",
    )
    score_cmd.add_argument(
        "--events",
        type=Path,
        default=Path("data/processed/events.jsonl"),
        help="Path to Stage 3 events.jsonl (default: data/processed/events.jsonl)",
    )
    score_cmd.add_argument(
        "--cases-csv",
        type=Path,
        default=Path("data/processed/cases.csv"),
        help="Destination CSV path for CaseEvaluation rows (default: data/processed/cases.csv)",
    )
    score_cmd.add_argument(
        "--split",
        choices=["dev", "test"],
        default=None,
        help="Optional split filter enforcing all manifest cases of that split",
    )
    score_cmd.add_argument(
        "--negative-rule-scope",
        choices=["family_rules", "all_manifest_rules", "any_alert"],
        default="family_rules",
        help="Rule scope counting as FP on negative cases (default: family_rules)",
    )
    score_cmd.add_argument(
        "--missing-as-tool-fail",
        action="store_true",
        help="Synthesize tool_fail=True for missing split cases instead of aborting",
    )
    score_cmd.add_argument(
        "--append",
        action="store_true",
        help="Idempotently merge into existing cases.csv instead of overwriting",
    )
    score_cmd.add_argument(
        "--strict-exit",
        action="store_true",
        help="Return exit code 2 if any evaluated case has tool_fail=True",
    )

    compare_cmd = subparsers.add_parser(
        "compare",
        help="Compare a B0 OracleReport against a B1 OracleReport and write metrics_b0_b1.csv",
    )
    compare_cmd.add_argument(
        "--b0-report",
        type=Path,
        required=True,
        help="Path to B0 oracle_report.json",
    )
    compare_cmd.add_argument(
        "--b1-report",
        type=Path,
        required=True,
        help="Path to B1 oracle_report.json",
    )
    compare_cmd.add_argument(
        "--metrics-csv",
        type=Path,
        default=Path("reports/metrics_b0_b1.csv"),
        help="Output CSV path (default: reports/metrics_b0_b1.csv)",
    )
    compare_cmd.add_argument(
        "--comparison-json",
        type=Path,
        default=Path("reports/comparison_b0_b1.json"),
        help="Output JSON path (default: reports/comparison_b0_b1.json)",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for `python -m scripts.oracle.cli`."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "score":
            config = OracleRunConfig(
                run_id=args.run_id,
                config_profile=args.profile,
                manifest_path=args.manifest,
                interim_root=args.interim_root,
                events_path=args.events,
                cases_csv_path=args.cases_csv,
                split_filter=args.split,
                negative_rule_scope=args.negative_rule_scope,
                missing_as_tool_fail=args.missing_as_tool_fail,
                append_cases_csv=args.append,
            )
            report = evaluate_run(config)
            m = report.metrics_overall
            print(
                f"OK: run_id={report.run_id} profile={report.config_profile} "
                f"cases={m.total_cases} TP={m.tp} FP={m.fp} FN={m.fn_total} "
                f"TN_verified={m.tn_verified} tool_fail={m.tool_fail_total} "
                f"P={format_metric_value(m.precision)} "
                f"R_e2e={format_metric_value(m.recall_e2e)} "
                f"F1={format_metric_value(m.f1_e2e)}"
            )
            if args.strict_exit and m.tool_fail_total > 0:
                return 2
            return 0

        compare_cfg = OracleCompareConfig(
            b0_report_path=args.b0_report,
            b1_report_path=args.b1_report,
            metrics_csv_path=args.metrics_csv,
            comparison_json_path=args.comparison_json,
        )
        comp = compare_runs(compare_cfg)
        print(
            f"OK: compared B0({comp.b0_run_id}) vs B1({comp.b1_run_id}) "
            f"cases={comp.case_count} delta_TP={comp.overall.delta_tp:+d} "
            f"delta_FP={comp.overall.delta_fp:+d} "
            f"improved_TP={len(comp.improved_fn_to_tp)} "
            f"improved_TN={len(comp.improved_fp_to_tn)}"
        )
        return 0
    except (FileNotFoundError, ValueError, ValidationError) as exc:
        print(f"ORACLE ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
