"""Minimal runbook-grounded Cloud LLM triage orchestrator and CLI."""

from __future__ import annotations

import argparse
import json
import os
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import yaml
from dotenv import load_dotenv

from ai.llm_client import call_cloud_llm
from ai.models import (
    AlertEvent,
    IncidentProfile,
    RunbookEntry,
    TriageOutputRecord,
    strip_forbidden_labels,
)
from ai.verifier import VerificationResult, verify_response


def load_runbook(runbook_path: Path = Path("ai/runbook.yaml")) -> dict[str, RunbookEntry]:
    """Load local YAML runbook definitions as typed RunbookEntry objects."""
    data: dict[str, Any] = yaml.safe_load(runbook_path.read_text(encoding="utf-8")) or {}
    return {
        family: RunbookEntry.model_validate({**entry, "family": family})
        for family, entry in data.get("families", {}).items()
        if isinstance(entry, dict)
    }


def prepare_prompt(
    profile: IncidentProfile | dict[str, Any],
    runbook_families: dict[str, RunbookEntry],
    prompt_template_path: Path = Path("ai/prompts/triage_v1.txt"),
) -> tuple[str, str, str, str, list[str], list[str]]:
    """Build separated system/user prompts using the full runbook to avoid family priming."""
    raw_dict: dict[str, Any] = (
        profile.model_dump(mode="json") if isinstance(profile, IncidentProfile) else profile
    )
    clean_profile = IncidentProfile.model_validate(strip_forbidden_labels(raw_dict))

    runbook_key = (
        "NO_ALERT_OR_MISSING_EVIDENCE"
        if (not clean_profile.events or clean_profile.missing_evidence)
        else "full_runbook"
    )
    input_text = json.dumps(clean_profile.to_prompt_dict(), ensure_ascii=False, indent=2)
    runbook_payload = (
        runbook_families[runbook_key].to_yaml_dict()
        if runbook_key in runbook_families
        else {k: entry.model_dump(exclude={"family"}, mode="json") for k, entry in runbook_families.items()}
    )
    runbook_yaml = yaml.safe_dump(runbook_payload, allow_unicode=True, sort_keys=False)
    system_prompt = (
        prompt_template_path.read_text(encoding="utf-8")
        .replace("{{runbook_guidance}}", runbook_yaml.strip())
        .strip()
    )
    user_prompt = f"INPUT_LOG_DATA:\n{input_text}"
    return (
        system_prompt,
        user_prompt,
        input_text,
        runbook_key,
        clean_profile.allowed_evidence_ids,
        clean_profile.evidence_texts(),
    )


def _safe_filename_part(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_") or "model"


def analyze_profile(
    profile: IncidentProfile | dict[str, Any],
    *,
    provider: str = "gemini",
    model: str = "gemini-3.5-flash-lite",
    temperature: float = 0.1,
    runbook_path: Path = Path("ai/runbook.yaml"),
    prompt_template_path: Path = Path("ai/prompts/triage_v1.txt"),
    output_dir: Path = Path("ai/outputs"),
    run_index: int = 1,
    continue_on_error: bool = False,
    http_client: httpx.Client | None = None,
) -> TriageOutputRecord:
    """Call LLM once for a profile, verify citations/schema, and save output JSON."""
    typed_profile = (
        profile
        if isinstance(profile, IncidentProfile)
        else IncidentProfile.model_validate(strip_forbidden_labels(profile))
    )
    system_prompt, user_prompt, input_text, runbook_key, allowed_ids, evidence_texts = prepare_prompt(
        typed_profile, load_runbook(runbook_path), prompt_template_path
    )

    raw_text = ""
    prompt_tokens = 0
    completion_tokens = 0
    api_error: str | None = None
    started = time.monotonic()

    try:
        llm_result = call_cloud_llm(
            user_prompt,
            provider=provider,
            model=model,
            system_prompt=system_prompt,
            temperature=temperature,
            http_client=http_client,
        )
        raw_text = llm_result.raw_text
        prompt_tokens = llm_result.prompt_tokens
        completion_tokens = llm_result.completion_tokens
    except Exception as exc:
        if not continue_on_error:
            raise
        api_error = str(exc)

    latency_ms = int((time.monotonic() - started) * 1000)

    if api_error is not None:
        verification = VerificationResult(
            profile_id=typed_profile.profile_id,
            passed=False,
            schema_valid=False,
            ids_valid=False,
            quotes_valid=False,
            errors=[f"API error: {api_error}"],
        )
    else:
        verification = verify_response(
            raw_text,
            input_text,
            allowed_ids,
            profile_id=typed_profile.profile_id,
            evidence_texts=evidence_texts,
        )

    record = TriageOutputRecord(
        profile_id=typed_profile.profile_id,
        case_id=typed_profile.case_id,
        family=typed_profile.family or runbook_key,
        runbook_key=runbook_key,
        run_index=run_index,
        provider=provider,
        model=model,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        latency_ms=latency_ms,
        api_error=api_error,
        allowed_evidence_ids=allowed_ids,
        evidence_texts=evidence_texts,
        input_text=input_text,
        raw_response=raw_text,
        response=verification.parsed_response,
        verification=verification,
        created_at_utc=datetime.now(UTC).isoformat(),
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    out_file = output_dir / f"{typed_profile.profile_id}__{_safe_filename_part(model)}__run{run_index}.json"
    out_file.write_text(record.model_dump_json(indent=2), encoding="utf-8")
    return record


def _matches_config(event: dict[str, Any], config_filter: str) -> bool:
    target = config_filter.strip().upper()
    run_id = str(event.get("run_id", "")).upper()
    return (
        str(event.get("config", "")).upper() == target
        or run_id == target
        or run_id.startswith(target + "_")
        or run_id.startswith(target + "-")
    )


def _load_manifest_families(manifest_path: Path | None) -> dict[str, str]:
    if manifest_path is None or not manifest_path.exists():
        return {}
    data: Any = json.loads(manifest_path.read_text(encoding="utf-8"))
    items: list[Any] = data if isinstance(data, list) else data.get("cases", [data])
    return {
        str(item["case_id"]): str(item["family"])
        for item in items
        if isinstance(item, dict) and item.get("case_id") and item.get("family")
    }


def build_profiles_from_events(
    events_jsonl_path: Path,
    profiles_dir: Path,
    *,
    config_filter: str | None = None,
    manifest_path: Path | None = None,
    max_events_per_profile: int = 20,
) -> list[Path]:
    """Group normalized events.jsonl rows by case_id (optionally filtered by B0/B1)."""
    if not events_jsonl_path.exists():
        raise FileNotFoundError(f"Events file not found: {events_jsonl_path}")

    manifest_families = _load_manifest_families(manifest_path)
    grouped: dict[str, list[AlertEvent]] = {}
    with events_jsonl_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            raw_event: dict[str, Any] = strip_forbidden_labels(json.loads(line))
            if config_filter and not _matches_config(raw_event, config_filter):
                continue
            event = AlertEvent.model_validate(raw_event)
            grouped.setdefault(event.case_id or "UNKNOWN", []).append(event)

    profiles_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for case_id, events in sorted(grouped.items()):
        capped = events[:max_events_per_profile]
        prefix = re.split(r"[-_]", case_id.upper(), maxsplit=1)[0]
        inferred = prefix if prefix in {"N1", "N2", "H1", "H2"} else ""
        profile = IncidentProfile(
            profile_id=case_id,
            case_id=case_id,
            family=capped[0].family or manifest_families.get(case_id, "") or inferred,
            collector_mode=capped[0].collector_mode,
            allowed_evidence_ids=[ev.source_record_id for ev in capped if ev.source_record_id],
            events=capped,
        )
        out_path = profiles_dir / f"{case_id}.json"
        out_path.write_text(profile.model_dump_json(indent=2), encoding="utf-8")
        written.append(out_path)
    return written


def _parse_targets(
    targets_arg: str | None, default_provider: str, default_model: str
) -> list[tuple[str, str]]:
    if not targets_arg:
        return [(default_provider, default_model)]
    pairs: list[tuple[str, str]] = []
    for raw in targets_arg.split(","):
        item = raw.strip()
        if not item:
            continue
        if ":" in item:
            prov, mod = item.split(":", 1)
            pairs.append((prov.strip(), mod.strip()))
        else:
            pairs.append((default_provider, item))
    return pairs or [(default_provider, default_model)]


def main() -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Run grounded AI alert triage with strict verification.")
    parser.add_argument("--profile", type=Path, help="Single profile JSON file to process")
    parser.add_argument("--profiles-dir", type=Path, default=Path("ai/profiles"))
    parser.add_argument("--output-dir", type=Path, default=Path("ai/outputs"))
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--provider", default=os.getenv("LLM_PROVIDER", "gemini"))
    parser.add_argument("--model", default=os.getenv("LLM_MODEL", "gemini-3.5-flash-lite"))
    parser.add_argument("--targets", help="Comma-separated provider:model list for pilot comparisons")
    parser.add_argument("--build-profiles-from", type=Path)
    parser.add_argument("--run-config", help="Optional B0/B1 filter for --build-profiles-from")
    parser.add_argument("--manifest", type=Path, help="Optional manifest.json for family lookup")
    args = parser.parse_args()

    if args.build_profiles_from:
        written = build_profiles_from_events(
            args.build_profiles_from,
            args.profiles_dir,
            config_filter=args.run_config,
            manifest_path=args.manifest,
        )
        print(f"Built {len(written)} profile(s) in {args.profiles_dir}")
        return 0

    profile_files = [args.profile] if args.profile else sorted(args.profiles_dir.glob("*.json"))
    if not profile_files:
        print(f"No profile JSON files found in {args.profiles_dir}")
        return 1

    targets = _parse_targets(args.targets, args.provider, args.model)
    processed = 0
    passed = 0
    for prov, mod in targets:
        for p_file in profile_files:
            profile_data: dict[str, Any] = json.loads(p_file.read_text(encoding="utf-8"))
            for run_idx in range(1, args.runs + 1):
                rec = analyze_profile(
                    profile_data,
                    provider=prov,
                    model=mod,
                    output_dir=args.output_dir,
                    run_index=run_idx,
                    continue_on_error=True,
                )
                processed += 1
                passed += int(rec.verification.passed)

    print(
        f"Processed {processed} run(s) across {len(targets)} model(s); verifier passed {passed}/{processed}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
