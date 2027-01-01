"""Evidence, ID, and Pydantic schema verification for AI triage outputs."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ai.models import TriageResponse, VerificationResult, VerificationSummary

_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*\n(.*?)\n```\s*$", re.DOTALL)
MIN_QUOTE_LENGTH = 4


def parse_json_response(raw_text: str) -> tuple[dict[str, Any] | None, str | None]:
    """Parse raw LLM output text into a JSON dict, stripping markdown fences if present."""
    cleaned = raw_text.strip()
    match = _FENCE_RE.match(cleaned)
    if match:
        cleaned = match.group(1).strip()

    try:
        parsed: Any = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON: {exc}"

    if not isinstance(parsed, dict):
        return None, f"Expected JSON object, got {type(parsed).__name__}"
    return parsed, None


def _profile_evidence_texts(profile: dict[str, Any]) -> list[str]:
    texts: list[str] = []
    for event in profile.get("events", []):
        if isinstance(event, dict) and isinstance(event.get("evidence"), str) and event["evidence"]:
            texts.append(event["evidence"])
    return texts


def _collect_allowed_ids(profile: dict[str, Any]) -> list[str]:
    if isinstance(profile.get("allowed_evidence_ids"), list):
        return [str(x) for x in profile["allowed_evidence_ids"]]
    return [
        str(event["source_record_id"])
        for event in profile.get("events", [])
        if isinstance(event, dict) and event.get("source_record_id")
    ]


def verify_response(
    raw_response: str | dict[str, Any] | TriageResponse,
    input_log_text: str,
    allowed_ids: Iterable[str],
    profile_id: str = "unknown",
    evidence_texts: Iterable[str] | None = None,
) -> VerificationResult:
    """Verify Pydantic schema, evidence IDs, and verbatim quotes against actual event evidence."""
    errors: list[str] = []
    parsed_dict: dict[str, Any]

    if isinstance(raw_response, TriageResponse):
        parsed_dict = raw_response.model_dump()
        typed_resp: TriageResponse | None = raw_response
        schema_valid = True
    else:
        if isinstance(raw_response, dict):
            parsed_dict = raw_response
        else:
            maybe_dict, parse_err = parse_json_response(raw_response)
            if parse_err or maybe_dict is None:
                return VerificationResult(
                    profile_id=profile_id,
                    passed=False,
                    schema_valid=False,
                    ids_valid=False,
                    quotes_valid=False,
                    errors=[parse_err or "Failed to parse JSON object"],
                )
            parsed_dict = maybe_dict

        try:
            typed_resp = TriageResponse.model_validate(parsed_dict)
            schema_valid = True
        except ValidationError as exc:
            typed_resp = None
            schema_valid = False
            for err in exc.errors():
                loc = ".".join(str(part) for part in err["loc"]) or "<root>"
                errors.append(f"Schema error at {loc}: {err['msg']}")

    allowed_set = {str(item) for item in allowed_ids if item is not None}
    evidence_list = [t for t in evidence_texts if t] if evidence_texts is not None else []
    use_evidence_only = evidence_texts is not None

    raw_ids: Any = parsed_dict.get("evidence_ids", [])
    invalid_ids: list[str] = []
    if not isinstance(raw_ids, list):
        invalid_ids.append("<non-list>")
    else:
        if allowed_set and len(raw_ids) == 0:
            errors.append("Missing required evidence_ids for alert profile")
        for item in raw_ids:
            if not isinstance(item, str) or item not in allowed_set:
                invalid_ids.append(str(item))

    ids_valid = len(invalid_ids) == 0 and not (allowed_set and raw_ids == [])
    if invalid_ids:
        errors.append(f"Invalid evidence_ids not in input: {invalid_ids}")

    raw_quotes: Any = parsed_dict.get("evidence_quotes", [])
    unmatched_quotes: list[str] = []
    missing_quotes = False
    if not isinstance(raw_quotes, list):
        unmatched_quotes.append("<non-list>")
    else:
        if (evidence_list if use_evidence_only else allowed_set) and len(raw_quotes) == 0:
            missing_quotes = True
            errors.append("Missing required evidence_quotes for alert profile")
        for quote in raw_quotes:
            if not isinstance(quote, str) or not quote.strip():
                unmatched_quotes.append(str(quote))
                continue
            if use_evidence_only:
                matched = any(
                    quote in text and (len(quote) >= MIN_QUOTE_LENGTH or quote == text)
                    for text in evidence_list
                )
            else:
                matched = len(quote) >= MIN_QUOTE_LENGTH and quote in input_log_text
            if not matched:
                unmatched_quotes.append(quote)

    quotes_valid = len(unmatched_quotes) == 0 and not missing_quotes
    if unmatched_quotes:
        errors.append(f"Quotes not found verbatim in evidence: {unmatched_quotes}")

    return VerificationResult(
        profile_id=profile_id,
        passed=schema_valid and ids_valid and quotes_valid,
        schema_valid=schema_valid,
        ids_valid=ids_valid,
        quotes_valid=quotes_valid,
        parsed_response=typed_resp,
        invalid_ids=invalid_ids,
        unmatched_quotes=unmatched_quotes,
        errors=errors,
    )


def summarize_verifications(results: list[VerificationResult]) -> VerificationSummary:
    """Compute aggregate verification pass and failure rates across a batch."""
    total = len(results)
    if total == 0:
        return VerificationSummary(
            total=0,
            passed=0,
            pass_rate=0.0,
            schema_error_rate=0.0,
            invalid_id_rate=0.0,
            fabricated_quote_rate=0.0,
        )

    passed = sum(1 for r in results if r.passed)
    return VerificationSummary(
        total=total,
        passed=passed,
        pass_rate=round(passed / total, 4),
        schema_error_rate=round(sum(1 for r in results if not r.schema_valid) / total, 4),
        invalid_id_rate=round(sum(1 for r in results if not r.ids_valid) / total, 4),
        fabricated_quote_rate=round(sum(1 for r in results if not r.quotes_valid) / total, 4),
    )


def verify_saved_outputs(
    outputs_dir: Path, profiles_dir: Path
) -> tuple[list[VerificationResult], VerificationSummary]:
    """Verify every JSON output record in outputs_dir against matching profiles in profiles_dir."""
    profiles_by_id: dict[str, dict[str, Any]] = {}
    for p_file in sorted(profiles_dir.glob("*.json")):
        data: Any = json.loads(p_file.read_text(encoding="utf-8"))
        for item in data if isinstance(data, list) else [data]:
            pid = str(item.get("profile_id") or item.get("case_id") or p_file.stem)
            profiles_by_id[pid] = item

    results: list[VerificationResult] = []
    for out_file in sorted(outputs_dir.glob("*.json")):
        record: dict[str, Any] = json.loads(out_file.read_text(encoding="utf-8"))
        pid = str(record.get("profile_id") or record.get("case_id") or out_file.stem)
        profile = profiles_by_id.get(pid)
        if profile is None:
            results.append(
                VerificationResult(
                    profile_id=pid,
                    passed=False,
                    schema_valid=False,
                    ids_valid=False,
                    quotes_valid=False,
                    errors=[f"Missing matching profile for '{pid}' in {profiles_dir}"],
                )
            )
            continue

        input_text: str = (
            record["input_text"]
            if isinstance(record.get("input_text"), str)
            else json.dumps(profile, ensure_ascii=False, indent=2)
        )
        allowed_ids: list[str] = record.get("allowed_evidence_ids") or _collect_allowed_ids(profile)
        evidence_texts: list[str] = (
            record["evidence_texts"]
            if isinstance(record.get("evidence_texts"), list)
            else _profile_evidence_texts(profile)
        )
        raw_payload: Any = record.get("response", record.get("raw_response", record))
        results.append(
            verify_response(
                raw_payload,
                input_text,
                allowed_ids,
                profile_id=pid,
                evidence_texts=evidence_texts,
            )
        )

    return results, summarize_verifications(results)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify AI triage JSON outputs against source profiles.")
    parser.add_argument(
        "--outputs-dir", type=Path, default=Path("ai/outputs"), help="AI response JSON directory"
    )
    parser.add_argument(
        "--profiles-dir", type=Path, default=Path("ai/profiles"), help="Input profile JSON directory"
    )
    args = parser.parse_args()

    results, summary = verify_saved_outputs(args.outputs_dir, args.profiles_dir)
    print(
        json.dumps(
            {"summary": summary.model_dump(), "results": [r.model_dump() for r in results]},
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if summary.total == 0 or summary.passed == summary.total else 1


if __name__ == "__main__":
    raise SystemExit(main())
