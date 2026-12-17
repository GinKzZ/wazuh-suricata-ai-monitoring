"""CLI validator for manifest.json schema, dataset split balance, and SHA-256 integrity."""

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

from pydantic import ValidationError

try:
    from scripts.schemas import ManifestBundle
except ImportError:
    from schemas import ManifestBundle  # type: ignore[no-redef]


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_manifest(
    manifest_path: Path,
    repo_root: Path,
    check_files: bool = False,
    strict_full_dataset: bool = False,
) -> list[str]:
    """Validate manifest JSON and return a list of error strings (empty if valid)."""
    errors: list[str] = []

    if not manifest_path.is_file():
        return [f"Manifest file not found: {manifest_path}"]

    try:
        raw_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"Invalid JSON syntax in {manifest_path}: {exc}"]

    try:
        bundle = ManifestBundle.model_validate(raw_data)
    except ValidationError as exc:
        return [f"Schema validation failed:\n{exc}"]

    if strict_full_dataset:
        if len(bundle.cases) != 48:
            errors.append(f"Expected exactly 48 cases for full dataset, got {len(bundle.cases)}")

        split_counts = Counter(c.split for c in bundle.cases)
        if split_counts["dev"] != 16 or split_counts["test"] != 32:
            errors.append(
                f"Expected split 16 dev / 32 test, got {split_counts['dev']} dev / {split_counts['test']} test"
            )

        family_counts = Counter((c.family, c.split, c.expected_alert) for c in bundle.cases)
        for fam in ("N1", "N2", "H1", "H2"):
            for split_name, expected_per_class in (("dev", 2), ("test", 4)):
                for label in (True, False):
                    actual = family_counts[(fam, split_name, label)]
                    if actual != expected_per_class:
                        errors.append(
                            f"Family {fam} ({split_name}, expected_alert={label}): "
                            f"expected {expected_per_class}, got {actual}"
                        )

    if check_files:
        for case in bundle.cases:
            target = (repo_root / case.evidence_path).resolve()
            if not target.is_file():
                errors.append(f"{case.case_id}: evidence file missing at {case.evidence_path}")
                continue
            actual_hash = compute_sha256(target)
            if actual_hash.lower() != case.sha256.lower():
                errors.append(
                    f"{case.case_id}: SHA-256 mismatch for {case.evidence_path} "
                    f"(manifest={case.sha256}, actual={actual_hash})"
                )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate dataset manifest.json")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path("manifests/manifest.json"),
        help="Path to manifest JSON file",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Repository root directory for resolving evidence_path",
    )
    parser.add_argument(
        "--check-files",
        action="store_true",
        help="Verify that evidence files exist and match SHA-256 digests",
    )
    parser.add_argument(
        "--strict-48",
        action="store_true",
        help="Enforce full 48-case dataset distribution (16 dev + 32 test across 4 families)",
    )
    args = parser.parse_args()

    errors = validate_manifest(
        manifest_path=args.manifest,
        repo_root=args.repo_root,
        check_files=args.check_files,
        strict_full_dataset=args.strict_48,
    )

    if errors:
        print("VALIDATION FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"OK: {args.manifest} passed validation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
