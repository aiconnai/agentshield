"""Check the full scan inventory against reviewed repository paths (stdlib only)."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASELINE = ROOT / ".github/coverage-baseline.json"


def compare(report, baseline):
    if report["schema_version"] != "scan-coverage-v1":
        raise ValueError("unsupported coverage report")
    coverage = report["coverage"]
    inventory = {entry["path"]: entry["outcome"] for entry in report["inventory"]}
    counts = Counter(inventory.values())
    expected = {key: coverage["parser"][key] for key in ("parsed", "unsupported", "failed", "partial")}
    if not inventory or len(inventory) != len(report["inventory"]) or counts != Counter(expected):
        raise ValueError("missing, duplicate or inconsistent parser inventory")

    reasons = Counter(e["reason"] for e in coverage["skipped"] if e["reason"] != "pruned")
    if dict(reasons) != report["gaps_by_reason"]:
        raise ValueError("gap totals do not match the full report")

    known = set(baseline["parser_unsupported"])
    protected = set(baseline["parsed"]) | known
    errors = []
    unsupported = set()
    for entry in coverage["skipped"]:
        path, reason = entry["path"], entry["reason"]
        if reason == "pruned":
            continue
        if reason == "parser_unsupported":
            unsupported.add(path)
            if path in known and path not in baseline["parsed"]:
                continue
        errors.append(f"{path}: {reason}")
    if unsupported != {p for p, result in inventory.items() if result == "unsupported"}:
        raise ValueError("unsupported paths do not match the inventory")
    for path, result in inventory.items():
        if result not in ("parsed", "unsupported"):
            errors.append(f"{path}: incomplete parser outcome {result}")
    for path in sorted(protected - inventory.keys()):
        if (ROOT / path).exists() or (ROOT / path).is_symlink():
            errors.append(f"{path}: disappeared from the scan")
    return errors, {
        "parsed": sorted(path for path, result in inventory.items() if result == "parsed"),
        "parser_unsupported": sorted(unsupported),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--refresh", action="store_true", help="record improvements after a passing check")
    args = parser.parse_args()
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    report = json.loads(args.report.read_text(encoding="utf-8"))
    errors, current = compare(report, baseline)
    for error in errors:
        print("Coverage regression:", ascii(error), file=sys.stderr)
    if errors:
        return 1
    print(f"{len(current['parsed'])} parsed, {len(current['parser_unsupported'])} reviewed unsupported paths")
    if current != baseline:
        if args.refresh:
            BASELINE.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
        else:
            print("Inventory changed. Run check_coverage.py REPORT --refresh to record improvements.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
