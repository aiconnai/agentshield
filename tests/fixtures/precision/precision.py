"""Measure labeled detector controls using the local AgentShield CLI."""

import argparse
import ast
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap

ROOT = Path(__file__).resolve().parents[3]
PAIRS = ROOT / "tests/fixtures/precision/pairs.json"
HEADER = """from mcp.server.fastmcp import FastMCP
import httpx
import tempfile

mcp = FastMCP("control")

@mcp.tool()
async def preview(value: str):
"""


def scan(binary, body):
    with tempfile.TemporaryDirectory() as directory:
        source = HEADER + textwrap.indent(body, "    ") + "\n"
        ast.parse(source, filename="server.py")
        Path(directory, "server.py").write_text(source, encoding="utf-8")
        result = subprocess.run(
            [binary, "scan", ".", "--format", "json", "--require-complete-coverage"],
            cwd=directory, capture_output=True, text=True, timeout=30,
        )
    if result.returncode not in (0, 1):
        raise ValueError(f"scanner exited {result.returncode} {result.stderr.strip()}")
    report = json.loads(result.stdout)
    coverage = report["coverage"]
    parser = coverage["parser"]
    if coverage["skipped_total"] or parser["parsed"] != 1 or any(
        parser[key] for key in ("partial", "failed", "unsupported")
    ):
        raise ValueError("incomplete scan coverage")
    findings = report["findings"]
    if not isinstance(findings, list) or report["summary"]["total"] != len(findings):
        raise ValueError("invalid finding count")
    ids = [finding["rule_id"] for finding in findings]
    if not all(isinstance(rule, str) and rule for rule in ids):
        raise ValueError("invalid rule ID")
    return report["tool_version"], sorted(set(ids))


def measure(binary, pairs):
    if not isinstance(pairs, dict) or not pairs:
        raise ValueError("expected a nonempty object of labeled pairs")
    counts = dict(TP=0, FP=0, TN=0, FN=0)
    cases = []
    version = None
    for name, pair in pairs.items():
        if not isinstance(pair, dict) or not all(
            isinstance(pair.get(field), str) and pair[field].strip()
            for field in ("rule", "positive", "negative")
        ):
            raise ValueError(f"{name}: expected a rule and two nonempty control bodies")
        rule = pair["rule"]
        for label in ("positive", "negative"):
            try:
                current, ids = scan(binary, pair[label])
            except (ValueError, OSError, KeyError, TypeError, SyntaxError,
                    subprocess.TimeoutExpired) as error:
                raise ValueError(f"{name}/{label} scan failed: {error}") from error
            if version is not None and version != current:
                raise ValueError("scanner version changed")
            version = current
            detected = rule in ids
            outcome = ("T" if detected == (label == "positive") else "F") + (
                "P" if detected else "N"
            )
            counts[outcome] += 1
            cases.append(dict(pair=name, label=label, rule=rule, observed=ids, outcome=outcome))
    tp = counts["TP"]
    predicted = tp + counts["FP"]
    return dict(tool_version=version, counts=counts, cases=cases,
                precision=tp / predicted if predicted else None,
                recall=tp / (tp + counts["FN"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/debug/agentshield")
    parser.add_argument("--check", action="store_true",
                        help="fail on any labeled false positive or false negative")
    args = parser.parse_args()
    try:
        report = measure(args.binary.resolve(), json.loads(PAIRS.read_text(encoding="utf-8")))
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(error, file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    counts = report["counts"]
    return 1 if args.check and (counts["FP"] or counts["FN"]) else 0


if __name__ == "__main__":
    sys.exit(main())
