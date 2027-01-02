"""Cross-language conformance corpus verification (Python SDK side).

Executes the exact JSON fixtures under `tests/fixtures/conformance/` that are
also verified by `tests/conformance_corpus.rs` (Rust) and
`vscode/src/test/conformance.test.ts` (VS Code).
"""

import json
from pathlib import Path

import pytest

import agentshield
from agentshield import SecurityBlockError, shield

CORPUS_DIR = Path(__file__).resolve().parent.parent.parent / "tests/fixtures/conformance"


def _load(name: str):
    return json.loads((CORPUS_DIR / name).read_text(encoding="utf-8"))


def test_python_shield_matches_shared_ssrf_conformance_corpus():
    doc = _load("ssrf_vectors.json")

    @shield(block_ssrf=True, redact_secrets=False, on_block="raise")
    def fetch(target: str) -> str:
        return target

    for case in doc["detection_mode"]:
        cid = case["id"]
        sample = case["input"]
        expect_block = case["expect_block"]
        if expect_block:
            with pytest.raises(SecurityBlockError, match="metadata"):
                fetch(sample)
        else:
            assert fetch(sample) == sample, f"unexpected SSRF block on vector {cid} ({sample!r})"


def test_python_shield_matches_shared_redaction_conformance_corpus():
    doc = _load("redaction_vectors.json")

    @shield(block_ssrf=False, redact_secrets=True)
    def echo(payload):
        return payload

    for case in doc["text_cases"]:
        cid = case["id"]
        sample = "".join(case["parts"])
        expect_changed = case["expect_changed"]
        out = echo(sample)
        assert (out != sample) is expect_changed, (
            f"text redaction mismatch on vector {cid}: {sample!r} -> {out!r}"
        )
        for needle in case["must_not_contain"]:
            assert needle not in out, f"text redaction leaked {needle!r} on vector {cid}: {out!r}"

    for case in doc["structured_cases"]:
        cid = case["id"]
        payload = case["payload"]
        expect_changed = case["expect_changed"]
        out = echo(payload)
        assert (out != payload) is expect_changed, (
            f"structured redaction mismatch on vector {cid}: {payload!r} -> {out!r}"
        )
        serialized = json.dumps(out)
        for needle in case["must_not_contain"]:
            assert needle not in serialized, (
                f"structured redaction leaked {needle!r} on vector {cid}: {serialized}"
            )


def test_python_scan_report_matches_shared_report_contract_corpus():
    doc = _load("report_contract_vectors.json")
    canonical = doc["canonical_report"]
    report = agentshield.ScanReport.from_dict(canonical)

    assert report.passed is False
    assert report.tool_version == "1.3.2"
    assert report.summary.total == 4
    assert report.summary.critical == 1
    assert report.summary.medium == 3
    assert len(report.findings) == 4

    by_fp = {f.fingerprint: f for f in report.findings}
    assert by_fp["f2e1143dee3c2eb59fe36fb6c606b46337238b55d8dd20dd8915d29e8621d9a7"].owasp_mcp == "MCP05"
    assert by_fp["1930617118074c93ce5730d8ed4e1956b6754de4f863d9a568c2ba1530ba7236"].autofixable is True
    assert by_fp["50fe3cadca9a75f3f145afd0d8138f1588337b71176aec7c498f9cce19b2d9ed"].autofixable is False
    assert by_fp["18460670d5f6e591d3b1750231e7207a49dc6f00729857d6cc348de7afe95bda"].location is None

    # Fail-closed contract when `verdict.pass` is omitted
    missing_pass = agentshield.ScanReport.from_dict(doc["missing_pass_verdict_report"])
    assert missing_pass.passed is False
