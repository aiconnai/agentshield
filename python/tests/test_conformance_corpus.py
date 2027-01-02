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


def test_canonical_json_schemas_exist_and_align_with_python_scan(monkeypatch, tmp_path):
    repo_root = CORPUS_DIR.parent.parent.parent
    report_schema = json.loads(
        (repo_root / "schemas/scan-report.schema.json").read_text(encoding="utf-8")
    )
    status_schema = json.loads(
        (repo_root / "schemas/scan-status-v1.schema.json").read_text(encoding="utf-8")
    )
    assert report_schema["properties"]["schema_version"]["const"] == "1.0.0"
    assert status_schema["properties"]["schema_version"]["const"] == "scan-status-v1"
    assert set(status_schema["properties"]["outcome"]["enum"]) == {
        "passed",
        "failed_policy",
        "no_adapter",
        "scan_error",
    }

    # Verify fail-closed rejection when CLI exit code disagrees with verdict.pass
    def _fake_cli(script_body: str) -> Path:
        exe = tmp_path / "fake_agentshield.py"
        exe.write_text(f"#!/usr/bin/env python3\n{script_body}\n", encoding="utf-8")
        exe.chmod(0o755)
        return exe

    bad_pass_cli = _fake_cli(
        'import json, sys\n'
        'for i, a in enumerate(sys.argv):\n'
        '    if a == "--status-file":\n'
        '        open(sys.argv[i+1], "w").write(json.dumps({"schema_version": "scan-status-v1", "outcome": "passed", "exit_code": 0, "finding_count": 0}))\n'
        'print(json.dumps({"schema_version": "1.0.0", "verdict": {"pass": False, "effective_findings": 0}, "findings": []}))\n'
        'sys.exit(0)\n'
    )
    monkeypatch.setenv("AGENTSHIELD_BIN", str(bad_pass_cli))
    agentshield.clear_binary_cache()
    try:
        with pytest.raises(agentshield.AgentShieldExecutionError, match="disagrees with exit code"):
            agentshield.scan(tmp_path)

        # Missing verdict.pass must fail closed inside scan()
        missing_pass_cli = _fake_cli(
            'import json, sys\n'
            'print(json.dumps({"schema_version": "1.0.0", "verdict": {"effective_findings": 0}, "findings": []}))\n'
            'sys.exit(0)\n'
        )
        monkeypatch.setenv("AGENTSHIELD_BIN", str(missing_pass_cli))
        agentshield.clear_binary_cache()
        with pytest.raises(agentshield.AgentShieldExecutionError, match="verdict.pass"):
            agentshield.scan(tmp_path)

        # Status-file finding_count disagreeing with report effective_findings must fail closed
        count_mismatch_cli = _fake_cli(
            'import json, sys\n'
            'for i, a in enumerate(sys.argv):\n'
            '    if a == "--status-file":\n'
            '        open(sys.argv[i+1], "w").write(json.dumps({"schema_version": "scan-status-v1", "outcome": "passed", "exit_code": 0, "finding_count": 3}))\n'
            'print(json.dumps({"schema_version": "1.0.0", "verdict": {"pass": True, "effective_findings": 0}, "findings": []}))\n'
            'sys.exit(0)\n'
        )
        monkeypatch.setenv("AGENTSHIELD_BIN", str(count_mismatch_cli))
        agentshield.clear_binary_cache()
        with pytest.raises(agentshield.AgentShieldExecutionError, match="finding_count"):
            agentshield.scan(tmp_path)

        # Malformed scan-status-v1 artifact must fail closed
        malformed_status_cli = _fake_cli(
            'import sys\n'
            'for i, a in enumerate(sys.argv):\n'
            '    if a == "--status-file":\n'
            '        open(sys.argv[i+1], "w").write("{not-json")\n'
            'sys.exit(2)\n'
        )
        monkeypatch.setenv("AGENTSHIELD_BIN", str(malformed_status_cli))
        agentshield.clear_binary_cache()
        with pytest.raises(agentshield.AgentShieldExecutionError, match="scan-status-v1"):
            agentshield.scan(tmp_path)
    finally:
        agentshield.clear_binary_cache()
