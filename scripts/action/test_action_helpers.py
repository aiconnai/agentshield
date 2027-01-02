#!/usr/bin/env python3
"""Unit tests for `scripts/action/classify_scan.py` and `scripts/action/pr_comment.py`."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import classify_scan  # noqa: E402
import pr_comment  # noqa: E402


def _write_json(path: Path, data: object) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def _sample_sarif(
    *,
    effective_findings: int,
    passed: bool,
    results: list[dict] | None = None,
    driver_name: str = "AgentShield",
) -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": driver_name}},
                "properties": {
                    "effective_findings": effective_findings,
                    "pass": passed,
                },
                "results": results if results is not None else [],
            }
        ],
    }


class ClassifyScanTests(unittest.TestCase):
    def test_passed_sarif_and_status_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            _write_json(
                d / "status.json",
                {
                    "schema_version": "scan-status-v1",
                    "outcome": "passed",
                    "exit_code": 0,
                    "finding_count": 0,
                },
            )
            _write_json(d / "results.sarif", _sample_sarif(effective_findings=0, passed=True))
            outcome, count, sarif_file, results, err = classify_scan.classify_scan(
                d, ".", "sarif", strict=True, has_status=True, exit_code=0
            )
            self.assertEqual(outcome, "passed")
            self.assertEqual(count, 0)
            self.assertEqual(sarif_file, str(d / "results.sarif"))
            self.assertEqual(results, [])
            self.assertIsNone(err)

    def test_sarif_pass_disagreeing_with_exit_code_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            _write_json(
                d / "status.json",
                {
                    "schema_version": "scan-status-v1",
                    "outcome": "failed_policy",
                    "exit_code": 1,
                    "finding_count": 1,
                },
            )
            _write_json(
                d / "results.sarif",
                _sample_sarif(
                    effective_findings=1,
                    passed=True,
                    results=[{"ruleId": "SHIELD-001", "level": "error", "message": {"text": "x"}}],
                ),
            )
            outcome, count, sarif_file, _results, err = classify_scan.classify_scan(
                d, ".", "sarif", strict=True, has_status=True, exit_code=1
            )
            self.assertEqual(outcome, "scan_error")
            self.assertEqual(count, 0)
            self.assertEqual(sarif_file, "")
            self.assertIn("disagrees", err or "")

    def test_no_adapter_strict_vs_non_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            _write_json(
                d / "status.json",
                {
                    "schema_version": "scan-status-v1",
                    "outcome": "no_adapter",
                    "exit_code": 2,
                    "finding_count": 0,
                },
            )
            outcome_strict, _, _, _, _ = classify_scan.classify_scan(
                d, ".", "sarif", strict=True, has_status=True, exit_code=2
            )
            outcome_lenient, _, _, _, _ = classify_scan.classify_scan(
                d, ".", "sarif", strict=False, has_status=True, exit_code=2
            )
            self.assertEqual(outcome_strict, "no_adapter_error")
            self.assertEqual(outcome_lenient, "no_adapter_allowed")

    def test_symlinked_status_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            real = d / "real.json"
            _write_json(
                real,
                {
                    "schema_version": "scan-status-v1",
                    "outcome": "passed",
                    "exit_code": 0,
                    "finding_count": 0,
                },
            )
            (d / "status.json").symlink_to(real)
            outcome, _, sarif_file, _, err = classify_scan.classify_scan(
                d, ".", "json", strict=True, has_status=True, exit_code=0
            )
            self.assertEqual(outcome, "scan_error")
            self.assertEqual(sarif_file, "")
            self.assertIn("regular file", err or "")

    def test_legacy_console_and_no_adapter_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "stdout").write_text("", encoding="utf-8")
            (d / "stderr").write_text(
                "Error: No suitable adapter found for directory: ./empty\n",
                encoding="utf-8",
            )
            outcome, _, _, _, err = classify_scan.classify_scan(
                d, "./empty", "console", strict=False, has_status=False, exit_code=2
            )
            self.assertEqual(outcome, "no_adapter_allowed")
            self.assertIsNone(err)


class PrCommentTests(unittest.TestCase):
    def test_builds_failed_policy_table_and_respects_autofixable_property(self):
        sarif_non_fixable = _sample_sarif(
            effective_findings=1,
            passed=False,
            results=[
                {
                    "ruleId": "SHIELD-009",
                    "level": "warning",
                    "message": {"text": "Unpinned | range"},
                    "properties": {"autofixable": False},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "package.json"},
                                "region": {"startLine": 7},
                            }
                        }
                    ],
                }
            ],
        )
        body = pr_comment.build_pr_comment(
            "failed_policy",
            1,
            "1",
            "<sub>Scanned with [AgentShield](https://github.com/aiconnai/agentshield) v1.4.0</sub>",
            sarif_non_fixable,
        )
        self.assertIn("SHIELD-009", body)
        self.assertIn("Unpinned \\| range", body)
        self.assertNotIn("Quick Fix", body)
        self.assertIn("v1.4.0</sub>", body)

        # Flipping autofixable to True adds Quick Fix section
        sarif_fixable = _sample_sarif(
            effective_findings=1,
            passed=False,
            results=[
                {
                    "ruleId": "SHIELD-009",
                    "level": "warning",
                    "message": {"text": "Unpinned exact range"},
                    "properties": {"autofixable": True},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "package.json"},
                                "region": {"startLine": 7},
                            }
                        }
                    ],
                }
            ],
        )
        fixable_body = pr_comment.build_pr_comment(
            "failed_policy", 1, "1", "<sub>footer</sub>", sarif_fixable
        )
        self.assertIn("Quick Fix", fixable_body)


if __name__ == "__main__":
    unittest.main()
