"""Run with python3 tests/fixtures/precision/precision_test.py."""

import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from precision import main, measure, scan


PAIR = {"rule": "SHIELD-004", "positive": "pass", "negative": "pass"}


def result(ids=(), code=0, parsed=1):
    report = {
        "tool_version": "test",
        "coverage": {"skipped_total": 0, "parser": {
            "parsed": parsed, "failed": 0, "partial": 0, "unsupported": 0,
        }},
        "summary": {"total": len(ids)},
        "findings": [{"rule_id": rule} for rule in ids],
    }
    return subprocess.CompletedProcess([], code, json.dumps(report), "error")


@patch("precision.subprocess.run")
class PrecisionTests(unittest.TestCase):
    def test_each_case_counts_once(self, run):
        hit = result(["SHIELD-004", "SHIELD-004"], code=1)
        miss = result(["SHIELD-003"])
        run.side_effect = [hit, miss, miss, hit]
        report = measure("scanner", {"a": PAIR, "b": PAIR})
        self.assertEqual(report["counts"], dict(TP=1, TN=1, FP=1, FN=1))
        self.assertEqual([case["outcome"] for case in report["cases"]],
                         ["TP", "TN", "FN", "FP"])
        self.assertEqual(report["precision"], 0.5)
        self.assertEqual(report["recall"], 0.5)

    def test_precision_and_recall_use_different_denominators(self, run):
        hit = result(["SHIELD-004"])
        run.side_effect = [hit, hit, hit, result()]
        report = measure("scanner", {"a": PAIR, "b": PAIR})
        self.assertEqual(report["precision"], 2 / 3)
        self.assertEqual(report["recall"], 1)

    def test_undefined_precision(self, run):
        run.return_value = result()
        report = measure("scanner", {"a": PAIR})
        self.assertIsNone(report["precision"])
        self.assertEqual(report["recall"], 0)

    def test_invalid_scans_abort_measurement(self, run):
        for error in (result(code=2), result(parsed=0), result([None]),
                      subprocess.CompletedProcess([], 0, "invalid JSON", ""),
                      subprocess.TimeoutExpired("scanner", 30)):
            with self.subTest(error=error):
                run.side_effect = [result(), error]
                with self.assertRaisesRegex(ValueError, "a/negative scan failed"):
                    measure("scanner", {"a": PAIR})

    @patch("builtins.print")
    def test_check_fails_on_missed_controls(self, output, run):
        run.return_value = result()
        with patch("sys.argv", ["precision", "--check"]):
            self.assertEqual(main(), 1)
        self.assertGreater(json.loads(output.call_args.args[0])["counts"]["FN"], 0)

    def test_invalid_pairs_exit_two_without_report(self, run):
        for pairs in ([], [PAIR], {"case": []}, {"case": dict(PAIR, rule=1)}):
            with self.subTest(pairs=pairs), patch("precision.PAIRS") as corpus, patch(
                "sys.argv", ["precision", "--check"]
            ), patch("builtins.print") as output:
                corpus.read_text.return_value = json.dumps(pairs)
                self.assertEqual(main(), 2)
                output.assert_called_once()
                self.assertIs(output.call_args.kwargs.get("file"), sys.stderr)
        run.assert_not_called()

    def test_duplicate_ids_are_collapsed(self, run):
        run.return_value = result(["SHIELD-004"] * 2)
        self.assertEqual(scan("scanner", "pass"), ("test", ["SHIELD-004"]))


if __name__ == "__main__":
    unittest.main()
