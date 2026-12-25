import unittest
from collections import Counter

from check_coverage import compare


def report(parsed=(), unsupported=(), extra=()):
    gaps = [{"path": p, "reason": "parser_unsupported"} for p in unsupported] + list(extra)
    return {
        "gaps_by_reason": dict(Counter(e["reason"] for e in gaps if e["reason"] != "pruned")),
        "schema_version": "scan-coverage-v1",
        "coverage": {
            "parser": {"parsed": len(parsed), "unsupported": len(unsupported), "failed": 0, "partial": 0},
            "skipped": gaps,
        },
        "inventory": [{"path": p, "outcome": "parsed"} for p in parsed]
        + [{"path": p, "outcome": "unsupported"} for p in unsupported],
    }


class CoveragePolicy(unittest.TestCase):
    baseline = {"parsed": ["scripts/benchmark.py"], "parser_unsupported": ["src/lib.rs"]}

    def test_known_and_improved(self):
        for current in (report(["scripts/benchmark.py"], ["src/lib.rs"]),
                        report(["scripts/benchmark.py", "src/lib.rs"])):
            errors, updated = compare(current, self.baseline)
            self.assertFalse(errors)
            self.assertEqual(len(updated["parser_unsupported"]), current["coverage"]["parser"]["unsupported"])

    def test_swap_with_equal_count(self):
        errors, _ = compare(report(["src/lib.rs"], ["scripts/benchmark.py"]), self.baseline)
        self.assertTrue(any("scripts/benchmark.py" in error for error in errors))

    def test_hidden_path(self):
        errors, _ = compare(report([], ["src/lib.rs"]), self.baseline)
        self.assertTrue(any("disappeared" in error for error in errors))

    def test_new_unsupported_path(self):
        errors, _ = compare(report(["scripts/benchmark.py"], ["src/lib.rs", "new.rs"]), self.baseline)
        self.assertTrue(any("new.rs" in error for error in errors))

    def test_changed_reason_and_pruning(self):
        for reason in ("parser_failed", "parser_partial", "unreadable", "truncated", "unsafe_path",
                       "analysis_limit", "depth_limit", "unknown", "pruned"):
            with self.subTest(reason=reason):
                current = report(["scripts/benchmark.py"], ["src/lib.rs"],
                                 [{"path": "src/lib.rs", "reason": reason}])
                self.assertEqual(bool(compare(current, self.baseline)[0]), reason != "pruned")

    def test_truncated_inventory_or_gap_list(self):
        for key in ("inventory", "skipped"):
            current = report(["scripts/benchmark.py"], ["src/lib.rs"])
            (current if key == "inventory" else current["coverage"])[key].pop()
            with self.assertRaises(ValueError):
                compare(current, self.baseline)


if __name__ == "__main__":
    unittest.main()
