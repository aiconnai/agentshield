"""Regression checks for the BPMN gate. No Cargo invocation required."""

import json
import runpy
import tempfile
import unittest
from pathlib import Path

checker = runpy.run_path(str(Path(__file__).with_name("check-bpmn-traceability.py")))
ROOT = checker["ROOT"]
MATRIX = ROOT / "docs/architecture/agentshield-v1.2.2-source-map.json"


class MatrixTests(unittest.TestCase):
    def setUp(self):
        self.matrix = json.loads(MATRIX.read_text(encoding="utf-8"))
        self.control = self.matrix["controls"][0]

    def errors(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = Path(directory) / "matrix.json"
            self.matrix["bpmn"] = str(Path("..") / MATRIX.parent.relative_to(ROOT) / self.matrix["bpmn"])
            path.write_text(json.dumps(self.matrix), encoding="utf-8")
            _, errors = checker["validate"](path)
            return "\n".join(errors)

    def test_reports_broken_node_and_test_together(self):
        self.control["nodes"][0] = "MissingNode"
        self.control["tests"][0] = "tests/scan_status_cli.rs#missing_test"
        errors = self.errors()
        self.assertIn("MissingNode", errors)
        self.assertIn("missing_test", errors)

    def test_rejects_uncovered_control(self):
        self.control.update(nodes=[], source=[], tests=[], expected="  ")
        errors = self.errors()
        for field in ("nodes", "source", "tests", "expected"):
            with self.subTest(field=field):
                self.assertIn(f"{self.control['id']}.{field}", errors)

    def test_rejects_duplicate_control_ids(self):
        self.matrix["controls"].append(self.control)
        self.assertIn(self.control["id"], self.errors())

    def test_snapshot_retains_its_controls(self):
        # An empty test list is detectable by the checker, a deleted row is not.
        ids = {control["id"] for control in self.matrix["controls"]}
        required = {
            "AS-ROOT-001", "AS-TRUST-001", "AS-RULE-001", "AS-COV-001",
            "AS-FINGERPRINT-001", "AS-BASE-001", "AS-ACTION-001", "AS-SCAN-RETURN-001",
            "AS-STATUS-001", "AS-FIX-001", "AS-SUPPRESS-001", "AS-CERT-001",
            "AS-GUARD-001", "AS-MCP-001", "AS-MCP-002", "AS-MCP-003",
            "AS-MCP-004", "AS-MCP-005",
        }
        self.assertEqual(required - ids, set())


class ExecutionTests(unittest.TestCase):
    def test_zero_matches_fail_even_if_cargo_succeeds(self):
        controls = [
            {"id": name, "tests": ["tests/scan_status_cli.rs#scanner"]}
            for name in ("first", "second")
        ]
        targets = checker["linked_tests"](controls)
        self.assertEqual(list(targets[("--test", "scan_status_cli")]), ["scanner"])
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "--test_scan_status_cli.log"
            log.write_text("running 0 tests\ntest result: ok. 0 passed\n", encoding="utf-8")
            errors = checker["verify_logs"](targets, Path(directory))
        for label in ("first", "second", "scanner", "scan_status_cli"):
            self.assertIn(label, "\n".join(errors))

    def test_requires_one_success_for_each_exact_name(self):
        verify = checker["verify_results"]
        expected = ["example::a", "example::b"]
        first = "test example::a ... ok\n"
        second = "test example::b ... ok\n"
        self.assertEqual([], verify(expected, second + first))
        for extra in (
            "", "test example::b ... ignored", "test example::b ... FAILED",
            "test other::b ... ok", "test example::bb ... ok", second * 2,
        ):
            with self.subTest(extra=extra):
                errors = verify(expected, first + extra)
                self.assertIn("example::b", "\n".join(errors))


if __name__ == "__main__":
    unittest.main()
