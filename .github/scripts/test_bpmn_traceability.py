"""Regression checks for the BPMN gate. No Cargo invocation required."""

import json
import runpy
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

checker = runpy.run_path(str(Path(__file__).with_name("check-bpmn-traceability.py")))
ROOT = checker["ROOT"]
MATRIX = ROOT / "docs/architecture/agentshield-v1.2.4-source-map.json"


class CargoLogTests(unittest.TestCase):
    def test_namesakes_and_doctests_stay_separate(self):
        sections = checker["cargo_sections"](
            "     Running unittests src/lib.rs (target/debug/deps/lib-1)\n"
            "test same ... ok\n"
            "     Running tests/other.rs (target/debug/deps/other-2)\n"
            "test same ... ignored\n"
            "   Doc-tests agentshield\n"
            "test same ... ok\n"
        )
        self.assertFalse(checker["verify_results"](["same"], sections[("--lib",)]))
        self.assertTrue(checker["verify_results"](["same"], sections[("--test", "other")]))

    def test_repeated_target_fails(self):
        with self.assertRaises(ValueError):
            checker["cargo_sections"]("     Running tests/a.rs (target/a)\n" * 2)


class MatrixTests(unittest.TestCase):
    def setUp(self):
        self.matrix = json.loads(MATRIX.read_text(encoding="utf-8"))
        self.control = self.matrix["controls"][0]

    def bpmn_graph(self, process_id):
        ns = "{http://www.omg.org/spec/BPMN/20100524/MODEL}"
        root = ET.parse(MATRIX.parent / self.matrix["bpmn"]).getroot()
        process = root.find(f".//*[@id='{process_id}']")
        self.assertIsNotNone(process, process_id)
        flows = process.findall(f"{ns}sequenceFlow")
        elements = {e.get("id"): e for e in process if e.get("id") and e.tag != f"{ns}sequenceFlow"}
        for node_id, element in elements.items():
            for kind, end in (("incoming", "targetRef"), ("outgoing", "sourceRef")):
                declared = sorted((c.text or "").strip() for c in element.findall(f"{ns}{kind}"))
                actual = sorted(f.get("id") or "" for f in flows if f.get(end) == node_id)
                self.assertEqual(declared, actual, f"{process_id}:{node_id}.{kind}")
        edges = [
            (f.get("sourceRef"), f.get("targetRef"), f.get("name", ""))
            for f in flows
        ]
        for source, target, _ in edges:
            self.assertIn(source, elements)
            self.assertIn(target, elements)
        nodes = {i: (e.tag.rpartition("}")[2], e.get("calledElement")) for i, e in elements.items()}
        return nodes, edges

    def test_cli_view_routes_each_command_directly_to_its_call(self):
        nodes, edges = self.bpmn_graph("P_CLI")
        calls = {
            "CLI_Consult": ("as:P_Consult", "Projeto · Consultar"),
            "CLI_Setup": ("as:P_Setup", "Projeto · Preparar"),
            "CLI_Scan": ("as:P_Scan", "Código · scan"),
            "CLI_Certify": ("as:P_Certify", "Código · certify"),
            "CLI_Verify": ("as:P_Verify", "Código · verify"),
            "CLI_Fix": ("as:P_Fix", "Código · fix"),
            "CLI_Suppress": ("as:P_Suppress", "Código · suppress"),
            "CLI_Guard": ("as:P_Guard", "Execução · guard"),
            "CLI_Wrap": ("as:P_Wrap", "Execução · wrap"),
        }
        expected_nodes = {
            "CLI_Start": ("startEvent", None),
            "CLI_Route": ("exclusiveGateway", None),
            "CLI_Join": ("exclusiveGateway", None),
            "CLI_Return": ("task", None),
            "CLI_Exit": ("endEvent", None),
        }
        expected_edges = [
            ("CLI_Start", "CLI_Route", ""),
            ("CLI_Join", "CLI_Return", ""),
            ("CLI_Return", "CLI_Exit", ""),
        ]
        for call, (process, label) in calls.items():
            expected_nodes[call] = ("callActivity", process)
            expected_edges.append(("CLI_Route", call, label))
            expected_edges.append((call, "CLI_Join", ""))
        self.assertEqual(nodes, expected_nodes)
        self.assertCountEqual(edges, expected_edges)

    def test_python_tests_outcome_precedes_build_gate(self):
        nodes, edges = self.bpmn_graph("P_Python")
        sources = {"Python_Test", "Python_TestsOK", "Python_BuildGate"}
        targets = {"Python_TestError", "Python_TestOnly", "Python_Build"}
        self.assertCountEqual(
            [(s, t, n) for s, t, n in edges if s in sources or t in targets],
            [
                ("Python_Test", "Python_TestsOK", ""),
                ("Python_TestsOK", "Python_TestError", "não"),
                ("Python_TestsOK", "Python_BuildGate", "sim"),
                ("Python_BuildGate", "Python_TestOnly", "não"),
                ("Python_BuildGate", "Python_Build", "sim"),
            ],
        )
        for gate in ("Python_TestsOK", "Python_BuildGate"):
            self.assertEqual(nodes[gate][0], "exclusiveGateway")
        for end in ("Python_TestError", "Python_TestOnly"):
            self.assertEqual(nodes[end][0], "endEvent")

    def test_batch_members_are_evaluated_before_the_http_plan(self):
        _, edges = self.bpmn_graph("Proxy_Message")
        routes = {
            "Message_Empty": [("Message_BadInput", "sim"), ("Message_Type", "não")],
            "Message_BadInput": [("Message_More", "")],
            "Message_PassThrough": [("Message_More", "")],
            "Message_Enforce": [("Message_More", "")],
            "Message_More": [("Message_Next", "sim"), ("Message_Collect", "não")],
            "Message_Next": [("Message_Type", "")],
            "Message_Collect": [("Message_Plan", "")],
        }
        for node, expected in routes.items():
            with self.subTest(node=node):
                self.assertCountEqual([(t, n) for s, t, n in edges if s == node], expected)
        self.assertEqual([s for s, t, _ in edges if t == "Message_Plan"], ["Message_Collect"])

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

    def test_rule_engine_returns_after_policy(self):
        nodes, edges = self.bpmn_graph("P_RuleEngine")
        self.assertEqual(nodes["Rules_End"], ("endEvent", None))
        self.assertEqual([e for e in edges if e[0] == "Rules_Policy"],
                         [("Rules_Policy", "Rules_End", "")])

    def test_workflows_have_independent_results(self):
        nodes, edges = self.bpmn_graph("P_CI")
        expected = []
        for workflow in ("ci", "feature_matrix", "agentshield", "action_e2e",
                         "regression", "codeql", "gitleaks", "semgrep", "pages"):
            prefix = "CI_" + workflow
            start, run, end = (prefix + suffix for suffix in ("Start", "Run", "End"))
            self.assertEqual(nodes[start], ("startEvent", None))
            self.assertEqual(nodes[end], ("endEvent", None))
            expected.extend([(start, run, ""), (run, end, "")])
        self.assertCountEqual(edges, expected)

    def test_snapshot_retains_its_controls(self):
        # An empty test list is detectable by the checker, a deleted row is not.
        ids = {control["id"] for control in self.matrix["controls"]}
        required = {
            "AS-ROOT-001", "AS-TRUST-001", "AS-RULE-001", "AS-COV-001",
            "AS-FINGERPRINT-001", "AS-BASE-001", "AS-ACTION-001", "AS-SCAN-RETURN-001",
            "AS-STATUS-001", "AS-FIX-001", "AS-SUPPRESS-001", "AS-CERT-001",
            "AS-GUARD-001", "AS-MCP-001", "AS-MCP-002", "AS-MCP-003",
            "AS-MCP-004", "AS-MCP-005",
            "AS-CONSULT-001", "AS-SETUP-001", "AS-WRAP-001",
            "AS-DISCOVER-001", "AS-VERIFY-001", "AS-COV-002",
            "AS-WALK-001", "AS-ADAPTER-001", "AS-ENTRY-001",
            "AS-PARSER-001", "AS-ANALYSIS-001", "AS-OUTPUT-001",
            "AS-METRICS-001", "AS-AUDIT-001", "AS-REDACT-001",
            "AS-EGRESS-001", "AS-EGRESS-002", "AS-SDK-001",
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
