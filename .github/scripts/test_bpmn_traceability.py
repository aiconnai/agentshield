"""Regression checks for the BPMN gate. No Cargo invocation required."""

import contextlib
import io
import json
import runpy
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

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


class GuideProjectionTests(unittest.TestCase):
    GUIDE = ROOT / "docs/architecture/agentshield-v1.2.4-bpmn-guide.md"

    def setUp(self):
        self.matrix = json.loads(MATRIX.read_text(encoding="utf-8"))

    def test_live_guide_matches_matrix_and_separates_bpmn_revision(self):
        counts = checker["summary_counts"](self.matrix["controls"])
        self.assertEqual(counts["controls"], len(self.matrix["controls"]))
        self.assertEqual(counts["total_unique"], counts["tests_unique"] + counts["published_exclusive"])
        targets = checker["linked_tests"](self.matrix["controls"])
        self.assertEqual(counts["targets"], len(targets))
        self.assertEqual(counts["total_unique"], sum(len(v) for v in targets.values()))
        self.assertEqual(checker["check_guide"](MATRIX, self.GUIDE), [])
        guide_text = self.GUIDE.read_text(encoding="utf-8")
        start = guide_text.index(checker["GUIDE_START"])
        end = guide_text.index(checker["GUIDE_END"]) + len(checker["GUIDE_END"])
        block = guide_text[start:end]
        self.assertNotIn("fd7612b", block)
        self.assertIn("fd7612b", guide_text[:start])

    def test_deduplication_and_overlapping_published_test(self):
        controls = [
            {
                "id": "C-1",
                "tests": ["tests/a.rs#shared", "tests/a.rs#only_one"],
                "published_test": {"test": "tests/a.rs#shared"},
            },
            {
                "id": "C-2",
                "tests": ["tests/a.rs#shared"],
                "published_test": {"test": "tests/b.rs#pub_only"},
            },
        ]
        counts = checker["summary_counts"](controls)
        self.assertEqual(counts["controls"], 2)
        self.assertEqual(counts["total_unique"], 3)
        self.assertEqual(counts["targets"], 2)
        self.assertEqual(counts["tests_unique"], 2)
        self.assertEqual(counts["published_exclusive"], 1)
        self.assertEqual(counts["published_exclusive_controls"], ["C-2"])
        rendered = checker["render_guide_summary"]("map.json", controls)
        self.assertIn("**2 controles (`AS-*`)**", rendered)
        self.assertIn("**3 testes Rust únicos**", rendered)
        self.assertIn("2 referências únicas em `tests` + 1 `published_test` exclusivo em `C-2`", rendered)

    def test_idempotency_and_preserves_manual_prose(self):
        prefix = "Antes do bloco\n\n"
        suffix = "\n\nDepois do bloco\n"
        initial = prefix + checker["GUIDE_START"] + "\nold\n" + checker["GUIDE_END"] + suffix
        block = checker["render_guide_summary"](MATRIX.name, self.matrix["controls"])
        once = checker["project_guide"](initial, block)
        twice = checker["project_guide"](once, block)
        self.assertEqual(once, twice)
        self.assertEqual(once, prefix + block + suffix)

    def test_mutation_tampered_count_fails_check_guide(self):
        total = checker["summary_counts"](self.matrix["controls"])["total_unique"]
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            matrix_path = Path(directory) / MATRIX.name
            matrix_path.write_text(MATRIX.read_text(encoding="utf-8"), encoding="utf-8")
            guide = Path(directory) / self.GUIDE.name
            tampered = self.GUIDE.read_text(encoding="utf-8").replace(
                f"**{total} testes Rust únicos**", f"**{total - 1} testes Rust únicos**"
            )
            guide.write_text(tampered, encoding="utf-8")
            errors = checker["check_guide"](matrix_path, guide)
            self.assertEqual(len(errors), 1)
            self.assertIn(f"{total} testes Rust únicos", errors[0])

    def test_mutation_added_or_removed_test_fails_check_guide(self):
        unique = "src/doctor.rs#reports_missing_config_and_enabled_features"
        total = checker["summary_counts"](self.matrix["controls"])["total_unique"]
        cases = (
            ("unchanged", lambda tests: None, 0),
            ("added", lambda tests: tests.append("tests/scan_status_cli.rs#extra_unique_test"), 1),
            ("removed", lambda tests: tests.remove(unique), -1),
        )
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            matrix_path = Path(directory) / MATRIX.name
            guide_path = Path(directory) / self.GUIDE.name
            guide_path.write_text(self.GUIDE.read_text(encoding="utf-8"), encoding="utf-8")
            for label, mutate, delta in cases:
                with self.subTest(label=label):
                    payload = json.loads(json.dumps(self.matrix))
                    mutate(payload["controls"][0]["tests"])
                    matrix_path.write_text(json.dumps(payload), encoding="utf-8")
                    errors = checker["check_guide"](matrix_path, guide_path)
                    self.assertEqual(len(errors), 1 if delta else 0)
                    if delta:
                        self.assertIn(f"**{total + delta} testes Rust únicos**", errors[0])

    def test_check_guide_rejects_mismatched_directories(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            guide = Path(directory) / self.GUIDE.name
            guide.write_text(self.GUIDE.read_text(encoding="utf-8"), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "share a directory"):
                checker["check_guide"](MATRIX, guide)

    def test_check_guide_update_rewrites_and_converges(self):
        total = checker["summary_counts"](self.matrix["controls"])["total_unique"]
        original = self.GUIDE.read_text(encoding="utf-8")
        start = original.index(checker["GUIDE_START"])
        end = original.index(checker["GUIDE_END"]) + len(checker["GUIDE_END"])
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            matrix_path = Path(directory) / MATRIX.name
            matrix_path.write_text(MATRIX.read_text(encoding="utf-8"), encoding="utf-8")
            guide = Path(directory) / self.GUIDE.name
            tampered = original.replace(
                f"**{total} testes Rust únicos**", f"**{total - 1} testes Rust únicos**"
            )
            guide.write_text(tampered, encoding="utf-8")
            self.assertEqual(checker["check_guide"](matrix_path, guide, update=True), [])
            updated = guide.read_text(encoding="utf-8")
            self.assertEqual(updated[:start], original[:start])
            self.assertEqual(updated[updated.index(checker["GUIDE_END"]) + len(checker["GUIDE_END"]):], original[end:])
            self.assertEqual(checker["check_guide"](matrix_path, guide), [])

    def test_empty_controls_and_invalid_markers_fail_closed(self):
        with self.assertRaises(ValueError):
            checker["summary_counts"]([])
        block = checker["render_guide_summary"](MATRIX.name, self.matrix["controls"])
        start = checker["GUIDE_START"]
        end = checker["GUIDE_END"]
        for bad_guide in (
            "no markers here",
            f"{start}\nmissing end",
            f"missing start\n{end}",
            f"{end}\nreversed\n{start}",
            f"{start}\na\n{end}\n{start}\nb\n{end}",
        ):
            with self.subTest(bad_guide=bad_guide):
                with self.assertRaises(ValueError):
                    checker["project_guide"](bad_guide, block)

    def test_main_exit_codes_for_guide_flags(self):
        def run_main(*argv):
            stdout, stderr = io.StringIO(), io.StringIO()
            with mock.patch.object(sys, "argv", ["check-bpmn-traceability.py", *argv]):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = checker["main"]()
            return code, stdout.getvalue(), stderr.getvalue()

        matrix_rel = str(MATRIX.relative_to(ROOT))
        guide_rel = str(self.GUIDE.relative_to(ROOT))
        code, out, err = run_main(matrix_rel, "--check-guide", guide_rel)
        self.assertEqual(code, 0, err)
        self.assertIn("guide summary matches:", out)

        code, _, err = run_main(matrix_rel, "--check-guide", "")
        self.assertEqual(code, 1)
        self.assertIn("relative file path", err)

        with self.assertRaises(SystemExit) as raised:
            run_main(matrix_rel, "--update-guide", guide_rel, "--plan")
        self.assertEqual(raised.exception.code, 2)

        total = checker["summary_counts"](self.matrix["controls"])["total_unique"]
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            temp_dir = Path(directory)
            matrix_copy = temp_dir / MATRIX.name
            payload = json.loads(json.dumps(self.matrix))
            payload["bpmn"] = str(Path("..") / MATRIX.parent.relative_to(ROOT) / self.matrix["bpmn"])
            matrix_copy.write_text(json.dumps(payload), encoding="utf-8")
            guide_copy = temp_dir / self.GUIDE.name
            tampered = self.GUIDE.read_text(encoding="utf-8").replace(
                f"**{total} testes Rust únicos**", f"**{total - 1} testes Rust únicos**"
            )
            guide_copy.write_text(tampered, encoding="utf-8")
            m_rel = str(matrix_copy.relative_to(ROOT))
            g_rel = str(guide_copy.relative_to(ROOT))

            code, _, err = run_main(m_rel, "--check-guide", g_rel)
            self.assertEqual(code, 1)
            self.assertIn("out of date", err)

            code, out, err = run_main(m_rel, "--update-guide", g_rel)
            self.assertEqual(code, 0, err)
            self.assertIn("guide updated:", out)

            code, out, err = run_main(m_rel, "--check-guide", g_rel)
            self.assertEqual(code, 0, err)
            self.assertIn("guide summary matches:", out)


if __name__ == "__main__":
    unittest.main()
