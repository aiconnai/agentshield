"""Check BPMN references and optionally run the Rust tests for each contract."""

import argparse
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from functools import cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BPMN = "{http://www.omg.org/spec/BPMN/20100524/MODEL}"


def repository_file(base, relative):
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise ValueError("expected a relative file path")
    path = (base / relative).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("file path must stay inside the repository")
    if not path.is_file():
        raise ValueError(f"file not found: {path.relative_to(ROOT)}")
    return path


@cache
def read_source(path):
    return path.read_text(encoding="utf-8")


def has_rust_function(text, name):
    modifiers = r"(?:pub(?:\([^()\n]+\))?|async|const|unsafe|default)"
    declaration = rf"(?m)^[ \t]*(?:{modifiers}[ \t]+)*fn[ \t]+{re.escape(name)}[ \t]*[<(]"
    return bool(re.search(declaration, text))


def has_anchor(path, anchor, *, test):
    text = read_source(path)
    if path.suffix == ".rs":
        owner, _, name = anchor.rpartition("::")
        if owner:
            # Match methods in the inherent impl of the named type.
            impl_blocks = re.finditer(
                rf"(?ms)^([ \t]*)impl[ \t]+{re.escape(owner)}[ \t]*\{{(.*?)^\1\}}", text
            )
            return any(has_rust_function(block[2], name) for block in impl_blocks)
        declared = has_rust_function(text, name)
        if test or declared:
            return declared
        # Source references can point to a declaration or a call site.
        code = "\n".join(line.split("//", 1)[0] for line in text.splitlines())
        return bool(re.search(rf"\b{re.escape(name)}\b\s*(?:\(|::\s*<)", code))

    if path.suffix in {".yml", ".yaml"}:
        name = re.escape(anchor)
        step = rf"(?m)^[ \t]*-[ \t]+name:[ \t]+(?:{name}|'{name}'|\"{name}\")[ \t]*(?:#.*)?$"
        return bool(re.search(step, text) or re.search(rf"(?m)^\s*(?:async )?def {name}\s*\(", text))
    return False


def check_reference(reference, *, test):
    if not isinstance(reference, str):
        raise ValueError("expected a path#anchor reference")
    relative, separator, anchor = reference.partition("#")
    if not separator or not anchor:
        raise ValueError(f"expected a path#anchor reference: {reference!r}")
    path = repository_file(ROOT, relative)
    if not has_anchor(path, anchor, test=test):
        raise ValueError(f"anchor not found: {reference}")
    if test:
        rust_test(reference)


def rust_test(reference):
    """Return the Cargo target and exact libtest name for a supported test layout."""
    relative, name = reference.split("#", 1)
    if not re.fullmatch(r"(?:\w+/)+\w+\.rs", relative) or not name.isidentifier():
        raise ValueError(f"unsupported Rust test: {reference}")
    parts = Path(relative).with_suffix("").parts
    if parts[0] == "tests" and len(parts) == 2:
        return ("--test", parts[1]), name
    if parts[:2] == ("src", "bin"):
        if parts[2:3] != ("cli",):
            raise ValueError(f"unsupported test binary: {reference}")
        target, modules = ("--bin", "agentshield"), parts[3:]
    elif parts[0] == "src":
        target, modules = ("--lib",), parts[1:]
    else:
        raise ValueError(f"unsupported Rust test: {reference}")
    # Unit tests live in a tests module, inline or in a separate tests.rs file.
    if modules[-1:] in (("mod",), ("tests",)):
        modules = modules[:-1]
    return target, "::".join((*modules, "tests", name))


def verify_results(expected, output):
    # Cargo exits successfully even when libtest filters out or ignores every test.
    passed = Counter(re.findall(r"^test (\S+) \.\.\. ok$", output, re.MULTILINE))
    return [
        f"{name}: expected exactly one passing result, got {passed[name]}"
        for name in expected if passed[name] != 1
    ]


def run_tests(controls):
    # Run each target separately so a namesake in another binary cannot satisfy a link.
    targets = defaultdict(lambda: defaultdict(list))
    for control in controls:
        refs = list(control["tests"])
        if "published_test" in control:
            refs.append(control["published_test"]["test"])
        for ref in refs:
            target, name = rust_test(ref)
            targets[target][name].append(control["id"])

    errors = []
    for target, tests in targets.items():
        command = [
            "cargo", "test", "--locked", "--all-features", *target,
            "--", "--color", "never", "--format", "pretty", "--exact", *tests,
        ]
        print(f"Running {' '.join(target)} for {len(tests)} linked tests", flush=True)
        result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE)
        print(result.stdout, flush=True)
        if result.returncode:
            errors.append(f"{' '.join(target)}: cargo test exited {result.returncode}")
        for name, ids in tests.items():
            for error in verify_results([name], result.stdout):
                errors.append(f"{', '.join(ids)} ({' '.join(target)}): {error}")
    if not errors:
        for control in controls:
            print(f"{control['id']}: linked tests passed — {control['expected']}")
    return errors


def validate(matrix_path, *, execute=False):
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    if not isinstance(matrix, dict):
        raise ValueError("expected a matrix object")
    bpmn_path = repository_file(matrix_path.parent, matrix.get("bpmn"))
    model = ET.parse(bpmn_path).getroot()
    if model.tag != BPMN + "definitions":
        raise ValueError(f"expected BPMN definitions in {bpmn_path.relative_to(ROOT)}")
    ids = Counter(
        node.attrib["id"] for node in model.iter() if node.tag.startswith(BPMN) and "id" in node.attrib
    )
    errors = [f"duplicate BPMN ID: {node_id}" for node_id, count in ids.items() if count > 1]
    controls = matrix.get("controls")
    if not isinstance(controls, list) or not controls:
        raise ValueError("expected a nonempty controls array")

    seen = set()
    for index, control in enumerate(controls):
        control_id = control.get("id") if isinstance(control, dict) else None
        if not isinstance(control_id, str) or not control_id.strip():
            errors.append(f"controls[{index}]: expected a control with an ID")
            continue
        if control_id in seen:
            errors.append(f"duplicate control ID: {control_id}")
        seen.add(control_id)
        if not isinstance(control.get("expected"), str) or not control["expected"].strip():
            errors.append(f"{control_id}.expected: expected a nonempty contract")
        for field in ("nodes", "source", "tests"):
            values = control.get(field)
            if not isinstance(values, list) or not values:
                errors.append(f"{control_id}.{field}: expected a nonempty array")
                continue
            for value in values:
                try:
                    if field == "nodes":
                        if not isinstance(value, str) or value not in ids:
                            raise ValueError(f"BPMN ID not found: {value!r}")
                    else:
                        check_reference(value, test=field == "tests")
                except (OSError, ValueError) as error:
                    errors.append(f"{control_id}.{field}: {error}")

        if "published_test" in control:
            published = control["published_test"]
            try:
                if not isinstance(published, dict):
                    raise ValueError("expected a published test object")
                check_reference(published.get("test"), test=True)
            except (OSError, ValueError) as error:
                errors.append(f"{control_id}.published_test: {error}")

    if execute and not errors:
        errors.extend(run_tests(controls))
    return len(controls), errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("matrix", help="repository-relative path to the traceability matrix")
    parser.add_argument("--run-tests", action="store_true", help="run exact linked Rust tests")
    args = parser.parse_args()
    try:
        matrix_path = repository_file(ROOT, args.matrix)
        count, errors = validate(matrix_path, execute=args.run_tests)
    except (OSError, ValueError, ET.ParseError) as error:
        errors = [str(error)]
    if errors:
        for error in errors:
            print(f"{args.matrix}: {error}", file=sys.stderr)
        return 1
    print(f"{args.matrix}: traceability references valid across {count} controls")
    return 0


if __name__ == "__main__":
    sys.exit(main())
