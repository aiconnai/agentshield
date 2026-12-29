"""Check BPMN references and verify results from the Rust tests for each contract."""

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from functools import cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BPMN = "{http://www.omg.org/spec/BPMN/20100524/MODEL}"
GUIDE_START = "<!-- traceability-summary:start -->"
GUIDE_END = "<!-- traceability-summary:end -->"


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


def linked_tests(controls):
    # Run each target separately so a namesake in another binary cannot satisfy a link.
    targets = defaultdict(lambda: defaultdict(list))
    for control in controls:
        refs = list(control["tests"])
        if "published_test" in control:
            refs.append(control["published_test"]["test"])
        for ref in refs:
            target, name = rust_test(ref)
            targets[target][name].append(control["id"])

    return targets


def summary_counts(controls):
    if not isinstance(controls, list) or not controls:
        raise ValueError("expected a nonempty controls array")
    targets = linked_tests(controls)
    total_unique = sum(len(v) for v in targets.values())
    tests_set = set()
    published_map = defaultdict(set)
    for control in controls:
        for ref in control["tests"]:
            tests_set.add(rust_test(ref))
        if "published_test" in control:
            published_map[rust_test(control["published_test"]["test"])].add(control["id"])
    published_exclusive_keys = sorted(k for k in published_map if k not in tests_set)
    tests_unique = len(tests_set)
    published_exclusive = len(published_exclusive_keys)
    published_exclusive_controls = sorted(
        {cid for key in published_exclusive_keys for cid in published_map[key]}
    )
    if tests_unique + published_exclusive != total_unique:
        raise ValueError(
            f"inconsistent unique test totals: {tests_unique} + {published_exclusive} != {total_unique}"
        )
    return {
        "controls": len(controls),
        "total_unique": total_unique,
        "targets": len(targets),
        "tests_unique": tests_unique,
        "published_exclusive": published_exclusive,
        "published_exclusive_controls": published_exclusive_controls,
    }


def render_guide_summary(matrix_name, controls):
    counts = summary_counts(controls)
    header = (
        f"**Contagem vigente da matriz (checkout atual):** a [matriz de rastreabilidade]({matrix_name}) "
        f"cobre **{counts['controls']} controles (`AS-*`)** ligados a "
        f"**{counts['total_unique']} testes Rust únicos** distribuídos em "
        f"**{counts['targets']} alvos Cargo** "
    )
    pub_count = counts["published_exclusive"]
    if pub_count > 0:
        label = "`published_test` exclusivo" if pub_count == 1 else "`published_test` exclusivos"
        controls_list = ", ".join(f"`{cid}`" for cid in counts["published_exclusive_controls"])
        body = (
            f"{header}({counts['tests_unique']} referências únicas em `tests` + "
            f"{pub_count} {label} em {controls_list})."
        )
    else:
        body = f"{header}({counts['tests_unique']} referências únicas em `tests`)."
    return f"{GUIDE_START}\n{body}\n{GUIDE_END}"


def project_guide(guide_text, block):
    if guide_text.count(GUIDE_START) != 1 or guide_text.count(GUIDE_END) != 1:
        raise ValueError(
            f"guide must contain exactly one {GUIDE_START!r} and one {GUIDE_END!r} marker"
        )
    start_idx = guide_text.index(GUIDE_START)
    end_idx = guide_text.index(GUIDE_END)
    if start_idx > end_idx:
        raise ValueError("guide traceability summary markers are reversed")
    end_exclusive = end_idx + len(GUIDE_END)
    return guide_text[:start_idx] + block + guide_text[end_exclusive:]


def check_guide(matrix_path, guide_path, *, update=False):
    if matrix_path.resolve().parent != guide_path.resolve().parent:
        raise ValueError("guide and matrix must share a directory")
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    if not isinstance(matrix, dict):
        raise ValueError("expected a matrix object")
    block = render_guide_summary(matrix_path.name, matrix.get("controls"))
    current = guide_path.read_text(encoding="utf-8")
    projected = project_guide(current, block)
    if projected == current:
        return []
    if update:
        guide_path.write_text(projected, encoding="utf-8")
        return []
    rel_guide = guide_path.relative_to(ROOT) if guide_path.is_relative_to(ROOT) else guide_path
    rel_matrix = matrix_path.relative_to(ROOT) if matrix_path.is_relative_to(ROOT) else matrix_path
    return [
        f"{rel_guide}: traceability summary is out of date; expected:\n{block}\n"
        f"Run: python3 .github/scripts/check-bpmn-traceability.py {rel_matrix} --update-guide {rel_guide}"
    ]


def cargo_sections(output):
    """Keep libtest output isolated by target, including identically named tests."""
    sections = {}
    current = None
    for line in output.splitlines():
        if line.startswith("     Running ") or line.lstrip().startswith("Doc-tests "):
            current = None
            header = re.fullmatch(r"     Running (?:unittests )?(\S+) \(.+\)", line)
            if not header:
                continue
            path = header[1]
            if path == "src/lib.rs":
                target = ("--lib",)
            elif path == "src/bin/cli.rs":
                target = ("--bin", "agentshield")
            elif re.fullmatch(r"tests/\w+\.rs", path):
                target = ("--test", Path(path).stem)
            else:
                continue
            if target in sections:
                raise ValueError(f"duplicate Cargo target: {path}")
            current = sections[target] = []
        elif current is not None:
            current.append(line)
    return {target: "\n".join(lines) for target, lines in sections.items()}


def verify_logs(targets, directory):
    errors = []
    sections = cargo_sections(directory.read_text(encoding="utf-8")) if directory.is_file() else None
    for target, tests in targets.items():
        if sections is None:
            output = (directory / ("_".join(target) + ".log")).read_text(encoding="utf-8")
        else:
            output = sections.get(target, "")
        for name, ids in tests.items():
            for error in verify_results([name], output):
                errors.append(f"{', '.join(ids)} ({' '.join(target)}): {error}")
    return errors


def validate(matrix_path, *, plan=False, results=None):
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

    if not errors and (plan or results is not None):
        targets = linked_tests(controls)
        if plan:
            # rust_test restricts fields to identifiers and fixed Cargo selectors.
            for target, tests in targets.items():
                print("_".join(target) + ".log", *target, "--", *tests, sep="\t")
        else:
            errors.extend(verify_logs(targets, results))
            if not errors:
                print(f"{sum(map(len, targets.values()))} linked tests passed across {len(targets)} Cargo targets")
                for control in controls:
                    print(f"{control['id']}: linked tests passed — {control['expected']}")
    return len(controls), errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("matrix", help="repository-relative path to the traceability matrix")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true", help="emit the linked test plan as TSV")
    mode.add_argument("--results", type=Path, help="verify a full Cargo log or a directory of per-target libtest logs")
    guide_mode = parser.add_mutually_exclusive_group()
    guide_mode.add_argument("--check-guide", help="verify the generated traceability summary block in a Markdown guide")
    guide_mode.add_argument("--update-guide", help="rewrite the generated traceability summary block in a Markdown guide")
    args = parser.parse_args()
    if args.update_guide is not None and (args.plan or args.results is not None):
        parser.error("--update-guide cannot be combined with --plan or --results")
    guide_arg = args.check_guide if args.check_guide is not None else args.update_guide
    try:
        matrix_path = repository_file(ROOT, args.matrix)
        count, errors = validate(matrix_path, plan=args.plan, results=args.results)
        if not errors and guide_arg is not None:
            guide_path = repository_file(ROOT, guide_arg)
            errors.extend(check_guide(matrix_path, guide_path, update=args.update_guide is not None))
    except (OSError, ValueError, ET.ParseError) as error:
        errors = [str(error)]
    if errors:
        for error in errors:
            print(f"{args.matrix}: {error}", file=sys.stderr)
        return 1
    if not args.plan:
        suffix = ""
        if args.update_guide is not None:
            suffix = f" (guide updated: {args.update_guide})"
        elif args.check_guide is not None:
            suffix = f" (guide summary matches: {args.check_guide})"
        print(f"{args.matrix}: traceability references valid across {count} controls{suffix}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
