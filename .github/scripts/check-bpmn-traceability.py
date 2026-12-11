"""Check matrix references against the BPMN and source files in this checkout."""

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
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


def validate(matrix_path):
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

    for index, control in enumerate(controls):
        if not isinstance(control, dict) or not isinstance(control.get("id"), str):
            errors.append(f"controls[{index}]: expected a control with an ID")
            continue
        control_id = control["id"]
        for field in ("nodes", "source", "tests"):
            values = control.get(field)
            if not isinstance(values, list):
                errors.append(f"{control_id}.{field}: expected an array")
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

    return len(controls), errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("matrix", help="repository-relative path to the traceability matrix")
    args = parser.parse_args()
    try:
        count, errors = validate(repository_file(ROOT, args.matrix))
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
