"""Check documented paths and counts against the source tree (stdlib only)."""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ("README.md", "CLAUDE.md", "docs/ARCHITECTURE.md", "vscode/README.md")

# Inline-code paths are resolved from the repository root when they start here.
PATH_PREFIXES = (
    ".github/",
    "benches/",
    "docs/",
    "examples/",
    "fuzz/",
    "python/",
    "scripts/",
    "src/",
    "tests/",
    "vscode/",
)

# (pattern, kind): every captured number must equal the count taken from code.
# Version history rows are skipped because they describe past releases.
COUNT_CLAIMS = (
    (r"\b(\d+)\s+built-in\s+(?:contextual\s+)?(?:rules|detectors)\b", "rules"),
    (r"\*\*(\d+)\s+detectors\*\*", "rules"),
    (r"\b(\d+)\s+(?:adapter\s+|framework/client\s+)?families\b", "adapters"),
    (r"Existing adapters \((\d+)\)", "adapters"),
    (r"\ball\s+(\d+)\s+adapters\b", "adapters"),
    (r"\b(\d+)\s+frameworks\b", "adapters"),
)

# Each document must state these counts at least once, so rewording a claim
# cannot silently disable its check.
REQUIRED_CLAIMS = {
    "README.md": ("rules", "adapters"),
    "CLAUDE.md": ("rules", "adapters"),
    "docs/ARCHITECTURE.md": ("rules", "adapters"),
    "vscode/README.md": ("rules", "adapters"),
}


def read(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


def builtin_rules():
    """Return {rule id: (name, severity)} from the built-in detector metadata."""
    rules = {}
    pattern = re.compile(
        r"RuleMetadata\s*\{\s*id:\s*(?P<id>[^,]+?)\.into\(\),\s*"
        r'name:\s*"(?P<name>[^"]+)"\.into\(\),.*?'
        r"default_severity:\s*Severity::(?P<severity>\w+)",
        re.DOTALL,
    )
    for path in sorted((ROOT / "src/rules/builtin").rglob("*.rs")):
        text = path.read_text(encoding="utf-8")
        for match in pattern.finditer(text):
            rule_id = match["id"].strip()
            if not rule_id.startswith('"'):
                constant = re.search(
                    rf'const\s+{re.escape(rule_id)}\s*:[^=]+=\s*"([^"]+)"', text
                )
                if constant is None:
                    raise ValueError(f"{path.name}: cannot resolve rule id {rule_id}")
                rule_id = constant[1]
            rule_id = rule_id.strip('"')
            if rule_id in rules:
                raise ValueError(f"duplicate rule id in source: {rule_id}")
            rules[rule_id] = (match["name"], match["severity"])
    return rules


def registered_rule_count():
    text = read("src/rules/builtin/mod.rs")
    return len(re.findall(r"Box::new\(\s*\w+::\w+", text))


def adapter_count():
    text = read("src/adapter/mod.rs")
    body = re.search(r"enum AdapterSpec\s*\{(.*?)\}", text, re.DOTALL)
    if body is None:
        raise ValueError("src/adapter/mod.rs: enum AdapterSpec not found")
    return len(re.findall(r"^\s*\w+,", body[1], re.MULTILINE))


def exists_in_repo(base, relative):
    pattern = relative.rstrip("/")
    # Globs and `your_*` placeholders in how-to steps are not literal paths.
    if "*" in pattern or "{" in pattern or "your_" in pattern:
        return True
    path = (base / pattern).resolve()
    return path.is_relative_to(ROOT) and path.exists()


def linked_paths(document, text):
    """Yield (base directory, path) for links and inline-code repository paths."""
    prose = re.sub(r"(?ms)^```.*?^```", "", text)
    for target in re.findall(r"\]\(([^)\s]+)\)", prose):
        target = target.split("#", 1)[0]
        if target and not re.match(r"[a-z][a-z0-9+.-]*:", target):
            yield (ROOT / document).parent, target
    for code in re.findall(r"`([^`\n]+)`", prose):
        code = code.split(":", 1)[0]
        if code.startswith(PATH_PREFIXES) and not re.search(r"[\s<>$()]", code):
            yield ROOT, code


def tree_paths(text):
    """Yield paths from the box-drawing tree rooted at `agentshield/`."""
    for block in re.findall(r"(?ms)^```[^\n]*\n(.*?)^```", text):
        lines = block.splitlines()
        if not lines or lines[0].strip() != "agentshield/":
            continue
        parents = []
        for line in lines[1:]:
            entry = re.match(r"^((?:[│ ]   )*)[├└]── ([^\s#]+)", line)
            if entry is None:
                continue
            depth = len(entry[1]) // 4
            if depth > len(parents):
                yield f"<bad indentation: {entry[2]}>"
                continue
            del parents[depth:]
            parents.append(entry[2].rstrip("/"))
            yield "/".join(parents)


def check_table(document, text, rules, errors):
    """Check `| SHIELD-NNN | name | severity |` rows, when a document has them."""
    rows = re.findall(
        r"^\|\s*(SHIELD-\d{3})\s*\|\s*([^|]+?)\s*\|\s*(\w+)\s*\|", text, re.MULTILINE
    )
    if not rows:
        if document == "vscode/README.md":
            errors.append(f"{document}: missing rule table")
        return
    listed = [row[0] for row in rows]
    if sorted(listed) != sorted(rules):
        missing = sorted(set(rules) - set(listed))
        errors.append(f"{document}: rule table differs from code, missing {missing}")
    for rule_id, name, severity in rows:
        if rule_id in rules and (name, severity) != rules[rule_id]:
            expected = " / ".join(rules[rule_id])
            errors.append(f"{document}: {rule_id} should be {expected}")


def main():
    errors = []
    rules = builtin_rules()
    counts = {"rules": len(rules), "adapters": adapter_count()}
    if registered_rule_count() != counts["rules"]:
        errors.append(
            f"source: {registered_rule_count()} registered detectors, "
            f"{counts['rules']} rule metadata entries"
        )

    for document in DOCS:
        text = read(document)
        for base, path in linked_paths(document, text):
            if not exists_in_repo(base, path):
                errors.append(f"{document}: path not found: {path}")
        for path in tree_paths(text):
            if not exists_in_repo(ROOT, path):
                errors.append(f"{document}: tree path not found: {path}")

        claimed = set()
        current = "\n".join(
            line
            for line in text.splitlines()
            if not re.match(r"\|\s*\d+\.\d+\.\d+\s*\|", line)
        )
        for pattern, kind in COUNT_CLAIMS:
            for match in re.finditer(pattern, current, re.IGNORECASE):
                claimed.add(kind)
                if int(match[1]) != counts[kind]:
                    errors.append(
                        f"{document}: '{match[0]}' but code has {counts[kind]} {kind}"
                    )
        for kind in REQUIRED_CLAIMS[document]:
            if kind not in claimed:
                errors.append(f"{document}: no {kind} count found")

        check_table(document, text, rules, errors)

    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print(
        f"Documentation matches code: {counts['rules']} rules, "
        f"{counts['adapters']} adapter families."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
