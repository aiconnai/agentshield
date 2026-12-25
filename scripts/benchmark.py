"""Measure bundled sample projects and render the website and Markdown from one dataset."""

import argparse
import html
import json
import platform
import statistics
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
RAW = DOCS / "benchmark-samples.json"
WARMUPS = 3
RUNS = 20

# Keep command arguments fixed and run the exact artifact Cargo built, even
# with a custom target directory or another agentshield on PATH.
FIXTURES = {
    "safe_calculator": lambda binary: subprocess.check_output(
        ["agentshield", "scan", "tests/fixtures/mcp_servers/safe_calculator", "--format", "json"],
        executable=binary, text=True, cwd=ROOT,
    ),
    "safe_filesystem": lambda binary: subprocess.check_output(
        ["agentshield", "scan", "tests/fixtures/mcp_servers/safe_filesystem", "--format", "json"],
        executable=binary, text=True, cwd=ROOT,
    ),
    "safe_redacted_logging": lambda binary: subprocess.check_output(
        ["agentshield", "scan", "tests/fixtures/mcp_servers/safe_redacted_logging", "--format", "json"],
        executable=binary, text=True, cwd=ROOT,
    ),
}


def build_binary():
    build = subprocess.check_output(
        ["cargo", "build", "--release", "--locked", "--bin", "agentshield", "--message-format=json"],
        text=True, cwd=ROOT,
    )
    binary, = [
        Path(item["executable"]) for item in map(json.loads, build.splitlines())
        if item.get("reason") == "compiler-artifact" and item.get("executable")
        and item["target"]["name"] == "agentshield" and item["target"]["kind"] == ["bin"]
    ]
    if not binary.is_absolute() or binary.name not in ("agentshield", "agentshield.exe"):
        raise ValueError(f"unexpected AgentShield executable: {binary}")
    return binary


def measure():
    binary = build_binary()
    cpu = platform.processor() or platform.machine()
    if platform.system() == "Darwin":
        cpu = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True, cwd=ROOT).strip()
    elif Path("/proc/cpuinfo").exists():
        cpu = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                    if line.startswith("model name")), cpu)
    data = {
        "version": subprocess.check_output(
            ["agentshield", "--version"], executable=binary, text=True, cwd=ROOT,
        ).strip(),
        "compiler": subprocess.check_output(["rustc", "--version"], text=True, cwd=ROOT).strip(),
        "platform": platform.platform(),
        "cpu": cpu,
        "warmups": WARMUPS,
        "runs": RUNS,
        "samples_ms": {},
    }
    for fixture, scan in FIXTURES.items():
        samples = []
        for index in range(WARMUPS + RUNS):
            start = time.perf_counter_ns()
            result = scan(binary)
            elapsed = (time.perf_counter_ns() - start) / 1_000_000
            if json.loads(result)["verdict"]["pass"] is not True:
                raise ValueError(f"unexpected verdict for {fixture}")
            if index >= WARMUPS:
                samples.append(round(elapsed, 6))
        data["samples_ms"][fixture] = samples
    return data


def render(data):
    environment = " · ".join(data[key] for key in ("version", "compiler", "platform", "cpu"))
    method = (f"Median wall time over {data['runs']} runs per fixture after {data['warmups']} warm-ups. "
              "Each run starts a new release CLI process with default features and captures JSON output. "
              "These are timings, not accuracy scores. Results depend on the machine and project.")
    rows = []
    for fixture in FIXTURES:
        samples = data["samples_ms"][fixture]
        if len(samples) != data["runs"] or not all(0 < x for x in samples):
            raise ValueError(f"invalid measurements for {fixture}")
        rows.append((fixture, *(f"{stat(samples):.2f}" for stat in (statistics.median, min, max))))
    headers = ("Fixture", "Median (ms)", "Min (ms)", "Max (ms)")
    markdown = [
        "# CLI scan benchmarks", "", environment, "", method, "",
        "| " + " | ".join(headers) + " |", "| --- | ---: | ---: | ---: |",
        *("| " + " | ".join(row) + " |" for row in rows),
        "", "## Reproduce", "",
        "From the repository root, run `python3 scripts/benchmark.py` with Python 3.10+ and Rust.",
        "It builds the locked release binary and runs `agentshield scan tests/fixtures/mcp_servers/<fixture> --format json`.",
        "Review the [raw milliseconds](benchmark-samples.json) and both generated pages together.",
        "Run `python3 scripts/benchmark.py --check` to verify the tables without measuring again.",
        "", "For in-process microbenchmarks, run `cargo bench --locked --bench scan`.", "",
    ]
    page = (DOCS / "benchmarks.html").read_text(encoding="utf-8")
    start = page.index("    <!-- samples:start -->")
    end = page.index("    <!-- samples:end -->", start)
    table = [
        "    <!-- samples:start -->",
        f"    <p>{html.escape(environment)}</p>", f"    <p>{html.escape(method)}</p>",
        '    <div class="table-container" tabindex="0" role="region" aria-label="Benchmark results">',
        '      <table class="bench-table">',
        "        <thead><tr>" + "".join(f'<th scope="col">{h}</th>' for h in headers) + "</tr></thead>",
        "        <tbody>",
        *("          <tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows),
        "        </tbody>", "      </table>", "    </div>", "",
    ]
    return {DOCS / "benchmarks.md": "\n".join(markdown),
            DOCS / "benchmarks.html": page[:start] + "\n".join(table) + page[end:]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify committed results offline")
    args = parser.parse_args()
    data = json.loads(RAW.read_text(encoding="utf-8")) if args.check else measure()
    files = render(data)
    if not args.check:
        files[RAW] = json.dumps(data, indent=2) + "\n"
    for path, content in files.items():
        if args.check:
            if path.read_text(encoding="utf-8") != content:
                raise SystemExit(f"{path.name} differs from {RAW.name}")
        else:
            path.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    main()
