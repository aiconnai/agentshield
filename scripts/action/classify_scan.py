#!/usr/bin/env python3
"""Testable scan outcome & SARIF/status verification helpers for `action.yml`.

Stdlib-only and fail-closed: refuses symlinked artifacts, malformed JSON,
mismatched exit codes, and SARIF/status count disagreements before exposing any
SARIF path to downstream GitHub Code Scanning uploads or PR comments.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

VALID_STATUS_OUTCOMES: dict[int, tuple[str, ...]] = {
    0: ("passed",),
    1: ("failed_policy",),
    2: ("no_adapter", "scan_error"),
}


def read_object(file: Path) -> dict[str, Any]:
    if not file.is_file() or file.is_symlink():
        raise ValueError(f"expected a new regular file at {file}")
    with file.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"expected a JSON object in {file}")
    return data


def is_count(value: Any) -> bool:
    return type(value) is int and value >= 0


def as_object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def read_status(directory: Path, exit_code: int) -> tuple[str, int]:
    status = read_object(directory / "status.json")
    count = status.get("finding_count")
    allowed = VALID_STATUS_OUTCOMES.get(exit_code, ())
    if (
        status.get("schema_version") != "scan-status-v1"
        or type(status.get("exit_code")) is not int
        or status["exit_code"] != exit_code
        or status.get("outcome") not in allowed
        or not is_count(count)
        or (exit_code == 2 and count != 0)
    ):
        raise ValueError("unexpected AgentShield scan status")
    return str(status["outcome"]), int(count)


def read_sarif(
    sarif_path: Path, exit_code: int, status_count: int | None
) -> tuple[list[dict[str, Any]], int]:
    report = read_object(sarif_path)
    runs = report.get("runs")
    if report.get("version") != "2.1.0" or not isinstance(runs, list) or not runs:
        raise ValueError("missing SARIF 2.1.0 runs")
    results: list[dict[str, Any]] = []
    effective_count = 0
    for run in runs:
        if not isinstance(run, dict) or not isinstance(run.get("results"), list):
            raise ValueError("invalid SARIF run results")
        driver = as_object(as_object(run.get("tool")).get("driver"))
        if driver.get("name") != "AgentShield":
            raise ValueError("missing AgentShield SARIF driver")
        findings = run["results"]
        if any(not as_object(as_object(finding).get("message")) for finding in findings):
            raise ValueError("invalid SARIF result")
        results.extend(findings)
        properties = as_object(run.get("properties"))
        count = properties.get("effective_findings")
        valid_count = is_count(count) and count >= len(findings)
        if status_count is not None:
            if not valid_count:
                raise ValueError("SARIF is missing a valid effective_findings count")
            if properties.get("pass") is not (exit_code == 0):
                raise ValueError("SARIF pass disagrees with the scan status and exit code")
        effective_count += count if valid_count else len(findings)
    if status_count is not None and effective_count != status_count:
        raise ValueError("SARIF effective_findings disagrees with the scan status")
    return results, effective_count


def legacy_count(stdout: Path, output_format: str) -> int:
    if output_format == "json":
        findings = read_object(stdout).get("findings")
        if not isinstance(findings, list):
            raise ValueError("missing JSON findings list")
        return len(findings)
    if output_format == "console":
        with stdout.open(encoding="utf-8") as handle:
            first_line = next((line for line in handle if line.strip()), "")
        match = re.fullmatch(r"  ([0-9]+) finding\(s\) detected:\n", first_line)
        if match:
            return int(match[1])
    return 0


def legacy_no_adapter(path: str, stdout: Path, stderr: Path) -> bool:
    if "\n" in path or "\r" in path or stdout.stat().st_size != 0:
        return False
    expected = f"Error: No suitable adapter found for directory: {path}\n"
    with stderr.open(encoding="utf-8") as handle:
        return handle.read(len(expected) + 1) == expected


def format_findings_lines(results: list[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    for result in results:
        locations = result.get("locations")
        first_location = (
            as_object(locations[0]) if isinstance(locations, list) and locations else {}
        )
        location = as_object(first_location.get("physicalLocation"))
        fields = {
            "rule": result.get("ruleId", "unknown"),
            "level": result.get("level", "unknown"),
            "file": as_object(location.get("artifactLocation")).get("uri", "unknown"),
            "line": as_object(location.get("region")).get("startLine", "unknown"),
            "message": as_object(result.get("message")).get("text", ""),
        }
        rendered = " ".join(f"{key}={json.dumps(value)}" for key, value in fields.items())
        lines.append(f"AgentShield finding: {rendered}")
    return lines


def classify_scan(
    directory: Path,
    path: str,
    output_format: str,
    strict: bool,
    has_status: bool,
    exit_code: int,
    *,
    status_reader=None,
    sarif_reader=None,
) -> tuple[str, int, str, list[dict[str, Any]], str | None]:
    """Classify a completed CLI scan fail-closed.

    Returns ``(outcome, finding_count, sarif_file, results, error_message)``.
    """
    stdout = directory / "stdout"
    stderr = directory / "stderr"
    sarif = directory / "results.sarif"
    _read_status = status_reader or (lambda: read_status(directory, exit_code))
    _read_sarif = sarif_reader or (lambda sc: read_sarif(sarif, exit_code, sc))

    outcome = "scan_error"
    finding_count = 0
    sarif_file = ""
    results: list[dict[str, Any]] = []
    error_message: str | None = None

    try:
        status_outcome: str | None = None
        count: int | None = None
        if has_status and exit_code in (0, 1, 2):
            status_outcome, count = _read_status()
        if exit_code in (0, 1):
            if output_format == "sarif":
                results, count = _read_sarif(count)
                sarif_file = str(sarif)
            finding_count = legacy_count(stdout, output_format) if count is None else count
            outcome = status_outcome or ("passed" if exit_code == 0 else "failed_policy")
        elif exit_code == 2:
            no_adapter = (
                status_outcome == "no_adapter"
                if has_status
                else legacy_no_adapter(path, stdout, stderr)
            )
            if no_adapter:
                outcome = "no_adapter_allowed" if not strict else "no_adapter_error"
    except (OSError, ValueError) as error:
        error_message = f"Could not verify AgentShield scan output: {error}"

    return outcome, finding_count, sarif_file, results, error_message
