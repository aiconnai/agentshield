"""AgentShield: Sub-50ms security firewall for MCP and tool-enabled AI agents.

Scanning requires a CLI with --status-file support (available in v1.2.4).
"""

from __future__ import annotations

import functools
import inspect
import itertools
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import unquote

__version__ = "1.3.2"


class AgentShieldError(Exception):
    """Base exception for AgentShield errors."""


class AgentShieldExecutionError(AgentShieldError):
    """Raised when the AgentShield binary fails to execute."""


class NoAdapterError(AgentShieldExecutionError):
    """Raised when AgentShield finds no supported agent framework at the scan target."""


class SecurityBlockError(AgentShieldError):
    """Raised at runtime when an agent action is blocked by security policy."""


@dataclass
class Location:
    file: str
    line: int
    column: int = 1
    end_line: Optional[int] = None
    end_column: Optional[int] = None

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> Optional[Location]:
        if not data:
            return None
        return cls(
            file=data.get("file", ""),
            line=data.get("line", 1),
            column=data.get("column", 1),
            end_line=data.get("end_line"),
            end_column=data.get("end_column"),
        )


@dataclass
class Evidence:
    description: str
    location: Optional[Location] = None
    snippet: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Evidence:
        return cls(
            description=data.get("description", ""),
            location=Location.from_dict(data.get("location")),
            snippet=data.get("snippet"),
        )


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    confidence: str
    attack_category: str
    message: str
    location: Optional[Location] = None
    evidence: List[Evidence] = field(default_factory=list)
    remediation: Optional[str] = None
    cwe_id: Optional[str] = None
    owasp_mcp: Optional[str] = None
    fingerprint: Optional[str] = None
    autofixable: Optional[bool] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Finding:
        return cls(
            rule_id=data.get("rule_id", ""),
            rule_name=data.get("rule_name", ""),
            severity=data.get("severity", ""),
            confidence=data.get("confidence", ""),
            attack_category=data.get("attack_category", ""),
            message=data.get("message", ""),
            location=Location.from_dict(data.get("location")),
            evidence=[Evidence.from_dict(e) for e in data.get("evidence", [])],
            remediation=data.get("remediation"),
            cwe_id=data.get("cwe_id"),
            owasp_mcp=data.get("owasp_mcp"),
            fingerprint=data.get("fingerprint"),
            autofixable=data.get("autofixable"),
        )


@dataclass
class ScanSummary:
    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ScanSummary:
        return cls(
            total=data.get("total", 0),
            critical=data.get("critical", 0),
            high=data.get("high", 0),
            medium=data.get("medium", 0),
            low=data.get("low", 0),
            info=data.get("info", 0),
        )


@dataclass
class PolicyVerdict:
    passed: bool
    total_findings: int
    effective_findings: int
    highest_severity: Optional[str] = None
    fail_threshold: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> PolicyVerdict:
        return cls(
            passed=bool(data.get("pass", False)),
            total_findings=data.get("total_findings", 0),
            effective_findings=data.get("effective_findings", 0),
            highest_severity=data.get("highest_severity"),
            fail_threshold=data.get("fail_threshold"),
        )


@dataclass
class ScanReport:
    schema_version: str
    tool_version: str
    target: str
    scan_root: str
    summary: ScanSummary
    verdict: PolicyVerdict
    findings: List[Finding] = field(default_factory=list)
    raw_json: Dict[str, Any] = field(default_factory=dict)
    coverage: Optional[Dict[str, Any]] = None

    @property
    def passed(self) -> bool:
        return self.verdict.passed

    def has_critical(self) -> bool:
        return self.summary.critical > 0

    def has_high(self) -> bool:
        return self.summary.high > 0

    def summary_str(self) -> str:
        return (
            f"Findings: {self.summary.total} (Critical: {self.summary.critical}, "
            f"High: {self.summary.high}, Medium: {self.summary.medium}, Low: {self.summary.low}) "
            f"- Verdict: {'PASSED' if self.passed else 'FAILED'}"
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ScanReport:
        findings = [Finding.from_dict(f) for f in data.get("findings", [])]
        raw_summary = data.get("summary")
        if raw_summary:
            summary = ScanSummary.from_dict(raw_summary)
        else:
            summary = ScanSummary(
                total=len(findings),
                critical=sum(1 for f in findings if f.severity.lower() == "critical"),
                high=sum(1 for f in findings if f.severity.lower() == "high"),
                medium=sum(1 for f in findings if f.severity.lower() == "medium"),
                low=sum(1 for f in findings if f.severity.lower() == "low"),
                info=sum(1 for f in findings if f.severity.lower() == "info"),
            )
        return cls(
            schema_version=data.get("schema_version", "1.0.0"),
            tool_version=data.get("tool_version", __version__),
            target=data.get("target", ""),
            scan_root=data.get("scan_root", ""),
            summary=summary,
            verdict=PolicyVerdict.from_dict(data.get("verdict", {})),
            findings=findings,
            raw_json=data,
            coverage=data.get("coverage"),
        )


@functools.lru_cache(maxsize=8)
def _find_agentshield_bin_cached(
    env_bin: Optional[str], path_env: str, sys_prefix: str
) -> str:
    # 1. Check explicit environment override
    if env_bin and os.path.isfile(env_bin) and os.access(env_bin, os.X_OK):
        return env_bin

    # 2. Check virtual environment script directory
    venv_bin_name = "agentshield.exe" if sys.platform == "win32" else "agentshield"
    prefix_bin = Path(sys_prefix) / ("Scripts" if sys.platform == "win32" else "bin") / venv_bin_name
    if prefix_bin.is_file() and os.access(str(prefix_bin), os.X_OK):
        return str(prefix_bin)

    # 3. Check local development target directories (when inside an AgentShield checkout)
    current_dir = Path(__file__).resolve().parent
    repo_root = current_dir.parent.parent
    if (repo_root / "Cargo.toml").is_file():
        for candidate in [
            repo_root / "target" / "release" / venv_bin_name,
            repo_root / "target" / "debug" / venv_bin_name,
        ]:
            if candidate.is_file() and os.access(str(candidate), os.X_OK):
                return str(candidate)

    # 4. Check PATH
    which_bin = shutil.which("agentshield", path=path_env or None)
    if which_bin:
        return which_bin

    raise FileNotFoundError(
        "AgentShield binary not found on PATH or in virtual environment. "
        "Install it with: curl -fsSL https://aiconnai.github.io/agentshield/install.sh | sh, or cargo install agent-shield --features full"
    )


def find_agentshield_bin() -> str:
    """Find the path to the agentshield executable binary (cached per environment)."""
    return _find_agentshield_bin_cached(
        os.environ.get("AGENTSHIELD_BIN"),
        os.environ.get("PATH", ""),
        sys.prefix,
    )


def clear_binary_cache() -> None:
    """Clear the cached binary lookup (useful in tests)."""
    _find_agentshield_bin_cached.cache_clear()


_VALID_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
_VALID_CONFIDENCES = frozenset({"low", "medium", "high"})
_VALID_STATUS_OUTCOMES = {
    0: frozenset({"passed"}),
    1: frozenset({"failed_policy"}),
    2: frozenset({"no_adapter", "scan_error"}),
}


def _is_non_negative_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _validate_scan_status(status: Any, exit_code: int) -> Tuple[str, int]:
    """Fail-closed validation of `scan-status-v1` against CLI exit code."""
    if not isinstance(status, dict):
        raise AgentShieldExecutionError("Invalid scan-status-v1 artifact: expected JSON object")
    if status.get("schema_version") != "scan-status-v1":
        raise AgentShieldExecutionError(
            f"Unsupported scan status schema_version: {status.get('schema_version')!r}"
        )
    status_code = status.get("exit_code")
    if type(status_code) is not int or status_code != exit_code:
        raise AgentShieldExecutionError(
            f"Scan status exit_code {status_code!r} disagrees with process exit code {exit_code}"
        )
    outcome = status.get("outcome")
    allowed = _VALID_STATUS_OUTCOMES.get(exit_code, frozenset())
    if outcome not in allowed:
        raise AgentShieldExecutionError(
            f"Scan status outcome {outcome!r} is inconsistent with exit code {exit_code}"
        )
    finding_count = status.get("finding_count")
    if not _is_non_negative_int(finding_count) or (exit_code == 2 and finding_count != 0):
        raise AgentShieldExecutionError(
            f"Invalid scan status finding_count {finding_count!r} for exit code {exit_code}"
        )
    return str(outcome), int(finding_count)


def _validate_scan_report_payload(
    data: Any,
    exit_code: int,
    status_finding_count: Optional[int] = None,
) -> Dict[str, Any]:
    """Fail-closed validation of `ScanReport` JSON output and exit-code parity."""
    if not isinstance(data, dict):
        raise AgentShieldExecutionError("Invalid AgentShield JSON report: expected JSON object")
    if not isinstance(data.get("schema_version"), str) or not data["schema_version"]:
        raise AgentShieldExecutionError("Invalid AgentShield JSON report: missing schema_version")
    verdict = data.get("verdict")
    if not isinstance(verdict, dict):
        raise AgentShieldExecutionError("Invalid AgentShield JSON report: missing verdict object")
    verdict_pass = verdict.get("pass")
    if type(verdict_pass) is not bool:
        raise AgentShieldExecutionError(
            "Invalid AgentShield JSON report: verdict.pass must be a boolean"
        )
    expected_pass = exit_code == 0
    if verdict_pass is not expected_pass:
        raise AgentShieldExecutionError(
            f"Inconsistent AgentShield scan output: verdict.pass={verdict_pass} disagrees with exit code {exit_code}"
        )
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise AgentShieldExecutionError("Invalid AgentShield JSON report: findings must be a list")
    for idx, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise AgentShieldExecutionError(
                f"Invalid AgentShield JSON report: findings[{idx}] must be an object"
            )
        if not isinstance(finding.get("rule_id"), str) or not finding["rule_id"]:
            raise AgentShieldExecutionError(
                f"Invalid AgentShield JSON report: findings[{idx}].rule_id must be a non-empty string"
            )
        sev = finding.get("severity")
        if not isinstance(sev, str) or sev.lower() not in _VALID_SEVERITIES:
            raise AgentShieldExecutionError(
                f"Invalid AgentShield JSON report: findings[{idx}].severity {sev!r} is invalid"
            )
        conf = finding.get("confidence")
        if not isinstance(conf, str) or conf.lower() not in _VALID_CONFIDENCES:
            raise AgentShieldExecutionError(
                f"Invalid AgentShield JSON report: findings[{idx}].confidence {conf!r} is invalid"
            )
        if not isinstance(finding.get("message"), str):
            raise AgentShieldExecutionError(
                f"Invalid AgentShield JSON report: findings[{idx}].message must be a string"
            )

    effective_findings = verdict.get("effective_findings")
    if not _is_non_negative_int(effective_findings):
        raise AgentShieldExecutionError(
            "Invalid AgentShield JSON report: verdict.effective_findings must be a non-negative integer"
        )
    if effective_findings != len(findings):
        raise AgentShieldExecutionError(
            f"Inconsistent AgentShield JSON report: verdict.effective_findings={effective_findings} != len(findings)={len(findings)}"
        )
    summary = data.get("summary")
    if summary is not None:
        if not isinstance(summary, dict) or not _is_non_negative_int(summary.get("total")):
            raise AgentShieldExecutionError(
                "Invalid AgentShield JSON report: summary.total must be a non-negative integer"
            )
        if summary["total"] != len(findings):
            raise AgentShieldExecutionError(
                f"Inconsistent AgentShield JSON report: summary.total={summary['total']} != len(findings)={len(findings)}"
            )
    if status_finding_count is not None and status_finding_count != effective_findings:
        raise AgentShieldExecutionError(
            f"Inconsistent scan status: finding_count={status_finding_count} != report effective_findings={effective_findings}"
        )
    return data


def scan(
    path: str | Path = ".",
    fail_on: Optional[str] = None,
    ignore_tests: bool = True,
    rules_dir: Optional[str | Path] = None,
    extra_args: Optional[List[str]] = None,
) -> ScanReport:
    """Run an offline AgentShield security scan on the specified target path.

    Args:
        path: Path to directory or file to scan (default: current directory).
        fail_on: Severity threshold to fail the scan ('critical', 'high', 'medium', 'low').
        ignore_tests: Skip test directories and test files.
        rules_dir: Optional directory with declarative custom rules (*.yaml).
        extra_args: Additional command line arguments to pass to agentshield.

    Returns:
        ScanReport: Parsed scan report with findings and policy verdict.

    Raises:
        NoAdapterError: When no supported agent framework is detected at ``path``.
        AgentShieldExecutionError: When the CLI exits with another error or invalid JSON.
    """
    bin_path = find_agentshield_bin()
    caller_args = list(extra_args) if extra_args else []
    caller_set_status = any(
        arg == "--status-file" or arg.startswith("--status-file=") for arg in caller_args
    )

    with tempfile.TemporaryDirectory(prefix="agentshield-py-") as tmpdir:
        status_path = Path(tmpdir) / "status.json"
        cmd = [bin_path, "scan", str(path), "--format", "json"]

        if fail_on:
            cmd.extend(["--fail-on", fail_on.lower()])
        if ignore_tests:
            cmd.append("--ignore-tests")
        if rules_dir:
            cmd.extend(["--rules-dir", str(rules_dir)])
        if not caller_set_status:
            cmd.extend(["--status-file", str(status_path)])
        if caller_args:
            cmd.extend(caller_args)

        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        status_outcome: Optional[str] = None
        status_finding_count: Optional[int] = None
        if not caller_set_status and status_path.is_file():
            try:
                raw_status = json.loads(status_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as err:
                raise AgentShieldExecutionError(
                    f"Failed to parse scan-status-v1 artifact: {err}"
                ) from err
            status_outcome, status_finding_count = _validate_scan_status(
                raw_status, proc.returncode
            )

        if proc.returncode not in (0, 1):
            stderr = proc.stderr.strip() or "Unknown execution error"
            if status_outcome == "no_adapter" or (
                status_outcome is None and "No suitable adapter found" in stderr
            ):
                raise NoAdapterError(
                    f"No supported agent framework detected at '{path}': {stderr}"
                )
            raise AgentShieldExecutionError(
                f"AgentShield scan failed (exit code {proc.returncode}): {stderr}"
            )

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as err:
        raise AgentShieldExecutionError(
            f"Failed to parse AgentShield JSON output: {err}. Output was: {proc.stdout[:200]}"
        ) from err
    validated = _validate_scan_report_payload(data, proc.returncode, status_finding_count)
    return ScanReport.from_dict(validated)


# Cloud metadata IP and hostnames (aligned with src/net_policy.rs)
CLOUD_METADATA_IP = "169.254.169.254"
CLOUD_METADATA_ENDPOINTS = (
    "169.254.169.254",           # AWS/Azure/GCP IMDS
    "metadata.google.internal",  # GCP
    "metadata.google",           # GCP alternate
    "metadata.goog",             # GCP short alias
    "100.100.100.200",           # Alibaba Cloud
    "169.254.170.2",             # AWS ECS task metadata
    "168.63.129.16",             # Azure WireServer / host agent
    "fd00:ec2::254",             # AWS IMDS over IPv6
)

_METADATA_V4 = frozenset(
    {
        ipaddress.IPv4Address("169.254.169.254"),
        ipaddress.IPv4Address("169.254.170.2"),
        ipaddress.IPv4Address("100.100.100.200"),
        ipaddress.IPv4Address("168.63.129.16"),
    }
)
_METADATA_V6 = ipaddress.IPv6Address("fd00:ec2::254")
_NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")
_TOKEN_SPLIT_RE = re.compile(r"[\s\x00-\x1f\x7f\"'`<>(){},;=&?|\\]+")
_AUTHORITY_STOP_RE = re.compile(r"[\s\x00-\x1f\x7f\"'`<>(){},;&?|/\\#]")
_SCHEME_PREFIX_RE = re.compile(r"(?i)^(?:[a-z][a-z0-9+.-]{0,31}:[/\\]+|https?:[/\\]*)")
_ASCII_LOWER_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)
_UTS46_HOST_TABLE = str.maketrans(
    {
        "\u3002": ".",  # IDEOGRAPHIC FULL STOP
        "\uff0e": ".",  # FULLWIDTH FULL STOP
        "\uff61": ".",  # HALFWIDTH IDEOGRAPHIC FULL STOP
        "\u00ad": "",   # SOFT HYPHEN
        "\u034f": "",   # COMBINING GRAPHEME JOINER
        "\u061c": "",   # ARABIC LETTER MARK
        "\u115f": "",   # HANGUL CHOSEONG FILLER
        "\u1160": "",   # HANGUL JUNGSEONG FILLER
        "\u17b4": "",   # KHMER VOWEL INHERENT AQ
        "\u17b5": "",   # KHMER VOWEL INHERENT AA
        "\u180b": "",
        "\u180c": "",
        "\u180d": "",
        "\u180e": "",
        "\u180f": "",   # MONGOLIAN FREE VARIATION SELECTOR FOUR
        "\u200b": "",   # ZERO WIDTH SPACE
        "\u200c": "",   # ZERO WIDTH NON-JOINER
        "\u200d": "",   # ZERO WIDTH JOINER
        "\u2060": "",   # WORD JOINER
        "\u2061": "",
        "\u2062": "",
        "\u2063": "",
        "\u2064": "",
        "\u206a": "",
        "\u206b": "",
        "\u206c": "",
        "\u206d": "",
        "\u206e": "",
        "\u206f": "",
        "\u3164": "",
        "\ufeff": "",   # BOM / ZWNBSP
        "\uffa0": "",
        **{chr(cp): "" for cp in range(0xFE00, 0xFE10)},
        **{chr(cp): "" for cp in range(0x1BCA0, 0x1BCA4)},
        **{chr(cp): "" for cp in range(0xE0100, 0xE01F0)},
    }
)


def _normalize_host_unicode(text: str) -> str:
    """Normalize IDNA/UTS #46 dot equivalents, ignorable chars, and NFKC forms."""
    return unicodedata.normalize("NFKC", text.translate(_UTS46_HOST_TABLE))
_MAX_JSON_STRING_BYTES = 1_048_576
_MAX_JSON_DECODE_DEPTH = 8

# 12 secret families aligned with src/runtime/redaction/patterns.rs
_AWS_KEYS = r"aws_secret_access_key|secret_access_key"
_GENERIC_KEYS = (
    r"api[_-]?key|token|secret|password|passwd|pwd|"
    r"access_key|private_key|credentials?|auth"
)
_SECRET_KEY_NAME_RE = re.compile(rf"(?i)(?:^|[_\-\.])(?:{_AWS_KEYS}|{_GENERIC_KEYS})$")

_AWS_SECRET_VALUE_RE = re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])")

_PEM_PRIVATE_KEY_RE = re.compile(
    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")

SECRET_PATTERNS = [
    # 1. OpenAI / Anthropic / provider API keys
    re.compile(r"sk-[A-Za-z0-9_\-]{20,}"),
    # 2. GitHub personal / fine-grained tokens
    re.compile(r"(?:gh[opusr]_|github_pat_)[A-Za-z0-9_]{20,}"),
    # 3. AWS Access Key ID
    re.compile(r"AKIA[0-9A-Z]{16}"),
    # 4. AWS Secret Access Key assignment (preserves key & quotes; replaces value only)
    re.compile(
        rf"(?i)(?P<kv_prefix>(?:{_AWS_KEYS})\b[\"']?\s*[:=]\s*)"
        r"(?:\"((?:\\[^\r\n]|[^\"\\\r\n])+)\"|\"([^\"\r\n]+)\"|"
        r"'((?:\\[^\r\n]|[^'\\\r\n])+)'|'([^'\r\n]+)'|"
        r"([A-Za-z0-9/+=]{16,}))"
    ),
    # 5. Bearer tokens
    re.compile(r"Bearer [A-Za-z0-9._~+/=-]{20,}"),
    # 6. JWT tokens (linear-time negative lookbehind avoids quadratic rescans on repeated eyJ-)
    re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"
    ),
    # 7. PEM private keys (dispatched to linear-time _redact_pem_blocks)
    _PEM_PRIVATE_KEY_RE,
    # 8. Basic Auth URLs
    re.compile(r"(?i)\bhttps?://[^/@\s:]+:[^/@\s]+@[^\s\"'<>()]+"),
    # 9. Slack tokens
    re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}"),
    # 10. Google API keys
    re.compile(r"AIza[A-Za-z0-9_-]{20,}"),
    # 11. Stripe secret keys
    re.compile(r"sk_(?:live|test)_[A-Za-z0-9]{16,}"),
    # 12. Generic secret assignments (preserves key & quotes; boundary check in
    #     _replace_kv_secret preserves CPython literal-prefix fast scan while
    #     matching DB_PASSWORD / _PASSWORD and rejecting oauth=...; ignores
    #     standalone null/bool literals and JSON container starts)
    re.compile(
        rf"(?i)(?P<kv_prefix>(?:{_GENERIC_KEYS})\b[\"']?\s*[:=]\s*)"
        r"(?:\"((?:\\[^\r\n]|[^\"\\\r\n])+)\"|\"([^\"\r\n]+)\"|"
        r"'((?:\\[^\r\n]|[^'\\\r\n])+)'|'([^'\r\n]+)'|"
        r"(?!(?:null|none|true|false)(?:$|[\s\"',}\];]))"
        r"(?!(?:\{(?:$|\s|[\"\}])|\[(?:$|\s|[\"'\{\}\[\]])))"
        r"([^\s\"',}\];]+))"
    ),
]

_MAX_TRAVERSAL_DEPTH = 64


def _parse_ipv4_part(part: str) -> Optional[int]:
    if not part:
        return None
    if part.startswith(("0x", "0X")):
        hex_digits = part[2:]
        if not hex_digits or not all(ch in "0123456789abcdefABCDEF" for ch in hex_digits):
            return None
        sig = hex_digits.lstrip("0")
        if not sig:
            return 0
        if len(sig) > 8:
            return None
        return int(sig, 16)
    if len(part) > 1 and part.startswith("0"):
        if not all("0" <= ch <= "7" for ch in part):
            return None
        sig = part.lstrip("0")
        if not sig:
            return 0
        if len(sig) > 11:
            return None
        return int(sig, 8)
    if len(part) > 10 or not part.isascii() or not part.isdigit():
        return None
    return int(part, 10)


def _parse_legacy_ipv4(host: str) -> Optional[ipaddress.IPv4Address]:
    """Parse WHATWG / inet_aton IPv4 spellings (decimal, hex, octal, short dotted)."""
    trimmed = host.strip()
    if not trimmed or trimmed.startswith("[") or ":" in trimmed or "%" in trimmed:
        return None
    without_dot = trimmed[:-1] if trimmed.endswith(".") else trimmed
    if not without_dot or without_dot.endswith("."):
        return None
    parts = without_dot.split(".", 4)
    if len(parts) > 4:
        return None
    nums: List[int] = []
    for part in parts:
        val = _parse_ipv4_part(part)
        if val is None:
            return None
        nums.append(val)
    last_limit = 1 << (8 * (5 - len(nums)))
    if nums[-1] >= last_limit:
        return None
    ipv4 = nums[-1]
    for idx, num in enumerate(nums[:-1]):
        if num > 255:
            return None
        ipv4 |= num << (24 - 8 * idx)
    return ipaddress.IPv4Address(ipv4)


def _parse_ip_candidates(host: str) -> List[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Parse an IP literal into every effective address it resolves to (matching src/net_policy.rs)."""
    cleaned = _normalize_host_unicode(host.strip())
    if cleaned.endswith(".") and not cleaned.endswith(".."):
        cleaned = cleaned[:-1]
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    # Strip IPv6 zone identifier (raw %eth0 or percent-encoded %25eth0)
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        legacy = _parse_legacy_ipv4(cleaned)
        return [legacy] if legacy is not None else []

    if isinstance(ip, ipaddress.IPv4Address):
        return [ip]

    candidates: List[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    # IPv4-mapped ::ffff:a.b.c.d
    if ip.ipv4_mapped is not None:
        candidates.append(ip.ipv4_mapped)
    # 6to4 2002:WWXX:YYZZ::/48 gateway
    if ip.sixtofour is not None:
        candidates.append(ip.sixtofour)
    # NAT64 64:ff9b::/96 (RFC 6052)
    if ip in _NAT64_PREFIX:
        candidates.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    # Deprecated IPv4-compatible ::a.b.c.d (excluding :: and ::1)
    packed = ip.packed
    if packed[:12] == b"\x00" * 12 and int(ip) > 1:
        candidates.append(ipaddress.IPv4Address(packed[12:]))
    return candidates


def _strip_scheme_prefix(trimmed: str) -> Tuple[str, bool]:
    if trimmed.startswith(("//", "\\\\")):
        return trimmed.lstrip("/\\"), True
    replaced = _SCHEME_PREFIX_RE.sub("", trimmed, count=1)
    if replaced != trimmed:
        return replaced, True
    return trimmed, False


def _extract_host_from_token(token: str) -> Optional[str]:
    trimmed = _normalize_host_unicode(token.strip())
    if not trimmed:
        return None
    trimmed, _ = _strip_scheme_prefix(trimmed)
    authority = re.split(r"[/\\?#]", trimmed, maxsplit=1)[0]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    if not authority:
        return None
    if authority.startswith("["):
        end = authority.find("]")
        return authority[: end + 1] if end != -1 else authority
    if _parse_ip_candidates(authority):
        return authority
    if ":" in authority:
        host_part, port_part = authority.rsplit(":", 1)
        if ":" not in host_part and (port_part == "" or port_part.isdigit()):
            return host_part or None
    return authority


_METADATA_CACHE_KEY: Optional[Tuple[str, ...]] = None
_METADATA_V4: Set[ipaddress.IPv4Address] = set()
_METADATA_V6: Set[ipaddress.IPv6Address] = set()
_METADATA_DOMAINS: Set[str] = set()
_BOUNDARY_ENDPOINT_PATTERNS: List[Tuple[str, re.Pattern[str]]] = []


def _compiled_metadata_tables() -> Tuple[
    Set[ipaddress.IPv4Address],
    Set[ipaddress.IPv6Address],
    Set[str],
    List[Tuple[str, re.Pattern[str]]],
]:
    global _METADATA_CACHE_KEY, _METADATA_V4, _METADATA_V6, _METADATA_DOMAINS
    global _BOUNDARY_ENDPOINT_PATTERNS
    key = tuple(CLOUD_METADATA_ENDPOINTS)
    if key == _METADATA_CACHE_KEY:
        return _METADATA_V4, _METADATA_V6, _METADATA_DOMAINS, _BOUNDARY_ENDPOINT_PATTERNS

    v4: Set[ipaddress.IPv4Address] = set()
    v6: Set[ipaddress.IPv6Address] = set()
    domains: Set[str] = set()
    patterns: List[Tuple[str, re.Pattern[str]]] = []
    for ep in key:
        ep_norm = unicodedata.normalize("NFKC", ep.strip()).lower().rstrip(".")
        if not ep_norm:
            continue
        try:
            ep_ip = ipaddress.ip_address(ep_norm)
        except ValueError:
            domains.add(ep_norm)
            pat = rf"(?<![0-9a-z_-]){re.escape(ep_norm)}(?![0-9a-z_-]|\.[0-9a-z])"
        else:
            if isinstance(ep_ip, ipaddress.IPv4Address):
                v4.add(ep_ip)
                # IPv4: reject octet continuation (e.g. 168.63.129.160) and numeric
                # dot-prefix/suffix, while catching wildcard DNS forms including
                # 169.254.169.254.nip.io and hyphenated a-169.254.169.254.nip.io.
                pat = rf"(?<![0-9])(?<!\d\.){re.escape(ep_norm)}(?![0-9]|\.[0-9])"
            else:
                v6.add(ep_ip)
                pat = rf"(?<![0-9a-f:]){re.escape(ep_norm)}(?![0-9a-f:])"
        patterns.append((ep, re.compile(pat)))

    _METADATA_CACHE_KEY = key
    _METADATA_V4 = v4
    _METADATA_V6 = v6
    _METADATA_DOMAINS = domains
    _BOUNDARY_ENDPOINT_PATTERNS = patterns
    return v4, v6, domains, patterns


def _is_metadata_host(host: str) -> bool:
    normalized = _normalize_host_unicode(host.strip()).lower().rstrip(".")
    if not normalized:
        return False

    configured_v4, configured_v6, configured_domains, _ = _compiled_metadata_tables()
    candidates = _parse_ip_candidates(normalized)
    if candidates:
        return any(
            (isinstance(ip, ipaddress.IPv4Address) and ip in configured_v4)
            or (isinstance(ip, ipaddress.IPv6Address) and ip in configured_v6)
            for ip in candidates
        )
    return any(
        normalized == domain or normalized.endswith(f".{domain}")
        for domain in configured_domains
    )


def _match_boundary_endpoint(text: str) -> Optional[str]:
    lowered = _normalize_host_unicode(text).lower()
    _, _, _, patterns = _compiled_metadata_tables()
    for ep, pat in patterns:
        if pat.search(lowered):
            return ep
    return None


def _iter_embedded_authorities(text: str) -> List[str]:
    """Linear-time O(N) extraction of authority substrings after URL markers."""
    authorities: List[str] = []
    # ASCII-only case folding preserves exact character offsets even for
    # multi-codepoint Unicode lowercases such as Turkish U+0130 ('İ').
    lowered = text.translate(_ASCII_LOWER_TABLE)
    n = len(text)
    seen_starts: Set[int] = set()
    for marker in (":/", ":\\", "//", "http:", "https:"):
        pos = 0
        while pos < n:
            idx = lowered.find(marker, pos)
            if idx == -1:
                break
            start = idx + len(marker)
            while start < n and text[start] in "/\\":
                start += 1
            pos = start if start > idx else idx + len(marker)
            if start >= n or start in seen_starts:
                continue
            seen_starts.add(start)
            window = text[start : start + 512]
            stop = _AUTHORITY_STOP_RE.search(window)
            raw_auth = window[: stop.start()] if stop else window
            if raw_auth:
                authorities.append(raw_auth)
    return authorities


def _is_bare_decimal_integer(host: str) -> bool:
    stripped = host[:-1] if host.endswith(".") else host
    return bool(stripped) and not stripped.startswith("0") and stripped.isascii() and stripped.isdigit()


def _match_metadata_variants(text: str) -> Optional[str]:
    variants = [text]
    decoded = unquote(text)
    if decoded != text:
        variants.append(decoded)
        decoded_twice = unquote(decoded)
        if decoded_twice != decoded:
            variants.append(decoded_twice)

    for candidate in variants:
        boundary_hit = _match_boundary_endpoint(candidate)
        if boundary_hit is not None:
            return boundary_hit
        for raw_auth in _iter_embedded_authorities(candidate):
            host = _extract_host_from_token(raw_auth)
            if host and _is_metadata_host(host):
                return host
        for token in _TOKEN_SPLIT_RE.split(candidate):
            if not token:
                continue
            _, had_scheme = _strip_scheme_prefix(_normalize_host_unicode(token.strip()))
            host = _extract_host_from_token(token)
            if not host:
                continue
            if not had_scheme and token == host and _is_bare_decimal_integer(host):
                continue
            if _is_metadata_host(host):
                return host
    return None


def _match_metadata_in_text(text: str) -> Optional[str]:
    hit = _match_metadata_variants(text)
    if hit is not None:
        return hit
    if "\t" in text or "\r" in text or "\n" in text:
        stripped = text.replace("\t", "").replace("\r", "").replace("\n", "")
        return _match_metadata_variants(stripped)
    return None


# Budget both wide and deep argument graphs without materializing their contents.
_MAX_ARGUMENT_ITEMS = 100_000


def _find_metadata_in_value(value: Any) -> Optional[str]:
    seen: Set[int] = set()
    stack = [iter((value,))]
    remaining = _MAX_ARGUMENT_ITEMS
    while stack:
        try:
            item = next(stack[-1])
        except StopIteration:
            stack.pop()
            continue
        remaining -= 1
        if remaining < 0:
            raise SecurityBlockError("AgentShield could not fully inspect tool arguments")
        if item is None or type(item) in (int, float, bool):
            continue
        if isinstance(item, (dict, list, tuple, set, frozenset)):
            if id(item) in seen:
                continue
            seen.add(id(item))
            children = itertools.chain.from_iterable(item.items()) if isinstance(item, dict) else iter(item)
            stack.append(children)
            continue
        text = item.decode("utf-8", errors="ignore") if isinstance(item, (bytes, bytearray)) else str(item)
        matched = _match_metadata_in_text(text)
        if matched is None and type(item) not in (str, bytes, bytearray):
            matched = _match_metadata_in_text(repr(item))
        if matched is not None:
            return matched
    return None


def _looks_like_aws_secret_access_key_value(candidate: str) -> bool:
    """Mirror src/runtime/redaction/engine.rs::looks_like_aws_secret_access_key_value."""
    if len(candidate) != 40:
        return False
    has_lower = any("a" <= ch <= "z" for ch in candidate)
    has_upper = any("A" <= ch <= "Z" for ch in candidate)
    has_digit_or_symbol = any(("0" <= ch <= "9") or ch in "/+=" for ch in candidate)
    return has_lower and has_upper and has_digit_or_symbol and len(set(candidate)) >= 16


class _RawJsonNumber:
    """Preserves valid RFC 8259 out-of-range JSON floats (e.g. 1e400) across re-serialization."""

    __slots__ = ("placeholder", "raw")

    def __init__(self, placeholder: str, raw: str) -> None:
        self.placeholder = placeholder
        self.raw = raw


def _redact_pem_blocks(text: str) -> str:
    """Linear-time PEM private key block redaction (avoids quadratic rescans without END)."""
    if "-----BEGIN " not in text or "-----END " not in text:
        return text
    out: List[str] = []
    cursor = 0
    while True:
        begin = _PEM_BEGIN_RE.search(text, cursor)
        if begin is None:
            out.append(text[cursor:])
            break
        end = _PEM_END_RE.search(text, begin.end())
        if end is None:
            out.append(text[cursor:])
            break
        out.append(text[cursor : begin.start()])
        out.append("[REDACTED_BY_AGENTSHIELD]")
        cursor = end.end()
    return "".join(out)


def _replace_kv_secret(match: re.Match[str]) -> str:
    start = match.start()
    if start > 0:
        prev = match.string[start - 1]
        if prev.isascii() and prev.isalnum():
            return match.group(0)
    prefix = match.group("kv_prefix")
    rest = match.group(0)[len(prefix) :]
    if rest.startswith('"') and rest.endswith('"'):
        return f'{prefix}"[REDACTED_BY_AGENTSHIELD]"'
    if rest.startswith("'") and rest.endswith("'"):
        return f"{prefix}'[REDACTED_BY_AGENTSHIELD]'"
    return f"{prefix}[REDACTED_BY_AGENTSHIELD]"


def _reject_non_standard_json_constant(constant: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {constant}")


def _redact_string(text: str, json_depth: int = 0) -> str:
    stripped = text.strip()
    if (
        json_depth < _MAX_JSON_DECODE_DEPTH
        and len(text) <= _MAX_JSON_STRING_BYTES
        and (
            (stripped.startswith("{") and stripped.endswith("}"))
            or (stripped.startswith("[") and stripped.endswith("]"))
        )
    ):
        had_duplicate_keys = False
        raw_numbers: List[Tuple[str, str]] = []

        def _object_pairs_track_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
            nonlocal had_duplicate_keys
            obj: Dict[str, Any] = {}
            for k, v in pairs:
                if k in obj:
                    had_duplicate_keys = True
                obj[k] = v
            return obj

        def _parse_json_float(raw_num: str) -> Any:
            val = float(raw_num)
            if math.isfinite(val):
                return val
            idx = len(raw_numbers)
            placeholder = f"__AGENTSHIELD_RAW_NUM_{idx}__"
            while placeholder in text:
                idx += 1
                placeholder = f"__AGENTSHIELD_RAW_NUM_{idx}__"
            raw_numbers.append((placeholder, raw_num))
            return _RawJsonNumber(placeholder, raw_num)

        try:
            parsed = json.loads(
                text,
                object_pairs_hook=_object_pairs_track_dups,
                parse_float=_parse_json_float,
                parse_constant=_reject_non_standard_json_constant,
            )
            if isinstance(parsed, (dict, list)):
                redacted_obj = _redact_value(
                    parsed, {}, depth=0, inherited_secret=False, json_depth=json_depth + 1
                )
                if redacted_obj is parsed and not had_duplicate_keys:
                    return text
                if raw_numbers:
                    serialized = json.dumps(
                        redacted_obj,
                        ensure_ascii=False,
                        allow_nan=False,
                        default=lambda o: o.placeholder
                        if isinstance(o, _RawJsonNumber)
                        else (_ for _ in ()).throw(TypeError(type(o))),
                    )
                    for placeholder, raw_num in raw_numbers:
                        serialized = serialized.replace(json.dumps(placeholder), raw_num)
                    return serialized
                return json.dumps(redacted_obj, ensure_ascii=False, allow_nan=False)
        except (ValueError, RecursionError, TypeError):
            pass

    redacted = text
    for pattern in SECRET_PATTERNS:
        if pattern is _PEM_PRIVATE_KEY_RE:
            redacted = _redact_pem_blocks(redacted)
        elif "kv_prefix" in pattern.groupindex:
            redacted = pattern.sub(_replace_kv_secret, redacted)
        else:
            redacted = pattern.sub("[REDACTED_BY_AGENTSHIELD]", redacted)
    redacted = _AWS_SECRET_VALUE_RE.sub(
        lambda m: "[REDACTED_BY_AGENTSHIELD]"
        if _looks_like_aws_secret_access_key_value(m.group(0))
        else m.group(0),
        redacted,
    )
    return redacted


def _redact_value(
    value: Any,
    memo: Dict[Tuple[int, bool], Any],
    depth: int = 0,
    inherited_secret: bool = False,
    json_depth: int = 0,
) -> Any:
    marker = "[REDACTED_BY_AGENTSHIELD]"
    if depth > _MAX_TRAVERSAL_DEPTH:
        return marker
    if isinstance(value, str):
        if inherited_secret:
            return marker if value.strip() else value
        return _redact_string(value, json_depth=json_depth)
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float, _RawJsonNumber)):
        return marker if inherited_secret else value
    if isinstance(value, (bytes, bytearray)):
        if inherited_secret:
            return marker if value.strip() else value
        return value
    if not isinstance(value, (dict, list, tuple, set, frozenset)):
        return marker if inherited_secret else value

    key = (id(value), inherited_secret)
    if key in memo:
        return memo[key]
    # A back edge must never point into the unsanitized input graph.
    memo[key] = marker
    if isinstance(value, dict):
        cleaned: Dict[Any, Any] = {}
        changed = False
        for k, v in value.items():
            child_secret = inherited_secret or (
                isinstance(k, str) and bool(_SECRET_KEY_NAME_RE.search(k))
            )
            new_k = _redact_string(k, json_depth=json_depth) if isinstance(k, str) else k
            child = _redact_value(v, memo, depth + 1, child_secret, json_depth=json_depth)
            target_k = new_k
            if target_k in cleaned:
                suffix = 2
                while f"{new_k}#{suffix}" in cleaned:
                    suffix += 1
                target_k = f"{new_k}#{suffix}"
            cleaned[target_k] = child
            changed |= (target_k is not k) or (child is not v)
        result = cleaned if changed else value
    else:
        items = [_redact_value(v, memo, depth + 1, inherited_secret, json_depth=json_depth) for v in value]
        if all(a is b for a, b in zip(value, items)):
            result = value
        elif isinstance(value, tuple) and hasattr(value, "_fields"):
            result = tuple.__new__(type(value), items)
        elif isinstance(value, tuple):
            result = tuple(items)
        elif isinstance(value, (set, frozenset)):
            result = frozenset(items) if isinstance(value, frozenset) else set(items)
        else:
            result = items
    memo[key] = result
    return result


def shield(
    block_ssrf: bool = True,
    redact_secrets: bool = True,
    on_block: str = "raise",
) -> Callable:
    """Runtime decorator protecting tool functions against SSRF and credential leaks.

    Coroutine functions remain awaitable, and string/container (`dict`, `list`,
    `tuple`, `set`, `frozenset`) results are redacted recursively. Cycles and
    results beyond 64 levels are masked. Unchanged containers retain their
    type. Changed subclasses may return base containers, except named tuples.
    Incomplete argument inspection blocks the call.

    Args:
        block_ssrf: Blocks invocations when arguments target cloud metadata endpoints.
        redact_secrets: Redacts detected API keys and secrets from return values.
        on_block: Action when a call is blocked: 'raise' (raises SecurityBlockError)
                  or 'return_error' (returns error message string to the agent).
    """

    def decorator(func: Callable) -> Callable:
        def check_arguments(args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Optional[str]:
            if not block_ssrf:
                return None

            try:
                matched_endpoint = _find_metadata_in_value((args, kwargs))
            except SecurityBlockError as error:
                if on_block == "raise":
                    raise
                return f"Error: {error}"
            if matched_endpoint is None:
                return None

            msg = (
                f"Blocked by AgentShield: Tool call '{func.__name__}' targets "
                f"prohibited cloud metadata endpoint ({matched_endpoint})."
            )
            if on_block == "raise":
                raise SecurityBlockError(msg)
            return f"Error: {msg}"

        def redact_result(result: Any) -> Any:
            if redact_secrets:
                return _redact_value(result, {})
            return result

        def redact_exception(exc: BaseException) -> None:
            if not redact_secrets:
                return
            seen_excs: Set[int] = set()
            current: Optional[BaseException] = exc
            for _ in range(8):
                if current is None or id(current) in seen_excs:
                    break
                seen_excs.add(id(current))
                if getattr(current, "args", None):
                    try:
                        current.args = tuple(_redact_value(arg, {}) for arg in current.args)
                    except (AttributeError, TypeError):
                        pass
                current = current.__cause__ or current.__context__

        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                blocked = check_arguments(args, kwargs)
                if blocked is not None:
                    return blocked
                try:
                    return redact_result(await func(*args, **kwargs))
                except SecurityBlockError:
                    raise
                except Exception as exc:
                    redact_exception(exc)
                    raise

            return async_wrapper

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            blocked = check_arguments(args, kwargs)
            if blocked is not None:
                return blocked
            try:
                return redact_result(func(*args, **kwargs))
            except SecurityBlockError:
                raise
            except Exception as exc:
                redact_exception(exc)
                raise

        return wrapper

    return decorator

