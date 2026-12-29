"""AgentShield: Sub-50ms security firewall for MCP and tool-enabled AI agents.

Scanning requires a CLI with --status-file support (available in v1.2.4).
"""

from __future__ import annotations

import functools
import inspect
import itertools
import ipaddress
import json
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

__version__ = "1.3.0"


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
            passed=data.get("pass", True),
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
            check=False,
        )

        if proc.returncode not in (0, 1):
            stderr = proc.stderr.strip() or "Unknown execution error"
            status_outcome: Optional[str] = None
            if not caller_set_status and status_path.is_file():
                try:
                    status_outcome = json.loads(status_path.read_text(encoding="utf-8")).get(
                        "outcome"
                    )
                except (OSError, ValueError):
                    status_outcome = None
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
        return ScanReport.from_dict(data)
    except json.JSONDecodeError as err:
        raise AgentShieldExecutionError(
            f"Failed to parse AgentShield JSON output: {err}. Output was: {proc.stdout[:200]}"
        ) from err


# Cloud metadata IP and hostnames (aligned with src/net_policy.rs)
CLOUD_METADATA_IP = "169.254.169.254"
CLOUD_METADATA_ENDPOINTS = (
    "169.254.169.254",           # AWS/Azure/GCP IMDS
    "metadata.google.internal",  # GCP
    "metadata.google",           # GCP alternate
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
_TOKEN_SPLIT_RE = re.compile(r"[\s\"'`<>(){},;=]+")

# 12 secret families aligned with src/runtime/redaction/patterns.rs
_AWS_KEYS = r"aws_secret_access_key|secret_access_key"
_GENERIC_KEYS = (
    r"api[_-]?key|token|secret|password|passwd|pwd|"
    r"access_key|private_key|credential|auth"
)
_SECRET_KEY_NAME_RE = re.compile(rf"(?i)(?:^|[_\-\.])(?:{_AWS_KEYS}|{_GENERIC_KEYS})$")

SECRET_PATTERNS = [
    # 1. OpenAI / Anthropic / provider API keys
    re.compile(r"sk-[A-Za-z0-9_\-]{20,}"),
    # 2. GitHub personal / fine-grained tokens
    re.compile(r"(?:gh[opusr]_|github_pat_)[A-Za-z0-9_]{20,}"),
    # 3. AWS Access Key ID
    re.compile(r"AKIA[0-9A-Z]{16}"),
    # 4. AWS Secret Access Key assignment
    re.compile(
        rf"(?i)(?:{_AWS_KEYS})\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{{16,}})['\"]?"
    ),
    # 5. Bearer tokens
    re.compile(r"Bearer [A-Za-z0-9._~+/=-]{20,}"),
    # 6. JWT tokens (anchored to eyJ header)
    re.compile(r"\beyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    # 7. PEM private keys
    re.compile(
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    ),
    # 8. Basic Auth URLs
    re.compile(r"(?i)\bhttps?://[^/@\s:]+:[^/@\s]+@[^\s\"'<>()]+"),
    # 9. Slack tokens
    re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}"),
    # 10. Google API keys
    re.compile(r"AIza[A-Za-z0-9_-]{20,}"),
    # 11. Stripe secret keys
    re.compile(r"sk_(?:live|test)_[A-Za-z0-9]{16,}"),
    # 12. Generic secret assignments
    re.compile(
        rf"(?i)(?:{_GENERIC_KEYS})\b\s*[:=]\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"',}}\];]+))"
    ),
]

_MAX_TRAVERSAL_DEPTH = 64


def _parse_ip_candidates(host: str) -> List[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Parse an IP literal into every effective address it resolves to (matching src/net_policy.rs)."""
    cleaned = unicodedata.normalize("NFKC", host.strip())
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    # Strip IPv6 zone identifier (raw %eth0 or percent-encoded %25eth0)
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return []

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


def _extract_host_from_token(token: str) -> Optional[str]:
    trimmed = token.strip()
    if not trimmed:
        return None
    if "://" in trimmed:
        trimmed = trimmed.split("://", 1)[1]
    authority = re.split(r"[/?#]", trimmed, maxsplit=1)[0]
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
        if ":" not in host_part and port_part.isdigit():
            return host_part or None
    return authority


def _is_metadata_host(host: str) -> bool:
    candidates = _parse_ip_candidates(host)
    if candidates:
        return any(
            (isinstance(ip, ipaddress.IPv4Address) and ip in _METADATA_V4)
            or (isinstance(ip, ipaddress.IPv6Address) and ip == _METADATA_V6)
            for ip in candidates
        )
    normalized = unicodedata.normalize("NFKC", host.strip()).lower().rstrip(".")
    return normalized in ("metadata.google", "metadata.google.internal") or normalized.endswith(
        (".metadata.google", ".metadata.google.internal")
    )


def _match_metadata_in_text(text: str) -> Optional[str]:
    lowered = text.lower()
    for ep in CLOUD_METADATA_ENDPOINTS:
        if ep in lowered:
            return ep
    for token in _TOKEN_SPLIT_RE.split(text):
        if not token:
            continue
        host = _extract_host_from_token(token)
        if host and _is_metadata_host(host):
            return host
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


def _redact_string(text: str) -> str:
    redacted = text
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_BY_AGENTSHIELD]", redacted)
    return redacted


def _redact_value(value: Any, memo: Dict[int, Any], depth: int = 0) -> Any:
    marker = "[REDACTED_BY_AGENTSHIELD]"
    if depth > _MAX_TRAVERSAL_DEPTH:
        return marker
    if isinstance(value, str):
        return _redact_string(value)
    if not isinstance(value, (dict, list, tuple, set, frozenset)):
        return value

    key = id(value)
    if key in memo:
        return memo[key]
    # A back edge must never point into the unsanitized input graph.
    memo[key] = marker
    if isinstance(value, dict):
        cleaned = {}
        changed = False
        for k, v in value.items():
            if isinstance(k, str) and _SECRET_KEY_NAME_RE.search(k) and isinstance(v, str) and v.strip():
                child = marker
            else:
                child = _redact_value(v, memo, depth + 1)
            cleaned[k] = child
            changed |= child is not v
        result = cleaned if changed else value
    else:
        items = [_redact_value(v, memo, depth + 1) for v in value]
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

        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                blocked = check_arguments(args, kwargs)
                if blocked is not None:
                    return blocked
                return redact_result(await func(*args, **kwargs))

            return async_wrapper

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            blocked = check_arguments(args, kwargs)
            if blocked is not None:
                return blocked
            return redact_result(func(*args, **kwargs))

        return wrapper

    return decorator

