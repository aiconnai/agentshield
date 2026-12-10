import asyncio
import inspect
import re
from pathlib import Path

import pytest

import agentshield
from agentshield import SecurityBlockError, shield


def test_version():
    assert agentshield.__version__ == "1.2.0"


def test_find_binary():
    bin_path = agentshield.find_agentshield_bin()
    assert Path(bin_path).exists()


def test_scan_vulnerable_fixture():
    fixture_path = Path(__file__).resolve().parent.parent.parent / "tests/fixtures/mcp_servers/vuln_cmd_inject"
    report = agentshield.scan(fixture_path, fail_on="high", ignore_tests=False)

    assert not report.passed
    assert report.has_critical()
    assert report.summary.total >= 1
    assert any(f.rule_id == "SHIELD-001" for f in report.findings)


def test_shield_decorator_blocks_cloud_metadata():
    @shield(block_ssrf=True, on_block="raise")
    def fetch_url(url: str) -> str:
        return f"Fetched {url}"

    # Benign call passes
    assert fetch_url("https://api.github.com") == "Fetched https://api.github.com"

    # Cloud metadata SSRF is blocked across AWS, GCP, and Alibaba endpoints
    for endpoint in (
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.100.100.200/latest/meta-data/",
    ):
        with pytest.raises(SecurityBlockError) as exc_info:
            fetch_url(endpoint)
        assert "prohibited cloud metadata endpoint" in str(exc_info.value)


def test_shield_decorator_return_error_mode():
    @shield(block_ssrf=True, on_block="return_error")
    def fetch_url(url: str) -> str:
        return f"Fetched {url}"

    res = fetch_url("http://169.254.169.254/latest/meta-data/")
    assert res.startswith("Error: Blocked by AgentShield")


def test_shield_decorator_redacts_secrets():
    @shield(redact_secrets=True)
    def get_api_response() -> str:
        return (
            "User authenticated. token = 'sk-abcdef1234567890abcdef123456789012345678' "
            "ghp_1234567890abcdef1234567890abcdef1234"
        )

    res = get_api_response()
    assert "sk-abcdef1234567890" not in res
    assert "ghp_1234567890abcdef" not in res
    assert "[REDACTED_BY_AGENTSHIELD]" in res


def test_shield_preserves_coroutine_function():
    async def greet(name: str, *, punctuation: str = "!") -> str:
        """Return a greeting."""
        await asyncio.sleep(0)
        return f"Hello, {name}{punctuation}"

    guarded = shield()(greet)

    assert inspect.iscoroutinefunction(guarded)
    assert inspect.signature(guarded) == inspect.signature(greet)
    assert guarded.__wrapped__ is greet
    assert guarded.__name__ == greet.__name__
    assert guarded.__doc__ == greet.__doc__
    assert asyncio.run(guarded("AgentShield", punctuation=".")) == "Hello, AgentShield."


@pytest.mark.parametrize("on_block", ["raise", "return_error"])
def test_async_shield_checks_input_before_running_tool(monkeypatch, on_block):
    marker = "blocked-input.invalid"
    monkeypatch.setattr(agentshield, "CLOUD_METADATA_ENDPOINTS", (marker,))
    called = False

    @shield(on_block=on_block)
    async def echo(value: str) -> str:
        nonlocal called
        called = True
        return value

    pending_call = echo(value=marker)
    assert not called
    if on_block == "raise":
        with pytest.raises(SecurityBlockError, match="Blocked by AgentShield"):
            asyncio.run(pending_call)
    else:
        assert asyncio.run(pending_call).startswith("Error: Blocked by AgentShield")
    assert not called


@pytest.mark.parametrize("redact_secrets", [True, False])
def test_async_shield_redacts_resolved_string(monkeypatch, redact_secrets):
    marker = "SYNTHETIC_REDACTION_MARKER"
    monkeypatch.setattr(agentshield, "SECRET_PATTERNS", [re.compile(marker)])

    @shield(redact_secrets=redact_secrets)
    async def read_message() -> str:
        await asyncio.sleep(0)
        return f"Message: {marker}"

    replacement = "[REDACTED_BY_AGENTSHIELD]" if redact_secrets else marker
    assert asyncio.run(read_message()) == f"Message: {replacement}"
