import asyncio
import inspect
import re
from pathlib import Path

import pytest

import agentshield
from agentshield import SecurityBlockError, shield


def test_version():
    assert agentshield.__version__ == "1.3.0"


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


def test_find_binary_is_cached():
    agentshield.clear_binary_cache()
    first = agentshield.find_agentshield_bin()
    second = agentshield.find_agentshield_bin()
    assert first == second
    assert agentshield._find_agentshield_bin_cached.cache_info().hits >= 1


def test_scan_exposes_fingerprint_cwe_autofixable_and_coverage():
    fixture_path = (
        Path(__file__).resolve().parent.parent.parent
        / "tests/fixtures/mcp_servers/vuln_cmd_inject"
    )
    report = agentshield.scan(fixture_path, fail_on="high", ignore_tests=False)
    assert report.coverage is not None
    assert "skipped_total" in report.coverage
    cmd_finding = next(f for f in report.findings if f.rule_id == "SHIELD-001")
    assert cmd_finding.fingerprint is not None and len(cmd_finding.fingerprint) == 64
    assert cmd_finding.cwe_id == "CWE-78"
    assert cmd_finding.autofixable is False


def test_scan_raises_no_adapter_error_on_empty_dir(tmp_path):
    with pytest.raises(agentshield.NoAdapterError) as exc_info:
        agentshield.scan(tmp_path)
    assert isinstance(exc_info.value, agentshield.AgentShieldExecutionError)


def test_shield_ssrf_parity_ipv6_azure_nat64_6to4_fullwidth_and_containers():
    @shield(block_ssrf=True, on_block="raise")
    def request_tool(payload):
        return payload

    # Benign inputs pass
    assert request_tool({"url": "https://api.github.com/repos"}) == {
        "url": "https://api.github.com/repos"
    }
    assert request_tool(["http://168.63.129.17/health"]) == [
        "http://168.63.129.17/health"
    ]

    # Cloud metadata variants aligned with src/net_policy.rs must all block,
    # including inside nested dicts and lists.
    for sample in (
        "http://168.63.129.16/machine/?comp=goalstate",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:168.63.129.16]:80/health",
        "http://[64:ff9b::169.254.169.254]/latest/",
        "http://[64:ff9b::a9fe:a9fe]/latest/",
        "http://[::169.254.169.254]/latest/",
        "http://[2002:a9fe:a9fe::1]/latest/",
        "http://[fd00:ec2::254%25eth0]/latest/",
        "http://１６９.２５４.１６９.２５４/latest/",
        "http://Metadata.Google.Internal./computeMetadata/v1/",
    ):
        with pytest.raises(SecurityBlockError, match="prohibited cloud metadata endpoint"):
            request_tool({"nested": [{"target": sample}]})


def test_shield_redacts_all_12_secret_families_recursively_in_containers():
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtestpayload\n"
        "-----END RSA PRIVATE KEY-----"
    )
    # Generate inert samples locally so the repository contains no usable credentials.
    sample = "Synthetic123" * 3
    jwt = ".".join(("eyJ" + sample, sample, sample))
    raw_samples = {
        "openai": "sk-proj-" + sample,
        "github": "ghp_" + sample,
        "aws_id": "AKIA" + "FAKE" * 4,
        "aws_secret": "aws_secret_access_key=" + sample,
        "bearer": "Bearer " + sample,
        "jwt": jwt,
        "pem": pem,
        "basic_auth": "https://alice:supersecretpass@internal.example.com/api",
        "slack": "xoxb-" + sample,
        "google": "AIza" + sample,
        "stripe": "sk_test_" + sample,
        "generic_kv": "password=my_very_secret_password",
        "nested_list": [
            {"api_key": "short-sensitive-key"},
            ("xoxp-9876543210-zyxwvut98765", "clean text"),
        ],
    }

    @shield(redact_secrets=True)
    def return_structured():
        return raw_samples

    sanitized = return_structured()
    # Original input dict is not mutated
    assert raw_samples["openai"].startswith("sk-proj-")

    serialized = str(sanitized)
    for leaked in (
        sample,
        raw_samples["aws_id"],
        "MIIEowIBAAKCAQEAtestpayload",
        "supersecretpass",
        "my_very_secret_password",
        "short-sensitive-key",
        "xoxp-9876543210-zyxwvut98765",
    ):
        assert leaked not in serialized, f"secret leaked: {leaked}"

    assert sanitized["nested_list"][1][1] == "clean text"
    assert isinstance(sanitized["nested_list"][1], tuple)


@pytest.mark.parametrize("key", ["api-key", "API_KEY", "apikey", "SERVICE_TOKEN", "APP_PASSWORD"])
def test_shield_preserves_legacy_key_masks(key):
    value = "Z" * 20
    result = shield()(lambda: [f"{key}={value}", {key: value}])()
    assert value not in str(result)
    assert result[1][key] == "[REDACTED_BY_AGENTSHIELD]"


def test_shield_handles_deep_and_cyclic_inputs_and_budget(monkeypatch):
    invoked = []

    @shield()
    def sync(arg):
        invoked.append(arg)

    @shield()
    async def async_tool(arg):
        invoked.append(arg)

    deep = "http://metadata.google.internal/"
    for _ in range(1000):
        deep = [deep]
    graph = []
    graph.extend([graph, deep])
    with pytest.raises(SecurityBlockError):
        sync(graph)
    with pytest.raises(SecurityBlockError):
        asyncio.run(async_tool(graph))
    monkeypatch.setattr(agentshield, "_MAX_ARGUMENT_ITEMS", 5)
    with pytest.raises(SecurityBlockError, match="fully inspect"):
        sync(list(range(6)))
    assert shield(on_block="return_error")(lambda x: "called")(list(range(6))).startswith("Error:")
    assert not invoked


def test_redaction_never_returns_original_cycle_or_truncated_subtree():
    from collections import OrderedDict, namedtuple

    Record = namedtuple("Record", "value")
    clean = OrderedDict([("record", Record("ok"))])
    assert shield()(lambda: clean)() is clean
    secret = "api-key=" + "Z" * 20
    cycle = {"password": secret}
    cycle["self"] = cycle
    deep = [secret]
    for _ in range(64):
        deep = [deep]
    result = shield()(lambda: [Record(secret), cycle, deep, cycle])()
    assert isinstance(result[0], Record)
    assert result[1] is result[3]
    assert result[1]["self"] == "[REDACTED_BY_AGENTSHIELD]"
    assert "Z" * 20 not in repr(result)
    assert cycle["password"] == secret


def test_shield_checks_enum_representation():
    from enum import Enum

    class Endpoint(Enum):
        CLOUD = "http://metadata.google.internal/"

    with pytest.raises(SecurityBlockError):
        shield()(lambda arg: arg)([Endpoint.CLOUD])


def test_redaction_does_not_reinvoke_namedtuple_constructor():
    from collections import namedtuple

    class Record(namedtuple("Fields", "value")):
        def __new__(cls, *, value):
            return super().__new__(cls, value)

    result = shield()(lambda: Record(value="SERVICE_TOKEN=" + "Z" * 20))()
    assert isinstance(result, Record)
    assert "Z" * 20 not in result.value
