import asyncio
import inspect
import re
from pathlib import Path

import pytest

import agentshield
from agentshield import SecurityBlockError, shield


def test_version():
    assert agentshield.__version__ == "1.4.0"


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
    assert cmd_finding.owasp_mcp == "MCP05"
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


def test_shield_redacts_json_serialized_keys_structured_secret_values_and_aws_value():
    import json

    aws_val = "AbCdEfGh12345678/IjKlMnOpQrStUvWxYz9012+"
    assert len(aws_val) == 40
    shared = ["nested-secret-value"]

    @shield(redact_secrets=True)
    def tool():
        return {
            "json_payload": json.dumps(
                {
                    "password": "hunter2-secret",
                    "aws_secret_access_key": "A" * 20,
                    "escaped": {"password": 'hun"ter2-secret'},
                    "nested_list": {"password": ["a-secret"]},
                    "nested_json": json.dumps({"password": "inner-json-secret"}),
                    "next_page_token": None,
                    "auth": False,
                }
            ),
            "benign_json": json.dumps({"next_page_token": None, "auth": False, "ok": True}),
            "truncated_json": '{"password": "hun\\"ter2-secret"',
            "benign_truncated": '{"next_page_token": null, broken',
            "repr_payload": repr({"api_key": "repr-secret-val"}),
            "standalone_aws": f"raw: {aws_val} ok",
            "password": ["list-secret", {"inner": "deep-secret"}],
            "token": 123456,
            "public_shared": shared,
            "secret": shared,
        }

    out = tool()
    parsed_payload = json.loads(out["json_payload"])
    assert parsed_payload["password"] == "[REDACTED_BY_AGENTSHIELD]"
    assert parsed_payload["aws_secret_access_key"] == "[REDACTED_BY_AGENTSHIELD]"
    assert parsed_payload["escaped"]["password"] == "[REDACTED_BY_AGENTSHIELD]"
    assert parsed_payload["nested_list"]["password"] == ["[REDACTED_BY_AGENTSHIELD]"]
    assert json.loads(parsed_payload["nested_json"]) == {"password": "[REDACTED_BY_AGENTSHIELD]"}
    assert parsed_payload["next_page_token"] is None
    assert parsed_payload["auth"] is False
    # Benign JSON with null/bool under secret-like keys stays byte-exact valid JSON.
    assert out["benign_json"] == json.dumps({"next_page_token": None, "auth": False, "ok": True})
    assert json.loads(out["benign_json"]) == {"next_page_token": None, "auth": False, "ok": True}
    # Non-JSON / truncated JSON fallback preserves key+quotes and avoids corrupting null.
    assert "ter2-secret" not in out["truncated_json"]
    assert out["truncated_json"] == '{"password": "[REDACTED_BY_AGENTSHIELD]"'
    assert out["benign_truncated"] == '{"next_page_token": null, broken'
    assert "repr-secret-val" not in out["repr_payload"]
    assert out["repr_payload"] == "{'api_key': '[REDACTED_BY_AGENTSHIELD]'}"
    assert aws_val not in out["standalone_aws"]
    assert out["password"] == ["[REDACTED_BY_AGENTSHIELD]", {"inner": "[REDACTED_BY_AGENTSHIELD]"}]
    assert out["token"] == "[REDACTED_BY_AGENTSHIELD]"
    # Shared list must stay unmasked under benign key and be masked under secret key.
    assert out["public_shared"] == ["nested-secret-value"]
    assert out["secret"] == ["[REDACTED_BY_AGENTSHIELD]"]


def test_shield_redacts_duplicate_json_keys_secret_dict_keys_and_unquoted_edge_cases():
    import json

    sk_tok = "sk-" + "A" * 24
    gh_tok = "ghp_" + "B" * 24

    @shield(redact_secrets=True)
    def ret(payload):
        return payload

    # Duplicate JSON keys cannot shadow a secret with null or benign sibling
    dup_pw = ret('{"password":"VALOR_SENSIVEL","password":null}')
    assert "VALOR_SENSIVEL" not in dup_pw
    assert json.loads(dup_pw) == {"password": None}

    dup_note = ret(f'{{"note":"{gh_tok}","note":"ok"}}')
    assert gh_tok not in dup_note
    assert json.loads(dup_note) == {"note": "ok"}

    # Secret tokens embedded in JSON/dict keys must be redacted without colliding/dropping values (R4-M1)
    secret_key_json = ret(f'{{"{sk_tok}": "prod", "https://alice:topsecret@host/": {{"ok": 1}}}}')
    assert sk_tok not in secret_key_json
    assert "topsecret" not in secret_key_json
    parsed_secret_keys = json.loads(secret_key_json)
    assert len(parsed_secret_keys) == 2
    assert set(parsed_secret_keys.keys()) == {
        "[REDACTED_BY_AGENTSHIELD]",
        "[REDACTED_BY_AGENTSHIELD]#2",
    }
    assert parsed_secret_keys["[REDACTED_BY_AGENTSHIELD]"] == "prod"
    assert parsed_secret_keys["[REDACTED_BY_AGENTSHIELD]#2"] == {"ok": 1}

    # Strict JSON preservation for valid out-of-range floats like 1e400 (R4-M2)
    overflow_json = ret('{"big": 1e400, "api_key": "secret-val"}')
    assert "secret-val" not in overflow_json
    assert "Infinity" not in overflow_json
    assert "1e400" in overflow_json
    parsed_overflow = json.loads(
        overflow_json,
        parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)),
    )
    assert parsed_overflow["api_key"] == "[REDACTED_BY_AGENTSHIELD]"

    # Unquoted fallback secrets starting with literal prefixes, '{'/'[', or trailing '\' in quotes (R3-05, R4-M3)
    assert ret("password=none-exemplo") == "password=[REDACTED_BY_AGENTSHIELD]"
    assert ret("password=true-horse-battery") == "password=[REDACTED_BY_AGENTSHIELD]"
    assert ret("DB_PASSWORD=Xy7[Qp9z") == "DB_PASSWORD=[REDACTED_BY_AGENTSHIELD]"
    assert ret("DB_PASSWORD={Xy7Qp9z") == "DB_PASSWORD=[REDACTED_BY_AGENTSHIELD]"
    assert ret("DB_PASSWORD=[Xy7Qp9z") == "DB_PASSWORD=[REDACTED_BY_AGENTSHIELD]"
    assert ret("PASSWORD='hunter2\\'") == "PASSWORD='[REDACTED_BY_AGENTSHIELD]'"
    assert ret('PASSWORD="hunter2\\"') == 'PASSWORD="[REDACTED_BY_AGENTSHIELD]"'
    # Malformed JSON container prefix must still stay intact
    assert ret('{"next_page_token": null, broken') == '{"next_page_token": null, broken'

    # Deeply nested JSON triggering RecursionError must fall back cleanly instead of crashing (R3-09, R4-L3)
    deep_json = "[" * 5000 + "]" * 5000
    assert isinstance(ret(deep_json), str)

    # Linear-time JWT and PEM redaction (no quadratic backtracking on malformed runs, R4-M6)
    import time

    t_red = time.perf_counter()
    malformed_jwt = "eyJaaaaaaa-" * 5000
    assert ret(malformed_jwt) == malformed_jwt
    malformed_pem = "-----BEGIN RSA PRIVATE KEY-----\n" * 2000
    assert ret(malformed_pem) == malformed_pem
    assert (time.perf_counter() - t_red) * 1000 < 500


def test_shield_ssrf_linear_time_and_nested_ipv6_and_wildcard_dns(monkeypatch):
    import time

    @shield(block_ssrf=True, on_block="raise")
    def fetch(url: str) -> str:
        return url

    # Linear-time performance on repeated ':/' and '//' and large alphabetic payloads (no ReDoS)
    t0 = time.perf_counter()
    for payload in ("a" * 250_000, "x:/" * 10_000, "a//" * 10_000):
        assert fetch(payload) == payload
    elapsed_ms = (time.perf_counter() - t0) * 1000
    assert elapsed_ms < 500, f"SSRF check took {elapsed_ms:.1f}ms (possible ReDoS)"

    # Nested NAT64 IPv6 inside outer URL and wildcard DNS forms (including hyphenated, R3-06, R4-L4)
    for malicious in (
        "https://p.example/f/http://[64:ff9b::a9fe:a9fe]/latest",
        "http://169.254.169.254.nip.io/",
        "http://a.169.254.169.254.nip.io/meta",
        "http://a-169.254.169.254.nip.io/meta",
    ):
        with pytest.raises(SecurityBlockError, match="prohibited cloud metadata endpoint"):
            fetch(malicious)


def test_shield_ssrf_blocks_malformed_embedded_encoded_and_scheme_relative_urls(monkeypatch):
    @shield(block_ssrf=True, on_block="raise")
    def fetch(url: str) -> str:
        return url

    @shield(block_ssrf=True, on_block="return_error")
    async def async_fetch(url: str) -> str:
        return url

    for malicious in (
        "curl http:/169.254.169.254/latest/meta-data/",
        "http://169.254.169.254./latest",
        "http://169.254.169.254:/latest",
        "//169.254.169.254/latest",
        "https://p.example/f?url=http://169.254.169.254&x=1",
        "https://p.example/f/http://169.254.169.254/latest",
        "http%3A%2F%2F169.254.169.254%2Flatest",
        "http://168.63.129.16./machine/",
        "http://2852039166/latest/meta-data/",
        "http://0xa9fea9fe/latest/meta-data/",
        "http://0x00000000a9fea9fe/latest/meta-data/",
        "http://0251.0376.0251.0376/latest/meta-data/",
        "http://169.254.43518/latest/meta-data/",
        "curl -s 2852039166/latest/meta-data/",
        "curl -s 1684301000/latest/meta-data/",
        "http://1684301000/latest/meta-data/",
        "http://a=b@2852039166/",
        "http:\\\\2852039166\\latest",
        "http:2852039166/",
        "http:0xa9fea9fe/",
        "http://169.254.\t169.254/latest/",
        "http://169\u3002254\u3002169\u3002254/latest/meta-data/",
        "http://169\uff61254\uff61169\uff61254/latest/meta-data/",
        "http://169.254.169\u00ad.254/latest/meta-data/",
        "http://169.254.169\u200b.254/latest/meta-data/",
        "http://169.254.169\u180f.254/latest/meta-data/",
        "http://169.254.169\U0001bca0.254/latest/meta-data/",
        "http://169.254.169\U000e0100.254/latest/meta-data/",
        "http://169.254.169\u00ad.254.nip.io/latest/meta-data/",
        "http://169.254.169%C2%AD.254.nip.io/latest/meta-data/",
        "\u0130\u0130\u0130 http://2852039166/latest/meta-data/",
        "http://169.254.169.254\x00/latest/meta-data/",
    ):
        with pytest.raises(SecurityBlockError, match="prohibited cloud metadata endpoint"):
            fetch(malicious)
        assert asyncio.run(async_fetch(malicious)).startswith("Error: Blocked by AgentShield")

    monkeypatch.setattr(agentshield, "CLOUD_METADATA_ENDPOINTS", ("blocked-input.invalid",))
    with pytest.raises(SecurityBlockError):
        fetch("//blocked-input.invalid/resource")
    assert fetch("https://blocked-input.invalid.example.com/ok") == "https://blocked-input.invalid.example.com/ok"


def test_shield_ssrf_avoids_substring_false_positives():
    @shield(block_ssrf=True, on_block="raise")
    def fetch(url: str) -> str:
        return url

    for benign in (
        "https://api.example.com/v1/users",
        "http://168.63.129.17/status",
        "http://168.63.129.160/status",
        "https://fd-cdn.example.com/bundle.js",
        "https://10.example.com/docs",
        "https://metadata.google.example.com/info",
        "http://[64:ff9b::808:808]/dns",
        "echo hello world",
        "created_at=1684301000",
        "order_id=2852039166",
        "// comment about //localhost and foo\\@bar.com",
    ):
        assert fetch(benign) == benign


def test_scan_subprocess_uses_explicit_utf8_encoding(monkeypatch, tmp_path):
    captured = {}

    class FakeProc:
        returncode = 1
        stdout = (
            '{"schema_version":"1.0.0","tool_version":"1.4.0","target":"demo",'
            '"scan_root":".","generated_at":"2026-12-29T00:00:00Z",'
            '"summary":{"total":1,"critical":0,"high":1,"medium":0,"low":0,"info":0},'
            '"verdict":{"pass":false,"total_findings":1,"effective_findings":1,'
            '"highest_severity":"high","fail_threshold":"high"},'
            '"findings":[{"rule_id":"SHIELD-001","rule_name":"Command Injection",'
            '"severity":"high","confidence":"high","attack_category":"command_injection",'
            '"message":"Árvore “não-ASCII”","fingerprint":"' + "a" * 64 + '",'
            '"owasp_mcp":"MCP05","autofixable":false}]}'
        )
        stderr = ""

    def fake_run(cmd, **kwargs):
        captured.update(kwargs)
        return FakeProc()

    monkeypatch.setattr(agentshield, "find_agentshield_bin", lambda: "/fake/agentshield")
    monkeypatch.setattr(agentshield.subprocess, "run", fake_run)

    report = agentshield.scan(tmp_path)
    assert captured.get("encoding") == "utf-8"
    assert report.findings[0].message == "Árvore “não-ASCII”"
    assert report.findings[0].owasp_mcp == "MCP05"


def test_policy_verdict_missing_pass_fails_closed():
    verdict = agentshield.PolicyVerdict.from_dict({})
    assert verdict.passed is False
    report = agentshield.ScanReport.from_dict({"findings": []})
    assert report.passed is False


def test_shield_redacts_secrets_in_raised_exceptions_sync_and_async():
    secret = "sk-" + "Z" * 24

    @shield(redact_secrets=True)
    def failing_sync():
        raise RuntimeError(f"upstream failed with {secret} and _PASSWORD=topsecret")

    with pytest.raises(RuntimeError) as exc_info:
        failing_sync()
    msg = str(exc_info.value)
    assert secret not in msg
    assert "topsecret" not in msg
    assert "[REDACTED_BY_AGENTSHIELD]" in msg

    @shield(redact_secrets=True)
    async def failing_async():
        try:
            raise ValueError(f"inner DB_PASSWORD=secret42")
        except ValueError as cause:
            raise RuntimeError(f"outer {secret}") from cause

    with pytest.raises(RuntimeError) as async_exc:
        asyncio.run(failing_async())
    assert secret not in str(async_exc.value)
    assert "secret42" not in str(async_exc.value.__cause__)


def test_underscore_password_prefix_linear_time_and_no_oauth_fp():
    import time

    @shield(redact_secrets=True)
    def ret(payload):
        return payload

    assert ret("_PASSWORD=secret1") == "_PASSWORD=[REDACTED_BY_AGENTSHIELD]"
    assert ret("DB_PASSWORD=secret2") == "DB_PASSWORD=[REDACTED_BY_AGENTSHIELD]"
    assert ret("oauth=enabled") == "oauth=enabled"

    t0 = time.perf_counter()
    long_underscores = "_" * 50_000 + "password_not_assigned"
    assert ret(long_underscores) == long_underscores
    assert (time.perf_counter() - t0) * 1000 < 200
