"""Fail closed: outages follow PRISMA_AIRS_ON_ERROR, refusals and running out of time always block."""
import sys
import types

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

CALL = kit.call("example-tools___echo", {"text": "hello"}, rpc_id=8)


def decide(remaining_ms=30000):
    event, ctx = kit.request_event(CALL, remaining_ms=remaining_ms)
    return gw.handler(event, ctx)


OUTAGES = {
    "http_503": lambda f: f.status(503),
    "http_500": lambda f: f.status(500),
    "http_429": lambda f: f.status(429),
    "connect": lambda f: f.connect_error(),
    "timeout": lambda f: f.slow(5),
    "read_timeout": lambda f: f.read_timeout(),
    "not_json": lambda f: f.raw(b"<html>busy</html>"),
    "not_an_object": lambda f: f.raw(b"[1, 2]"),
    "no_action": lambda f: f.raw(b'{"category": "benign"}'),
    "odd_action": lambda f: f.raw(b'{"action": "maybe"}'),
}
REFUSALS = {
    "http_400": lambda f: f.status(400),
    "http_401": lambda f: f.status(401),
    "http_403": lambda f: f.status(403),
    "http_404": lambda f: f.status(404),
    "http_413": lambda f: f.status(413),
    "redirect": lambda f: f.status(302, headers={"Location": "https://elsewhere.example/v1/scan/sync/request"}),
}


@pytest.mark.parametrize("name", sorted(OUTAGES))
def test_an_outage_blocks_by_default(airs, env, name):
    env.setenv("PRISMA_AIRS_TIMEOUT_S", "0.3")
    OUTAGES[name](airs)
    assert kit.is_block(decide())


@pytest.mark.parametrize("name", sorted(OUTAGES))
def test_an_outage_passes_only_when_on_error_is_allow(airs, env, name):
    env.setenv("PRISMA_AIRS_TIMEOUT_S", "0.3")
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    OUTAGES[name](airs)
    out = decide()
    assert not kit.is_block(out)
    assert out["mcp"]["transformedGatewayRequest"]["body"] == CALL


@pytest.mark.parametrize("name", sorted(REFUSALS))
def test_a_refusal_blocks_even_when_on_error_is_allow(airs, env, name):
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    REFUSALS[name](airs)
    assert kit.is_block(decide())
    assert len(airs.calls) == 1                                    # a redirect is never followed


def test_a_request_that_cannot_be_encoded_blocks_even_when_on_error_is_allow(airs, env, monkeypatch):
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")

    def cannot(*args, **kwargs):
        raise UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")
    monkeypatch.setattr(gw, "_request_bytes", cannot, raising=False)
    assert kit.is_block(decide())


@pytest.mark.parametrize("missing", ["PRISMA_AIRS_API_KEY", "PRISMA_AIRS_PROFILE_NAME"])
def test_missing_key_or_profile_follows_on_error(airs, env, missing):
    env.delenv(missing)
    assert kit.is_block(decide())
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    assert not kit.is_block(decide())
    assert airs.calls == []


@pytest.mark.parametrize("name,value", [
    ("PRISMA_AIRS_ON_ERROR", "maybe"), ("PRISMA_AIRS_ON_UNSCANNABLE", "sometimes"),
    ("PRISMA_AIRS_URL", "http://service.api.aisecurity.paloaltonetworks.com"),
    ("PRISMA_AIRS_CHUNK_CHARS", "999"), ("PRISMA_AIRS_CHUNK_CHARS", "90001"), ("PRISMA_AIRS_CHUNK_CHARS", "lots"),
    ("PRISMA_AIRS_IDENTITY", "cookie"), ("PRISMA_AIRS_APPLY_MASKED_DATA", "perhaps"),
    ("PRISMA_AIRS_TIMEOUT_S", "0"), ("PRISMA_AIRS_TIMEOUT_S", "soon"),
])
def test_an_invalid_setting_blocks_every_call_whatever_the_postures(airs, env, name, value):
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    env.setenv(name, value)
    event, ctx = kit.fixture("request_ping_2025")
    out = gw.handler(event, ctx)
    assert kit.is_block(out)
    assert airs.calls == []


def test_a_block_verdict_wins_over_an_outage(airs, env):
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    env.setenv("PRISMA_AIRS_CHUNK_CHARS", "1000")
    airs.block_on("NEEDLE-BLOCK")
    airs.status(503)
    text = "plain words " * 150 + "NEEDLE-BLOCK"
    event, ctx = kit.request_event(kit.call("example-tools___echo", {"text": text}))
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("verdict")


def test_a_refusal_wins_over_an_outage_under_allow(airs, env):
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    env.setenv("PRISMA_AIRS_CHUNK_CHARS", "1000")
    airs.status(400, when=lambda c, d: "NEEDLE-400" in kit.text_of(c))
    airs.status(503)
    text = "plain words " * 150 + "NEEDLE-400"
    event, ctx = kit.request_event(kit.call("example-tools___echo", {"text": text}))
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("refusal")


def test_running_out_of_time_blocks_even_when_on_error_is_allow(airs, env):
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    airs.slow(5)
    out = decide(remaining_ms=2600)
    assert kit.is_block(out)


def test_no_time_left_blocks_without_a_scan(airs, env):
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    out = decide(remaining_ms=500)
    assert kit.is_block(out)
    assert airs.calls == []


def test_a_scan_timeout_is_capped_by_the_time_left(airs):
    decide(remaining_ms=4000)
    assert 0 < airs.calls[0]["timeout"] <= 2.0


def test_strict_verdict_treats_a_degraded_allow_as_an_outage(airs, env):
    degraded = kit.answer("prompt_allow")
    degraded["timeout"] = True
    airs.verdict(degraded)
    assert not kit.is_block(decide())
    env.setenv("PRISMA_AIRS_STRICT_VERDICT", "true")
    assert kit.is_block(decide())
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    assert not kit.is_block(decide())


def test_an_oversized_answer_is_an_outage(airs, env):
    airs.raw(b'{"action":"allow","pad":"' + b"x" * (10 * 1024 * 1024 + 10) + b'"}')
    assert kit.is_block(decide())
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    assert not kit.is_block(decide())


class FakeSecrets:
    def __init__(self, value):
        self.value, self.calls, self.regions = value, [], []

    def module(self):
        fake = types.ModuleType("boto3")

        def client(service, region_name=None, **kwargs):
            assert service == "secretsmanager"
            self.regions.append(region_name)
            outer = self

            class Client:
                def get_secret_value(self, SecretId):
                    outer.calls.append(SecretId)
                    if isinstance(outer.value, Exception):
                        raise outer.value
                    return {"SecretString": outer.value}
            return Client()
        fake.client = client
        return fake


SECRET_ARN = "arn:aws:secretsmanager:eu-central-1:111122223333:secret:example-airs-key-AbCdEf"


@pytest.mark.parametrize("stored", ["key-from-secret", '{"PRISMA_AIRS_API_KEY": "key-from-secret"}',
                                    '{"api_key": "key-from-secret"}'])
def test_the_key_comes_from_secrets_manager_once_per_container(airs, env, monkeypatch, stored):
    env.delenv("PRISMA_AIRS_API_KEY")
    env.setenv("PRISMA_AIRS_API_KEY_SECRET_ARN", SECRET_ARN)
    secrets = FakeSecrets(stored)
    monkeypatch.setitem(sys.modules, "boto3", secrets.module())
    decide()
    decide()
    assert secrets.calls == [SECRET_ARN]
    assert secrets.regions == ["eu-central-1"]
    assert [c["headers"]["x-pan-token"] for c in airs.calls] == ["key-from-secret"] * 2


def test_boto3_is_never_touched_without_a_secret_arn(airs, monkeypatch):
    class Untouchable(types.ModuleType):
        def __getattr__(self, name):
            raise AssertionError("boto3 used without PRISMA_AIRS_API_KEY_SECRET_ARN")
    monkeypatch.setitem(sys.modules, "boto3", Untouchable("boto3"))
    assert not kit.is_block(decide())


def test_a_secret_that_cannot_be_read_follows_on_error(airs, env, monkeypatch):
    env.delenv("PRISMA_AIRS_API_KEY")
    env.setenv("PRISMA_AIRS_API_KEY_SECRET_ARN", SECRET_ARN)
    monkeypatch.setitem(sys.modules, "boto3", FakeSecrets(RuntimeError("AccessDenied")).module())
    assert kit.is_block(decide())
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    assert not kit.is_block(decide())
    assert airs.calls == []


def test_a_rejected_key_is_fetched_again_on_the_next_call(airs, env, monkeypatch):
    env.delenv("PRISMA_AIRS_API_KEY")
    env.setenv("PRISMA_AIRS_API_KEY_SECRET_ARN", SECRET_ARN)
    secrets = FakeSecrets("rotated-away")
    monkeypatch.setitem(sys.modules, "boto3", secrets.module())
    airs.status(401, when=lambda c, d: len(secrets.calls) == 1)
    assert kit.is_block(decide())
    secrets.value = "current-key"
    assert not kit.is_block(decide())
    assert len(secrets.calls) == 2


@pytest.mark.parametrize("point", ["request", "response"])
def test_content_nested_too_deeply_to_read_blocks_even_when_unscannable_content_is_allowed(airs, env, point):
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    deep = kit.INJECTION
    for _ in range(600):
        deep = [deep]
    body = kit.call("example-tools___echo", {"text": deep if point == "request" else "hi"}, rpc_id=13)
    event = {"interceptorInputVersion": "1.0", "mcp": {                    # built by hand: too deep to copy
        "gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "headers": {}, "body": body,
                           "context": {"identity": {"awsPrincipalArn": kit.CALLER}}},
        "gatewayResponse": None}}
    if point == "request":
        decision = gw.scan_request(event)
    else:
        event["mcp"]["gatewayResponse"] = {"statusCode": 200, "body": kit.result(13, {
            "content": [{"type": "text", "text": "x"}], "structuredContent": {"rows": deep}})}
        decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("unscannable")
    assert all(kit.INJECTION not in s for s in airs.sent())
