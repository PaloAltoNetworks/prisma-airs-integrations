"""The API key never reaches a log line, a decision's reason or a block.

A key often carries a trailing line break: a .env file saved with CRLF, a secret made from a file that ends in a
newline. It is read with the white space around it removed. A key that still holds a control character cannot be
sent as an HTTP header and is refused with a fixed message. Errors raised while the scan request is built are
reported with fixed sentences, and any text that is logged or returned has the key replaced by a placeholder.
"""
import http.client
import json
import logging
import sys
import types

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

KEY = "live-AbC12x3Yz789-QwErTy456-UiOp0"      # a made-up key, long and distinct enough to search for
SECRET_ARN = "arn:aws:secretsmanager:us-east-1:111122223333:secret:example-airs-key-AbCdEf"
CALL = kit.call("example-tools___echo", {"text": "hello"}, rpc_id=8)


def fake_boto3(secret_string):
    module = types.ModuleType("boto3")

    class Client:
        def get_secret_value(self, SecretId):
            return {"SecretString": secret_string}
    module.client = lambda service, region_name=None, **kwargs: Client()
    return module


def store(source, value, env, monkeypatch):
    """Put the key where the interceptor reads it; returns the config= argument for that source."""
    if source == "environment":
        env.setenv("PRISMA_AIRS_API_KEY", value)
        return None
    env.delenv("PRISMA_AIRS_API_KEY")
    if source == "config object":
        return gw.Config(api_key=value, profile_name="example-profile", on_error="allow", on_unscannable="allow")
    if source == "config dict":
        return {"api_key": value}
    env.setenv("PRISMA_AIRS_API_KEY_SECRET_ARN", SECRET_ARN)
    stored = value if source == "secret" else json.dumps({"api_key": value})
    monkeypatch.setitem(sys.modules, "boto3", fake_boto3(stored))
    return None


def shown(decision, log_text):
    """Every text the decision shows: the log, its reason, its scan IDs and the block the client receives."""
    return [log_text, decision.reason, json.dumps(decision.scan_ids), json.dumps(decision.output, ensure_ascii=False)]


@pytest.mark.parametrize("ending", ["\r", "\n", "\r\n"], ids=["CR", "LF", "CRLF"])
@pytest.mark.parametrize("source", ["environment", "secret", "secret JSON"])
def test_a_key_ending_in_a_line_break_goes_out_without_it_and_a_failed_scan_blocks_without_showing_it(
        env, monkeypatch, caplog, source, ending):
    # The real HTTP stack, cut off at the connection: http.client checks every header value on the way out.
    config = store(source, KEY + ending, env, monkeypatch)
    tokens = []
    putheader = http.client.HTTPConnection.putheader

    def recording(conn, header, *values):
        if header.lower() == "x-pan-token":
            tokens.extend(values)
        return putheader(conn, header, *values)

    def refused(conn):
        raise ConnectionRefusedError(61, "Connection refused")
    monkeypatch.setattr(http.client.HTTPConnection, "putheader", recording)
    monkeypatch.setattr(http.client.HTTPSConnection, "connect", refused)
    event, _ctx = kit.request_event(CALL)
    with caplog.at_level(logging.DEBUG):
        decision = gw.scan_request(event, config)
    assert tokens == [KEY]
    assert decision.action == "block" and decision.reason.startswith("outage")
    assert all(KEY not in text for text in shown(decision, caplog.text))


BAD = {"CR": "\r", "LF": "\n", "NUL": "\x00", "TAB": "\t", "DEL": "\x7f", "NEL": "\x85"}
BAD_CASES = [(source, char) for source in ("environment", "config object", "config dict", "secret", "secret JSON")
             for char in sorted(BAD) if not (source == "environment" and char == "NUL")]   # no NUL in a variable


@pytest.mark.parametrize("source,char", BAD_CASES, ids=["%s-%s" % case for case in BAD_CASES])
def test_a_key_that_still_holds_a_control_character_is_refused_with_a_fixed_message(
        airs, env, monkeypatch, caplog, source, char):
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    bad = KEY[:12] + BAD[char] + KEY[12:]
    config = store(source, bad, env, monkeypatch)
    event, _ctx = kit.request_event(CALL)
    with caplog.at_level(logging.DEBUG):
        decision = gw.scan_request(event, config)
    where = "the API key secret" if source.startswith("secret") else "PRISMA_AIRS_API_KEY"
    assert decision.action == "block"
    assert decision.reason == ("configuration: %s holds a control character or another character an HTTP header "
                               "cannot carry" % where)
    assert airs.calls == []                                        # never sent
    assert all(KEY[12:] not in text and KEY[:12] not in text for text in shown(decision, caplog.text))


@pytest.mark.parametrize("ending", ["\r", "\n"], ids=["CR", "LF"])
def test_an_answer_that_echoes_the_key_never_puts_it_in_the_log_the_reason_or_the_block(airs, env, caplog, ending):
    env.setenv("PRISMA_AIRS_API_KEY", KEY + ending)
    echo = kit.answer("tool_output_block_injection")
    echo["scan_id"], echo["category"] = KEY, "malicious " + KEY
    airs.on(lambda c, d: True, lambda f, req, c, d, n: f.json(req, echo))
    event, _ctx = kit.request_event(CALL)
    with caplog.at_level(logging.DEBUG):
        decision = gw.scan_request(event)
    assert airs.calls[0]["headers"]["x-pan-token"] == KEY
    assert decision.action == "block" and kit.is_block(decision.output)
    texts = shown(decision, caplog.text)
    assert all(KEY not in text for text in texts)
    assert all(gw.KEY_PLACEHOLDER in text for text in texts)


def test_an_error_raised_while_building_the_scan_request_is_reported_with_a_fixed_sentence(
        airs, env, caplog, monkeypatch):
    env.setenv("PRISMA_AIRS_API_KEY", KEY + "\r\n")
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")

    def cannot(url, data=None, headers=None, **kwargs):
        raise ValueError("Invalid header value %r" % (headers or {}).get("x-pan-token"))
    monkeypatch.setattr(gw.urllib.request, "Request", cannot)
    event, _ctx = kit.request_event(CALL)
    with caplog.at_level(logging.DEBUG):
        decision = gw.scan_request(event)
    assert decision.action == "block"
    assert decision.reason == "refusal: the scan request could not be built"
    assert all(KEY not in text for text in shown(decision, caplog.text))


def test_a_configuration_never_shows_the_key(env):
    env.setenv("PRISMA_AIRS_API_KEY", KEY + "\n")
    for cfg in (gw.Config.from_env(), gw.Config(api_key=KEY), gw.Config.from_env(api_key=KEY)):
        assert KEY not in repr(cfg) and KEY not in str(cfg)
    assert gw.Config.from_env().api_key == KEY
