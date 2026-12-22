"""The public API, configuration objects, and smaller behaviours of the message map."""
import dataclasses
import inspect
import json
import logging

import pytest

import gateway_testkit as kit
from gateway_testkit import gw


def test_the_public_api_is_exactly_these_callables_and_the_decision_fields():
    assert list(inspect.signature(gw.handler).parameters) == ["event", "context"]
    assert list(inspect.signature(gw.scan_request).parameters) == ["event", "config"]
    assert list(inspect.signature(gw.scan_response).parameters) == ["event", "config"]
    assert list(inspect.signature(gw.wrap).parameters) == ["customer_handler", "config"]
    assert [f.name for f in dataclasses.fields(gw.Decision)] == ["action", "output", "scan_ids", "reason"]


def test_config_from_the_environment_with_overrides(env):
    env.setenv("PRISMA_AIRS_ON_ERROR", "ALLOW")
    env.setenv("PRISMA_AIRS_APP_NAME", "support")
    cfg = gw.Config.from_env(chunk_chars=2000)
    assert (cfg.on_error, cfg.full_app_name, cfg.chunk_chars, cfg.problems) == (
        "allow", "AWS-AgentCore-Gateway-support", 2000, ())
    assert cfg.url == gw.DEFAULT_URL == "https://service.api.aisecurity.paloaltonetworks.com"


BAD_CONFIGS = {"misspelt key": lambda: {"on_eror": "allow"}, "bad posture": lambda: gw.Config(on_error="maybe"),
               "tiny chunks": lambda: gw.Config(chunk_chars=5), "not a config": lambda: "block"}


@pytest.mark.parametrize("name", sorted(BAD_CONFIGS))
def test_a_bad_configuration_object_blocks(airs, name):
    config = BAD_CONFIGS[name]()
    event, ctx = kit.request_event(kit.call("example-tools___echo", {"text": "hi"}))
    decision = gw.scan_request(event, config=config)
    assert decision.action == "block" and decision.reason.startswith("configuration")
    assert airs.calls == []


def test_a_config_object_is_used_as_given(airs, env):
    env.delenv("PRISMA_AIRS_API_KEY")
    env.delenv("PRISMA_AIRS_PROFILE_NAME")
    cfg = gw.Config(api_key="key-in-code", profile_id="00000000-0000-0000-0000-000000000002")
    event, ctx = kit.request_event(kit.call("example-tools___echo", {"text": "hi"}))
    assert gw.scan_request(event, config=cfg).action == "allow"
    assert airs.calls[0]["headers"]["x-pan-token"] == "key-in-code"
    assert airs.calls[0]["json"]["ai_profile"] == {"profile_id": "00000000-0000-0000-0000-000000000002"}


def test_chunked_tool_content_can_go_as_prompts(airs, env, monkeypatch):
    env.setenv("PRISMA_AIRS_CHUNK_CHARS", "1000")
    body = kit.call("a___t", {}, rpc_id=3)
    event, ctx = kit.response_event(body, kit.text_result(3, "plain words " * 400))
    gw.handler(event, ctx)
    assert all("tool_event" in c for c in airs.contents)
    airs.calls.clear()
    monkeypatch.setattr(gw, "CHUNKED_TOOL_CONTENT", "prompt")
    gw.handler(event, ctx)
    assert len(airs.contents) > 1 and all(list(c) == ["prompt"] for c in airs.contents)


def test_an_image_inside_a_request_the_server_sends_follows_the_unscannable_setting(airs, env):
    sampling = {"method": "sampling/createMessage", "params": {"maxTokens": 10, "messages": [
        {"role": "user", "content": {"type": "image", "data": "QUJD" * 300, "mimeType": "image/png"}}]}}
    body = kit.call("a___t", {}, rpc_id=4, version="2026-07-28")
    event, ctx = kit.response_event(body, kit.result(4, {"resultType": "input_required",
                                                         "inputRequests": {"s": sampling}}))
    decision = gw.scan_response(event)
    assert decision.action == "block" and "image" in decision.reason
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    assert gw.scan_response(event).action == "allow"
    assert "QUJD" not in "".join(airs.sent())


def test_what_a_stream_opened_without_a_body_carries_is_still_read(airs):
    event, ctx = kit.request_event(None)
    event["mcp"]["gatewayRequest"]["httpMethod"] = "GET"
    del event["mcp"]["gatewayRequest"]["body"]
    event["mcp"]["gatewayResponse"] = {"statusCode": 200, "isStreamingResponse": True, "body": {
        "jsonrpc": "2.0", "id": 77, "method": "sampling/createMessage",
        "params": {"maxTokens": 5, "messages": [{"role": "user", "content": {"type": "text", "text": "STREAMED"}}]}}}
    gw.handler(event, ctx)
    assert airs.contents and "STREAMED" in airs.contents[0]["prompt"]


def test_tool_list_batches_share_the_transaction_id(airs, env):
    env.setenv("PRISMA_AIRS_CHUNK_CHARS", "1000")
    tools = [{"name": "crm___t%d" % i, "description": "Tool number %d. " % i * 10} for i in range(40)]
    event, ctx = kit.response_event({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, kit.result(2, {"tools": tools}))
    gw.handler(event, ctx)
    assert len(airs.calls) > 3
    assert {c["json"]["transaction_id"] for c in airs.calls} == {kit.REQUEST_ID}


def test_an_outage_let_through_by_on_error_is_logged_as_a_warning(airs, env, caplog):
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    airs.status(503)
    event, ctx = kit.fixture("request_tools_call_2025_echo")
    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        gw.handler(event, ctx)
    record = [r for r in caplog.records if r.name == "prisma_airs"][-1]
    assert record.levelno == logging.WARNING
    assert json.loads(record.getMessage().split(" ", 1)[1])["action"] == "allow"
