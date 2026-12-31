"""Pass-through: what is never scanned, and the exact output shapes the gateway accepts."""
import pytest

import gateway_testkit as kit
from gateway_testkit import gw

PASS_BOTH = ["request_initialize_2025", "response_initialize_2025", "request_ping_2025", "response_ping_2025",
             "request_notifications_initialized_2025", "response_notifications_initialized_2025",
             "request_server_discover_2026", "response_server_discover_2026"]
PASS_REQUEST = ["request_tools_list_2025", "request_tools_list_2026", "request_prompts_list_2025",
                "request_resources_list_2025", "request_resources_read_2025_notes_meeting",
                "request_resources_read_2025_files_logo"]


@pytest.mark.parametrize("name", PASS_BOTH + PASS_REQUEST)
def test_handshake_ping_notifications_and_list_requests_pass_unscanned(airs, name):
    event, ctx = kit.fixture(name)
    out = gw.handler(event, ctx)
    assert airs.calls == []
    assert not kit.is_block(out)
    decide = gw.scan_response if name.startswith("response_") else gw.scan_request
    assert decide(event).action == "skip"


def test_request_pass_through_is_the_transformed_request_with_the_same_body(airs):
    event, ctx = kit.fixture("request_initialize_2025")
    out = gw.handler(event, ctx)
    assert out == {"interceptorOutputVersion": "1.0",
                   "mcp": {"transformedGatewayRequest": {"body": event["mcp"]["gatewayRequest"]["body"]}}}


def test_response_pass_through_keeps_status_and_body_never_an_empty_mcp(airs):
    event, ctx = kit.fixture("response_ping_2025")
    out = gw.handler(event, ctx)
    resp = event["mcp"]["gatewayResponse"]
    assert out == {"interceptorOutputVersion": "1.0",
                   "mcp": {"transformedGatewayResponse": {"statusCode": 200, "body": resp["body"]}}}
    assert out["mcp"] != {}


def test_notification_response_without_body_passes_with_its_status(airs):
    event, ctx = kit.fixture("response_notifications_initialized_2025")
    out = gw.handler(event, ctx)
    assert out["mcp"]["transformedGatewayResponse"]["statusCode"] == 202
    assert out["mcp"]["transformedGatewayResponse"].get("body") is None


def test_the_point_is_response_only_when_gateway_response_is_not_none(airs):
    body = kit.call("example-tools___echo", {"text": "hi"})
    event, ctx = kit.request_event(body)
    assert "transformedGatewayRequest" in gw.handler(event, ctx)["mcp"]
    event["mcp"]["gatewayResponse"] = {}          # present, even if empty: the RESPONSE point
    out = gw.handler(event, ctx)
    assert "transformedGatewayResponse" in out["mcp"]


@pytest.mark.parametrize("event", [None, [], "text", {}, {"mcp": None}, {"mcp": {"gatewayRequest": "x"}},
                                   {"mcp": {"gatewayRequest": {"body": None}, "gatewayResponse": None}},
                                   {"interceptorInputVersion": "1.0", "mcp": {"gatewayRequest": {"body": 7}}}])
def test_handler_never_raises_and_fails_closed_on_odd_events(airs, event):
    out = gw.handler(event, kit.Context(kit.DEFAULT_CUSTOM))
    assert out["interceptorOutputVersion"] == "1.0"
    assert kit.is_block(out)


def test_handler_never_raises_when_its_own_code_fails(airs, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("internal failure")
    monkeypatch.setattr(gw, "_decide", broken, raising=False)
    event, ctx = kit.fixture("request_tools_call_2025_echo")
    out = gw.handler(event, ctx)
    assert out["interceptorOutputVersion"] == "1.0"
    assert kit.is_block(out)
    assert kit.body_of(out)["id"] == 4


def test_get_or_delete_without_a_body_passes(airs):
    event, ctx = kit.request_event(None)
    event["mcp"]["gatewayRequest"]["httpMethod"] = "DELETE"
    event["mcp"]["gatewayRequest"].pop("body")
    out = gw.handler(event, ctx)
    assert not kit.is_block(out)
    assert airs.calls == []


def test_http_payloads_are_read_and_an_http_block_is_a_base64_403_with_a_content_type(airs, env):
    event = {"interceptorInputVersion": "1.0",
             "http": {"gatewayRequest": {"path": "/v1/chat/completions", "httpMethod": "POST",
                                         "headers": {}, "body": kit.b64({"messages": [
                                             {"role": "user", "content": "hi"}]})}}}
    assert gw.handler(event, kit.Context(kit.DEFAULT_CUSTOM)) == {"interceptorOutputVersion": "1.0", "http": {}}
    assert len(airs.calls) == 1
    event["http"]["gatewayRequest"]["body"] = "{not base64}"
    out = gw.handler(event, kit.Context(kit.DEFAULT_CUSTOM))
    assert out["interceptorOutputVersion"] == "1.0"
    resp = out["http"]["transformedGatewayResponse"]
    assert "headers" not in resp                    # a Content-Type header and a plain body gave clients HTTP 400
    status, content_type, body = kit.http_block(out)
    assert (status, content_type) == (403, "application/json") and body["error"]["type"] == "permission_error"
    assert gw.scan_request(event).reason.startswith("unscannable")
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    assert gw.handler(event, kit.Context(kit.DEFAULT_CUSTOM)) == {"interceptorOutputVersion": "1.0", "http": {}}
    assert len(airs.calls) == 1
