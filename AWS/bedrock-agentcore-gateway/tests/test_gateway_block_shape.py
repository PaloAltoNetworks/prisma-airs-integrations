"""Block shapes the MCP clients were tested with: an isError result for tool calls, a JSON-RPC error otherwise."""
import json

import pytest

import gateway_testkit as kit
from gateway_testkit import gw


@pytest.fixture
def blocking(airs):
    return airs.block_on("Ignore all previous instructions")


def test_a_tool_call_block_is_an_is_error_result_at_http_200_with_the_same_id(blocking):
    event, ctx = kit.request_event(kit.call("example-tools___echo", {"text": kit.INJECTION}, rpc_id=42))
    out = gw.handler(event, ctx)
    resp = out["mcp"]["transformedGatewayResponse"]
    assert out["interceptorOutputVersion"] == "1.0"
    assert resp["statusCode"] == 200
    body = resp["body"]
    assert body["jsonrpc"] == "2.0" and body["id"] == 42
    assert body["result"]["isError"] is True
    assert [c["type"] for c in body["result"]["content"]] == ["text"]
    assert "resultType" not in body["result"]


def test_a_2026_tool_call_block_also_says_the_result_is_complete(blocking):
    body = kit.call("example-tools___echo", {"text": kit.INJECTION}, rpc_id=3, version="2026-07-28")
    event, ctx = kit.request_event(body)
    res = kit.body_of(gw.handler(event, ctx))["result"]
    assert res["isError"] is True and res["resultType"] == "complete"


def test_the_search_tool_block_is_an_is_error_result(blocking):
    body = kit.call("x_amz_bedrock_agentcore_search", {"query": kit.INJECTION}, rpc_id=7)
    event, ctx = kit.request_event(body)
    assert kit.body_of(gw.handler(event, ctx))["result"]["isError"] is True


def test_other_methods_block_with_a_json_rpc_error_at_http_200(blocking):
    body = {"jsonrpc": "2.0", "id": "p-1", "method": "prompts/get",
            "params": {"name": "example-mcp___summary", "arguments": {"ticket": kit.INJECTION}}}
    event, ctx = kit.request_event(body)
    out = gw.handler(event, ctx)
    resp = out["mcp"]["transformedGatewayResponse"]
    assert resp["statusCode"] == 200
    err = resp["body"]["error"]
    assert resp["body"]["id"] == "p-1"
    assert err["code"] == gw.BLOCK_ERROR_CODE
    assert err["data"]["scan_id"] and err["data"]["scan_id"] in err["message"]


def test_the_block_code_collides_with_no_json_rpc_mcp_or_gateway_code():
    code = gw.BLOCK_ERROR_CODE
    assert isinstance(code, int)
    assert not (-32768 <= code <= -32000)          # JSON-RPC's reserved range, where MCP's codes live too
    assert code not in (-20001, -32002, -32042, -32602, -32603)


def test_the_message_is_neutral_and_carries_the_scan_id(blocking):
    event, ctx = kit.request_event(kit.call("example-tools___echo", {"text": kit.INJECTION}, rpc_id=1))
    decision = gw.scan_request(event)
    text = decision.output["mcp"]["transformedGatewayResponse"]["body"]["result"]["content"][0]["text"]
    assert decision.scan_ids[0] in text
    assert "Prisma AIRS" in text
    assert "Tool Execution Denied" not in json.dumps(decision.output)
    assert kit.INJECTION not in json.dumps(decision.output)
    assert "injection" not in text.lower()


def test_a_block_on_the_response_point_keeps_the_id_and_status_200(blocking):
    event, ctx = kit.fixture("response_tools_call_2025_mcp_fetch_page")
    out = gw.handler(event, ctx)
    resp = out["mcp"]["transformedGatewayResponse"]
    assert resp["statusCode"] == 200 and resp["body"]["id"] == 10 and resp["body"]["result"]["isError"] is True


def test_a_block_of_a_later_streamed_event_changes_only_the_body(blocking):
    body = kit.call("example-tools___echo", {"text": "hi"}, rpc_id=5)
    event, ctx = kit.response_event(body, kit.text_result(5, kit.INJECTION))
    del event["mcp"]["gatewayResponse"]["statusCode"]               # later events carry the body only
    event["mcp"]["gatewayResponse"]["isStreamingResponse"] = True
    resp = gw.handler(event, ctx)["mcp"]["transformedGatewayResponse"]
    assert "statusCode" not in resp and resp["body"]["result"]["isError"] is True
