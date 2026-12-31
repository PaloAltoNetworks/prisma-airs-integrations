"""One test per review focus line: size and time, binary content, shared state, wrap(), mixed MCP versions."""
import json
import math
import re
import threading
import time

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

URL = re.compile(r"[Hh][Tt][Tt][Pp][Ss]?://")
TWO_MB = 2 * 1024 * 1024


def big_tools(n=3000):
    return [{"name": "crm___tool_%04d" % i,
             "description": ("Look up record %d. See https://docs.example.com/%d for the field list. " % (i, i)) * 9,
             "inputSchema": {"type": "object", "properties": {"id": {"type": "string", "description": "id " * 20}}}}
            for i in range(n)]


def test_focus_1_several_megabytes_stay_under_two_mb_per_scan_and_inside_the_time_budget(airs):
    tools = big_tools(4000)
    listing = kit.result(2, {"tools": tools})
    assert len(json.dumps(listing)) > 3 * 1024 * 1024
    event, ctx = kit.response_event({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, listing,
                                    remaining_ms=60000)
    started = time.monotonic()
    decision = gw.scan_response(event)
    assert decision.action == "allow"
    assert time.monotonic() - started < 30
    seen = set()
    for c in airs.calls:
        assert len(c["raw"]) < TWO_MB
        out = c["json"]["contents"][0]["tool_event"]["output"]
        assert len(out) <= 20000 and len(URL.findall(out)) <= 100
        seen.update(t["name"] for t in json.loads(out))
    assert seen == {t["name"] for t in tools}

    airs.calls.clear()
    huge = "row: a plain line of data\n" * 120000 + "THE-LAST-LINE"
    event, ctx = kit.response_event(kit.call("crm___export", {}, rpc_id=3), kit.text_result(3, huge),
                                    remaining_ms=60000)
    assert gw.scan_response(event).action == "allow"
    windows = 1 + math.ceil((len(huge) - 20000) / (20000 - 256))     # 20,000 characters a scan, 256 of overlap
    assert len(airs.calls) == windows == 159
    assert all(len(c["raw"]) < TWO_MB for c in airs.calls)
    assert any("THE-LAST-LINE" in c["json"]["contents"][0]["tool_event"]["output"] for c in airs.calls)


def test_focus_1_running_out_of_time_blocks_the_call(airs, env):
    env.setenv("PRISMA_AIRS_ON_ERROR", "allow")
    airs.slow(0.5)
    listing = kit.result(2, {"tools": big_tools(2000)})
    event, ctx = kit.response_event({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, listing,
                                    remaining_ms=3000)
    started = time.monotonic()
    out = gw.handler(event, ctx)
    assert time.monotonic() - started < 3.0
    assert kit.is_block(out)


BLOB = "QUJD" * 400                                     # 1,600 base64 characters


@pytest.mark.parametrize("content", [
    [{"type": "image", "data": BLOB, "mimeType": "image/png"}],
    [{"type": "audio", "data": BLOB, "mimeType": "audio/wav"}],
    [{"type": "resource", "resource": {"uri": "file:///a.bin", "mimeType": "application/octet-stream", "blob": BLOB}}],
    [{"type": "text", "text": "Here is the file: " + BLOB}],
    [{"type": "text", "text": "data:image/png;base64," + BLOB}],
    [{"type": "image", "data": 12345}, {"type": "text", "text": None}, "stray", {"type": None}],
])
def test_focus_2_binary_content_follows_the_posture_and_is_never_sent_as_text(airs, env, content):
    body = kit.call("files___get", {}, rpc_id=4)
    event, ctx = kit.response_event(body, kit.result(4, {"content": content, "isError": False}))
    decision = gw.scan_response(event)
    if any(isinstance(c, dict) and c.get("type") in ("image", "audio", "resource") or
           (isinstance(c, dict) and isinstance(c.get("text"), str) and BLOB in c["text"]) for c in content):
        assert decision.action == "block" and decision.reason.startswith("unscannable")
        assert airs.calls == []
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    decision = gw.scan_response(event)
    assert decision.action in ("allow", "skip")
    assert all(BLOB not in s for s in airs.sent())
    if "Here is the file" in json.dumps(content):
        assert any("Here is the file: [binary]" in s for s in airs.sent())


def test_focus_3_no_verdict_or_mask_state_leaks_between_requests_or_threads(airs, env):
    env.setenv("PRISMA_AIRS_APPLY_MASKED_DATA", "true")
    airs.block_on("Ignore all previous instructions").mask_cards()
    cases = []
    for i in range(30):
        kind = ("block", "mask", "allow")[i % 3]
        text = {"block": kit.INJECTION, "mask": "pay " + kit.CARD, "allow": "hello %d" % i}[kind]
        cases.append((kind, kit.request_event(kit.call("example-tools___echo", {"text": text}, rpc_id=100 + i))))
    results = [None] * len(cases)

    def run(i):
        event, ctx = cases[i][1]
        results[i] = gw.handler(event, ctx)
    threads = [threading.Thread(target=run, args=(i,)) for i in range(len(cases))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for (kind, (event, _)), out in zip(cases, results):
        body = kit.body_of(out)
        assert body["id"] == event["mcp"]["gatewayRequest"]["body"]["id"]
        if kind == "block":
            assert kit.is_block(out)
        elif kind == "mask":
            assert body["params"]["arguments"]["text"] == "pay " + kit.MASKED_CARD
        else:
            assert body == event["mcp"]["gatewayRequest"]["body"]


def test_focus_4_wrap_keeps_a_customer_block_and_fails_closed_on_a_raise_or_none(airs):
    def blocks(event, context):
        body = event["mcp"]["gatewayRequest"]["body"]
        return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayResponse": {
            "statusCode": 200, "body": {"jsonrpc": "2.0", "id": body["id"],
                                        "error": {"code": -31000, "message": "denied by the customer"}}}}}

    def raises(event, context):
        raise ValueError("customer failure")

    def returns_none(event, context):
        return None

    for customer in (blocks, raises, returns_none):
        event, ctx = kit.request_event(kit.call("example-tools___echo", {"text": "hi"}, rpc_id=5))
        out = gw.wrap(customer)(event, ctx)
        assert kit.is_block(out), customer.__name__
        assert kit.body_of(out)["id"] == 5
    event, ctx = kit.request_event(kit.call("example-tools___echo", {"text": "hi"}, rpc_id=5))
    assert kit.body_of(gw.wrap(blocks)(event, ctx))["error"]["message"] == "denied by the customer"


V26 = "2026-07-28"
META26 = {"io.modelcontextprotocol/protocolVersion": V26}


def mixed():
    """Requests and responses of 2025-03-26 and 2026-07-28 clients, side by side on one gateway."""
    sampling = {"method": "sampling/createMessage",
                "params": {"messages": [{"role": "user", "content": {"type": "text", "text": "SAMPLING-TEXT"}}],
                           "maxTokens": 50}}
    elicit = {"method": "elicitation/create", "params": {"message": "ELICIT-TEXT", "requestedSchema": {}}}
    out = []
    for name in ("request_initialize_2025", "response_initialize_2025", "request_server_discover_2026",
                 "response_server_discover_2026", "request_tools_list_2025", "response_tools_list_2026",
                 "request_tools_call_2026_echo", "response_tools_call_2026_echo", "response_prompts_get_2025_mcp_summary",
                 "response_resources_read_2025_notes_meeting", "request_notifications_initialized_2025",
                 "response_notifications_initialized_2025", "response_ping_2025"):
        out.append((name, kit.fixture(name)))
    call26 = kit.call("example-tools___confirm", {"order": 1}, rpc_id=40, version=V26)
    out.append(("2026 input_required", kit.response_event(call26, kit.result(40, {
        "resultType": "input_required", "inputRequests": {"s1": sampling, "e1": elicit}, "requestState": "z" * 40}))))
    retry = kit.call("example-tools___confirm", {"order": 1}, rpc_id=41, version=V26,
                     inputResponses={"e1": {"action": "accept", "content": {"ok": "RETRY-ANSWER"}}},
                     requestState="z" * 40)
    out.append(("2026 retry with answers", kit.request_event(retry)))
    task_get = {"jsonrpc": "2.0", "id": 42, "method": "tasks/get", "params": {"taskId": "t-1", "_meta": META26}}
    out.append(("2026 tasks/get request", kit.request_event(task_get)))
    out.append(("2026 tasks/get result", kit.response_event(task_get, kit.result(42, {
        "taskId": "t-1", "status": "completed", "resultType": "complete",
        "result": {"content": [{"type": "text", "text": "TASK-RESULT-TEXT"}], "isError": False}}))))
    update = {"jsonrpc": "2.0", "id": 43, "method": "tasks/update",
              "params": {"taskId": "t-1", "inputResponses": {"x": {"action": "accept", "content": {"v": "UPDATE"}}},
                         "_meta": META26}}
    out.append(("2026 tasks/update request", kit.request_event(update)))
    old_init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}}
    out.append(("2025-03-26 initialize", kit.request_event(old_init)))
    out.append(("completion", kit.request_event({"jsonrpc": "2.0", "id": 44, "method": "completion/complete",
                                                   "params": {"ref": {}, "argument": {"name": "a", "value": "b"}}})))
    out.append(("set level", kit.request_event({"jsonrpc": "2.0", "id": 45, "method": "logging/setLevel",
                                                  "params": {"level": "info"}})))
    out.append(("client answer", kit.request_event({"jsonrpc": "2.0", "id": 46, "result": {"action": "decline"}})))
    out.append(("method added later", kit.request_event({"jsonrpc": "2.0", "id": 47, "method": "x-new/feature",
                                                           "params": {"q": "NEW-METHOD-TEXT"}})))
    return out


def test_focus_5_mixed_mcp_versions_every_method_reaches_a_scan_or_an_explicit_pass(airs):
    for label, (event, ctx) in mixed():
        before = len(airs.calls)
        point = gw.scan_response if event["mcp"].get("gatewayResponse") is not None else gw.scan_request
        decision = point(event)
        assert decision.action in ("allow", "skip", "block", "mask"), label
        assert decision.reason, label
        assert decision.output["interceptorOutputVersion"] == "1.0", label
        scanned = len(airs.calls) > before
        assert scanned or (decision.action == "skip" and decision.reason.startswith("pass")), label
        assert gw.handler(event, ctx)["interceptorOutputVersion"] == "1.0"
    sent = "".join(airs.sent())
    for needle in ("SAMPLING-TEXT", "ELICIT-TEXT", "RETRY-ANSWER", "TASK-RESULT-TEXT", "UPDATE", "NEW-METHOD-TEXT"):
        assert needle in sent, needle
