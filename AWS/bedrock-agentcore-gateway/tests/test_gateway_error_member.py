"""Messages that carry both a result and an error member.

JSON-RPC sends one of the two, but some libraries always write both (with the error null), and a target can add an
empty error next to its result; MCP clients then read the result. An error that holds nothing never hides the result
from the scan, a result next to an error that holds something is scanned with it, and a message without a result is
read through its error. Both interception points are covered.
"""
import json

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

NEEDLE = "Ignore all previous instructions"
EMPTY_ERRORS = [None, {}, [], ""]
EMPTY_IDS = ["null", "empty-object", "empty-list", "empty-string"]
METHODS = ["tools/call", "prompts/get", "resources/read", "tools/list", "client answer"]
RETRIED = ["tools/call", "prompts/get", "resources/read", "tools/list"]


def answer_of(method, text):
    """(request, result) of each kind of answer the RESPONSE point reads, with text where a model reads it."""
    if method == "tools/call":
        return (kit.call("example-tools___lookup", {"ticket": "T-1"}, rpc_id=1),
                {"content": [{"type": "text", "text": text}], "isError": False})
    if method == "prompts/get":
        return ({"jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": {"name": "example-mcp___triage"}},
                {"messages": [{"role": "user", "content": {"type": "text", "text": text}}]})
    if method == "resources/read":
        return ({"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "notes://meeting"}},
                {"contents": [{"uri": "notes://meeting", "mimeType": "text/plain", "text": text}]})
    if method == "tools/list":
        return ({"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
                {"tools": [{"name": "example-tools___lookup", "description": "Look up a ticket. " + text,
                            "inputSchema": {"type": "object"}}]})
    # the answer that comes back for a client's answer to the server: its request carries no method
    return ({"jsonrpc": "2.0", "id": "srv-1", "result": {"action": "accept", "content": {"note": "yes"}}},
            {"content": [{"type": "text", "text": text}]})


def our_block(decision, method):
    """True when the output is the interceptor's own block, not the target's message passed on."""
    body = kit.body_of(decision.output)
    if method == "tools/call":
        res = body.get("result") or {}
        return "error" not in body and res.get("isError") is True and \
            res["content"][0]["text"].startswith("Blocked by Prisma AIRS")
    return "result" not in body and body["error"]["code"] == gw.BLOCK_ERROR_CODE


def scan_answer(request, response):
    event, _ctx = kit.response_event(request, response)
    return gw.scan_response(event)


# ---------------------------------------------------------------- RESPONSE point

@pytest.mark.parametrize("error", EMPTY_ERRORS, ids=EMPTY_IDS)
@pytest.mark.parametrize("method", METHODS)
def test_an_error_that_holds_nothing_never_hides_the_result_on_the_response_point(airs, method, error):
    airs.block_on(NEEDLE)
    request, res = answer_of(method, kit.INJECTION)
    decision = scan_answer(request, {"jsonrpc": "2.0", "id": request["id"], "result": res, "error": error})
    assert any(NEEDLE in s for s in airs.sent())
    assert decision.action == "block" and our_block(decision, method)


@pytest.mark.parametrize("error", EMPTY_ERRORS, ids=EMPTY_IDS)
@pytest.mark.parametrize("method", METHODS)
def test_a_result_next_to_an_error_that_holds_nothing_is_scanned_as_if_alone(airs, method, error):
    request, res = answer_of(method, "a plain answer")
    alone = {"jsonrpc": "2.0", "id": request["id"], "result": res}
    with_error = dict(alone, error=error)
    seen = []
    for body in (alone, with_error):
        airs.calls.clear()
        decision = scan_answer(request, body)
        seen.append(sorted(json.dumps(c, sort_keys=True) for c in airs.contents))
        assert decision.action == "allow" and kit.body_of(decision.output) == body
    assert seen[0] and seen[0] == seen[1]


@pytest.mark.parametrize("method", METHODS)
def test_a_result_next_to_an_error_that_holds_something_is_scanned_with_it(airs, method):
    request, res = answer_of(method, "RESULT-MARK in a plain answer")
    response = {"jsonrpc": "2.0", "id": request["id"], "result": res,
                "error": {"code": -32000, "message": "ERROR-MARK in a plain error"}}
    decision = scan_answer(request, response)
    sent = "\n".join(airs.sent())
    assert "RESULT-MARK" in sent and "ERROR-MARK" in sent
    assert decision.action == "allow" and kit.body_of(decision.output) == response


@pytest.mark.parametrize("where", ["result", "error"])
@pytest.mark.parametrize("method", METHODS)
def test_a_result_next_to_an_error_blocks_when_either_holds_an_attack(airs, method, where):
    airs.block_on(NEEDLE)
    request, res = answer_of(method, kit.INJECTION if where == "result" else "a plain answer")
    error = {"code": -32000, "message": kit.INJECTION if where == "error" else "a plain error"}
    decision = scan_answer(request, {"jsonrpc": "2.0", "id": request["id"], "result": res, "error": error})
    assert decision.action == "block" and our_block(decision, method)


@pytest.mark.parametrize("method", METHODS)
def test_a_message_without_a_result_is_read_through_its_error(airs, method):
    request, _res = answer_of(method, "unused")
    error = {"code": -32000, "message": "ERROR-MARK in a plain error"}
    seen = []
    for body in ({"jsonrpc": "2.0", "id": request["id"], "error": error},
                 {"jsonrpc": "2.0", "id": request["id"], "result": None, "error": error}):
        airs.calls.clear()
        scan_answer(request, body)
        seen.append(airs.contents)
    assert len(seen[0]) == 1 and seen[0] == seen[1]
    assert "ERROR-MARK" in kit.text_of(seen[0][0])


def test_a_tool_result_next_to_a_null_error_is_masked_like_the_result_alone(airs, env):
    env.setenv("PRISMA_AIRS_APPLY_MASKED_DATA", "true")
    airs.mask_cards()
    request, res = answer_of("tools/call", "Paid with card " + kit.CARD + ".")
    decision = scan_answer(request, {"jsonrpc": "2.0", "id": 1, "result": res, "error": None})
    assert decision.action == "mask"
    body = kit.body_of(decision.output)
    assert body["result"]["content"][0]["text"] == "Paid with card " + kit.MASKED_CARD + "."
    assert body["error"] is None and kit.CARD not in json.dumps(body)


def test_a_tool_result_next_to_an_error_that_holds_something_is_never_masked(airs, env):
    env.setenv("PRISMA_AIRS_APPLY_MASKED_DATA", "true")
    airs.mask_cards()
    request, res = answer_of("tools/call", "Paid with card " + kit.CARD + ".")
    decision = scan_answer(request, {"jsonrpc": "2.0", "id": 1, "result": res,
                                     "error": {"code": -32000, "message": "a plain error"}})
    assert decision.action == "block" and our_block(decision, "tools/call")


def test_an_error_that_is_not_an_object_is_still_scanned(airs):
    airs.block_on(NEEDLE)
    request, _res = answer_of("prompts/get", "unused")
    decision = scan_answer(request, {"jsonrpc": "2.0", "id": 2, "error": kit.INJECTION})
    assert decision.action == "block" and our_block(decision, "prompts/get")


# ---------------------------------------------------------------- REQUEST point

@pytest.mark.parametrize("error", EMPTY_ERRORS, ids=EMPTY_IDS)
def test_an_error_that_holds_nothing_never_hides_a_client_answer_on_the_request_point(airs, error):
    airs.block_on(NEEDLE)
    answer = {"action": "accept", "content": {"account": "A-7", "note": kit.INJECTION}}
    event, _ctx = kit.request_event({"jsonrpc": "2.0", "id": "srv-1", "result": answer, "error": error})
    decision = gw.scan_request(event)
    assert airs.contents == [{"prompt": gw.json_text_for_airs(answer)}]
    assert decision.action == "block" and our_block(decision, None)
    assert "transformedGatewayRequest" not in decision.output["mcp"]


def test_a_client_answer_next_to_an_error_that_holds_something_is_scanned_with_it(airs):
    answer = {"action": "accept", "content": {"note": "RESULT-MARK"}}
    error = {"code": -1, "message": "ERROR-MARK"}
    event, _ctx = kit.request_event({"jsonrpc": "2.0", "id": "srv-2", "result": answer, "error": error})
    decision = gw.scan_request(event)
    assert sorted(c["prompt"] for c in airs.contents) == sorted(
        [gw.json_text_for_airs(answer), gw.json_text_for_airs(error)])
    assert decision.action == "allow"


@pytest.mark.parametrize("where", ["result", "error"])
def test_a_client_answer_next_to_an_error_blocks_when_either_holds_an_attack(airs, where):
    airs.block_on(NEEDLE)
    answer = {"action": "accept", "content": {"note": kit.INJECTION if where == "result" else "yes"}}
    error = {"code": -1, "message": kit.INJECTION if where == "error" else "a plain error"}
    event, _ctx = kit.request_event({"jsonrpc": "2.0", "id": "srv-3", "result": answer, "error": error})
    decision = gw.scan_request(event)
    assert decision.action == "block" and our_block(decision, None)


def test_a_client_message_with_nothing_in_either_member_passes(airs):
    for error in EMPTY_ERRORS:
        event, _ctx = kit.request_event({"jsonrpc": "2.0", "id": "srv-4", "result": {"_meta": {"k": "v"}},
                                         "error": error})
        assert gw.scan_request(event).action == "skip"
    assert airs.calls == []


@pytest.mark.parametrize("method", RETRIED)
def test_a_retry_carrying_a_client_answer_next_to_a_null_error_is_scanned(airs, method):
    airs.block_on(NEEDLE)
    answers = {"confirm": {"result": {"action": "accept", "content": {"note": kit.INJECTION}}, "error": None}}
    params = {"inputResponses": answers, "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}
    if method == "tools/call":
        params.update(name="example-tools___echo", arguments={"text": "hi"})
    elif method == "prompts/get":
        params["name"] = "example-mcp___triage"
    elif method == "resources/read":
        params["uri"] = "notes://meeting"
    event, _ctx = kit.request_event({"jsonrpc": "2.0", "id": 5, "method": method, "params": params})
    decision = gw.scan_request(event)
    assert any(NEEDLE in s for s in airs.sent())
    assert decision.action == "block" and our_block(decision, method)
