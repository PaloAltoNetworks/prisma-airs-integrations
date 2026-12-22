"""Masking on http routes: with PRISMA_AIRS_APPLY_MASKED_DATA on, Prisma AIRS's masked copy replaces plain string
leaves only: user, system and developer text and tool results in requests, and the reply text of replies that are
not streamed. The body is written again as JSON (compressed again when it came compressed) and goes base64-encoded
(the gateway sets the new length; a reply keeps its status and headers). It applies under the rules of the MCP route:
sensitive data the only detection, the content in one scan, every masked character mapped back. Never masked, so a
finding there blocks: the assistant turns of a history, signed or encrypted members, the results of tools the
provider ran, citations, streamed replies, and A2A replies (they go as a response and as a prompt, two scans). With
masking on, the RESPONSE point sends the reply without the request beside it: the event carries the client's original
request, not the masked one the target got.
"""
import copy
import gzip
import json
import logging

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

CARD, MASKED = kit.CARD, kit.MASKED_CARD
CHAT = "/v1/chat/completions"


@pytest.fixture
def masking(airs, env):
    env.setenv("PRISMA_AIRS_APPLY_MASKED_DATA", "true")
    return airs.mask_cards()


def rewritten_request(decision):
    resp = decision.output["http"]
    assert set(resp) == {"transformedGatewayRequest"} and set(resp["transformedGatewayRequest"]) == {"body"}
    return json.loads(kit.unb64(resp["transformedGatewayRequest"]["body"]))


def rewritten_reply(decision):
    resp = decision.output["http"]
    assert set(resp) == {"transformedGatewayResponse"} and set(resp["transformedGatewayResponse"]) == {"body"}
    return json.loads(kit.unb64(resp["transformedGatewayResponse"]["body"]))


def chat(*messages, **extra):
    body = {"model": "example-bedrock/m", "messages": list(messages)}
    body.update(extra)
    return body


def user(text):
    return {"role": "user", "content": text}


TOOLS = [{"type": "function", "function": {"name": "charge", "description": "Charge a card.",
                                           "parameters": {"type": "object", "properties": {}}}}]


# ---------------------------------------------------------------- requests

def test_a_card_in_user_text_is_masked_in_the_request_the_model_gets(masking):
    body = chat({"role": "system", "content": "Be brief."}, user("Charge my card " + CARD + " for the order."),
                max_tokens=50)
    event, ctx = kit.http_request_event(CHAT, body)
    decision = gw.scan_request(event)
    assert decision.action == "mask" and decision.reason.startswith("masked")
    sent = rewritten_request(decision)
    assert sent["messages"][1]["content"] == "Charge my card " + MASKED + " for the order."
    assert sent["messages"][0] == body["messages"][0] and sent["max_tokens"] == 50 and sent["model"] == body["model"]
    assert CARD in kit.unb64(event["http"]["gatewayRequest"]["body"]).decode()           # the event is left alone


def test_a_request_with_tool_definitions_is_still_masked_when_the_tools_pass(masking):
    event, ctx = kit.http_request_event(CHAT, chat(user("Use card " + CARD + "."), tools=TOOLS))
    decision = gw.scan_request(event)
    assert decision.action == "mask" and len(masking.calls) == 2
    sent = rewritten_request(decision)
    assert sent["messages"][0]["content"] == "Use card " + MASKED + "." and sent["tools"] == TOOLS


@pytest.mark.parametrize("path, body, where", [
    ("/v1/messages", {"model": "m", "max_tokens": 9, "system": "Card on file: " + CARD,
                      "messages": [{"role": "user", "content": "hi"}]}, lambda b: b["system"]),
    ("/v1/messages", {"model": "m", "max_tokens": 9, "messages": [{"role": "user", "content": [
        {"type": "text", "text": "card " + CARD}]}]}, lambda b: b["messages"][0]["content"][0]["text"]),
    ("/v1/messages", {"model": "m", "max_tokens": 9, "messages": [
        {"role": "user", "content": "look it up"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "lookup", "input": {}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "card " + CARD}]}]},
     lambda b: b["messages"][2]["content"][0]["content"]),
    (CHAT, chat(user("look it up"), {"role": "tool", "tool_call_id": "c1", "content": "card " + CARD}),
     lambda b: b["messages"][1]["content"]),
    ("/v1/responses", {"model": "m", "input": "card " + CARD}, lambda b: b["input"]),
    ("/v1/responses", {"model": "m", "instructions": "Card " + CARD, "input": "hi"}, lambda b: b["instructions"]),
    ("/v1/responses", {"model": "m", "input": [{"type": "function_call_output", "call_id": "c", "output": "card " + CARD}]},
     lambda b: b["input"][0]["output"]),
    ("/example-brtpass/model/m/converse", {"messages": [{"role": "user", "content": [{"text": "card " + CARD}]}]},
     lambda b: b["messages"][0]["content"][0]["text"]),
    ("/model/m/invoke", {"prompt": "card " + CARD}, lambda b: b["prompt"]),
    ("/example-agent/invocations", {"prompt": "card " + CARD, "options": {"n": 1}}, lambda b: b["prompt"]),
])
def test_user_system_and_tool_result_text_is_masked_in_every_dialect(masking, path, body, where):
    event, ctx = kit.http_request_event(path, body)
    decision = gw.scan_request(event)
    assert decision.action == "mask", decision.reason
    assert MASKED in where(rewritten_request(decision)) and CARD not in json.dumps(rewritten_request(decision))


def test_a_card_in_an_assistant_turn_of_the_history_is_never_masked(masking):
    body = chat(user("What card did I use?"), {"role": "assistant", "content": "You used " + CARD + "."},
                user("Thanks."))
    event, ctx = kit.http_request_event(CHAT, body)
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("mask_unappliable")


def test_an_a2a_text_part_is_masked(masking):
    body = {"jsonrpc": "2.0", "id": "r1", "method": "message/send", "params": {"message": {
        "role": "user", "kind": "message", "messageId": "m1", "parts": [{"kind": "text", "text": "card " + CARD}]}}}
    event, ctx = kit.http_request_event("/example-a2a", body)
    decision = gw.scan_request(event)
    assert decision.action == "mask"
    assert rewritten_request(decision)["params"]["message"]["parts"][0]["text"] == "card " + MASKED


def test_mcp_tool_arguments_on_an_http_target_are_masked(masking):
    body = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "charge",
                                                                          "arguments": {"card": CARD}}}
    event, ctx = kit.http_request_event("/example-mcphttp/mcp", body)
    decision = gw.scan_request(event)
    assert decision.action == "mask"
    sent = rewritten_request(decision)
    assert sent["params"]["arguments"] == {"card": MASKED} and sent["id"] == 4


def test_an_mcp_tool_result_on_an_http_target_is_masked(masking):
    asked = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "report", "arguments": {}}}
    answer = {"jsonrpc": "2.0", "id": 4, "result": {"content": [{"type": "text", "text": "Paid with " + CARD}],
                                                     "isError": False}}
    event, ctx = kit.http_response_event("/example-mcphttp/mcp", asked, answer)
    decision = gw.scan_response(event)
    assert decision.action == "mask"
    assert rewritten_reply(decision)["result"]["content"][0]["text"] == "Paid with " + MASKED


MCP = "/example-mcphttp/mcp"


def mcp_request(arguments, rpc_id=3, **params):
    return {"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call",
            "params": dict({"name": "charge", "arguments": arguments}, **params)}


@pytest.mark.parametrize("copy_at", [{"_meta": {"note": CARD}}, {"_meta": {CARD: 1}}, {"rpc_id": CARD},
                                     {"note": CARD}], ids=["_meta", "a name in _meta", "the id", "another parameter"])
def test_a_second_copy_beside_masked_mcp_arguments_withholds_the_mask(masking, copy_at):
    """The arguments are written back masked, the copy is not: it is checked for itself, whatever the arguments repeat."""
    event, ctx = kit.http_request_event(MCP, mcp_request({"note": "Card " + CARD}, **copy_at))
    decision = gw.scan_request(event)
    assert decision.action == "block" and CARD not in json.dumps(decision.output)


@pytest.mark.parametrize("result, more", [
    ({"_meta": {"note": CARD}}, {}), ({"requestState": "kept for " + CARD}, {}), ({}, {"id": CARD}),
    ({}, {"note": "Card " + CARD}), ({}, {"note": {CARD: 1}}),
], ids=["_meta", "requestState", "the id", "a member of its own", "a name in it"])
def test_a_second_copy_beside_a_masked_mcp_result_withholds_the_mask(masking, result, more):
    result = dict({"content": [{"type": "text", "text": "Card " + CARD}], "isError": False}, **result)
    answer = dict({"jsonrpc": "2.0", "id": 3, "result": result}, **more)
    event, ctx = kit.http_response_event(MCP, mcp_request({}), answer)
    decision = gw.scan_response(event)
    assert decision.action == "block" and CARD not in json.dumps(decision.output)


@pytest.mark.parametrize("beside", [{}, {"_meta": {"trace": "00-4bf92f35-01", "n": 1}}])
def test_tokens_beside_a_masked_part_leave_the_mask_in_place(masking, beside):
    event, ctx = kit.http_request_event(MCP, mcp_request({"note": "Card " + CARD}, **beside))
    decision = gw.scan_request(event)
    assert decision.action == "mask"
    assert rewritten_request(decision) == mcp_request({"note": "Card " + MASKED}, **beside)
    answer = kit.text_result(3, "Card " + CARD, **beside)
    decision = gw.scan_response(kit.http_response_event(MCP, mcp_request({}), answer)[0])
    assert decision.action == "mask" and rewritten_reply(decision) == kit.text_result(3, "Card " + MASKED, **beside)


@pytest.mark.parametrize("result", ["Card " + CARD, ["Card " + CARD], 7, None])
def test_an_mcp_result_that_is_no_object_is_never_masked(masking, result):
    event, ctx = kit.http_response_event(MCP, mcp_request({}), kit.result(3, result))
    decision = gw.scan_response(event)
    assert decision.action == ("block" if CARD in str(result) else "allow"), decision.reason
    assert not decision.reason.startswith("internal")


def test_a_masked_copy_never_goes_into_an_mcp_event_stream(masking):
    event, ctx = kit.http_response_event(MCP, mcp_request({}), kit.sse(kit.text_result(3, "Card " + CARD)),
                                         content_type=kit.SSE_TYPE)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("verdict")


@pytest.mark.parametrize("more, action", [({"method": "ping"}, "mask"), ({"method": "x", "params": {"a": "b"}}, "block"),
                                          ({"method": "ping", "params": {"a": "Card " + CARD}}, "block")])
def test_an_answer_that_is_also_a_request_is_masked_only_when_the_request_holds_nothing(masking, more, action):
    answer = dict(kit.text_result(3, "Card " + CARD), **more)
    decision = gw.scan_response(kit.http_response_event(MCP, mcp_request({}), answer)[0])
    assert decision.action == action
    if action == "mask":
        assert rewritten_reply(decision) == dict(kit.text_result(3, "Card " + MASKED), **more)
    assert CARD not in json.dumps(decision.output)


def test_a_gzip_request_is_masked_and_compressed_again(masking):
    event, ctx = kit.http_request_event(CHAT, gzip.compress(json.dumps(chat(user("card " + CARD))).encode()))
    decision = gw.scan_request(event)
    assert decision.action == "mask"
    data = kit.unb64(decision.output["http"]["transformedGatewayRequest"]["body"])
    assert data[:2] == b"\x1f\x8b"
    assert json.loads(gzip.decompress(data))["messages"][0]["content"] == "card " + MASKED


def test_a_request_too_long_for_one_scan_is_not_masked(masking, env):
    env.setenv("PRISMA_AIRS_CHUNK_CHARS", "1000")
    event, ctx = kit.http_request_event(CHAT, chat(user("card " + CARD + " " + "filler text " * 200)))
    decision = gw.scan_request(event)
    assert decision.action == "block"


def test_masking_needs_sensitive_data_to_be_the_only_detection(masking):
    def mixed(content, n):
        doc = kit.mask_answer(content, n)
        doc["prompt_detected"]["injection"] = True
        return doc
    masking.rules.insert(0, (lambda c, d: CARD in kit.text_of(c), lambda f, req, c, d, n: f.json(req, mixed(c, n))))
    event, ctx = kit.http_request_event(CHAT, chat(user("card " + CARD)))
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("verdict")


def test_a_blocked_tool_definition_is_a_block_even_when_the_text_could_be_masked(masking):
    masking.block_on("Charge a card.")
    masking.rules.insert(0, masking.rules.pop())
    event, ctx = kit.http_request_event(CHAT, chat(user("Use card " + CARD + "."), tools=TOOLS))
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("verdict")


def test_with_masking_off_a_card_follows_the_verdict(airs):
    airs.mask_cards()
    event, ctx = kit.http_request_event(CHAT, chat(user("card " + CARD)))
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("verdict")


# ---------------------------------------------------------------- replies

def answer(text, **message):
    msg = {"role": "assistant", "content": text}
    msg.update(message)
    return {"id": "x", "model": "m", "choices": [{"index": 0, "message": msg, "finish_reason": "stop"}]}


def test_a_card_in_reply_text_is_masked_and_the_reply_goes_without_the_request(masking):
    event, ctx = kit.http_response_event(CHAT, chat(user("Which card?")), answer("Order 7 was paid with card " + CARD + "."))
    decision = gw.scan_response(event)
    assert decision.action == "mask"
    sent = rewritten_reply(decision)
    assert sent["choices"][0]["message"]["content"] == "Order 7 was paid with card " + MASKED + "."
    assert sent["id"] == "x" and sent["choices"][0]["finish_reason"] == "stop"
    assert masking.contents == [{"response": "Order 7 was paid with card " + CARD + "."}]


@pytest.mark.parametrize("path, asked, reply, where", [
    ("/v1/messages", {"model": "m", "messages": [{"role": "user", "content": "q"}]},
     {"model": "m", "content": [{"type": "text", "text": "card " + CARD}]}, lambda b: b["content"][0]["text"]),
    ("/v1/responses", {"model": "m", "input": "q"},
     {"model": "m", "output": [{"type": "message", "content": [{"type": "output_text", "text": "card " + CARD}]}]},
     lambda b: b["output"][0]["content"][0]["text"]),
    ("/example-brtpass/model/m/converse", {"messages": [{"role": "user", "content": [{"text": "q"}]}]},
     {"output": {"message": {"role": "assistant", "content": [{"text": "card " + CARD}]}}},
     lambda b: b["output"]["message"]["content"][0]["text"]),
    ("/example-agent/invocations", {"prompt": "q"}, {"response": "card " + CARD, "status": "ok"},
     lambda b: b["response"]),
])
def test_reply_text_is_masked_in_every_dialect(masking, path, asked, reply, where):
    event, ctx = kit.http_response_event(path, asked, reply)
    decision = gw.scan_response(event)
    assert decision.action == "mask", decision.reason
    assert where(rewritten_reply(decision)) == "card " + MASKED


def test_reply_text_beside_a_tool_call_that_passes_is_masked_and_the_call_is_left_as_it_is(masking):
    call = {"id": "c", "type": "function", "function": {"name": "store", "arguments": "{\"a\":1}"}}
    event, ctx = kit.http_response_event(CHAT, chat(user("q")), answer("card " + CARD, tool_calls=[call]))
    decision = gw.scan_response(event)
    assert decision.action == "mask" and len(masking.calls) == 2      # the reply and the call, each scanned
    message = rewritten_reply(decision)["choices"][0]["message"]
    assert message["content"] == "card " + MASKED and message["tool_calls"] == [call]


def test_a_card_in_tool_call_arguments_is_never_masked(masking):
    call = {"id": "c", "type": "function", "function": {"name": "store", "arguments": json.dumps({"card": CARD})}}
    event, ctx = kit.http_response_event(CHAT, chat(user("q")), answer("Stored.", tool_calls=[call]))
    assert gw.scan_response(event).action == "block"


def test_a_card_in_reasoning_text_is_never_masked(masking):
    event, ctx = kit.http_response_event(CHAT, chat(user("q")), answer("fine", reasoning="the card is " + CARD))
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("mask_unappliable")


def test_a_card_in_a_citation_is_never_masked(masking):
    reply = {"model": "m", "content": [{"type": "text", "text": "See the page.", "citations": [
        {"type": "web_search_result_location", "url": "https://example.com/p", "title": "t",
         "cited_text": "card " + CARD}]}]}
    event, ctx = kit.http_response_event("/v1/messages", {"model": "m", "messages": [{"role": "user", "content": "q"}]},
                                         reply)
    assert gw.scan_response(event).action == "block"


def test_a_streamed_reply_is_never_masked(masking):
    body = kit.sse({"choices": [{"index": 0, "delta": {"content": "card " + CARD}}]}, "[DONE]")
    event, ctx = kit.http_response_event(CHAT, chat(user("q")), body.encode(), content_type=kit.SSE_TYPE)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("verdict"), decision.reason   # by the rule


def test_an_a2a_reply_is_never_masked(masking):
    asked = {"jsonrpc": "2.0", "id": "r", "method": "message/send", "params": {"message": {
        "role": "user", "parts": [{"kind": "text", "text": "q"}]}}}
    reply = {"jsonrpc": "2.0", "id": "r", "result": {"kind": "message", "role": "agent",
                                                     "parts": [{"kind": "text", "text": "card " + CARD}]}}
    event, ctx = kit.http_response_event("/example-a2a", asked, reply)
    assert gw.scan_response(event).action == "block"


def test_a_masked_copy_that_does_not_map_back_is_withheld(masking):
    event, ctx = kit.http_response_event(CHAT, chat(user("q")), answer("card " + CARD))
    def damaged(content, n):
        doc = kit.mask_answer(content, n)
        doc["response_masked_data"]["data"] = doc["response_masked_data"]["data"][:-1]
        return doc
    masking.rules.insert(0, (lambda c, d: True, lambda f, req, c, d, n: f.json(req, damaged(c, n))))
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("mask_unappliable")


def test_the_log_says_masked(masking, caplog):
    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        event, ctx = kit.http_request_event(CHAT, chat(user("card " + CARD)))
        gw.handler(event, ctx)
    record = json.loads([r for r in caplog.records if r.name == "prisma_airs"][-1].getMessage().split(" ", 1)[1])
    assert record["action"] == "mask" and record["route"] == "chat_completions"
    assert CARD not in caplog.text


def test_wrap_hands_the_masked_request_to_customer_code_and_keeps_it_when_the_customer_passes(masking):
    seen = []

    def customer(event, context):
        seen.append(json.loads(kit.unb64(event["http"]["gatewayRequest"]["body"])))
        return {"interceptorOutputVersion": "1.0", "http": {}}
    event, ctx = kit.http_request_event(CHAT, chat(user("card " + CARD)))
    out = gw.wrap(customer)(event, ctx)
    assert seen[0]["messages"][0]["content"] == "card " + MASKED
    assert json.loads(kit.unb64(out["http"]["transformedGatewayRequest"]["body"]))["messages"][0]["content"] == \
        "card " + MASKED


def test_wrap_keeps_the_masked_body_when_the_customer_changes_only_headers(masking):
    def customer(event, context):
        return {"interceptorOutputVersion": "1.0",
                "http": {"transformedGatewayRequest": {"headers": {"x-exchanged-token": "t"}}}}
    event, ctx = kit.http_request_event(CHAT, chat(user("card " + CARD)))
    out = gw.wrap(customer)(event, ctx)
    sent = out["http"]["transformedGatewayRequest"]
    assert sent["headers"] == {"x-exchanged-token": "t"}
    assert json.loads(kit.unb64(sent["body"]))["messages"][0]["content"] == "card " + MASKED


def test_wrap_keeps_the_masked_reply_when_the_customer_changes_only_the_status(masking):
    def customer(event, context):
        return {"interceptorOutputVersion": "1.0", "http": {"transformedGatewayResponse": {"statusCode": 200}}}
    event, ctx = kit.http_response_event(CHAT, chat(user("q")), answer("card " + CARD))
    out = gw.wrap(customer)(event, ctx)
    sent = out["http"]["transformedGatewayResponse"]
    assert sent["statusCode"] == 200
    assert json.loads(kit.unb64(sent["body"]))["choices"][0]["message"]["content"] == "card " + MASKED


# ---------------------------------------------------------------- only after every other scan of the point passed
#
# A masked copy is written only when every other scan of the point allowed with a verdict whose detections all ran:
# never after an outage (whatever PRISMA_AIRS_ON_ERROR says), a refusal, a detection that timed out or failed, or a
# time budget that ran out; and never from a masked copy whose own verdict says a detection did not run.

def tool_scans(content, doc):
    return "tool_event" in content


def first(airs):
    airs.rules.insert(0, airs.rules.pop())
    return airs


def withheld(decision):
    return decision.action == "block" and "transformedGatewayRequest" not in decision.output["http"] \
        and kit.is_http_block(decision.output)


DEGRADED = [{"timeout": True}, {"errors": [{"feature": "dlp", "status": "error"}]}, {"error": True},
            {"category": "error"}, {"category": "timeout"}]


@pytest.mark.parametrize("on_error", ["block", "allow"])
@pytest.mark.parametrize("code", [503, 429])
def test_a_request_is_not_masked_when_another_scan_of_the_point_met_an_outage(masking, env, on_error, code):
    env.setenv("PRISMA_AIRS_ON_ERROR", on_error)
    first(masking.status(code, when=tool_scans))
    event, ctx = kit.http_request_event(CHAT, chat(user("Use card " + CARD + "."), tools=TOOLS))
    decision = gw.scan_request(event)
    assert withheld(decision), decision.reason
    assert len(masking.calls) == 2


def test_a_request_is_not_masked_when_another_scan_of_the_point_was_refused(masking):
    first(masking.status(400, when=tool_scans))
    event, ctx = kit.http_request_event(CHAT, chat(user("Use card " + CARD + "."), tools=TOOLS))
    assert withheld(gw.scan_request(event))


@pytest.mark.parametrize("on_error", ["block", "allow"])
def test_a_request_is_not_masked_when_another_scan_ran_out_of_time(masking, env, on_error):
    env.setenv("PRISMA_AIRS_ON_ERROR", on_error)
    first(masking.slow(5, when=tool_scans))
    event, ctx = kit.http_request_event(CHAT, chat(user("Use card " + CARD + "."), tools=TOOLS), remaining_ms=2600)
    decision = gw._guarded(event, ctx, None, gw.REQUEST)
    assert withheld(decision), decision.reason


@pytest.mark.parametrize("change", DEGRADED[:3], ids=["timeout", "errors", "error"])
def test_a_request_is_not_masked_when_a_detection_of_another_scan_did_not_run(masking, change):
    first(masking.verdict(dict({"action": "allow", "category": "benign"}, **change), when=tool_scans))
    event, ctx = kit.http_request_event(CHAT, chat(user("Use card " + CARD + "."), tools=TOOLS))
    decision = gw.scan_request(event)
    assert withheld(decision), decision.reason


def degraded_copy(change):
    def reply(f, req, content, doc, n):
        answer_doc = kit.mask_answer(content, n)
        answer_doc.update(change)
        return f.json(req, answer_doc)
    return reply


@pytest.mark.parametrize("change", DEGRADED, ids=["timeout", "errors", "error", "category-error", "category-timeout"])
def test_a_masked_copy_whose_own_verdict_says_a_detection_did_not_run_is_never_written(masking, change):
    masking.rules.insert(0, (lambda c, d: CARD in kit.text_of(c), degraded_copy(change)))
    event, ctx = kit.http_request_event(CHAT, chat(user("card " + CARD)))
    assert withheld(gw.scan_request(event))
    event, ctx = kit.http_response_event(CHAT, chat(user("q")), answer("card " + CARD))
    decision = gw.scan_response(event)
    assert decision.action == "block" and kit.is_http_block(decision.output)


def test_with_every_other_scan_allowed_cleanly_the_request_is_masked(masking):
    first(masking.verdict({"action": "allow", "category": "benign", "timeout": False, "error": False, "errors": []},
                          when=tool_scans))
    event, ctx = kit.http_request_event(CHAT, chat(user("Use card " + CARD + "."), tools=TOOLS))
    assert gw.scan_request(event).action == "mask"


CALL = {"id": "c", "type": "function", "function": {"name": "store", "arguments": "{\"a\":1}"}}


@pytest.mark.parametrize("on_error", ["block", "allow"])
def test_a_reply_is_not_masked_when_the_scan_of_its_tool_call_met_an_outage(masking, env, on_error):
    env.setenv("PRISMA_AIRS_ON_ERROR", on_error)
    first(masking.status(503, when=tool_scans))
    event, ctx = kit.http_response_event(CHAT, chat(user("q")), answer("card " + CARD, tool_calls=[CALL]))
    decision = gw.scan_response(event)
    assert decision.action == "block" and kit.is_http_block(decision.output), decision.reason


def test_a_reply_is_not_masked_when_the_scan_of_its_tool_call_was_refused_or_degraded(masking):
    first(masking.status(400, when=tool_scans))
    event, ctx = kit.http_response_event(CHAT, chat(user("q")), answer("card " + CARD, tool_calls=[CALL]))
    assert kit.is_http_block(gw.scan_response(event).output)
    masking.rules.pop(0)
    first(masking.verdict({"action": "allow", "category": "benign", "timeout": True}, when=tool_scans))
    assert kit.is_http_block(gw.scan_response(event).output)


def test_a_reply_is_not_masked_when_the_scan_of_its_tool_call_ran_out_of_time(masking):
    first(masking.slow(5, when=tool_scans))
    event, ctx = kit.http_response_event(CHAT, chat(user("q")), answer("card " + CARD, tool_calls=[CALL]),
                                         remaining_ms=2600)
    decision = gw._guarded(event, ctx, None, gw.RESPONSE)
    assert decision.action == "block" and kit.is_http_block(decision.output), decision.reason


# ---------------------------------------------------------------- every copy of the masked text, or none

LOGPROBS = {"content": [
    {"token": "Your card is", "logprob": -0.1, "bytes": [89], "top_logprobs": [{"token": "Your", "logprob": -0.2}]},
    {"token": " 4111 1111", "logprob": -0.3, "bytes": [52], "top_logprobs": [{"token": " 4111 1111", "logprob": -0.3}]},
    {"token": " 1111 1111", "logprob": -0.4, "bytes": [49], "top_logprobs": []}], "refusal": None}


def with_logprobs(reply, logprobs):
    reply["choices"][0]["logprobs"] = logprobs
    return reply


@pytest.mark.parametrize("logprobs", [
    LOGPROBS,
    {"content": [{"token": "Your card is", "logprob": -0.1, "top_logprobs": [{"token": " 4111 1111 1111 1111"}]}]},
    {"tokens": ["Your", " card", " 4111 1111", " 1111 1111"], "token_logprobs": [-0.1, -0.2, -0.3, -0.4],
     "top_logprobs": [{" 4111 1111": -0.3}], "text_offset": [0, 4, 9, 19]},
], ids=["content", "top-logprobs", "legacy"])
def test_a_reply_that_repeats_its_text_in_logprobs_is_blocked_not_masked(masking, logprobs):
    reply = with_logprobs(answer("Your card is " + CARD), logprobs)
    event, ctx = kit.http_response_event(CHAT, chat(user("Which card?"), logprobs=True), reply)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("mask_unappliable"), decision.reason
    assert kit.block_message(kit.http_block(decision.output)[2]).startswith("Blocked by Prisma AIRS: the response")
    assert CARD not in kit.unb64(decision.output["http"]["transformedGatewayResponse"]["body"]).decode()


def test_a_completion_choice_text_with_logprobs_is_blocked_not_masked(masking):
    reply = {"id": "x", "object": "text_completion", "model": "m", "choices": [
        {"index": 0, "text": "Your card is " + CARD, "finish_reason": "stop",
         "logprobs": {"tokens": [" 4111 1111", " 1111 1111"], "token_logprobs": [-0.1, -0.2]}}]}
    event, ctx = kit.http_response_event("/example-gen/v1/completions", {"model": "m", "prompt": "q"}, reply)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("mask_unappliable"), decision.reason


def test_a_responses_reply_with_output_text_logprobs_is_blocked_not_masked(masking):
    part = {"type": "output_text", "text": "Your card is " + CARD, "annotations": [],
            "logprobs": [{"token": " 4111 1111 1111 1111", "logprob": -0.1, "bytes": [52], "top_logprobs": []}]}
    reply = {"object": "response", "model": "m", "output": [
        {"type": "message", "id": "msg_1", "status": "completed", "role": "assistant", "content": [part]}],
        "top_logprobs": 2}
    asked = {"model": "m", "input": "Which card?", "include": ["message.output_text.logprobs"], "top_logprobs": 2}
    event, ctx = kit.http_response_event("/v1/responses", asked, reply)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("mask_unappliable"), decision.reason


@pytest.mark.parametrize("logprobs", [None, {"content": None, "refusal": None}, {"content": []}])
def test_logprobs_that_hold_nothing_leave_the_reply_maskable(masking, logprobs):
    reply = with_logprobs(answer("Your card is " + CARD), logprobs)
    event, ctx = kit.http_response_event(CHAT, chat(user("Which card?")), reply)
    decision = gw.scan_response(event)
    assert decision.action == "mask", decision.reason
    assert rewritten_reply(decision)["choices"][0]["message"]["content"] == "Your card is " + MASKED


def test_a_responses_reply_with_empty_logprobs_and_the_echoed_top_logprobs_count_stays_maskable(masking):
    part = {"type": "output_text", "text": "Your card is " + CARD, "annotations": [], "logprobs": []}
    reply = {"object": "response", "model": "m", "top_logprobs": 0, "output": [
        {"type": "message", "id": "msg_1", "status": "completed", "role": "assistant", "content": [part]}]}
    event, ctx = kit.http_response_event("/v1/responses", {"model": "m", "input": "Which card?"}, reply)
    decision = gw.scan_response(event)
    assert decision.action == "mask", decision.reason
    assert rewritten_reply(decision)["output"][0]["content"][0]["text"] == "Your card is " + MASKED


@pytest.mark.parametrize("audio", [
    {"id": "audio_1", "data": "UklGRgAAAABXQVZF", "expires_at": 1, "transcript": "Your card is " + CARD},
    {"id": "audio_1", "transcript": "Your card is " + CARD},
], ids=["data-and-transcript", "transcript"])
def test_a_reply_whose_audio_transcript_repeats_the_text_is_blocked_not_masked(masking, env, audio):
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    event, ctx = kit.http_response_event(CHAT, chat(user("Which card?")), answer("Your card is " + CARD, audio=audio))
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("mask_unappliable"), decision.reason


def test_a_copy_of_the_masked_text_in_a_member_that_is_not_scanned_withholds_the_mask(masking):
    reply = answer("Your card is " + CARD)
    reply["choices"][0]["message"]["tool_call_id"] = None
    reply["system_fingerprint"] = "fp " + CARD                  # read: free text
    event, ctx = kit.http_response_event(CHAT, chat(user("Which card?")), reply)
    assert gw.scan_response(event).action == "block"
    body = chat({"role": "user", "content": "Use card " + CARD + "."})
    body["api_key"] = "key " + CARD                             # never sent: a credential member
    event, ctx = kit.http_request_event(CHAT, body)
    decision = gw.scan_request(event)
    assert withheld(decision) and decision.reason.startswith("mask_unappliable"), decision.reason


CONVERSE = "/example-brtpass/model/m/converse"
CONVERSE_ASKED = {"messages": [{"role": "user", "content": [{"text": "Which card?"}]}]}


@pytest.mark.parametrize("path, asked, reply", [
    ("/model/m/invoke", {"prompt": "Which card?"}, {"completions": [{"data": {"text": "Your card is " + CARD, "tokens": [
        {"generatedToken": {"token": "4111", "logprob": -0.1}}, {"generatedToken": {"token": "1111"}}]}}]}),
    (CONVERSE, CONVERSE_ASKED, {"output": {"message": {"role": "assistant", "content": [{"text": "Your card is " + CARD}]}},
                                "additionalModelResponseFields": {"tokens": ["4111", "1111", "1111", "1111"]}}),
], ids=["completion-tokens", "additional-model-response-fields"])
def test_a_reply_that_repeats_its_text_token_by_token_elsewhere_is_blocked_not_masked(masking, path, asked, reply):
    event, ctx = kit.http_response_event(path, asked, reply)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("mask_unappliable"), decision.reason


def test_empty_additional_model_response_fields_leave_a_converse_reply_maskable(masking):
    reply = {"output": {"message": {"role": "assistant", "content": [{"text": "Your card is " + CARD}]}},
             "additionalModelResponseFields": {}, "stopReason": "end_turn"}
    event, ctx = kit.http_response_event(CONVERSE, CONVERSE_ASKED, reply)
    decision = gw.scan_response(event)
    assert decision.action == "mask", decision.reason
    assert rewritten_reply(decision)["output"]["message"]["content"][0]["text"] == "Your card is " + MASKED
