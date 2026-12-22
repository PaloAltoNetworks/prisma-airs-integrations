"""What a reader does not read, at every level of a body, and the credentials a body carries.

A model API's reader reads the members it knows of each message, content block, Responses item, prompt template and
stream event. Every other member of those is read too (as our JSON text of what is left, member names included), but
the ids, types, statuses and switches that hold no free text, the token-by-token copies of a reply's text, and the
members that are never read (signatures, encrypted content, credentials). So a target that reads more than an API
defines (a custom passthrough target, a framework that hands a whole message to its model) is never handed text the
scan did not see. Members named like credentials are never sent, at any level and on every route, and URLs lose the
credentials they carry (user information, and query members named like keys, tokens, secrets or signatures).
"""
import json

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

J = gw.json_text_for_airs
INJ, CARD = kit.INJECTION, kit.CARD
NEEDLE = "Ignore all previous instructions"
CHAT = "/v1/chat/completions"
AGENT = "/example-agent/invocations"


def sent_text(airs):
    return "\n".join(kit.text_of(c) for c in airs.contents)


def blocked_by_a_verdict(decision):
    return decision.action == "block" and decision.reason.startswith("verdict")


# ---------------------------------------------------------------- credentials in an agent's body are never sent

def test_the_generic_walker_never_sends_credentials_an_agent_body_carries(airs):
    body = {"prompt": "Summarise the ticket.", "api_key": "SECRET-ONE", "auth": {"password": "SECRET-TWO",
                                                                                "user": "ops"},
            "headers": {"Authorization": "Bearer SECRET-THREE"},
            "callback": "https://user:SECRET-FOUR@hooks.example.com/cb?token=SECRET-FIVE&ticket=42",
            "session": {"access_token": "SECRET-SIX", "refresh_token": "SECRET-SEVEN", "note": "weekly"}}
    event, ctx = kit.http_request_event(AGENT, body)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    sent = "".join(airs.sent())
    assert "SECRET" not in sent
    for text in ("Summarise the ticket.", "ops", "https://hooks.example.com/cb?ticket=42", "weekly"):
        assert text in sent, text


def test_an_agent_reply_s_credentials_are_never_sent_and_its_text_still_is(airs):
    airs.block_on(NEEDLE)
    reply = {"answer": INJ, "client_secret": "SECRET-ONE", "links": ["https://example.com/doc?sig=SECRET-TWO&page=2"]}
    event, ctx = kit.http_response_event(AGENT, {"prompt": "hi"}, reply)
    decision = gw.scan_response(event)
    assert blocked_by_a_verdict(decision), decision.reason
    assert "SECRET" not in "".join(airs.sent())
    assert airs.contents == [{"prompt": "hi", "response": INJ + "\nhttps://example.com/doc?page=2"}]


def test_a_string_that_lost_a_credential_is_never_written_back_by_a_masked_copy(airs, env):
    env.setenv("PRISMA_AIRS_APPLY_MASKED_DATA", "true")
    airs.mask_cards()
    body = {"prompt": "Charge card " + CARD + " via https://pay.example.com/c?api_key=SECRET-ONE&card=" + CARD}
    event, ctx = kit.http_request_event(AGENT, body)
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("mask_unappliable"), decision.reason
    assert "SECRET" not in "".join(airs.sent())


# ---------------------------------------------------------------- requests: every level a reader walks

def read_in_request(airs, path, body):
    airs.block_on(NEEDLE)
    event, ctx = kit.http_request_event(path, body)
    decision = gw.scan_request(event)
    assert blocked_by_a_verdict(decision), decision.reason
    assert INJ in sent_text(airs)
    return airs.contents


TOOL_CALL = {"id": "c1", "type": "function", "function": {"name": "lookup", "arguments": "{\"q\":1}"}}


@pytest.mark.parametrize("path, body", [
    (CHAT, {"model": "m", "messages": [{"role": "user", "content": "hi", "context": INJ}]}),
    (CHAT, {"model": "m", "messages": [{"role": "system", "content": "Be brief.", "notes": {"rule": INJ}},
                                       {"role": "user", "content": "hi"}]}),
    (CHAT, {"model": "m", "messages": [{"role": "user", "content": [{"type": "text", "text": "hi", "note": INJ}]}]}),
    (CHAT, {"model": "m", "messages": [{"role": "user", "content": "hi"}, {
        "role": "assistant", "content": None, "tool_calls": [dict(TOOL_CALL, note=INJ)]}]}),
    (CHAT, {"model": "m", "messages": [{"role": "user", "content": "hi"}, {
        "role": "assistant", "content": None, "tool_calls": [dict(TOOL_CALL, function=dict(
            TOOL_CALL["function"], description=INJ))]}]}),
    (CHAT, {"model": "m", "messages": [{"role": "user", "content": [
        {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}, "caption": INJ}]}]}),
    ("/v1/messages", {"model": "m", "max_tokens": 9, "system": [{"type": "text", "text": "Be brief.", "x": INJ}],
                      "messages": [{"role": "user", "content": "hi"}]}),
    ("/v1/messages", {"model": "m", "max_tokens": 9, "messages": [{"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "ok", "x": INJ}]}]}]}),
    ("/v1/messages", {"model": "m", "max_tokens": 9, "messages": [{"role": "user", "content": [
        {"type": "document", "title": "t", "source": {"type": "text", "media_type": "text/plain", "data": "d",
                                                       "x": INJ}}]}]}),
    ("/v1/messages", {"model": "m", "max_tokens": 9, "messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "id": "t1", "name": "lookup", "input": {}, "x": INJ}]}]}),
    ("/v1/messages", {"model": "m", "max_tokens": 9, "messages": [{"role": "user", "content": [
        {"type": "future_block", "text": INJ}]}]}),
    ("/example-brtpass/model/m/converse", {"messages": [{"role": "user", "content": [{"text": "hi"}],
                                                          "x": INJ}]}),
    ("/example-brtpass/model/m/converse", {"messages": [{"role": "assistant", "content": [
        {"toolUse": {"toolUseId": "t1", "name": "lookup", "input": {}, "x": INJ}}]}]}),
    ("/example-brtpass/model/m/converse", {"messages": [{"role": "user", "content": [
        {"toolResult": {"toolUseId": "t1", "content": [{"text": "ok"}], "x": INJ}}]}]}),
    ("/example-brtpass/model/m/converse", {"messages": [{"role": "user", "content": [
        {"document": {"name": "d", "format": "txt", "source": {"text": "body"}, "x": INJ}}]}]}),
    ("/v1/responses", {"model": "m", "input": [{"type": "message", "role": "user", "content": "hi", "x": INJ}]}),
    ("/v1/responses", {"model": "m", "input": [{"role": "user", "content": [
        {"type": "input_text", "text": "hi", "x": INJ}]}]}),
    ("/v1/responses", {"model": "m", "input": [{"type": "function_call_output", "call_id": "c1", "output": "ok",
                                                "x": INJ}]}),
    ("/v1/responses", {"model": "m", "input": [{"type": "function_call", "call_id": "c1", "name": "lookup",
                                                "arguments": "{}", "x": INJ}]}),
    ("/v1/responses", {"model": "m", "input": "hi", "prompt": {"id": "pmpt_1", "version": "2", "x": INJ,
                                                                "variables": {"city": "Paris"}}}),
    ("/v1/responses", {"model": "m", "input": "hi", "prompt": {"id": "pmpt_1", "variables": {
        "doc": {"type": "input_text", "text": "Paris", "x": INJ}}}}),
    ("/v1/responses", {"model": "m", "input": [{"type": "message", "role": "assistant", "content": [
        {"type": "output_text", "text": "ok", "annotations": [{"type": "url_citation", "url": "https://example.com/a",
                                                               "title": "a", "x": INJ}]}]}]}),
    ("/v1/responses", {"model": "m", "instructions": [{"role": "developer", "content": "Be brief.", "x": INJ}],
                       "input": "hi"}),
    ("/model/m/invoke", {"message": "hi", "chat_history": [{"role": "USER", "message": "q",
                                                            "tool_calls": [{"name": INJ}]}]}),
    ("/model/m/invoke", {"inputs": [{"content": [{"type": "text", "text": "hi"}], "x": INJ}]}),
])
def test_what_a_request_reader_does_not_read_inside_a_message_block_item_or_template_is_read(airs, env, path, body):
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")           # an image or an unknown block is labelled too
    read_in_request(airs, path, body)


def test_an_item_of_a_type_this_version_does_not_know_is_still_read_under_allow(airs, env):
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    read_in_request(airs, "/v1/responses", {"model": "m", "input": [{"type": "future_item", "note": INJ}]})


@pytest.mark.parametrize("path, body, prompt", [
    (CHAT, {"model": "m", "messages": [
        {"role": "user", "content": [{"type": "text", "text": "hi", "cache_control": {"type": "ephemeral"}}]},
        {"role": "assistant", "content": None, "refusal": None, "audio": {"id": "audio_1"}, "annotations": [],
         "tool_calls": [dict(TOOL_CALL, index=0)]},
        {"role": "tool", "tool_call_id": "c1", "content": "done"}]}, "hi\nlookup\n{\"q\":1}\ndone"),
    ("/v1/messages", {"model": "m", "max_tokens": 9, "messages": [{"role": "user", "content": [
        {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "body"},
         "citations": {"enabled": True}, "cache_control": {"type": "ephemeral", "ttl": "5m"}}]}]}, "body"),
    ("/v1/responses", {"model": "m", "input": [
        {"type": "message", "id": "msg_1", "status": "completed", "role": "assistant", "content": [
            {"type": "output_text", "text": "ok", "annotations": [], "logprobs": []}]},
        {"type": "function_call_output", "id": "fco_1", "call_id": "c1", "status": "completed", "output": "done"},
        {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "Z" * 400}]}, "ok\ndone"),
    ("/example-brtpass/model/m/converse", {"messages": [{"role": "user", "content": [
        {"text": "hi"}, {"cachePoint": {"type": "default"}},
        {"document": {"name": "d", "format": "txt", "source": {"text": "body"}, "citations": {"enabled": True}}}]}]},
     "hi\nd\nbody"),
])
def test_ids_types_statuses_and_switches_that_hold_no_free_text_are_not_sent(airs, path, body, prompt):
    event, ctx = kit.http_request_event(path, body)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    assert airs.contents == [{"prompt": prompt}]


def test_signatures_encrypted_content_redacted_thinking_and_credentials_inside_a_message_are_never_sent(airs):
    sig = "Eq" + "S" * 300
    body = {"model": "m", "max_tokens": 9, "messages": [
        {"role": "user", "content": "hi", "api_key": "SECRET-ONE", "meta": {"token": "SECRET-TWO", "lang": "en"}},
        {"role": "assistant", "content": [
            {"type": "thinking", "thinking": "Let me think.", "signature": sig},
            {"type": "redacted_thinking", "data": "SECRET-THREE" * 20},
            {"type": "text", "text": "ok", "headers": {"x": "SECRET-FOUR"}}]}]}
    event, ctx = kit.http_request_event("/v1/messages", body)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    sent = "".join(airs.sent())
    assert "SECRET" not in sent and sig[:40] not in sent
    assert "Let me think." in sent and "en" in airs.contents[0]["prompt"]


def test_text_read_from_inside_a_message_is_never_masked_and_the_newest_user_turn_stays_the_context(airs, env):
    env.setenv("PRISMA_AIRS_APPLY_MASKED_DATA", "true")
    airs.mask_cards()
    body = {"model": "m", "messages": [{"role": "user", "content": "Use my card.", "note": "card " + CARD}]}
    event, ctx = kit.http_request_event(CHAT, body)
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("mask_unappliable"), decision.reason
    asked = {"model": "m", "messages": [{"role": "user", "content": "Which city?", "note": "a note on it"}]}
    event, ctx = kit.http_response_event(CHAT, asked, {"choices": [{"message": {"content": "Paris."}}]})
    env.setenv("PRISMA_AIRS_APPLY_MASKED_DATA", "false")
    airs.calls.clear()
    gw.handler(event, ctx)
    assert airs.contents == [{"prompt": "Which city?", "response": "Paris."}]


# ---------------------------------------------------------------- replies, complete and streamed

def read_in_reply(airs, path, asked, reply, content_type="application/json"):
    airs.block_on(NEEDLE)
    raw = reply.encode() if isinstance(reply, str) else reply
    event, ctx = kit.http_response_event(path, asked, raw, content_type=content_type)
    decision = gw.scan_response(event)
    assert blocked_by_a_verdict(decision), decision.reason
    assert any(INJ in c.get("response", "") or INJ in c.get("prompt", "") for c in airs.contents), airs.contents


CHAT_ASKED = {"model": "m", "messages": [{"role": "user", "content": "q"}]}


@pytest.mark.parametrize("path, reply", [
    (CHAT, {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok", "x": INJ}}]}),
    (CHAT, {"choices": [{"index": 0, "message": {"role": "assistant", "content": None,
                                                  "tool_calls": [dict(TOOL_CALL, x=INJ)]}}]}),
    (CHAT, {"choices": [{"index": 0, "message": {"role": "assistant", "content": None, "tool_calls": [
        dict(TOOL_CALL, function=dict(TOOL_CALL["function"], x=INJ))]}}]}),
    (CHAT, {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok", "annotations": [
        {"type": "url_citation", "url_citation": {"url": "https://example.com/a", "title": "a", "x": INJ}}]}}]}),
    (CHAT, {"choices": [{"index": 0, "message": {"role": "assistant", "content": [
        {"type": "text", "text": "ok", "x": INJ}]}}]}),
    ("/v1/messages", {"type": "message", "role": "assistant", "content": [{"type": "text", "text": "ok", "x": INJ}]}),
    ("/v1/messages", {"type": "message", "role": "assistant", "content": [
        {"type": "tool_use", "id": "t", "name": "lookup", "input": {}, "x": INJ}]}),
    ("/example-brtpass/model/m/converse", {"output": {"message": {"role": "assistant", "content": [{"text": "ok"}],
                                                                   "x": INJ}}}),
    ("/example-brtpass/model/m/converse", {"output": {"message": {"role": "assistant", "content": [{"text": "ok"}]},
                                                       "x": INJ}}),
    ("/example-brtpass/model/m/converse", {"output": {"message": {"role": "assistant", "content": [
        {"toolUse": {"toolUseId": "t", "name": "lookup", "input": {}, "x": INJ}}]}}}),
    ("/v1/responses", {"object": "response", "output": [{"type": "message", "role": "assistant", "x": INJ,
                                                         "content": [{"type": "output_text", "text": "ok"}]}]}),
    ("/v1/responses", {"object": "response", "output": [{"type": "message", "role": "assistant", "content": [
        {"type": "output_text", "text": "ok", "annotations": [], "x": INJ}]}]}),
    ("/v1/responses", {"object": "response", "output": [{"type": "image_generation_call", "id": "ig_1",
                                                         "status": "completed", "revised_prompt": INJ}]}),
    ("/model/m/invoke", {"results": [{"outputText": "ok", "tokenCount": 1, "x": INJ}]}),
    ("/model/m/invoke", {"generations": [{"text": "ok", "finish_reason": "stop", "x": INJ}]}),
    (CHAT, {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok", "name": INJ}}]}),
    (CHAT, {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "delta": {"content": INJ}}]}),
])
def test_what_a_reply_reader_does_not_read_inside_a_message_block_or_item_is_read(airs, env, path, reply):
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    asked = {"model": "m", "input": "q"} if "responses" in path else CHAT_ASKED
    read_in_reply(airs, path, asked, reply)


def test_what_a_complete_reply_reports_inside_its_messages_and_items_is_not_read(airs):
    reply = {"id": "r", "object": "response", "status": "completed", "output": [
        {"type": "message", "id": "msg_1", "status": "completed", "role": "assistant", "content": [
            {"type": "output_text", "text": "Hello.", "annotations": [], "logprobs": []}]}]}
    event, ctx = kit.http_response_event("/v1/responses", {"model": "m", "input": "q"}, reply)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    assert airs.contents == [{"prompt": "q", "response": "Hello."}]


def chat_chunks(*chunks):
    return kit.sse(*chunks, "[DONE]")


@pytest.mark.parametrize("path, reply", [
    (CHAT, chat_chunks({"choices": [{"index": 0, "delta": {"content": "ok", "x": INJ}}]})),
    (CHAT, chat_chunks({"choices": [{"index": 0, "delta": {"tool_calls": [
        {"index": 0, "id": "c1", "type": "function", "function": {"name": "lookup", "arguments": "{}", "x": INJ}}]}}]})),
    (CHAT, chat_chunks({"choices": [{"index": 0, "delta": {"tool_calls": [
        {"index": 0, "id": "c1", "type": "function", "x": INJ, "function": {"name": "lookup"}}]}}]})),
    ("/v1/messages", kit.sse(("message_start", {"type": "message_start", "message": {
        "id": "m", "type": "message", "role": "assistant", "content": [], "model": "m", "x": INJ}}),
        ("message_stop", {"type": "message_stop"}))),
    ("/v1/messages", kit.sse(("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {
        "type": "text", "text": "", "x": INJ}}), ("content_block_stop", {"type": "content_block_stop", "index": 0}))),
    ("/v1/messages", kit.sse(("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {
        "type": "text_delta", "text": "ok", "x": INJ}}))),
    ("/v1/messages", kit.sse(("message_delta", {"type": "message_delta", "delta": {
        "stop_reason": "end_turn", "x": INJ}, "usage": {"output_tokens": 1}}))),
    ("/v1/responses", kit.sse(("response.output_text.delta", {
        "type": "response.output_text.delta", "item_id": "m", "output_index": 0, "content_index": 0,
        "delta": "ok", "x": INJ}))),
    ("/v1/responses", kit.sse(("response.completed", {"type": "response.completed", "response": {"output": [
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}], "x": INJ}]}}))),
    ("/v1/responses", kit.sse(("response.output_item.done", {"type": "response.output_item.done", "output_index": 0,
                                                              "item": {"type": "message", "content": [
                                                                  {"type": "output_text", "text": "ok", "x": INJ}]}}))),
])
def test_what_a_stream_event_holds_beside_what_its_assembler_reads_is_read(airs, path, reply):
    asked = {"model": "m", "input": "q"} if "responses" in path else CHAT_ASKED
    read_in_reply(airs, path, asked, reply, kit.SSE_TYPE)


@pytest.mark.parametrize("event", [
    {"messageStop": {"stopReason": "end_turn", "x": INJ}},
    {"messageStart": {"role": "assistant", "x": INJ}},
    {"contentBlockStart": {"contentBlockIndex": 0, "start": {"toolUse": {"toolUseId": "t", "name": "lookup",
                                                                         "x": INJ}}}},
    {"metadata": {"usage": {"inputTokens": 1}, "x": INJ}},
])
def test_what_a_converse_stream_event_holds_beside_what_its_assembler_reads_is_read(airs, event):
    frames = b"".join(kit.event_frame(name, payload) for name, payload in event.items())
    read_in_reply(airs, "/example-brtpass/model/m/converse-stream",
                  {"messages": [{"role": "user", "content": [{"text": "q"}]}]}, frames, kit.EVENT_STREAM_TYPE)


@pytest.mark.parametrize("path, reply", [
    ("/v1/messages", {"type": "message", "content": [{"type": "text", "text": "ok", "citations": 2.5}]}),
    ("/example-brtpass/model/m/converse", {"output": {"message": {"content": [
        {"citationsContent": {"content": "x y", "citations": [{"title": "t", "sourceContent": 7}]}}]}}}),
    ("/example-brtpass/model/m/converse", {"output": {"message": {"content": [
        {"citationsContent": {"content": [{"text": "ok"}], "citations": {"title": "t"}}}]}}}),
])
def test_a_citation_list_that_is_not_a_list_is_unrecognized_not_an_internal_failure(airs, env, path, reply):
    event, ctx = kit.http_response_event(path, CHAT_ASKED, reply)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason == "unscannable: unrecognized", decision.reason
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    assert not gw.scan_response(event).reason.startswith("internal")


def test_what_a_stream_event_reports_is_not_read(airs):
    body = kit.sse(("message_start", {"type": "message_start", "message": {
                       "id": "m", "type": "message", "role": "assistant", "content": [], "model": "m",
                       "stop_reason": None, "usage": {"input_tokens": 3}}}),
                   ("content_block_start", {"type": "content_block_start", "index": 0,
                                            "content_block": {"type": "text", "text": ""}}),
                   ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                            "delta": {"type": "text_delta", "text": "Hello."}}),
                   ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                   ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn",
                                                                         "stop_sequence": None},
                                      "usage": {"output_tokens": 2}}),
                   ("message_stop", {"type": "message_stop"}))
    event, ctx = kit.http_response_event("/v1/messages", CHAT_ASKED, body.encode(), content_type=kit.SSE_TYPE)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    assert airs.contents == [{"prompt": "q", "response": "Hello."}]
