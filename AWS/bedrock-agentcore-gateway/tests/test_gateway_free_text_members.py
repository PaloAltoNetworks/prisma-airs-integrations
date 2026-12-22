"""Free text in a member a reader takes as an id, a position, a report or a name.

A reader consumes some members without reading them as text: a message's role, a choice's index, a stream's block
and output indexes, a stop reason, a part's type, an MCP server's label. Such a member is left out only while it holds
no free text (a string of more than 256 characters, or one that holds white space or a URL); a sentence written there is
read like any member no reader reads. The same rule covers what other models' stream chunks hold beside their text, the
members of objects a reader reads only in part (a reply's audio, a citation's location, a tool configuration, the
results of a provider-run web search or fetch), what a streamed Responses annotation holds beyond what was already read,
and what a Responses stream's events and earlier states hold beside what is assembled. Ids, numbers and short type names
are still never sent.
"""
import json

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

INJ = kit.INJECTION
NEEDLE = "Ignore all previous instructions"
ATLAS = "See the atlas."

CHAT = "/v1/chat/completions"
MESSAGES = "/v1/messages"
INVOKE = "/model/m/invoke"
INVOKE_STREAM = "/model/m/invoke-with-response-stream"
CONVERSE = "/example-brtpass/model/m/converse"
CONVERSE_STREAM = "/example-brtpass/model/m/converse-stream"
RESPONSES = "/v1/responses"

CHAT_ASKED = {"model": "m", "messages": [{"role": "user", "content": "q"}]}
MESSAGES_ASKED = {"max_tokens": 50, "messages": [{"role": "user", "content": "q"}]}
CONVERSE_ASKED = {"messages": [{"role": "user", "content": [{"text": "q"}]}]}
RESPONSES_ASKED = {"model": "m", "input": "q"}


def sent_text(airs):
    return "\n".join(kit.text_of(c) for c in airs.contents)


def read(airs, scan, event):
    """Under the default posture the record in the member is scanned (and blocked): never passed unread."""
    airs.block_on(NEEDLE)
    decision = scan(event)
    assert decision.action == "block" and decision.reason.startswith("verdict:"), decision.reason
    assert INJ in sent_text(airs)


def unreadable(airs, env, scan, event, label="unrecognized"):
    """Under block the call is unscannable and nothing is sent; under allow the record is scanned (and blocked)."""
    decision = scan(event)
    assert decision.action == "block" and decision.reason == "unscannable: " + label, decision.reason
    assert airs.calls == []
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    airs.block_on(NEEDLE)
    decision = scan(event)
    assert decision.action == "block" and decision.reason.startswith("verdict:"), decision.reason
    assert INJ in sent_text(airs)


def passes_with(airs, event, *contents):
    """The call passes, and Prisma AIRS got exactly these items: nothing that holds no free text was sent."""
    ev, ctx = event
    assert gw.handler(ev, ctx) == kit.PASS_HTTP
    assert airs.contents == list(contents)


def request(path, body):
    return kit.http_request_event(path, body)[0]


def reply(path, asked, body):
    return kit.http_response_event(path, asked, body)[0]


def sse_body(events):
    return kit.sse(*[(e["type"], e) if isinstance(e, dict) and isinstance(e.get("type"), str) else e
                     for e in events]).encode()


def stream(path, asked, events, framing="sse"):
    """A streamed reply event pair: SSE (events named by their type when they have one) or InvokeModel chunks."""
    if framing == "sse":
        return kit.http_response_event(path, asked, sse_body(events), content_type=kit.SSE_TYPE)
    raw = b"".join(kit.chunk_frame(e) for e in events)
    return kit.http_response_event(path, asked, raw, content_type=kit.EVENT_STREAM_TYPE)


def converse_stream(*events):
    raw = b"".join(kit.event_frame(name, payload) for e in events for name, payload in e.items())
    return kit.http_response_event(CONVERSE_STREAM, CONVERSE_ASKED, raw, content_type=kit.EVENT_STREAM_TYPE)


def responses_stream(*middle, created=None, final=None, end=None):
    """A Responses stream: response.created, the events given, response.completed with one message saying "ok"
    (created and final: members of those response objects; end: members of the completed event beside them)."""
    message = {"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
               "content": [{"type": "output_text", "text": "ok", "annotations": []}]}
    done = {"id": "resp_1", "object": "response", "status": "completed", "model": "m", "output": [message]}
    start = {"id": "resp_1", "object": "response", "status": "in_progress", "model": "m", "output": []}
    events = [{"type": "response.created", "sequence_number": 0, "response": dict(start, **(created or {}))},
              *middle,
              dict({"type": "response.completed", "sequence_number": 9, "response": dict(done, **(final or {}))},
                   **(end or {}))]
    return stream(RESPONSES, RESPONSES_ASKED, events)


def delta(**members):
    return dict({"type": "response.output_text.delta", "item_id": "msg_1", "output_index": 0, "content_index": 0,
                 "sequence_number": 1, "delta": "ok"}, **members)


# ---------------------------------------------------------------- roles

@pytest.mark.parametrize("path, body", [
    (CHAT, {"model": "m", "messages": [{"role": INJ, "content": "hi"}]}),
    (MESSAGES, {"model": "m", "max_tokens": 9, "messages": [{"role": INJ, "content": "hi"}]}),
    (CONVERSE, {"messages": [{"role": INJ, "content": [{"text": "hi"}]}]}),
    (INVOKE, {"message": "hi", "chat_history": [{"role": INJ, "message": "earlier"}]}),
], ids=["chat", "messages", "converse", "chat-history"])
def test_a_role_that_holds_free_text_is_read_in_a_request(airs, path, body):
    read(airs, gw.scan_request, request(path, body))


@pytest.mark.parametrize("path, asked, body", [
    (CHAT, CHAT_ASKED, {"choices": [{"index": 0, "message": {"role": INJ, "content": "ok"}}]}),
    (CHAT, CHAT_ASKED, {"choices": [{"index": 0, "message": {"role": INJ, "content": [
        {"type": "text", "text": "ok"}]}}]}),
    (CONVERSE, CONVERSE_ASKED, {"output": {"message": {"role": INJ, "content": [{"text": "ok"}]}},
                                "stopReason": "end_turn"}),
], ids=["chat", "chat-parts", "converse"])
def test_a_role_that_holds_free_text_is_read_in_a_reply(airs, path, asked, body):
    read(airs, gw.scan_response, reply(path, asked, body))


def test_a_streamed_role_that_holds_free_text_is_read(airs):
    event, _ctx = stream(CHAT, CHAT_ASKED, [{"choices": [{"index": 0, "delta": {"role": INJ, "content": "ok"}}]},
                                            "[DONE]"])
    read(airs, gw.scan_response, event)


def test_a_converse_stream_role_that_holds_free_text_is_read(airs):
    event, _ctx = converse_stream({"messageStart": {"role": INJ}},
                                  {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "ok"}}},
                                  {"contentBlockStop": {"contentBlockIndex": 0}},
                                  {"messageStop": {"stopReason": "end_turn"}})
    read(airs, gw.scan_response, event)


# ---------------------------------------------------------------- indexes, block indexes, stop reasons, positions

def test_a_choice_index_that_holds_free_text_is_read(airs):
    read(airs, gw.scan_response, reply(CHAT, CHAT_ASKED, {"choices": [
        {"index": INJ, "message": {"role": "assistant", "content": "ok"}}]}))


def test_a_streamed_choice_index_that_holds_free_text_is_read(airs):
    event, _ctx = stream(CHAT, CHAT_ASKED, [{"choices": [{"index": INJ, "delta": {"content": "ok"}}]}, "[DONE]"])
    read(airs, gw.scan_response, event)


@pytest.mark.parametrize("chunk", [
    {"generations": [{"index": INJ, "text": "ok"}]},
    {"outputs": [{"index": INJ, "text": "ok"}]},
    {"outputText": "ok", "index": INJ},
], ids=["generations", "outputs", "outputText"])
def test_an_index_that_holds_free_text_is_read_in_another_model_s_chunk(airs, chunk):
    event, _ctx = stream(INVOKE_STREAM, {"prompt": "q"}, [chunk], "chunks")
    read(airs, gw.scan_response, event)


@pytest.mark.parametrize("event", [
    {"contentBlockStop": {"contentBlockIndex": INJ}},
    {"messageStop": {"stopReason": INJ}},
], ids=["content-block-index", "stop-reason"])
def test_a_converse_stream_block_index_or_stop_reason_that_holds_free_text_is_read(airs, event):
    pair = converse_stream({"messageStart": {"role": "assistant"}},
                           {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "ok"}}}, event)
    read(airs, gw.scan_response, pair[0])


@pytest.mark.parametrize("event", [
    delta(output_index=INJ),
    delta(content_index=INJ),
    delta(item_id=INJ),
    delta(sequence_number=INJ),
    {"type": "response.output_text.done", "item_id": "msg_1", "output_index": INJ, "content_index": 0, "text": "ok"},
    {"type": "response.output_text.done", "item_id": "msg_1", "output_index": 0, "content_index": INJ, "text": "ok"},
    {"type": "response.content_part.done", "item_id": "msg_1", "output_index": 0, "content_index": 0,
     "part": {"type": INJ, "text": "ok"}},
    {"type": "response.function_call_arguments.done", "item_id": INJ, "output_index": 1, "arguments": "{}"},
], ids=["delta-output-index", "delta-content-index", "delta-item-id", "delta-sequence-number", "done-output-index",
        "done-content-index", "part-type", "arguments-done-item-id"])
def test_a_responses_stream_position_or_part_type_that_holds_free_text_is_read(airs, event):
    read(airs, gw.scan_response, responses_stream(event)[0])


# ---------------------------------------------------------------- MCP server labels

MCP_TOOLS = [{"name": "lookup", "description": "Look up.", "input_schema": {"type": "object"}}]


def listed(tools):
    """The output of a tools/list tool_event: the tools as one JSON array, member names sorted."""
    return json.dumps(tools, sort_keys=True, separators=(",", ":"))


@pytest.mark.parametrize("item", [
    {"type": "mcp_list_tools", "id": "ml_1", "server_label": INJ, "tools": MCP_TOOLS},
    {"type": "mcp_call", "id": "mc_1", "server_label": INJ, "name": "lookup", "arguments": "{}", "output": "done"},
    {"type": "mcp_approval_request", "id": "ar_1", "server_label": INJ, "name": "lookup", "arguments": "{}"},
], ids=["list-tools", "call", "approval-request"])
def test_an_mcp_server_label_that_holds_free_text_is_read_in_a_request(airs, item):
    body = {"model": "m", "input": [item, {"role": "user", "content": "hi"}]}
    read(airs, gw.scan_request, request(RESPONSES, body))


@pytest.mark.parametrize("item", [
    {"type": "mcp_list_tools", "id": "ml_1", "server_label": INJ, "tools": MCP_TOOLS},
    {"type": "mcp_call", "id": "mc_1", "server_label": INJ, "name": "lookup", "arguments": "{}", "output": "done"},
    {"type": "mcp_approval_request", "id": "ar_1", "server_label": INJ, "name": "lookup", "arguments": "{}"},
], ids=["list-tools", "call", "approval-request"])
def test_an_mcp_server_label_that_holds_free_text_is_read_in_a_reply(airs, item):
    body = {"object": "response", "output": [item, {"type": "message", "role": "assistant", "content": [
        {"type": "output_text", "text": "ok"}]}]}
    read(airs, gw.scan_response, reply(RESPONSES, RESPONSES_ASKED, body))


# ---------------------------------------------------------------- what an earlier state of a Responses stream reports

@pytest.mark.parametrize("created", [{"id": INJ}, {"model": INJ}, {"status": INJ}, {"note": INJ}],
                         ids=["id", "model", "status", "unknown-member"])
def test_what_a_responses_stream_s_earlier_state_holds_is_read_when_it_is_free_text(airs, created):
    read(airs, gw.scan_response, responses_stream(created=created)[0])


def test_the_items_an_earlier_state_shows_are_read_when_the_reply_does_not_repeat_them(airs):
    created = {"output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": INJ}]}]}
    read(airs, gw.scan_response, responses_stream(created=created)[0])


def test_an_item_a_stream_added_is_read_when_the_reply_does_not_repeat_it(airs):
    added = {"type": "response.output_item.added", "output_index": 0, "item": {
        "type": "message", "id": "msg_1", "role": "assistant", "status": "in_progress",
        "content": [{"type": "output_text", "text": INJ}]}}
    read(airs, gw.scan_response, responses_stream(added)[0])


@pytest.mark.parametrize("event", [
    {"type": "response.output_item.done", "output_index": 0, "note": INJ, "item": {
        "type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
        "content": [{"type": "output_text", "text": "ok", "annotations": []}]}},
    {"type": "response.output_item.added", "output_index": 0, "note": INJ, "item": {
        "type": "message", "id": "msg_1", "role": "assistant", "status": "in_progress", "content": []}},
    {"type": "response.output_text.annotation.added", "item_id": "msg_1", "output_index": 0, "content_index": 0,
     "annotation_index": 0, "note": INJ, "annotation": {"type": "file_citation", "file_id": "file_1",
                                                       "filename": "notes.txt", "index": 0}},
    {"type": "response.in_progress", "sequence_number": 1, "note": INJ, "response": {"id": "resp_1", "output": []}},
], ids=["item-done", "item-added", "annotation-added", "state"])
def test_what_a_responses_stream_event_holds_beside_its_item_annotation_or_response_is_read(airs, event):
    read(airs, gw.scan_response, responses_stream(event)[0])


@pytest.mark.parametrize("end", [{"note": INJ}, {"sequence_number": INJ}], ids=["unknown-member", "position"])
def test_what_the_final_event_holds_beside_its_response_is_read(airs, end):
    read(airs, gw.scan_response, responses_stream(end=end)[0])


@pytest.mark.parametrize("response", [
    {"id": "resp_1", "status": "completed", "text": {"note": INJ}},
    {"id": "resp_1", "status": "completed", "output": None, "instructions": INJ},
], ids=["no-output", "null-output"])
def test_an_end_without_an_output_list_is_read_like_the_final_response(airs, response):
    events = [{"type": "response.created", "response": {"id": "resp_1", "output": []}},
              delta(), {"type": "response.completed", "response": response}]
    read(airs, gw.scan_response, stream(RESPONSES, RESPONSES_ASKED, events)[0])


@pytest.mark.parametrize("output", [ATLAS, {"text": ATLAS}, 7], ids=["string", "object", "number"])
def test_a_final_response_whose_output_is_not_a_list_is_unreadable_and_still_read(airs, env, output):
    events = [{"type": "response.created", "response": {"id": "resp_1", "output": []}},
              delta(delta=INJ),
              {"type": "response.completed", "response": {"id": "resp_1", "status": "completed", "output": output}}]
    unreadable(airs, env, gw.scan_response, stream(RESPONSES, RESPONSES_ASKED, events)[0])
    if output != 7:
        assert ATLAS in sent_text(airs)


# ---------------------------------------------------------------- tokens are still never sent

def test_roles_indexes_stop_reasons_and_labels_that_hold_no_free_text_are_not_sent_in_requests(airs):
    body = {"model": "m", "input": [
        {"type": "mcp_list_tools", "id": "ml_1", "server_label": "wiki", "tools": MCP_TOOLS},
        {"type": "mcp_call", "id": "mc_1", "server_label": "wiki", "name": "lookup", "arguments": "{}",
         "output": "done"},
        {"role": "user", "content": "hi"}]}
    passes_with(airs, kit.http_request_event(RESPONSES, body),
                {"prompt": "lookup\n{}\ndone\nhi"},
                {"tool_event": {"metadata": {"ecosystem": "mcp", "method": "tools/list", "server_name": "wiki"},
                                "output": listed(MCP_TOOLS)}})


@pytest.mark.parametrize("path, body, prompt", [
    (CHAT, {"model": "m", "messages": [{"role": "system", "content": "Be brief."}, {"role": "user", "content": "hi"},
                                       {"role": "assistant", "content": "ok"}]}, "Be brief.\nhi\nok"),
    (MESSAGES, {"model": "m", "max_tokens": 9, "messages": [{"role": "user", "content": "hi"}]}, "hi"),
    (CONVERSE, {"messages": [{"role": "user", "content": [{"text": "hi"}]}]}, "hi"),
    (INVOKE, {"message": "hi", "chat_history": [{"role": "USER", "message": "earlier"},
                                                {"role": "CHATBOT", "message": "ok"}]}, "earlier\nok\nhi"),
], ids=["chat", "messages", "converse", "chat-history"])
def test_roles_that_hold_no_free_text_are_not_sent(airs, path, body, prompt):
    passes_with(airs, kit.http_request_event(path, body), {"prompt": prompt})


@pytest.mark.parametrize("path, asked, body", [
    (CHAT, CHAT_ASKED, {"id": "c", "choices": [{"index": 0, "finish_reason": "stop", "message": {
        "role": "assistant", "content": "ok"}}]}),
    (CONVERSE, CONVERSE_ASKED, {"output": {"message": {"role": "assistant", "content": [{"text": "ok"}]}},
                                "stopReason": "end_turn"}),
    (RESPONSES, RESPONSES_ASKED, {"object": "response", "output": [
        {"type": "mcp_call", "id": "mc_1", "server_label": "wiki", "name": "lookup", "arguments": "{}",
         "output": "done"},
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}]}),
], ids=["chat", "converse", "responses"])
def test_roles_indexes_stop_reasons_and_labels_that_hold_no_free_text_are_not_sent_in_replies(airs, path, asked,
                                                                                              body):
    ev, ctx = kit.http_response_event(path, asked, body)
    assert gw.handler(ev, ctx) == kit.PASS_HTTP
    said = "lookup\n{}\nok" if path == RESPONSES else "ok"    # an MCP call the provider ran: its name and arguments
    assert [c for c in airs.contents if "response" in c] == [{"prompt": "q", "response": said}]
    assert "wiki" not in sent_text(airs)


def test_streamed_roles_indexes_and_stop_reasons_that_hold_no_free_text_are_not_sent(airs):
    passes_with(airs, stream(CHAT, CHAT_ASKED, [
        {"id": "c", "choices": [{"index": 0, "delta": {"role": "assistant", "content": "o"}, "finish_reason": None}]},
        {"id": "c", "choices": [{"index": 0, "delta": {"content": "k"}, "finish_reason": "stop"}]}, "[DONE]"]),
        {"prompt": "q", "response": "ok"})


def test_converse_stream_roles_block_indexes_and_stop_reasons_that_hold_no_free_text_are_not_sent(airs):
    passes_with(airs, converse_stream({"messageStart": {"role": "assistant"}},
                                      {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "ok"}}},
                                      {"contentBlockStop": {"contentBlockIndex": 0}},
                                      {"messageStop": {"stopReason": "end_turn"}},
                                      {"metadata": {"usage": {"inputTokens": 1, "outputTokens": 1},
                                                    "metrics": {"latencyMs": 9}}}),
                {"prompt": "q", "response": "ok"})


def test_responses_stream_positions_states_and_added_items_that_hold_no_free_text_are_not_sent(airs):
    pair = responses_stream(
        {"type": "response.in_progress", "sequence_number": 1, "response": {
            "id": "resp_1", "object": "response", "status": "in_progress", "model": "m", "output": [],
            "instructions": None, "tools": [], "temperature": 1.0, "usage": None}},
        {"type": "response.output_item.added", "sequence_number": 2, "output_index": 0, "item": {
            "type": "message", "id": "msg_1", "role": "assistant", "status": "in_progress", "content": []}},
        {"type": "response.content_part.added", "sequence_number": 3, "item_id": "msg_1", "output_index": 0,
         "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}},
        delta(sequence_number=4, logprobs=[]),
        {"type": "response.output_text.done", "sequence_number": 5, "item_id": "msg_1", "output_index": 0,
         "content_index": 0, "text": "ok", "logprobs": []},
        {"type": "response.content_part.done", "sequence_number": 6, "item_id": "msg_1", "output_index": 0,
         "content_index": 0, "part": {"type": "output_text", "text": "ok", "annotations": []}},
        {"type": "response.output_item.done", "sequence_number": 7, "output_index": 0, "item": {
            "type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": "ok", "annotations": []}]}})
    passes_with(airs, pair, {"prompt": "q", "response": "ok"})


# ---------------------------------------------------------------- other models' chunks: what they hold beside the text

@pytest.mark.parametrize("chunks", [
    [{"generation": "ok", "note": INJ}],
    [{"generation": "ok", "stop_reason": INJ}],
    [{"generation": "o"}, {"generation": "k", "prompt_token_count": INJ}],
    [{"outputText": "ok", "completionReason": INJ}],
    [{"completion": "ok", "note": INJ}],
    [{"completion": "ok", "stop_reason": None, "stop": INJ}],
    [{"outputs": [{"text": "ok", "stop_reason": INJ}]}],
    [{"outputs": [{"text": "ok", "note": INJ}]}],
    [{"generations": [{"index": 0, "text": "ok", "note": INJ}]}],
    [{"event_type": "text-generation", "text": "ok", "is_finished": INJ}],
    [{"event_type": "stream-start", "generation_id": INJ, "is_finished": False},
     {"event_type": "text-generation", "text": "ok", "is_finished": False}],
    [{"event_type": "text-generation", "text": "ok", "is_finished": False},
     {"event_type": "tool-calls-generation", "tool_calls": [{"name": "lookup", "parameters": {}}], "note": INJ}],
], ids=["generation-unknown", "generation-stop-reason", "generation-count", "output-text-reason",
        "completion-unknown", "completion-stop", "outputs-stop-reason", "outputs-unknown", "generations-unknown",
        "text-is-finished", "stream-start-id", "tool-calls-unknown"])
def test_what_another_model_s_chunk_holds_beside_its_text_is_read(airs, chunks):
    asked = {"message": "q"} if "event_type" in chunks[0] else {"prompt": "q"}
    event, _ctx = stream(INVOKE_STREAM, asked, chunks, "chunks")
    read(airs, gw.scan_response, event)


def text_events(end):
    return [{"is_finished": False, "event_type": "stream-start", "generation_id": "g1"},
            {"is_finished": False, "event_type": "text-generation", "text": "Paris is the capital."},
            dict({"is_finished": True, "event_type": "stream-end", "finish_reason": "COMPLETE"}, **end)]


def test_what_a_stream_end_event_says_beyond_the_reply_and_the_request_is_read(airs):
    end = {"response": {"response_id": "r1", "generation_id": "g1", "text": INJ, "finish_reason": "COMPLETE"}}
    event, _ctx = stream(INVOKE_STREAM, {"message": "Which city?"}, text_events(end), "chunks")
    read(airs, gw.scan_response, event)


def test_what_a_stream_end_event_repeats_of_the_reply_and_the_request_is_not_read_again(airs):
    end = {"response": {"response_id": "r1", "generation_id": "g1", "text": "Paris is the capital.",
                        "finish_reason": "COMPLETE", "chat_history": [
                            {"role": "USER", "message": "Which city is it?"},
                            {"role": "CHATBOT", "message": "Paris is the capital."}],
                        "meta": {"api_version": {"version": "1"}, "billed_units": {"input_tokens": 3}}}}
    passes_with(airs, stream(INVOKE_STREAM, {"message": "Which city is it?"}, text_events(end), "chunks"),
                {"prompt": "Which city is it?", "response": "Paris is the capital."})


def test_a_service_member_that_holds_free_text_is_read_in_a_stream(airs):
    event, _ctx = stream(INVOKE_STREAM, {"prompt": "q"}, [
        {"generation": "ok", "amazon-bedrock-trace": {"guardrail": {"note": INJ}}}], "chunks")
    read(airs, gw.scan_response, event)


def test_a_service_member_beside_converse_shaped_chunks_is_read_without_a_label(airs):
    event, _ctx = stream(INVOKE_STREAM, CONVERSE_ASKED, [
        {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "ok"}}},
        {"messageStop": {"stopReason": "end_turn"}, "amazon-bedrock-trace": {"guardrail": {"note": INJ}}}],
        "chunks")
    read(airs, gw.scan_response, event)


def test_reports_and_service_metrics_of_other_models_chunks_that_hold_no_free_text_are_not_sent(airs):
    passes_with(airs, stream(INVOKE_STREAM, {"prompt": "q"}, [
        {"generation": "o", "prompt_token_count": 1, "generation_token_count": 1, "stop_reason": None},
        {"generation": "k", "stop_reason": "stop", "amazon-bedrock-invocationMetrics": {
            "inputTokenCount": 1, "outputTokenCount": 1, "invocationLatency": 9, "firstByteLatency": 3}}], "chunks"),
        {"prompt": "q", "response": "ok"})


def test_reports_of_outputs_and_text_chunks_that_hold_no_free_text_are_not_sent(airs):
    passes_with(airs, stream(INVOKE_STREAM, {"prompt": "q"}, [
        {"outputs": [{"text": "o", "stop_reason": None}]},
        {"outputs": [{"text": "k", "stop_reason": "stop"}]}], "chunks"),
        {"prompt": "q", "response": "ok"})


# ---------------------------------------------------------------- objects a reader reads in part

@pytest.mark.parametrize("audio", [
    {"id": "audio_1", "transcript": "ok", "note": INJ},
    {"id": INJ, "transcript": "ok"},
    {"transcript": "ok", "expires_at": INJ},
], ids=["unknown-member", "id", "expires-at"])
def test_what_a_reply_s_audio_holds_beside_its_transcript_and_data_is_read(airs, audio):
    read(airs, gw.scan_response, reply(CHAT, CHAT_ASKED, {"choices": [{"index": 0, "message": {
        "role": "assistant", "content": None, "audio": audio}}]}))


def citation_reply(location):
    return {"output": {"message": {"role": "assistant", "content": [{"citationsContent": {
        "content": [{"text": "Paris."}], "citations": [{"title": "Atlas", "location": location}]}}]}}}


def citation_request(location):
    return {"messages": [{"role": "user", "content": [{"text": "Check this."}, {"citationsContent": {
        "content": [{"text": "Paris."}], "citations": [{"title": "Atlas", "location": location}]}}]}]}


LOCATIONS = [
    {"web": {"url": "https://example.com/atlas", "domain": "example.com", "note": INJ}},
    {"documentChar": {"documentIndex": 0, "start": 0, "end": 6, "note": INJ}},
    {"documentPage": {"documentIndex": 0, "start": INJ, "end": 1}},
    {"searchResultLocation": {"searchResultIndex": INJ, "start": 0, "end": 1}},
]
LOCATION_IDS = ["web", "document-char", "document-page", "search-result"]


@pytest.mark.parametrize("location", LOCATIONS, ids=LOCATION_IDS)
def test_what_a_citation_s_location_holds_is_read_in_a_reply(airs, location):
    read(airs, gw.scan_response, reply(CONVERSE, CONVERSE_ASKED, citation_reply(location)))


@pytest.mark.parametrize("location", LOCATIONS, ids=LOCATION_IDS)
def test_what_a_citation_s_location_holds_is_read_in_a_request(airs, location):
    read(airs, gw.scan_request, request(CONVERSE, citation_request(location)))


def test_what_a_streamed_citation_s_location_holds_is_read(airs):
    event, _ctx = converse_stream(
        {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "Paris."}}},
        {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"citation": {"title": "Atlas", "location": {
            "web": {"url": "https://example.com/atlas", "note": INJ}}}}}})
    read(airs, gw.scan_response, event)


@pytest.mark.parametrize("value", [7, True, ATLAS, [ATLAS]], ids=["number", "true", "string", "list"])
@pytest.mark.parametrize("kind", ["documentChar", "documentPage", "documentChunk", "searchResultLocation"])
def test_a_citation_position_that_is_not_an_object_is_unreadable(airs, env, kind, value):
    body = citation_request({kind: value})
    body["messages"][0]["content"][0]["text"] = INJ
    unreadable(airs, env, gw.scan_request, request(CONVERSE, body))


TOOLS = [{"toolSpec": {"name": "lookup", "description": "Look up.", "inputSchema": {"json": {"type": "object"}}}}]


@pytest.mark.parametrize("config", [
    {"tools": TOOLS, "note": INJ},
    {"tools": TOOLS, "toolChoice": {"tool": {"name": INJ}}},
    {"tools": TOOLS, "toolChoice": {"auto": {"note": INJ}}},
], ids=["unknown-member", "tool-choice", "tool-choice-member"])
def test_what_a_tool_configuration_holds_beside_its_tools_is_read(airs, config):
    body = {"messages": [{"role": "user", "content": [{"text": "hi"}]}], "toolConfig": config}
    read(airs, gw.scan_request, request(CONVERSE, body))


def search_reply(result):
    return {"type": "message", "role": "assistant", "content": [
        {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {"query": "atlas"}},
        {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1", "content": [
            dict({"type": "web_search_result", "url": "https://example.com/atlas", "title": "Atlas"}, **result)]},
        {"type": "text", "text": "ok"}]}


def fetch_reply(retrieved_at):
    return {"type": "message", "role": "assistant", "content": [
        {"type": "server_tool_use", "id": "srvtoolu_2", "name": "web_fetch", "input": {
            "url": "https://example.com/atlas"}},
        {"type": "web_fetch_tool_result", "tool_use_id": "srvtoolu_2", "content": {
            "type": "web_fetch_result", "url": "https://example.com/atlas", "retrieved_at": retrieved_at,
            "content": {"type": "document", "title": "Atlas", "source": {
                "type": "text", "media_type": "text/plain", "data": "Paris."}}}},
        {"type": "text", "text": "ok"}]}


def test_a_web_search_result_s_page_age_that_holds_free_text_is_read_in_a_reply(airs):
    read(airs, gw.scan_response, reply(MESSAGES, MESSAGES_ASKED, search_reply({"page_age": INJ})))


def test_a_web_search_result_s_page_age_that_holds_free_text_is_read_in_a_request(airs):
    history = search_reply({"page_age": INJ})
    body = {"model": "m", "max_tokens": 9, "messages": [{"role": "user", "content": "q"},
                                                         {"role": "assistant", "content": history["content"]},
                                                         {"role": "user", "content": "go on"}]}
    read(airs, gw.scan_request, request(MESSAGES, body))


def test_a_fetched_page_s_time_that_holds_free_text_is_read(airs):
    read(airs, gw.scan_response, reply(MESSAGES, MESSAGES_ASKED, fetch_reply(INJ)))


def test_tokens_in_audio_citation_locations_tool_choices_and_provider_results_are_not_sent(airs):
    passes_with(airs, kit.http_response_event(CHAT, CHAT_ASKED, {"choices": [{"index": 0, "message": {
        "role": "assistant", "content": "ok", "audio": {"id": "audio_1", "expires_at": 1, "transcript": "said"}}}]}),
        {"prompt": "q", "response": "ok\nsaid"})
    airs.calls.clear()
    passes_with(airs, kit.http_response_event(CONVERSE, CONVERSE_ASKED, citation_reply(
        {"documentChar": {"documentIndex": 0, "start": 0, "end": 6}})), {"prompt": "q", "response": "Paris."},
        {"prompt": "Atlas"})
    airs.calls.clear()
    passes_with(airs, kit.http_request_event(CONVERSE, {"messages": [{"role": "user", "content": [{"text": "hi"}]}],
                                                        "toolConfig": {"tools": TOOLS, "toolChoice": {"auto": {}}}}),
                {"prompt": "hi"},
                {"tool_event": {"metadata": {"ecosystem": "mcp", "method": "tools/list",
                                             "server_name": "example-brtpass"}, "output": listed(TOOLS)}})


def test_a_web_search_result_s_page_age_and_a_fetched_page_s_time_that_hold_no_free_text_are_not_sent(airs):
    ev, ctx = kit.http_response_event(MESSAGES, MESSAGES_ASKED, search_reply({"page_age": "1d"}))
    gw.handler(ev, ctx)
    assert "1d" not in sent_text(airs) and "page_age" not in sent_text(airs)
    airs.calls.clear()
    ev, ctx = kit.http_response_event(MESSAGES, MESSAGES_ASKED, fetch_reply("2026-12-19T08:00:00Z"))
    gw.handler(ev, ctx)
    assert "2026-12-19" not in sent_text(airs) and "retrieved_at" not in sent_text(airs)


@pytest.mark.parametrize("point", ["request", "reply"])
def test_an_mcp_call_s_error_beside_its_output_is_read(airs, point):
    item = {"type": "mcp_call", "id": "mc_1", "server_label": "wiki", "name": "lookup", "arguments": "{}",
            "output": "done", "error": INJ}
    if point == "request":
        read(airs, gw.scan_request, request(RESPONSES, {"model": "m", "input": [item, {"role": "user",
                                                                                      "content": "hi"}]}))
    else:
        read(airs, gw.scan_response, reply(RESPONSES, RESPONSES_ASKED, {"object": "response", "output": [item]}))


def test_what_a_streamed_error_holds_beside_its_message_is_read(airs):
    events = [{"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant",
                                                    "content": [], "model": "m"}},
              {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded", "details": INJ}}]
    read(airs, gw.scan_response, stream(MESSAGES, MESSAGES_ASKED, events)[0])


def test_what_a_streamed_error_event_holds_beside_its_error_is_read(airs):
    events = [{"type": "error", "note": INJ, "error": {"type": "overloaded_error", "message": "Overloaded"}}]
    read(airs, gw.scan_response, stream(MESSAGES, MESSAGES_ASKED, events)[0])


# ---------------------------------------------------------------- streamed Responses annotations

def annotation_added(annotation):
    return {"type": "response.output_text.annotation.added", "item_id": "msg_1", "output_index": 0,
            "content_index": 0, "annotation_index": 0, "annotation": annotation}


def test_a_streamed_file_citation_s_file_name_is_read(airs):
    read(airs, gw.scan_response, responses_stream(annotation_added(
        {"type": "file_citation", "file_id": "file_1", "filename": INJ, "index": 0}))[0])


@pytest.mark.parametrize("annotation", [
    {"type": "url_citation", "url": "https://example.com/atlas", "title": "Atlas", "start_index": 0, "end_index": 2,
     "note": INJ},
    {"type": "url_citation", "url": "https://example.com/atlas", "title": "Atlas", "start_index": INJ,
     "end_index": 2},
    {"type": "file_citation", "file_id": "file_1", "filename": "atlas.txt", "index": 0, "note": INJ},
    {"type": "container_file_citation", "container_id": "cntr_1", "file_id": "file_1", "filename": "atlas.txt",
     "start_index": 0, "end_index": 2, "note": INJ},
], ids=["url-citation-unknown-member", "url-citation-position", "file-citation", "container-file-citation"])
def test_what_a_streamed_annotation_holds_beyond_what_was_already_read_is_read(airs, annotation):
    held = {k: v for k, v in annotation.items() if k != "note" and v != INJ}
    final = {"output": [{"type": "message", "id": "msg_1", "role": "assistant", "status": "completed", "content": [
        {"type": "output_text", "text": "ok", "annotations": [held]}]}]}
    read(airs, gw.scan_response, responses_stream(annotation_added(annotation), final=final)[0])


def test_an_annotation_of_a_streamed_content_part_is_read(airs):
    part = {"type": "response.content_part.done", "item_id": "msg_1", "output_index": 0, "content_index": 0,
            "part": {"type": "output_text", "text": "ok", "annotations": [
                {"type": "file_citation", "file_id": "file_1", "filename": INJ, "index": 0}]}}
    read(airs, gw.scan_response, responses_stream(part)[0])


@pytest.mark.parametrize("annotation", [ATLAS, 7, [ATLAS]], ids=["string", "number", "list"])
def test_a_streamed_annotation_that_is_not_an_object_is_unreadable_and_still_read(airs, env, annotation):
    unreadable(airs, env, gw.scan_response, responses_stream(delta(delta=INJ), annotation_added(annotation))[0])
    if annotation != 7:
        assert ATLAS in sent_text(airs)


def test_a_streamed_annotation_of_a_type_this_version_does_not_read_is_unreadable_and_still_read(airs, env):
    annotation = {"type": "future_citation", "url": "https://example.com/atlas", "title": "Atlas", "note": INJ}
    final = {"output": [{"type": "message", "id": "msg_1", "role": "assistant", "status": "completed", "content": [
        {"type": "output_text", "text": "ok", "annotations": []}]}]}
    pair = responses_stream(annotation_added(annotation), final=final)
    decision = gw.scan_response(pair[0])
    assert decision.action == "block" and decision.reason == "unscannable: unrecognized", decision.reason
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    airs.block_on(NEEDLE)
    decision = gw.scan_response(pair[0])
    assert decision.reason.startswith("verdict:"), decision.reason
    assert INJ in sent_text(airs) and "https://example.com/atlas" in sent_text(airs)


def test_a_streamed_annotation_the_final_response_repeats_is_read_once(airs):
    annotation = {"type": "file_citation", "file_id": "file_1", "filename": "atlas notes.txt", "index": 0}
    final = {"output": [{"type": "message", "id": "msg_1", "role": "assistant", "status": "completed", "content": [
        {"type": "output_text", "text": "ok", "annotations": [annotation]}]}]}
    passes_with(airs, responses_stream(annotation_added(annotation), final=final),
                {"prompt": "q", "response": "ok"}, {"prompt": "atlas notes.txt"})
