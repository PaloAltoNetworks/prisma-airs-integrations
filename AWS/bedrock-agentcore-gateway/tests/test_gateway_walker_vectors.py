"""The readers of inference bodies, aligned with the SDK hooks by behaviour: the shared vectors' prompt_segments and
response_pieces cases run against them here, as they do in the other seats.

The vectors describe the SDK hooks, which never see the history a client writes and do not read tool definitions.
The gateway reads the same bodies with the same rules plus what a gateway sees: the readers take history=True there
(assistant turns are read), and tool definitions are collected beside the segments. Run with the hooks' defaults, the
readers must give exactly what the vectors expect.

Three kinds of vector name operations the gateway does not serve as such: StartAsyncInvoke (its output goes to
storage, not through the gateway), the bidirectional voice stream and other operations (no gateway route). The reply
of a ConverseStream call is an event stream, assembled from its frames before it is read.
"""
import json

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

VECTORS = kit.vectors()
NOT_GATEWAY_ROUTES = {"StartAsyncInvoke", "InvokeModelWithBidirectionalStream", "CountTokens"}
STREAMED_REPLIES = {"ConverseStream"}


def of(function, leave_out):
    return [v for v in VECTORS if v["function"] == function and v["input"]["operation"] not in leave_out]


PROMPTS = of("prompt_segments", NOT_GATEWAY_ROUTES)
REPLIES = of("response_pieces", NOT_GATEWAY_ROUTES | STREAMED_REPLIES)


def test_only_the_operations_the_gateway_does_not_serve_are_left_out():
    left = [v for v in VECTORS if v["function"] in ("prompt_segments", "response_pieces")
            and v not in PROMPTS and v not in REPLIES]
    assert sorted(v["id"] for v in left) == ["w11-async-reply", "w11-bidirectional-reply", "w11-bidirectional-stream",
                                             "w11-start-async-invoke", "w11-start-async-invoke-unknown",
                                             "w11-stream-reply", "w11-untouched"]
    assert len(PROMPTS) == 50 and len(REPLIES) == 29


def prompt_segments(inp):
    if inp["operation"] in ("Converse", "ConverseStream"):
        walk = gw._converse_request(json.loads(json.dumps(inp["body"])))
    else:
        raw = inp["raw"]
        walk = gw._invoke_request(gw._parse_json(raw), raw)
    return {"dialect": walk.dialect, "segments": [s.text for s in walk.segments],
            "unreadable": walk.unreadable}, walk.dialect


def response_pieces(inp):
    if inp["operation"] == "Converse":
        walk = gw._converse_reply(inp.get("body"))
    else:
        raw = inp["raw"]
        walk = gw._invoke_reply(gw._parse_json(raw), raw)
    if isinstance(walk, str):
        return {"skip": walk}, None
    return {"dialect": walk.dialect, "pieces": [{"text": p.text, "maskable": p.maskable} for p in walk.pieces],
            "unreadable": walk.unreadable}, walk.dialect


def labels_correspond(pairs):
    ours, theirs = {}, {}
    for mine, vector_label in pairs:
        assert ours.setdefault(mine, vector_label) == vector_label, (mine, vector_label)
        assert theirs.setdefault(vector_label, mine) == mine, (mine, vector_label)


def check(vectors, run):
    pairs = []
    for vector in vectors:
        got, label = run(vector["input"])
        expected = dict(vector["expected"])
        if label is not None and "dialect" in expected:
            assert len(label.split("+")) == len(expected["dialect"].split("+")), vector["id"]
            pairs += list(zip(label.split("+"), expected["dialect"].split("+")))
            got["dialect"] = expected["dialect"]
        assert got == expected, vector["id"]
    labels_correspond(pairs)


@pytest.mark.parametrize("vector", PROMPTS, ids=[v["id"] for v in PROMPTS])
def test_prompt_segments(vector):
    check([vector], prompt_segments)


def test_prompt_segment_labels_correspond_one_to_one():
    check(PROMPTS, prompt_segments)


@pytest.mark.parametrize("vector", REPLIES, ids=[v["id"] for v in REPLIES])
def test_response_pieces(vector):
    check([vector], response_pieces)


def test_reply_piece_labels_correspond_one_to_one():
    check(REPLIES, response_pieces)


# ---------------------------------------------------------------- what a gateway reads beyond the vectors

def history_of(body):
    return [s.text for s in gw._invoke_request(body, json.dumps(body), history=True).segments]


def test_a_gateway_reads_the_assistant_turns_of_the_history():
    body = {"messages": [{"role": "user", "content": "q"},
                         {"role": "assistant", "content": None, "reasoning_content": "think",
                          "tool_calls": [{"id": "c1", "type": "function",
                                          "function": {"name": "send", "arguments": "{\"to\":\"a@b\"}"}}]},
                         {"role": "tool", "tool_call_id": "c1", "content": "sent"}]}
    assert history_of(body) == ["q", "think\nsend\n{\"to\":\"a@b\"}", "sent"]
    assert [s.text for s in gw._invoke_request(body, json.dumps(body)).segments] == ["q", "sent"]   # the hooks' rule


def test_assistant_blocks_are_read_and_signed_or_redacted_members_are_left_out():
    sig = "Eq" + "A" * 2000
    body = {"messages": [{"role": "user", "content": [{"type": "text", "text": "q"}]},
                         {"role": "assistant", "content": [
                             {"type": "thinking", "thinking": "plan", "signature": sig},
                             {"type": "redacted_thinking", "data": sig},
                             {"type": "text", "text": "answer"},
                             {"type": "tool_use", "id": "toolu_1", "name": "lookup", "input": {"id": 7}}]}]}
    walk = gw._invoke_request(body, json.dumps(body), history=True)
    assert [s.text for s in walk.segments] == ["q", "plan\nanswer\nlookup\n{\"id\":7}"]
    assert not walk.unreadable and sig not in json.dumps([s.text for s in walk.segments])


def test_converse_assistant_turns_and_reasoning_are_read_redacted_content_left_out():
    body = {"messages": [{"role": "user", "content": [{"text": "q"}]},
                         {"role": "assistant", "content": [
                             {"reasoningContent": {"reasoningText": {"text": "r", "signature": "s"}}},
                             {"reasoningContent": {"redactedContent": "QUJD" * 400}},
                             {"toolUse": {"toolUseId": "t1", "name": "save", "input": {"note": "n"}}}]},
                         {"role": "user", "content": [{"toolResult": {"toolUseId": "t1",
                                                                      "content": [{"text": "saved"}]}}]}]}
    walk = gw._converse_request(body, history=True)
    assert [s.text for s in walk.segments] == ["q", "r\nsave\n{\"note\":\"n\"}", "saved"]
    assert not walk.unreadable


def test_tool_definitions_of_every_dialect_are_collected():
    chat = {"tools": [{"type": "function", "function": {"name": "a"}}], "functions": [{"name": "b"}]}
    globex = {"tools": [{"name": "c", "input_schema": {}}, {"type": "web_search_20250305", "name": "web_search"}]}
    converse = {"toolConfig": {"tools": [{"toolSpec": {"name": "d", "inputSchema": {"json": {}}}},
                                         {"cachePoint": {"type": "default"}},
                                         {"systemTool": {"name": "star_grounding"}}]}}
    assert [gw._tool_name(t) for t in gw._tools_of(chat)] == ["a", "b"]
    assert [gw._tool_name(t) for t in gw._tools_of(globex)] == ["c", "web_search"]
    assert [gw._tool_name(t) for t in gw._tools_of(converse)] == ["d", "star_grounding"]     # a cache point is none


def test_tool_names_with_a_target_prefix_are_grouped_by_target(airs):
    body = {"model": "example-bedrock/m", "messages": [{"role": "user", "content": "q"}],
            "tools": [{"type": "function", "function": {"name": "example-tools___echo"}},
                      {"type": "function", "function": {"name": "local"}}]}
    event, ctx = kit.http_request_event("/v1/chat/completions", body)
    gw.handler(event, ctx)
    servers = sorted(c["tool_event"]["metadata"]["server_name"] for c in airs.contents if "tool_event" in c)
    assert servers == ["example-bedrock", "example-tools"]


def test_mcp_tool_headers_and_authorization_are_never_sent(airs):
    body = {"model": "example-mantle/m", "input": "q",
            "tools": [{"type": "mcp", "server_label": "crm", "server_url": "https://mcp.example.com/sse",
                       "headers": {"Authorization": "Bearer HEADER-TOKEN-NOT-REAL"},
                       "authorization": "OAUTH-TOKEN-NOT-REAL"}]}
    event, ctx = kit.http_request_event("/v1/responses", body)
    gw.handler(event, ctx)
    text = "".join(airs.sent())
    assert "mcp.example.com" in text
    assert "HEADER-TOKEN-NOT-REAL" not in text and "OAUTH-TOKEN-NOT-REAL" not in text


@pytest.mark.parametrize("block, label", [
    ({"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}, "image"),
    ({"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}}, "audio"),
    ({"type": "hologram", "frames": ["f1"]}, "unknown_type"),           # a block type no reader knows
])
def test_content_that_cannot_be_read_follows_the_unscannable_setting_and_the_rest_is_still_read(airs, env, block,
                                                                                                  label):
    body = {"model": "m", "messages": [{"role": "user", "content": [{"type": "text", "text": "look"}, block]}]}
    event, ctx = kit.http_request_event("/v1/chat/completions", body)
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason == "unscannable: " + label
    assert airs.calls == []
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    assert gw.scan_request(event).action == "allow"
    unread = {k: v for k, v in block.items() if k != "type"} if label == "unknown_type" else None
    assert airs.contents == [{"prompt": (gw.json_text_for_airs(unread) + "\n" if unread else "") + "look"}]


def test_citations_in_a_reply_go_as_prompt_and_the_reply_text_as_response(airs):
    reply = {"model": "poet-brief-5-5", "content": [{"type": "text", "text": "Paris.", "citations": [
        {"type": "web_search_result_location", "url": "https://example.com/paris", "title": "Paris facts",
         "encrypted_index": "Eo" + "B" * 1500, "cited_text": "Paris is the capital."}]}]}
    event, ctx = kit.http_response_event("/v1/messages", {"model": "m", "messages": [{"role": "user", "content": "q"}]},
                                         reply)
    gw.handler(event, ctx)
    assert sorted(airs.contents, key=lambda c: json.dumps(c, sort_keys=True)) == [
        {"prompt": "Paris is the capital.\nhttps://example.com/paris\nParis facts"},
        {"prompt": "q", "response": "Paris."}]


def test_responses_items_of_a_request(airs):
    body = {"model": "example-mantle/m", "instructions": "Be brief.", "input": [
        {"role": "user", "content": [{"type": "input_text", "text": "Find the order."}]},
        {"type": "reasoning", "summary": [{"type": "summary_text", "text": "look it up"}],
         "encrypted_content": "rsn_" + "C" * 2000},
        {"type": "function_call", "call_id": "c1", "name": "lookup", "arguments": "{\"order\":7}"},
        {"type": "function_call_output", "call_id": "c1", "output": "{\"status\":\"paid\"}"},
        {"type": "item_reference", "id": "msg_1"}]}
    event, ctx = kit.http_request_event("/v1/responses", body)
    gw.handler(event, ctx)
    assert airs.contents == [{"prompt": "Be brief.\nFind the order.\nlook it up\nlookup\n{\"order\":7}\n"
                                        "{\"status\":\"paid\"}"}]


def test_responses_items_of_a_reply(airs):
    reply = {"model": "m", "output": [
        {"type": "reasoning", "summary": [], "content": [{"type": "reasoning_text", "text": "plan"}]},
        {"type": "function_call", "call_id": "c1", "name": "lookup", "arguments": "{\"order\":7}"},
        {"type": "mcp_call", "server_label": "crm", "name": "get_order", "arguments": "{\"id\":7}",
         "output": "Order 7 is paid."},
        {"type": "mcp_list_tools", "server_label": "crm", "tools": [{"name": "get_order", "input_schema": {}}]},
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Done.",
                                                             "annotations": []}]}]}
    event, ctx = kit.http_response_event("/v1/responses", {"model": "example-mantle/m", "input": "Find it."}, reply)
    gw.handler(event, ctx)
    md = {"ecosystem": "mcp", "method": "tools/call"}
    assert sorted(airs.contents, key=lambda c: json.dumps(c, sort_keys=True)) == sorted([
        {"prompt": "Find it.", "response": "plan\nlookup\n{\"order\":7}\nget_order\n{\"id\":7}\nDone."},
        {"tool_event": {"metadata": dict(md, server_name="example-mantle", tool_invoked="lookup"),
                        "input": "{\"order\":7}"}},
        {"tool_event": {"metadata": dict(md, server_name="crm", tool_invoked="get_order"),
                        "input": "{\"id\":7}", "output": "Order 7 is paid."}},
        {"tool_event": {"metadata": {"ecosystem": "mcp", "method": "tools/list", "server_name": "crm"},
                        "output": "[{\"input_schema\":{},\"name\":\"get_order\"}]"}},
    ], key=lambda c: json.dumps(c, sort_keys=True))


def test_an_unknown_responses_item_follows_the_unscannable_setting(airs):
    reply = {"model": "m", "output": [{"type": "code_interpreter_call", "code": "print(1)"},
                                      {"type": "message", "content": [{"type": "output_text", "text": "1"}]}]}
    event, ctx = kit.http_response_event("/v1/responses", {"model": "m", "input": "Run it."}, reply)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason == "unscannable: unknown_type"


def test_the_generic_walker_reads_strings_and_numbers_in_document_order(airs):
    body = {"prompt": "Hello", "options": {"temperature": 0.5, "stream": False, "tags": ["a", None, "b"]},
            "account": 4111111111111111}
    event, ctx = kit.http_request_event("/example-agent/invocations", body)
    gw.handler(event, ctx)
    assert airs.contents == [{"prompt": "Hello\n0.5\na\nb\n4111111111111111"}]


def test_the_generic_walker_cuts_binary_runs_and_labels_them(airs, env):
    body = {"prompt": "Here is a file: " + "QUJD" * 400}
    event, ctx = kit.http_request_event("/example-agent/invocations", body)
    assert gw.scan_request(event).reason == "unscannable: binary"
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    gw.scan_request(event)
    assert airs.contents == [{"prompt": "Here is a file: [binary]"}]


def test_an_embedding_reply_passes_without_a_scan(airs):
    event, ctx = kit.http_response_event("/model/amazon.giant-embed-text-v2:0/invoke", {"inputText": "hi"},
                                         {"embedding": [0.1, 0.2], "inputTextTokenCount": 1})
    decision = gw.scan_response(event)
    assert decision.action == "skip" and "embedding" in decision.reason
    assert airs.calls == []


def test_an_image_generation_reply_follows_the_unscannable_setting(airs):
    event, ctx = kit.http_response_event("/model/amazon.star-canvas-v1:0/invoke",
                                         {"taskType": "TEXT_IMAGE", "textToImageParams": {"text": "a cat"}},
                                         {"images": ["iVBORw0KGgo" + "A" * 2000]})
    assert gw.scan_response(event).reason == "unscannable: image"
