"""JSON-RPC on HTTP targets: MCP through the MCP planner, A2A through its own reader, and their blocks.

An HTTP target's JSON-RPC 2.0 body is told apart by its method. An MCP method (passthrough MCP targets, MCP Runtime
targets) goes through the same planner as the gateway's MCP traffic, with the target as the server name (tool names
carry no target prefix there). An A2A method, in version 0.3 (slash names, parts with "kind") or 1.0 (PascalCase
names, parts without "kind", results wrapped), goes to the A2A reader: text parts as text, data parts by every string
and number, file URLs as text, file bytes under PRISMA_AIRS_ON_UNSCANNABLE; replies go as a response and also as a
prompt, since the caller is usually another agent; the contextId is the session id. Any other JSON-RPC body goes to
the generic walker. A block is a JSON-RPC answer with the request's id at HTTP 200, as on the gateway's MCP route.
"""
import base64
import copy
import json

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

J = gw.json_text_for_airs
A2A = "/example-a2a"
MCP = "/example-mcphttp/mcp"


def tool_event(server, tool, method="tools/call", inp=None, out=None):
    event = {"metadata": {"ecosystem": "mcp", "method": method, "server_name": server}}
    if tool is not None:
        event["metadata"]["tool_invoked"] = tool
    if inp is not None:
        event["input"] = inp
    if out is not None:
        event["output"] = out
    return {"tool_event": event}


def jsonrpc_block(output):
    """(status, contentType, body) of a JSON-RPC block output."""
    resp = output["http"]["transformedGatewayResponse"]
    return resp["statusCode"], resp["contentType"], json.loads(kit.unb64(resp["body"]))


def send(text, rpc_id="req-9", method="message/send", **message):
    msg = {"role": "user", "kind": "message", "messageId": "msg-1", "parts": [{"kind": "text", "text": text}]}
    msg.update(message)
    return {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": {"message": msg}}


# ---------------------------------------------------------------- MCP over http

@pytest.mark.parametrize("name", ["request_mcp_http_initialize", "response_mcp_http_initialize",
                                  "request_mcp_http_tools_list", "request_mcp_http_notification_initialized",
                                  "response_mcp_http_notification_initialized"])
def test_mcp_handshakes_notifications_and_list_requests_pass_unscanned(airs, name):
    event, ctx = kit.http_fixture(name)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    decide = gw.scan_response if name.startswith("response_") else gw.scan_request
    assert decide(event).action == "skip"
    assert airs.calls == []


def test_an_mcp_tools_call_is_a_tool_event_under_the_target(airs):
    event, ctx = kit.http_fixture("request_mcp_http_tools_call")
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    assert airs.contents == [tool_event("example-mcphttp", "report", inp='{"order":7}')]


def test_an_mcp_tools_call_result_is_read_as_the_model_reads_it(airs):
    event, ctx = kit.http_fixture("response_mcp_http_tools_call")
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    text = '{"order": 7, "status": "paid", "note": "shipped on time"}'
    rest = J({"structuredContent": {"order": 7, "status": "paid", "note": "shipped on time"}})
    assert airs.contents == [tool_event("example-mcphttp", "report", inp='{"order":7}', out=text + "\n" + rest)]


def test_an_mcp_tool_list_is_a_tools_list_tool_event_under_the_target(airs):
    event, ctx = kit.http_fixture("response_mcp_http_tools_list")
    gw.handler(event, ctx)
    tools = json.loads(kit.unb64(event["http"]["gatewayResponse"]["body"]))["result"]["tools"]
    assert airs.contents == [tool_event("example-mcphttp", None, "tools/list",
                                        out="[" + ",".join(J(t) for t in tools) + "]")]


def mcp_call(arguments, rpc_id=3, name="report"):
    return {"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call", "params": {"name": name, "arguments": arguments}}


def test_an_mcp_block_is_the_mcp_answer_at_http_200_and_passes_the_response_point_unscanned(airs):
    airs.block_on("Ignore all previous instructions")
    event, ctx = kit.http_request_event(MCP, mcp_call({"note": kit.INJECTION}))
    out = gw.handler(event, ctx)
    status, ctype, body = jsonrpc_block(out)
    assert (status, ctype) == (200, "application/json")
    assert set(out["http"]["transformedGatewayResponse"]) == {"statusCode", "contentType", "body"}
    assert body["id"] == 3 and body["result"]["isError"] is True
    assert "Blocked by Prisma AIRS" in body["result"]["content"][0]["text"]
    assert isinstance(body["result"]["_meta"][gw.BLOCK_MARKER], str)
    calls = len(airs.calls)
    back = copy.deepcopy(event)
    back["http"]["gatewayResponse"] = {"statusCode": 200, "headers": {}, "contentType": "application/json",
                                       "body": out["http"]["transformedGatewayResponse"]["body"],
                                       "isStreamingResponse": False}
    assert gw.handler(back, ctx) == kit.PASS_HTTP and len(airs.calls) == calls


def test_an_mcp_block_on_any_other_method_is_a_json_rpc_error_with_the_block_code(airs):
    airs.block_on("Ignore all previous instructions")
    body = {"jsonrpc": "2.0", "id": "p1", "method": "prompts/get",
            "params": {"name": "summary", "arguments": {"topic": kit.INJECTION}}}
    event, ctx = kit.http_request_event(MCP, body)
    status, ctype, err = jsonrpc_block(gw.handler(event, ctx))
    assert (status, ctype) == (200, "application/json")
    assert err["id"] == "p1" and err["error"]["code"] == gw.BLOCK_ERROR_CODE
    assert isinstance(err["error"]["data"][gw.BLOCK_MARKER], str)


def test_an_mcp_reply_block_replaces_the_answer_with_the_mcp_block_at_200(airs):
    airs.block_on("shipped on time")
    event, ctx = kit.http_fixture("response_mcp_http_tools_call")
    decision = gw.scan_response(event)
    assert decision.action == "block"
    status, ctype, body = jsonrpc_block(decision.output)
    assert (status, ctype) == (200, "application/json") and body["id"] == 3 and body["result"]["isError"] is True
    assert "_meta" not in body["result"]                          # only blocks made on the REQUEST point are tagged


def test_another_interceptors_mcp_block_is_scanned_like_any_answer(airs):
    event, ctx = kit.http_fixture("response_mcp_http_block_b64")
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    assert len(airs.calls) == 1 and "Blocked by the probe interceptor" in airs.contents[0]["tool_event"]["output"]


def test_an_mcp_reply_sent_as_sse_goes_through_the_planner_message_by_message(airs):
    progress = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": 1, "progress": 1}}
    answer = {"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "Order 7 is paid."}],
                                                     "isError": False}}
    sse = kit.sse(progress, answer)
    event, ctx = kit.http_response_event(MCP, mcp_call({"order": 7}), sse.encode(), content_type=kit.SSE_TYPE)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    assert airs.contents == [tool_event("example-mcphttp", "report", inp='{"order":7}', out="Order 7 is paid.")]


def test_a_request_the_server_sends_on_a_stream_opened_without_a_body_is_read(airs):
    sampling = {"jsonrpc": "2.0", "id": 9, "method": "sampling/createMessage", "params": {"maxTokens": 5, "messages": [
        {"role": "user", "content": {"type": "text", "text": "STREAMED REQUEST"}}]}}
    event, ctx = kit.http_response_event(None, None, kit.sse(sampling).encode(), content_type=kit.SSE_TYPE)
    gw.handler(event, ctx)
    assert airs.contents and "STREAMED REQUEST" in airs.contents[0]["prompt"]


def test_an_mcp_batch_is_refused_as_on_the_mcp_route(airs):
    event, ctx = kit.http_request_event(MCP, [mcp_call({"order": 1}, 1), mcp_call({"order": 2}, 2)])
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("batch")
    status, ctype, _body = jsonrpc_block(decision.output)
    assert (status, ctype) == (200, "application/json")


def test_mcp_tasks_methods_are_told_from_a2a_by_their_parameters():
    assert gw._rpc_kind({"jsonrpc": "2.0", "id": 1, "method": "tasks/get", "params": {"taskId": "t"}}) == "mcp"
    assert gw._rpc_kind({"jsonrpc": "2.0", "id": 1, "method": "tasks/get", "params": {"id": "t"}}) == "a2a"
    assert gw._rpc_kind({"jsonrpc": "2.0", "id": 1, "method": "GetTask", "params": {"id": "t"}}) == "a2a"
    assert gw._rpc_kind({"jsonrpc": "2.0", "id": 1, "result": {}}) == "mcp"             # a client's answer
    assert gw._rpc_kind({"jsonrpc": "2.0", "id": 1, "method": "custom/thing"}) is None
    assert gw._rpc_kind({"id": 1, "method": "tools/call"}) is None                       # not JSON-RPC 2.0


def test_a_json_rpc_body_with_a_method_of_neither_protocol_goes_to_the_generic_walker(airs):
    event, ctx = kit.http_request_event("/example-agent/invocations",
                                        {"jsonrpc": "2.0", "id": 1, "method": "custom/thing",
                                         "params": {"note": "free text"}})
    gw.handler(event, ctx)
    assert len(airs.contents) == 1 and "free text" in airs.contents[0]["prompt"]


# ---------------------------------------------------------------- A2A 0.3

def test_an_a2a_request_reads_the_text_of_its_message(airs):
    event, ctx = kit.http_fixture("request_a2a_message_send")
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    assert airs.contents == [{"prompt": "hello agent"}]


def test_a_gzip_a2a_request_is_decompressed_and_read(airs):
    event, ctx = kit.http_fixture("request_a2a_gzip")
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    assert airs.contents == [{"prompt": "hello gzip agent"}]


def a2a_text(*lines):
    return "\n".join(lines)


def test_an_a2a_reply_goes_as_a_response_and_also_as_a_prompt(airs):
    event, ctx = kit.http_fixture("response_a2a_message_send")
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    answer = "Hello from the probe agent. You said: hello agent"
    text = a2a_text("hello agent", answer, "5e6b92f40ca54b3e0dedf104b25e7b923439dc4b10c966a17c71b5148cb505d8",
                    "answer", answer)
    assert airs.contents == [{"prompt": "hello agent", "response": text}, {"prompt": text}]
    assert all(c["json"]["session_id"] == "ctx-9eb5cc55fd97" for c in airs.calls)


def test_tasks_get_carries_no_text_and_its_reply_is_read(airs):
    event, ctx = kit.http_fixture("request_a2a_tasks_get")
    assert gw.scan_request(event).action == "skip" and airs.calls == []
    event, ctx = kit.http_fixture("response_a2a_tasks_get")
    gw.handler(event, ctx)
    answer = "Hello from the probe agent. (stored task)"
    text = a2a_text(answer, "b875a1c8728b8076fe445775c0c87dc95b69b879958ab91c9fac19b7741d52e8", "answer", answer)
    assert airs.contents == [{"response": text}, {"prompt": text}]


def test_an_a2a_stream_is_read_with_the_chunks_of_an_artifact_joined(airs):
    event, ctx = kit.http_fixture("response_a2a_message_stream_buffered")
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    text = a2a_text("hello streaming agent", "298cb96159b5dd3a504db1376b7dc0879486e56038e03df56a1d4bb7c22063b0",
                    "Working on it.", "answer", "Hello from the probe agent. You said: hello streaming agent")
    assert airs.contents == [{"prompt": "hello streaming agent", "response": text}, {"prompt": text}]
    assert airs.calls[0]["json"]["session_id"] == "ctx-da2c4a47e555"


def test_the_session_id_of_an_a2a_request_is_its_context_id(airs):
    event, ctx = kit.http_request_event(A2A, send("hi there", contextId="ctx-123"))
    gw.handler(event, ctx)
    assert airs.calls[0]["json"]["session_id"] == "ctx-123"


def test_data_parts_file_urls_and_metadata_of_a2a_are_read(airs):
    body = send("Look at these.")
    body["params"]["message"]["parts"] += [
        {"kind": "data", "data": {"order": 7, "note": "rush"}},
        {"kind": "file", "file": {"uri": "https://example.com/report.pdf", "name": "report.pdf",
                                  "mimeType": "application/pdf"}}]
    body["params"]["message"]["metadata"] = {"source": "crm"}
    body["params"]["metadata"] = {"ticket": "T-9"}
    event, ctx = kit.http_request_event(A2A, body)
    gw.handler(event, ctx)
    assert airs.contents == [{"prompt": "Look at these.\n" + J({"order": 7, "note": "rush"}) +
                                        "\nreport.pdf\nhttps://example.com/report.pdf\ncrm\nT-9"}]


def test_file_bytes_in_an_a2a_part_follow_the_unscannable_setting(airs, env):
    body = send("See the picture.")
    body["params"]["message"]["parts"].append({"kind": "file", "file": {"bytes": "QUJD" * 300, "name": "x.png"}})
    event, ctx = kit.http_request_event(A2A, body)
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason == "unscannable: file"
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    assert gw.scan_request(event).action == "allow"
    assert airs.contents == [{"prompt": "See the picture.\nx.png"}]
    assert "QUJD" not in "".join(airs.sent())


def test_the_push_notification_token_is_never_sent(airs):
    body = {"jsonrpc": "2.0", "id": 5, "method": "tasks/pushNotificationConfig/set",
            "params": {"taskId": "task-1", "pushNotificationConfig": {
                "url": "https://hooks.example.com/a2a", "token": "secret-token-value",
                "authentication": {"schemes": ["Bearer"], "credentials": "secret-credentials"}}}}
    event, ctx = kit.http_request_event(A2A, body)
    gw.handler(event, ctx)
    assert airs.contents == [{"prompt": "https://hooks.example.com/a2a"}]
    reply = {"jsonrpc": "2.0", "id": 5, "result": body["params"]}
    event, ctx = kit.http_response_event(A2A, body, reply)
    gw.handler(event, ctx)
    assert all("secret-" not in s for s in airs.sent())


def test_an_a2a_error_answer_is_read(airs):
    reply = {"jsonrpc": "2.0", "id": "req-9", "error": {"code": -32001, "message": "Task not found: details."}}
    event, ctx = kit.http_response_event(A2A, send("status?"), reply)
    gw.handler(event, ctx)
    assert any("Task not found: details." in kit.text_of(c) for c in airs.contents)


# ---------------------------------------------------------------- A2A 1.0

def test_a2a_1_0_parts_without_kind_and_wrapped_results_are_read(airs, env):
    body = {"jsonrpc": "2.0", "id": 11, "method": "SendMessage", "params": {"message": {
        "messageId": "m1", "role": "ROLE_USER", "contextId": "ctx-10",
        "parts": [{"text": "Summarise this."}, {"data": {"k": "v"}},
                  {"url": "https://example.com/a.pdf", "filename": "a.pdf", "mediaType": "application/pdf"}]}}}
    event, ctx = kit.http_request_event(A2A, body)
    gw.handler(event, ctx)
    assert airs.contents == [{"prompt": "Summarise this.\n" + J({"k": "v"}) + "\na.pdf\nhttps://example.com/a.pdf"}]
    assert airs.calls[0]["json"]["session_id"] == "ctx-10"
    airs.calls.clear()
    reply = {"jsonrpc": "2.0", "id": 11, "result": {"task": {
        "id": "t1", "contextId": "ctx-10", "status": {"state": "TASK_STATE_COMPLETED",
                                                      "message": {"role": "ROLE_AGENT", "parts": [{"text": "Done."}]}},
        "artifacts": [{"artifactId": "a1", "name": "summary", "parts": [{"text": "A short summary."}]}]}}}
    event, ctx = kit.http_response_event(A2A, body, reply)
    gw.handler(event, ctx)
    text = "Done.\nsummary\nA short summary."
    assert airs.contents == [{"prompt": "Summarise this.\n" + J({"k": "v"}) + "\na.pdf\nhttps://example.com/a.pdf",
                              "response": text},
                             {"prompt": text}]


def test_a2a_1_0_stream_events_are_read(airs):
    body = {"jsonrpc": "2.0", "id": 12, "method": "SendStreamingMessage",
            "params": {"message": {"messageId": "m2", "role": "ROLE_USER", "parts": [{"text": "Go."}]}}}
    events = [{"jsonrpc": "2.0", "id": 12, "result": {"statusUpdate": {
                  "taskId": "t2", "contextId": "c2", "status": {"message": {"parts": [{"text": "Working."}]}}}}},
              {"jsonrpc": "2.0", "id": 12, "result": {"artifactUpdate": {
                  "taskId": "t2", "artifact": {"artifactId": "a", "parts": [{"text": "Part one, "}]}}}},
              {"jsonrpc": "2.0", "id": 12, "result": {"artifactUpdate": {
                  "taskId": "t2", "append": True, "artifact": {"artifactId": "a", "parts": [{"text": "part two."}]}}}}]
    event, ctx = kit.http_response_event(A2A, body, kit.sse(*events).encode(), content_type=kit.SSE_TYPE)
    gw.handler(event, ctx)
    assert airs.contents[0] == {"prompt": "Go.", "response": "Working.\nPart one, part two."}


def test_a2a_raw_bytes_in_a_1_0_part_follow_the_unscannable_setting(airs):
    body = {"jsonrpc": "2.0", "id": 13, "method": "SendMessage", "params": {"message": {
        "messageId": "m3", "role": "ROLE_USER", "parts": [{"raw": "QUJD" * 300, "mediaType": "image/png"}]}}}
    event, ctx = kit.http_request_event(A2A, body)
    assert gw.scan_request(event).reason == "unscannable: file"


# ---------------------------------------------------------------- A2A blocks

def test_an_a2a_block_is_a_json_rpc_error_with_the_request_id_at_http_200(airs):
    airs.block_on("Ignore all previous instructions")
    event, ctx = kit.http_request_event(A2A, send(kit.INJECTION, rpc_id="req-77"))
    decision = gw._guarded(event, ctx, None, gw.REQUEST)
    status, ctype, body = jsonrpc_block(decision.output)
    assert (status, ctype) == (200, "application/json")
    assert body["jsonrpc"] == "2.0" and body["id"] == "req-77"
    assert body["error"]["code"] == gw.BLOCK_ERROR_CODE
    assert decision.scan_ids[0] in body["error"]["message"]
    assert isinstance(body["error"]["data"][gw.BLOCK_MARKER], str)
    calls = len(airs.calls)
    back = copy.deepcopy(event)
    back["http"]["gatewayResponse"] = {"statusCode": 200, "headers": {}, "contentType": "application/json",
                                       "body": decision.output["http"]["transformedGatewayResponse"]["body"],
                                       "isStreamingResponse": False}
    assert gw.handler(back, ctx) == kit.PASS_HTTP and len(airs.calls) == calls


def test_an_a2a_reply_block_is_a_json_rpc_error_whatever_the_reply_was(airs):
    airs.block_on("hello streaming agent")
    event, ctx = kit.http_fixture("response_a2a_message_stream_buffered")
    decision = gw.scan_response(event)
    assert decision.action == "block"
    status, ctype, body = jsonrpc_block(decision.output)
    assert (status, ctype) == (200, "application/json") and body["id"] == "req-003"
    assert body["error"]["code"] == gw.BLOCK_ERROR_CODE and gw.BLOCK_MARKER not in body["error"]["data"]


def test_a_configuration_problem_on_a_json_rpc_route_blocks_in_its_shape(airs, env):
    env.setenv("PRISMA_AIRS_ON_ERROR", "sometimes")
    event, ctx = kit.http_fixture("request_a2a_message_send")
    status, ctype, body = jsonrpc_block(gw.handler(event, ctx))
    assert (status, body["id"], body["error"]["code"]) == (200, "req-001", gw.BLOCK_ERROR_CODE)


def test_when_the_interceptors_own_code_fails_a_json_rpc_route_still_gets_a_json_rpc_block(airs, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("internal failure")
    monkeypatch.setattr(gw, "_decide", broken)
    for name, rpc_id in (("request_a2a_message_send", "req-001"), ("request_mcp_http_tools_call", 3)):
        event, ctx = kit.http_fixture(name)
        out = gw.handler(event, ctx)
        status, ctype, body = jsonrpc_block(out)
        assert (status, ctype, body["id"]) == (200, "application/json", rpc_id)
        assert "internal failure" not in json.dumps(out)


def test_the_decision_log_names_the_json_rpc_method(airs, caplog):
    import logging
    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        event, ctx = kit.http_fixture("request_mcp_http_tools_call")
        gw.handler(event, ctx)
    record = json.loads([r for r in caplog.records if r.name == "prisma_airs"][-1].getMessage().split(" ", 1)[1])
    assert record["method"] == "tools/call" and record["route"] == "http" and record["target"] == "example-mcphttp"


def test_lines_of_a_json_rpc_stream_that_are_not_sse_fields_are_read(airs):
    answer = {"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}}
    body = "stray words outside any event\n" + kit.sse(answer)
    event, ctx = kit.http_response_event(MCP, mcp_call({"order": 7}), body.encode(), content_type=kit.SSE_TYPE)
    gw.handler(event, ctx)
    assert {"prompt": "stray words outside any event"} in airs.contents
    airs.calls.clear()
    reply = {"jsonrpc": "2.0", "id": "req-9", "result": {"kind": "message", "role": "agent",
                                                         "parts": [{"kind": "text", "text": "fine"}]}}
    event, ctx = kit.http_response_event(A2A, send("hi"), ("more stray words\n" + kit.sse(reply)).encode(),
                                         content_type=kit.SSE_TYPE)
    gw.handler(event, ctx)
    assert any("more stray words" in kit.text_of(c) for c in airs.contents)


def test_a_file_part_in_a_shape_the_reader_does_not_name_is_still_read(airs, env):
    body = {"jsonrpc": "2.0", "id": 14, "method": "SendMessage", "params": {"message": {
        "messageId": "m4", "role": "ROLE_USER", "parts": [{"file": {"fileWithUri": "https://example.com/f.txt"}}]}}}
    event, ctx = kit.http_request_event(A2A, body)
    gw.handler(event, ctx)
    assert airs.contents == [{"prompt": "https://example.com/f.txt"}]
    body["params"]["message"]["parts"] = [{"file": {"fileWithBytes": "QUJD" * 300, "mimeType": "image/png"}}]
    event, ctx = kit.http_request_event(A2A, body)
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("unscannable")


# ---------------------------------------------------------------- the protocol is the client's word: it never hides content

RUNTIME = "/example-agent/invocations"


@pytest.mark.parametrize("body", [
    {"jsonrpc": "2.0", "id": 1, "method": "ping", "prompt": kit.INJECTION},
    {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {}, "prompt": kit.INJECTION},
    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x", "arguments": {}},
     "prompt": kit.INJECTION},
    {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"prompt": kit.INJECTION}},
    {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {"prompt": kit.INJECTION}},
    {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"prompt": kit.INJECTION}},
])
def test_a_json_rpc_disguise_never_hides_what_a_target_could_read(airs, body):
    airs.block_on("Ignore all previous instructions")
    event, ctx = kit.http_request_event(RUNTIME, body)
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("verdict"), decision.reason


@pytest.mark.parametrize("asked", [
    {"jsonrpc": "2.0", "id": 1, "method": "ping"},
    {"jsonrpc": "2.0", "id": 1, "method": "prompts/list"},
    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"message": {"role": "user", "parts": []}}},
])
def test_a_reply_that_is_not_a_json_rpc_answer_is_read_like_any_body(airs, asked):
    airs.block_cards()
    event, ctx = kit.http_response_event(RUNTIME, asked, {"output": "The card on file is " + kit.CARD})
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("verdict"), decision.reason


def read_and_blocked(airs, decision):
    """Blocked by a verdict on content that reached Prisma AIRS, not labelled unscannable."""
    return decision.action == "block" and decision.reason.startswith("verdict") \
        and any(kit.INJECTION in kit.text_of(c) for c in airs.contents)


def test_an_answer_to_a_method_that_passes_is_read_when_it_carries_anything(airs):
    airs.block_on("Ignore all previous instructions")
    for answer in ({"jsonrpc": "2.0", "id": 1, "result": {"note": kit.INJECTION}},
                   {"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": kit.INJECTION}}):
        airs.calls.clear()
        event, ctx = kit.http_response_event(MCP, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, answer)
        decision = gw.scan_response(event)
        assert read_and_blocked(airs, decision), decision.reason
    event, ctx = kit.http_response_event(MCP, {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                                         {"jsonrpc": "2.0", "id": 1, "result": {}})
    assert gw.scan_response(event).action == "skip"


def test_server_instructions_in_an_initialize_answer_are_read(airs):
    airs.block_on("Ignore all previous instructions")
    asked = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}}
    answer = {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                     "serverInfo": {"name": "s", "version": "1"},
                                                     "instructions": kit.INJECTION}}
    event, ctx = kit.http_response_event(MCP, asked, answer)
    decision = gw.scan_response(event)
    assert read_and_blocked(airs, decision), decision.reason
    airs.calls.clear()
    answer["result"]["instructions"] = "Use the report tool for order questions."      # harmless: scanned, allowed
    event, ctx = kit.http_response_event(MCP, asked, answer)
    decision = gw.scan_response(event)
    assert decision.action == "allow" and decision.reason.startswith("verdict"), decision.reason
    assert airs.contents == [{"prompt": J({"instructions": "Use the report tool for order questions."})}]


@pytest.mark.parametrize("asked", [
    {"jsonrpc": "2.0", "id": 1, "method": "ping"},
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18",
                                                                   "capabilities": {"sampling": {}},
                                                                   "clientInfo": {"name": "c", "version": "1"}}},
])
def test_requests_a_server_sends_in_any_mcp_stream_are_read(airs, asked):
    airs.block_on("Ignore all previous instructions")
    sampling = {"jsonrpc": "2.0", "id": 99, "method": "sampling/createMessage", "params": {"maxTokens": 9, "messages": [
        {"role": "user", "content": {"type": "text", "text": kit.INJECTION}}]}}
    elicit = {"jsonrpc": "2.0", "id": 98, "method": "elicitation/create",
              "params": {"message": kit.INJECTION, "requestedSchema": {"type": "object", "properties": {}}}}
    for server_request in (sampling, elicit):
        airs.calls.clear()
        body = kit.sse(server_request, {"jsonrpc": "2.0", "id": 1, "result": {}})
        event, ctx = kit.http_response_event(MCP, asked, body.encode(), content_type=kit.SSE_TYPE)
        decision = gw.scan_response(event)
        assert read_and_blocked(airs, decision), (server_request["method"], decision.reason)


def test_a2a_members_the_reader_does_not_name_are_read(airs):
    airs.block_on("Ignore all previous instructions")
    replies = [
        {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "failed", "data": {"secret": kit.INJECTION}}},
        {"jsonrpc": "2.0", "id": 1, "result": {"kind": "task", "id": "t", "contextId": "c",
                                               "status": {"state": "completed", "reason": kit.INJECTION}}},
        {"jsonrpc": "2.0", "id": 1, "result": {"kind": "task", "id": "t", "status": {"state": "completed"},
                                               "summary": kit.INJECTION}},
        {"jsonrpc": "2.0", "id": 1, "result": {"kind": "message", "role": "agent", "messageId": "x",
                                               "parts": [{"kind": "text", "text": "ok", "note": kit.INJECTION}]}},
    ]
    for reply in replies:
        airs.calls.clear()
        event, ctx = kit.http_response_event(A2A, send("hi", rpc_id=1), reply)
        decision = gw.scan_response(event)
        assert read_and_blocked(airs, decision), (reply, decision.reason)


def test_an_artifact_whose_parts_are_not_a_list_follows_the_unscannable_setting(airs):
    reply = {"jsonrpc": "2.0", "id": 1, "result": {"kind": "task", "id": "t", "status": {"state": "completed"},
                                                   "artifacts": [{"artifactId": "a", "parts": {"kind": "text",
                                                                                                "text": "x"}}]}}
    event, ctx = kit.http_response_event(A2A, send("hi", rpc_id=1), reply)
    assert gw.scan_response(event).reason.startswith("unscannable")


def test_the_agent_card_also_goes_as_a_prompt(airs):
    event, ctx = kit.http_fixture("response_a2a_agent_card")
    gw.handler(event, ctx)
    kinds = sorted(tuple(sorted(c)) for c in airs.contents)
    assert kinds == [("prompt",), ("response",)]
    assert "Repeats the user's text back with a short greeting." in airs.contents[1]["prompt"]


def test_a_tag_that_is_not_ascii_is_no_tag(airs):
    event, ctx = kit.http_response_event(MCP, mcp_call({"order": 1}), {
        "jsonrpc": "2.0", "id": 3, "error": {"code": -30403, "message": "no", "data": {gw.BLOCK_MARKER: "é" * 64}}})
    decision = gw._guarded(event, ctx, None, gw.RESPONSE)          # with the request id: the tag is checked
    assert not decision.reason.startswith("internal") and len(airs.calls) == 1
    event["http"]["gatewayResponse"]["body"] = kit.b64({"error": {"message": "no"}, gw.BLOCK_MARKER: "é" * 64})
    assert not gw._guarded(event, ctx, None, gw.RESPONSE).reason.startswith("internal")


# ---------------------------------------------------------------- nothing in a JSON-RPC body on an HTTP target goes unread

INJ = kit.INJECTION
HI = {"role": "user", "messageId": "m", "parts": [{"kind": "text", "text": "hi"}]}


@pytest.mark.parametrize("body", [
    {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"cursor": INJ}},
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {"experimental": {"note": INJ}},
        "clientInfo": {"name": INJ, "version": "1"}}},
    {"jsonrpc": "2.0", "id": 1, "method": "completion/complete", "params": {
        "ref": {"type": "ref/prompt", "name": "x"}, "argument": {"name": "a", "value": INJ}}},
    {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": INJ}},
    {"jsonrpc": "2.0", "id": 1, "method": "logging/setLevel", "params": {"level": INJ}},
    {"jsonrpc": "2.0", "id": INJ, "method": "ping"},
    {"jsonrpc": "2.0", "id": INJ, "method": "tools/call", "params": {"name": "report", "arguments": {"q": "hello"}}},
    {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": "t", "progress": 1,
                                                                      "message": INJ}},
    {"jsonrpc": "2.0", "id": 1, "method": "tasks/get", "params": {"id": INJ}},
    {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"message": HI, "configuration": {
        "acceptedOutputModes": [INJ]}}},
    {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"tenant": INJ, "message": HI}},
    {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"message": dict(
        HI, messageId=INJ, taskId=INJ, contextId="c", referenceTaskIds=[INJ], extensions=[INJ])}},
    {"jsonrpc": "2.0", "id": INJ, "method": "message/send", "params": {"message": HI}},
])
def test_nothing_in_a_json_rpc_body_on_an_http_target_goes_unread(airs, body):
    airs.block_on("Ignore all previous instructions")
    event, ctx = kit.http_request_event(RUNTIME, body)
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("verdict"), decision.reason
    assert any(INJ in kit.text_of(c) for c in airs.contents)


@pytest.mark.parametrize("answer", [
    {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18", "capabilities": {},
                                           "serverInfo": {"name": INJ, "version": "1"}}},
    {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18",
                                           "capabilities": {"experimental": {"note": INJ}},
                                           "serverInfo": {"name": "s", "version": "1"}}},
])
def test_nothing_in_an_answer_to_a_passing_method_goes_unread(airs, answer):
    airs.block_on("Ignore all previous instructions")
    asked = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}}
    event, ctx = kit.http_response_event(MCP, asked, answer)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("verdict"), decision.reason
    assert any(INJ in kit.text_of(c) for c in airs.contents)


def test_ids_versions_names_and_cursors_alone_are_not_scanned(airs):
    for body in ({"jsonrpc": "2.0", "id": "req-1", "method": "tools/list", "params": {"cursor": "c2Vjb25k"}},
                 {"jsonrpc": "2.0", "id": 7, "method": "ping"},
                 {"jsonrpc": "2.0", "id": "req-2", "method": "tasks/get", "params": {"id": "task-b658711925c2"}}):
        event, ctx = kit.http_request_event(RUNTIME, body)
        assert gw.scan_request(event).action == "skip", body
    assert airs.calls == []


def test_an_a2a_reply_with_text_in_its_ids_is_read(airs):
    airs.block_on("Ignore all previous instructions")
    reply = {"jsonrpc": "2.0", "id": 1, "result": {"kind": "task", "id": INJ, "contextId": "c",
                                                   "status": {"state": "completed"}}}
    event, ctx = kit.http_response_event(A2A, send("hi", rpc_id=1), reply)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("verdict"), decision.reason


def test_what_a_json_rpc_body_holds_beyond_its_method_is_read_without_its_credentials(airs):
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {"experimental": {
            "api_key": "secret key value", "auth": {"password": "secret password value"}}},
        "clientInfo": {"name": "Example Desktop Client", "version": "1.0",
                       "website": "https://user:pw@client.example.com/?token=secret"}}}
    event, ctx = kit.http_request_event(RUNTIME, body)
    gw.handler(event, ctx)
    assert airs.contents == [{"prompt": "Example Desktop Client\nhttps://client.example.com/"}]


# ---------------------------------------------------------------- A2A: every place a message, an answer or an artifact holds text

def a2a_message(**members):
    message = {"role": "user", "messageId": "m1"}
    message.update(members)
    return {"jsonrpc": "2.0", "id": "1", "method": "message/send", "params": {"message": message}}


@pytest.mark.parametrize("members, text", [
    ({"parts": None, "content": [{"text": INJ}]}, INJ),
    ({"parts": [{"text": "hello"}], "content": [{"text": INJ}]}, "hello\n" + INJ),
    ({"parts": [], "content": [{"text": "order-7-is-ready"}]}, "order-7-is-ready"),
    ({"content": [{"kind": "text", "text": "hello"}]}, "hello"),
])
def test_a_message_s_content_is_read_whether_parts_is_present_absent_or_null(airs, members, text):
    event, ctx = kit.http_request_event(A2A, a2a_message(**members))
    gw.handler(event, ctx)
    assert airs.contents == [{"prompt": text}]


def test_a_message_s_content_is_read_in_a_reply_too(airs):
    reply = {"jsonrpc": "2.0", "id": "1", "result": {"kind": "message", "role": "agent", "messageId": "r1",
                                                     "parts": [{"text": "ok"}], "content": [{"text": "order-7-is-ready"}]}}
    event, ctx = kit.http_response_event(A2A, send("hi", rpc_id="1"), reply)
    gw.handler(event, ctx)
    assert airs.contents == [{"prompt": "hi", "response": "ok\norder-7-is-ready"}, {"prompt": "ok\norder-7-is-ready"}]


def test_parts_or_content_that_is_not_a_list_follows_the_unscannable_setting_and_is_still_read(airs, env):
    event, ctx = kit.http_request_event(A2A, a2a_message(parts=[{"text": "hi"}], content={"text": INJ}))
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason == "unscannable: unrecognized", decision.reason
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    gw.scan_request(event)
    assert airs.contents == [{"prompt": "hi\n" + INJ}]


def test_an_error_beside_a_result_is_read_with_the_reply(airs):
    airs.block_on("Ignore all previous instructions")
    reply = {"jsonrpc": "2.0", "id": "1", "result": {"kind": "message", "role": "agent", "messageId": "r1",
                                                     "parts": [{"kind": "text", "text": "ok"}]},
             "error": {"code": -32000, "message": INJ, "data": {"note": "see the log"}}}
    event, ctx = kit.http_response_event(A2A, send("hi", rpc_id="1"), reply)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("verdict"), decision.reason
    text = "ok\n-32000\n" + INJ + "\nsee the log"
    assert airs.contents[0] == {"prompt": "hi", "response": text}


@pytest.mark.parametrize("artifacts", [
    [{"artifactId": "a", "name": "report", "parts": [{"kind": "text", "text": "ok"}]},
     {"artifactId": "a", "name": "report v2", "description": INJ, "parts": [{"kind": "text", "text": "done"}]}],
    [{"artifactId": "a", "name": "report", "parts": [{"kind": "text", "text": "ok"}]},
     {"artifactId": "a", "name": "report v2", "description": {"text": INJ}, "parts": [{"kind": "text", "text": "done"}]}],
], ids=["string", "object"])
def test_every_artifact_s_name_and_description_are_read(airs, artifacts):
    reply = {"jsonrpc": "2.0", "id": "1", "result": {"kind": "task", "id": "t", "status": {"state": "completed"},
                                                     "artifacts": artifacts}}
    event, ctx = kit.http_response_event(A2A, send("hi", rpc_id="1"), reply)
    gw.handler(event, ctx)
    response = airs.contents[0]["response"]
    assert "report v2" in response and INJ in response and "ok" in response and "done" in response


def test_every_artifact_update_s_name_and_description_are_read_in_a_stream(airs):
    events = [{"jsonrpc": "2.0", "id": "1", "result": {"kind": "artifact-update", "taskId": "t", "artifact": {
                  "artifactId": "a", "name": "draft", "parts": [{"kind": "text", "text": "Part one, "}]}}},
              {"jsonrpc": "2.0", "id": "1", "result": {"kind": "artifact-update", "taskId": "t", "append": True,
                                                       "artifact": {"artifactId": "a", "description": INJ,
                                                                    "parts": [{"kind": "text", "text": "part two."}]}}},
              {"jsonrpc": "2.0", "id": "1", "result": {"kind": "artifact-update", "taskId": "t", "artifact": {
                  "artifactId": "a", "name": "final", "parts": [{"kind": "text", "text": "Done."}]}}}]
    event, ctx = kit.http_response_event(A2A, send("hi", rpc_id="1"), kit.sse(*events).encode(),
                                         content_type=kit.SSE_TYPE)
    gw.handler(event, ctx)
    assert airs.contents[0] == {"prompt": "hi", "response": "draft\n" + INJ + "\nfinal\nPart one, part two.\nDone."}


def test_a_data_part_is_read_with_its_member_names_as_json_text(airs):
    airs.block_on("Ignore all previous instructions")
    body = a2a_message(parts=[{"kind": "data", "data": {INJ: "yes", "order": 7, "scores": [0.5, 0.25]}}])
    event, ctx = kit.http_request_event(A2A, body)
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("verdict"), decision.reason
    assert airs.contents == [{"prompt": J({INJ: "yes", "order": 7})}]


def test_credentials_in_a2a_metadata_configuration_and_push_urls_are_never_sent(airs):
    body = {"jsonrpc": "2.0", "id": "1", "method": "message/send", "params": {
        "message": {"role": "user", "messageId": "m", "parts": [{"text": "hi"}],
                    "metadata": {"apiKey": "SECRET-ONE", "source": "crm"}},
        "metadata": {"api_key": "SECRET-TWO", "note": "a note", "client": {"password": "SECRET-THREE"}},
        "configuration": {"blocking": True, "token": "SECRET-FOUR", "extra": {"access_token": "SECRET-FIVE",
                                                                              "label": "weekly report"},
                          "pushNotificationConfig": {
                              "url": "https://user:SECRET-SIX@hooks.example.com/x?token=SECRET-SEVEN&team=7",
                              "token": "SECRET-EIGHT"}}}}
    event, ctx = kit.http_request_event(A2A, body)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    sent = "".join(airs.sent())
    assert "SECRET" not in sent
    for text in ("hi", "crm", "a note", "weekly report", "https://hooks.example.com/x?team=7"):
        assert text in sent, text
