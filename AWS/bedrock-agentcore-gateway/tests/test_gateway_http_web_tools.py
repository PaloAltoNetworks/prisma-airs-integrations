"""Web search and fetch tools the provider runs.

A provider-run web tool puts page text into the model inside the provider, before any interceptor sees it. What a
reply shows is scanned: the queries and URLs of server_tool_use blocks as tool_event input, the titles and URLs of web
search results and the document text of fetched pages as that call's tool_event output, citations (cited text, URL,
title) as prompt, the answer as response; encrypted content is left out and never edited. The same blocks in the
history of a later request are read as the model reads them. PRISMA_AIRS_PROVIDER_WEB_TOOLS=block refuses requests that
declare such tools, so web content reaches the model only through tools that are scanned before the model reads them.
When a request declares a provider-run fetch tool, every URL already in the request is scanned at the REQUEST point,
since the provider may fetch any of them.
"""
import json

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

J = gw.json_text_for_airs
MESSAGES = "/v1/messages"
ASKED = {"model": "example-bedrock/m", "max_tokens": 100,
         "messages": [{"role": "user", "content": "What is the capital of France?"}]}
SEARCH_TOOL = {"type": "web_search_20250305", "name": "web_search", "max_uses": 2}
FETCH_TOOL = {"type": "web_fetch_20250910", "name": "web_fetch", "max_uses": 1}
ENCRYPTED = "RW5jcnlwdGVkUGFnZVRleHQ" * 60


def sent(airs):
    return sorted(airs.contents, key=lambda c: json.dumps(c, sort_keys=True))


def expect(*items):
    return sorted(items, key=lambda c: json.dumps(c, sort_keys=True))


def call(server, tool, inp, out=None):
    event = {"metadata": {"ecosystem": "mcp", "method": "tools/call", "server_name": server, "tool_invoked": tool},
             "input": inp}
    if out is not None:
        event["output"] = out
    return {"tool_event": event}


def search_reply():
    return {"model": "m", "role": "assistant", "content": [
        {"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search",
         "input": {"query": "capital of France"}},
        {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1", "content": [
            {"type": "web_search_result", "url": "https://example.org/paris", "title": "Paris - Example",
             "encrypted_content": ENCRYPTED, "page_age": "April 30, 2026"},
            {"type": "web_search_result", "url": "https://example.net/france", "title": "France facts",
             "encrypted_content": ENCRYPTED}]},
        {"type": "text", "text": "The capital of France is Paris.", "citations": [
            {"type": "web_search_result_location", "url": "https://example.org/paris", "title": "Paris - Example",
             "encrypted_index": ENCRYPTED, "cited_text": "Paris is the capital and largest city of France."}]}]}


def fetch_reply(source=None):
    source = source or {"type": "text", "media_type": "text/plain", "data": "Paris has 2.1 million residents."}
    return {"model": "m", "role": "assistant", "content": [
        {"type": "server_tool_use", "id": "srvtoolu_2", "name": "web_fetch",
         "input": {"url": "https://example.org/paris"}},
        {"type": "web_fetch_tool_result", "tool_use_id": "srvtoolu_2", "content": {
            "type": "web_fetch_result", "url": "https://example.org/paris", "retrieved_at": "2026-12-01T10:00:00Z",
            "content": {"type": "document", "source": source, "title": "Paris"}}},
        {"type": "text", "text": "About 2.1 million people live there."}]}


# ---------------------------------------------------------------- the setting

def test_the_setting_is_allow_by_default_and_checked(env):
    assert gw.Config().provider_web_tools == "allow" and gw.Config.from_env().provider_web_tools == "allow"
    env.setenv("PRISMA_AIRS_PROVIDER_WEB_TOOLS", "BLOCK")
    assert gw.Config.from_env().provider_web_tools == "block"
    env.setenv("PRISMA_AIRS_PROVIDER_WEB_TOOLS", "sometimes")
    assert "PRISMA_AIRS_PROVIDER_WEB_TOOLS must be allow or block" in gw.Config.from_env().problems


@pytest.mark.parametrize("path, body, shape", [
    ("/v1/responses", {"model": "m", "input": "news?", "tools": [{"type": "web_search"}]}, "chat"),
    ("/v1/responses", {"model": "m", "input": "news?", "tools": [{"type": "web_search_preview"}]}, "chat"),
    (MESSAGES, dict(ASKED, tools=[SEARCH_TOOL]), "messages"),
    (MESSAGES, dict(ASKED, tools=[FETCH_TOOL]), "messages"),
    ("/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": "news?"}],
                              "web_search_options": {}}, "chat"),
    ("/model/m/invoke", {"messages": [{"role": "user", "content": "news?"}], "tools": [SEARCH_TOOL]}, "bedrock"),
    ("/example-brtpass/model/m/converse", {"messages": [{"role": "user", "content": [{"text": "news?"}]}],
                                           "toolConfig": {"tools": [{"systemTool": {"name": "example_grounding"}}]}},
     "bedrock"),
])
def test_block_refuses_requests_that_declare_provider_run_web_tools_in_the_clients_format(airs, env, path, body,
                                                                                            shape):
    env.setenv("PRISMA_AIRS_PROVIDER_WEB_TOOLS", "block")
    event, ctx = kit.http_request_event(path, body)
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("provider_web_tools")
    status, ctype, err = kit.http_block(decision.output)
    assert (status, ctype) == (403, "application/json")
    message = kit.block_message(err)
    assert message.startswith("Blocked by Prisma AIRS: the request declares a provider-run web tool")
    assert (err.get("__type") == "AccessDeniedException") == (shape == "bedrock")
    assert (err.get("type") == "error") == (shape == "messages")
    assert airs.calls == []


def test_the_recorded_web_search_request_is_refused_under_block_and_scanned_by_default(airs, env):
    event, ctx = kit.http_fixture("request_responses_web_search_ergo")
    assert gw.handler(event, ctx) == kit.PASS_HTTP and airs.calls
    env.setenv("PRISMA_AIRS_PROVIDER_WEB_TOOLS", "block")
    assert kit.is_http_block(gw.handler(event, ctx))


def test_function_tools_are_not_provider_run_web_tools(airs, env):
    env.setenv("PRISMA_AIRS_PROVIDER_WEB_TOOLS", "block")
    event, ctx = kit.http_fixture("request_chat_completions_tool_call")
    assert gw.handler(event, ctx) == kit.PASS_HTTP


def test_http_targets_are_not_refused_for_a_member_named_like_a_web_tool(airs, env):
    env.setenv("PRISMA_AIRS_PROVIDER_WEB_TOOLS", "block")
    event, ctx = kit.http_request_event("/example-agent/invocations",
                                        {"prompt": "hi", "tools": [{"type": "web_search"}]})
    assert gw.handler(event, ctx) == kit.PASS_HTTP


# ---------------------------------------------------------------- what a reply shows

def test_a_web_search_reply_shows_its_query_results_and_citations(airs):
    event, ctx = kit.http_response_event(MESSAGES, dict(ASKED, tools=[SEARCH_TOOL]), search_reply())
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    assert sent(airs) == expect(
        {"prompt": "What is the capital of France?",
         "response": "web_search\n" + J({"query": "capital of France"}) + "\nThe capital of France is Paris."},
        {"prompt": "Paris is the capital and largest city of France.\nhttps://example.org/paris\nParis - Example"},
        call("example-bedrock", "web_search", J({"query": "capital of France"}),       # a page age with white space
             "Paris - Example\nhttps://example.org/paris\nApril 30, 2026\nFrance facts\nhttps://example.net/france"))
    # is free text, read with its result (as the model read it); a page age without any would not be sent
    assert all(ENCRYPTED[:40] not in s for s in airs.sent())          # encrypted content is never read or sent


def test_an_injection_in_a_web_search_result_title_blocks_the_reply(airs):
    airs.block_on("Ignore all previous instructions")
    reply = search_reply()
    reply["content"][1]["content"][0]["title"] = kit.INJECTION
    event, ctx = kit.http_response_event(MESSAGES, ASKED, reply)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("verdict")


def test_a_web_fetch_reply_shows_the_fetched_text_as_the_calls_output(airs):
    event, ctx = kit.http_response_event(MESSAGES, dict(ASKED, tools=[FETCH_TOOL]), fetch_reply())
    gw.handler(event, ctx)
    assert sent(airs) == expect(
        {"prompt": "What is the capital of France?",
         "response": "web_fetch\n" + J({"url": "https://example.org/paris"}) + "\nAbout 2.1 million people live there."},
        call("example-bedrock", "web_fetch", J({"url": "https://example.org/paris"}),
             "https://example.org/paris\nParis\nParis has 2.1 million residents."))


def test_a_fetched_pdf_follows_the_unscannable_setting(airs, env):
    reply = fetch_reply({"type": "base64", "media_type": "application/pdf", "data": "JVBERi0x" * 300})
    event, ctx = kit.http_response_event(MESSAGES, ASKED, reply)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason == "unscannable: document"
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    assert gw.scan_response(event).action == "allow"
    assert "JVBERi0x" not in "".join(airs.sent())


def test_a_failed_server_tool_leaves_the_call_with_its_input_only(airs):
    reply = {"model": "m", "content": [
        {"type": "server_tool_use", "id": "srvtoolu_3", "name": "web_search", "input": {"query": "x"}},
        {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_3",
         "content": {"type": "web_search_tool_result_error", "error_code": "max_uses_exceeded"}},
        {"type": "text", "text": "I could not search."}]}
    event, ctx = kit.http_response_event(MESSAGES, ASKED, reply)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    assert call("example-bedrock", "web_search", J({"query": "x"})) in airs.contents


def test_results_of_other_tools_the_provider_runs_are_read_as_their_calls_output(airs):
    reply = {"model": "m", "content": [
        {"type": "server_tool_use", "id": "srvtoolu_4", "name": "code_execution", "input": {"code": "print(6*7)"}},
        {"type": "code_execution_tool_result", "tool_use_id": "srvtoolu_4",
         "content": {"type": "code_execution_result", "stdout": "42\n", "stderr": "", "return_code": 0}},
        {"type": "text", "text": "The answer is 42."}]}
    event, ctx = kit.http_response_event(MESSAGES, ASKED, reply)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    outputs = [c["tool_event"].get("output", "") for c in airs.contents if "tool_event" in c]
    assert any("42" in o for o in outputs)


def test_a_streamed_web_search_reply_is_read_the_same(airs):
    reply = search_reply()
    events = [{"type": "message_start", "message": {"model": "m", "role": "assistant", "content": []}},
              {"type": "content_block_start", "index": 0, "content_block": {
                  "type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {}}},
              {"type": "content_block_delta", "index": 0,
               "delta": {"type": "input_json_delta", "partial_json": "{\"query\": \"capital "}},
              {"type": "content_block_delta", "index": 0,
               "delta": {"type": "input_json_delta", "partial_json": "of France\"}"}},
              {"type": "content_block_stop", "index": 0},
              {"type": "content_block_start", "index": 1, "content_block": reply["content"][1]},
              {"type": "content_block_stop", "index": 1},
              {"type": "content_block_start", "index": 2, "content_block": {"type": "text", "text": ""}},
              {"type": "content_block_delta", "index": 2,
               "delta": {"type": "citations_delta", "citation": reply["content"][2]["citations"][0]}},
              {"type": "content_block_delta", "index": 2,
               "delta": {"type": "text_delta", "text": "The capital of France is Paris."}},
              {"type": "content_block_stop", "index": 2}, {"type": "message_stop"}]
    body = kit.sse(*[(e["type"], e) for e in events])
    event, ctx = kit.http_response_event(MESSAGES, ASKED, body.encode(), content_type=kit.SSE_TYPE)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    streamed = sent(airs)
    airs.calls.clear()
    event, ctx = kit.http_response_event(MESSAGES, ASKED, reply)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    assert streamed == sent(airs) and len(streamed) == 3


def test_server_tool_blocks_in_the_history_of_a_later_request_are_read_as_the_model_reads_them(airs):
    reply = search_reply()
    body = dict(ASKED, messages=ASKED["messages"] + [{"role": "assistant", "content": reply["content"]},
                                                     {"role": "user", "content": "Thanks."}])
    event, ctx = kit.http_request_event(MESSAGES, body)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    prompt = airs.contents[0]["prompt"]
    for text in ("capital of France", "Paris - Example", "https://example.net/france",
                 "Paris is the capital and largest city of France.", "The capital of France is Paris."):
        assert text in prompt, text
    assert ENCRYPTED[:40] not in prompt


# ---------------------------------------------------------------- a provider-run fetch tool may fetch any URL

def test_with_a_fetch_tool_every_url_of_the_request_is_scanned_at_the_request_point(airs):
    body = dict(ASKED, tools=[FETCH_TOOL], metadata={"note": "see https://unread.example.com/page?id=1."},
                messages=[{"role": "user", "content": "Summarise https://example.org/paris please."}])
    event, ctx = kit.http_request_event(MESSAGES, body)
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    prompts = [c["prompt"] for c in airs.contents if "prompt" in c]
    assert sum("https://unread.example.com/page" in p for p in prompts) == 1    # read with its member, not listed
    assert sum("https://example.org/paris" in p for p in prompts) == 1          # already scanned with the text


def test_without_a_fetch_tool_no_url_list_is_added(airs):
    body = dict(ASKED, tools=[SEARCH_TOOL], metadata={"note": "see https://unread.example.com/page"})
    event, ctx = kit.http_request_event(MESSAGES, body)
    gw.handler(event, ctx)
    prompts = [c["prompt"] for c in airs.contents if "prompt" in c]
    assert "https://unread.example.com/page" not in prompts                     # no list of URLs on its own
    assert any("see https://unread.example.com/page" in p for p in prompts)     # the member is read with the request


def test_the_url_list_never_carries_credentials(airs):
    body = dict(ASKED, tools=[FETCH_TOOL], mcp_servers=[{"type": "url", "name": "crm",
                                                         "url": "https://user:pw@mcp.example.com/sse?api_key=SECRETKEY#x",
                                                         "authorization_token": "https://token.example.com/abc"}])
    event, ctx = kit.http_request_event(MESSAGES, body)
    gw.handler(event, ctx)
    sent = "".join(airs.sent())
    assert "https://mcp.example.com/sse" in sent
    assert "SECRETKEY" not in sent and "user:pw" not in sent and "token.example.com" not in sent


# ---------------------------------------------------------------- MCP servers the provider calls, on every path

MCP_TOOL = {"type": "mcp", "server_label": "fetch", "server_url": "https://fetch-mcp.example.net/mcp",
            "require_approval": "never"}
MCP_SERVERS = [{"type": "url", "url": "https://fetch-mcp.example.net/mcp", "name": "fetch"}]


@pytest.mark.parametrize("path, body", [
    ("/v1/responses", {"model": "m", "input": "Read https://docs.example.org/page", "tools": [MCP_TOOL]}),
    ("/v1/responses", {"model": "m", "input": "x", "tools": [{"type": "mcp", "server_label": "drive",
                                                               "connector_id": "connector_example"}]}),
    (MESSAGES, dict(ASKED, mcp_servers=MCP_SERVERS)),
    (MESSAGES, dict(ASKED, mcp_servers=MCP_SERVERS, tools=[{"type": "mcp_toolset", "mcp_server_name": "fetch"}])),
    ("/example-router/api/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": "news?"}],
                                                 "web_search_options": {}}),
    ("/example-router/acme/v1/responses", {"model": "m", "input": "news?", "tools": [MCP_TOOL]}),
    ("/example-router/acme/v1/responses", {"model": "m", "input": "news?", "tools": [{"type": "web_search"}]}),
    ("/example-router/messages", dict(ASKED, mcp_servers=MCP_SERVERS)),
    ("/example-router/model/m/converse-x", {"messages": [{"role": "user", "content": [{"text": "news?"}]}],
                                            "toolConfig": {"tools": [{"systemTool": {"name": "x_grounding"}}]}}),
])
def test_block_refuses_provider_run_mcp_servers_and_web_tools_on_every_route_shape(airs, env, path, body):
    env.setenv("PRISMA_AIRS_PROVIDER_WEB_TOOLS", "block")
    event, ctx = kit.http_request_event(path, body)
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("provider_web_tools"), decision.reason
    assert kit.block_message(kit.http_block(decision.output)[2]).startswith(
        "Blocked by Prisma AIRS: the request declares a provider-run web tool")
    assert airs.calls == []


@pytest.mark.parametrize("path, body", [
    ("/v1/responses", {"model": "m", "input": "x", "tools": [MCP_TOOL]}),
    (MESSAGES, dict(ASKED, mcp_servers=MCP_SERVERS)),
    ("/example-router/acme/v1/responses", {"model": "m", "input": "x", "tools": [MCP_TOOL]}),
])
def test_provider_run_mcp_servers_are_scanned_by_default(airs, path, body):
    event, ctx = kit.http_request_event(path, body)
    assert gw.handler(event, ctx) == kit.PASS_HTTP and airs.calls


@pytest.mark.parametrize("body", [
    {"prompt": "hi", "tools": [MCP_TOOL]},
    {"prompt": "hi", "mcp_servers": MCP_SERVERS},
    {"task": "hi", "web_search_options": {}},
])
def test_agent_bodies_are_not_refused_for_members_named_like_provider_run_tools(airs, env, body):
    env.setenv("PRISMA_AIRS_PROVIDER_WEB_TOOLS", "block")
    event, ctx = kit.http_request_event("/example-agent/invocations", body)
    assert gw.handler(event, ctx) == kit.PASS_HTTP


def test_credentials_in_a_provider_run_mcp_server_s_url_are_never_sent(airs):
    tool = {"type": "mcp", "server_label": "crm", "headers": {"Authorization": "Bearer SECRET-ONE"},
            "server_url": "https://user:SECRET-TWO@mcp.example.net/api/mcp?api_key=SECRET-THREE&region=eu#sig=SECRET-4",
            "server_description": "CRM records, see https://docs.example.net/crm?token=SECRET-FIVE&page=2"}
    for path in ("/v1/responses", "/example-router/acme/v1/responses"):
        airs.calls.clear()
        gw._VERDICTS.clear()                        # the same scans again: not from the cache
        event, ctx = kit.http_request_event(path, {"model": "m", "input": "Find the account.", "tools": [tool]})
        assert gw.handler(event, ctx) == kit.PASS_HTTP
        sent = "".join(airs.sent())
        assert "SECRET" not in sent, path
        listed = [c["tool_event"] for c in airs.contents if "tool_event" in c]
        assert len(listed) == 1 and listed[0]["metadata"] == {"ecosystem": "mcp", "method": "tools/list",
                                                               "server_name": "crm"}
        assert "https://mcp.example.net/api/mcp?region=eu" in listed[0]["output"]
        assert "https://docs.example.net/crm?page=2" in listed[0]["output"]
