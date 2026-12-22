"""Metadata on http routes, and what is logged.

ai_model is the requested model (the body's model, else the model in the path), the reply's model at the RESPONSE
point when it names one; an ARN-style id loses its account part; every value is fitted to the length Prisma AIRS
accepts. transaction_id is the gateway's request id. http events carry no caller principal, so app_user is omitted
(or the bearer token's sub with jwt-sub and request headers). session_id is the AgentCore Runtime session header.
Headers are never logged or sent.
"""
import base64
import json
import logging
import re

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

USER = [{"role": "user", "content": "Say hello."}]


def metadata(airs):
    return airs.calls[-1]["json"]["metadata"]


@pytest.mark.parametrize("path, body, model", [
    ("/v1/chat/completions", {"model": "example-bedrock/acme.gen-oss-20b-1:0", "messages": USER},
     "example-bedrock/acme.gen-oss-20b-1:0"),
    ("/model/us.amazon.star-lite-v1:0/invoke", {"messages": [{"role": "user", "content": [{"text": "Say hello."}]}]},
     "us.amazon.star-lite-v1:0"),
    ("/model/arn:aws:bedrock:us-east-1:111122223333:inference-profile/us.amazon.star-lite-v1:0/invoke",
     {"messages": [{"role": "user", "content": [{"text": "Say hello."}]}]},
     "inference-profile/us.amazon.star-lite-v1:0"),
    ("/v1/chat/completions", {"model": "example-bedrock/arn:aws:bedrock:us-east-1:111122223333:"
                                       "application-inference-profile/abcd1234", "messages": USER},
     "example-bedrock/application-inference-profile/abcd1234"),
    ("/example-brtpass/model/us.amazon.star-lite-v1:0/converse",
     {"messages": [{"role": "user", "content": [{"text": "Say hello."}]}]}, "us.amazon.star-lite-v1:0"),
])
def test_ai_model_is_the_requested_model_and_an_arn_loses_its_account(airs, path, body, model):
    event, ctx = kit.http_request_event(path, body)
    gw.handler(event, ctx)
    assert metadata(airs)["ai_model"] == model
    assert "111122223333:" not in airs.sent()[-1]


def test_a_long_model_id_is_fitted_to_what_prisma_airs_accepts(airs):
    model = "example-bedrock/" + "m" * 150
    event, ctx = kit.http_request_event("/v1/chat/completions", {"model": model, "messages": USER})
    gw.handler(event, ctx)
    sent = metadata(airs)["ai_model"]
    assert len(sent.encode()) <= 100 and re.search(r"~[0-9a-f]{16}$", sent)


def test_http_targets_send_no_ai_model(airs):
    event, ctx = kit.http_request_event("/example-agent/invocations", {"model": "my-own-field", "prompt": "hi"})
    gw.handler(event, ctx)
    assert "ai_model" not in metadata(airs)


def test_mcp_traffic_still_sends_no_ai_model(airs):
    event, ctx = kit.fixture("request_tools_call_2025_echo")
    gw.handler(event, ctx)
    assert "ai_model" not in metadata(airs)


def test_app_user_is_omitted_on_http_routes(airs):
    event, ctx = kit.http_fixture("request_chat_completions_headers")
    assert event["http"]["gatewayRequest"]["headers"]
    gw.handler(event, ctx)
    assert "app_user" not in metadata(airs)


def jwt(claims):
    def part(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return part({"alg": "RS256", "typ": "JWT"}) + "." + part(claims) + ".c2lnbmF0dXJl"


def test_jwt_sub_mode_reads_the_bearer_token_of_an_http_request(airs, env):
    token = jwt({"sub": "user-42"})
    event, ctx = kit.http_request_event("/v1/chat/completions", {"model": "m", "messages": USER},
                                        headers={"Authorization": "Bearer " + token})
    gw.handler(event, ctx)
    assert "app_user" not in metadata(airs)
    env.setenv("PRISMA_AIRS_IDENTITY", "jwt-sub")
    gw._VERDICTS.clear()                    # the verdict cache would answer the same request without a scan
    gw.handler(event, ctx)
    assert metadata(airs)["app_user"] == "user-42"
    assert token not in airs.sent()[-1] and "Bearer" not in airs.sent()[-1]


def test_session_id_is_the_runtime_session_header_of_the_response(airs):
    event, ctx = kit.http_fixture("response_runtime_json")
    gw.handler(event, ctx)
    assert airs.calls[-1]["json"]["session_id"] == "example-probe-session-0000000000000001"


def test_session_id_is_read_from_request_headers_when_the_gateway_passes_them(airs):
    event, ctx = kit.http_fixture("request_runtime_headers")
    gw.handler(event, ctx)
    assert airs.calls[-1]["json"]["session_id"] == "example-probe-session-0000000000000001"


def test_without_the_header_there_is_no_session_id(airs):
    event, ctx = kit.http_fixture("request_chat_completions_plain")
    gw.handler(event, ctx)
    assert "session_id" not in airs.calls[-1]["json"]


@pytest.mark.parametrize("name", ["request_runtime_headers", "response_runtime_headers",
                                  "request_chat_completions_headers"])
def test_headers_are_never_logged_or_sent(airs, caplog, name):
    event, ctx = kit.http_fixture(name)
    headers = event["http"]["gatewayRequest"]["headers"]
    with caplog.at_level(logging.DEBUG):
        gw.handler(event, ctx)
    secrets = [headers["X-Forwarded-For"], headers["User-Agent"], headers["X-Amzn-Trace-Id"], headers["Host"]]
    for value in secrets:
        assert value not in caplog.text, value
        assert all(value not in s for s in airs.sent()), value
    assert kit.SOURCE_IP not in caplog.text and "192.0.2.10" not in caplog.text


def test_one_log_line_per_http_decision_with_route_model_and_reason(airs, caplog):
    airs.block_on("Hello")
    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        for name in ("request_chat_completions_plain", "response_chat_completions_plain", "request_models_list",
                     "request_runtime_json"):
            event, ctx = kit.http_fixture(name)
            gw.handler(event, ctx)
    lines = [r for r in caplog.records if r.name == "prisma_airs"]
    records = [json.loads(r.getMessage().split(" ", 1)[1]) for r in lines]
    assert [(r["point"], r["route"], r["action"]) for r in records] == [
        ("REQUEST", "chat_completions", "allow"), ("RESPONSE", "chat_completions", "block"),
        ("REQUEST", "models", "skip"), ("REQUEST", "http", "allow")]
    assert records[0]["model"] == "example-bedrock/acme.gen-oss-20b-1:0"
    assert records[1]["model"] == "acme.gen-oss-20b-1:0" and records[1]["scan_ids"]
    assert records[3]["target"] == "example-agent" and "model" not in records[3]
    assert all(r["transaction_id"] for r in records)
    assert lines[1].levelno == logging.WARNING and lines[0].levelno == logging.INFO
    text = caplog.text
    assert "Say hello in three words" not in text and "Hello, world, friend" not in text and "hello runtime" not in text


# ---------------------------------------------------------------- the Runtime agent, the MCP session

RUNTIME_ARN = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/example_gw_agent-EXAMPLE01"
AGENT_META = {"agent_id": "example_gw_agent-EXAMPLE01",
              "agent_arn": "arn:aws:bedrock-agentcore:us-east-1::runtime/example_gw_agent-EXAMPLE01"}


def test_the_runtime_a_long_form_path_names_is_sent_as_agent_metadata_without_the_account(airs, caplog):
    event, ctx = kit.http_fixture("request_runtime_long_path")
    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        gw.handler(event, ctx)
    assert metadata(airs)["agent_meta"] == AGENT_META
    assert "123456789012" not in airs.sent()[-1] and "123456789012" not in caplog.text


@pytest.mark.parametrize("point", ["request", "response"])
def test_the_runtime_is_named_at_both_points_and_an_escaped_arn_is_read(airs, point):
    path = "/example-agent/runtimes/" + RUNTIME_ARN.replace(":", "%3A").replace("/", "%2F") + "/invocations"
    if point == "request":
        event, ctx = kit.http_request_event(path, {"prompt": "hello"})
    else:
        event, ctx = kit.http_response_event(path, {"prompt": "hello"}, {"result": "Hello."})
    gw.handler(event, ctx)
    assert metadata(airs)["agent_meta"] == AGENT_META


def test_a_long_runtime_id_is_fitted_to_what_prisma_airs_accepts(airs):
    path = "/example-agent/runtimes/arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/" + "a" * 300 + \
        "/invocations"
    event, ctx = kit.http_request_event(path, {"prompt": "hello"})
    gw.handler(event, ctx)
    meta = metadata(airs)["agent_meta"]
    assert len(meta["agent_id"].encode()) <= 256 and re.search(r"~[0-9a-f]{16}$", meta["agent_id"])
    assert len(meta["agent_arn"].encode()) <= 2048 and "123456789012" not in meta["agent_arn"]


@pytest.mark.parametrize("path", ["/example-agent/invocations", "/example-agent/runtimes/not-an-arn/invocations",
                                  "/v1/chat/completions", "/example-agent/runtimes/" + RUNTIME_ARN + "/other"])
def test_other_paths_send_no_agent_metadata(airs, path):
    body = {"model": "m", "messages": USER} if path.startswith("/v1") else {"prompt": "hello"}
    event, ctx = kit.http_request_event(path, body)
    gw.handler(event, ctx)
    assert "agent_meta" not in metadata(airs)


MCP_CALL = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "report", "arguments": {"q": "x"}}}
MCP_ANSWER = {"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "done"}], "isError": False}}


def test_the_mcp_session_id_of_the_request_headers_is_the_session_id_on_mcp_over_http(airs):
    event, ctx = kit.http_request_event("/example-mcphttp/mcp", MCP_CALL, headers={"Mcp-Session-Id": "sess-123"})
    gw.handler(event, ctx)
    assert airs.calls[-1]["json"]["session_id"] == "sess-123"


def test_the_mcp_session_id_of_the_response_headers_is_the_session_id_on_mcp_over_http(airs):
    event, ctx = kit.http_response_event("/example-mcphttp/mcp", MCP_CALL, MCP_ANSWER,
                                         headers={"mcp-session-id": "sess-456"})
    gw.handler(event, ctx)
    assert airs.calls[-1]["json"]["session_id"] == "sess-456"


def test_the_mcp_session_header_names_no_session_on_other_traffic(airs):
    event, ctx = kit.http_request_event("/example-agent/invocations", {"prompt": "hello"},
                                        headers={"Mcp-Session-Id": "sess-123"})
    gw.handler(event, ctx)
    assert "session_id" not in airs.calls[-1]["json"]
    event, ctx = kit.http_request_event("/example-mcphttp/mcp", MCP_CALL, headers={
        "Mcp-Session-Id": "sess-123", "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": "runtime-session-1"})
    gw.handler(event, ctx)
    assert airs.calls[-1]["json"]["session_id"] == "runtime-session-1"
