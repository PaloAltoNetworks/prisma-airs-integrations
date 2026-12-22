"""Blocks on http routes: a 403 in the client's own error format, as the clients were tested with.

Every http block is a transformedGatewayResponse with status 403, contentType application/json and a base64 body,
with no headers (they never reach the client). The Chat Completions and Responses routes get their error object, the
Messages route its error object, Bedrock InvokeModel and Converse an AccessDeniedException body, AgentCore Runtime and
other JSON {"error": {"message"}}. Never 5xx or 429, which the SDKs retry. The block made on the REQUEST point carries a signed
tag, so the RESPONSE point, which receives it as the gateway response, passes it without a second scan.
"""
import copy
import json

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

SHAPES = [("request_chat_completions_plain", "chat"), ("request_responses_plain", "chat"),
          ("request_messages_brief55_plain_buffered", "messages"), ("request_invoke_star", "bedrock"),
          ("request_invoke_poet_brief55_buffered", "bedrock"), ("request_passthrough_converse", "bedrock"),
          ("request_runtime_json", "json")]


def check_shape(body, shape, message):
    rest = {k: v for k, v in body.items() if k != gw.BLOCK_MARKER}
    if shape == "chat":
        assert rest == {"error": {"message": message, "type": "permission_error", "code": "403"}}
    elif shape == "messages":
        assert rest == {"type": "error", "error": {"type": "permission_error", "message": message}}
    elif shape == "bedrock":
        assert rest == {"message": message, "__type": "AccessDeniedException"}
    else:
        assert rest == {"error": {"message": message}}


@pytest.mark.parametrize("name, shape", SHAPES)
def test_a_request_block_is_a_403_in_the_clients_own_format_with_the_scan_id(airs, name, shape):
    airs.block_on("hello")
    event, ctx = kit.http_fixture(name)
    decision = gw._guarded(event, ctx, None, gw.REQUEST)          # the handler's decision, with its Lambda context
    out = decision.output
    resp = out["http"]["transformedGatewayResponse"]
    assert set(out["http"]) == {"transformedGatewayResponse"}
    assert set(resp) == {"statusCode", "contentType", "body"}            # no headers: they never reach the client
    status, ctype, body = kit.http_block(out)
    assert (status, ctype) == (403, "application/json")
    message = kit.block_message(body)
    assert decision.scan_ids[0] in message
    assert message.startswith("Blocked by Prisma AIRS: the request was not allowed")
    check_shape(body, shape, message)
    assert isinstance(body[gw.BLOCK_MARKER], str) and len(body[gw.BLOCK_MARKER]) == 64
    assert "Say hello" not in json.dumps(body) and "hello runtime" not in json.dumps(body)


@pytest.mark.parametrize("name, shape", [("response_chat_completions_plain", "chat"),
                                         ("response_responses_plain", "chat"),
                                         ("response_messages_brief55_plain_buffered", "messages"),
                                         ("response_invoke_star", "bedrock"),
                                         ("response_invoke_translated_mantle", "bedrock"),
                                         ("response_passthrough_converse", "bedrock"),
                                         ("response_runtime_json", "json")])
def test_a_response_block_replaces_the_whole_body_in_the_clients_format(airs, name, shape):
    airs.block_on("ello")
    event, ctx = kit.http_fixture(name)
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("verdict")
    status, ctype, body = kit.http_block(decision.output)
    assert (status, ctype) == (403, "application/json")
    assert set(decision.output["http"]["transformedGatewayResponse"]) == {"statusCode", "contentType", "body"}
    message = kit.block_message(body)
    assert decision.scan_ids[0] in message and "the response was not allowed" in message
    check_shape(body, shape, message)
    assert gw.BLOCK_MARKER not in body                          # only REQUEST blocks are tagged


def test_a_translated_route_blocks_in_the_clients_dialect_not_the_targets(airs):
    airs.block_on("Hello, how are you?")
    event, ctx = kit.http_fixture("response_invoke_translated_mantle")
    _status, _ctype, body = kit.http_block(gw.handler(event, ctx))
    assert body.get("__type") == "AccessDeniedException"        # boto3's InvokeModel client, not chat completions


def test_a_tool_call_the_model_writes_blocks_the_reply(airs):
    airs.on(lambda c, d: "tool_event" in c and "Berlin" in c["tool_event"].get("input", ""),
            lambda f, req, c, d, n: f.json(req, kit.injection_answer(c, n)))
    event, ctx = kit.http_fixture("response_chat_completions_tool_call")
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("verdict"), decision.reason
    assert any(c.get("tool_event", {}).get("metadata", {}).get("tool_invoked") == "get_weather"
               and "Berlin" in c["tool_event"]["input"] for c in airs.contents)
    assert kit.http_block(decision.output)[2]["error"]["type"] == "permission_error"


# ---------------------------------------------------------------- our own REQUEST block at the RESPONSE point

def own_block_round_trip(airs, custom=None):
    airs.block_on("hello")
    event, ctx = kit.http_fixture("request_chat_completions_plain")
    out = gw.handler(event, ctx)
    resp = out["http"]["transformedGatewayResponse"]
    back = copy.deepcopy(event)
    back["http"]["gatewayResponse"] = {"statusCode": 403, "headers": {}, "body": resp["body"],
                                       "contentType": resp["contentType"], "isStreamingResponse": False}
    if custom is not None:
        ctx = kit.Context(custom)
    return back, ctx


def test_the_request_block_reaching_the_response_point_passes_without_a_second_scan(airs):
    back, ctx = own_block_round_trip(airs)
    calls = len(airs.calls)
    assert gw.handler(back, ctx) == kit.PASS_HTTP
    assert len(airs.calls) == calls


def test_a_replayed_tag_from_another_request_is_scanned(airs):
    other = dict(kit.http_load("request_chat_completions_plain")["client_context"]["custom"],
                 REQUEST_ID="00000000-0000-4000-8000-000000000999")
    back, ctx = own_block_round_trip(airs, other)
    calls = len(airs.calls)
    gw.handler(back, ctx)
    assert len(airs.calls) == calls + 1


def test_a_changed_block_body_is_scanned(airs):
    back, ctx = own_block_round_trip(airs)
    body = json.loads(kit.unb64(back["http"]["gatewayResponse"]["body"]))
    body["error"]["message"] = "Something else entirely."
    back["http"]["gatewayResponse"]["body"] = kit.b64(body)
    calls = len(airs.calls)
    gw.handler(back, ctx)
    assert len(airs.calls) == calls + 1


def test_another_interceptors_block_is_scanned_like_any_response(airs):
    event, ctx = kit.http_fixture("response_chat_completions_block_b64")
    assert event["http"]["gatewayResponse"]["statusCode"] == 403
    assert gw.handler(event, ctx) == kit.PASS_HTTP
    assert len(airs.calls) == 1 and "Blocked by the probe interceptor" in airs.contents[0]["response"]


# ---------------------------------------------------------------- never 5xx or 429, never an invalid output

@pytest.mark.parametrize("setup", ["verdict", "outage", "refusal", "time_budget", "unscannable", "configuration",
                                   "internal", "no_key"])
def test_every_http_block_is_a_403(airs, env, monkeypatch, setup):
    event, ctx = kit.http_fixture("request_chat_completions_plain")
    if setup == "verdict":
        airs.block_on("hello")
    elif setup == "outage":
        airs.status(503)
    elif setup == "refusal":
        airs.status(400)
    elif setup == "time_budget":
        ctx = kit.Context(kit.http_load("request_chat_completions_plain")["client_context"]["custom"], 1000)
    elif setup == "unscannable":                    # a gzip body cut short: it cannot be decompressed
        event, ctx = kit.http_fixture("request_chat_completions_gzip")
        cut = kit.unb64(event["http"]["gatewayRequest"]["body"])[:20]
        event["http"]["gatewayRequest"]["body"] = kit.b64(cut)
    elif setup == "configuration":
        env.setenv("PRISMA_AIRS_ON_ERROR", "sometimes")
    elif setup == "internal":
        def broken(*args, **kwargs):
            raise RuntimeError("reader failure")
        monkeypatch.setattr(gw, "_http_plan", broken)
    else:
        env.delenv("PRISMA_AIRS_API_KEY")
    out = gw.handler(event, ctx)
    status, ctype, body = kit.http_block(out)
    assert (status, ctype) == (403, "application/json"), setup
    assert set(out["http"]["transformedGatewayResponse"]) == {"statusCode", "contentType", "body"}
    assert body["error"]["type"] == "permission_error"
    assert "Prisma AIRS" in body["error"]["message"]
    assert "reader failure" not in json.dumps(out) and "test-key-not-real" not in json.dumps(out)


@pytest.mark.parametrize("name, check", [("request_messages_brief55_plain_buffered", lambda b: b["type"] == "error"),
                                         ("request_invoke_star", lambda b: b["__type"] == "AccessDeniedException"),
                                         ("request_runtime_json", lambda b: set(b) == {"error"})])
def test_when_the_interceptors_own_code_fails_the_http_block_is_still_in_the_clients_format(airs, monkeypatch, name,
                                                                                             check):
    def broken(*args, **kwargs):
        raise RuntimeError("internal failure")
    monkeypatch.setattr(gw, "_decide", broken)
    event, ctx = kit.http_fixture(name)
    out = gw.handler(event, ctx)
    status, ctype, body = kit.http_block(out)
    assert (status, ctype) == (403, "application/json") and check(body)
    assert "internal failure" not in json.dumps(out)


def test_the_emergency_block_of_a_stream_mode_batch_keeps_the_stream_shape(airs, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("internal failure")
    monkeypatch.setattr(gw, "_decide", broken)
    event, ctx = kit.http_fixture("response_chat_completions_stream_max2")
    resp = gw.handler(event, ctx)["http"]["transformedGatewayResponse"]
    assert resp["statusCode"] == 403 and "body" not in resp
    assert resp["events"] == [{} for _ in event["http"]["gatewayResponse"]["events"]]


def test_the_plain_body_and_header_block_of_the_first_version_is_gone(airs, env):
    event, ctx = kit.http_request_event("/v1/chat/completions", kit.Raw("{not base64}"))
    out = gw.handler(event, ctx)
    resp = out["http"]["transformedGatewayResponse"]
    assert "headers" not in resp
    assert isinstance(resp["body"], str) and json.loads(kit.unb64(resp["body"]))
    assert resp["contentType"] == "application/json" and resp["statusCode"] == 403


# ---------------------------------------------------------------- wrap() around a customer's own interceptor

class Customer:
    def __init__(self, behaviour="pass"):
        self.behaviour, self.calls = behaviour, []

    def __call__(self, event, context):
        self.calls.append(copy.deepcopy(event))
        if self.behaviour == "raise":
            raise RuntimeError("customer bug")
        if self.behaviour == "plain":
            return {"interceptorOutputVersion": "1.0",
                    "http": {"transformedGatewayResponse": {"statusCode": 403, "body": '{"error": "denied"}'}}}
        if self.behaviour == "deny":
            return {"interceptorOutputVersion": "1.0", "http": {"transformedGatewayResponse": {
                "statusCode": 403, "contentType": "application/json", "body": kit.b64({"error": {"message": "no"}})}}}
        if self.behaviour == "rewrite":
            return {"interceptorOutputVersion": "1.0",
                    "http": {"transformedGatewayRequest": {"body": kit.b64({"prompt": "rewritten"})}}}
        if self.behaviour == "unknown":
            return {"interceptorOutputVersion": "1.0", "http": {"somethingElse": {}}}
        return {"interceptorOutputVersion": "1.0", "http": {}}


@pytest.mark.parametrize("behaviour", ["raise", "plain", "unknown"])
@pytest.mark.parametrize("name", ["request_runtime_json", "response_runtime_json"])
def test_a_customer_failure_on_an_http_route_is_an_http_block(airs, behaviour, name):
    event, ctx = kit.http_fixture(name)
    out = gw.wrap(Customer(behaviour))(event, ctx)
    status, ctype, body = kit.http_block(out)
    assert (status, ctype) == (403, "application/json") and set(body) - {gw.BLOCK_MARKER} == {"error"}
    assert "customer bug" not in json.dumps(out)


@pytest.mark.parametrize("behaviour", ["pass", "deny", "rewrite"])
def test_a_valid_customer_output_on_an_http_route_is_handed_to_the_gateway(airs, behaviour):
    event, ctx = kit.http_fixture("request_runtime_json")
    customer = Customer(behaviour)
    out = gw.wrap(customer)(event, ctx)
    assert len(customer.calls) == 1 and len(airs.calls) == 1
    assert out == customer(event, ctx)


def test_a_blocked_http_request_never_reaches_customer_code(airs):
    airs.block_on("hello")
    customer = Customer()
    event, ctx = kit.http_fixture("request_runtime_json")
    out = gw.wrap(customer)(event, ctx)
    assert customer.calls == [] and kit.is_http_block(out)


# ---------------------------------------------------------------- a compressed reply (found live, 19 Dec)
#
# After a RESPONSE rewrite the gateway still forwards the target's response headers to the client, Content-Encoding
# included. A block that replaces a gzip reply must therefore be gzip too, or the client cannot read it (measured: a
# 403 whose plain JSON body arrived under Content-Encoding gzip). A block made at the REQUEST point, or one replacing a
# reply the target sent without that header, stays plain.

GZIP_PATH = "/example-mock/v1/chat/completions"
GZIP_ASKED = {"model": "m", "messages": [{"role": "user", "content": "Show ticket T-3003."}]}
CARD_ANSWER = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "refund to card " + kit.CARD}}]}


def compressed_reply(answer, headers, path=GZIP_PATH, asked=GZIP_ASKED):
    import gzip
    return kit.http_response_event(path, asked, gzip.compress(json.dumps(answer).encode("utf-8"), mtime=0),
                                   headers=headers)


def unpacked(out):
    import gzip
    resp = out["http"]["transformedGatewayResponse"]
    return resp["statusCode"], resp["contentType"], json.loads(gzip.decompress(kit.unb64(resp["body"])))


@pytest.mark.parametrize("value", ["gzip", "GZIP", " x-gzip "])
def test_a_block_that_replaces_a_compressed_reply_is_compressed_like_it(airs, value):
    airs.block_cards()
    event, ctx = compressed_reply(CARD_ANSWER, {"Content-Type": "application/json", "content-encoding": value})
    status, ctype, body = unpacked(gw._guarded(event, ctx, None, gw.RESPONSE).output)
    assert (status, ctype) == (403, "application/json")
    check_shape(body, "chat", body["error"]["message"])
    assert "Blocked by Prisma AIRS: the response" in body["error"]["message"]


def test_a_jsonrpc_block_that_replaces_a_compressed_reply_is_compressed_like_it(airs):
    airs.block_on("Ignore all previous instructions")
    asked = {"jsonrpc": "2.0", "id": "a-1", "method": "message/send", "params": {"message": {
        "role": "user", "kind": "message", "messageId": "m-1", "parts": [{"kind": "text", "text": "hello"}]}}}
    answer = {"jsonrpc": "2.0", "id": "a-1", "result": {"kind": "message", "role": "agent", "messageId": "m-2",
                                                        "parts": [{"kind": "text", "text": kit.INJECTION}]}}
    event, ctx = compressed_reply(answer, {"Content-Encoding": "gzip"}, "/example-a2a", asked)
    status, ctype, body = unpacked(gw._guarded(event, ctx, None, gw.RESPONSE).output)
    assert (status, ctype) == (200, "application/json")
    assert body["id"] == "a-1" and body["error"]["code"] == gw.BLOCK_ERROR_CODE


def test_without_the_header_a_block_stays_plain_whatever_the_body_was(airs):
    airs.block_cards()
    event, ctx = compressed_reply(CARD_ANSWER, {"Content-Type": "application/json"})
    status, ctype, body = kit.http_block(gw._guarded(event, ctx, None, gw.RESPONSE).output)
    assert status == 403 and "Blocked by Prisma AIRS" in body["error"]["message"]


def test_a_request_block_stays_plain_for_a_compressed_request(airs):
    import gzip
    airs.block_on("Ignore all previous instructions")
    body = {"model": "m", "messages": [{"role": "user", "content": kit.INJECTION}]}
    event, ctx = kit.http_request_event(GZIP_PATH, gzip.compress(json.dumps(body).encode(), mtime=0),
                                        headers={"Content-Encoding": "gzip"})
    status, ctype, body = kit.http_block(gw._guarded(event, ctx, None, gw.REQUEST).output)
    assert status == 403 and "the request" in body["error"]["message"]


def test_the_emergency_block_for_a_compressed_reply_is_compressed_too(airs, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("internal failure")
    monkeypatch.setattr(gw, "_decide", broken)
    event, ctx = compressed_reply(CARD_ANSWER, {"Content-Encoding": "gzip"})
    status, ctype, body = unpacked(gw.handler(event, ctx))
    assert (status, ctype) == (403, "application/json") and "Prisma AIRS" in body["error"]["message"]
