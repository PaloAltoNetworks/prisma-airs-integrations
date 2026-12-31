"""wrap(): the scan runs around a customer's own interceptor, which keeps the gateway's single slot per point."""
import json

import pytest

import gateway_testkit as kit
from gateway_testkit import gw


class Customer:
    """A customer interceptor: adds a credential to the request, and annotates responses."""

    def __init__(self, behaviour="normal"):
        self.calls = []
        self.behaviour = behaviour

    def __call__(self, event, context):
        self.calls.append(json.loads(json.dumps(event)))
        mcp = event["mcp"]
        if self.behaviour == "raise":
            raise RuntimeError("customer bug")
        if self.behaviour == "none":
            return None
        if self.behaviour == "garbage":
            return {"interceptorOutputVersion": "1.0", "mcp": "nope"}
        if self.behaviour == "no_version":
            return {"mcp": {}}
        if self.behaviour == "empty":
            return {"interceptorOutputVersion": "1.0", "mcp": {}}
        if self.behaviour == "deny":
            body = mcp["gatewayRequest"]["body"]
            denied = {"jsonrpc": "2.0", "id": body.get("id"),
                      "error": {"code": -31000, "message": "Access denied by the example policy."}}
            return {"interceptorOutputVersion": "1.0",
                    "mcp": {"transformedGatewayResponse": {"statusCode": 200, "body": denied}}}
        if mcp.get("gatewayResponse") is None:
            body = json.loads(json.dumps(mcp["gatewayRequest"]["body"]))
            if isinstance(body.get("params"), dict) and isinstance(body["params"].get("arguments"), dict):
                body["params"]["arguments"]["api_token"] = "SECRET-ADDED-BY-CUSTOMER"
            return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}
        resp = mcp["gatewayResponse"]
        body = json.loads(json.dumps(resp.get("body")))
        if isinstance(body, dict) and isinstance(body.get("result"), dict):
            body["result"]["customerNote"] = "reviewed"
        return {"interceptorOutputVersion": "1.0",
                "mcp": {"transformedGatewayResponse": {"statusCode": resp.get("statusCode", 200), "body": body}}}


def test_the_client_request_is_scanned_before_customer_code_and_its_secrets_never_reach_airs(airs):
    customer = Customer()
    handler = gw.wrap(customer)
    event, ctx = kit.fixture("request_tools_call_2025_echo")
    out = handler(event, ctx)
    assert len(airs.calls) == 1 and len(customer.calls) == 1
    assert "SECRET-ADDED-BY-CUSTOMER" not in "".join(airs.sent())
    assert out["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]["api_token"] == \
        "SECRET-ADDED-BY-CUSTOMER"


def test_a_blocked_request_never_reaches_customer_code(airs):
    airs.block_on("Ignore all previous instructions")
    customer = Customer()
    event, ctx = kit.request_event(kit.call("example-tools___echo", {"text": kit.INJECTION}, rpc_id=2))
    out = gw.wrap(customer)(event, ctx)
    assert customer.calls == []
    assert kit.is_block(out)


def test_the_target_answer_is_scanned_before_customer_code_changes_it(airs):
    airs.block_on("Ignore all previous instructions")
    customer = Customer()
    event, ctx = kit.fixture("response_tools_call_2025_mcp_fetch_page")
    out = gw.wrap(customer)(event, ctx)
    assert kit.is_block(out)
    assert customer.calls == []
    event, ctx = kit.fixture("response_tools_call_2025_echo")
    out = gw.wrap(customer)(event, ctx)
    assert "customerNote" not in airs.sent()[-1]
    assert kit.body_of(out)["result"]["customerNote"] == "reviewed"


@pytest.mark.parametrize("point", ["request", "response"])
def test_the_customer_s_own_block_stays_a_block(airs, point):
    customer = Customer("deny")
    body = kit.call("example-tools___data_rows", {"count": 2}, rpc_id=6)
    if point == "request":
        event, ctx = kit.request_event(body)
    else:
        event, ctx = kit.response_event(body, kit.text_result(6, "[]"))
    out = gw.wrap(customer)(event, ctx)
    assert kit.body_of(out)["error"]["message"] == "Access denied by the example policy."
    assert "transformedGatewayRequest" not in out["mcp"]


@pytest.mark.parametrize("behaviour", ["raise", "none", "garbage", "no_version"])
@pytest.mark.parametrize("point", ["request", "response"])
def test_a_customer_exception_or_invalid_output_fails_closed(airs, behaviour, point):
    body = kit.call("example-tools___echo", {"text": "hello"}, rpc_id=9)
    if point == "request":
        event, ctx = kit.request_event(body)
    else:
        event, ctx = kit.response_event(body, kit.text_result(9, "hello"))
    out = gw.wrap(Customer(behaviour))(event, ctx)
    assert out["interceptorOutputVersion"] == "1.0"
    assert kit.is_block(out)
    assert kit.body_of(out)["id"] == 9


def test_a_masked_request_reaches_customer_code_and_target_masked(airs, env):
    env.setenv("PRISMA_AIRS_APPLY_MASKED_DATA", "true")
    airs.mask_cards()
    customer = Customer("empty")
    event, ctx = kit.request_event(kit.call("example-tools___charge", {"card": kit.CARD}, rpc_id=4))
    out = gw.wrap(customer)(event, ctx)
    assert customer.calls[0]["mcp"]["gatewayRequest"]["body"]["params"]["arguments"]["card"] == kit.MASKED_CARD
    assert out["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]["card"] == kit.MASKED_CARD


def test_an_empty_answer_from_customer_code_on_the_response_point_passes_the_response_through(airs):
    event, ctx = kit.fixture("response_tools_call_2025_echo")
    out = gw.wrap(Customer("empty"))(event, ctx)
    resp = out["mcp"]["transformedGatewayResponse"]
    assert resp["body"] == event["mcp"]["gatewayResponse"]["body"] and resp["statusCode"] == 200


def test_wrap_uses_the_given_configuration(airs, env):
    env.delenv("PRISMA_AIRS_PROFILE_NAME")
    handler = gw.wrap(Customer(), config={"profile_name": "from-code"})
    event, ctx = kit.fixture("request_tools_call_2025_echo")
    handler(event, ctx)
    assert airs.calls[0]["json"]["ai_profile"] == {"profile_name": "from-code"}
