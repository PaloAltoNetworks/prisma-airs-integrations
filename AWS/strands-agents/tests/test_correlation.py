"""Correlation: one transaction id per invocation, the AgentCore Runtime ids when present, per-call identity."""
import pytest
from strands import tool

from conftest import make_agent, m, tool_call

ARN = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/example-runtime"


@tool
def lookup(q: str) -> str:
    """Look something up."""
    return "Result for " + q


def test_every_scan_of_one_invocation_shares_one_transaction_id(airs):
    agent, _, _ = make_agent(tool_call("lookup", {"q": "x"}), "Answer one.", "Answer two.", tools=[lookup])
    agent("first")
    first = {r["payload"]["transaction_id"] for r in airs.requests}
    assert len(airs.requests) >= 4 and len(first) == 1
    before = len(airs.requests)
    agent("second")
    second = {r["payload"]["transaction_id"] for r in airs.requests[before:]}
    assert len(second) == 1 and second != first


def test_agentcore_runtime_ids_are_used_when_present(airs, monkeypatch):
    BedrockAgentCoreContext = pytest.importorskip("bedrock_agentcore.runtime").BedrockAgentCoreContext

    monkeypatch.setenv("OTEL_RESOURCE_ATTRIBUTES",
                       "service.name=example,cloud.resource_id=%s/runtime-endpoint/DEFAULT" % ARN)
    request_token = BedrockAgentCoreContext._request_id.set("request-123")
    session_token = BedrockAgentCoreContext._session_id.set("session-456")
    try:
        agent, _, _ = make_agent("fine")
        agent("hello")
    finally:
        BedrockAgentCoreContext._request_id.reset(request_token)
        BedrockAgentCoreContext._session_id.reset(session_token)
    payloads = [r["payload"] for r in airs.requests]
    assert payloads
    assert {p["transaction_id"] for p in payloads} == {"request-123"}
    assert {p.get("session_id") for p in payloads} == {"session-456"}
    assert {p["metadata"].get("agent_meta", {}).get("agent_arn") for p in payloads} == {ARN}


def test_constructor_values_win_over_runtime_values(airs, monkeypatch):
    BedrockAgentCoreContext = pytest.importorskip("bedrock_agentcore.runtime").BedrockAgentCoreContext

    monkeypatch.setenv("OTEL_RESOURCE_ATTRIBUTES", "cloud.resource_id=%s" % ARN)
    token = BedrockAgentCoreContext._session_id.set("session-456")
    try:
        provider = m.PrismaAIRSHooks(app_name="test", session_id="conversation-1", agent_arn="arn:example")
        agent, _, _ = make_agent("fine", provider=provider)
        agent("hello")
    finally:
        BedrockAgentCoreContext._session_id.reset(token)
    payload = airs.requests[0]["payload"]
    assert payload["session_id"] == "conversation-1"
    assert payload["metadata"]["agent_meta"]["agent_arn"] == "arn:example"


def test_per_call_identity_from_invocation_state(airs):
    agent, _, _ = make_agent("fine")
    agent("hello", invocation_state={"prisma_airs_app_user": "user-7", "prisma_airs_session_id": "conversation-3"})
    payloads = [r["payload"] for r in airs.requests]
    assert payloads
    assert all(p["metadata"].get("app_user") == "user-7" for p in payloads)
    assert all(p.get("session_id") == "conversation-3" for p in payloads)


def test_the_app_name_carries_the_integration_prefix(airs):
    agent, _, _ = make_agent("fine")
    agent("hello")
    assert airs.requests[0]["payload"]["metadata"]["app_name"] == "AWS-Strands-test"
