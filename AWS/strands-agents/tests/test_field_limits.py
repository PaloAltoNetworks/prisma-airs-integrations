"""Metadata values longer than Prisma AIRS accepts are shortened, so the scan is still sent.

AIRS refuses a scan request (HTTP 400) when a metadata value is longer than its field takes in UTF-8 bytes, and the
provider blocks on a refusal. The stub below refuses such requests the same way. A longer value goes as its first
bytes, cut at a character boundary, then "~" and the first 16 hex digits of the SHA-256 of the whole value, so it
stays readable and distinct.
"""
import hashlib
import json
import re

import pytest

from conftest import FakeAirs, blocked, make_agent, m

# The longest value AIRS takes for each field the provider sends, in UTF-8 bytes.
TOP_LIMITS = {"session_id": 100, "transaction_id": 100}
METADATA_LIMITS = {"app_name": 100, "app_user": 100, "ai_model": 100}
AGENT_LIMITS = {"agent_id": 256, "agent_version": 50, "agent_arn": 2048}
SUFFIX = re.compile(r"~[0-9a-f]{16}\Z")
LONG_USER = "user-" + "u" * 145                     # 150 characters
LONG_SESSION = "conversation-" + "c" * 137          # 150 characters
LONG_AGENT_ID = "agent-" + "i" * 294                # 300 characters
LONG_VERSION = "v" * 150
LONG_ARN = "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/" + "r" * 2100


def shortened(value, limit):
    data = value.encode("utf-8")
    return data[:limit - 17].decode("utf-8", "ignore") + "~" + hashlib.sha256(data).hexdigest()[:16]


def fits(value, limit):
    return len(value.encode("utf-8")) <= limit and bool(SUFFIX.search(value))


def _over(value, limit):
    return value is not None and len(str(value).encode("utf-8")) > limit


class StrictAirs(FakeAirs):
    """The stub, refusing a value longer than its field takes (HTTP 400), as the live service does."""

    def __init__(self):
        super().__init__()
        self.refused = []

    def open(self, request, timeout=None):
        body = json.loads(request.data.decode("utf-8"))
        meta = body.get("metadata") or {}
        agent = meta.get("agent_meta") or {}
        over = [k for k, n in TOP_LIMITS.items() if _over(body.get(k), n)]
        over += [k for k, n in METADATA_LIMITS.items() if _over(meta.get(k), n)]
        over += [k for k, n in AGENT_LIMITS.items() if _over(agent.get(k), n)]
        if over:
            self.refused.append(over)
            self.queue.insert(0, (400, {"error": {"message": "value too long"}}))
        return super().open(request, timeout)


@pytest.fixture
def strict_airs(monkeypatch):
    fake = StrictAirs()
    monkeypatch.setattr(m, "_OPENER", fake)
    return fake


def payloads(fake):
    return [r["payload"] for r in fake.requests]


def test_long_user_session_and_agent_values_are_shortened_and_the_scan_goes_through(strict_airs):
    provider = m.PrismaAIRSHooks(app_name="test", app_user=LONG_USER, session_id=LONG_SESSION,
                                 agent_id=LONG_AGENT_ID, agent_version=LONG_VERSION, agent_arn=LONG_ARN)
    agent, _, _ = make_agent("All fine.", provider=provider)
    result = agent("hello")
    assert not blocked(result) and "All fine." in str(result)
    assert strict_airs.refused == [] and strict_airs.requests
    for p in payloads(strict_airs):
        assert p["metadata"]["app_user"] == shortened(LONG_USER, 100)
        assert p["session_id"] == shortened(LONG_SESSION, 100)
        assert p["metadata"]["agent_meta"] == {"agent_id": shortened(LONG_AGENT_ID, 256),
                                               "agent_version": shortened(LONG_VERSION, 50),
                                               "agent_arn": shortened(LONG_ARN, 2048)}
        assert fits(p["metadata"]["app_user"], 100) and fits(p["session_id"], 100)
        for field, limit in AGENT_LIMITS.items():
            assert fits(p["metadata"]["agent_meta"][field], limit), field


def test_per_call_values_are_shortened_too(strict_airs):
    agent, _, _ = make_agent("All fine.")
    result = agent("hello", invocation_state={"prisma_airs_app_user": LONG_USER,
                                              "prisma_airs_session_id": LONG_SESSION})
    assert not blocked(result) and strict_airs.refused == []
    for p in payloads(strict_airs):
        assert p["metadata"]["app_user"] == shortened(LONG_USER, 100)
        assert p["session_id"] == shortened(LONG_SESSION, 100)


def test_a_long_app_name_and_model_id_are_shortened(strict_airs):
    model = "arn:aws:bedrock:us-east-1:111122223333:custom-model/" + "m" * 120
    agent, _, _ = make_agent("All fine.", provider=m.PrismaAIRSHooks(app_name="a" * 150, ai_model=model))
    assert not blocked(agent("hello")) and strict_airs.refused == []
    for p in payloads(strict_airs):
        assert p["metadata"]["app_name"] == shortened(m.APP_NAME_PREFIX + "-" + "a" * 150, 100)
        assert p["metadata"]["ai_model"] == shortened(model, 100)


def test_long_runtime_ids_and_runtime_arn_are_shortened(strict_airs, monkeypatch):
    request_id, session_id = "request-" + "q" * 142, "session-" + "s" * 142
    monkeypatch.setattr(m, "_runtime_ids", lambda: (request_id, session_id))
    monkeypatch.setenv("OTEL_RESOURCE_ATTRIBUTES", "cloud.resource_id=%s/runtime-endpoint/DEFAULT" % LONG_ARN)
    agent, _, _ = make_agent("All fine.")
    assert not blocked(agent("hello")) and strict_airs.refused == []
    for p in payloads(strict_airs):
        assert p["transaction_id"] == shortened(request_id, 100)
        assert p["session_id"] == shortened(session_id, 100)
        assert p["metadata"]["agent_meta"]["agent_arn"] == shortened(LONG_ARN, 2048)


def test_each_agent_field_keeps_its_own_limit(strict_airs):
    agent_id, arn = "agent-" + "i" * 244, "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/" + "r" * 150
    provider = m.PrismaAIRSHooks(app_name="test", agent_id=agent_id, agent_version="v" * 50, agent_arn=arn)
    agent, _, _ = make_agent("All fine.", provider=provider)
    assert not blocked(agent("hello")) and strict_airs.refused == []
    assert payloads(strict_airs)[0]["metadata"]["agent_meta"] == {
        "agent_id": agent_id, "agent_version": "v" * 50, "agent_arn": arn}


def test_characters_are_never_cut_and_surrogate_pairs_are_joined_first(strict_airs):
    provider = m.PrismaAIRSHooks(app_name="test", app_user="\ud840\udc00" * 75, session_id="\u00e9" * 150)
    agent, _, _ = make_agent("All fine.", provider=provider)
    assert not blocked(agent("hello")) and strict_airs.refused == []
    p = payloads(strict_airs)[0]
    assert p["metadata"]["app_user"] == "\U00020000" * 20 + shortened("\U00020000" * 75, 100)[-17:]
    assert p["session_id"] == "\u00e9" * 41 + shortened("\u00e9" * 150, 100)[-17:]
