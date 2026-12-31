"""Metadata values longer than Prisma AIRS accepts are shortened, so the scan is still sent.

AIRS refuses a scan request (HTTP 400) when a metadata value is longer than its field takes in UTF-8 bytes, and the
hook blocks on a refusal. The stub below refuses such requests the same way. A longer value goes as its first bytes,
cut at a character boundary, then "~" and the first 16 hex digits of the SHA-256 of the whole value, so it stays
readable and distinct.
"""
import hashlib
import json
import re
import urllib.request

import pytest

from conftest import MODEL, FakeAirs, H, user

# The longest value AIRS takes for each field the hook sends, in UTF-8 bytes.
TOP_LIMITS = {"session_id": 100, "transaction_id": 100}
METADATA_LIMITS = {"app_name": 100, "app_user": 100, "ai_model": 100}
SUFFIX = re.compile(r"~[0-9a-f]{16}\Z")
LONG_USER = "user-" + "u" * 145                     # 150 characters
LONG_SESSION = "conversation-" + "c" * 137          # 150 characters


def shortened(value, limit):
    data = value.encode("utf-8")
    return data[:limit - 17].decode("utf-8", "ignore") + "~" + hashlib.sha256(data).hexdigest()[:16]


def fits(value, limit):
    return len(value.encode("utf-8")) <= limit and bool(SUFFIX.search(value))


class StrictAirs(FakeAirs):
    """The stub, refusing a value longer than its field takes (HTTP 400), as the live service does."""

    def __init__(self):
        super().__init__()
        self.refused = []

    def https_open(self, req):
        body = json.loads(req.data.decode("utf-8"))
        meta = body.get("metadata") or {}
        over = [k for k, n in TOP_LIMITS.items() if len(str(body.get(k, "")).encode("utf-8")) > n]
        over += [k for k, n in METADATA_LIMITS.items() if len(str(meta.get(k, "")).encode("utf-8")) > n]
        if over:
            self.refused.append(over)
            self.queue.insert(0, (400, b'{"error":{"message":"value too long"}}'))
        return super().https_open(req)


@pytest.fixture
def strict_airs(monkeypatch):
    fake = StrictAirs()
    monkeypatch.setattr(H, "_OPENER", urllib.request.build_opener(H._NoRedirect(), fake))
    return fake


def test_a_150_character_user_and_session_are_shortened_and_the_call_goes_through(bedrock, strict_airs):
    client, fake = bedrock(app_name="support-chat")
    fake.converse([{"text": "ok"}])
    with H.scan_context(session_id=LONG_SESSION, app_user=LONG_USER):
        reply = client.converse(modelId=MODEL, messages=[user("hello")])
    assert reply["output"]["message"]["content"] == [{"text": "ok"}]
    assert len(fake.sent) == 1 and strict_airs.refused == []
    bodies = strict_airs.bodies()
    assert len(bodies) == 2                             # the prompt and the response leg
    for body in bodies:
        assert body["metadata"]["app_user"] == shortened(LONG_USER, 100)
        assert body["session_id"] == shortened(LONG_SESSION, 100)
        assert fits(body["metadata"]["app_user"], 100) and fits(body["session_id"], 100)


def test_the_client_values_are_shortened_too(bedrock, strict_airs):
    client, fake = bedrock(session_id=LONG_SESSION, app_user=LONG_USER)
    fake.converse([{"text": "ok"}])
    client.converse(modelId=MODEL, messages=[user("hello")])
    body = strict_airs.bodies()[0]
    assert strict_airs.refused == []
    assert body["metadata"]["app_user"] == shortened(LONG_USER, 100)
    assert body["session_id"] == shortened(LONG_SESSION, 100)


def test_a_long_app_name_and_model_id_are_shortened(bedrock, strict_airs):
    model = "arn:aws:bedrock:us-east-1:111122223333:custom-model/" + "m" * 120
    client, fake = bedrock(app_name="a" * 150)
    fake.converse([{"text": "ok"}])
    client.converse(modelId=model, messages=[user("hello")])
    assert strict_airs.refused == []
    for body in strict_airs.bodies():
        assert body["metadata"]["app_name"] == shortened(H.APP_NAME_PREFIX + "-" + "a" * 150, 100)
        assert body["metadata"]["ai_model"] == shortened(model, 100)
        assert fits(body["metadata"]["app_name"], 100) and fits(body["metadata"]["ai_model"], 100)


def test_characters_are_never_cut_and_surrogate_pairs_are_joined_first(bedrock, strict_airs):
    client, fake = bedrock(app_user="\ud840\udc00" * 75, session_id="\u00e9" * 150)
    fake.converse([{"text": "ok"}])
    client.converse(modelId=MODEL, messages=[user("hello")])
    body = strict_airs.bodies()[0]
    assert strict_airs.refused == []
    assert body["metadata"]["app_user"] == "\U00020000" * 20 + shortened("\U00020000" * 75, 100)[-17:]
    assert body["session_id"] == "\u00e9" * 41 + shortened("\u00e9" * 150, 100)[-17:]
    assert "\ufffd" not in body["metadata"]["app_user"] + body["session_id"]


def test_a_value_within_its_limit_is_sent_unchanged(bedrock, strict_airs):
    exactly = "s" * 100
    client, fake = bedrock(session_id=exactly, app_user="alice@example.com")
    fake.converse([{"text": "ok"}])
    client.converse(modelId=MODEL, messages=[user("hello")])
    body = strict_airs.bodies()[0]
    assert body["session_id"] == exactly and body["metadata"]["app_user"] == "alice@example.com"


def test_a_long_transaction_id_is_shortened(strict_airs):
    hook = H._Hook({})
    tid = "t" * 150
    answer = hook._scan_one("prompt", {"prompt": "hello"}, tid, "Converse", hook._call_metadata())
    assert answer.kind == "verdict" and strict_airs.refused == []
    assert strict_airs.bodies()[0]["transaction_id"] == shortened(tid, 100)
