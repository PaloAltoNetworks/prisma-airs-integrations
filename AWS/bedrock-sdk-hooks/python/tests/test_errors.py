"""Errors: an outage follows on_error, a refusal always blocks, and nothing the hook does ever raises out of the
caller's SDK call except PrismaAirsBlocked."""
import json
import random
import socket
import urllib.error

import pytest

from conftest import MODEL, H, fixture, user


def ask(client, fake):
    fake.converse([{"text": "ok"}])
    return client.converse(modelId=MODEL, messages=[user("hello")])


@pytest.mark.parametrize("status", [400, 401, 403, 413, 302])
def test_a_refusal_blocks_even_under_on_error_allow(bedrock, airs, status):
    client, fake = bedrock(on_error="allow")
    airs.queue.append((status, b'{"error": {"message": "refused"}}'))
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, fake)
    assert blocked.value.verdict["category"] == "airs_error"
    assert fake.sent == []


@pytest.mark.parametrize("failure", ["timeout", "connect", "http_500", "http_503", "http_429", "bad_answer",
                                     "no_action"])
def test_an_outage_follows_on_error(bedrock, airs, failure):
    def queue():
        airs.queue.append({
            "timeout": socket.timeout("timed out"),
            "connect": urllib.error.URLError(ConnectionRefusedError(61, "Connection refused")),
            "http_500": (500, b"{}"), "http_503": (503, b"{}"), "http_429": (429, b"{}"),
            "bad_answer": (200, b"not json"), "no_action": (200, {"category": "benign"}),
        }[failure])
    allow_client, allow_fake = bedrock(on_error="allow")
    queue()
    ask(allow_client, allow_fake)
    assert len(allow_fake.sent) == 1
    block_client, block_fake = bedrock()
    queue()
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(block_client, block_fake)
    assert blocked.value.verdict["category"] == "airs_error" and block_fake.sent == []


def test_a_degraded_verdict_follows_on_error_under_strict_verdict(bedrock, airs):
    degraded = fixture("prompt_allow")["answer"]
    degraded["error"] = True
    airs.queue.append((200, degraded))
    client, fake = bedrock(strict_verdict=True)
    with pytest.raises(H.PrismaAirsBlocked):
        ask(client, fake)


def per_service_errors():
    degraded = fixture("prompt_allow")["answer"]
    degraded["errors"] = [{"content_type": "prompt", "feature": "dlp", "status": "timeout"}]
    return degraded


def test_strict_verdict_also_counts_a_populated_per_service_errors_array(bedrock, airs):
    airs.queue.append((200, per_service_errors()))
    client, fake = bedrock(strict_verdict=True)
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, fake)
    assert blocked.value.verdict["category"] == "airs_error" and fake.sent == []


def test_a_per_service_errors_array_follows_on_error_under_strict_verdict(bedrock, airs):
    airs.queue.append((200, per_service_errors()))
    client, fake = bedrock(strict_verdict=True, on_error="allow")
    ask(client, fake)
    assert len(fake.sent) == 1


def test_without_strict_verdict_an_allow_with_per_service_errors_stands(bedrock, airs):
    airs.queue.append((200, per_service_errors()))
    client, fake = bedrock()
    ask(client, fake)
    assert len(fake.sent) == 1


def test_missing_credentials_follow_on_error(bedrock, airs, monkeypatch):
    monkeypatch.delenv("PRISMA_AIRS_API_KEY")
    client, fake = bedrock()
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, fake)
    assert blocked.value.verdict["category"] == "airs_error" and airs.requests == []


def test_aws_errors_pass_through_unscanned(bedrock, airs):
    import botocore.exceptions
    client, fake = bedrock()
    fake.error()
    with pytest.raises(botocore.exceptions.ClientError):
        client.converse(modelId=MODEL, messages=[user("hello")])
    assert len(airs.requests) == 1


def random_value(rng, depth=0):
    kinds = ["s", "n", "b", "z", "l", "d"] if depth < 6 else ["s", "n"]
    kind = rng.choice(kinds)
    if kind == "s":
        return rng.choice(["", "text", "a\\nb", "\\u0041", "\ud800", "x" * rng.randint(0, 50), "\x00", "data:x;base64,"])
    if kind == "n":
        return rng.choice([0, -1, 10 ** 30, 1.5, float("nan")])
    if kind == "b":
        return rng.choice([True, False])
    if kind == "z":
        return None
    if kind == "l":
        return [random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    keys = ["messages", "role", "content", "type", "text", "toolUse", "toolResult", "input", "json", "system",
            "prompt", "choices", "message", "tool_calls", "function", "arguments", "images", "taskType",
            "output", "results", "document", "source", "searchResult", "promptVariables", "name"]
    return {rng.choice(keys): random_value(rng, depth + 1) for _ in range(rng.randint(0, 5))}


@pytest.mark.parametrize("seed", range(40))
def test_malformed_bodies_and_replies_never_raise_out_of_the_call(bedrock, airs, seed):
    rng = random.Random(seed)
    client, fake = bedrock(on_unscannable="allow", on_error="allow")
    body = random_value(rng)
    raw = json.dumps(body, allow_nan=True) if rng.random() < 0.8 else bytes(rng.randrange(256) for _ in range(40))
    reply = random_value(rng)
    fake.raw(json.dumps(reply, allow_nan=True).encode("utf-8", "surrogatepass")
             if rng.random() < 0.8 else bytes(rng.randrange(256) for _ in range(40)))
    try:
        result = client.invoke_model(modelId=MODEL, body=raw if isinstance(raw, bytes)
                                     else raw.encode("utf-8", "surrogatepass"))
        result["body"].read()
    except H.PrismaAirsBlocked:
        pass


@pytest.mark.parametrize("seed", range(60))
def test_the_walkers_never_raise_on_malformed_input(seed):
    rng = random.Random(1000 + seed)
    for operation in ("Converse", "ConverseStream", "InvokeModel", "StartAsyncInvoke"):
        body = random_value(rng)
        raw = json.dumps(body, allow_nan=True).encode("utf-8", "surrogatepass")
        walk = H._request_walk(operation, raw)
        assert isinstance(walk, str) or isinstance(walk.unreadable, bool)
    for operation, reply in (("Converse", {"output": {"message": {"content": [random_value(rng) for _ in range(3)]}}}),
                             ("Converse", random_value(rng)),
                             ("InvokeModel", json.dumps(random_value(rng), allow_nan=True)),
                             ("InvokeModel", bytes(rng.randrange(256) for _ in range(30)))):
        walk = H._reply_walk(operation, reply)
        assert isinstance(walk, str) or isinstance(walk.unreadable, bool)


def test_a_file_object_body_is_unreadable_not_scanned_as_its_name(bedrock, airs, tmp_path):
    path = tmp_path / "body.json"
    path.write_text(json.dumps({"prompt": "hello"}))
    client, fake = bedrock()
    with open(path, "rb") as body, pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.invoke_model(modelId=MODEL, body=body)
    assert blocked.value.verdict["category"] == "unscannable" and airs.requests == []


def test_an_internal_failure_while_judging_a_reply_fails_closed(bedrock, airs, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(H._Hook, "_judge", broken)
    client, fake = bedrock()
    fake.converse([{"text": "ok"}])
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("hello")])
    assert blocked.value.leg == "response" and blocked.value.verdict["category"] == "unscannable"


@pytest.mark.parametrize("option", [{"chunk_chars": 500}, {"chunk_chars": 90001}, {"chunk_chars": True},
                                    {"stream_mode": "buffer"}, {"tool_server": ""}, {"scan_everything": True}])
def test_an_invalid_option_raises_before_the_client_is_protected(option):
    from conftest import make_raw_client
    client, _ = make_raw_client()
    with pytest.raises((TypeError, ValueError)):
        H.protect_client(client, **option)
    assert not getattr(client, "_prisma_airs_protected", False)
    H.protect_client(client, chunk_chars=1000, stream_mode="hold", tool_server="crm-tools")
    assert client._prisma_airs_protected is True
