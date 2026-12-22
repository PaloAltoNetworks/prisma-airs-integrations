"""Deeply nested bodies and replies. The binary sweep looks at every string of a body, however deep, without running
out of stack: a body nested more than 512 levels deep is unreadable and follows on_unscannable, and every segment the
walkers read is still scanned. A block nested too deeply to walk is unreadable; the blocks beside it and the other
turns are still read. A reply that cannot be walked at all is unscannable for its tool calls too, whether or not the
reply scan is on."""
import json

import pytest

from conftest import INJECTION, MODEL, H, fixture, log_records


def nested(depth, leaf="x"):
    value = leaf
    for _ in range(depth):
        value = [value]
    return value


def nested_tool_results(depth):
    block = {"type": "text", "text": "the innermost result"}
    for _ in range(depth):
        block = {"type": "tool_result", "tool_use_id": "t1", "content": [block]}
    return block


def deep_schema_body(depth):
    """A Messages-API body: a plain-text injection in the user turn beside a tool schema nested `depth` levels deep."""
    return {"max_tokens": 50, "tools": [{"name": "lookup", "input_schema": nested(depth)}],
            "messages": [{"role": "user", "content": INJECTION}]}


def ask(client, body):
    return client.invoke_model(modelId=MODEL, body=json.dumps(body))


# ---------------------------------------------------------------- the prompt leg

@pytest.mark.parametrize("depth", [600, 3000])
def test_a_body_nested_deeper_than_the_limit_keeps_its_segments_and_is_unreadable(depth):
    walk = H._request_walk("InvokeModel", json.dumps(deep_schema_body(depth)).encode("utf-8"))
    assert (walk.dialect, [s.text for s in walk.segments], walk.unreadable) == ("messages", [INJECTION], True)


def test_a_body_nested_within_the_limit_is_read_as_usual():
    walk = H._request_walk("InvokeModel", json.dumps(deep_schema_body(400)).encode("utf-8"))
    assert (walk.dialect, [s.text for s in walk.segments], walk.unreadable) == ("messages", [INJECTION], False)


def test_under_allow_an_injection_beside_a_deeply_nested_tool_schema_is_scanned_and_blocked(bedrock, airs):
    client, fake = bedrock(on_unscannable="allow")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, deep_schema_body(600))
    assert blocked.value.leg == "prompt"
    assert blocked.value.verdict["scan_id"] == fixture("prompt_block_injection")["answer"]["scan_id"]
    assert airs.contents() == [{"prompt": INJECTION}] and fake.sent == []


def test_a_deeply_nested_tool_schema_follows_the_unscannable_posture_by_default(bedrock, airs):
    client, fake = bedrock()
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, deep_schema_body(600))
    assert blocked.value.verdict["category"] == "unscannable"
    assert airs.requests == [] and fake.sent == []


def test_a_block_nested_too_deeply_to_walk_leaves_the_blocks_beside_it_and_the_other_turns_readable():
    body = {"max_tokens": 50, "messages": [
        {"role": "user", "content": [nested_tool_results(600), {"type": "text", "text": "after the deep block"}]},
        {"role": "user", "content": INJECTION}]}
    walk = H._request_walk("InvokeModel", json.dumps(body).encode("utf-8"))
    assert (walk.dialect, [s.text for s in walk.segments], walk.unreadable) == \
        ("messages", ["after the deep block", INJECTION], True)


def test_under_allow_an_injection_beside_blocks_nested_too_deeply_to_walk_is_scanned_and_blocked(bedrock, airs):
    client, fake = bedrock(on_unscannable="allow")
    body = {"max_tokens": 50, "messages": [{"role": "user", "content": [nested_tool_results(600)]},
                                           {"role": "user", "content": INJECTION}]}
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, body)
    assert blocked.value.verdict["scan_id"] == fixture("prompt_block_injection")["answer"]["scan_id"]
    assert INJECTION in airs.contents()[-1]["prompt"] and fake.sent == []


# ---------------------------------------------------------------- the response leg

def tool_use_reply(arguments):
    return {"content": [{"type": "tool_use", "id": "t1", "name": "run_shell", "input": arguments}],
            "stop_reason": "tool_use"}


def tool_events(airs):
    return [c["tool_event"] for c in airs.contents() if "tool_event" in c]


def test_with_the_reply_scan_off_a_tool_call_holding_a_deeply_nested_argument_is_never_delivered(bedrock, airs):
    client, fake = bedrock(scan_response=False)
    fake.json(tool_use_reply({"cmd": INJECTION, "opts": nested(600)}))
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, {"max_tokens": 50, "messages": [{"role": "user", "content": "run the report"}]})
    assert blocked.value.leg == "response" and blocked.value.verdict["category"] == "unscannable"


def test_with_the_reply_scan_off_a_tool_call_nested_within_the_limit_is_scanned_as_a_tool_event(bedrock, airs):
    client, fake = bedrock(scan_response=False)
    fake.json(tool_use_reply({"cmd": INJECTION, "opts": nested(300)}))
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, {"max_tokens": 50, "messages": [{"role": "user", "content": "run the report"}]})
    assert blocked.value.verdict["scan_id"] == fixture("tool_output_block_injection")["answer"]["scan_id"]
    assert [e["metadata"]["tool_invoked"] for e in tool_events(airs)] == ["run_shell"]


def broken_walker(*args, **kwargs):
    raise RuntimeError("the reply could not be walked")


def test_with_the_reply_scan_off_a_reply_that_cannot_be_walked_is_unscannable_for_its_tool_calls(
        bedrock, airs, monkeypatch, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    monkeypatch.setattr(H, "_invoke_reply", broken_walker)
    client, fake = bedrock(scan_response=False)
    fake.json(tool_use_reply({"cmd": INJECTION}))
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, {"max_tokens": 50, "messages": [{"role": "user", "content": "run the report"}]})
    assert blocked.value.leg == "response" and blocked.value.verdict["category"] == "unscannable"
    assert [r["action"] for r in log_records(caplog) if r["leg"] == "response"] == ["unscannable"]


def test_under_allow_a_reply_that_cannot_be_walked_passes_with_a_log_line(bedrock, airs, monkeypatch, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    monkeypatch.setattr(H, "_invoke_reply", broken_walker)
    client, fake = bedrock(scan_response=False, on_unscannable="allow")
    fake.json(tool_use_reply({"cmd": "ls"}))
    reply = ask(client, {"max_tokens": 50, "messages": [{"role": "user", "content": "list the files"}]})
    assert json.loads(reply["body"].read())["content"][0]["name"] == "run_shell"
    assert [r["action"] for r in log_records(caplog) if r["leg"] == "response"] == ["unscannable"]


def test_with_the_reply_scan_off_a_stream_event_that_cannot_be_assembled_blocks_the_stream(bedrock, airs,
                                                                                            monkeypatch):
    monkeypatch.setattr(H._ChunkStreamReply, "_choices", broken_walker)    # no chat event can be assembled
    client, fake = bedrock(scan_response=False)
    call = {"index": 0, "id": "c1", "type": "function",
            "function": {"name": "send", "arguments": json.dumps({"body": INJECTION})}}
    fake.chunk_stream([
        {"choices": [{"index": 0, "delta": {"tool_calls": [call]}}]},
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
    ])
    reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps({
        "messages": [{"role": "user", "content": "send the report"}]}))
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        list(reply["body"])
    assert blocked.value.verdict["category"] == "unscannable"
