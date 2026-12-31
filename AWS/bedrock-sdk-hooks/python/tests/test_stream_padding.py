"""The choices of a chat-completions stream may carry an obfuscation member: random letters and digits some model
services add to every chunk to even out chunk sizes. It is padding, not reply text: a piece of it that holds no free
text (a string of at most 256 characters without white space or "://") is not read, so a legitimate reply is never
labelled unreadable because the pieces, joined, read as one binary run, and the padding is never sent as reply text.
What is not padding stays a member of the choice and is read as before. The recorded stream is
fixtures/bedrock/chat_stream_obfuscation.json (16 chunks; the padding of its choice, joined, is 1,256 characters)."""
import copy
import json
import pathlib

import pytest

from conftest import CARD, MODEL, H

RECORDED = json.loads((pathlib.Path(__file__).resolve().parent / "fixtures" / "bedrock" /
                       "chat_stream_obfuscation.json").read_text(encoding="utf-8"))["chunks"]
SENTENCE = "Use %s for order 7." % CARD
TOKEN_256 = "Ab1" * 85 + "C"
TOKEN_257 = "Ab1" * 85 + "Cd"


def with_text():
    """The chunks that carry text: 8 of the 16, whose padding joined is 641 characters."""
    return [c for c in copy.deepcopy(RECORDED) if "content" in c["choices"][0]["delta"]]


def text_of(chunks):
    return "".join(c["choices"][0]["delta"].get("content", "") for c in chunks)


def without_padding(chunks):
    out = copy.deepcopy(chunks)
    for chunk in out:
        for choice in chunk["choices"]:
            choice.pop("obfuscation", None)
    return out


def responses(airs):
    return [c["response"] for c in airs.contents() if "response" in c]


def stream(client, fake, chunks):
    """A streamed reply of these chunks, read to its end: its events, and the PrismaAirsBlocked that ended it or None."""
    fake.chunk_stream(chunks)
    reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps(
        {"messages": [{"role": "user", "content": "One sentence: what is Amazon S3?"}]}))
    events = []
    try:
        for event in reply["body"]:
            events.append(event)
    except H.PrismaAirsBlocked as blocked:
        return events, blocked
    return events, None


def test_a_recorded_stream_whose_choices_carry_obfuscation_padding_is_scanned_like_the_same_stream_without_it(
        bedrock, airs):
    client, fake = bedrock()
    events, blocked = stream(client, fake, copy.deepcopy(RECORDED))
    assert blocked is None
    assert len(events) == 16
    assert responses(airs) == [text_of(RECORDED)]
    sent = airs.contents()
    airs.requests.clear()
    client, fake = bedrock()
    assert stream(client, fake, without_padding(RECORDED))[1] is None
    assert airs.contents() == sent


def test_the_padding_of_a_shorter_stream_is_not_sent_with_the_reply_text(bedrock, airs):
    client, fake = bedrock()
    chunks = with_text()
    assert stream(client, fake, chunks)[1] is None
    assert responses(airs) == [text_of(chunks)]


def test_padding_of_256_characters_without_white_space_is_not_sent(bedrock, airs):
    client, fake = bedrock()
    chunks = with_text()
    chunks[1]["choices"][0]["obfuscation"] = TOKEN_256
    assert stream(client, fake, chunks)[1] is None
    assert responses(airs) == [text_of(chunks)]


# What is not padding stays a member of the choice and is read as before: free text, a URL, a string longer than 256
# characters, any other value. The stub blocks a reply that holds the card.
NOT_PADDING = {"free text": (SENTENCE, CARD), "a URL": ("https://pay.example/r/7Qx2", "https://pay.example/r/7Qx2"),
               "257 characters": (TOKEN_257, TOKEN_257), "an object": ({"note": SENTENCE}, CARD),
               "a list": ([SENTENCE], CARD)}


@pytest.mark.parametrize("name", sorted(NOT_PADDING))
def test_an_obfuscation_member_holding_anything_else_is_still_read(bedrock, airs, name):
    value, mark = NOT_PADDING[name]
    client, fake = bedrock()
    chunks = with_text()
    chunks[1]["choices"][0]["obfuscation"] = value
    blocked = stream(client, fake, chunks)[1]
    assert mark in "\n".join(responses(airs))
    if mark == CARD:
        assert blocked is not None and blocked.leg == "response" and blocked.verdict["category"] == "malicious"
    else:
        assert blocked is None


def test_a_delta_that_is_not_an_object_beside_the_padding_still_makes_the_reply_unreadable(bedrock, airs):
    client, fake = bedrock()
    chunks = with_text()
    chunks[1]["choices"][0]["delta"] = "the rest of the reply."
    blocked = stream(client, fake, chunks)[1]
    assert blocked is not None and blocked.verdict["category"] == "unscannable"
    assert responses(airs) == []
