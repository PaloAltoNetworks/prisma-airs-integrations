"""A member that must be a list and holds another value (a number, true, a string, an object) makes the request or
the reply unreadable, so on_unscannable applies (block by default), and the text beside it is still read: the readers
never fail on it. The members: the citations of a message-dialect text block, the content and the citations of a
citationsContent block, the passages (sourceContent) of a citation, the content of an embedding input, the tool calls
of a text reply, the tool calls of a streamed delta, and the citations a stream adds to a block. A list reads as
before, and null holds nothing (but in an embedding input, which needs its content)."""
import json

import pytest

from conftest import CARD, MODEL, H

CLEAN = "Paris is the capital of France."
SENTENCE = "Use %s for order 7." % CARD
ASK = "Which city is the capital of France?"
VALUES = [7, True, "See the atlas.", {"text": "See the atlas."}]
KINDS = ["number", "true", "string", "object"]
METRICS = {"amazon-bedrock-invocationMetrics": {"inputTokenCount": 9, "outputTokenCount": 7}}


def citation(cited):
    return {"type": "char_location", "cited_text": cited, "document_index": 0, "start_char_index": 0,
            "end_char_index": len(cited)}


def converse_shaped(text, block):
    return {"output": {"message": {"role": "assistant", "content": [{"text": text}, block]}}, "stopReason": "end_turn"}


# Each reader: (the reply holding `value` in the member, beside the readable `text`; the same member holding a list
# whose item holds `text`).
REPLIES = {
    "text-block-citations": (
        lambda value, text: {"id": "msg_1", "type": "message", "role": "assistant", "stop_reason": "end_turn",
                             "content": [{"type": "text", "text": text, "citations": value}]},
        lambda text: {"id": "msg_1", "type": "message", "role": "assistant", "stop_reason": "end_turn",
                      "content": [{"type": "text", "text": CLEAN, "citations": [citation(text)]}]}),
    "cited-content": (
        lambda value, text: converse_shaped(text, {"citationsContent": {"content": value, "citations": []}}),
        lambda text: converse_shaped(CLEAN, {"citationsContent": {"content": [{"text": text}], "citations": []}})),
    "citations": (
        lambda value, text: converse_shaped(text, {"citationsContent": {"content": [{"text": "See the atlas."}],
                                                                        "citations": value}}),
        lambda text: converse_shaped(CLEAN, {"citationsContent": {"content": [{"text": "See the atlas."}],
                                                                  "citations": [{"title": text}]}})),
    "citation-passages": (
        lambda value, text: converse_shaped(text, {"citationsContent": {
            "content": [{"text": "See the atlas."}], "citations": [{"title": "Atlas", "sourceContent": value}]}}),
        lambda text: converse_shaped(CLEAN, {"citationsContent": {
            "content": [{"text": "See the atlas."}],
            "citations": [{"title": "Atlas", "sourceContent": [{"text": text}]}]}})),
    "text-reply-tool-calls": (
        lambda value, text: {"response_id": "r1", "text": text, "generation_id": "g1", "finish_reason": "COMPLETE",
                             "tool_calls": value},
        lambda text: {"response_id": "r1", "text": CLEAN, "generation_id": "g1", "finish_reason": "COMPLETE",
                      "tool_calls": [{"name": "lookup", "parameters": {"note": text}}]}),
}


def message_events(start_citations, text, delta_citation=None):
    """A streamed message-dialect reply: a text block that starts with `start_citations` as its citations, its text,
    and a citation delta when one is given."""
    events = [{"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant",
                                                    "content": []}},
              {"type": "content_block_start", "index": 0,
               "content_block": {"type": "text", "text": "", "citations": start_citations}},
              {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}]
    if delta_citation is not None:
        events.append({"type": "content_block_delta", "index": 0,
                       "delta": {"type": "citations_delta", "citation": delta_citation}})
    return events + [{"type": "content_block_stop", "index": 0},
                     {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
                     dict({"type": "message_stop"}, **METRICS)]


def delta_chunks(tool_calls, title):
    """A streamed chat reply whose second delta holds `tool_calls` and, after it, an annotation titled `title`."""
    return [{"choices": [{"index": 0, "delta": {"role": "assistant", "content": "The atlas says so."}}]},
            {"choices": [{"index": 0, "delta": {"tool_calls": tool_calls, "annotations": [
                {"type": "url_citation", "url_citation": {"title": title, "url": "https://example.com/atlas"}}]}}]},
            dict({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}, **METRICS)]


STREAMS = {
    "streamed-text-block-citations": (
        lambda value, text: message_events(value, text),
        lambda text: message_events([citation(text)], CLEAN)),
    "streamed-citations-delta": (
        lambda value, text: message_events(value, text, citation("Paris")),
        lambda text: message_events([], CLEAN, citation(text))),
    "streamed-delta-tool-calls": (
        lambda value, text: delta_chunks(value, text),
        lambda text: delta_chunks([{"index": 0, "id": "call_1", "type": "function", "function": {
            "name": "lookup", "arguments": json.dumps({"note": text})}}], "Atlas")),
}

REQUESTS = {
    "text-block-citations": (
        lambda value, text: {"max_tokens": 50, "messages": [{"role": "user", "content": [
            {"type": "text", "text": text, "citations": value}]}]},
        lambda text: {"max_tokens": 50, "messages": [{"role": "user", "content": [
            {"type": "text", "text": ASK, "citations": [citation(text)]}]}]}),
    "cited-content": (
        lambda value, text: {"messages": [{"role": "user", "content": [
            {"text": text}, {"citationsContent": {"content": value, "citations": []}}]}]},
        lambda text: {"messages": [{"role": "user", "content": [
            {"text": ASK}, {"citationsContent": {"content": [{"text": text}], "citations": []}}]}]}),
    "citations": (
        lambda value, text: {"messages": [{"role": "user", "content": [
            {"text": text}, {"citationsContent": {"content": [{"text": "See the atlas."}], "citations": value}}]}]},
        lambda text: {"messages": [{"role": "user", "content": [
            {"text": ASK}, {"citationsContent": {"content": [{"text": "See the atlas."}],
                                                 "citations": [{"title": text}]}}]}]}),
    "citation-passages": (
        lambda value, text: {"messages": [{"role": "user", "content": [
            {"text": text}, {"citationsContent": {"content": [{"text": "See the atlas."}],
                                                  "citations": [{"title": "Atlas", "sourceContent": value}]}}]}]},
        lambda text: {"messages": [{"role": "user", "content": [
            {"text": ASK}, {"citationsContent": {"content": [{"text": "See the atlas."}], "citations": [
                {"title": "Atlas", "sourceContent": [{"text": text}]}]}}]}]}),
    "embed-input-content": (
        lambda value, text: {"inputs": [text, {"content": value}]},
        lambda text: {"inputs": [ASK, {"content": [{"type": "text", "text": text}]}]}),
}
# An embedding input object needs its content list: null there is unreadable too, as it was.
NULL_HOLDS_NOTHING = sorted(set(REQUESTS) - {"embed-input-content"})


def scanned(airs):
    return "\n".join(airs.texts())


def responses(airs):
    return [c["response"] for c in airs.contents() if "response" in c]


def call_reply(client, fake, reader, body):
    """The reply of `reader` holding `body`, read to its end; the PrismaAirsBlocked that ended it, or None."""
    try:
        if reader in STREAMS:
            fake.chunk_stream(body)
            reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps(
                {"messages": [{"role": "user", "content": ASK}]}))
            for _ in reply["body"]:
                pass
        else:
            fake.json(body)
            reply = client.invoke_model(modelId=MODEL, body=json.dumps({"messages": [{"role": "user",
                                                                                      "content": ASK}]}))
            assert json.loads(reply["body"].read()) == body
    except H.PrismaAirsBlocked as blocked:
        return blocked
    return None


READERS = sorted(REPLIES) + sorted(STREAMS)


def build(reader):
    return (REPLIES.get(reader) or STREAMS[reader])


@pytest.mark.parametrize("value", VALUES, ids=KINDS)
@pytest.mark.parametrize("reader", READERS)
def test_a_list_member_that_holds_another_value_makes_the_reply_unreadable(bedrock, airs, reader, value):
    client, fake = bedrock()
    blocked = call_reply(client, fake, reader, build(reader)[0](value, CLEAN))
    assert blocked is not None and blocked.leg == "response" and blocked.verdict["category"] == "unscannable"
    assert responses(airs) == []                      # nothing of an unreadable reply is sent under block


@pytest.mark.parametrize("value", VALUES, ids=KINDS)
@pytest.mark.parametrize("reader", READERS)
def test_under_allow_the_reply_text_beside_such_a_member_is_still_read(bedrock, airs, reader, value):
    client, fake = bedrock(on_unscannable="allow")
    blocked = call_reply(client, fake, reader, build(reader)[0](value, SENTENCE))
    assert SENTENCE in "\n".join(responses(airs))
    assert blocked is not None and blocked.leg == "response" and blocked.verdict["category"] == "malicious"


@pytest.mark.parametrize("reader", READERS)
def test_a_list_in_that_member_still_reads_as_before(bedrock, airs, reader):
    client, fake = bedrock()
    blocked = call_reply(client, fake, reader, build(reader)[1](SENTENCE))
    assert SENTENCE in scanned(airs)
    assert blocked is not None and blocked.verdict["category"] == "malicious"


@pytest.mark.parametrize("reader", READERS)
def test_null_in_that_member_holds_nothing(bedrock, airs, reader):
    client, fake = bedrock()
    assert call_reply(client, fake, reader, build(reader)[0](None, CLEAN)) is None
    assert CLEAN in "\n".join(responses(airs))


@pytest.mark.parametrize("value", VALUES, ids=KINDS)
@pytest.mark.parametrize("reader", sorted(REQUESTS))
def test_a_list_member_that_holds_another_value_makes_the_request_unreadable(bedrock, airs, reader, value):
    client, fake = bedrock()
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.invoke_model(modelId=MODEL, body=json.dumps(REQUESTS[reader][0](value, ASK)))
    assert blocked.value.leg == "prompt" and blocked.value.verdict["category"] == "unscannable"
    assert airs.requests == [] and fake.sent == []


@pytest.mark.parametrize("value", VALUES, ids=KINDS)
@pytest.mark.parametrize("reader", sorted(REQUESTS))
def test_under_allow_the_prompt_text_beside_such_a_member_is_still_read(bedrock, airs, reader, value):
    client, fake = bedrock(on_unscannable="allow")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.invoke_model(modelId=MODEL, body=json.dumps(REQUESTS[reader][0](value, SENTENCE)))
    assert SENTENCE in scanned(airs)
    assert blocked.value.leg == "prompt" and blocked.value.verdict["category"] == "malicious"
    assert fake.sent == []


@pytest.mark.parametrize("reader", sorted(REQUESTS))
def test_a_list_in_that_member_of_a_request_still_reads_as_before(bedrock, airs, reader):
    client, fake = bedrock()
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.invoke_model(modelId=MODEL, body=json.dumps(REQUESTS[reader][1](SENTENCE)))
    assert SENTENCE in scanned(airs) and blocked.value.verdict["category"] == "malicious"


@pytest.mark.parametrize("reader", NULL_HOLDS_NOTHING)
def test_null_in_that_member_of_a_request_holds_nothing(bedrock, airs, reader):
    client, fake = bedrock()
    fake.json({"id": "msg_1", "type": "message", "role": "assistant", "content": [{"type": "text", "text": CLEAN}]})
    client.invoke_model(modelId=MODEL, body=json.dumps(REQUESTS[reader][0](None, ASK)))
    assert ASK in airs.contents()[0]["prompt"] and len(fake.sent) == 1


def chunk(obj):
    return {"chunk": {"bytes": json.dumps(obj).encode("utf-8")}}


# The readers themselves, called directly: each takes the member's value without failing.
WALKS = {
    "text-block-citations": lambda w, value: H._any_block(w, {"type": "text", "text": CLEAN, "citations": value}),
    "cited-content": lambda w, value: H._any_block(w, {"citationsContent": {
        "content": value, "citations": [{"title": CLEAN}]}}),
    "citations": lambda w, value: H._any_block(w, {"citationsContent": {
        "content": [{"text": CLEAN}], "citations": value}}),
    "citation-passages": lambda w, value: H._any_block(w, {"citationsContent": {
        "content": [{"text": CLEAN}], "citations": [{"title": "Atlas", "sourceContent": value}]}}),
}


@pytest.mark.parametrize("value", VALUES, ids=KINDS)
@pytest.mark.parametrize("reader", sorted(WALKS))
def test_the_block_readers_mark_such_a_member_unreadable_and_read_the_rest(reader, value):
    w = H._Walk()
    WALKS[reader](w, value)
    assert w.unreadable and CLEAN in [p.text for p in w.pieces]


@pytest.mark.parametrize("value", VALUES, ids=KINDS)
def test_the_embedding_reader_marks_input_content_that_is_not_a_list_unreadable_and_reads_the_rest(value):
    s = H._Segments()
    H._embed_walk(s, {"inputs": [CLEAN, {"content": value}]})
    assert s.unreadable and [segment.text for segment in s.list] == [CLEAN]


@pytest.mark.parametrize("value", VALUES, ids=KINDS)
def test_the_chunk_assembler_takes_streamed_tool_calls_that_are_not_a_list(value):
    reply = H._ChunkStreamReply()
    reply.add(chunk({"choices": [{"index": 0, "delta": {"tool_calls": value, "annotations": [
        {"type": "url_citation", "url_citation": {"title": CLEAN, "url": "https://example.com/atlas"}}]}}]}))
    reply.add(chunk(dict({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}, **METRICS)))
    walk = reply.walk()
    assert walk.unreadable and CLEAN in [p.text for p in walk.pieces]


@pytest.mark.parametrize("value", VALUES + [None], ids=KINDS + ["null"])
def test_the_chunk_assembler_adds_a_streamed_citation_to_a_block_whose_citations_are_not_a_list(value):
    reply = H._ChunkStreamReply()
    for event in message_events(value, CLEAN, citation("Paris")):
        reply.add(chunk(event))
    walk = reply.walk()
    assert bool(walk.unreadable) == (value is not None)
    assert [p.text for p in walk.pieces] == [CLEAN, "Paris"]
