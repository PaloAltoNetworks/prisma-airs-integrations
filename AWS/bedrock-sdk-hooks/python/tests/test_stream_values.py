"""A streamed reply whose member holds a value of another type than the member takes makes the reply unreadable, so
on_unscannable applies (block by default), and the rest of the stream is still read: the stream assemblers never fail
on such a value and never drop it unseen. The members: the text or the thinking a block starts with when deltas
follow, a Converse-shaped reasoning delta's text, a streamed tool call's or function call's name, a delta's
annotations, a text stream's tool calls, the content of a message_start event (strings where a string goes, lists
where a list goes), and a delta's function call and a tool call's function (objects). A proper value reads as before,
and null holds nothing. Tool-call arguments streamed as a JSON value are read as the reply not streamed reads them.
The assembler keeps its own pieces apart from the members of the model's blocks, and an index that is a list or an
object is read under its position."""
import json

import pytest

from conftest import CARD, MODEL, H

CLEAN = "Paris is the capital of France."
SENTENCE = "Use %s for order 7." % CARD
ASK = "Which city is the capital of France?"
METRICS = {"amazon-bedrock-invocationMetrics": {"inputTokenCount": 9, "outputTokenCount": 7}}

# A member that takes a string holds a number, true, a list or an object; one that takes a list holds a number, true,
# a string or an object; one that takes an object holds a number, true, a string or a list.
STRING_VALUES = {"number": 7, "true": True, "list": ["See the atlas."], "object": {"text": "See the atlas."}}
LIST_VALUES = {"number": 7, "true": True, "string": "See the atlas.", "object": {"text": "See the atlas."}}
OBJECT_VALUES = {"number": 7, "true": True, "string": "See the atlas.", "list": ["See the atlas."]}

MESSAGE_START = {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant",
                                                      "content": []}}
MESSAGE_END = [{"type": "message_delta", "delta": {"stop_reason": "end_turn"}}, dict({"type": "message_stop"}, **METRICS)]


def started(block, deltas):
    """A streamed message-dialect reply of one block: its start, its deltas, its stop."""
    return ([MESSAGE_START, {"type": "content_block_start", "index": 0, "content_block": block}]
            + [{"type": "content_block_delta", "index": 0, "delta": d} for d in deltas]
            + [{"type": "content_block_stop", "index": 0}] + MESSAGE_END)


def reasoned(reasoning, text):
    """Converse-shaped chunks: a reasoning delta, then a text block."""
    return [{"messageStart": {"role": "assistant"}},
            {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"reasoningContent": reasoning}}},
            {"contentBlockStop": {"contentBlockIndex": 0}},
            {"contentBlockDelta": {"contentBlockIndex": 1, "delta": {"text": text}}},
            {"contentBlockStop": {"contentBlockIndex": 1}},
            dict({"messageStop": {"stopReason": "end_turn"}}, **METRICS)]


def chat(*deltas, finish="stop"):
    """Chat-completions chunks: the text of the first delta, then each delta given, then the finish."""
    return ([{"choices": [{"index": 0, "delta": d}]} for d in deltas]
            + [dict({"choices": [{"index": 0, "delta": {}, "finish_reason": finish}]}, **METRICS)])


def said(text):
    return {"role": "assistant", "content": text}


def tool_call(function):
    return {"tool_calls": [{"index": 0, "id": "call_1", "type": "function", "function": function}]}


def note(text):
    return json.dumps({"note": text})


def text_tools(tool_calls, text):
    """A text stream: a text event, then a tool-calls event that holds these tool calls, then the end."""
    return [{"is_finished": False, "event_type": "text-generation", "text": text},
            {"is_finished": False, "event_type": "tool-calls-generation", "text": "", "tool_calls": tool_calls},
            dict({"is_finished": True, "event_type": "stream-end", "finish_reason": "COMPLETE"}, **METRICS)]


def message_start_holding(content, text):
    """A message_start whose message holds this content, then a text block of its own at index 1."""
    start = {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant",
                                                  "content": content}}
    return ([start, {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
             {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": text}},
             {"type": "content_block_stop", "index": 1}] + MESSAGE_END)


# Each reader: (the values it is given, the stream holding `value` in the member beside the readable `text`, the same
# member holding a proper value that carries `text`, and whether null holds nothing there).
READERS = {
    "start-text": (STRING_VALUES,
                   lambda value, text: started({"type": "text", "text": value}, [{"type": "text_delta", "text": text}]),
                   lambda text: started({"type": "text", "text": "Here: "}, [{"type": "text_delta", "text": text}]),
                   True),
    "start-thinking": (STRING_VALUES,
                       lambda value, text: started({"type": "thinking", "thinking": value},
                                                   [{"type": "thinking_delta", "thinking": text},
                                                    {"type": "signature_delta", "signature": "c2lnbmF0dXJl"}]),
                       lambda text: started({"type": "thinking", "thinking": "Let me see. "},
                                            [{"type": "thinking_delta", "thinking": text}]),
                       True),
    "converse-reasoning-text": (STRING_VALUES,
                                lambda value, text: reasoned({"text": value}, text),
                                lambda text: reasoned({"text": text}, CLEAN),
                                True),
    "tool-call-name": (STRING_VALUES,
                       lambda value, text: chat(said(text), tool_call({"name": value, "arguments": note("atlas")}),
                                                finish="tool_calls"),
                       lambda text: chat(said(CLEAN), tool_call({"name": "lookup", "arguments": note(text)}),
                                         finish="tool_calls"),
                       True),
    "function-call-name": (STRING_VALUES,
                           lambda value, text: chat(said(text), {"function_call": {"name": value,
                                                                                   "arguments": note("atlas")}},
                                                    finish="function_call"),
                           lambda text: chat(said(CLEAN), {"function_call": {"name": "lookup", "arguments": note(text)}},
                                             finish="function_call"),
                           True),
    "delta-annotations": (LIST_VALUES,
                          lambda value, text: chat(said(text), {"annotations": value}),
                          lambda text: chat(said(CLEAN), {"annotations": [{"type": "url_citation", "url_citation": {
                              "title": text, "url": "https://example.com/atlas"}}]}),
                          True),
    "text-stream-tool-calls": (LIST_VALUES,
                               lambda value, text: text_tools(value, text),
                               lambda text: text_tools([{"name": "lookup", "parameters": {"note": text}}], CLEAN),
                               True),
    "message-start-content": (LIST_VALUES,
                              lambda value, text: message_start_holding(value, text),
                              lambda text: message_start_holding([{"type": "text", "text": text}], CLEAN),
                              True),
    "delta-function-call": (OBJECT_VALUES,
                            lambda value, text: chat(said(text), {"function_call": value}, finish="function_call"),
                            lambda text: chat(said(CLEAN), {"function_call": {"name": "lookup", "arguments": note(text)}},
                                              finish="function_call"),
                            True),
    # A tool call's function that is absent or null is unreadable too, as it was: no null case.
    "tool-call-function": (OBJECT_VALUES,
                           lambda value, text: chat(said(text), tool_call(value), finish="tool_calls"),
                           lambda text: chat(said(CLEAN), tool_call({"name": "lookup", "arguments": note(text)}),
                                             finish="tool_calls"),
                           False),
}

CASES = [(reader, kind) for reader in sorted(READERS) for kind in READERS[reader][0]]


def responses(airs):
    return [c["response"] for c in airs.contents() if "response" in c]


def stream(client, fake, chunks, ask=ASK):
    """A streamed reply of these chunks, read to its end: the PrismaAirsBlocked that ended it, or None."""
    fake.chunk_stream(chunks)
    reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps(
        {"messages": [{"role": "user", "content": ask}]}))
    try:
        for _ in reply["body"]:
            pass
    except H.PrismaAirsBlocked as blocked:
        return blocked
    return None


def holding(reader, kind, text):
    values, build = READERS[reader][0], READERS[reader][1]
    return build(values[kind], text)


@pytest.mark.parametrize("reader,kind", CASES)
def test_a_member_holding_a_value_of_another_type_makes_the_streamed_reply_unreadable(bedrock, airs, reader, kind):
    client, fake = bedrock()
    blocked = stream(client, fake, holding(reader, kind, CLEAN))
    assert blocked is not None and blocked.leg == "response" and blocked.verdict["category"] == "unscannable"
    assert responses(airs) == []                      # nothing of an unreadable reply is sent under block


@pytest.mark.parametrize("reader,kind", CASES)
def test_under_allow_the_rest_of_such_a_stream_is_still_read(bedrock, airs, reader, kind):
    client, fake = bedrock(on_unscannable="allow")
    blocked = stream(client, fake, holding(reader, kind, SENTENCE))
    assert SENTENCE in "\n".join(responses(airs))
    assert blocked is not None and blocked.leg == "response" and blocked.verdict["category"] == "malicious"


@pytest.mark.parametrize("reader", sorted(READERS))
def test_a_proper_value_in_that_member_still_reads_as_before(bedrock, airs, reader):
    client, fake = bedrock()
    blocked = stream(client, fake, READERS[reader][2](SENTENCE))
    assert SENTENCE in "\n".join(responses(airs))
    assert blocked is not None and blocked.verdict["category"] == "malicious"


@pytest.mark.parametrize("reader", sorted(r for r in READERS if READERS[r][3]))
def test_null_in_that_member_holds_nothing(bedrock, airs, reader):
    client, fake = bedrock()
    assert stream(client, fake, READERS[reader][1](None, CLEAN)) is None
    assert CLEAN in "\n".join(responses(airs))


def test_a_reasoning_delta_member_this_hook_does_not_know_makes_the_reply_unreadable_and_the_rest_is_read(bedrock,
                                                                                                          airs):
    client, fake = bedrock()
    blocked = stream(client, fake, reasoned({"text": "Thinking.", "summary": "See the atlas."}, CLEAN))
    assert blocked is not None and blocked.verdict["category"] == "unscannable" and responses(airs) == []
    client, fake = bedrock(on_unscannable="allow")
    blocked = stream(client, fake, reasoned({"text": "Thinking.", "summary": "See the atlas."}, SENTENCE))
    assert SENTENCE in "\n".join(responses(airs)) and blocked.verdict["category"] == "malicious"


def test_a_reasoning_delta_with_a_signature_or_redacted_content_stays_readable(bedrock, airs):
    client, fake = bedrock()
    chunks = reasoned({"text": "Thinking.", "signature": "c2lnbmF0dXJl"}, CLEAN)
    chunks.insert(2, {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"reasoningContent": {
        "redactedContent": "cmVkYWN0ZWQ="}}}})
    assert stream(client, fake, chunks) is None
    assert responses(airs) == ["Thinking.\n" + CLEAN]


# ---------------------------------------------------------------- tool-call arguments streamed as a JSON value

ARGUMENTS = {
    "object": {"note": SENTENCE},
    "list": [SENTENCE],
    "text then a value": [note(SENTENCE), {"more": 1}],
    "a value then text": [{"note": SENTENCE}, "and the rest"],
}


def arguments_chunks(where, pieces):
    """A chat stream whose tool call (or function call) streams these argument pieces, one delta each; the first
    delta names the tool."""
    functions = [dict({"name": "lookup"} if i == 0 else {}, arguments=piece) for i, piece in enumerate(pieces)]
    if where == "tool call":
        return chat(said(CLEAN), *[tool_call(f) for f in functions], finish="tool_calls")
    return chat(said(CLEAN), *[{"function_call": f} for f in functions], finish="function_call")


@pytest.mark.parametrize("arguments", sorted(ARGUMENTS))
@pytest.mark.parametrize("where", ["tool call", "function call"])
def test_streamed_arguments_that_are_a_json_value_are_read_as_the_reply_not_streamed_reads_them(bedrock, airs, where,
                                                                                               arguments):
    client, fake = bedrock()
    value = ARGUMENTS[arguments]
    pieces = value if arguments.startswith(("text", "a value")) else [value]
    blocked = stream(client, fake, arguments_chunks(where, pieces))
    assert SENTENCE in "\n".join(responses(airs)), responses(airs)
    assert blocked is not None and blocked.verdict["category"] == "malicious"


def test_arguments_streamed_as_one_json_value_scan_the_tool_call_like_the_same_reply_not_streamed(bedrock, airs):
    client, fake = bedrock()
    fake.json({"choices": [{"index": 0, "message": {"role": "assistant", "content": CLEAN, "tool_calls": [
        {"id": "call_1", "type": "function", "function": {"name": "lookup", "arguments": {"note": "atlas"}}}]},
        "finish_reason": "tool_calls"}]})
    client.invoke_model(modelId=MODEL, body=json.dumps({"messages": [{"role": "user", "content": ASK}]}))
    whole = airs.contents()[1:]
    airs.requests.clear()
    client, fake = bedrock()
    assert stream(client, fake, arguments_chunks("tool call", [{"note": "atlas"}])) is None
    assert airs.contents()[1:] == whole


# ---------------------------------------------------------------- the assembler's pieces stay apart from the model's members

def test_a_member_named_like_the_assembler_s_pieces_never_replaces_a_tool_call_s_input(bedrock, airs):
    client, fake = bedrock()
    chunks = started({"type": "tool_use", "id": "toolu_1", "name": "lookup", "input": {"note": SENTENCE}, "_json": "{}"},
                     [])
    blocked = stream(client, fake, chunks)
    assert SENTENCE in "\n".join(airs.texts()), airs.texts()
    assert blocked is not None and blocked.verdict["category"] == "malicious"


@pytest.mark.parametrize("member", ["_text", "_json", "_thinking"])
@pytest.mark.parametrize("value", [5, {"a": 1}, ["See the atlas."], "See the atlas."], ids=["number", "object", "list",
                                                                                             "string"])
def test_a_block_with_a_member_named_like_the_assembler_s_pieces_reads_like_the_same_block_without_it(bedrock, airs,
                                                                                                    member, value):
    def chunks(extra):
        return ([MESSAGE_START,
                 {"type": "content_block_start", "index": 0, "content_block": dict({"type": "text", "text": ""},
                                                                                    **extra)},
                 {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": SENTENCE}},
                 {"type": "content_block_stop", "index": 0},
                 {"type": "content_block_start", "index": 1, "content_block": dict({"type": "thinking",
                                                                                    "thinking": ""}, **extra)},
                 {"type": "content_block_delta", "index": 1, "delta": {"type": "thinking_delta", "thinking": CLEAN}},
                 {"type": "content_block_stop", "index": 1},
                 {"type": "content_block_start", "index": 2, "content_block": dict({"type": "tool_use", "id": "t1",
                                                                                    "name": "lookup", "input": {}},
                                                                                   **extra)},
                 {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta",
                                                                       "partial_json": note("atlas")}},
                 {"type": "content_block_stop", "index": 2}] + MESSAGE_END)

    client, fake = bedrock(on_unscannable="allow")
    plain = stream(client, fake, chunks({}))
    sent = airs.texts()
    airs.requests.clear()
    client, fake = bedrock(on_unscannable="allow")
    blocked = stream(client, fake, chunks({member: value}))
    assert airs.texts() == sent and SENTENCE in "\n".join(sent)
    assert blocked is not None and plain is not None and blocked.verdict["category"] == plain.verdict["category"]


# ---------------------------------------------------------------- an index that is not a number

def two_blocks(index):
    """Two text blocks of a message-dialect stream, the second under this index."""
    return ([MESSAGE_START,
             {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
             {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": SENTENCE}},
             {"type": "content_block_stop", "index": 0},
             {"type": "content_block_start", "index": index, "content_block": {"type": "text", "text": ""}},
             {"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": "See the atlas."}},
             {"type": "content_block_stop", "index": index}] + MESSAGE_END)


BLOCK_INDEX = {"string": "1", "object": {"valueOf": 1, "toString": 1}, "list": [1], "true": True}


@pytest.mark.parametrize("kind", sorted(BLOCK_INDEX))
def test_a_block_whose_index_is_not_a_number_makes_the_reply_unreadable_and_the_other_blocks_are_read(bedrock, airs,
                                                                                                    kind):
    client, fake = bedrock()
    blocked = stream(client, fake, two_blocks(BLOCK_INDEX[kind]))
    assert blocked is not None and blocked.verdict["category"] == "unscannable" and responses(airs) == []
    client, fake = bedrock(on_unscannable="allow")
    blocked = stream(client, fake, two_blocks(BLOCK_INDEX[kind]))
    assert SENTENCE in "\n".join(responses(airs)) and blocked.verdict["category"] == "malicious"


# ---------------------------------------------------------------- an index that is a list or an object

ODD_INDEX = {"list": [0], "object": {"at": 0}}


def odd_index_chunks(where, index):
    if where == "choice":
        return [{"choices": [{"index": index, "delta": said(SENTENCE)}]},
                dict({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}, **METRICS)]
    if where == "tool call":
        return chat(said("Looking it up."), {"tool_calls": [{"index": index, "id": "call_1", "type": "function",
                                                            "function": {"name": "lookup", "arguments": note(SENTENCE)}}]},
                    finish="tool_calls")
    return [{"outputs": [{"index": index, "text": SENTENCE, "stop_reason": None}]},
            dict({"outputs": [{"text": "", "stop_reason": "stop"}]}, **METRICS)]


@pytest.mark.parametrize("kind", sorted(ODD_INDEX))
@pytest.mark.parametrize("where", ["choice", "tool call", "output"])
def test_a_streamed_item_whose_index_is_a_list_or_an_object_is_read_under_its_position(bedrock, airs, where, kind):
    client, fake = bedrock(on_unscannable="allow")
    blocked = stream(client, fake, odd_index_chunks(where, ODD_INDEX[kind]))
    assert SENTENCE in "\n".join(responses(airs)), responses(airs)
    assert blocked is not None and blocked.verdict["category"] == "malicious"


def test_with_the_reply_scan_off_a_tool_call_streamed_under_a_choice_index_that_is_a_list_is_a_tool_event(bedrock,
                                                                                                          airs):
    client, fake = bedrock(scan_response=False)
    call = {"index": 0, "id": "c1", "type": "function", "function": {"name": "send", "arguments": note(SENTENCE)}}
    blocked = stream(client, fake, [{"choices": [{"index": [0], "delta": {"tool_calls": [call]}}]},
                                    {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}])
    assert [c["tool_event"]["metadata"]["tool_invoked"] for c in airs.contents() if "tool_event" in c] == ["send"]
    assert blocked is not None and blocked.verdict["category"] == "malicious"


# ---------------------------------------------------------------- the assembler itself, called directly

def chunk(obj):
    return {"chunk": {"bytes": json.dumps(obj).encode("utf-8")}}


@pytest.mark.parametrize("kind", sorted(STRING_VALUES))
@pytest.mark.parametrize("member", ["text", "thinking"])
def test_the_chunk_assembler_marks_a_start_value_of_another_type_unreadable_and_keeps_the_deltas(member, kind):
    reply = H._ChunkStreamReply()
    delta = {"type": member + "_delta", member: CLEAN}
    for event in started({"type": member, member: STRING_VALUES[kind]}, [delta]):
        reply.add(chunk(event))
    walk = reply.walk()
    assert walk.unreadable and [p.text for p in walk.pieces] == [CLEAN]


def test_the_chunk_assembler_joins_a_string_start_value_with_its_deltas():
    reply = H._ChunkStreamReply()
    for event in started({"type": "text", "text": "Paris "}, [{"type": "text_delta", "text": "is the capital."}]):
        reply.add(chunk(event))
    walk = reply.walk()
    assert not walk.unreadable and [p.text for p in walk.pieces] == ["Paris is the capital."]
