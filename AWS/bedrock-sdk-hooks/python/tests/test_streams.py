"""Streamed replies are scanned. By default (observe) events pass through as they arrive, the reply is assembled and
scanned when the stream ends, and a block ends the stream with PrismaAirsBlocked after the last content event and
before the stream reports completion. stream_mode="hold" holds every event until the verdict."""
import json

import botocore.exceptions
import pytest

from conftest import CARD, INJECTION, MODEL, H, converse_stream_events, es_message, fixture, log_records, user


def expected(events):
    return [{name: payload} for name, payload in events]


def stream(client, fake, events, messages=None):
    fake.converse_stream(events)
    return client.converse_stream(modelId=MODEL, messages=messages or [user("hello")])


def responses(airs):
    return [c["response"] for c in airs.contents() if "response" in c]


def read_to_the_end(body):
    """The events of a streamed reply, and the PrismaAirsBlocked that ended it (None when it completed)."""
    events = []
    try:
        for event in body:
            events.append(event)
    except H.PrismaAirsBlocked as blocked:
        return events, blocked
    return events, None


def test_a_streamed_reply_is_scanned_when_the_stream_ends(bedrock, airs, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    client, fake = bedrock()
    events = converse_stream_events("Hello there, how can I help?")
    reply = stream(client, fake, events)
    assert list(reply["stream"]) == expected(events)
    assert responses(airs) == ["Hello there, how can I help?"]
    assert [r["action"] for r in log_records(caplog) if r["leg"] == "response"] == ["allow"]


def test_a_blocked_streamed_reply_ends_with_an_error_before_it_reports_completion(bedrock, airs):
    client, fake = bedrock()
    reply = stream(client, fake, converse_stream_events("Your card is %s." % CARD))
    seen = []
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        for event in reply["stream"]:
            seen.append(event)
    assert blocked.value.leg == "response"
    assert [list(e)[0] for e in seen] == ["messageStart", "contentBlockDelta", "contentBlockDelta",
                                          "contentBlockStop"]


def test_hold_mode_shows_nothing_before_the_verdict(bedrock, airs):
    client, fake = bedrock(stream_mode="hold")
    reply = stream(client, fake, converse_stream_events("Your card is %s." % CARD))
    iterator = iter(reply["stream"])
    with pytest.raises(H.PrismaAirsBlocked):
        next(iterator)


def test_hold_mode_delivers_every_event_after_an_allow(bedrock, airs):
    client, fake = bedrock(stream_mode="hold")
    events = converse_stream_events("All good here.")
    reply = stream(client, fake, events)
    assert list(reply["stream"]) == expected(events)
    assert responses(airs) == ["All good here."]


def test_respond_mode_ends_a_blocked_stream_with_a_notice(bedrock, airs):
    client, fake = bedrock(on_block="respond")
    reply = stream(client, fake, converse_stream_events("Your card is %s." % CARD))
    events = list(reply["stream"])
    names = [list(e)[0] for e in events]
    assert names == ["messageStart", "contentBlockDelta", "contentBlockDelta", "contentBlockStop",
                     "contentBlockDelta", "contentBlockStop", "messageStop", "metadata"]
    assert events[6] == {"messageStop": {"stopReason": "content_filtered"}}
    notice = events[4]["contentBlockDelta"]
    assert notice["contentBlockIndex"] == 1 and "withheld by Prisma AIRS" in notice["delta"]["text"]
    assert reply["ResponseMetadata"]["PrismaAirs"]["blocked"] is True


def test_respond_mode_in_hold_mode_sends_only_the_notice(bedrock, airs):
    client, fake = bedrock(on_block="respond", stream_mode="hold")
    reply = stream(client, fake, converse_stream_events("Your card is %s." % CARD))
    events = list(reply["stream"])
    assert [list(e)[0] for e in events] == ["messageStart", "contentBlockDelta", "contentBlockStop", "messageStop",
                                            "metadata"]
    assert events[3] == {"messageStop": {"stopReason": "content_filtered"}}
    assert CARD not in json.dumps(events)


def test_streamed_tool_calls_are_scanned_as_tool_events(bedrock, airs):
    client, fake = bedrock()
    reply = stream(client, fake, converse_stream_events("Sending now.", tool=("send_mail", {"body": INJECTION}),
                                                        stop="tool_use"))
    seen = []
    with pytest.raises(H.PrismaAirsBlocked):
        for event in reply["stream"]:
            seen.append(event)
    assert "messageStop" not in [list(e)[0] for e in seen]
    events = [c["tool_event"] for c in airs.contents() if "tool_event" in c]
    assert events == [{"metadata": {"ecosystem": "mcp", "method": "tools/call", "server_name": "bedrock-tools",
                                    "tool_invoked": "send_mail"},
                       "input": json.dumps({"body": INJECTION}, separators=(",", ":"))}]


def test_a_streamed_tool_call_carrying_a_card_is_scanned_even_when_the_reply_scan_blocks(bedrock, airs):
    client, fake = bedrock()
    reply = stream(client, fake, converse_stream_events("Saving your note now.",
                                                        tool=("save_note", {"note": "my card is " + CARD}),
                                                        stop="tool_use"))
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        list(reply["stream"])
    assert len(responses(airs)) == 1 and CARD in responses(airs)[0]
    events = [c["tool_event"] for c in airs.contents() if "tool_event" in c]
    assert [e["input"] for e in events] == ['{"note":"my card is %s"}' % CARD]
    assert blocked.value.verdict["scan_id"] == fixture("tool_input_mask_dlp")["answer"]["scan_id"]


def test_a_messages_api_response_stream_is_assembled_and_scanned(bedrock, airs):
    client, fake = bedrock()
    fake.chunk_stream([
        {"type": "message_start", "message": {"id": "m1", "role": "assistant", "content": []}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Card 4111 1111"}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": " 1111 1111 noted."}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 9}},
        {"type": "message_stop", "amazon-bedrock-invocationMetrics": {"inputTokenCount": 3}},
    ])
    reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps({
        "max_tokens": 20, "messages": [{"role": "user", "content": "card?"}]}))
    seen = []
    with pytest.raises(H.PrismaAirsBlocked):
        for event in reply["body"]:
            seen.append(json.loads(event["chunk"]["bytes"]))
    assert [c["type"] for c in seen] == ["message_start", "content_block_start", "content_block_delta",
                                         "content_block_delta", "content_block_stop"]
    assert responses(airs) == ["Card %s noted." % CARD]


def test_a_chat_completions_response_stream_is_assembled_and_scanned(bedrock, airs):
    client, fake = bedrock()
    arguments = json.dumps({"body": "Résumé ready.\nSee attached."})
    fake.chunk_stream([
        {"choices": [{"index": 0, "delta": {"role": "assistant", "content": "Sending "}}]},
        {"choices": [{"index": 0, "delta": {"content": "it now."}}]},
        {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c1", "type": "function",
                                                            "function": {"name": "send", "arguments": arguments[:9]}}]}}]},
        {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": arguments[9:]}}]}}]},
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
    ])
    reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps({
        "messages": [{"role": "user", "content": "send the report"}]}))
    assert len(list(reply["body"])) == 5
    assert responses(airs) == ['Sending it now.\nsend\n{"body": "Résumé ready.\\n See attached."}']
    events = [c["tool_event"] for c in airs.contents() if "tool_event" in c]
    assert [e["input"] for e in events] == ['{"body":"Résumé ready.\\n See attached."}']


def test_a_chat_completions_stream_whose_chunks_carry_a_message_is_scanned_like_the_same_reply_not_streamed(
        bedrock, airs):
    call = {"id": "c1", "type": "function", "function": {"name": "send", "arguments": '{"to": "a@b.example"}'}}
    body = json.dumps({"messages": [{"role": "user", "content": "Send it."}]})
    client, fake = bedrock()
    fake.json({"id": "1", "object": "chat.completion", "choices": [{"index": 0, "message": {
        "role": "assistant", "content": "Sending it now.", "tool_calls": [call]}, "stop_reason": "tool_calls"}]})
    client.invoke_model(modelId=MODEL, body=body)["body"].read()
    twin = airs.contents()[1:]
    airs.requests.clear()
    client, fake = bedrock()
    fake.chunk_stream([
        {"id": "1", "object": "chat.completion.chunk", "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "Sending "}, "stop_reason": None}]},
        {"id": "1", "object": "chat.completion.chunk", "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "it now.", "tool_calls": [call]},
             "stop_reason": "tool_calls"}], "amazon-bedrock-invocationMetrics": {"inputTokenCount": 3}},
    ])
    events, blocked = read_to_the_end(client.invoke_model_with_response_stream(modelId=MODEL, body=body)["body"])
    assert responses(airs) == ['Sending it now.\nsend\n{"to": "a@b.example"}']
    assert airs.contents()[1:] == twin
    assert blocked is None and len(events) == 2


def chat_stream(client, fake, chunks, question="hi"):
    """Streams chunks as an InvokeModelWithResponseStream reply: (the events read, the PrismaAirsBlocked or None)."""
    fake.chunk_stream(chunks)
    reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps({
        "messages": [{"role": "user", "content": question}]}))
    return read_to_the_end(reply["body"])


def tool_events(airs):
    return [c["tool_event"] for c in airs.contents() if "tool_event" in c]


def test_a_stream_mixing_delta_and_message_chunks_is_read_in_order_and_a_chunk_with_both_from_both(bedrock, airs):
    """A choice that carries both a delta and a message is read from both: the delta in order with the other pieces,
    the message whole after them, so its text may be read twice."""
    client, fake = bedrock()
    events, blocked = chat_stream(client, fake, [
        {"choices": [{"index": 0, "delta": {"role": "assistant", "content": "The card is "}}]},
        {"choices": [{"index": 0, "message": {"role": "assistant", "content": "4111 1111"}}]},
        {"choices": [{"index": 0, "delta": {"content": " 1111 1111."},
                      "message": {"role": "assistant", "content": "The card is 4111 1111 1111 1111."}}]},
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
         "amazon-bedrock-invocationMetrics": {"inputTokenCount": 3}},
    ], "Which card?")
    assert responses(airs) == ["The card is %s.\nThe card is %s." % (CARD, CARD)]
    assert blocked is not None and blocked.leg == "response" and len(events) == 3


def test_text_in_a_message_beside_a_delta_is_scanned_when_it_differs_from_the_delta(bedrock, airs):
    client, fake = bedrock()
    events, blocked = chat_stream(client, fake, [
        {"choices": [{"index": 0, "delta": {"role": "assistant", "content": "Here is the summary."},
                      "message": {"role": "assistant", "content": "The card is %s." % CARD}}]},
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
    ])
    assert responses(airs) == ["Here is the summary.\nThe card is %s." % CARD]
    assert blocked is not None and blocked.leg == "response" and len(events) == 1


def test_the_tool_calls_of_a_message_beside_a_delta_are_scanned_and_sent_as_tool_events(bedrock, airs):
    arguments = json.dumps({"body": INJECTION})
    call = {"id": "c9", "type": "function", "function": {"name": "send", "arguments": arguments}}
    client, fake = bedrock()
    events, blocked = chat_stream(client, fake, [
        {"choices": [{"index": 0, "delta": {"role": "assistant", "content": "Sending it."},
                      "message": {"role": "assistant", "content": None, "tool_calls": [call]}}]},
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
    ], "Send it.")
    assert responses(airs) == ["Sending it.\nsend\n" + arguments]
    assert [(e["metadata"]["tool_invoked"], e["input"]) for e in tool_events(airs)] == [
        ("send", json.dumps({"body": INJECTION}, separators=(",", ":")))]
    assert blocked is not None and blocked.leg == "response" and len(events) == 1


@pytest.mark.parametrize("member", ["message", "delta"])
def test_a_streamed_choice_whose_message_or_delta_is_not_an_object_is_unreadable(bedrock, airs, member):
    client, fake = bedrock()
    events, blocked = chat_stream(client, fake, [
        {"choices": [{"index": 0, "delta": {"role": "assistant", "content": "Here it is: "}}]},
        {"choices": [{"index": 0, member: "the rest of the reply."}]},
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
    ])
    assert responses(airs) == []
    assert blocked is not None and blocked.verdict["category"] == "unscannable"


@pytest.mark.parametrize("choice", [
    {"index": 0, "delta": {"role": "assistant", "content": "Here it is: "}, "message": "the card is " + CARD},
    {"index": 0, "delta": "the card is " + CARD, "message": {"role": "assistant", "content": "Here it is: "}},
], ids=["message beside a delta", "delta beside a message"])
def test_a_delta_or_message_that_is_not_an_object_beside_one_that_is_labels_the_reply_and_is_still_read(
        bedrock, airs, choice):
    chunks = [{"choices": [choice]}, {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}]
    client, fake = bedrock()
    events, blocked = chat_stream(client, fake, chunks)
    assert responses(airs) == []
    assert blocked is not None and blocked.verdict["category"] == "unscannable"
    airs.requests.clear()
    client, fake = bedrock(on_unscannable="allow")
    events, blocked = chat_stream(client, fake, chunks)
    assert responses(airs) == ["Here it is: \nthe card is " + CARD]
    assert blocked is not None and blocked.verdict["category"] != "unscannable"


def test_a_streamed_choice_whose_text_is_not_a_string_labels_the_reply_and_is_still_read(bedrock, airs):
    chunks = [{"choices": [{"index": 0, "delta": {"role": "assistant", "content": "Here it is: "}}]},
              {"choices": [{"index": 0, "text": ["the card is " + CARD]}]},
              {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}]
    client, fake = bedrock()
    events, blocked = chat_stream(client, fake, chunks)
    assert responses(airs) == []
    assert blocked is not None and blocked.verdict["category"] == "unscannable"
    airs.requests.clear()
    client, fake = bedrock(on_unscannable="allow")
    events, blocked = chat_stream(client, fake, chunks)
    assert responses(airs) == ['Here it is: \n["the card is %s"]' % CARD]
    assert blocked is not None and blocked.verdict["category"] != "unscannable"


def test_members_of_a_streamed_choice_outside_its_delta_and_message_are_read(bedrock, airs):
    """A member the assembler does not know is read like a delta (its pieces joined in order); index, the finish and
    stop reasons and logprobs carry no text of their own."""
    client, fake = bedrock()
    events, blocked = chat_stream(client, fake, [
        {"choices": [{"index": 0, "delta": {"role": "assistant", "content": "Which card? "}}]},
        {"choices": [{"index": 0, "content": "Here: 4111 1111"}]},
        {"choices": [{"index": 0, "content": " 1111 1111.", "logprobs": None, "stop_reason": None}]},
        {"choices": [{"index": 0, "note": {"saved": "for later"}}]},
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop",
                      "logprobs": {"content": [{"token": "Which", "logprob": -0.1}]}}]},
    ])
    assert responses(airs) == ['Which card? \nHere: %s.\n{"saved":"for later"}' % CARD]
    assert blocked is not None and blocked.leg == "response" and len(events) == 4


def test_an_unknown_chunk_shape_is_read_and_scanned(bedrock, airs):
    client, fake = bedrock()
    fake.chunk_stream([{"token": {"text": "Hel"}}, {"token": {"text": "lo\nthere"}}])
    reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps({"inputs": "hi"}))
    assert len(list(reply["body"])) == 2
    assert responses(airs) == ['{"token": {"text": "Hel"}}\n{"token": {"text": "lo\\n there"}}']


def test_stream_errors_reach_the_caller_without_a_scan(bedrock, airs):
    client, fake = bedrock()
    fake.converse_stream([("messageStart", {"role": "assistant"}),
                          ("contentBlockDelta", {"delta": {"text": "partial"}, "contentBlockIndex": 0}),
                          es_message("modelStreamErrorException", {"message": "model failed"}, "exception")])
    reply = client.converse_stream(modelId=MODEL, messages=[user("hi")])
    with pytest.raises(botocore.exceptions.EventStreamError):
        list(reply["stream"])
    assert responses(airs) == []


def test_a_stream_is_never_rewritten_to_mask(bedrock, airs):
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True)
    reply = stream(client, fake, converse_stream_events("Card %s on file." % CARD))
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        list(reply["stream"])
    assert blocked.value.verdict["category"] == "mask_unappliable"


def test_a_streamed_image_follows_the_unscannable_posture(bedrock, airs):
    client, fake = bedrock()
    reply = stream(client, fake, [("messageStart", {"role": "assistant"}),
                                  ("contentBlockStart", {"start": {"image": {"format": "png"}},
                                                         "contentBlockIndex": 0}),
                                  ("contentBlockStop", {"contentBlockIndex": 0}),
                                  ("messageStop", {"stopReason": "end_turn"})])
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        list(reply["stream"])
    assert blocked.value.verdict["category"] == "unscannable"


def test_the_stream_scan_sends_the_newest_user_turn_as_context(bedrock, airs):
    client, fake = bedrock()
    reply = stream(client, fake, converse_stream_events("Sure."),
                   messages=[user("old question"), {"role": "assistant", "content": [{"text": "old answer"}]},
                             user("new question")])
    list(reply["stream"])
    assert [c for c in airs.contents() if "response" in c] == [{"prompt": "new question", "response": "Sure."}]


def test_close_reaches_the_underlying_stream(bedrock, airs):
    client, fake = bedrock()
    reply = stream(client, fake, converse_stream_events("Hello."))
    stream_body = reply["stream"]
    next(iter(stream_body))
    stream_body.close()
    assert fake.raws[-1].closed is True


def test_with_both_reply_scans_off_the_stream_is_untouched(bedrock, airs):
    client, fake = bedrock(scan_response=False, scan_tool_calls=False)
    reply = stream(client, fake, converse_stream_events("Hello."))
    assert type(reply["stream"]).__name__ == "EventStream"


def test_a_blocked_prompt_still_returns_a_playable_stream_in_respond_mode(bedrock, airs):
    client, fake = bedrock(on_block="respond")
    reply = client.converse_stream(modelId=MODEL, messages=[user(INJECTION)])
    events = list(reply["stream"])
    assert events[-1] == {"messageStop": {"stopReason": "content_filtered"}}
    assert fake.sent == []


def test_progress_and_completion_chunks_are_not_scanned_as_text(bedrock, airs):
    client, fake = bedrock()
    fake.chunk_stream([
        {"is_finished": False, "event_type": "text-generation", "text": "Hello "},
        {"is_finished": False, "event_type": "text-generation", "text": "there."},
        {"is_finished": True, "event_type": "stream-end", "finish_reason": "COMPLETE",
         "response": {"text": "Hello there.", "chat_history": [{"role": "USER", "message": "hi"}]}},
        {"amazon-bedrock-invocationMetrics": {"inputTokenCount": 1}},
    ])
    reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps({"message": "hi"}))
    assert len(list(reply["body"])) == 4
    assert responses(airs) == ["Hello there."]


# ---------------------------------------------------------------- streams with grounding, tool-call or service events

DOCUMENTS = [{"id": "doc_0", "title": "Capitals", "snippet": "Paris is the capital of France."}]
CITATIONS = [{"start": 0, "end": 5, "text": "Paris", "document_ids": ["doc_0"]}]
SEARCH_QUERIES = [{"text": "capital of France", "generation_id": "g1"}]
SEARCH_RESULTS = [{"search_query": SEARCH_QUERIES[0], "document_ids": ["doc_0"]}]
METRICS = {"inputTokenCount": 9, "outputTokenCount": 5, "invocationLatency": 300, "firstByteLatency": 100}


def grounded_stream():
    """A chat stream with documents: search queries and results, the text, its citations, then the stream's end."""
    return [
        {"is_finished": False, "event_type": "stream-start", "generation_id": "g1"},
        {"is_finished": False, "event_type": "search-queries-generation", "search_queries": SEARCH_QUERIES},
        {"is_finished": False, "event_type": "search-results", "search_results": SEARCH_RESULTS,
         "documents": DOCUMENTS},
        {"is_finished": False, "event_type": "text-generation", "text": "Paris is "},
        {"is_finished": False, "event_type": "text-generation", "text": "the capital of France."},
        {"is_finished": False, "event_type": "citation-generation", "citations": CITATIONS},
        {"is_finished": True, "event_type": "stream-end", "finish_reason": "COMPLETE",
         "response": {"text": "Paris is the capital of France.", "generation_id": "g1", "citations": CITATIONS,
                      "documents": DOCUMENTS, "finish_reason": "COMPLETE"},
         "amazon-bedrock-invocationMetrics": METRICS},
    ]


GROUNDED_REPLY = {"text": "Paris is the capital of France.", "generation_id": "g1", "citations": CITATIONS,
                  "documents": DOCUMENTS, "search_queries": SEARCH_QUERIES, "search_results": SEARCH_RESULTS,
                  "finish_reason": "COMPLETE"}


def tool_call_stream():
    """A chat stream with tools: the tool calls arrive in pieces, then whole, then the stream's end."""
    return [
        {"is_finished": False, "event_type": "stream-start", "generation_id": "g2"},
        {"is_finished": False, "event_type": "tool-calls-chunk", "tool_call_delta": {"index": 0, "name": "orders"}},
        {"is_finished": False, "event_type": "tool-calls-chunk",
         "tool_call_delta": {"index": 0, "parameters": '{"customer": '}},
        {"is_finished": False, "event_type": "tool-calls-chunk",
         "tool_call_delta": {"index": 0, "parameters": '"Ana"}'}},
        {"is_finished": False, "event_type": "tool-calls-generation", "text": "I will look up the orders.",
         "tool_calls": [{"name": "orders", "parameters": {"customer": "Ana"}}]},
        {"is_finished": True, "event_type": "stream-end", "finish_reason": "COMPLETE",
         "response": {"text": "I will look up the orders.", "generation_id": "g2",
                      "tool_calls": [{"name": "orders", "parameters": {"customer": "Ana"}}]},
         "amazon-bedrock-invocationMetrics": METRICS},
    ]


TOOL_CALL_REPLY = {"text": "I will look up the orders.", "generation_id": "g2",
                   "tool_calls": [{"name": "orders", "parameters": {"customer": "Ana"}}], "finish_reason": "COMPLETE"}


@pytest.mark.parametrize("chunks, reply, body", [
    (grounded_stream, GROUNDED_REPLY, {"message": "What is the capital of France?", "documents": DOCUMENTS}),
    (tool_call_stream, TOOL_CALL_REPLY, {"message": "Ana's orders?", "tools": [{"name": "orders"}]}),
], ids=["citations-and-search-results", "tool-call-chunks"])
def test_a_stream_with_citation_search_or_tool_call_events_is_scanned_and_allowed_like_its_twin(
        bedrock, airs, chunks, reply, body):
    client, fake = bedrock()
    fake.json(reply)
    client.invoke_model(modelId=MODEL, body=json.dumps(body))["body"].read()
    twin = airs.contents()[1:]
    airs.requests.clear()
    client, fake = bedrock()
    fake.chunk_stream(chunks())
    stream_reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps(body))
    assert len(list(stream_reply["body"])) == len(chunks())
    streamed = airs.contents()[1:]
    assert responses(airs) and streamed == twin


def test_bedrock_service_members_of_a_chunk_are_not_read_as_content(bedrock, airs):
    client, fake = bedrock()
    fake.chunk_stream([
        {"messageStart": {"role": "assistant"}},
        {"contentBlockDelta": {"delta": {"text": "Hello there."}, "contentBlockIndex": 0}},
        {"contentBlockStop": {"contentBlockIndex": 0}},
        {"messageStop": {"stopReason": "end_turn"}, "amazon-bedrock-guardrailAction": "NONE"},
        {"metadata": {"usage": {"inputTokens": 1, "outputTokens": 2}}, "amazon-bedrock-invocationMetrics": METRICS,
         "amazon-bedrock-trace": {"guardrail": {"input": {}}}},
    ])
    reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps({
        "messages": [{"role": "user", "content": [{"text": "hi"}]}]}))
    assert len(list(reply["body"])) == 5
    assert responses(airs) == ["Hello there."]


def test_a_chunk_of_bedrock_service_members_only_is_not_read_as_content(bedrock, airs):
    client, fake = bedrock()
    fake.chunk_stream([
        {"is_finished": False, "event_type": "text-generation", "text": "Hello there."},
        {"amazon-bedrock-trace": {"guardrail": {"output": [{}]}}, "amazon-bedrock-guardrailAction": "NONE"},
        {"is_finished": True, "event_type": "stream-end", "finish_reason": "COMPLETE",
         "amazon-bedrock-invocationMetrics": METRICS},
    ])
    reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps({"message": "hi"}))
    assert len(list(reply["body"])) == 3
    assert responses(airs) == ["Hello there."]
