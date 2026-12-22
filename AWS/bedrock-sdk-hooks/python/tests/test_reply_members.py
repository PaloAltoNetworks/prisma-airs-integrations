"""Reply members that hold model-written text are read as reply text, in the reply's own scan: an audio transcript
(Chat Completions style, whole and streamed, its pieces joined in order), the additionalModelResponseFields of a
Converse reply (whole and streamed) and the search queries of a text reply (whole and streamed), these two read as
the strings they hold. Audio data follows the unscannable posture, as other binary content does. Members that only
repeat text the reply already holds (token lists, cited spans, a returned conversation, guardrail traces) are not read
again; with masking on they withhold the reply (test_masking.py)."""
import json

import pytest

from conftest import CARD, MODEL, H, log_records, user

SENTENCE = "Use %s for order 7." % CARD
CLEAN = "Order 7 was paid on Monday."
ASK = "Which card paid order 7?"
WAV = "UklGRiQAAABXQVZFZm10IBAAAAABAAEAwF0AAIC7AAACABAAZGF0YQAAAAA="     # a whole (empty) WAV file, 24 kHz mono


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


# ---------------------------------------------------------------- an audio transcript

def audio_reply(transcript, data=None):
    """A Chat Completions reply with audio output: no content, the audio's transcript (and its data, when given)."""
    audio = {"id": "audio_1", "expires_at": 1797637580, "transcript": transcript}
    if data is not None:
        audio["data"] = data
    return {"id": "c1", "object": "chat.completion", "choices": [
        {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": None, "audio": audio}}]}


def audio_chunks(transcript, data=None):
    """The chunks of the same reply streamed: the transcript in two pieces, then the data, then the end."""
    half = len(transcript) // 2
    chunks = [
        {"choices": [{"index": 0, "delta": {"role": "assistant", "content": None,
                                            "audio": {"id": "audio_1", "transcript": transcript[:half]}}}]},
        {"choices": [{"index": 0, "delta": {"audio": {"transcript": transcript[half:]}}}]}]
    if data is not None:
        chunks.append({"choices": [{"index": 0, "delta": {"audio": {"data": data}}}]})
    chunks.append({"choices": [{"index": 0, "delta": {"audio": {"expires_at": 1797637580}}, "finish_reason": "stop"}],
                   "amazon-bedrock-invocationMetrics": {"inputTokenCount": 9}})
    return chunks


def invoke(client, body=None):
    reply = client.invoke_model(modelId=MODEL, body=json.dumps(body or {"messages": [{"role": "user", "content": ASK}]}))
    return json.loads(reply["body"].read())


def invoke_stream(client, fake, chunks, body=None):
    fake.chunk_stream(chunks)
    reply = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps(
        body or {"messages": [{"role": "user", "content": ASK}]}))
    return read_to_the_end(reply["body"])


@pytest.mark.parametrize("posture", ["block", "allow"])
def test_a_card_only_in_an_audio_transcript_is_read_and_blocked(bedrock, airs, posture):
    client, fake = bedrock(on_unscannable=posture)
    fake.json(audio_reply(SENTENCE))
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        invoke(client)
    assert blocked.value.leg == "response" and blocked.value.verdict["category"] == "malicious"
    assert responses(airs) == [SENTENCE]


@pytest.mark.parametrize("posture", ["block", "allow"])
def test_a_card_only_in_a_streamed_audio_transcript_is_read_and_blocked(bedrock, airs, posture):
    client, fake = bedrock(on_unscannable=posture)
    events, blocked = invoke_stream(client, fake, audio_chunks(SENTENCE))
    assert responses(airs) == [SENTENCE]              # the pieces joined in order: the card split across chunks
    assert blocked is not None and blocked.leg == "response" and blocked.verdict["category"] == "malicious"
    assert len(events) == 2


@pytest.mark.parametrize("streamed", [False, True], ids=["whole", "streamed"])
def test_with_masking_on_a_card_only_in_an_audio_transcript_is_withheld_not_masked(bedrock, airs, caplog, streamed):
    """The transcript is a copy of the spoken reply that masking cannot rewrite (the audio says the same), so the copy
    rule applies: the reply is withheld as mask_unappliable."""
    caplog.set_level("INFO", logger="prisma_airs")
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True)
    if streamed:
        events, blocked = invoke_stream(client, fake, audio_chunks(SENTENCE))
        assert blocked is not None
        verdict = blocked.verdict
    else:
        fake.json(audio_reply(SENTENCE))
        with pytest.raises(H.PrismaAirsBlocked) as raised:
            invoke(client)
        verdict = raised.value.verdict
        records = [r for r in log_records(caplog) if r["leg"] == "response"]
        assert [r["action"] for r in records] == ["mask-unappliable"]
        assert "choices[].message.audio" in records[0]["note"]
    assert verdict["category"] == "mask_unappliable"
    assert responses(airs) == [SENTENCE]
    assert "masked" not in [r["action"] for r in log_records(caplog)]


@pytest.mark.parametrize("streamed", [False, True], ids=["whole", "streamed"])
def test_audio_data_follows_the_unscannable_posture_and_the_transcript_is_still_read(bedrock, airs, streamed):
    def call(client, fake):
        if streamed:
            events, blocked = invoke_stream(client, fake, audio_chunks(CLEAN, WAV))
            if blocked is not None:
                raise blocked
            return events
        fake.json(audio_reply(CLEAN, WAV))
        return invoke(client)

    client, fake = bedrock()
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        call(client, fake)
    assert blocked.value.verdict["category"] == "unscannable"
    assert responses(airs) == []                       # under block, nothing of an unreadable reply is sent
    client, fake = bedrock(on_unscannable="allow")
    delivered = call(client, fake)
    assert responses(airs) == [CLEAN]
    if streamed:
        assert len(delivered) == 4                     # every chunk, the audio data's included
    else:
        assert delivered == audio_reply(CLEAN, WAV)


# ---------------------------------------------------------------- additionalModelResponseFields and search queries

FIELDS = {"stop_sequence": None, "notes": [{"rank": 1, "text": SENTENCE, "final": True}]}
QUERIES = [{"text": "which card paid for order 7: " + CARD, "generation_id": "g1"}]


def converse_reply(text, fields):
    return {"output": {"message": {"role": "assistant", "content": [{"text": text}]}}, "stopReason": "end_turn",
            "usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2}, "metrics": {"latencyMs": 1},
            "additionalModelResponseFields": fields}


def converse_events(text, fields):
    return [("messageStart", {"role": "assistant"}),
            ("contentBlockDelta", {"delta": {"text": text}, "contentBlockIndex": 0}),
            ("contentBlockStop", {"contentBlockIndex": 0}),
            ("messageStop", {"stopReason": "end_turn", "additionalModelResponseFields": fields}),
            ("metadata", {"usage": {"inputTokens": 1, "outputTokens": 2, "totalTokens": 3},
                          "metrics": {"latencyMs": 5}})]


def text_reply(text, queries):
    return {"response_id": "r1", "text": text, "generation_id": "g1", "finish_reason": "COMPLETE",
            "search_queries": queries}


def text_chunks(text, queries):
    return [{"is_finished": False, "event_type": "stream-start", "generation_id": "g1"},
            {"is_finished": False, "event_type": "search-queries-generation", "search_queries": queries},
            {"is_finished": False, "event_type": "text-generation", "text": text},
            {"is_finished": True, "event_type": "stream-end", "finish_reason": "COMPLETE",
             "response": text_reply(text, queries), "amazon-bedrock-invocationMetrics": {"inputTokenCount": 9}}]


TEXT_ASK = {"message": ASK, "documents": [{"title": "Orders", "snippet": "Order 7 was paid on Monday."}]}


def test_a_card_only_in_the_additional_model_response_fields_is_read_and_blocked(bedrock, airs):
    client, fake = bedrock()
    fake.json(converse_reply("Order 7 is paid.", FIELDS))
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user(ASK)])
    assert blocked.value.leg == "response" and blocked.value.verdict["category"] == "malicious"
    assert responses(airs) == ["Order 7 is paid.\n" + SENTENCE]


def test_a_card_only_in_the_additional_model_response_fields_of_a_streamed_reply_is_read_and_blocked(bedrock, airs):
    client, fake = bedrock()
    fake.converse_stream(converse_events("Order 7 is paid.", FIELDS))
    events, blocked = read_to_the_end(client.converse_stream(modelId=MODEL, messages=[user(ASK)])["stream"])
    assert responses(airs) == ["Order 7 is paid.\n" + SENTENCE]
    assert blocked is not None and blocked.leg == "response" and blocked.verdict["category"] == "malicious"


def test_a_card_only_in_the_search_queries_of_a_text_reply_is_read_and_blocked(bedrock, airs):
    client, fake = bedrock()
    fake.json(text_reply("Let me look that up.", QUERIES))
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        invoke(client, TEXT_ASK)
    assert blocked.value.leg == "response" and blocked.value.verdict["category"] == "malicious"
    assert responses(airs) == ["Let me look that up.\ng1\n" + QUERIES[0]["text"]]


def test_a_card_only_in_the_search_queries_of_a_streamed_text_reply_is_read_and_blocked(bedrock, airs):
    client, fake = bedrock()
    events, blocked = invoke_stream(client, fake, text_chunks("Let me look that up.", QUERIES), TEXT_ASK)
    assert responses(airs) == ["Let me look that up.\ng1\n" + QUERIES[0]["text"]]
    assert blocked is not None and blocked.leg == "response" and blocked.verdict["category"] == "malicious"


# Clean replies with these members pass unchanged, and what each member adds to the scan is exactly the strings it
# holds: an object's members in name order, a list's items in order; names, numbers, true, false and null add nothing.
CLEAN_FIELDS = {"stop_sequence": "END", "scores": [0.5, 1], "notes": {"b": "second note", "a": ["first note", None]},
                "final": True}
CLEAN_QUERIES = [{"text": "order 7 payment date", "generation_id": "g1"}, "order 7 receipt"]


def test_a_clean_reply_with_an_audio_transcript_passes_unchanged_and_the_transcript_is_scanned(bedrock, airs):
    client, fake = bedrock()
    fake.json(audio_reply(CLEAN))
    assert invoke(client) == audio_reply(CLEAN)
    assert responses(airs) == [CLEAN]


def test_a_clean_converse_reply_with_additional_model_response_fields_passes_unchanged(bedrock, airs):
    client, fake = bedrock()
    served = converse_reply("Order 7 is paid.", CLEAN_FIELDS)
    fake.json(served)
    reply = client.converse(modelId=MODEL, messages=[user(ASK)])
    assert reply["output"] == served["output"]
    assert reply["additionalModelResponseFields"] == CLEAN_FIELDS
    assert responses(airs) == ["Order 7 is paid.\nfirst note\nsecond note\nEND"]


def test_a_clean_text_reply_with_search_queries_passes_unchanged(bedrock, airs):
    client, fake = bedrock()
    fake.json(text_reply("Order 7 was paid on Monday.", CLEAN_QUERIES))
    assert invoke(client, TEXT_ASK) == text_reply("Order 7 was paid on Monday.", CLEAN_QUERIES)
    assert responses(airs) == ["Order 7 was paid on Monday.\ng1\norder 7 payment date\norder 7 receipt"]


def test_clean_streamed_replies_with_these_members_complete_and_are_scanned_like_the_same_replies(bedrock, airs):
    client, fake = bedrock()
    events, blocked = invoke_stream(client, fake, audio_chunks(CLEAN))
    assert blocked is None and len(events) == 3
    fake.converse_stream(converse_events("Order 7 is paid.", CLEAN_FIELDS))
    events, blocked = read_to_the_end(client.converse_stream(modelId=MODEL, messages=[user(ASK)])["stream"])
    assert blocked is None and len(events) == 5
    events, blocked = invoke_stream(client, fake, text_chunks("Order 7 was paid on Monday.", CLEAN_QUERIES), TEXT_ASK)
    assert blocked is None and len(events) == 4
    assert responses(airs) == [CLEAN, "Order 7 is paid.\nfirst note\nsecond note\nEND",
                               "Order 7 was paid on Monday.\ng1\norder 7 payment date\norder 7 receipt"]
