"""Masked text is written back only where every masked character maps to its source block; anything else is withheld,
and the log says "masked" only when the write-back happened."""
import json
import re

import pytest

from conftest import CARD, CARD_RE, MODEL, H, fixture, log_records, user

MASKED_CARD = "X" * len(CARD)


def allow_with_masked_copy(content):
    """An allow verdict that carries a masked copy of whatever response text it was sent."""
    answer = fixture("prompt_response_allow")["answer"]
    answer["masked"] = True
    answer["response_masked_data"] = {"data": CARD_RE.sub(MASKED_CARD, content.get("response", "")),
                                      "pattern_detections": []}
    return 200, answer


def test_a_card_in_a_text_reply_is_masked_in_place(bedrock, airs, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True)
    fake.converse([{"text": "Order 7 was paid with card %s." % CARD}])
    reply = client.converse(modelId=MODEL, messages=[user("Which card paid order 7?")])
    assert reply["output"]["message"]["content"] == [{"text": "Order 7 was paid with card %s." % MASKED_CARD}]
    assert reply["stopReason"] == "end_turn"
    assert [r["action"] for r in log_records(caplog) if r["leg"] == "response"] == ["masked"]


def test_each_text_block_is_masked_where_it_stands(bedrock, airs):
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True)
    fake.converse([{"text": "Hello."}, {"text": "Your card is %s." % CARD}])
    reply = client.converse(modelId=MODEL, messages=[user("my card?")])
    assert reply["output"]["message"]["content"] == [{"text": "Hello."},
                                                     {"text": "Your card is %s." % MASKED_CARD}]


def test_a_masked_reply_keeps_its_tool_call_and_stop_reason(bedrock, airs):
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True)
    fake.converse([{"text": "Card %s is on file." % CARD},
                   {"toolUse": {"toolUseId": "t1", "name": "lookup", "input": {"order": 7}}}], stop="tool_use")
    reply = client.converse(modelId=MODEL, messages=[user("check order 7")])
    content = reply["output"]["message"]["content"]
    assert content[0] == {"text": "Card %s is on file." % MASKED_CARD}
    assert content[1]["toolUse"]["input"] == {"order": 7}
    assert reply["stopReason"] == "tool_use"


def test_a_card_in_tool_arguments_withholds_the_reply(bedrock, airs, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True)
    fake.converse([{"text": "Saving your note now."},
                   {"toolUse": {"toolUseId": "t1", "name": "save_note", "input": {"note": "my card is " + CARD}}}],
                  stop="tool_use")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("save a note")])
    assert blocked.value.leg == "response" and blocked.value.verdict["category"] == "mask_unappliable"
    actions = [r["action"] for r in log_records(caplog)]
    assert "masked" not in actions and "mask-unappliable" in actions


def test_tool_text_is_never_written_into_a_text_block(bedrock, airs, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    tool_allow = fixture("tools_list_allow")["answer"]
    tool_allow["tool_detected"]["metadata"]["method"] = "tools/call"
    airs.queue.extend([(200, fixture("prompt_allow")["answer"]), allow_with_masked_copy, (200, tool_allow)])
    client, fake = bedrock(apply_masked_data=True, on_block="respond")
    fake.converse([{"text": "Saving your note now."},
                   {"toolUse": {"toolUseId": "t1", "name": "save_note", "input": {"note": "my card is " + CARD}}}],
                  stop="tool_use")
    reply = client.converse(modelId=MODEL, messages=[user("save a note")])
    content = reply["output"]["message"]["content"]
    assert all("save_note" not in (b.get("text") or "") for b in content)
    assert reply["ResponseMetadata"]["PrismaAirs"]["category"] == "mask_unappliable"
    assert "masked" not in [r["action"] for r in log_records(caplog)]


def test_a_messages_api_reply_is_masked_in_its_own_dialect(bedrock, airs):
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True)
    fake.json({"id": "m1", "type": "message", "role": "assistant", "stop_reason": "end_turn",
               "content": [{"type": "text", "text": "Card on file: %s" % CARD}]})
    reply = client.invoke_model(modelId=MODEL, body=json.dumps({"max_tokens": 9, "messages": [
        {"role": "user", "content": "which card?"}]}))
    body = json.loads(reply["body"].read())
    assert body == {"id": "m1", "type": "message", "role": "assistant", "stop_reason": "end_turn",
                    "content": [{"type": "text", "text": "Card on file: %s" % MASKED_CARD}]}


def test_a_chat_completions_reply_is_masked_in_its_own_dialect(bedrock, airs):
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True)
    fake.json({"choices": [{"index": 0, "finish_reason": "stop",
                            "message": {"role": "assistant", "content": "Use %s for the order." % CARD}}]})
    reply = client.invoke_model(modelId=MODEL, body=json.dumps({"messages": [{"role": "user", "content": "q"}]}))
    body = json.loads(reply["body"].read())
    assert body["choices"][0]["message"]["content"] == "Use %s for the order." % MASKED_CARD


def test_without_apply_masked_data_a_masked_verdict_blocks(bedrock, airs):
    airs.mode = "mask"
    client, fake = bedrock()
    fake.converse([{"text": "Card %s." % CARD}])
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("my card?")])
    assert blocked.value.leg == "response"


def test_dlp_with_another_detection_follows_the_verdict(bedrock, airs):
    def dlp_and_toxic(content):
        status, answer = allow_with_masked_copy(content)
        answer["action"] = "block"
        answer["response_detected"].update({"dlp": True, "toxic_content": True})
        return status, answer
    airs.queue.extend([(200, fixture("prompt_allow")["answer"]), dlp_and_toxic])
    client, fake = bedrock(apply_masked_data=True)
    fake.converse([{"text": "Card %s." % CARD}])
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("my card?")])
    assert blocked.value.verdict["category"] == "benign"           # the verdict's own block, not a masking outcome


def test_a_reply_scanned_in_several_chunks_is_not_masked(bedrock, airs):
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True, chunk_chars=1000)
    fake.converse([{"text": ("filler text. " * 100) + "Card %s." % CARD + (" more filler." * 100)}])
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("my card?")])
    assert blocked.value.verdict["category"] == "malicious"


def test_the_prompt_is_never_masked(bedrock, airs):
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True)
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("Charge my card %s for the order." % CARD)])
    assert blocked.value.leg == "prompt"
    assert fake.sent == []


# ---------------------------------------------------------------- another copy of the text in the reply

# Masking applies only when every copy of the masked text can be rewritten. A reply member that repeats the reply's
# text (token by token with each token's probability, as an audio transcript, as cited spans, as the conversation
# repeated, as what a guardrail matched) cannot be: the reply is withheld instead, whether or not that member holds
# the sensitive text, because its tokens cannot be rewritten safely.

REPLY = "Use %s for order 7." % CARD
MASKED_REPLY = "Use %s for order 7." % MASKED_CARD
NO_CARD = "order 7."                      # a part of the reply that holds no card
ASK = "Which card paid order 7?"
ABSENT = object()


def _tokens(text):
    """A text cut into tokens the way models write them: each word with the space before it."""
    return re.findall(r"\s*\S+", text)


def _token_entry(token):
    data = list(token.encode("utf-8"))
    return {"token": token, "logprob": -0.1, "bytes": data,
            "top_logprobs": [{"token": token, "logprob": -0.1, "bytes": data}]}


def _with(obj, member, value):
    """obj with member set to value, or without it when value is ABSENT."""
    if value is not ABSENT:
        obj[member] = value
    return obj


def _converse_reply(member, value):
    return _with({"output": {"message": {"role": "assistant", "content": [{"text": REPLY}]}},
                  "stopReason": "end_turn", "usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2},
                  "metrics": {"latencyMs": 1}}, member, value)


def _regex_match(text):
    """What a guardrail's sensitive-information filter reports when a listed pattern matched text."""
    return {"sensitiveInformationPolicy": {"regexes": [{"name": "listed-pattern", "match": text, "action": "NONE"}]}}


class _Case:
    """A reply that can carry a copy member: its operation, the reply around a copy (or ABSENT), the copy of a text,
    the text the copy repeats when it holds the card, where the reply text is read back, the member's name, and for a
    member that is also read as reply text (an audio transcript, additionalModelResponseFields) what it adds to the
    reply's scan."""

    def __init__(self, operation, reply, copy, copied, text, member, read=None):
        self.operation, self.reply, self.copy, self.copied = operation, reply, copy, copied
        self.text, self.member, self.read = text, member, read


COPY_CASES = {
    "chat-completions-logprobs": _Case(
        "InvokeModel",
        lambda c: {"id": "c1", "object": "chat.completion", "choices": [_with(
            {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": REPLY}},
            "logprobs", c)]},
        lambda t: {"content": [_token_entry(tok) for tok in _tokens(t)], "refusal": None},
        REPLY, lambda body: body["choices"][0]["message"]["content"], "choices[].logprobs"),
    "chat-completions-audio-transcript": _Case(
        "InvokeModel",
        lambda c: {"choices": [{"index": 0, "finish_reason": "stop",
                                "message": _with({"role": "assistant", "content": REPLY}, "audio", c)}]},
        lambda t: {"id": "audio_1", "expires_at": 1797637580, "transcript": t},
        REPLY, lambda body: body["choices"][0]["message"]["content"], "choices[].message.audio", read=lambda t: t),
    "completion-logprobs": _Case(
        "InvokeModel",
        lambda c: {"choices": [_with({"index": 0, "text": REPLY, "finish_reason": "stop"}, "logprobs", c)]},
        lambda t: {"tokens": _tokens(t), "token_logprobs": [-0.1] * len(_tokens(t)),
                   "top_logprobs": [{tok: -0.1} for tok in _tokens(t)],
                   "text_offset": [m.start() for m in re.finditer(r"\s*\S+", t)]},
        REPLY, lambda body: body["choices"][0]["text"], "choices[].logprobs"),
    "generations-token-likelihoods": _Case(
        "InvokeModel",
        lambda c: {"id": "g1", "generations": [_with({"id": "g1-0", "text": REPLY, "finish_reason": "COMPLETE"},
                                                     "token_likelihoods", c)]},
        lambda t: [{"token": tok, "likelihood": -0.1} for tok in _tokens(t)],
        REPLY, lambda body: body["generations"][0]["text"], "generations[].token_likelihoods"),
    "completions-tokens": _Case(
        "InvokeModel",
        lambda c: {"id": 1, "completions": [{"data": _with({"text": REPLY}, "tokens", c),
                                             "finishReason": {"reason": "endoftext"}}]},
        lambda t: [{"generatedToken": {"token": tok, "logprob": -0.1, "raw_logprob": -0.1}, "topTokens": None,
                    "textRange": {"start": m.start(), "end": m.end()}}
                   for tok, m in zip(_tokens(t), re.finditer(r"\s*\S+", t))],
        REPLY, lambda body: body["completions"][0]["data"]["text"], "completions[].data.tokens"),
    "text-citations": _Case(
        "InvokeModel",
        lambda c: _with({"response_id": "r1", "text": REPLY, "generation_id": "g1", "finish_reason": "COMPLETE"},
                        "citations", c),
        lambda t: [{"start": REPLY.index(t), "end": REPLY.index(t) + len(t), "text": t, "document_ids": ["doc_0"]}],
        CARD, lambda body: body["text"], "citations"),
    "text-chat-history": _Case(
        "InvokeModel",
        lambda c: _with({"response_id": "r1", "text": REPLY, "generation_id": "g1", "finish_reason": "COMPLETE"},
                        "chat_history", c),
        lambda t: [{"role": "USER", "message": ASK}, {"role": "CHATBOT", "message": t}],
        REPLY, lambda body: body["text"], "chat_history"),
    "invoke-guardrail-trace": _Case(
        "InvokeModel",
        lambda c: _with({"id": "m1", "type": "message", "role": "assistant", "stop_reason": "end_turn",
                         "content": [{"type": "text", "text": REPLY}], "amazon-bedrock-guardrailAction": "NONE"},
                        "amazon-bedrock-trace", c),
        lambda t: {"guardrail": {"outputs": [{"example-guardrail": _regex_match(t)}]}},
        CARD, lambda body: body["content"][0]["text"], "amazon-bedrock-trace.guardrail"),
    "converse-guardrail-trace": _Case(
        "Converse",
        lambda c: _converse_reply("trace", c),
        lambda t: {"guardrail": {"outputAssessments": {"example-guardrail": [_regex_match(t)]}}},
        CARD, lambda out: out["output"]["message"]["content"][0]["text"], "trace.guardrail"),
    "converse-model-response-fields": _Case(
        "Converse",
        lambda c: _converse_reply("additionalModelResponseFields", c),
        lambda t: {"logprobs": {"content": [{"token": tok, "logprob": -0.1} for tok in _tokens(t)]}},
        REPLY, lambda out: out["output"]["message"]["content"][0]["text"], "additionalModelResponseFields",
        read=lambda t: "\n".join(_tokens(t))),
}


def _masking_call(bedrock, airs, case, copy):
    """The case's reply, around the given copy, served to a client with masking on; the reply as the caller gets it
    (an InvokeModel body parsed)."""
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True)
    fake.json(case.reply(copy))
    if case.operation == "Converse":
        return client.converse(modelId=MODEL, messages=[user(ASK)])
    reply = client.invoke_model(modelId=MODEL, body=json.dumps({"messages": [{"role": "user", "content": ASK}]}))
    return json.loads(reply["body"].read())


@pytest.mark.parametrize("name", list(COPY_CASES))
def test_a_reply_with_another_copy_of_its_text_is_blocked_not_masked(bedrock, airs, caplog, name):
    caplog.set_level("INFO", logger="prisma_airs")
    case = COPY_CASES[name]
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        _masking_call(bedrock, airs, case, case.copy(case.copied))
    assert blocked.value.leg == "response" and blocked.value.verdict["category"] == "mask_unappliable"
    scanned = REPLY + ("\n" + case.read(case.copied) if case.read else "")
    assert airs.contents()[-1]["response"] == scanned          # the reply text was scanned, and a copy came back
    records = [r for r in log_records(caplog) if r["leg"] == "response"]
    assert [r["action"] for r in records] == ["mask-unappliable"]
    assert case.member in records[0]["note"]


@pytest.mark.parametrize("name", list(COPY_CASES))
def test_the_same_reply_without_the_copy_member_is_masked_as_before(bedrock, airs, caplog, name):
    caplog.set_level("INFO", logger="prisma_airs")
    case = COPY_CASES[name]
    assert case.text(_masking_call(bedrock, airs, case, ABSENT)) == MASKED_REPLY
    assert [r["action"] for r in log_records(caplog) if r["leg"] == "response"] == ["masked"]


@pytest.mark.parametrize("name", list(COPY_CASES))
def test_a_copy_member_without_the_sensitive_text_blocks_masking_too(bedrock, airs, name):
    case = COPY_CASES[name]
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        _masking_call(bedrock, airs, case, case.copy(NO_CARD))
    assert blocked.value.leg == "response" and blocked.value.verdict["category"] == "mask_unappliable"


@pytest.mark.parametrize("name, value", [("chat-completions-logprobs", None), ("text-citations", []),
                                         ("converse-model-response-fields", {})])
def test_a_copy_member_that_is_null_or_empty_holds_nothing_and_the_reply_is_masked(bedrock, airs, name, value):
    case = COPY_CASES[name]
    assert case.text(_masking_call(bedrock, airs, case, value)) == MASKED_REPLY


def test_a_clean_reply_with_logprobs_passes_unchanged_with_masking_on(bedrock, airs):
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True)
    text = "Order 7 was paid on Monday."
    body = {"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text},
                         "logprobs": {"content": [_token_entry(tok) for tok in _tokens(text)], "refusal": None}}]}
    fake.json(body)
    reply = client.invoke_model(modelId=MODEL, body=json.dumps({"messages": [{"role": "user", "content": ASK}]}))
    assert json.loads(reply["body"].read()) == body
