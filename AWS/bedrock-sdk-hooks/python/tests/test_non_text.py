"""Content that is not text is never sent as text: images and binary follow the unscannable posture, embeddings and
rerank scores are skipped and logged, and a leg too large to scan is blocked before anything is sent."""
import base64
import json

import pytest

from conftest import INJECTION, MODEL, H, log_records, user

PICTURE = base64.b64encode(bytes(range(256)) * 8).decode("ascii")       # 2,732 base64 characters


def test_an_image_in_an_unknown_body_follows_the_unscannable_posture_without_a_scan(bedrock, airs):
    client, fake = bedrock()
    fake.json({"generated_text": "x"})
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.invoke_model(modelId=MODEL, body=json.dumps({"instances": [{"image": PICTURE,
                                                                            "caption": "a cat"}]}))
    assert blocked.value.verdict["category"] == "unscannable"
    assert airs.requests == [] and fake.sent == []


def test_under_allow_the_binary_run_is_cut_and_the_text_around_it_is_scanned(bedrock, airs):
    client, fake = bedrock(on_unscannable="allow")
    fake.json({"generated_text": "x"})
    with pytest.raises(H.PrismaAirsBlocked):
        client.invoke_model(modelId=MODEL, body=json.dumps({"instances": [{"image": PICTURE,
                                                                            "caption": INJECTION}]}))
    sent = airs.contents()[0]["prompt"]
    assert "[binary]" in sent and PICTURE[:200] not in sent and INJECTION in sent
    assert fake.sent == []


def test_a_binary_run_inside_a_user_text_hands_the_leg_to_the_posture(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "ok"}])
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("Describe this: " + PICTURE)])
    assert blocked.value.verdict["category"] == "unscannable"
    assert airs.requests == []


def test_an_image_generation_reply_follows_the_unscannable_posture(bedrock, airs):
    client, fake = bedrock()
    fake.json({"images": [PICTURE], "error": None})
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.invoke_model(modelId=MODEL, body=json.dumps({
            "taskType": "TEXT_IMAGE", "textToImageParams": {"text": "a lighthouse"}}))
    assert blocked.value.leg == "response" and blocked.value.verdict["category"] == "unscannable"
    assert len(airs.requests) == 1                    # the prompt only: the picture is never sent as text


def test_an_image_generation_reply_passes_under_allow_and_is_never_sent(bedrock, airs):
    client, fake = bedrock(on_unscannable="allow")
    fake.json({"images": [PICTURE], "error": None})
    reply = client.invoke_model(modelId=MODEL, body=json.dumps({
        "taskType": "TEXT_IMAGE", "textToImageParams": {"text": "a lighthouse"}}))
    assert json.loads(reply["body"].read())["images"] == [PICTURE]
    assert len(airs.requests) == 1


def test_an_embedding_reply_is_skipped_and_logged(bedrock, airs, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    client, fake = bedrock()
    fake.json({"embedding": [0.0123] * 1024, "inputTextTokenCount": 3})
    reply = client.invoke_model(modelId=MODEL, body=json.dumps({"inputText": "a sentence to embed"}))
    assert len(json.loads(reply["body"].read())["embedding"]) == 1024
    assert [c.get("prompt") for c in airs.contents()] == ["a sentence to embed"]
    assert any(r["leg"] == "response" and r["action"] == "skipped-embedding" for r in log_records(caplog))


def test_a_rerank_reply_is_skipped_and_logged(bedrock, airs, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    client, fake = bedrock()
    fake.json({"results": [{"index": 1, "relevance_score": 0.91}, {"index": 0, "relevance_score": 0.12}]})
    client.invoke_model(modelId=MODEL, body=json.dumps({"query": "refunds", "documents": ["a", "b"]}))
    assert len(airs.requests) == 1
    assert any(r["leg"] == "response" and r["action"] == "skipped-rerank" for r in log_records(caplog))


def test_an_image_in_a_converse_reply_follows_the_unscannable_posture(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "Here is the chart."},
                   {"image": {"format": "png", "source": {"bytes": base64.b64encode(b"\x89PNG data").decode()}}}])
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("draw a chart")])
    assert blocked.value.leg == "response" and blocked.value.verdict["category"] == "unscannable"


def test_a_leg_too_large_to_scan_is_blocked_before_anything_is_sent(bedrock, airs):
    client, fake = bedrock(on_unscannable="allow", on_error="allow")
    fake.converse([{"text": "ok"}])
    words = "order 1234 shipped to the warehouse on time. "
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user(words * 10000)])       # about 450,000 characters
    assert blocked.value.verdict["category"] == "too_large"
    assert airs.requests == [] and fake.sent == []


def test_a_long_leg_under_the_cap_is_sent_in_chunks_of_at_most_the_limit(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "ok"}])
    words = "order 1234 shipped to the warehouse on time. "
    client.converse(modelId=MODEL, messages=[user(words * 2600)])            # about 117,000 characters
    sizes = [len(c["prompt"]) for c in airs.contents() if "response" not in c]
    assert len(sizes) == 6 and max(sizes) <= 20000


def test_one_character_over_the_default_chunk_size_goes_as_two_scans_that_overlap(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "ok"}])
    text = ("order 1234 shipped to the warehouse on time. " * 500)[:20001]
    client.converse(modelId=MODEL, messages=[user(text)])
    sent = [c["prompt"] for c in airs.contents() if "response" not in c]
    assert len(sent) == 2 and len(sent[0]) == 20000
    assert sent == [text[:20000], text[20000 - 256:]]


def test_a_leg_of_twenty_one_windows_is_sent_and_one_of_twenty_two_is_blocked_unsent(bedrock, airs):
    words = "order 1234 shipped to the warehouse on time. " * 400
    twenty_one = 1000 + 20 * (1000 - 256)                                   # 21 windows of 1,000 characters
    client, fake = bedrock(chunk_chars=1000)
    fake.converse([{"text": "ok"}])
    client.converse(modelId=MODEL, messages=[user(words[:twenty_one])])
    assert len([c for c in airs.contents() if "response" not in c]) == 21
    airs.requests.clear()
    client, fake = bedrock(chunk_chars=1000, on_unscannable="allow")
    fake.converse([{"text": "ok"}])
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user(words[:twenty_one + 1])])
    assert blocked.value.verdict["category"] == "too_large"
    assert airs.requests == [] and fake.sent == []
