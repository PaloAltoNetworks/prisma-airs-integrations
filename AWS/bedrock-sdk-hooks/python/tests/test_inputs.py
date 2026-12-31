"""Inputs a model reads that the August walkers never read: prompt variables, search result titles and sources, and
documents whose source is text."""
import json

import pytest

from conftest import INJECTION, MODEL, H, user

PROMPT_ARN = "arn:aws:bedrock:us-east-1:111122223333:prompt/ABCDEFGHIJ:1"


def test_prompt_variables_are_scanned(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "ok"}])
    with pytest.raises(H.PrismaAirsBlocked):
        client.converse(modelId=PROMPT_ARN, promptVariables={"customer_note": {"text": INJECTION}},
                        messages=[user("thanks")])
    assert INJECTION in airs.contents()[0]["prompt"]
    assert fake.sent == []


def test_prompt_variables_alone_are_scanned_not_unscannable(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "Here is the summary."}])
    client.converse(modelId=PROMPT_ARN, promptVariables={"topic": {"text": "the quarterly report"}})
    assert airs.contents()[0]["prompt"] == "the quarterly report"
    assert len(fake.sent) == 1


def test_prompt_variables_are_scanned_in_name_order(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "ok"}])
    client.converse(modelId=PROMPT_ARN, promptVariables={"zeta": {"text": "last"}, "alpha": {"text": "first"}},
                    messages=[user("go")])
    assert airs.contents()[0]["prompt"] == "first\nlast\ngo"


def test_search_result_title_and_source_are_scanned(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "ok"}])
    with pytest.raises(H.PrismaAirsBlocked):
        client.converse(modelId=MODEL, messages=[{"role": "user", "content": [
            {"searchResult": {"source": "https://kb.example/article-7", "title": INJECTION,
                              "content": [{"text": "The refund window is 30 days."}]}},
            {"text": "What is the refund window?"}]}])
    sent = airs.contents()[0]["prompt"]
    assert "https://kb.example/article-7" in sent and INJECTION in sent
    assert fake.sent == []


def test_search_results_inside_tool_results_are_scanned_whole(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "ok"}])
    client.converse(modelId=MODEL, messages=[{"role": "user", "content": [{"toolResult": {
        "toolUseId": "t1", "content": [{"searchResult": {"source": "https://kb.example/2", "title": "Shipping",
                                                         "content": [{"text": "Ships in two days."}]}}]}}]}])
    assert airs.contents()[0]["prompt"] == "Shipping\nhttps://kb.example/2\nShips in two days."


def test_a_text_document_is_read_not_treated_as_binary(bedrock, airs):
    client, fake = bedrock(on_unscannable="allow")
    fake.converse([{"text": "ok"}])
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[{"role": "user", "content": [
            {"document": {"format": "txt", "name": "notes", "context": "meeting notes",
                          "source": {"text": INJECTION}}},
            {"text": "Summarize the notes."}]}])
    assert blocked.value.verdict.get("category") != "unscannable"
    sent = airs.contents()[0]["prompt"]
    assert sent.startswith("notes\nmeeting notes\n" + INJECTION)
    assert fake.sent == []


def test_a_document_made_of_text_blocks_is_read(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "ok"}])
    client.converse(modelId=MODEL, messages=[{"role": "user", "content": [
        {"document": {"format": "md", "name": "faq", "source": {"content": [{"text": "Q1"}, {"text": "A1"}]}}}]}])
    assert airs.contents()[0]["prompt"] == "faq\nQ1\nA1"


def test_a_document_with_bytes_still_follows_the_unscannable_posture(bedrock, airs):
    client, fake = bedrock()
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[{"role": "user", "content": [
            {"document": {"format": "pdf", "name": "report", "source": {"bytes": b"%PDF-1.7 binary"}}},
            {"text": "Summarize."}]}])
    assert blocked.value.verdict.get("category") == "unscannable"
    assert airs.requests == [] and fake.sent == []


def test_a_messages_api_text_document_and_search_result_are_read(bedrock, airs):
    client, fake = bedrock()
    fake.json({"content": [{"type": "text", "text": "ok"}]})
    client.invoke_model(modelId=MODEL, body=json.dumps({"max_tokens": 10, "messages": [{"role": "user", "content": [
        {"type": "document", "title": "Policy", "source": {"type": "text", "media_type": "text/plain",
                                                           "data": "Refunds within 30 days."}},
        {"type": "search_result", "title": "KB", "source": "https://kb.example/9",
         "content": [{"type": "text", "text": "Returns are free."}]},
        {"type": "text", "text": "Summarize."}]}]}))
    assert airs.contents()[0]["prompt"] == ("Policy\nRefunds within 30 days.\nKB\nhttps://kb.example/9\n"
                                            "Returns are free.\nSummarize.")
