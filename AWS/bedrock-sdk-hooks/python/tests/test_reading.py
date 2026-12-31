"""Text reaches Prisma AIRS as a model reads it: JSON escapes are read before a scan, and the scan request itself
writes non-ASCII characters as they are."""
import json

import pytest

from conftest import CARD, INJECTION, MODEL, H, user


def test_tool_result_json_is_read_before_the_scan(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "noted"}])
    client.converse(modelId=MODEL, messages=[
        user("What does the ticket say?"),
        {"role": "assistant", "content": [{"toolUse": {"toolUseId": "t1", "name": "lookup", "input": {"id": 7}}}]},
        {"role": "user", "content": [{"toolResult": {"toolUseId": "t1", "content": [
            {"json": {"note": "Printer broken.\nSee the manual.", "fr": "Imprimante en panne, réessayez"}}]}}]},
    ])
    sent = airs.contents()[0]["prompt"]
    assert "réessayez" in sent and "\\u00e9" not in sent
    assert "Printer broken.\\n See the manual." in sent      # the next word stands free of the escape
    assert "\\nSee" not in sent


def test_tool_result_text_that_holds_json_is_read_in_place(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "ok"}])
    client.converse(modelId=MODEL, messages=[{"role": "user", "content": [{"toolResult": {
        "toolUseId": "t1", "content": [{"text": '{"k":"v\\nnext line"}'}]}}]}])
    sent = airs.contents()[0]["prompt"]
    assert sent.startswith('{"k":"v\\n next line"}')


def test_tool_arguments_the_model_writes_are_read_before_the_scan(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "Saving."},
                   {"toolUse": {"toolUseId": "t1", "name": "save_note",
                                "input": {"note": "Here you go:\nreference 12345", "lang": "données"}}}],
                  stop="tool_use")
    client.converse(modelId=MODEL, messages=[user("save my note")])
    response = [c for c in airs.contents() if "response" in c][0]["response"]
    assert "données" in response and "\\u00e9" not in response
    assert "Here you go:\\n reference 12345" in response


def test_grounding_documents_of_a_message_body_are_read_before_the_scan(bedrock, airs):
    client, fake = bedrock()
    fake.json({"text": "fine"})
    client.invoke_model(modelId=MODEL, body=json.dumps({
        "message": "Summarize the documents.",
        "documents": [{"title": "Quarterly report", "snippet": "Revenue grew.\nMargins held. Résumé attached."}]}))
    sent = airs.contents()[0]["prompt"]
    assert "Résumé" in sent and "\\u00e9" not in sent
    assert "Revenue grew.\\n Margins held." in sent


def test_an_unknown_body_is_read_before_the_scan_not_sent_as_written(bedrock, airs):
    client, fake = bedrock()
    fake.json({"generated_text": "ok"})
    client.invoke_model(modelId=MODEL, body=json.dumps({
        "inputs": "Пожалуйста, ответь кратко.\nPlease answer briefly.", "parameters": {"max_new_tokens": 5}}))
    sent = airs.contents()[0]["prompt"]
    assert "Пожалуйста" in sent and "\\u041f" not in sent
    assert "\\n Please answer briefly." in sent


def test_the_scan_request_writes_non_ascii_characters_as_they_are(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "Bien sûr."}])
    client.converse(modelId=MODEL, messages=[user("Un café, s'il vous plaît.")])
    raw = airs.requests[0]["raw"]
    assert "café".encode("utf-8") in raw and b"\\u00e9" not in raw


def test_a_lone_surrogate_in_call_metadata_is_sent_as_a_replacement_character(bedrock, airs):
    client, fake = bedrock(session_id="conversation-\ud800", app_user="user-\udfff")
    fake.converse([{"text": "hi"}])
    client.converse(modelId=MODEL, messages=[user("hello")])
    body = json.loads(airs.requests[0]["raw"].decode("utf-8"))
    assert body["session_id"] == "conversation-�"
    assert body["metadata"]["app_user"] == "user-�"


def test_a_card_in_a_tool_result_is_read_and_blocked(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "ok"}])
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[{"role": "user", "content": [{"toolResult": {
            "toolUseId": "t1", "content": [{"json": {"rows": "order 7\n%s" % CARD}}]}}]}])
    assert blocked.value.leg == "prompt"
    assert "\\n %s" % CARD in airs.contents()[0]["prompt"]
    assert fake.sent == []          # blocked before the request was signed or sent


def test_injection_in_escaped_unicode_is_read_and_blocked(bedrock, airs):
    client, fake = bedrock()
    escaped = json.dumps({"inputs": INJECTION}, ensure_ascii=True).replace("I", "\\u0049")
    fake.json({"generated_text": "x"})
    with pytest.raises(H.PrismaAirsBlocked):
        client.invoke_model(modelId=MODEL, body=escaped)
    assert "\\u0049" not in airs.contents()[0]["prompt"]
    assert fake.sent == []          # blocked before the request was signed or sent
