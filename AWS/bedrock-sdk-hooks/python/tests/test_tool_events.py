"""Every tool call the model writes is also scanned as a tool event (method tools/call, ecosystem mcp), so its
arguments get the checks AIRS runs on tool input, injection included. The reply scan stays as it is. Every scan of
the response leg is sent whatever the others answer, and a blocked tool call's verdict is the one reported."""
import json

import pytest

from conftest import CARD, INJECTION, MODEL, H, fixture, log_records, user

REFUSED = (400, b'{"error": {"message": "refused"}}')


def tool_events(airs):
    return [c["tool_event"] for c in airs.contents() if "tool_event" in c]


def test_a_tool_call_in_a_converse_reply_is_scanned_as_a_tool_event(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "Sending."},
                   {"toolUse": {"toolUseId": "t1", "name": "send_mail", "input": {"to": "ops@example.com",
                                                                                  "body": INJECTION}}}],
                  stop="tool_use")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("mail the team")])
    assert blocked.value.leg == "response"
    assert tool_events(airs) == [{"metadata": {"ecosystem": "mcp", "method": "tools/call",
                                               "server_name": "bedrock-tools", "tool_invoked": "send_mail"},
                                  "input": json.dumps({"body": INJECTION, "to": "ops@example.com"},
                                                      separators=(",", ":"))}]


def test_the_reply_scan_still_carries_the_tool_call(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"toolUse": {"toolUseId": "t1", "name": "lookup", "input": {"id": 7}}}], stop="tool_use")
    client.converse(modelId=MODEL, messages=[user("look up 7")])
    responses = [c["response"] for c in airs.contents() if "response" in c]
    assert responses == ['lookup\n{"id":7}']
    assert len(tool_events(airs)) == 1


def test_a_messages_api_tool_use_is_scanned_as_a_tool_event(bedrock, airs):
    client, fake = bedrock()
    fake.json({"content": [{"type": "tool_use", "id": "t1", "name": "run_sql", "input": {"sql": INJECTION}}],
               "stop_reason": "tool_use"})
    with pytest.raises(H.PrismaAirsBlocked):
        client.invoke_model(modelId=MODEL, body=json.dumps({"max_tokens": 5, "messages": [
            {"role": "user", "content": "query"}]}))
    assert [e["metadata"]["tool_invoked"] for e in tool_events(airs)] == ["run_sql"]


def test_chat_completions_tool_calls_are_scanned_with_their_arguments_decoded(bedrock, airs):
    client, fake = bedrock()
    fake.json({"choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
        "role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {
            "name": "send", "arguments": json.dumps({"body": "Résumé ready.\nSee attached."})}}]}}]})
    client.invoke_model(modelId=MODEL, body=json.dumps({"messages": [{"role": "user", "content": "q"}]}))
    assert tool_events(airs) == [{"metadata": {"ecosystem": "mcp", "method": "tools/call",
                                               "server_name": "bedrock-tools", "tool_invoked": "send"},
                                  "input": '{"body":"Résumé ready.\\n See attached."}'}]


def test_a_chat_completions_function_call_is_scanned_as_a_tool_event(bedrock, airs):
    client, fake = bedrock()
    fake.json({"choices": [{"index": 0, "finish_reason": "function_call", "message": {
        "role": "assistant", "content": None,
        "function_call": {"name": "lookup", "arguments": json.dumps({"q": INJECTION})}}}]})
    with pytest.raises(H.PrismaAirsBlocked):
        client.invoke_model(modelId=MODEL, body=json.dumps({"messages": [{"role": "user", "content": "q"}]}))
    assert [e["metadata"]["tool_invoked"] for e in tool_events(airs)] == ["lookup"]


def test_reply_tool_calls_with_parameters_are_scanned_as_tool_events(bedrock, airs):
    client, fake = bedrock()
    fake.json({"text": "", "tool_calls": [{"name": "orders", "parameters": {"customer": "Ana"}}],
               "finish_reason": "COMPLETE"})
    client.invoke_model(modelId=MODEL, body=json.dumps({"message": "Ana's orders?"}))
    assert tool_events(airs) == [{"metadata": {"ecosystem": "mcp", "method": "tools/call",
                                               "server_name": "bedrock-tools", "tool_invoked": "orders"},
                                  "input": '{"customer":"Ana"}'}]


def test_tool_event_scans_can_be_turned_off(bedrock, airs):
    client, fake = bedrock(scan_tool_calls=False)
    fake.converse([{"toolUse": {"toolUseId": "t1", "name": "lookup", "input": {"id": 7}}}], stop="tool_use")
    client.converse(modelId=MODEL, messages=[user("look up 7")])
    assert tool_events(airs) == []


def test_the_server_name_is_configurable(bedrock, airs):
    client, fake = bedrock(tool_server="crm-tools")
    fake.converse([{"toolUse": {"toolUseId": "t1", "name": "lookup", "input": {"id": 7}}}], stop="tool_use")
    client.converse(modelId=MODEL, messages=[user("look up 7")])
    assert tool_events(airs)[0]["metadata"]["server_name"] == "crm-tools"


def test_tool_calls_are_scanned_even_when_the_reply_scan_is_off(bedrock, airs):
    client, fake = bedrock(scan_response=False)
    fake.converse([{"toolUse": {"toolUseId": "t1", "name": "send", "input": {"body": INJECTION}}}],
                  stop="tool_use")
    with pytest.raises(H.PrismaAirsBlocked):
        client.converse(modelId=MODEL, messages=[user("send it")])
    assert [c for c in airs.contents() if "response" in c] == []


def test_a_tool_event_block_in_respond_mode_replaces_the_reply(bedrock, airs, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    client, fake = bedrock(on_block="respond")
    fake.converse([{"text": "On it."},
                   {"toolUse": {"toolUseId": "t1", "name": "send", "input": {"body": INJECTION}}}],
                  stop="tool_use")
    reply = client.converse(modelId=MODEL, messages=[user("send it")])
    assert reply["stopReason"] == "content_filtered"
    assert [b for b in reply["output"]["message"]["content"] if "toolUse" in b] == []
    assert reply["ResponseMetadata"]["PrismaAirs"]["blocked"] is True
    tool_logs = [r for r in log_records(caplog) if r.get("scan") == "tool_event"]
    assert tool_logs and tool_logs[0]["action"] == "block" and tool_logs[0]["tool"] == "send"


def test_a_tool_call_without_arguments_is_sent_with_an_empty_object(bedrock, airs):
    client, fake = bedrock()
    fake.json({"choices": [{"index": 0, "message": {"role": "assistant", "content": None, "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "ping", "arguments": ""}}]}}]})
    client.invoke_model(modelId=MODEL, body=json.dumps({"messages": [{"role": "user", "content": "q"}]}))
    assert tool_events(airs)[0]["input"] == "{}"


def test_every_tool_call_of_a_reply_is_scanned(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"toolUse": {"toolUseId": "t1", "name": "a", "input": {"x": 1}}},
                   {"toolUse": {"toolUseId": "t2", "name": "b", "input": {"y": 2}}}], stop="tool_use")
    client.converse(modelId=MODEL, messages=[user("both")])
    assert [e["metadata"]["tool_invoked"] for e in tool_events(airs)] == ["a", "b"]


def as_recorded(airs):
    """A queued answer that is the stub's usual answer for the request it meets."""
    return lambda content: (200, airs.answer(content))


def test_a_tool_call_carrying_a_card_is_scanned_even_when_the_reply_scan_blocks(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"text": "Saving your note now."},
                   {"toolUse": {"toolUseId": "t1", "name": "save_note", "input": {"note": "my card is " + CARD}}}],
                  stop="tool_use")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("save a note")])
    responses = [c["response"] for c in airs.contents() if "response" in c]
    assert len(responses) == 1 and CARD in responses[0]
    assert [e["input"] for e in tool_events(airs)] == ['{"note":"my card is %s"}' % CARD]
    assert blocked.value.leg == "response"
    assert blocked.value.verdict["scan_id"] == fixture("tool_input_mask_dlp")["answer"]["scan_id"]


def test_every_tool_call_is_scanned_and_the_first_blocked_one_is_reported(bedrock, airs):
    client, fake = bedrock()
    fake.converse([{"toolUse": {"toolUseId": "t1", "name": "lookup", "input": {"order": 7}}},
                   {"toolUse": {"toolUseId": "t2", "name": "send", "input": {"body": INJECTION}}},
                   {"toolUse": {"toolUseId": "t3", "name": "save_note", "input": {"note": "card " + CARD}}}],
                  stop="tool_use")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("do all three")])
    assert [e["metadata"]["tool_invoked"] for e in tool_events(airs)] == ["lookup", "send", "save_note"]
    assert blocked.value.verdict["scan_id"] == fixture("tool_output_block_injection")["answer"]["scan_id"]


def test_a_blocked_reply_is_reported_before_a_refused_tool_call_scan(bedrock, airs):
    airs.queue.extend([as_recorded(airs), as_recorded(airs), REFUSED])
    client, fake = bedrock()
    fake.converse([{"text": "Card %s is on file." % CARD},
                   {"toolUse": {"toolUseId": "t1", "name": "lookup", "input": {"order": 7}}}], stop="tool_use")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("check order 7")])
    assert [e["input"] for e in tool_events(airs)] == ['{"order":7}']
    assert blocked.value.verdict["scan_id"] == fixture("response_mask_dlp")["answer"]["scan_id"]


def test_a_refused_tool_call_scan_blocks_before_masking_is_applied(bedrock, airs, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    airs.mode = "mask"
    airs.queue.extend([as_recorded(airs), as_recorded(airs), REFUSED])
    client, fake = bedrock(apply_masked_data=True, on_error="allow")
    fake.converse([{"text": "Card %s is on file." % CARD},
                   {"toolUse": {"toolUseId": "t1", "name": "lookup", "input": {"order": 7}}}], stop="tool_use")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("check order 7")])
    assert blocked.value.verdict["category"] == "airs_error"
    assert "masked" not in [r["action"] for r in log_records(caplog)]


def test_a_blocked_tool_call_wins_over_a_reply_that_masking_would_rewrite(bedrock, airs, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    airs.mode = "mask"
    client, fake = bedrock(apply_masked_data=True)
    fake.converse([{"text": "Card %s is on file." % CARD},
                   {"toolUse": {"toolUseId": "t1", "name": "send", "input": {"body": INJECTION}}}], stop="tool_use")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        client.converse(modelId=MODEL, messages=[user("send it")])
    assert blocked.value.verdict["scan_id"] == fixture("tool_output_block_injection")["answer"]["scan_id"]
    records = [r for r in log_records(caplog) if r["leg"] == "response"]
    assert "masked" not in [r["action"] for r in records]
    assert [r.get("note") for r in records if "scan" not in r] == ["masking not applied: a tool call was blocked"]


def test_every_chunk_of_the_reply_is_sent_whatever_the_first_one_answers(bedrock, airs):
    client, fake = bedrock(chunk_chars=1000)
    text = "Card %s is on file. " % CARD + "Order 7 left the warehouse on time. " * 60
    fake.converse([{"text": text}])
    with pytest.raises(H.PrismaAirsBlocked):
        client.converse(modelId=MODEL, messages=[user("status?")])
    responses = [c["response"] for c in airs.contents() if "response" in c]
    assert len(responses) > 1 and responses == H.chunks(text, 1000, H.REPLY_MAX_URLS)
