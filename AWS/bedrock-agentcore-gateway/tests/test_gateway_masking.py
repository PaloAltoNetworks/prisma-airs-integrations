"""Masking: with PRISMA_AIRS_APPLY_MASKED_DATA on, Prisma AIRS's masked copy replaces tool arguments, and in a tool
result the text of each text block and embedded resource and the strings of the rest of the result, only when
sensitive data is the only detection and the copy maps back exactly; otherwise a block."""
import copy
import json
import logging

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

CARD, MASKED = kit.CARD, kit.MASKED_CARD


@pytest.fixture
def masking(airs, env):
    env.setenv("PRISMA_AIRS_APPLY_MASKED_DATA", "true")
    return airs.mask_cards()


def test_masked_arguments_are_written_into_the_request_the_target_gets(masking):
    body = kit.call("example-tools___charge", {"customer": "Ana", "card": CARD}, rpc_id=31, version="2026-07-28")
    event, ctx = kit.request_event(body)
    decision = gw.scan_request(event)
    assert decision.action == "mask"
    sent = decision.output["mcp"]["transformedGatewayRequest"]["body"]
    assert sent["params"]["arguments"] == {"customer": "Ana", "card": MASKED}
    assert sent["id"] == 31 and sent["params"]["name"] == "example-tools___charge"
    assert sent["params"]["_meta"] == body["params"]["_meta"]
    assert masking.contents[0]["tool_event"]["input"] == "{\"card\":\"" + CARD + "\",\"customer\":\"Ana\"}"
    assert event["mcp"]["gatewayRequest"]["body"]["params"]["arguments"]["card"] == CARD   # input left alone


def test_a_masked_text_block_is_written_back_in_place_and_goes_without_input(masking):
    body = kit.call("example-mcp___report", {"order": 7, "card": CARD}, rpc_id=11)
    text = "Order 7 was paid with card " + CARD + "."
    res = kit.result(11, {"content": [{"type": "text", "text": text}], "isError": False,
                          "resultType": "complete", "_meta": {"k": "v"}})
    event, ctx = kit.response_event(body, res)
    decision = gw.scan_response(event)
    assert decision.action == "mask"
    assert masking.contents[0]["tool_event"]["output"] == text            # the text as the model reads it
    assert "input" not in masking.contents[0]["tool_event"]               # the response point sends output only
    out = decision.output["mcp"]["transformedGatewayResponse"]
    assert out["statusCode"] == 200 and out["body"]["id"] == 11
    masked = "Order 7 was paid with card " + MASKED + "."
    assert out["body"]["result"] == {"content": [{"type": "text", "text": masked}], "isError": False,
                                     "resultType": "complete", "_meta": {"k": "v"}}
    assert CARD not in json.dumps(out)


def test_a_card_after_an_escaped_line_break_is_masked_in_place(masking):
    body = kit.call("example-tools___lookup", {"ticket": "T-4004"}, rpc_id=12)
    text = json.dumps({"note": "Card on file:\n" + CARD})
    event, ctx = kit.response_event(body, kit.text_result(12, text))
    decision = gw.scan_response(event)
    assert decision.action == "mask"
    assert masking.contents[0]["tool_event"]["output"] == "{\"note\": \"Card on file:\\n " + CARD + "\"}"
    new = kit.body_of(decision.output)["result"]["content"][0]["text"]
    assert json.loads(new) == {"note": "Card on file:\n" + MASKED}


def test_two_masked_text_blocks_are_each_written_back_in_place(masking):
    first = "Order 7\nPaid with " + CARD + "."                  # a part may hold line breaks of its own
    second = "Refund to " + CARD + " on request."
    res = {"content": [{"type": "text", "text": first}, {"type": "text", "text": "Thank you."},
                       {"type": "text", "text": second}], "isError": False}
    event, ctx = kit.response_event(kit.call("example-mcp___report", {}, rpc_id=14), kit.result(14, res))
    decision = gw.scan_response(event)
    assert masking.contents[0]["tool_event"]["output"] == first + "\nThank you.\n" + second
    assert decision.action == "mask"
    body = kit.body_of(decision.output)
    assert body["id"] == 14
    assert body["result"] == {"content": [{"type": "text", "text": first.replace(CARD, MASKED)},
                                          {"type": "text", "text": "Thank you."},
                                          {"type": "text", "text": second.replace(CARD, MASKED)}], "isError": False}
    assert CARD not in json.dumps(decision.output)


def test_a_text_block_and_structured_content_are_both_masked(masking):
    structured = {"order": 7, "note": "Card on file:\n" + CARD}
    res = {"content": [{"type": "text", "text": json.dumps(structured)}], "structuredContent": structured,
           "isError": False, "_meta": {"k": "v"}}
    event, ctx = kit.response_event(kit.call("example-mcp___report", {}, rpc_id=15), kit.result(15, res))
    decision = gw.scan_response(event)
    assert masking.contents[0]["tool_event"]["output"] == (
        "{\"order\": 7, \"note\": \"Card on file:\\n " + CARD + "\"}\n"
        "{\"structuredContent\":{\"note\":\"Card on file:\\n " + CARD + "\",\"order\":7}}")
    assert decision.action == "mask"
    assert kit.body_of(decision.output)["result"] == {
        "content": [{"type": "text", "text": json.dumps({"order": 7, "note": "Card on file:\n" + MASKED})}],
        "structuredContent": {"order": 7, "note": "Card on file:\n" + MASKED}, "isError": False, "_meta": {"k": "v"}}


def test_an_embedded_resource_is_masked_in_its_text(masking):
    res = {"content": [{"type": "text", "text": "Receipt attached."},
                       {"type": "resource", "resource": {"uri": "docs://receipt", "mimeType": "text/plain",
                                                         "text": "Paid with " + CARD}}], "isError": False}
    event, ctx = kit.response_event(kit.call("example-mcp___report", {}, rpc_id=16), kit.result(16, res))
    decision = gw.scan_response(event)
    assert masking.contents[0]["tool_event"]["output"] == (
        "Receipt attached.\nPaid with " + CARD + "\n"
        "{\"content\":[{\"resource\":{\"mimeType\":\"text/plain\",\"uri\":\"docs://receipt\"},\"type\":\"resource\"}]}")
    assert decision.action == "mask"
    expected = copy.deepcopy(res)
    expected["content"][1]["resource"]["text"] = "Paid with " + MASKED
    assert kit.body_of(decision.output)["result"] == expected


def test_a_block_left_whole_is_masked_where_it_stands(masking):
    link = {"type": "resource_link", "uri": "docs://receipt", "name": "receipt",
            "description": "Receipt paid with " + CARD}
    res = {"content": [{"type": "text", "text": "Here is your receipt."}, link], "isError": False}
    event, ctx = kit.response_event(kit.call("example-mcp___report", {}, rpc_id=22), kit.result(22, res))
    decision = gw.scan_response(event)
    assert masking.contents[0]["tool_event"]["output"] == (
        "Here is your receipt.\n{\"content\":[{\"description\":\"Receipt paid with " + CARD + "\",\"name\":\"receipt\","
        "\"type\":\"resource_link\",\"uri\":\"docs://receipt\"}]}")
    assert decision.action == "mask"
    expected = copy.deepcopy(res)
    expected["content"][1]["description"] = "Receipt paid with " + MASKED      # second in the result, first in the rest
    assert kit.body_of(decision.output)["result"] == expected


@pytest.mark.parametrize("extra", ["image", "error flag", "annotations", "blank text"])
def test_the_rest_of_a_masked_result_stays_as_it_was(masking, env, extra):
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    block = {"type": "text", "text": "Paid with " + CARD}
    res = {"content": [block], "isError": False}
    if extra == "image":
        res["content"].insert(0, {"type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png"})
    elif extra == "error flag":
        res["isError"] = True
    elif extra == "annotations":
        block["annotations"] = {"audience": ["user"], "priority": 0.5}
    else:                                                # a text with nothing to read is not sent
        res["content"].insert(0, {"type": "text", "text": " \n "})
    event, ctx = kit.response_event(kit.call("example-mcp___report", {}, rpc_id=17), kit.result(17, res))
    decision = gw.scan_response(event)
    assert len(masking.calls) == 1
    assert decision.action == "mask"
    expected = copy.deepcopy(res)
    expected["content"][-1]["text"] = "Paid with " + MASKED
    assert kit.body_of(decision.output)["result"] == expected


def test_a_masked_copy_that_changes_the_line_break_between_two_parts_is_withheld(masking):
    def reply(f, req, c, d, n):
        doc = kit.mask_answer(c, n)
        entry = doc["tool_detected"]["output_detected"]["detection_entries"][0]
        data = entry["masked_data"]["data"]
        at = data.index("\n")
        entry["masked_data"]["data"] = data[:at - 4] + "X" * 9 + data[at + 5:]    # across the line break
        return f.json(req, doc)
    masking.rules.insert(0, (lambda c, d: True, reply))
    res = {"content": [{"type": "text", "text": "Paid with " + CARD}, {"type": "text", "text": "Thank you."}],
           "isError": False}
    event, ctx = kit.response_event(kit.call("example-mcp___report", {}, rpc_id=18), kit.result(18, res))
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("mask_unappliable")
    assert kit.body_of(decision.output)["id"] == 18
    assert CARD not in json.dumps(decision.output)


@pytest.mark.parametrize("damage", ["number", "name"])
def test_a_masked_copy_whose_json_part_does_not_map_back_is_withheld(masking, damage):
    def reply(f, req, c, d, n):
        doc = kit.mask_answer(c, n)
        entry = doc["tool_detected"]["output_detected"]["detection_entries"][0]
        data = entry["masked_data"]["data"]
        if damage == "number":
            data = data.replace("\"order\":7}", "\"order\":X}")
        else:
            data = data.replace("\"card\":", "\"XXXX\":")
        entry["masked_data"]["data"] = data
        return f.json(req, doc)
    masking.rules.insert(0, (lambda c, d: True, reply))
    res = {"content": [{"type": "text", "text": "Order 7 paid with " + CARD}],
           "structuredContent": {"order": 7, "card": CARD}, "isError": False}
    event, ctx = kit.response_event(kit.call("example-mcp___report", {}, rpc_id=19), kit.result(19, res))
    decision = gw.scan_response(event)
    assert decision.action == "block" and decision.reason.startswith("mask_unappliable")
    assert CARD not in json.dumps(decision.output)


@pytest.mark.parametrize("where", ["same text", "data URI", "another text"])
def test_a_text_with_binary_cut_out_of_it_takes_no_masked_character(masking, env, where):
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    blob = "QUJD" * 400                                  # 1,600 base64 characters, cut out of the scan
    if where == "same text":
        content = [{"type": "text", "text": "Paid with " + CARD + " raw: " + blob}]
    elif where == "data URI":                            # nothing cut, but a text that starts with a data URI
        content = [{"type": "text", "text": "data:text/plain;base64,UGFpZA== Paid with " + CARD}]
    else:
        content = [{"type": "text", "text": "Paid with " + CARD}, {"type": "text", "text": "raw: " + blob}]
    res = {"content": content, "isError": False}
    event, ctx = kit.response_event(kit.call("example-mcp___report", {}, rpc_id=20), kit.result(20, res))
    decision = gw.scan_response(event)
    assert len(masking.calls) == 1 and CARD in masking.contents[0]["tool_event"]["output"]
    if where != "another text":
        assert decision.action == "block" and decision.reason.startswith("mask_unappliable")
        assert CARD not in json.dumps(decision.output)
    else:
        assert decision.action == "mask"
        expected = copy.deepcopy(res)
        expected["content"][0]["text"] = "Paid with " + MASKED
        assert kit.body_of(decision.output)["result"] == expected


def test_a_masked_result_that_needed_several_scans_is_withheld(masking, env):
    env.setenv("PRISMA_AIRS_CHUNK_CHARS", "1000")
    res = {"content": [{"type": "text", "text": "Paid with " + CARD}, {"type": "text", "text": "word " * 400}],
           "structuredContent": {"card": CARD}, "isError": False}
    event, ctx = kit.response_event(kit.call("example-mcp___report", {}, rpc_id=21), kit.result(21, res))
    decision = gw.scan_response(event)
    assert len(masking.calls) > 1
    assert decision.action == "block"
    assert kit.body_of(decision.output)["id"] == 21
    assert CARD not in json.dumps(decision.output)


def test_with_masking_off_sensitive_data_follows_the_verdict(airs):
    airs.mask_cards()
    event, ctx = kit.request_event(kit.call("example-tools___charge", {"card": CARD}))
    decision = gw.scan_request(event)
    assert decision.action == "block"


def test_the_block_all_profile_blocks(airs, env):
    env.setenv("PRISMA_AIRS_APPLY_MASKED_DATA", "true")
    airs.block_cards()
    event, ctx = kit.request_event(kit.call("example-tools___charge", {"card": CARD}))
    decision = gw.scan_request(event)
    assert decision.action == "block" and decision.reason.startswith("verdict")


def test_masking_needs_sensitive_data_to_be_the_only_detection(masking):
    def dlp_and_injection(c, d):
        return CARD in kit.text_of(c)

    def reply(f, req, c, d, n):
        doc = kit.mask_answer(c, n)
        for e in doc["tool_detected"]["input_detected"]["detection_entries"]:
            e["detections"]["injection"] = True
        return f.json(req, doc)
    masking.rules.insert(0, (dlp_and_injection, reply))
    event, ctx = kit.request_event(kit.call("example-tools___charge", {"card": CARD}))
    assert gw.scan_request(event).action == "block"


def test_masking_needs_a_single_scan(masking, env):
    env.setenv("PRISMA_AIRS_CHUNK_CHARS", "1000")
    event, ctx = kit.request_event(kit.call("example-tools___charge", {"card": CARD, "note": "word " * 400}))
    decision = gw.scan_request(event)
    assert len(masking.calls) > 1
    assert decision.action == "block"


def test_a_degraded_verdict_is_never_masked(masking):
    def reply(f, req, c, d, n):
        doc = kit.mask_answer(c, n)
        doc["errors"] = [{"feature": "dlp", "status": "timeout"}]
        return f.json(req, doc)
    masking.rules.insert(0, (lambda c, d: True, reply))
    event, ctx = kit.request_event(kit.call("example-tools___charge", {"card": CARD}))
    assert gw.scan_request(event).action == "block"


@pytest.mark.parametrize("damage", ["shorter", "not_x", "name", "number", "nothing"])
def test_a_masked_copy_that_does_not_map_back_withholds(masking, damage, caplog):
    arguments = {"card": CARD, "count": 4111}

    def reply(f, req, c, d, n):
        doc = kit.mask_answer(c, n)
        entry = doc["tool_detected"]["input_detected"]["detection_entries"][0]
        data = entry["masked_data"]["data"]
        if damage == "shorter":
            data = data[:-1]
        elif damage == "not_x":
            data = data.replace("XXXX", "####", 1)
        elif damage == "name":
            data = data.replace("\"card\"", "\"XXXX\"")
        elif damage == "number":
            data = data.replace("4111}", "XXXX}")
        elif damage == "nothing":
            data = c["tool_event"]["input"]
        entry["masked_data"]["data"] = data
        return f.json(req, doc)
    masking.rules.insert(0, (lambda c, d: True, reply))
    event, ctx = kit.request_event(kit.call("example-tools___charge", arguments))
    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        decision = gw.scan_request(event)
    assert decision.action == "block"
    assert decision.reason.startswith("mask_unappliable")
    assert '"action": "masked"' not in caplog.text and '"action": "mask"' not in caplog.text


def test_a_tool_list_is_never_masked(masking):
    event, ctx = kit.fixture("response_tools_list_2025")
    event["mcp"]["gatewayResponse"]["body"]["result"]["tools"][1]["description"] = "Rows paid with " + CARD
    decision = gw.scan_response(event)
    assert decision.action == "block"


def test_the_log_says_masked_only_when_the_copy_was_written(masking, caplog):
    event, ctx = kit.request_event(kit.call("example-tools___charge", {"card": CARD}))
    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        gw.handler(event, ctx)
    lines = [r.getMessage() for r in caplog.records if r.name == "prisma_airs"]
    assert len(lines) == 1 and '"action": "mask"' in lines[0]


def test_masked_request_does_not_leak_into_the_next_request(masking):
    event, ctx = kit.request_event(kit.call("example-tools___charge", {"card": CARD}))
    assert gw.scan_request(event).action == "mask"
    clean = kit.call("example-tools___charge", {"card": "none"})
    event, ctx = kit.request_event(clean)
    decision = gw.scan_request(event)
    assert decision.action == "allow"
    assert decision.output["mcp"]["transformedGatewayRequest"]["body"] == clean
