"""Strings reach Prisma AIRS as the characters they stand for: JSON escapes are read before a scan."""
import json

import gateway_testkit as kit
from gateway_testkit import gw


def test_a_line_break_in_arguments_reaches_airs_with_the_next_word_free(airs):
    event, ctx = kit.fixture("request_tools_call_2025_echo")
    gw.handler(event, ctx)
    sent = airs.contents[0]["tool_event"]["input"]
    assert sent == '{"text":"hello\\n world café"}'


def test_json_inside_a_text_block_is_read_in_place_not_doubled(airs):
    event, ctx = kit.fixture("response_tools_call_2025_echo")
    gw.handler(event, ctx)
    out = airs.contents[0]["tool_event"]["output"]
    assert '\\n world' in out and '\\nworld' not in out
    assert out.count("line two é中") == 1
    assert '\\"' not in out                                         # never written again as a JSON string
    json.loads(out)                                                  # the text block, still JSON


def test_characters_written_as_unicode_escapes_are_read(airs):
    body = kit.call("a___t", {}, rpc_id=2)
    event, ctx = kit.response_event(body, kit.text_result(2, '{"note": "Karte \\u0034111 1111 1111 1111"}'))
    gw.handler(event, ctx)
    assert "Karte 4111 1111 1111 1111" in airs.contents[0]["tool_event"]["output"]


def test_a_card_written_right_after_an_escaped_line_break_stands_free(airs):
    body = kit.call("example-tools___lookup", {"ticket": "T-4004"}, rpc_id=3)
    event, ctx = kit.response_event(body, kit.text_result(3, json.dumps({"note": "Card on file:\n" + kit.CARD})))
    gw.handler(event, ctx)
    assert airs.contents[0]["tool_event"]["output"] == "{\"note\": \"Card on file:\\n " + kit.CARD + "\"}"


def test_no_lone_surrogate_reaches_the_wire(airs):
    event, ctx = kit.request_event(kit.call("srv___t\ud800ool", {"text": "a\ud83dz"}))
    out = gw.handler(event, ctx)
    assert not kit.is_block(out)
    raw = airs.calls[0]["raw"]
    raw.decode("utf-8")                                              # strict: would fail on a surrogate
    md = airs.contents[0]["tool_event"]["metadata"]
    assert md["tool_invoked"] == "t�ool"


def test_long_tool_names_are_cut_to_128_characters(airs):
    event, ctx = kit.request_event(kit.call("s" * 300 + "___" + "t" * 300, {}))
    gw.handler(event, ctx)
    md = airs.contents[0]["tool_event"]["metadata"]
    assert len(md["server_name"]) == 128 and len(md["tool_invoked"]) == 128
