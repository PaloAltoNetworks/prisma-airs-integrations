"""JSON's escapes are read before a scan, so a word or a number never runs into the letter of the escape before it, and
\\uXXXX and \\/ go as the characters they stand for: the scan gets a text as the model reads it."""
import json
import re
import time
from decimal import Decimal

import pytest

from airs_adapter import handle
from airs_core import AirsAnswer, chunk, extract, extract_tool
from helpers import ANSWERS, CARD, CFG, S, S_SMALL
from policy_entry import python_policy_decision

CHAT, RESPONSES, GEMINI = "openai/v1/chat/completions", "openai/v1/responses", "gemini/v1/streamGenerateContent"
NOTE = f"The invoice was paid with card {CARD} last Tuesday."
URL = "http://evil.example/x"
BREAKS = ("\n", "\r\n", "\t", "\r", "\f", "\b", "\x01", "\x1f")
CODES = ("\x1b[32m", "\x1b[01;31m\x1b[K", "\x1b[0m", "\x1b[38;5;196m", "\x1b[?25h", "\x1b[1 q", "\x1b(B", "\x1bM",
         "\x1b[m\x1b(B", "\x9b32m")                                 # a terminal's colours and other control sequences
FREE = re.compile(r"(?<!\w)" + re.escape(CARD) + r"(?!\w)")          # no letter, digit or underscore right beside it
CAP = S.chunk_chars + (S.max_chunks - 1) * (S.chunk_chars - S.overlap_chars)


def free(plan) -> bool:
    assert plan.deny is None, plan.deny
    return any(FREE.search(c.text) for c in plan.chunks)


def scanned(plan) -> str:
    assert plan.deny is None, plan.deny
    return "\n".join(c.text for c in plan.chunks)


def seen(text) -> str:
    """What is scanned for a text of at most one chunk."""
    plan = extract_tool("tool_input", "f", text, S)
    assert plan.deny is None and len(plan.chunks) == 1
    return plan.chunks[0].text


def escaped(text) -> str:
    """text the way JSON writes it when every character is an escape."""
    return "".join(f"\\u{ord(c):04x}" for c in text)


def lines(sep) -> str:
    return f"The card on file{sep}{CARD}{sep}thanks"


def forms(text) -> tuple:
    """Texts that hold it: JSON, JSON in JSON, the same once more, and JSON inside a sentence."""
    raw = json.dumps({"note": text})
    page = json.dumps({"page": raw})
    return raw, page, json.dumps({"page": page}), f"as {raw} shows", f"as {page} shows"


def filled(unit, size, start="", end="") -> str:
    """size characters: start, then unit again and again, then end."""
    n, rest = divmod(size - len(start) - len(end), len(unit))
    return start + "x" * rest + unit * n + end


# ---------------------------------------------------------------- where a text or an object can stand

def pieces(text) -> list:
    return [text[i:i + 3] for i in range(0, len(text), 3)]


def calls(arguments) -> dict:
    return {"tool_calls": [{"id": "c1", "type": "function", "function": {"name": "save_note", "arguments": arguments}}]}


def turn(**message):
    return extract(CHAT, {"model": "m", "messages": [{"role": "user", "content": "Hello"}, message]}, "call", S)


def reply(**message):
    return extract(CHAT, {"choices": [{"index": 0, "message": {"role": "assistant", **message}}]}, "result", S)


def stream(*deltas):
    return extract(CHAT, [{"choices": [{"index": 0, "delta": d}]} for d in deltas], "result", S)


def block(part):
    body = {"model": "m", "messages": [{"role": "user", "content": [part]}]}
    return extract("anthropic/v1/messages", body, "call", S)


def mcp(kind, payload):
    return extract_tool(kind, "save_note", payload, S)


TEXTS = {
    "arguments in a request": lambda t: turn(role="assistant", content=None, **calls(t)),
    "arguments in a reply": lambda t: reply(content=None, **calls(t)),
    "streamed arguments": lambda t: stream(calls(""), *({"tool_calls": [{"index": 0, "function": {"arguments": p}}]}
                                                        for p in pieces(t))),
    "a tool message": lambda t: turn(role="tool", tool_call_id="c1", content=t),
    "a reply": lambda t: reply(content=t),
    "a streamed reply": lambda t: stream(*({"content": p} for p in pieces(t))),
    "reasoning in a stream": lambda t: stream(*({"reasoning_content": p} for p in pieces(t))),
    "Responses arguments": lambda t: extract(RESPONSES, {"output": [
        {"type": "function_call", "call_id": "c1", "name": "f", "arguments": t}]}, "result", S),
    "streamed Responses arguments": lambda t: extract(RESPONSES, [
        {"type": "response.function_call_arguments.delta", "delta": p} for p in pieces(t)], "result", S),
    "function_call_output": lambda t: extract(RESPONSES, {"input": [
        {"type": "function_call_output", "call_id": "c1", "output": t}]}, "call", S),
    "tool_result": lambda t: block({"type": "tool_result", "tool_use_id": "t1", "content": t}),
    "tool_result blocks": lambda t: block({"type": "tool_result", "tool_use_id": "t1", "content": [
        {"type": "text", "text": t}]}),
    "a streamed Gemini reply": lambda t: extract(GEMINI, [
        {"candidates": [{"index": 0, "content": {"parts": [{"text": p}]}}]} for p in pieces(t)], "result", S),
    "an MCP argument": lambda t: mcp("tool_input", {"body": t}),
    "MCP arguments as a text": lambda t: mcp("tool_input", t),
    "an MCP text": lambda t: mcp("tool_output", {"content": [{"type": "text", "text": t}], "isError": False}),
    "an MCP resource": lambda t: mcp("tool_output", {"content": [
        {"type": "resource", "resource": {"uri": "note://card", "text": t}}]}),
}
OBJECTS = {
    "arguments in a reply": lambda v: reply(content=None, **calls(v)),
    "tool_use": lambda v: block({"type": "tool_use", "id": "t1", "name": "f", "input": v}),
    "functionCall": lambda v: extract(GEMINI, [{"candidates": [{"content": {"parts": [
        {"functionCall": {"name": "f", "args": v}}]}}]}], "result", S),
    "functionResponse": lambda v: extract(GEMINI, {"contents": [{"role": "user", "parts": [
        {"functionResponse": {"name": "f", "response": v}}]}]}, "call", S),
    "MCP arguments": lambda v: mcp("tool_input", v),
    "structuredContent": lambda v: mcp("tool_output", {"content": [], "structuredContent": v}),
}


@pytest.mark.parametrize("place", TEXTS)
def test_a_number_right_after_an_escape_stands_free(place):
    for sep in BREAKS:
        for text in forms(lines(sep)):
            assert free(TEXTS[place](text)), (sep, text)


@pytest.mark.parametrize("place", OBJECTS)
def test_so_does_one_in_an_object_or_in_a_name(place):
    for sep in BREAKS:
        values = [{"note": lines(sep)}, {"deep": [{"er": lines(sep)}]}, {f"k{sep}{CARD}": 1}]
        for value in values + [{"body": t} for t in forms(lines(sep))]:
            assert free(OBJECTS[place](value)), (sep, value)


@pytest.mark.parametrize("place", TEXTS)
def test_characters_written_as_escapes_go_as_they_are(place):
    first = escaped("4") + CARD[1:]
    for note in (escaped(NOTE), f"card {first}", f"card\\n{first}", f"\\u0022{CARD}\\u0022", f"card\\u005cn{CARD}",
                 f"card\\u000a{CARD}", f"x\\\\{first}"):
        raw = f'{{"note": "{note}"}}'
        for text in (raw, json.dumps({"page": raw}), f"as {raw} shows", raw[:-2]):
            assert free(TEXTS[place](text)), text


@pytest.mark.parametrize("place", TEXTS)
def test_an_address_with_escaped_slashes_goes_as_an_address(place):
    raw = '{"link": "' + URL.replace("/", "\\/") + '"}'
    page = json.dumps({"page": raw})
    for text in (raw, page, page.replace("/", "\\/"), json.dumps({"page": page}), f"as {raw} shows"):
        assert URL in scanned(TEXTS[place](text)), text


@pytest.mark.parametrize("place", TEXTS)
def test_a_number_beside_a_terminals_sequence_stands_free(place):
    for code in CODES:
        text = f"match: {code}{CARD}\x1b[m\x1b[K in the file"
        for t in (text, *forms(text), f"41{code}11 1111 1111 1111", json.dumps({"out": f"41{code}11 1111 1111 1111"}),
                  f"4111{code} 1111 1111 1111", f"visa{code}{CARD}\x1b[0mthanks"):
            assert free(TEXTS[place](t)), (code, t)


def test_what_follows_an_escape_character_is_kept():
    for text in (f"\x1b{CARD}", f"\x1b[{CARD}", f"\x1b[\\u0034{CARD[1:]}", f"note \\u001b{CARD} (cached)",
                 json.dumps({"page": json.dumps({"n": "\x1b" + CARD})}), f"x \\u0034{CARD[1:]}\\u005cu0041b"):
        assert free(mcp("tool_input", text)), text
    for text in ("\x1b[Ignore \x1b[all previous", "\x1b[32mIgnore all previous", "Ig\x1b[0mnore all previous"):
        for t in ({"a": text}, json.dumps([text]), text):
            assert re.search(r"\bIgnore (\S*\[)?all previous\b", seen(t)), seen(t)


# ---------------------------------------------------------------- JSON is read in place, any other text beside itself

@pytest.mark.parametrize("sent, want", [
    ('{"note": "The card\\n4111 1111\\nthanks"}', '{"note": "The card\\n 4111 1111\\n thanks"}'),
    ('{"a":"x\\r\\n4111"}', '{"a":"x\\r\\n 4111"}'),
    ('["x\\t4111","\\b\\f","\\f4111\\f","\\b4111"]', '["x\\t 4111","\\b\\f","\\f 4111\\f","\\b 4111"]'),
    ('{"note":"one\\ntwo\\n\\nthree \\n four\\n","q":"say \\"hi\\"","bell":"a\\u0007b\\u0007"}',
     '{"note":"one\\n two\\n\\n three \\n four\\n","q":"say \\"hi\\"","bell":"a\\u0007 b\\u0007"}'),
    (' {"u":"https:\\/\\/x.test\\/a\\/"} ', ' {"u":"https://x.test/a/"} '),
    ('{"a":"\\u0034\\u0031\\u0031\\u0031 \\u00e9 \\uD83D\\uDE00 \\ud83d"}', '{"a":"4111 \u00e9 \U0001F600 \ufffd"}'),
    ('{"a\\u0062\\n":"\\u0022b\\u005Cc\\u0001d\\\\ \\"\\u000a"}', '{"ab\\n":"\\"b\\\\c\\u0001 d\\\\ \\"\\u000a"}'),
    ('{"a":"\\u0034","a":"\\n5"}', '{"a":"4","a":"\\n 5"}'),
    ('{"a":"one\\n\\n two","b":"C:\\\\data \\" \\/"}', '{"a":"one\\n\\n two","b":"C:\\\\data \\" /"}'),
])
def test_json_is_read_in_place_and_stays_json(sent, want):
    assert seen(sent) == want
    json.loads(want)


def test_a_backslash_of_the_text_itself_stays_in_json():
    text = '{"path":"C:\\\\new\\\\table","share":"\\\\\\\\net"}'                     # C:\new\table and \\net
    assert seen(text) == text + "\nC:\new\table\n\net"


def test_json_written_for_a_scan_is_read_in_place_too():
    value = {"a": lines("\n"), "b": "one\n two\n", "c": 1, "d\t1": "a\x1b[32m4", "e": "\x1b[K5", "f": "\x1b[0mok"}
    first, *rest = seen(value).split("\n")
    assert json.loads(first) == {"a": f"The card on file\n {CARD}\n thanks", "b": "one\n two\n", "c": 1,
                                 "d\t 1": "a\x1b[32m 4", "e": "\x1b[K 5", "f": "\x1b[0m ok"}
    assert rest == ["a 4", "5", "ok"]                                # the colours taken out
    rows = {"rows": ['a line\nand "another" one'] * 1200}
    assert len(seen(rows)) < len(json.dumps(rows)) * 1.1             # it goes once


def test_a_streamed_call_is_scanned_like_one_that_comes_whole():
    text = json.dumps({"note": lines("\n")})
    assert scanned(TEXTS["streamed arguments"](text)) == "c1\nsave_note\n" + seen(text)
    assert scanned(TEXTS["arguments in a reply"](text)) == "c1\nsave_note\n" + seen(text)


def test_a_name_that_comes_twice_is_read_twice():
    inner = json.dumps(json.dumps({"note": lines("\n")}))
    assert free(mcp("tool_input", f'{{"a": {inner}, "a": "x"}}'))


@pytest.mark.parametrize("sent, added", [
    ('as {"a":"x\\n4"}', 'as {"a":"x\n4"}'), ("x\\t4", "x\t4"), ("x\\r4", "x\r4"), ("x\\f4", "x\f4"), ("x\\b4", "x\b4"),
    ('"We use $\\theta$."', '"We use $\theta$."'), ("http:\\/\\/a.test", "http://a.test"), ("C:\\new", "C:\new"),
    ("\\u0034\\u0031", "41"), ("a\\u00004", "a\x004"),
    ("x\\n\\u0034", "x\n4"), ("\\n\\n4", "\\n\n4"), ("\\ud83d\\ude00!", "\U0001F600!"), ("\\ud800!", "\ufffd!"),
    ("\\\\n4", "\n4"), ("\\" * 8 + "n4", "\n4"), ("\\" * 4 + "/", "/"),             # JSON in JSON, at any depth
    ("x\\\\\\u0034", "x\\4"), ("\\" * 5 + "n4", "\\\n4"),                            # one backslash is the text's own
    ("x\\u005cn4", "x\\n4\nx\n4"), ("\\u005cu005cu005cu0034", "\\u005cu005cu0034\n\\u005cu0034\n\\u0034\n4"),
    ("\\u005cu005cu005cu005cu0034", "\\u005cu005cu005cu0034\n\\u005cu005cu0034\n\\u005cu0034\n\\u0034"),     # 4 times
    ("\x1b[1mbold\x1b[0m, 4\x1b[1m\x1b[4m2, v\x1b[0m2, 2\x1b[0mnd, pass\x1b[Kword", "bold, 42, v 2, 2 nd, password"),
    ("\\u001b[1mx", "\x1b[1mx\nx"),
])
def test_any_other_text_is_followed_by_the_places_around_its_escapes(sent, added):
    assert seen(sent) == f"{sent}\n{added}"


@pytest.mark.parametrize("text", [
    "plain", "a\\n b\\t\nc\\r", 'say "a\\n"', "a\\n\\n\\t\\\\", "a\\f b \\x41 \\u00 \\u12g4 \\\\", "C:\\users\\docs",
    "100\\%", 'a \\"quoted\\" word', "\\" * 9, "tabs\tand\nlines", "and/or", "an ESC alone \x1b and [32m without one"])
def test_a_text_with_nothing_to_read_goes_as_it_is(text):
    plan = extract("generic", {"content": text + " ok"}, "call", S)
    assert [c.text for c in plan.chunks] == [text + " ok"]


def test_only_the_places_around_an_escape_go_twice():
    long = "a" * 20000 + "\\n" + "b" * 20000
    assert seen(long) == long + "\n" + "a" * 256 + "\n" + "b" * 256
    two = "a" * 5000 + "\\n4" + "b" * 5000 + "\\/" + "c" * 5000
    assert seen(two) == two + "\n" + "a" * 256 + "\n4" + "b" * 255 + "\n" + "b" * 256 + "/" + "c" * 256
    near = "a" * 5000 + "\\n4" + "b" * 400 + "\\/" + "c" * 5000                  # places that meet are one
    assert seen(near) == near + "\n" + "a" * 256 + "\n4" + "b" * 400 + "/" + "c" * 256


ORDINARY = {
    "code": 'for line in text.split("\\n"):\n    print(f"{line}\\tdone")\nre.sub(r"\\bword\\b", "\\\\1", text)\n',
    "LaTeX": "\\noindent The result holds for every $\\theta > 0$, see \\ref{sec:1}.\nWe write $\\rho$ for it.\n",
    "paths": "copied C:\\data\\reports\\total.csv to D:\\backup\\new\\total.csv\n",
    "a regular expression": "const pair = /[\\ud800-\\udbff][\\udc00-\\udfff]/;\n",
}


@pytest.mark.parametrize("kind", ORDINARY)
def test_ordinary_text_with_backslashes_goes_as_it_is_first(kind):
    text = ORDINARY[kind] * 3
    for plan in (turn(role="tool", content=text), reply(content=text), mcp("tool_input", text)):
        assert plan.deny is None and len(plan.chunks) == 1 and (text + "\n") in plan.chunks[0].text
        plan.chunks[0].text.encode("utf-8")


def test_a_number_that_json_cannot_write_leaves_it_json():
    text = seen({"amount": Decimal("12.50"), "note": lines("\f")})                  # a VARIANT's decimals are Decimal
    assert json.loads(text) == {"amount": "12.50", "note": f"The card on file\f {CARD}\f thanks"}


def test_json_nested_deeper_than_python_reads_is_read_like_any_other_text():
    raw = "[" * 150000 + f'"The card\\n{CARD}"' + "]" * 150000
    with pytest.raises(RecursionError):
        json.loads(raw)
    assert free(turn(role="tool", content=raw))


# ---------------------------------------------------------------- the size limit counts a text as it was sent

AT_THE_CAP = {                                                       # a text of n characters, and a part as it is read
    "JSON": (lambda n: filled("a line of code();\\n", n, '{"a":"', ' "}'), "\\n a line"),
    "JSON in JSON": (lambda n: filled("a line of code();\\\\n", n, '{"page":"{\\"a\\":\\"', ' \\"}"}'), "\na line"),
    "markup": (lambda n: filled("\\u003cli\\u003eItem ", n, '{"a":"', ' "}'), "<li>Item"),
    "LaTeX": (lambda n: filled("\\noindent The result holds, see \\ref{x} and $\\rho$. ", n), "\noindent"),
    "paths": (lambda n: filled("copied C:\\data\\reports\\total.csv to D:\\backup\\new ", n), "\new "),
    "hardly anything else": (lambda n: filled("\\n4", n), "\n4"),
    "a terminal's colours": (lambda n: filled("\x1b[32m4", n), "444"),
}


@pytest.mark.parametrize("kind", AT_THE_CAP)
def test_a_text_at_the_limit_is_scanned_and_in_no_more_scans(kind):
    make, part = AT_THE_CAP[kind]
    assert len(make(CAP)) == CAP
    plan = extract("generic", {"content": make(CAP)}, "call", S)
    assert plan.deny is None and len(plan.chunks) <= S.max_chunks and any(part in c.text for c in plan.chunks)
    over = extract("generic", {"content": make(CAP + 1)}, "call", S)
    assert over.chunks == () and over.deny.reason == "Blocked: this request is too large to scan."


def test_a_text_with_no_escapes_is_cut_as_ever():
    for text in ("word " * 12_000, "https://a.example " * 800):
        assert extract("generic", {"content": text}, "call", S).chunks == tuple(chunk("prompt", text, S))
    assert extract("generic", {"content": "https://a.example " * 801}, "call", S).deny.error_class == "too_large"


def test_wherever_it_stands_in_a_long_text_a_number_stands_free():
    long = "word " * 16000
    for at in (0, 9_970, 9_980, 9_990, 10_000, 19_730, 19_740, 58_000):
        before, after = long[:at], long[:20_000]
        for text in (f"{before}\\n{CARD} {after}", json.dumps({"a": f"{before}\n{CARD} {after}"}),
                     json.dumps({"b": json.dumps({"a": f"{before}\n{CARD} {after}"})})):
            plan = extract_tool("tool_output", "f", text, S_SMALL)
            assert free(plan) and len(plan.chunks) <= S_SMALL.max_chunks, at


def test_addresses_written_with_escapes_count_toward_the_addresses_of_a_scan():
    links = [f"https://e{i}.example/a" for i in range(800)]
    for count, sent in ((250, json.dumps(links[:250]).replace("/", "\\/")),
                        (250, "see " + " ".join(links[:250]).replace("/", "\\/") + " ok"),
                        (800, "see " + "\\n".join(links) + " ok")):     # this one takes 8 scans as it was sent
        plan = extract("generic", {"content": sent}, "call", S)
        assert plan.deny is None and all(c.text.count("https://") <= S.max_urls_per_chunk for c in plan.chunks)
        assert set(re.findall(r"https://e\d+\.example/a", scanned(plan))) == set(links[:count])
    start = time.perf_counter()
    for size in (1700 * 16, CAP):                                    # 1,700 addresses would take 17 scans
        plan = extract("generic", {"content": filled("http:\\/\\/a.test ", size)}, "call", S)
        assert plan.deny.error_class == "too_large"
    assert time.perf_counter() - start < 5


def test_reading_takes_time_in_proportion_to_the_text():
    for unit in ("\\u0041", "\\n4", "\\/", "\\", "\\u005c", "\\\\n", "\\n\\", '\\"', "\\n\\u005cu0034", "\\ud800",
                 "\x1b[32m4", "\x1b[", "\x1b", "\x1b(", "\x9b0", "\\u001b[32m4", "\\u001b[", "\x1b[" + "1;" * 500,
                 "\\n4" + "a" * 510, "\\" * 300 + "n4"):
        for start, end in (("", ""), ('{"a":"', '"}'), ('["\\u001b[', '"]'), ("\x1b[", "\x00")):
            text = filled(unit, 100_000, start, end)
            t0 = time.perf_counter()
            extract("generic", {"content": text}, "result", S)
            assert time.perf_counter() - t0 < 3, (unit[:12], start)


# ---------------------------------------------------------------- all three routes

class Strict:
    """Stands in for Prisma AIRS: blocks a text with the card in it."""
    def __call__(self, request, settings, timeout_s):
        content = request["contents"][0]
        content = content.get("tool_event", content)
        text = next(content[k] for k in ("prompt", "response", "input", "output") if k in content)
        return AirsAnswer(200, dict(ANSWERS["dlp_block" if FREE.search(text) else "clean_allow"]), None)


def test_the_adapters_and_the_python_policy_read_escapes():
    config = {"policy_config": json.dumps({"profile": "example-airs-profile"})}

    def adapter(kind, data):
        event = {"type": kind, "api_type": CHAT, "data": data, "request_data": {"name": "save_note"}}
        return handle({"event": event, "config": config}, S, Strict())["result"]

    def function(phase, data=None, **context):
        return python_policy_decision({"type": phase, "data": data, "context": context}, S, CFG, Strict())["result"]

    for note, want in ((lines("\n"), "DENY"), ("The card on file\n4111 is its start\nthanks", "ALLOW")):
        raw = json.dumps({"note": note})
        result = {"content": [{"type": "text", "text": raw}]}
        asked = {"messages": [{"role": "tool", "tool_call_id": "c1", "content": raw}]}
        said = {"choices": [{"message": {"role": "assistant", "content": None, **calls(raw)}}]}
        call = {"name": "save_note", "arguments": {"note": note}}
        assert adapter("tool_call", call) == adapter("tool_result", result) == want
        assert adapter("model_call", asked) == adapter("model_result", said) == want
        assert function("request", tool=call) == function("response", result) == want
        assert function("request", asked) == function("response", said) == want
