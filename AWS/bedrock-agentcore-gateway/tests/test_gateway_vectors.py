"""The shared vectors (fixtures/vectors.json, opaque test data shared by the family's ports).

Helper vectors run against the embedded reading helper. Gateway vectors run against the interceptor's own message
map, masking and outcome rules. Two expectations differ on purpose and are spelled out below: a client's answer to the
server is scanned as a prompt, and the response point never turns a block into an allow.
"""
import base64

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

VECTORS = kit.vectors()
CLIENT_ANSWER_SCANNED = {"a1-client-answer": {"action": "scan", "contents": [{"prompt": "{\"action\":\"accept\"}"}],
                                              "unreadable": []}}


def by_function(name):
    found = [v for v in VECTORS if v["function"] == name]
    assert found, name
    return pytest.mark.parametrize("vector", found, ids=[v["id"] for v in found])


def value_of(inp):
    if isinstance(inp, dict) and set(inp) == {"$bytes"}:
        return base64.b64decode(inp["$bytes"])
    return inp


@by_function("decode_json_text")
def test_decode_json_text(vector):
    assert gw.decode_json_text(vector["input"]) == vector["expected"]


@by_function("json_text_for_airs")
def test_json_text_for_airs(vector):
    try:
        got = gw.json_text_for_airs(vector["input"])
    except ValueError:
        got = {"error": "unreadable"}
    assert got == vector["expected"]


@by_function("text_for_airs")
def test_text_for_airs(vector):
    assert gw.text_for_airs(value_of(vector["input"])) == vector["expected"]


@by_function("read_for_airs")
def test_read_for_airs(vector):
    text, unreadable = gw.read_for_airs(value_of(vector["input"]["value"]), vector["input"].get("as_json", False))
    assert {"text": text, "unreadable": unreadable} == vector["expected"]


@by_function("chunks")
def test_chunks(vector):
    kwargs = {k: vector["input"][k] for k in ("limit", "max_urls") if k in vector["input"]}
    try:
        got = gw.chunks(vector["input"]["text"], **kwargs)
    except ValueError:
        got = {"error": "invalid"}
    assert got == vector["expected"]


@by_function("airs_contents")
def test_airs_contents(vector):
    inp = vector["input"]
    got = gw._contents_for(inp["leg"], inp["request"], inp.get("response"), inp["gateway"],
                           inp.get("limit", gw.CHUNK_CHARS), inp.get("max_urls", 100))
    assert got == CLIENT_ANSWER_SCANNED.get(vector["id"], vector["expected"])


@by_function("mask_json")
def test_mask_json(vector):
    value = vector["input"]["value"]
    got = gw._mask_value(value, gw.json_text_for_airs(value), vector["input"]["masked"])
    assert ({"outcome": "masked", "value": got} if got is not None else {"outcome": "withhold"}) == vector["expected"]


@by_function("dlp_only")
def test_dlp_only(vector):
    assert gw._dlp_only(vector["input"]["verdict"], vector["input"].get("scope", "all")) is vector["expected"]


@by_function("combine")
def test_combine(vector):
    outcomes = []
    for a in vector["input"]["answers"]:
        if "action" in a:
            outcomes.append(gw._Outcome("verdict", verdict=dict(a)))
        else:
            kind = "outage" if a["error"] in gw.OUTAGE_CLASSES else "refusal"
            outcomes.append(gw._Outcome(kind, detail=a["error"]))
    action, _category, _outcome = gw._combine(outcomes, vector["input"]["on_error"])
    assert action == vector["expected"]["decision"]


@by_function("tool_decision")
def test_tool_decision_a_block_is_always_a_block(vector, airs):
    verdict = vector["input"]["verdict"]
    airs.verdict(verdict)
    name = "response_tools_call_2025_echo" if vector["input"]["leg"] == "response" else "request_tools_call_2025_echo"
    event, ctx = kit.fixture(name)
    decision = gw.scan_response(event) if vector["input"]["leg"] == "response" else gw.scan_request(event)
    assert decision.action == ("block" if verdict.get("action") == "block" else "allow")
