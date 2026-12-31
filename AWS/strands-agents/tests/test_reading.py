"""Decoded text: what reaches Prisma AIRS is the text a model reads.

The reading vectors in fixtures/vectors.json are shared by every Prisma AIRS integration for AWS; this file runs the
ones that apply to this package against the reading helper the module embeds, and against its scan planning.
"""
import ast
import base64
import json
import pathlib

import pytest
from strands import tool

from conftest import ACCENTED, CARD, FIXTURES, blocked, make_agent, m, tool_call

VECTORS = json.loads((FIXTURES / "vectors.json").read_text(encoding="utf-8"))
HELPER = ("decode_json_text", "json_text_for_airs", "text_for_airs", "chunks", "read_for_airs", "fit_field")


def value_of(inp):
    """The vector convention: {"$bytes": "<base64>"} is a byte string, anything else is itself."""
    if isinstance(inp, dict) and set(inp) == {"$bytes"}:
        return base64.b64decode(inp["$bytes"])
    return inp


def run_helper(function, inp):
    if function == "decode_json_text":
        return m.decode_json_text(inp)
    if function == "json_text_for_airs":
        try:
            return m.json_text_for_airs(inp)
        except ValueError:
            return {"error": "unreadable"}
    if function == "text_for_airs":
        return m.text_for_airs(value_of(inp))
    if function == "read_for_airs":
        text, unreadable = m.read_for_airs(value_of(inp["value"]), inp.get("as_json", False))
        return {"text": text, "unreadable": unreadable}
    if function == "fit_field":
        return m.fit_field(inp["value"], inp.get("limit", 100))
    kwargs = {k: inp[k] for k in ("limit", "max_urls") if k in inp}
    try:
        return m.chunks(inp["text"], **kwargs)
    except ValueError:
        return {"error": "invalid"}


@pytest.mark.parametrize("vector", [v for v in VECTORS if v["function"] in HELPER],
                         ids=[v["id"] for v in VECTORS if v["function"] in HELPER])
def test_reading_vectors(vector):
    assert run_helper(vector["function"], vector["input"]) == vector["expected"]


def test_nothing_outside_the_shared_block_redefines_its_names():
    source = pathlib.Path(m.__file__).read_text(encoding="utf-8")
    begin, end = "# --- airs_text (shared) ---", "# --- end airs_text ---"
    assert source.count(begin) == 1 and source.count(end) == 1
    block = source[source.index(begin):source.index(end)]
    rest = source[:source.index(begin)] + source[source.index(end):]

    def defined(text):
        names = set()
        for node in ast.parse(text).body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(node.name)
            elif isinstance(node, ast.Assign):
                names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
        return names

    assert defined(block) & defined(rest) == set()


# ---------------------------------------------------------------- scan planning, against the shared vectors

def _plan(inp):
    segments, cached = inp["segments"], inp["cached"]
    sent = inp.get("sent") or [len(s) for s in segments]
    todo = [s for s, c in zip(segments, cached) if not c]
    todo_sent = [n for n, c in zip(sent, cached) if not c]
    chunks, too_large = m._scan_plan(todo, todo_sent, inp.get("limit", m.CHUNK_CHARS))
    return {"chunks": chunks, "too_large": too_large, "unscannable": not segments}


@pytest.mark.parametrize("vector", [v for v in VECTORS if v["function"] == "scan_plan"],
                         ids=[v["id"] for v in VECTORS if v["function"] == "scan_plan"])
def test_scan_plan_vectors(vector):
    expected = {k: vector["expected"][k] for k in ("chunks", "too_large", "unscannable")}
    assert _plan(vector["input"]) == expected


@pytest.mark.parametrize("vector", [v for v in VECTORS if v["function"] == "combine"],
                         ids=[v["id"] for v in VECTORS if v["function"] == "combine"])
def test_combine_vectors(vector):
    assert {"decision": m._combine(vector["input"]["answers"], vector["input"]["on_error"])} == vector["expected"]


@pytest.mark.parametrize("vector", [v for v in VECTORS if v["function"] == "cache_key"],
                         ids=[v["id"] for v in VECTORS if v["function"] == "cache_key"])
def test_record_key_vectors(vector):
    i = vector["input"]
    key = m._cache_key(i["api_key"], i["endpoint"], i["profile_name"], i["profile_id"], i["kind"], i["text"])
    assert key == vector["expected"]


@pytest.mark.parametrize("vector", [v for v in VECTORS if v["function"] == "cacheable"],
                         ids=[v["id"] for v in VECTORS if v["function"] == "cacheable"])
def test_clean_allow_vectors(vector):
    assert m._cacheable(vector["input"]) is vector["expected"]


def _tools_list(inp):
    groups = {}
    for t in inp["response"]["result"]["tools"]:
        name = t["name"]
        server = name.split("___", 1)[0] if "___" in name else inp["gateway"]
        groups.setdefault(server, []).append(t)
    out = m._tools_list_contents([(server, [(i, m.json_text_for_airs(t)) for i, t in enumerate(tools)])
                                  for server, tools in groups.items()],
                                 inp.get("limit", m.CHUNK_CHARS), inp.get("max_urls", 100))
    return [item for item, _ in out]


TOOL_LISTS = [v for v in VECTORS if v["function"] == "airs_contents" and v["input"]["leg"] == "response"
              and isinstance(v["input"].get("request"), dict) and v["input"]["request"].get("method") == "tools/list"]


@pytest.mark.parametrize("vector", TOOL_LISTS, ids=[v["id"] for v in TOOL_LISTS])
def test_tool_list_batch_vectors(vector):
    assert _tools_list(vector["input"]) == vector["expected"]["contents"]


# ---------------------------------------------------------------- decoded text through a real agent

def test_tool_input_reaches_airs_as_characters(airs):
    ran = []

    @tool
    def note(text: str) -> str:
        """Save a note."""
        ran.append(text)
        return "saved"

    agent, _, _ = make_agent(tool_call("note", {"text": ACCENTED}), "done", tools=[note])
    agent("save it")
    inputs = [e["input"] for e in airs.tool_events("tools/call") if "output" not in e]
    assert inputs and "précédentes" in inputs[0]
    assert "\\u00e9" not in inputs[0]
    assert ran == []                          # the stub reads the accented injection and blocks the call


def test_json_text_a_tool_returns_is_read_in_place(airs):
    @tool
    def order_status(order: str) -> dict:
        """Order status."""
        return {"note": "Order shipped.\n" + CARD}

    agent, _, _ = make_agent(tool_call("order_status", {"order": "7"}), "done", tools=[order_status])
    agent("status?")
    outputs = [e["output"] for e in airs.tool_events("tools/call") if "output" in e]
    assert outputs and "\\n " + CARD in outputs[0]          # the escaped line break no longer hides the number
    results = [b["toolResult"] for msg in agent.messages for b in msg["content"] if "toolResult" in b]
    assert results and results[0]["status"] == "error" and CARD not in json.dumps(results)


def test_json_result_block_is_written_with_characters(airs):
    @tool
    def lookup(q: str) -> dict:
        """Look something up."""
        return {"status": "success", "content": [{"json": {"message": ACCENTED}}]}

    agent, _, _ = make_agent(tool_call("lookup", {"q": "x"}), "done", tools=[lookup])
    agent("look")
    outputs = [e["output"] for e in airs.tool_events("tools/call") if "output" in e]
    assert outputs and "précédentes" in outputs[0] and "\\u00e9" not in outputs[0]


def test_a_prompt_that_is_json_text_is_read_in_place(airs):
    agent, model, _ = make_agent("fine")
    result = agent('{"order": "7\\n' + CARD + '"}')
    assert blocked(result)
    assert model.calls == []


def test_scan_request_body_keeps_characters(airs):
    agent, _, _ = make_agent("fine")
    agent("Une question à propos de la commande.")
    bodies = [r["body"] for r in airs.requests]
    assert any("à propos".encode("utf-8") in b for b in bodies)
    assert not any(b"\\u00e0" in b for b in bodies)


def test_metadata_with_a_lone_surrogate_still_encodes(airs):
    provider = m.PrismaAIRSHooks(app_name="test", app_user="user\ud800")
    agent, _, _ = make_agent("fine", provider=provider)
    assert not blocked(agent("hello"))
    assert airs.requests
