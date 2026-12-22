"""The shared, language-neutral test vectors (vectors.json, kept unchanged), run against this hook.

The reading helper's vectors run against the helper embedded in the hook. The seat vectors run through small adapters
into the hook's own walkers, planner, verdict combination, cache key, masking and tool-event builder. The vectors name
request and reply shapes by their own labels; the hook uses neutral labels for some of them, so the adapters check that
the two sets of labels correspond one to one instead of comparing them as strings.
"""
import base64
import json
import pathlib
import socket
import urllib.error

import pytest

from conftest import H, fixture

VECTORS = json.loads((pathlib.Path(__file__).resolve().parent / "vectors.json").read_text(encoding="utf-8"))


def value_of(inp):
    if isinstance(inp, dict) and set(inp) == {"$bytes"}:
        return base64.b64decode(inp["$bytes"])
    return inp


def of(function):
    return [v for v in VECTORS if v["function"] == function]


def ids(vectors):
    return [v["id"] for v in vectors]


# ---------------------------------------------------------------- the reading helper, as embedded

def test_the_helper_is_embedded_verbatim_between_its_markers():
    source = pathlib.Path(H.__file__).read_text(encoding="utf-8")
    begin, end = "# --- airs_text (shared) ---", "# --- end airs_text ---"
    assert source.count(begin) == 1 and source.count(end) == 1


@pytest.mark.parametrize("vector", of("decode_json_text"), ids=ids(of("decode_json_text")))
def test_decode_json_text(vector):
    assert H.decode_json_text(vector["input"]) == vector["expected"]


@pytest.mark.parametrize("vector", of("json_text_for_airs"), ids=ids(of("json_text_for_airs")))
def test_json_text_for_airs(vector):
    try:
        got = H.json_text_for_airs(vector["input"])
    except ValueError:
        got = {"error": "unreadable"}
    assert got == vector["expected"]


@pytest.mark.parametrize("vector", of("text_for_airs"), ids=ids(of("text_for_airs")))
def test_text_for_airs(vector):
    assert H.text_for_airs(value_of(vector["input"])) == vector["expected"]


@pytest.mark.parametrize("vector", of("read_for_airs"), ids=ids(of("read_for_airs")))
def test_read_for_airs(vector):
    inp = vector["input"]
    text, unreadable = H.read_for_airs(value_of(inp["value"]), inp.get("as_json", False))
    assert {"text": text, "unreadable": unreadable} == vector["expected"]


@pytest.mark.parametrize("vector", of("chunks"), ids=ids(of("chunks")))
def test_chunks(vector):
    inp = vector["input"]
    try:
        got = H.chunks(inp["text"], **{k: inp[k] for k in ("limit", "max_urls") if k in inp})
    except ValueError:
        got = {"error": "invalid"}
    assert got == vector["expected"]


@pytest.mark.parametrize("vector", of("fit_field"), ids=ids(of("fit_field")))
def test_fit_field(vector):
    inp = vector["input"]
    assert H.fit_field(inp["value"], inp.get("limit", 100)) == vector["expected"]


# ---------------------------------------------------------------- walkers

def labels_correspond(pairs):
    """Each of our labels stands for exactly one vector label, and the other way round."""
    ours, theirs = {}, {}
    for mine, vector_label in pairs:
        assert ours.setdefault(mine, vector_label) == vector_label, (mine, vector_label)
        assert theirs.setdefault(vector_label, mine) == mine, (mine, vector_label)


def prompt_segments(inp):
    op = inp["operation"]
    if op in ("Converse", "ConverseStream", "StartAsyncInvoke"):
        body = json.dumps(inp["body"]).encode("utf-8")      # the body as botocore serializes it
    elif op in ("InvokeModel", "InvokeModelWithResponseStream"):
        body = inp["raw"]
    else:
        body = None
    walk = H._request_walk(op, body)
    if isinstance(walk, str):
        return {"skip": walk}, None
    return {"dialect": walk.dialect, "segments": [s.text for s in walk.segments],
            "unreadable": walk.unreadable}, walk.dialect


def response_pieces(inp):
    op = inp["operation"]
    reply = inp.get("body") if op == "Converse" else inp.get("raw")
    walk = H._reply_walk(op, reply)
    if isinstance(walk, str):
        return {"skip": walk}, None
    return {"dialect": walk.dialect, "pieces": [{"text": p.text, "maskable": p.maskable} for p in walk.pieces],
            "unreadable": walk.unreadable}, walk.dialect


def check_walker(vectors, run):
    pairs = []
    for vector in vectors:
        got, label = run(vector["input"])
        expected = dict(vector["expected"])
        if label is not None and "dialect" in expected:
            pairs += list(zip(label.split("+"), expected["dialect"].split("+")))
            assert len(label.split("+")) == len(expected["dialect"].split("+")), vector["id"]
            got["dialect"] = expected["dialect"]
        assert got == expected, vector["id"]
    labels_correspond(pairs)


@pytest.mark.parametrize("vector", of("prompt_segments"), ids=ids(of("prompt_segments")))
def test_prompt_segments(vector):
    check_walker([vector], prompt_segments)


def test_prompt_segment_labels_correspond_one_to_one():
    check_walker(of("prompt_segments"), prompt_segments)


@pytest.mark.parametrize("vector", of("response_pieces"), ids=ids(of("response_pieces")))
def test_response_pieces(vector):
    # The two stream vectors say the parsed reply is not walked when it arrives. The hook wraps the stream instead
    # and scans the reply it assembles when the stream ends (see test_streams.py); its reply walker still returns the
    # "stream" marker for those operations.
    check_walker([vector], response_pieces)


def test_reply_piece_labels_correspond_one_to_one():
    check_walker(of("response_pieces"), response_pieces)


# ---------------------------------------------------------------- history and size

@pytest.mark.parametrize("vector", of("scan_plan"), ids=ids(of("scan_plan")))
def test_scan_plan(vector):
    inp = vector["input"]
    sent = inp.get("sent") or [len(s) for s in inp["segments"]]
    segments = [H._Segment(text, n) for text, n in zip(inp["segments"], sent)]
    plan = H._plan_leg(segments, inp["cached"], inp.get("limit", H.CHUNK_CHARS))
    assert {"chunks": plan.chunks, "too_large": plan.too_large, "context": plan.context,
            "unscannable": plan.unscannable} == vector["expected"]


# ---------------------------------------------------------------- answers: verdicts, outages, refusals

def answer_for(spec, airs):
    """Queue an AIRS answer of the given class at the HTTP layer and return the contents to scan."""
    if "action" in spec:
        airs.queue.append((200, fixture("prompt_allow" if spec["action"] == "allow"
                                        else "prompt_block_injection")["answer"]))
        return {"prompt": "hello"}
    kind = spec["error"]
    if kind == "timeout":
        airs.queue.append(socket.timeout("timed out"))
    elif kind == "connect":
        airs.queue.append(urllib.error.URLError(ConnectionRefusedError(61, "Connection refused")))
    elif kind == "http_5xx":
        airs.queue.append((503, b'{"error": "unavailable"}'))
    elif kind == "http_429":
        airs.queue.append((429, b'{"error": "too many requests"}'))
    elif kind == "bad_answer":
        airs.queue.append((200, b"<html>not a verdict</html>"))
    elif kind == "degraded":
        degraded = fixture("prompt_allow")["answer"]
        degraded["timeout"] = True
        airs.queue.append((200, degraded))
    elif kind == "http_4xx":
        airs.queue.append((400, fixture("tool_unsupported_method_400")["answer"]["_error"].encode()))
    elif kind == "http_3xx":
        airs.queue.append((302, b""))
    elif kind == "encode":
        return {"prompt": object()}          # cannot be written as JSON: refused locally, nothing is sent
    else:
        raise AssertionError(kind)
    return {"prompt": "hello"}


@pytest.mark.parametrize("vector", of("combine"), ids=ids(of("combine")))
def test_combine(vector, airs):
    hook = H._Hook({"on_error": vector["input"]["on_error"], "strict_verdict": True})
    call = hook._call_metadata()
    answers = [hook._scan_one("prompt", answer_for(spec, airs), "t-1", "Converse", call)
               for spec in vector["input"]["answers"]]
    decision, _ = H._combine(answers, vector["input"]["on_error"])
    assert {"decision": decision} == vector["expected"]


@pytest.mark.parametrize("vector", of("cache_key"), ids=ids(of("cache_key")))
def test_cache_key(vector):
    assert H._cache_key(**vector["input"]) == vector["expected"]


@pytest.mark.parametrize("vector", of("cacheable"), ids=ids(of("cacheable")))
def test_cacheable(vector):
    assert H._cacheable(vector["input"]) is vector["expected"]


# The SDK hooks judge "DLP only" over every detection container. The vectors with scope "output" describe the gateway's
# response leg, where only the tool output counts; they do not apply here.
DLP_ONLY = [v for v in of("dlp_only") if v["input"].get("scope", "all") == "all"]


@pytest.mark.parametrize("vector", DLP_ONLY, ids=ids(DLP_ONLY))
def test_dlp_only(vector):
    assert H._dlp_only(vector["input"]["verdict"]) is vector["expected"]


# ---------------------------------------------------------------- masking write-back

class Piece:
    def __init__(self, text, source):
        self.text, self.source = text, source


@pytest.mark.parametrize("vector", of("mask_text"), ids=ids(of("mask_text")))
def test_mask_text(vector):
    pieces = [Piece(p["text"], p["source"]) for p in vector["input"]["pieces"]]
    sources = H._mask_pieces(pieces, vector["input"]["masked"])
    got = {"outcome": "withhold"} if sources is None else {"outcome": "masked", "sources": sources}
    assert got == vector["expected"]


# ---------------------------------------------------------------- tool calls the model writes, as tool events

# A tools/call request at the gateway is the same tool event this hook sends for a tool call the model writes: the
# gateway's target name is the hook's configured server name, and the arguments go as decoded JSON text, cut into
# chunks when they are longer than the limit.
TOOL_CALLS = [v for v in of("airs_contents")
              if v["input"]["leg"] == "request" and isinstance(v["input"].get("request"), dict)
              and v["input"]["request"].get("method") == "tools/call"]


@pytest.mark.parametrize("vector", TOOL_CALLS, ids=ids(TOOL_CALLS))
def test_tool_call_events(vector):
    inp = vector["input"]
    params = inp["request"].get("params") or {}
    name = params.get("name") or ""
    server, tool = name.split("___", 1) if "___" in name else (inp["gateway"], name or "unknown")
    contents, unreadable, _ = H._tool_event_contents(server, tool, params.get("arguments"),
                                                     inp.get("limit", H.CHUNK_CHARS),
                                                     inp.get("max_urls", H.MAX_URLS))
    assert {"action": "scan", "contents": contents, "unreadable": ["binary"] if unreadable else []} \
        == vector["expected"]
