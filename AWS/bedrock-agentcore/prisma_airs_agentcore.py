"""
Prisma AIRS guard for Amazon Bedrock AgentCore agents.

For Python agents whose loop you write yourself and host on AgentCore Runtime:
the guard scans the four legs of that loop, at the points where you place it:

    before-model   scan the prompt going to the model
    after-model    scan the model's response
    before-tool    scan a tool call's input   (as a tool_event)
    after-tool     scan a tool call's output  (as a tool_event, before the
                   result re-enters the model)

Tools and models an agent reaches through AgentCore Gateway can also be scanned
at the gateway, by an interceptor that sees every call crossing it. The guard
covers what never crosses a gateway: tools that run inside your process and
direct model calls. The Strands Agents integration scans the same legs through
the framework's hooks.

Every value reaches AIRS as the characters it stands for: JSON escapes are read
before a scan, bytes are decoded as UTF-8 (bytes that are not text follow
on_unscannable), long text is scanned in chunks of chunk_chars characters
(20,000 by default), and binary content (a long base64 run, NUL bytes) is cut
out and follows the on_unscannable posture.

The guard pulls the AgentCore request id and session id from the runtime context
when it is available (so a scan in Strata Cloud Manager lines up with an
invocation in the AgentCore logs), and falls back to a generated id off-runtime.

Single file, standard library only, Python 3.10 or later. boto3/Bedrock are only
needed by your agent, not by the guard.

Environment variables (standard Prisma AIRS names):

    PRISMA_AIRS_API_KEY        required   API key from Strata Cloud Manager
    PRISMA_AIRS_PROFILE_NAME   required   security profile name (or pass profile_name=)
    PRISMA_AIRS_URL            optional   regional endpoint, defaults to the US region

Usage (hand-rolled loop):

    from prisma_airs_agentcore import PrismaAirsGuard

    guard = PrismaAirsGuard(app_name="support-agent", agent_arn=MY_AGENT_ARN)

    guard.scan_prompt(user_text)                 # raises PrismaAirsBlocked on block
    reply = model_call(user_text)
    guard.scan_response(reply, prompt=user_text)

    guard.scan_tool_input(name, args)            # before running a tool
    result = run_tool(name, args)
    guard.scan_tool_output(name, args, result)   # before feeding it back to the model

Usage (wrap a tool so both legs are automatic):

    @guard.guard_tool(server_name="crm")
    def read_ticket(ticket_id: str) -> str:
        ...

The wrapper matches the tool it decorates: an async tool is awaited and a
generator tool is drained before the output leg scans, so that leg always sees
what the tool produced rather than a coroutine or generator object.
"""

import asyncio
import concurrent.futures
import functools
import http.client
import inspect
import json
import logging
import os
import time
import urllib.error
import urllib.request
import uuid

logger = logging.getLogger("prisma_airs")
if logger.level == logging.NOTSET:
    logger.setLevel(logging.INFO)

DEFAULT_ENDPOINT = "https://service.api.aisecurity.paloaltonetworks.com"
SCAN_PATH = "/v1/scan/sync/request"

# Repo convention: app_name identifies the integration, and users append their
# own application name after it ("AWS-AgentCore-support-agent").
APP_NAME_PREFIX = "AWS-AgentCore"

# The scan API accepts exactly one tool ecosystem today: "mcp". Every other
# value (agentcore, python, custom, ...) is rejected with HTTP 400
# "unsupported ecosystem" -- measured against the live service, 2026-08-18.
TOOL_ECOSYSTEM = "mcp"

# Size rules. Each chunk is its own scan request. A leg whose text needs more than
# MAX_WINDOWS windows of chunk_chars, or more than MAX_SCANS scans, is not sent:
# it is blocked as too_large, whatever on_unscannable says.
CHUNK_MIN, CHUNK_MAX = 1000, 90000
MAX_WINDOWS = 21
MAX_SCANS = 29
MAX_PARALLEL = 4        # scans of one leg in flight at a time
CONTEXT_CHARS = 2000    # the prompt that rides beside each response chunk ...
CONTEXT_URLS = 10       # ... cut before its 11th URL
META_CHARS = 128        # tool_event server_name / tool_invoked


class PrismaAirsBlocked(Exception):
    """Raised by a guard leg when a scan verdict blocks."""

    def __init__(self, leg, verdict, transaction_id, detail=None):
        self.leg = leg
        self.verdict = verdict
        self.transaction_id = transaction_id
        self.detail = detail or {}
        super().__init__(
            "blocked by Prisma AIRS on the %s leg (category=%s scan_id=%s transaction_id=%s)"
            % (leg, verdict.get("category"), verdict.get("scan_id"), transaction_id)
        )


# --- airs_text (shared) ---
# Decoded text for Prisma AIRS scans, shared verbatim by the Prisma AIRS integrations for AWS.
# Prisma AIRS reads a text exactly as it is written and decodes no JSON escape: a word written right after an
# escaped line break runs into the letter n, and characters written as backslash-u escapes are not read as those
# characters. These functions give AIRS the text as a model reads it: JSON is read in place, the places around
# escapes are read once more, and binary content (a long base64 run, NUL bytes) is cut out and shown as [binary].
# read_for_airs says when anything could not be read, so the caller can apply its unscannable posture.
import hashlib
import json
import math
import re


AROUND = 256            # characters on each side of an escape that are read once more
PASSES = 4              # an escape can itself be written in escapes
MAX_DEPTH = 512         # deeper JSON is not read as JSON
BINARY_RUN = 1024       # a run of base64 characters this long is binary
BINARY = "[binary]"     # what a binary run, or a run of NUL bytes, becomes in the text sent
CHUNK_CHARS = 20000
OVERLAP = 256
MAX_URLS = 100
# the longest value AIRS accepts for each metadata field, in UTF-8 bytes (longer ones get HTTP 400)
FIELD_LIMITS = {"app_user": 100, "app_name": 100, "ai_model": 100, "session_id": 100, "transaction_id": 100,
                "agent_id": 256, "agent_version": 50, "agent_arn": 2048}

# White space (W): exactly str.isspace, spelled out so that every port uses the same characters.
_WHITE = "\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f \x85\xa0\u1680" + "".join(map(chr, range(0x2000, 0x200B))) + \
         "\u2028\u2029\u202f\u205f\u3000"
_RUNS_INTO = '(?=[^%s"\\\\])' % _WHITE                          # a character that would run into an escape's letter
_PAIR = re.compile(r"\\(?:u([0-9a-fA-F]{4})|.)", re.S)          # each escape, left to right
# an escaped control character (a terminal's colour code included,) that the next character would run into.
# "ESC [" and a letter can also start a word, so a code that is only "ESC [" and a letter counts before a digit only.
_SPACE = re.compile(r"(?<!\\)((?:\\\\)*\\(?:(?:[bfnrt]|u00[01][0-9a-fA-F](?!\[))" + _RUNS_INTO +
                    r"|u001[bB]\[(?:[0-?]+[A-Za-z]" + _RUNS_INTO + r"|[A-Za-z](?=[0-9]))))")
_ESCAPE = re.compile(r"(?<!\\)(\\+)(?:u([0-9a-fA-F]{4})|([bfnrt])(?:%s|(?=\\+u))|/)" % _RUNS_INTO)
_SEQUENCE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b[!-/]*[0-~]")
_TO_READ = re.compile("%s|%s" % (_ESCAPE.pattern, _SEQUENCE.pattern))                                 #,
_MARKS = re.compile(r"[\\\x1b\x9b]")                                                                # what makes a text worth reading
_WORD_AND_NUMBER = re.compile(r"(?<=[A-Za-z_])\x9b+(?=[0-9])|(?<=[0-9])\x9b+(?=[A-Za-z_])")
_TOKEN = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|[\[{]|[\]}]', re.S)
_SURROGATE = re.compile("[\ud800-\udfff]")
# a run of base64 characters; a backslash right before a slash counts too, so \/ written inside base64 (JSON's
# escaped slash, in a text that is not read in place) does not break the run.
_BASE64_RUN = re.compile(r"(?<![A-Za-z0-9+/=_-])(?<!\\(?=/))(?:[A-Za-z0-9+/=_-]|\\(?=/)){%d,}" % BINARY_RUN)
_ALNUM = re.compile(r"[A-Za-z0-9]")    # a run must hold a letter or digit to count as binary
_DATA_URI = re.compile(r"[%s]*[Dd][Aa][Tt][Aa]:[^,]{0,200};[Bb][Aa][Ss][Ee]64," % _WHITE)
_NULS = re.compile("\x00+")
_URL = re.compile(r"[Hh][Tt][Tt][Pp][Ss]?://")
_BREAKS = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def read_for_airs(value, as_json: bool = False) -> tuple:
    """(text, unreadable) for any value: text is what text_for_airs gives, or with as_json what
    json_text_for_airs gives; None when nothing of the value can be read as text. unreadable is True when any part
    of the value cannot be read: a binary run or a run of NUL bytes, which the text shows as [binary], a
    data URI, or the whole value. The walkers read every value through this function. Never raises."""
    cut: list = []
    try:
        text = _json_text(value, cut) if as_json else _text(value, cut)
    except Exception:           # nested too deeply, holding itself, or a Python object that has no text
        return None, True
    return text, text is None or bool(cut)


def text_for_airs(value) -> str | None:
    """The text AIRS reads for any value, with binary runs shown as [binary], or None when nothing of the value
    can be read as text. Never raises. It does not say whether anything was cut: walkers use read_for_airs."""
    return read_for_airs(value)[0]


def decode_json_text(text: str) -> str:
    """The reading of a text that may hold JSON: JSON text is read in place and stays JSON, followed by
    the readings of its strings that still hold escapes or terminal sequences; any other text goes as written,
    followed by its readings."""
    if not isinstance(text, str):
        raise TypeError("decode_json_text takes a str")
    if not _MARKS.search(text):
        return _whole(text)
    strings = _json_strings(text) if "\\" in text else None
    if strings is None:
        head, more = _whole(text), _readings(text)
    else:
        head, more = _legible(text), _readings("\n".join(s for s in strings if _MARKS.search(s)))
    return head + "\n" + more if more else head


def json_text_for_airs(value) -> str:
    """Our own JSON text of a value, for tool_event input and output: members sorted, no spaces, non-ASCII as is,
    each string replaced by its reading (binary runs as [binary]), then read in place. Raises ValueError, and only
    ValueError, when nothing of the value can be read: nested more than 512 deep, holding itself, or a Python object
    that has no text. It does not say whether anything was cut: walkers use read_for_airs(value, as_json=True)."""
    text = read_for_airs(value, as_json=True)[0]
    if text is None:
        raise ValueError("a value that cannot be read as text")
    return text


def chunks(text: str, limit: int = CHUNK_CHARS, max_urls: int = MAX_URLS) -> list:
    """Windows of at most `limit` characters and `max_urls` URLs. A window cut by size overlaps the next by
    min(256, limit // 2) characters; a window cut by URLs ends right before the URL that would be one too many."""
    for n in (limit, max_urls):
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            raise ValueError("limit and max_urls must be positive integers")
    if not text:
        return []
    urls = [m.start() for m in _URL.finditer(text)]
    overlap, out, start, u = min(OVERLAP, limit // 2), [], 0, 0
    while True:
        end = min(start + limit, len(text))
        while u < len(urls) and urls[u] < start:
            u += 1
        by_url = u + max_urls < len(urls) and urls[u + max_urls] < end
        if by_url:
            end = urls[u + max_urls]
        if text[start:end].strip(_WHITE):
            out.append(text[start:end])
        if end >= len(text):
            return out
        start = end if by_url else end - overlap


# ---------------------------------------------------------------- reading

def fit_field(value, limit: int = 100) -> str:
    """A metadata value as AIRS accepts it, at most `limit` UTF-8 bytes. A value within the limit is unchanged;
    a longer one becomes its first limit - 17 bytes (cut at a character boundary), "~" and the first 16 hex digits of
    the SHA-256 of its bytes, so it stays readable and distinct. Raises ValueError for a limit under 18."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 18:
        raise ValueError("limit must be an integer of at least 18")
    text = _whole(value if isinstance(value, str) else str(value))
    data = text.encode("utf-8")
    if len(data) <= limit:
        return text
    return data[:limit - 17].decode("utf-8", "ignore") + "~" + hashlib.sha256(data).hexdigest()[:16]


def _whole(text: str) -> str:
    """a surrogate pair becomes its character, a lone surrogate U+FFFD."""
    if not _SURROGATE.search(text):
        return text
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


def _legible(text: str) -> str:
    """JSON text with its escapes read in place. It stays JSON: a quote, a backslash and a control character
    stay escapes, and a space follows an escaped control character that the next character would run into."""
    def character(m):
        if m[1] is None:
            return "/" if m[0] == "\\/" else m[0]
        c = chr(int(m[1], 16))
        return m[0] if c < " " else "\\" + c if c in '"\\' else c
    return _SPACE.sub(r"\1 ", _whole(_PAIR.sub(character, text)))


def _read(m) -> str:
    """what one escape stands for. 1, 2, 4, 8... backslashes are one escape at some depth of JSON in JSON; of any
    other number one backslash is the text's own."""
    n = len(m[1])
    c = chr(int(m[2], 16)) if m[2] else _BREAKS[m[3]] if m[3] else "/"
    return c if n & (n - 1) == 0 else "\\" + c


def _readings(text: str) -> str:
    """the places around the escapes and terminal sequences of a text (256 characters on each side; places
    that meet are one), read pass after pass, every pass kept, then once more without the sequences; "" when there is
    nothing to read."""
    places: list = []
    for m in _TO_READ.finditer(text):
        start, stop = max(0, m.start() - AROUND), m.end() + AROUND
        if places and start <= places[-1][1]:
            places[-1][1] = stop
        else:
            places.append([start, stop])
    near, out = "\n".join(text[a:b] for a, b in places), []
    for _ in range(PASSES):
        near, found = _ESCAPE.subn(_read, near)
        if not found:
            break
        out.append(near)
    if _SEQUENCE.search(near):                  # once more without a terminal's sequences, a word and a number apart
        out.append(_WORD_AND_NUMBER.sub(" ", _SEQUENCE.sub("\x9b", near)).replace("\x9b", ""))
    return _whole("\n".join(out))


def _not_json(name):
    raise ValueError("not JSON: " + name)


def _json_strings(text: str):
    """the strings of a JSON text whose value is an object, an array or a string (names and values, decoded, in
    document order, duplicates included); None for any other text. Numbers of any size are JSON."""
    if text.lstrip(" \t\n\r")[:1] not in ("{", "[", '"'):
        return None
    try:
        json.loads(text, parse_constant=_not_json, parse_int=str)
    except (ValueError, RecursionError):
        return None
    depth, strings = 0, []
    for m in _TOKEN.finditer(text):
        token = m[0]
        if token in ("[", "{"):
            depth += 1
            if depth > MAX_DEPTH:
                return None
        elif token in ("]", "}"):
            depth -= 1
        else:
            strings.append(json.loads(token))
    return strings


# ---------------------------------------------------------------- values, binary and our own JSON

def _text(value, cut: list):
    """The text of any value, binary runs cut, or None when nothing of it can be read."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        value = _bytes_text(value, cut)
        if value is None:
            return None
    elif not isinstance(value, (str, bool, int, float, dict, list, tuple)):
        value = str(value)
    if isinstance(value, str):
        return _cut(decode_json_text(value), cut)
    return _json_text(value, cut)


def _json_text(value, cut: list) -> str:
    """Our own JSON text of a value: canonical, each string replaced by its reading, then read in place."""
    out: list = []
    _write(value, out, 0, cut)
    return _legible("".join(out))


def _cut(text: str, cut: list) -> str:
    """each binary run becomes [binary]; a data URI marks the text unreadable (its payload is cut only as a run).
    A run without a letter or digit (a separator line, a table border) is ordinary text and stays."""
    if _DATA_URI.match(text):
        cut.append("data-uri")
    found = 0

    def one(m):
        nonlocal found
        if not _ALNUM.search(m.group(0)):
            return m.group(0)
        found += 1
        return BINARY

    text = _BASE64_RUN.sub(one, text)
    if found:
        cut.append("run")
    return text


def _bytes_text(data, cut: list) -> str | None:
    """bytes are text when they are valid UTF-8 (a byte order mark is kept); each run of NUL bytes is binary and
    becomes [binary]. None for bytes that are not UTF-8."""
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        return None
    if "\x00" in text:
        cut.append("nul")
        text = _NULS.sub(BINARY, text)
    return text


def _write(value, out: list, depth: int, cut: list) -> None:
    """canonical JSON of a value, each string replaced by its reading."""
    if value is None:
        out.append("null")
    elif isinstance(value, bool):
        out.append("true" if value else "false")
    elif isinstance(value, int):
        out.append(int.__repr__(value))
    elif isinstance(value, float):
        out.append(float.__repr__(value) if math.isfinite(value) else "null")
    elif isinstance(value, str):
        out.append(_literal(value, cut))
    elif isinstance(value, (bytes, bytearray, memoryview)):
        text = _bytes_text(value, cut)
        if text is None:                 # bytes that are not UTF-8 inside a value: one binary run
            cut.append("bytes")
            text = BINARY
        out.append(_literal(text, cut))
    elif isinstance(value, (dict, list, tuple)):
        if depth >= MAX_DEPTH:
            raise ValueError("value nested too deeply")
        if isinstance(value, dict):
            members = sorted(((_name(k), v) for k, v in value.items()), key=lambda kv: kv[0])
            out.append("{")
            for i, (name, v) in enumerate(members):
                out.append("," + _literal(name, cut) + ":" if i else _literal(name, cut) + ":")
                _write(v, out, depth + 1, cut)
            out.append("}")
        else:
            out.append("[")
            for i, v in enumerate(value):
                if i:
                    out.append(",")
                _write(v, out, depth + 1, cut)
            out.append("]")
    else:
        try:
            text = str(value)
        except Exception:
            raise ValueError("a value with no text") from None
        out.append(_literal(text, cut))


def _name(key) -> str:
    """A member name as JSON writes it: a string with its surrogates joined, other keys as Python's json writes
    them."""
    if isinstance(key, str):
        return _whole(key)
    if key is None or isinstance(key, (bool, int, float)):
        out: list = []
        _write(key, out, 0, [])
        return "".join(out)
    return _whole(str(key))


def _literal(s: str, cut: list) -> str:
    """A string's reading, binary runs cut, as a JSON string literal (escaping only quote, backslash and control
    characters)."""
    return json.dumps(_cut(decode_json_text(s), cut), ensure_ascii=False)
# --- end airs_text ---


# --------------------------------------------------------------------------
# runtime context (optional -- present only inside AgentCore)
# --------------------------------------------------------------------------

def _runtime_ids():
    """(request_id, session_id) from the AgentCore runtime context, or (None, None)."""
    try:
        from bedrock_agentcore.runtime import BedrockAgentCoreContext
    except Exception:
        return None, None
    try:
        return BedrockAgentCoreContext.get_request_id(), BedrockAgentCoreContext.get_session_id()
    except Exception:
        return None, None


def _runtime_agent_arn():
    """The runtime's own agent ARN, recovered the way the SDK does -- from
    cloud.resource_id in OTEL_RESOURCE_ATTRIBUTES. Returns None off-runtime.
    (The runtime injects this; there is no BEDROCK_AGENTCORE_AGENT_ARN env var.)"""
    attrs = os.environ.get("OTEL_RESOURCE_ATTRIBUTES", "")
    for pair in attrs.split(","):
        key, _, value = pair.partition("=")
        if key.strip() == "cloud.resource_id" and value.strip():
            arn = value.strip()
            # OTEL sets this to either a runtime ARN or a runtime-endpoint ARN;
            # the SDK normalizes the endpoint form to the plain runtime ARN, and
            # so must we, or an exact-match join on the ARN the AgentCore console
            # shows will miss every scan this guard reports.
            if "/runtime-endpoint/" in arn:
                arn = arn.split("/runtime-endpoint/")[0]
            return arn
    return None


# --------------------------------------------------------------------------
# reading: every value as the characters it stands for
# --------------------------------------------------------------------------

def _blank(text):
    return text is None or not text.replace(BINARY, "").strip(_WHITE)


def _as_sent(value, text):
    """How much of a leg's size a text counts: what was sent before reading, so readings add nothing."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        try:
            value = bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return len(text)
    if isinstance(value, str):
        return min(len(value), len(text))
    return len(text)


def _windows(n, limit):
    step = limit - min(OVERLAP, limit // 2)
    return 1 if n <= limit else 1 + -(-(n - limit) // step)


def _urls(text):
    return len(_URL.findall(text)) if text else 0


def _context(text):
    """The prompt that rides beside each response chunk: its first 2,000 characters, cut before the 11th URL."""
    ctx = text[:CONTEXT_CHARS]
    starts = [m.start() for m in _URL.finditer(ctx)]
    return ctx[:starts[CONTEXT_URLS]] if len(starts) > CONTEXT_URLS else ctx


def _meta_text(value, fallback):
    text = value if isinstance(value, str) and value.strip() else fallback
    return _whole(text)[:META_CHARS]


def _batches(texts, limit, max_urls):
    """JSON arrays of whole items, each at most `limit` characters and `max_urls` URLs; an item too large for a
    batch of its own is cut into chunks."""
    parts, batch, size, urls = [], [], 2, 0
    for text in texts:
        u = _urls(text)
        if len(text) + 2 > limit or u > max_urls:
            if batch:
                parts.append("[" + ",".join(batch) + "]")
            batch, size, urls = [], 2, 0
            parts.extend(chunks(text, limit, max_urls))
            continue
        extra = len(text) + (1 if batch else 0)
        if size + extra > limit or urls + u > max_urls:
            parts.append("[" + ",".join(batch) + "]")
            batch, size, urls, extra = [], 2, 0, len(text)
        batch.append(text)
        size += extra
        urls += u
    if batch:
        parts.append("[" + ",".join(batch) + "]")
    return parts


def _payload(value, limit, max_urls, as_json=None):
    """How a value goes to AIRS: (parts, whole, unreadable).

    parts are the chunks to scan: None when the value is too large to send, [] when nothing of it can be read.
    whole is the full text when it is one chunk. A list (a generator tool's items) goes as JSON arrays of whole
    items; text and JSON text are read in place; anything else is written as JSON (as_json=None decides by
    type, as tool payloads are)."""
    if as_json is None:
        as_json = not isinstance(value, (str, bytes, bytearray, memoryview))
    if as_json and isinstance(value, (list, tuple)):
        texts, unreadable = [], False
        for item in value:
            text, flag = read_for_airs(item, as_json=True)
            unreadable = unreadable or flag
            if text is not None:
                texts.append(text)
        whole = "[" + ",".join(texts) + "]"
        if len(whole) <= limit and _urls(whole) <= max_urls:
            return [whole], whole, unreadable
        if _windows(len(whole), limit) > MAX_WINDOWS:
            return None, None, unreadable
        parts = _batches(texts, limit, max_urls)
        return (parts if len(parts) <= MAX_SCANS else None), None, unreadable
    text, unreadable = read_for_airs(value, as_json=as_json)
    if _blank(text):
        if unreadable:
            return [], None, True           # nothing readable: bytes that are not text, or binary only
        return [text or ""], text or "", False
    if _windows(_as_sent(value, text), limit) > MAX_WINDOWS:
        return None, None, unreadable
    parts = chunks(text, limit, max_urls)
    if not parts or len(parts) > MAX_SCANS:
        return None, None, unreadable
    return parts, (text if len(parts) == 1 else None), unreadable


# --------------------------------------------------------------------------
# the scan call (identical hardening to the other AWS integrations)
# --------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would re-send x-pan-token to whatever host the 3xx names; refuse."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())

# urlopen(timeout=) is a per-recv timeout that resets on every successful read,
# so a peer that trickles bytes can hold the caller far past `timeout`. The body
# is read against one wall-clock deadline, and capped at 10 MB so a runaway
# response cannot be buffered into the agent's memory.
_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_READ_CHUNK = 65536


def _read_bounded(resp, deadline):
    """Read a response body under a total deadline and a size cap.

    read1() hands back whatever one recv delivered, where read() keeps looping
    on the socket until the chunk is full. Taking one recv at a time and
    checking the clock between them is what bounds the whole read to the
    configured timeout plus at most one recv.
    """
    read_once = getattr(resp, "read1", None) or resp.read
    parts = []
    total = 0
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError("AIRS response exceeded the scan deadline")
        part = read_once(_READ_CHUNK)
        if not part:
            return b"".join(parts)
        total += len(part)
        if total > _MAX_RESPONSE_BYTES:
            raise ValueError("AIRS response exceeded %d bytes" % _MAX_RESPONSE_BYTES)
        parts.append(part)


def _utf8(value):
    """Every string of a request, with a lone surrogate (UTF-8 cannot carry one) written as U+FFFD."""
    if isinstance(value, str):
        return _whole(value)
    if isinstance(value, dict):
        return {(_whole(k) if isinstance(k, str) else k): _utf8(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_utf8(v) for v in value]
    return value


_KEY_PLACEHOLDER = "[api key]"
_UNSENDABLE_KEY = "the API key holds characters an HTTP header cannot carry"
_UNBUILT = "the scan request could not be built (check PRISMA_AIRS_URL)"


def _api_key():
    """PRISMA_AIRS_API_KEY with surrounding white space stripped (a .env saved with CRLF line ends, or a secret file
    that ends in a line break, leaves one behind); None when it is not set or blank."""
    return (os.environ.get("PRISMA_AIRS_API_KEY") or "").strip() or None


def _sendable(key):
    """True when an HTTP header can carry the key: no control character, nothing beyond Latin-1."""
    return isinstance(key, str) and all(" " <= c <= "\xff" and not "\x7f" <= c <= "\x9f" for c in key)


def _without_key(text, key=None):
    """Error text with the API key replaced by a placeholder, as written and as a repr quotes it: the backstop that
    keeps the key out of every log line, error and verdict copy, whatever an exception quoted."""
    if not isinstance(text, str):
        return text
    configured = os.environ.get("PRISMA_AIRS_API_KEY") or ""
    for k in (key or "", configured, configured.strip()):
        for form in (k, repr(k)[1:-1]):
            if form.strip():
                text = text.replace(form, _KEY_PLACEHOLDER)
    return text


def _scan(endpoint, api_key, payload, timeout):
    """POST one scan request. Returns (verdict, None, False), or (None, error, refused).

    refused is True for an answer AIRS gave to the request itself -- an HTTP 3xx, or a 4xx other than 429 --
    and for a request that could not be built or encoded here. Content can provoke those, so they block whatever
    on_error says; so does an API key an HTTP header cannot carry. Every other failure (timeout, connection
    failure, HTTP 5xx or 429, an unreadable answer) is an outage and follows on_error.

    No error it reports carries the API key: a key a header cannot carry is refused before anything is built, the
    text of an exception raised while the request is built is never reported, and any other error text has the key
    replaced.
    """
    if not endpoint.lower().startswith("https://"):
        return None, _without_key("refusing non-HTTPS endpoint: %s" % endpoint, api_key), False
    if not _sendable(api_key):
        return None, _UNSENDABLE_KEY, True
    url = endpoint.rstrip("/") + SCAN_PATH
    # One wall-clock budget for the whole call, not one per socket read. Hoisted
    # out of the try so the error path can read its diagnostic body under it too.
    deadline = time.monotonic() + timeout
    try:
        data = json.dumps(_utf8(payload), ensure_ascii=False).encode("utf-8")
    except Exception:
        return None, "scan request could not be encoded", True
    try:
        request = urllib.request.Request(
            url, data=data,
            headers={"Content-Type": "application/json", "x-pan-token": api_key},
            method="POST")
    except Exception:
        return None, _UNBUILT, True
    resp = None
    try:
        resp = _OPENER.open(request, timeout=timeout)
        with resp:
            parsed = json.loads(_read_bounded(resp, deadline).decode("utf-8"))
        if not isinstance(parsed, dict):
            return None, "unexpected scan response shape: %s" % type(parsed).__name__, False
        return parsed, None, False
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = _read_bounded(exc, deadline).decode("utf-8", errors="replace")[:500]
        except Exception:
            pass
        return None, _without_key("HTTP %s from AIRS: %s" % (exc.code, body), api_key), \
            exc.code != 429 and exc.code < 500
    except urllib.error.URLError as exc:
        return None, _without_key("network error reaching AIRS: %s" % exc.reason, api_key), False
    except http.client.InvalidURL:
        return None, _UNBUILT, True
    except ValueError as exc:
        if resp is None:
            # Python's HTTP client checks the request line and each header as it writes them, and its message
            # quotes the value it refused.
            return None, _UNBUILT, True
        return None, _without_key("scan failed: %s" % exc, api_key), False
    except Exception as exc:
        return None, _without_key("scan failed: %s" % exc, api_key), False


def _scan_all(endpoint, api_key, payloads, timeout):
    """Each payload as its own scan request (several in parallel); the answers in payload order."""
    if len(payloads) == 1:
        return [_scan(endpoint, api_key, payloads[0], timeout)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(MAX_PARALLEL, len(payloads))) as pool:
        return list(pool.map(lambda p: _scan(endpoint, api_key, p, timeout), payloads))


# --------------------------------------------------------------------------
# the guard
# --------------------------------------------------------------------------

class PrismaAirsGuard:
    """Scans the four legs of an AgentCore agent loop with Prisma AIRS.

    app_name        appended to "AWS-AgentCore-" in metadata.app_name.
    profile_name    overrides PRISMA_AIRS_PROFILE_NAME.
    profile_id      AI profile UUID; name or id must resolve.
    agent_arn       stamped into metadata.agent_meta.agent_arn.
    agent_id / agent_version  optional agent_meta fields.
    app_user        end-user identity for metadata.app_user (one value per guard).
    ai_model        model id for metadata.ai_model.
    on_error        "block" (default) or "allow" when AIRS is unreachable, times
                    out or answers 5xx or 429. An answer AIRS refuses (3xx, other
                    4xx, such as a rejected key) always blocks.
    on_unscannable  "block" (default) or "allow" when there is no text to scan,
                    or when part of it cannot be read as text (binary content,
                    bytes that are not UTF-8).
    strict_verdict  treat a degraded verdict (detection-service timeout or error,
                    or a populated per-service errors array) as on_error.
    on_verdict      callable(leg, verdict) observer for every scan.
    timeout         seconds per scan call.
    chunk_chars     characters per scan (1,000 to 90,000; default 20,000). Longer
                    text is scanned in several calls, in parallel.

    Each scan_* method returns the verdict dict on allow and raises
    PrismaAirsBlocked on block (unless on_error/on_unscannable relax it).
    """

    def __init__(self, app_name=None, profile_name=None, profile_id=None,
                 agent_arn=None, agent_id=None, agent_version=None,
                 app_user=None, ai_model=None, on_error="block",
                 on_unscannable="block", strict_verdict=False,
                 on_verdict=None, timeout=10.0, chunk_chars=CHUNK_CHARS):
        if on_error not in ("block", "allow"):
            raise ValueError('on_error must be "block" or "allow"')
        if on_unscannable not in ("block", "allow"):
            raise ValueError('on_unscannable must be "block" or "allow"')
        if isinstance(chunk_chars, bool) or not isinstance(chunk_chars, int) \
                or not CHUNK_MIN <= chunk_chars <= CHUNK_MAX:
            raise ValueError("chunk_chars must be an integer from %d to %d" % (CHUNK_MIN, CHUNK_MAX))
        self.app_name = app_name
        self.profile_name = profile_name
        self.profile_id = profile_id
        self.agent_meta = {}
        resolved_arn = agent_arn or _runtime_agent_arn()
        if resolved_arn:
            self.agent_meta["agent_arn"] = resolved_arn
        if agent_id:
            self.agent_meta["agent_id"] = agent_id
        if agent_version:
            self.agent_meta["agent_version"] = agent_version
        self.app_user = app_user
        self.ai_model = ai_model
        self.on_error = on_error
        self.on_unscannable = on_unscannable
        self.strict_verdict = strict_verdict
        self.on_verdict = on_verdict
        self.timeout = timeout
        self.chunk_chars = chunk_chars

    # -- public legs ------------------------------------------------------

    def scan_prompt(self, prompt, session_id=None, transaction_id=None):
        """Scan text bound for the model: the user's turn, and any document, memory or instruction your loop
        adds to it. A string, bytes, or any value (an object or a list is read as its JSON text)."""
        transaction_id, session_id = self._ids(session_id, transaction_id)
        return self._text_leg("prompt", prompt, {}, session_id, transaction_id)

    def scan_response(self, response, prompt=None, context=None,
                      session_id=None, transaction_id=None):
        """Scan the model's reply on its way to the user, with the prompt (its first 2,000 characters) and any
        grounding context beside it."""
        transaction_id, session_id = self._ids(session_id, transaction_id)
        extra = {}
        if prompt:
            text = text_for_airs(prompt)
            if not _blank(text):
                extra["prompt"] = _context(text)
        if context:
            text = text_for_airs(context)
            if not _blank(text):
                extra["context"] = text
        return self._text_leg("response", response, extra, session_id, transaction_id)

    def scan_tool_input(self, tool_name, tool_input, server_name="agent-tools",
                        session_id=None, transaction_id=None):
        return self._tool_leg("tool_input", tool_name, tool_input, None,
                              server_name, session_id, transaction_id)

    def scan_tool_output(self, tool_name, tool_input, tool_output,
                         server_name="agent-tools", session_id=None, transaction_id=None):
        return self._tool_leg("tool_output", tool_name, tool_input, tool_output,
                              server_name, session_id, transaction_id)

    def guard_tool(self, server_name="agent-tools"):
        """Decorator: scan a tool function's input before it runs and its output
        before it returns, so both tool legs are automatic. The wrapper matches
        the tool it decorates -- an async tool is awaited and a generator tool is
        drained before the output leg scans, so that leg never scans a coroutine
        or generator object and reports it as inspected."""
        def decorator(fn):
            try:
                sig = inspect.signature(fn)
            except (ValueError, TypeError):
                sig = None
            tool_name = getattr(fn, "__name__", "tool")

            def bind_input(args, kwargs):
                # Bind to parameter NAMES so the scanned input reads as data
                # ({"ticket_id": "T-1"}), not as Python call structure
                # ({"args": [...], "kwargs": {...}}) -- the latter trips a
                # source-code detector on every guarded call.
                if sig is None:
                    return {"args": list(args), "kwargs": dict(kwargs)}
                try:
                    bound = sig.bind(*args, **kwargs)
                    bound.apply_defaults()
                    tool_input = dict(bound.arguments)
                except TypeError:
                    return {"args": list(args), "kwargs": dict(kwargs)}
                # Drop a receiver (self/cls) so a bound object's repr --
                # possibly carrying connection strings or secrets --
                # never reaches the scan payload or the logs.
                first = next(iter(sig.parameters), None)
                if first in ("self", "cls"):
                    tool_input.pop(first, None)
                return tool_input

            # A scan is a blocking urllib call, so the async wrappers offload it
            # to a worker thread instead of parking the runtime's event loop
            # (asyncio.to_thread carries the context, so the AgentCore request
            # and session ids still resolve inside the scan).
            if inspect.isasyncgenfunction(fn):
                @functools.wraps(fn)
                async def wrapper(*args, **kwargs):
                    tool_input = bind_input(args, kwargs)
                    await asyncio.to_thread(self.scan_tool_input, tool_name, tool_input,
                                            server_name=server_name)
                    items = [item async for item in fn(*args, **kwargs)]
                    await asyncio.to_thread(self.scan_tool_output, tool_name, tool_input,
                                            items, server_name=server_name)
                    for item in items:
                        yield item
            elif inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def wrapper(*args, **kwargs):
                    tool_input = bind_input(args, kwargs)
                    await asyncio.to_thread(self.scan_tool_input, tool_name, tool_input,
                                            server_name=server_name)
                    result = await fn(*args, **kwargs)
                    if _is_lazy(result):
                        return self._unscannable_tool_output(tool_name, result)
                    await asyncio.to_thread(self.scan_tool_output, tool_name, tool_input,
                                            result, server_name=server_name)
                    return result
            elif inspect.isgeneratorfunction(fn):
                @functools.wraps(fn)
                def wrapper(*args, **kwargs):
                    tool_input = bind_input(args, kwargs)
                    self.scan_tool_input(tool_name, tool_input, server_name=server_name)
                    items = list(fn(*args, **kwargs))
                    self.scan_tool_output(tool_name, tool_input, items, server_name=server_name)
                    for item in items:
                        yield item
            else:
                @functools.wraps(fn)
                def wrapper(*args, **kwargs):
                    tool_input = bind_input(args, kwargs)
                    self.scan_tool_input(tool_name, tool_input, server_name=server_name)
                    result = fn(*args, **kwargs)
                    if _is_lazy(result):
                        return self._unscannable_tool_output(tool_name, result)
                    self.scan_tool_output(tool_name, tool_input, result, server_name=server_name)
                    return result
            return wrapper
        return decorator

    # -- internals --------------------------------------------------------

    def _ids(self, session_id, transaction_id):
        rt_request, rt_session = _runtime_ids()
        return (transaction_id or rt_request or str(uuid.uuid4()),
                session_id or rt_session)

    def _metadata(self):
        """The scan request's metadata. Each value is fitted to the length AIRS accepts: a longer one is refused
        (HTTP 400), which blocks."""
        metadata = {"app_name": fit_field("%s-%s" % (APP_NAME_PREFIX, self.app_name)
                                          if self.app_name else APP_NAME_PREFIX, FIELD_LIMITS["app_name"])}
        if self.app_user:
            metadata["app_user"] = fit_field(self.app_user, FIELD_LIMITS["app_user"])
        if self.ai_model:
            metadata["ai_model"] = fit_field(self.ai_model, FIELD_LIMITS["ai_model"])
        if self.agent_meta:
            metadata["agent_meta"] = {k: fit_field(v, FIELD_LIMITS[k]) for k, v in self.agent_meta.items()}
        return metadata

    def _unscannable(self, leg, transaction_id, tool_name=None):
        self._log(leg, "unscannable", transaction_id, 0.0, tool_name=tool_name)
        if self.on_unscannable == "block":
            raise PrismaAirsBlocked(leg, {"action": "block", "category": "unscannable"}, transaction_id,
                                    detail={"tool_name": tool_name} if tool_name else None)
        return None

    def _too_large(self, leg, transaction_id, tool_name=None):
        # Padding is content: a leg too large to scan never picks the posture.
        self._log(leg, "too-large", transaction_id, 0.0, tool_name=tool_name)
        raise PrismaAirsBlocked(leg, {"action": "block", "category": "too_large"}, transaction_id,
                                detail={"tool_name": tool_name} if tool_name else None)

    def _text_leg(self, leg, value, extra, session_id, transaction_id):
        # Each leg is judged on ITS OWN field: a prompt carried as context must
        # not satisfy the response leg's check, or a model turn with no text
        # would be recorded as a response that was scanned and allowed.
        max_urls = max(1, MAX_URLS - sum(_urls(v) for v in extra.values()))
        parts, _, unreadable = _payload(value, self.chunk_chars, max_urls, as_json=False)
        if parts is None:
            return self._too_large(leg, transaction_id)
        if not parts or _blank(parts[0]) or (unreadable and self.on_unscannable == "block"):
            return self._unscannable(leg, transaction_id)
        return self._run(leg, [dict(extra, **{leg: part}) for part in parts], session_id, transaction_id,
                         unreadable=unreadable)

    def _tool_leg(self, leg, tool_name, tool_input, tool_output,
                  server_name, session_id, transaction_id):
        transaction_id, session_id = self._ids(session_id, transaction_id)
        if not isinstance(tool_name, str):
            try:
                tool_name = str(tool_name)
            except Exception:
                tool_name = "tool"
        meta = {
            "ecosystem": TOOL_ECOSYSTEM,   # only "mcp" is accepted by the service
            "method": "tools/call",
            "server_name": _meta_text(server_name, "agent-tools"),
            "tool_invoked": _meta_text(tool_name, "tool"),
        }
        limit = self.chunk_chars
        in_parts, in_whole, in_unreadable = _payload(tool_input, limit, MAX_URLS)
        if tool_output is None:
            # The input leg (or an output leg with no output): the call itself.
            if in_parts is None:
                return self._too_large(leg, transaction_id, tool_name)
            if not in_parts or (in_unreadable and self.on_unscannable == "block"):
                return self._unscannable(leg, transaction_id, tool_name)
            contents = [{"tool_event": {"metadata": meta, "input": part}} for part in in_parts]
            return self._run(leg, contents, session_id, transaction_id, tool_name=tool_name,
                             unreadable=in_unreadable)
        out_parts, _, out_unreadable = _payload(tool_output, limit, MAX_URLS)
        if out_parts is None:
            return self._too_large(leg, transaction_id, tool_name)
        if not out_parts or (out_unreadable and self.on_unscannable == "block"):
            return self._unscannable(leg, transaction_id, tool_name)
        if (len(out_parts) == 1 and in_whole is not None and len(in_whole) + len(out_parts[0]) <= limit
                and _urls(in_whole) + _urls(out_parts[0]) <= MAX_URLS):
            contents = [{"tool_event": {"metadata": meta, "input": in_whole, "output": out_parts[0]}}]
        else:
            # The input leg already judged the call; long output goes without it.
            contents = [{"tool_event": {"metadata": meta, "output": part}} for part in out_parts]
        return self._run(leg, contents, session_id, transaction_id, tool_name=tool_name,
                         unreadable=out_unreadable)

    def _unscannable_tool_output(self, tool_name, result):
        """A tool that handed back a coroutine or a lazy iterator produced
        nothing to scan yet -- it was a callable `inspect` could not classify at
        decoration time. That is unscannable output, not clean output, so it
        follows the on_unscannable posture instead of being scanned as a repr."""
        transaction_id, _ = self._ids(None, None)
        self._log("tool_output", "unscannable", transaction_id, 0.0, tool_name=tool_name)
        if self.on_unscannable == "block":
            # The value is being discarded here, so close what can be closed
            # rather than leave a bare "was never awaited" warning behind it.
            if inspect.iscoroutine(result) or inspect.isgenerator(result):
                result.close()
            raise PrismaAirsBlocked("tool_output",
                                    {"action": "block", "category": "unscannable"},
                                    transaction_id, detail={"tool_name": tool_name})
        return result

    def _run(self, leg, contents, session_id, transaction_id, tool_name=None, unreadable=False):
        """Scan each contents item as its own request and combine the answers: a block verdict wins (the first
        one is reported), then a refusal, then an outage under on_error."""
        api_key = _api_key()
        profile = self.profile_name or os.environ.get("PRISMA_AIRS_PROFILE_NAME")
        endpoint = os.environ.get("PRISMA_AIRS_URL", DEFAULT_ENDPOINT)
        ai_profile = {}
        if self.profile_id:
            ai_profile["profile_id"] = self.profile_id
        if profile:
            ai_profile["profile_name"] = profile
        detail = {"tool_name": tool_name} if tool_name else None
        if not api_key or not ai_profile:
            reason = "PRISMA_AIRS_API_KEY / PRISMA_AIRS_PROFILE_NAME not set"
            self._log(leg, "error", transaction_id, 0.0, error=reason, tool_name=tool_name)
            if self.on_error == "block":
                raise PrismaAirsBlocked(leg, {"action": "block", "category": "airs_error",
                                              "error": reason}, transaction_id, detail=detail)
            return None
        base = {"transaction_id": fit_field(transaction_id, FIELD_LIMITS["transaction_id"]), "ai_profile": ai_profile,
                "metadata": self._metadata()}
        if session_id:
            base["session_id"] = fit_field(session_id, FIELD_LIMITS["session_id"])
        started = time.monotonic()
        answers = _scan_all(endpoint, api_key, [dict(base, contents=[c]) for c in contents], self.timeout)
        elapsed = (time.monotonic() - started) * 1000.0
        verdicts, first_block, refusal, outage = [], None, None, None
        for verdict, error, refused in answers:
            if error is None and "action" not in verdict:
                error = "scan response carries no action verdict"
            action = None
            if error is None:
                action = str(verdict["action"]).lower()
                if action not in ("allow", "block"):
                    error = "unknown scan action %r" % action
            if error is None and self.strict_verdict and action == "allow" and (
                verdict.get("timeout") or verdict.get("error") or verdict.get("errors")
                or str(verdict.get("category", "")).lower() in ("error", "timeout")
            ):
                error = "degraded scan under strict_verdict"
            if error is not None:
                if refused:
                    refusal = refusal or error
                else:
                    outage = outage or error
                continue
            verdicts.append(verdict)
            if action == "block" and first_block is None:
                first_block = verdict
            if self.on_verdict is not None:
                try:
                    self.on_verdict(leg, verdict)
                except Exception as exc:
                    logger.warning("prisma_airs %s", json.dumps(
                        {"warning": "on_verdict callback failed", "error": _without_key(str(exc))}))
        n = len(contents)
        if first_block is not None:
            self._log(leg, "block", transaction_id, elapsed, verdict=first_block, tool_name=tool_name,
                      chunks=n, unreadable=unreadable)
            raise PrismaAirsBlocked(leg, first_block, transaction_id, detail=detail)
        if refusal is not None or outage is not None:
            error = refusal or outage
            self._log(leg, "error", transaction_id, elapsed, error=error, tool_name=tool_name,
                      refused=refusal is not None, chunks=n, unreadable=unreadable)
            if refusal is not None or self.on_error == "block":
                raise PrismaAirsBlocked(leg, {"action": "block", "category": "airs_error",
                                              "error": _without_key(error)}, transaction_id, detail=detail)
            return None
        self._log(leg, "allow", transaction_id, elapsed, verdict=verdicts[0], tool_name=tool_name, chunks=n,
                  scan_ids=[v.get("scan_id") for v in verdicts] if n > 1 else None, unreadable=unreadable)
        return verdicts[0]

    def _log(self, leg, action, transaction_id, elapsed_ms, verdict=None, error=None,
             tool_name=None, refused=False, chunks=None, scan_ids=None, unreadable=False):
        record = {"leg": leg, "action": action, "transaction_id": transaction_id,
                  "ms": round(elapsed_ms, 1)}
        if tool_name:
            record["tool"] = tool_name
        if chunks and chunks > 1:
            record["chunks"] = chunks
        if scan_ids:
            record["scan_ids"] = scan_ids
        if unreadable:
            record["unreadable"] = True     # part of the leg was binary and was sent as [binary]
        if isinstance(verdict, dict):
            record["category"] = verdict.get("category")
            record["scan_id"] = verdict.get("scan_id")
            record["report_id"] = verdict.get("report_id")
            # A degraded-but-HTTP-200 verdict can carry the wrong type in any
            # of these fields, and summarising one for a log line must never
            # break a scan decision: every read is type-guarded, and the block
            # is wrapped, so a malformed verdict cannot raise past the caller's
            # except PrismaAirsBlocked.
            try:
                detected = {}
                for side in ("prompt_detected", "response_detected"):
                    side_map = verdict.get(side)
                    if not isinstance(side_map, dict):
                        continue
                    hits = [k for k, v in side_map.items() if v]
                    if hits:
                        detected[side] = hits
                td = verdict.get("tool_detected")
                if isinstance(td, dict):
                    summary = td.get("summary")
                    threats = summary.get("threats") if isinstance(summary, dict) else None
                    if threats:
                        detected["tool_threats"] = threats
                    if td.get("verdict"):
                        record["tool_verdict"] = td.get("verdict")
                if detected:
                    record["detected"] = detected
            except Exception as exc:
                record["summary_error"] = str(exc)
            if verdict.get("timeout"):
                record["timeout"] = True
            if verdict.get("error"):
                record["error_flag"] = True
        if refused:
            record["refused"] = True
        if error is not None:
            record["error"] = _without_key(error)
        line = "prisma_airs %s" % json.dumps(record, default=str)
        # Neutral outcomes read as INFO: an allow, and unscannable content when
        # the posture lets it through. A block or an error is a WARNING.
        neutral = action == "allow" or (action == "unscannable"
                                        and self.on_unscannable == "allow")
        (logger.info if neutral else logger.warning)(line)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _is_lazy(value):
    """True for a value that has produced nothing to scan yet -- a coroutine, an
    async generator or a generator. Scanning its repr would log an allow for
    output nobody inspected."""
    return (inspect.isawaitable(value) or inspect.isasyncgen(value)
            or inspect.isgenerator(value))
