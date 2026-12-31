"""
Prisma AIRS for the Strands Agents SDK.

One provider scans a Strands agent with Palo Alto Networks Prisma AI Runtime
Security (AIRS). Adding it is one constructor argument:

    from strands import Agent
    from prisma_airs_strands import PrismaAIRSHooks

    agent = Agent(tools=[...], hooks=[PrismaAIRSHooks(app_name="support-agent")])

Where each scan runs, and how a block is enforced:

    new input    BeforeInvocationEvent: the input of an invocation is checked
                 before it is added to the conversation or saved by a session
                 manager. Blocked input is replaced by a placeholder turn, so it
                 never enters either, and the model call ends with the block
                 notice.
    prompt       an InvokeModelStage Wrap middleware: the model input as the
                 model receives it -- the system prompt, every message
                 (retrieved memory, injected context and intervention text
                 included) and the tool specs, sent as a tools/list tool_event.
                 A block ends the model call with a block notice; the model is
                 not called.
    response     AfterModelCallEvent: the reply. This hook permits only `retry`,
                 so a blocked reply is discarded and the model called again, up
                 to `retry_limit`; then the block notice closes the turn and the
                 invocation raises PrismaAirsResponseBlocked, so the next
                 question runs normally. Strands middleware can now replace a
                 reply and hold a stream until a verdict; this provider does not
                 do that yet.
    tool input   BeforeToolCallEvent: a block sets `cancel_tool`.
    tool output  AfterToolCallEvent: a block replaces `result` with an error.

Every text goes to AIRS as the characters it stands for: JSON escapes are read
before a scan, and binary content (a long base64 run, NUL bytes) is cut out and
follows `on_unscannable`. Text bound for the model goes as `prompt` or
`tool_event`; only the reply, which is bound for the user, goes as `response`.
Content already scanned, or produced by the agent itself, is recorded in
`agent.state`, so a long conversation, or one restored by a session manager, is
not sent again. Long text is scanned in chunks; a leg larger than the size cap
is blocked. All scans of one invocation share one transaction id (on AgentCore
Runtime, the runtime's request id).

A provider attached to a Swarm or a Graph covers every member agent; a member
it cannot reach (one that runs elsewhere) fails when the orchestrator is built.
On a BidiAgent the two-way stream is skipped and logged; the tool legs still run.

The prompt leg needs the public middleware of strands-agents 1.62 or later. On
earlier versions it runs on BeforeModelCallEvent and logs a coverage warning:
text that Strands adds after the hooks is then not scanned.

Single file: the scan client is standard library; the Strands hook types are
imported at module load, so the SDK must be installed to import this module.

Environment variables (standard Prisma AIRS names):

    PRISMA_AIRS_API_KEY        required   API key from Strata Cloud Manager
    PRISMA_AIRS_PROFILE_NAME   required   security profile name (or pass profile_name=)
    PRISMA_AIRS_URL            optional   regional endpoint, defaults to the US region
"""

import asyncio
import hashlib
import json
import logging
import os
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
import weakref

from strands.hooks import HookProvider, HookRegistry
from strands.hooks.events import (
    AfterInvocationEvent,
    AfterModelCallEvent,
    AfterToolCallEvent,
    AgentInitializedEvent,
    BeforeInvocationEvent,
    BeforeModelCallEvent,
    BeforeToolCallEvent,
)

try:
    from strands.hooks import HookOrder
except ImportError:  # pragma: no cover - Strands without hook ordering
    HookOrder = None
try:
    from strands.hooks.events import MultiAgentInitializedEvent
except ImportError:  # pragma: no cover - Strands without multi-agent hooks
    MultiAgentInitializedEvent = None
try:  # the public middleware API, strands-agents 1.62 and later
    from strands.middleware import InvokeModelStage, ModelStopReason
except ImportError:  # pragma: no cover - exercised by a test that removes it
    InvokeModelStage = ModelStopReason = None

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


logger = logging.getLogger("prisma_airs")
if logger.level == logging.NOTSET:
    logger.setLevel(logging.INFO)

DEFAULT_ENDPOINT = "https://service.api.aisecurity.paloaltonetworks.com"
SCAN_PATH = "/v1/scan/sync/request"

# Repo convention: app_name identifies the integration, and users append their
# own application name after it ("AWS-Strands-support-agent").
APP_NAME_PREFIX = "AWS-Strands"

# The scan API accepts exactly one tool ecosystem today: "mcp". Every other
# value is rejected HTTP 400 "unsupported ecosystem" (measured live 2026-08-18).
TOOL_ECOSYSTEM = "mcp"

# Bounds on reading a scan response: chunk size, and the largest body accepted
# before the read is abandoned (matching the other AWS integrations).
READ_CHUNK_BYTES = 64 * 1024
MAX_BODY_BYTES = 10 * 1024 * 1024

STATE_KEY = "prisma_airs"        # the record of scanned content, kept in agent.state
RECORD_LIMIT = 4096              # content keys kept in that record, least recently used first out
BLOCKED_LIMIT = 64               # blocked content groups kept in that record
MAX_WINDOWS = 21                 # a leg needing more size windows than this is too large to send
MAX_CHUNKS = 29                  # nor may its text, read, need more scans than this
CHUNK_LIMITS = (1000, 90000)     # the range accepted for chunk_chars
NAME_LIMIT = 128                 # server_name and tool_invoked are cut to this many characters
INPUT_STATE_KEYS = ("prisma_airs_app_user", "prisma_airs_session_id")   # per-call identity in invocation_state

# Scan outcomes that follow on_error: AIRS unreachable or overloaded, an unreadable answer, a degraded verdict
# under strict_verdict, and missing configuration. Any other failure (an HTTP 3xx or 4xx but 429, a request that
# could not be encoded) is a refusal and blocks whatever on_error says.
_FOLLOW_ON_ERROR = frozenset({"timeout", "connect", "http_5xx", "http_429", "bad_answer", "degraded", "config"})
_ZERO_USAGE = {"inputTokens": 0, "outputTokens": 0, "totalTokens": 0}
# The turn that takes the place of blocked input in the conversation.
WITHHELD_TEXT = "[This input was blocked by Prisma AIRS and is not part of the conversation.]"


class PrismaAirsResponseBlocked(Exception):
    """Raised when a model response stays blocked after retry_limit retries.

    The response leg runs on AfterModelCallEvent, which permits only a retry, so
    once retries are exhausted the fail-closed option is to error out.
    """

    def __init__(self, verdict, transaction_id, retries):
        self.verdict = verdict
        self.transaction_id = transaction_id
        self.retries = retries
        super().__init__(
            "model response blocked by Prisma AIRS after %d retries "
            "(category=%s scan_id=%s)"
            % (retries, verdict.get("category"), verdict.get("scan_id"))
        )


# --------------------------------------------------------------------------
# the scan call (identical hardening to the other AWS integrations)
# --------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would re-send x-pan-token to whatever host the 3xx names; refuse."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())

# Fixed sentences for a key that cannot be sent and a request that cannot be built. The HTTP layer quotes a header
# value it refuses, the key included, so its error text is never passed on.
_KEY_UNUSABLE = ("PRISMA_AIRS_API_KEY holds a control character (a line break inside the key, for example) that an "
                 "HTTP header cannot carry; set the key again")
_UNBUILDABLE = ("scan request could not be built: the API key or the endpoint holds a character an HTTP request "
                "cannot carry")
_KEY_MARK = "[api-key]"


def _api_key():
    """PRISMA_AIRS_API_KEY with surrounding white space removed (a .env saved with CRLF line endings, or a secret
    file that ends in a line break, adds a CR or an LF), or None when it is unset or blank."""
    return (os.environ.get("PRISMA_AIRS_API_KEY") or "").strip() or None


def _unusable(key):
    """True when a key holds a control character, which an HTTP header cannot carry."""
    return any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in key or "")


def _scrub(text):
    """text with the API key, as set and as stripped, replaced by a placeholder: a backstop for error text that
    quotes the key (an HTTP error body, a library's message) before it is logged or raised."""
    text = text if isinstance(text, str) else str(text)
    raw = os.environ.get("PRISMA_AIRS_API_KEY") or ""
    for key in sorted({raw, raw.strip()}, key=len, reverse=True):
        if key:
            text = text.replace(key, _KEY_MARK)
    return text


def _read_bounded(resp, deadline):
    """Read a response body under a TOTAL deadline and a size cap.

    `timeout=` bounds one socket read, not the call: a peer that trickles bytes
    resets it on every read and can hold the caller far past the configured
    timeout, so the on_error posture is never reached. Read in chunks, stop the
    moment the deadline has passed, and refuse an oversized body. The chunk read
    is `read1()`, which returns after ONE underlying socket read."""
    read1 = getattr(resp, "read1", None) or resp.read
    parts, total = [], 0
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError("scan deadline exceeded while reading the response body")
        part = read1(READ_CHUNK_BYTES)
        if not part:
            return b"".join(parts)
        total += len(part)
        if total > MAX_BODY_BYTES:
            raise ValueError("scan response body exceeded %d bytes" % MAX_BODY_BYTES)
        parts.append(part)


def _scan(endpoint, api_key, payload, timeout):
    """One sync scan request. Returns (answer, error_class, detail): the parsed answer, or None and the class of
    the failure (see _FOLLOW_ON_ERROR). The request body keeps non-ASCII characters as they are. An error raised
    while the request is built is reported as a fixed sentence (the HTTP layer quotes a header value it refuses,
    the key included), and every other detail has the key scrubbed."""
    if not endpoint.lower().startswith("https://"):
        return None, "config", _scrub("refusing non-HTTPS endpoint: %s" % endpoint)
    url = endpoint.rstrip("/") + SCAN_PATH
    try:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    except Exception as exc:
        return None, "encode", _scrub("scan request could not be encoded: %s" % exc)
    deadline = time.monotonic() + timeout
    try:
        request = urllib.request.Request(
            url, data=data,
            headers={"Content-Type": "application/json", "x-pan-token": api_key},
            method="POST")
    except Exception:
        return None, "encode", _UNBUILDABLE
    try:
        resp = _OPENER.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            # Diagnostic only: one socket read via read1(), never a blocking wait.
            read1 = getattr(exc, "read1", None) or exc.read
            body = read1(4096).decode("utf-8", errors="replace")[:500]
        except Exception:
            pass
        code = exc.code if isinstance(exc.code, int) else 0
        kind = ("http_429" if code == 429 else "http_5xx" if code >= 500
                else "http_3xx" if 300 <= code < 400 else "http_4xx")
        return None, kind, _scrub("HTTP %s from AIRS: %s" % (code, body))
    except urllib.error.URLError as exc:
        kind = "timeout" if isinstance(exc.reason, TimeoutError) else "connect"
        return None, kind, _scrub("network error reaching AIRS: %s" % exc.reason)
    except TimeoutError as exc:
        return None, "timeout", _scrub("scan timed out: %s" % exc)
    except ValueError:
        # Raised while the HTTP request is built: a header value or a URL it cannot carry.
        return None, "encode", _UNBUILDABLE
    except Exception as exc:
        return None, "connect", _scrub("scan failed: %s" % exc)
    try:
        with resp:
            raw = _read_bounded(resp, deadline)
    except TimeoutError as exc:
        return None, "timeout", _scrub("scan timed out: %s" % exc)
    except ValueError as exc:
        return None, "bad_answer", _scrub(exc)
    except Exception as exc:
        return None, "connect", _scrub("scan failed: %s" % exc)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        return None, "bad_answer", "scan response is not JSON"
    if not isinstance(parsed, dict):
        return None, "bad_answer", "unexpected scan response shape: %s" % type(parsed).__name__
    return parsed, None, None


# --------------------------------------------------------------------------
# scan planning: records, outcomes, chunks and tool lists
# --------------------------------------------------------------------------

def _cache_key(api_key, endpoint, profile_name, profile_id, kind, text):
    """The record key of a text: it changes with everything that can change a verdict, and nothing else."""
    fields = (api_key or "", (endpoint or "").rstrip("/"), profile_name or "", profile_id or "", kind, text)
    return hashlib.sha256("\x00".join(fields).encode("utf-8", "surrogatepass")).hexdigest()


def _cacheable(verdict):
    """Only a clean allow is recorded: no block, no error or timeout, no masked copy."""
    v = verdict if isinstance(verdict, dict) else {}
    return (str(v.get("action", "")).lower() == "allow" and v.get("timeout") is not True
            and v.get("error") is not True and not v.get("errors")
            and v.get("category") not in ("error", "timeout") and v.get("masked") is not True
            and "prompt_masked_data" not in v and "response_masked_data" not in v)


def _combine(answers, on_error):
    """The outcome of a leg's scans: any block blocks, then any refusal blocks, then an outage follows on_error."""
    if any(a.get("action") == "block" for a in answers):
        return "block"
    if any("error" in a and a["error"] not in _FOLLOW_ON_ERROR for a in answers):
        return "block"
    if any("error" in a for a in answers):
        return "block" if on_error == "block" else "allow"
    return "allow"


def _windows(n, limit):
    """How many size windows of `limit` characters a text of n characters needs."""
    step = limit - min(OVERLAP, limit // 2)
    return 1 if n <= limit else 1 + -(-(n - limit) // step)


def _scan_plan(segments, sent, limit):
    """(parts, too_large) for the segments a leg sends, joined with LF. `sent` holds each segment's length as it
    was written before reading, so the readings add scans without making a leg too large early."""
    text = "\n".join(segments)
    parts = chunks(text, limit) if text else []
    as_sent = sum(sent) + max(0, len(segments) - 1)
    too_large = bool(segments) and (_windows(as_sent, limit) > MAX_WINDOWS or len(parts) > MAX_CHUNKS)
    return ([] if too_large else parts), too_large


def _url_count(text):
    return len(_URL.findall(text))


def _tools_list_contents(groups, limit=CHUNK_CHARS, max_urls=MAX_URLS):
    """Tool specs as tools/list tool events. groups: [(server_name, [(tag, json_text), ...]), ...]. Per server,
    whole tools are batched into a bare JSON array of at most `limit` characters and `max_urls` URLs; a tool too
    large for a batch of its own goes as prompt chunks. Returns [(contents item, [tags it carries]), ...]."""
    out = []
    for server, tools in groups:
        batch, tags, size, urls = [], [], 0, 0
        for tag, text in tools:
            n = _url_count(text)
            if len(text) + 2 > limit or n > max_urls:
                if batch:
                    out.append((_tools_event(server, batch), tags))
                    batch, tags, size, urls = [], [], 0, 0
                out.extend(({"prompt": part}, [tag]) for part in chunks(text, limit, max_urls))
                continue
            if batch and (size + 1 + len(text) > limit or urls + n > max_urls):
                out.append((_tools_event(server, batch), tags))
                batch, tags, size, urls = [], [], 0, 0
            size = size + 1 + len(text) if batch else 2 + len(text)
            urls += n
            batch.append(text)
            tags.append(tag)
        if batch:
            out.append((_tools_event(server, batch), tags))
    return out


def _tools_event(server, batch):
    return {"tool_event": {"metadata": {"ecosystem": TOOL_ECOSYSTEM, "method": "tools/list",
                                        "server_name": server},
                           "output": "[" + ",".join(batch) + "]"}}


def _blank(text):
    """Empty, white space only, or nothing but [binary] and white space: not scanned."""
    return not text.replace(BINARY, "").strip(_WHITE)


# --------------------------------------------------------------------------
# reading Strands content
# --------------------------------------------------------------------------

class _Pieces:
    """The readable pieces of one segment, its length as written, whether any part of it was unreadable, and the
    kind of content it is, which its record key holds: "prompt" (a user turn, the system prompt, a turn of any other
    role), "assistant" (an assistant turn), "tool_input" (a tool call) or "tool_output" (a tool result). A text
    therefore counts as scanned only where it sits as the same kind: a reply judged as response never stands in for
    the same text sent as a user turn."""

    __slots__ = ("parts", "sent", "unreadable", "kind")

    def __init__(self, kind="prompt"):
        self.parts, self.sent, self.unreadable, self.kind = [], 0, False, kind

    def add(self, value, as_json=False):
        text, cut = read_for_airs(value, as_json=as_json)
        if cut:
            self.unreadable = True
        if text is None or _blank(text):
            return
        self.parts.append(text)
        self.sent += min(len(value), len(text)) if isinstance(value, str) and not as_json else len(text)

    def text(self):
        return "\n".join(self.parts)

    def sent_length(self):
        return self.sent + max(0, len(self.parts) - 1)


def _add_text(value, pieces):
    """A member that must be a string: read it, or mark the segment unreadable; None is absent."""
    if isinstance(value, str):
        pieces.add(value)
    elif value is not None:
        pieces.unreadable = True


def _read_text_items(items, pieces):
    """A list of {"text": ...} items (search result content, citation text)."""
    if items is None:
        return
    if not isinstance(items, (list, tuple)):
        pieces.unreadable = True
        return
    for item in items:
        if isinstance(item, dict) and set(item) == {"text"} and isinstance(item["text"], str):
            pieces.add(item["text"])
        else:
            pieces.unreadable = True


def _read_search_result(value, pieces):
    if not isinstance(value, dict):
        pieces.unreadable = True
        return
    _add_text(value.get("title"), pieces)
    _add_text(value.get("source"), pieces)
    _read_text_items(value.get("content"), pieces)


def _read_document(value, pieces):
    """A document's name and context are read; a text source is read; bytes and locations are unreadable."""
    if not isinstance(value, dict):
        pieces.unreadable = True
        return
    _add_text(value.get("name"), pieces)
    _add_text(value.get("context"), pieces)
    source = value.get("source")
    if source is None:
        return
    if not isinstance(source, dict):
        pieces.unreadable = True
        return
    for name, member in source.items():
        if name == "text" and isinstance(member, str):
            pieces.add(member)
        elif name == "content":
            _read_text_items(member, pieces)
        else:
            pieces.unreadable = True


def _read_citations(value, pieces):
    if not isinstance(value, dict):
        pieces.unreadable = True
        return
    _read_text_items(value.get("content"), pieces)
    citations = value.get("citations")
    if citations is None:
        return
    if not isinstance(citations, (list, tuple)):
        pieces.unreadable = True
        return
    for citation in citations:
        if not isinstance(citation, dict):
            pieces.unreadable = True
            continue
        _add_text(citation.get("title"), pieces)
        _add_text(citation.get("source"), pieces)
        _read_text_items(citation.get("sourceContent"), pieces)
        location = citation.get("location")
        if location is None:
            continue
        if not isinstance(location, dict):
            pieces.unreadable = True
            continue
        for name, member in location.items():
            if name == "web" and isinstance(member, dict):
                _add_text(member.get("url"), pieces)
                _add_text(member.get("domain"), pieces)
            elif name not in ("documentChar", "documentPage", "documentChunk", "searchResultLocation"):
                pieces.unreadable = True


def _read_reasoning(value, pieces):
    """Reasoning text is read; reasoning the provider encrypted, or keeps for itself, is for that provider only."""
    if not isinstance(value, dict):
        pieces.unreadable = True
        return
    for name, member in value.items():
        if name == "reasoningText":
            if isinstance(member, dict):
                _add_text(member.get("text"), pieces)
            else:
                pieces.unreadable = True
        elif name not in ("redactedContent", "providerData"):
            pieces.unreadable = True


def _read_guard(value, pieces):
    if not isinstance(value, dict):
        pieces.unreadable = True
        return
    for name, member in value.items():
        if name == "text" and isinstance(member, dict) and isinstance(member.get("text"), str):
            pieces.add(member["text"])
        else:
            pieces.unreadable = True


def _read_tool_use(value, pieces):
    if not isinstance(value, dict):
        pieces.unreadable = True
        return
    _add_text(value.get("name"), pieces)
    if "input" in value:
        pieces.add(value["input"], as_json=True)
    if value.get("name") is None and "input" not in value:
        pieces.unreadable = True


def _read_tool_result(value, pieces):
    """A tool result's content: text (JSON inside it read in place), json, documents and search results; images,
    video and any member added after this file was written are unreadable."""
    if not isinstance(value, dict):
        pieces.unreadable = True
        return
    content = value.get("content")
    if content is None:
        return
    if not isinstance(content, (list, tuple)):
        pieces.unreadable = True
        return
    for item in content:
        if not isinstance(item, dict):
            pieces.unreadable = True
            continue
        for name, member in item.items():
            if name == "text":
                _add_text(member, pieces)
            elif name == "json":
                pieces.add(member, as_json=True)
            elif name == "document":
                _read_document(member, pieces)
            elif name == "searchResult":
                _read_search_result(member, pieces)
            elif name != "offloaded":
                pieces.unreadable = True


def _read_block(block, main, tools, read_injected=True):
    """One content block. Its text goes to `main`; a toolUse or a toolResult becomes a segment of its own in
    `tools`, so the content the tool legs already scanned is recognised. Anything else is unreadable."""
    if not isinstance(block, dict):
        main.unreadable = True
        return
    for name, value in block.items():
        if name == "text":
            _add_text(value, main)
        elif name in ("toolUse", "toolResult"):
            segment = _Pieces("tool_input" if name == "toolUse" else "tool_output")
            (_read_tool_use if name == "toolUse" else _read_tool_result)(value, segment)
            tools.append(segment)
        elif name == "injected":
            if not isinstance(value, dict) or not isinstance(value.get("text"), str):
                main.unreadable = True
            elif read_injected:
                main.add(value["text"])
        elif name == "summary":
            if not isinstance(value, dict):
                main.unreadable = True
            else:
                _add_text(value.get("text"), main)
        elif name == "searchResult":
            _read_search_result(value, main)
        elif name == "document":
            _read_document(value, main)
        elif name == "citationsContent":
            _read_citations(value, main)
        elif name == "reasoningContent":
            _read_reasoning(value, main)
        elif name == "guardContent":
            _read_guard(value, main)
        elif name not in ("cachePoint", "offloaded"):
            # image, video, audio, or a block type added to the framework after this file was written
            main.unreadable = True


def _message_segments(message, read_injected=True, role=None):
    """[main, one segment per toolUse or toolResult block] of one message. The main segment is of kind "assistant"
    in an assistant turn and "prompt" in any other; `role`, when given, stands for the message's own."""
    if role is None and isinstance(message, dict):
        role = message.get("role")
    main, tools = _Pieces("assistant" if role == "assistant" else "prompt"), []
    if not isinstance(message, dict):
        main.unreadable = True
        return [main]
    content = message.get("content")
    if isinstance(content, str):
        main.add(content)
    elif isinstance(content, (list, tuple)):
        for block in content:
            _read_block(block, main, tools, read_injected)
    elif content is not None:
        main.unreadable = True
    return [main] + tools


def _system_segment(system):
    """The system prompt, a string or blocks of text and cache points."""
    pieces = _Pieces()
    if system is None:
        return pieces
    if isinstance(system, str):
        pieces.add(system)
        return pieces
    if not isinstance(system, (list, tuple)):
        pieces.unreadable = True
        return pieces
    for block in system:
        if not isinstance(block, dict):
            pieces.unreadable = True
            continue
        for name, value in block.items():
            if name == "text":
                _add_text(value, pieces)
            elif name == "guardContent":
                _read_guard(value, pieces)
            elif name != "cachePoint":
                pieces.unreadable = True
    return pieces


def _withheld_input(messages):
    """The input that replaces blocked input: one user turn with a placeholder. Tool results it answered keep their
    ids, so the conversation stays valid, but carry the placeholder instead of their content."""
    results = []
    for message in messages:
        if not isinstance(message, dict) or message.get("role") != "user" \
                or not isinstance(message.get("content"), (list, tuple)):
            continue
        for block in message["content"]:
            if isinstance(block, dict) and isinstance(block.get("toolResult"), dict):
                results.append({"toolResult": {"toolUseId": block["toolResult"].get("toolUseId", ""),
                                               "status": "error", "content": [{"text": WITHHELD_TEXT}]}})
    return [{"role": "user", "content": results or [{"text": WITHHELD_TEXT}]}]


def _tool_spec_value(spec):
    """A tool spec as an MCP tools/list entry: the schemas without their {"json": ...} wrapper."""
    if not isinstance(spec, dict):
        return spec
    value = dict(spec)
    for name in ("inputSchema", "outputSchema"):
        member = value.get(name)
        if isinstance(member, dict) and set(member) == {"json"}:
            value[name] = member["json"]
    return value


def _takes_temporary_messages(model):
    """Whether the model reads every injected block (as a temporary message); otherwise Strands sends it only the
    latest user message's injected text. When the model's capabilities cannot be read, every block is read."""
    try:
        return model.model_info.capabilities.temporary_messages is True
    except Exception:
        return True


def _meta(value):
    """A metadata string, safe to encode."""
    return _whole(str(value))


def _meta_name(value):
    return _meta(value)[:NAME_LIMIT] or "unknown"


def _mcp_identity(tool, name):
    """(server_name, tool_name) for a tool an MCP client provides, else None. The server's own name comes from
    the MCP session when the client keeps it, else the client's name; the tool name is the server's, before any
    prefix the client adds."""
    mcp_tool, client = getattr(tool, "mcp_tool", None), getattr(tool, "mcp_client", None)
    if mcp_tool is None or client is None:
        return None
    server = None
    try:
        info = getattr(getattr(client, "_background_thread_session", None), "server_info", None)
        server = getattr(info, "name", None)
    except Exception:
        server = None
    if not (isinstance(server, str) and server.strip()):
        try:
            server = getattr(client, "client_name", None)
        except Exception:
            server = None
    tool_name = getattr(mcp_tool, "name", None)
    return (server if isinstance(server, str) and server.strip() else None,
            tool_name if isinstance(tool_name, str) and tool_name else name)


def _is_two_way(agent):
    """A Strands BidiAgent: a two-way (voice) stream that fires no model-call events."""
    module = type(agent).__module__ or ""
    return module.startswith(("strands.bidi.", "strands.experimental.bidi."))


# --------------------------------------------------------------------------
# runtime context (optional -- present only inside AgentCore Runtime)
# --------------------------------------------------------------------------

def _runtime_ids():
    """(request_id, session_id) of the AgentCore Runtime request this call serves, or (None, None). Read only when
    the runtime package is already loaded, as it is in an app served by AgentCore Runtime."""
    module = sys.modules.get("bedrock_agentcore.runtime.context")
    context = getattr(module, "BedrockAgentCoreContext", None)
    if context is None:
        return None, None
    try:
        return context.get_request_id(), context.get_session_id()
    except Exception:
        return None, None


def _runtime_agent_arn():
    """The runtime's own agent ARN, from cloud.resource_id in OTEL_RESOURCE_ATTRIBUTES (an endpoint ARN is cut
    to its runtime ARN). None outside AgentCore Runtime."""
    for pair in os.environ.get("OTEL_RESOURCE_ATTRIBUTES", "").split(","):
        key, _, value = pair.partition("=")
        if key.strip() == "cloud.resource_id" and value.strip():
            return value.strip().split("/runtime-endpoint/")[0]
    return None


# --------------------------------------------------------------------------
# the record of scanned content, kept in agent.state
# --------------------------------------------------------------------------

def _load_record(agent):
    """{"seen": {key: seq}, "blocked": [{"keys", "reason"}], "seq": n} from agent.state; empty when absent or
    unreadable. Session managers save agent.state, so the record survives a restore."""
    raw = None
    try:
        state = getattr(agent, "state", None)
        raw = state.get(STATE_KEY) if state is not None else None
    except Exception:
        raw = None
    raw = raw if isinstance(raw, dict) else {}
    seen = raw.get("seen") if isinstance(raw.get("seen"), dict) else {}
    blocked = raw.get("blocked") if isinstance(raw.get("blocked"), list) else []
    seq = raw.get("seq")
    return {
        "seen": {k: v for k, v in seen.items() if isinstance(k, str) and isinstance(v, int)},
        "blocked": [b for b in blocked if isinstance(b, dict) and isinstance(b.get("keys"), list)
                    and b["keys"] and all(isinstance(k, str) for k in b["keys"])
                    and isinstance(b.get("reason"), str)],
        "seq": seq if isinstance(seq, int) and not isinstance(seq, bool) else 0,
    }


def _save_record(agent, record):
    seen = record["seen"]
    if len(seen) > RECORD_LIMIT:
        for key in sorted(seen, key=seen.get)[:len(seen) - RECORD_LIMIT]:
            if seen[key] >= record["seq"]:
                break                       # never forget what the current model input holds
            del seen[key]
    record["blocked"] = record["blocked"][-BLOCKED_LIMIT:]
    try:
        state = getattr(agent, "state", None)
        if state is not None:
            state.set(STATE_KEY, record)
    except Exception as exc:
        logger.warning("prisma_airs %s", json.dumps({"warning": "agent.state not writable", "error": _scrub(exc)}))


# --------------------------------------------------------------------------
# the provider
# --------------------------------------------------------------------------

class PrismaAIRSHooks(HookProvider):
    """A Strands HookProvider that scans an agent with Prisma AIRS: new input, the model input, the response and
    each tool call's input and output.

    app_name         appended to "AWS-Strands-" in metadata.app_name.
    profile_name     overrides PRISMA_AIRS_PROFILE_NAME.
    profile_id       AI profile UUID; name or id must resolve.
    session_id       conversation id for SCM session correlation (default: the AgentCore Runtime session id).
    app_user         end-user identity for metadata.app_user.
    ai_model         model id for metadata.ai_model.
    agent_arn/id/version   optional metadata.agent_meta fields (agent_arn defaults to the AgentCore Runtime ARN).
    on_error         "block" (default) or "allow" when AIRS is unreachable, overloaded or answers unreadably.
                     A refusal (an HTTP 4xx such as a revoked key, a request AIRS will not take) always blocks.
    on_unscannable   "block" (default) or "allow" for content that cannot be read as text.
    strict_verdict   treat a degraded verdict (the timeout/error flags, an error/timeout category, or a populated
                     per-service errors array) as on_error.
    on_verdict       callable(leg, verdict) observer for every scan.
    retry_limit      max response-leg retries before failing closed (default 2).
    tool_server      server_name for tools that do not come from an MCP server (default "strands-tools").
    timeout          seconds per scan call.
    scan_prompt      scan new input and the model input (default True).
    scan_response    scan model replies (default True).
    scan_tool_input  scan each tool call's input (default True).
    scan_tool_output scan each tool call's result (default True).
    scan_tool_specs  scan the tool specs the model receives, as a tools/list tool event (default True).
    chunk_chars      characters per scan when a text is split (default 20,000; 1,000 to 90,000).

    Turn a leg off only where another seat (an AI gateway, an MCP gateway) already scans it.
    """

    def __init__(self, app_name=None, profile_name=None, profile_id=None,
                 session_id=None, app_user=None, ai_model=None,
                 agent_arn=None, agent_id=None, agent_version=None,
                 on_error="block", on_unscannable="block", strict_verdict=False,
                 on_verdict=None, retry_limit=2, tool_server="strands-tools",
                 timeout=10.0, *, scan_prompt=True, scan_response=True, scan_tool_input=True,
                 scan_tool_output=True, scan_tool_specs=True, chunk_chars=CHUNK_CHARS):
        if on_error not in ("block", "allow"):
            raise ValueError('on_error must be "block" or "allow"')
        if on_unscannable not in ("block", "allow"):
            raise ValueError('on_unscannable must be "block" or "allow"')
        switches = {"scan_prompt": scan_prompt, "scan_response": scan_response, "scan_tool_input": scan_tool_input,
                    "scan_tool_output": scan_tool_output, "scan_tool_specs": scan_tool_specs}
        for name, value in switches.items():
            if not isinstance(value, bool):
                raise ValueError("%s must be True or False" % name)
        if isinstance(chunk_chars, bool) or not isinstance(chunk_chars, int) \
                or not CHUNK_LIMITS[0] <= chunk_chars <= CHUNK_LIMITS[1]:
            raise ValueError("chunk_chars must be an integer from %d to %d" % CHUNK_LIMITS)
        self.app_name = app_name
        self.profile_name = profile_name
        self.profile_id = profile_id
        self.session_id = session_id
        self.app_user = app_user
        self.ai_model = ai_model
        self.agent_meta = {}
        if agent_arn:
            self.agent_meta["agent_arn"] = agent_arn
        if agent_id:
            self.agent_meta["agent_id"] = agent_id
        if agent_version:
            self.agent_meta["agent_version"] = agent_version
        self.on_error = on_error
        self.on_unscannable = on_unscannable
        self.strict_verdict = strict_verdict
        self.on_verdict = on_verdict
        self.retry_limit = retry_limit
        self.tool_server = tool_server
        self.timeout = timeout
        self.scan_prompt = scan_prompt
        self.scan_response = scan_response
        self.scan_tool_input = scan_tool_input
        self.scan_tool_output = scan_tool_output
        self.scan_tool_specs = scan_tool_specs
        self.chunk_chars = chunk_chars
        self._lock = threading.Lock()
        self._invocations = weakref.WeakKeyDictionary()     # agent -> this invocation's id, retries, identity
        self._attached = weakref.WeakSet()                   # agents this provider is registered on
        self._wrapped = weakref.WeakSet()                    # agents whose model calls run through the middleware
        self._handler = self._wrap_model                     # one handler object, so the registry can find it

    # -- registration -----------------------------------------------------

    def register_hooks(self, registry: HookRegistry, **kwargs) -> None:
        # The scans run last (HookOrder.SDK_LAST), after every intervention and hook that can rewrite a tool call,
        # a tool result or a reply, so what is scanned is what goes on. A call another hook has already cancelled
        # is not scanned.
        last = {"order": HookOrder.SDK_LAST} if HookOrder is not None else {}
        registry.add_callback(AgentInitializedEvent, self._on_agent_initialized)
        registry.add_callback(BeforeInvocationEvent, self._on_before_invocation, **last)
        registry.add_callback(BeforeModelCallEvent, self._on_before_model, **last)
        registry.add_callback(AfterModelCallEvent, self._on_after_model, **last)
        registry.add_callback(BeforeToolCallEvent, self._on_before_tool, **last)
        registry.add_callback(AfterToolCallEvent, self._on_after_tool, **last)
        registry.add_callback(AfterInvocationEvent, self._on_after_invocation)
        if MultiAgentInitializedEvent is not None:
            registry.add_callback(MultiAgentInitializedEvent, self._on_multi_agent_initialized)

    def _on_agent_initialized(self, event) -> None:
        self._attach(event.agent)

    def _attach(self, agent):
        """Put the prompt leg on the agent's model calls: a Wrap middleware, registered after every plugin the
        agent was built with, so it sees the model input after their changes."""
        with self._lock:
            if agent in self._attached:
                return
            self._attached.add(agent)
        if InvokeModelStage is not None and callable(getattr(agent, "add_middleware", None)):
            try:
                agent.add_middleware(InvokeModelStage, self._handler)
                with self._lock:
                    self._wrapped.add(agent)
                return
            except Exception as exc:
                logger.warning("prisma_airs %s", json.dumps({"warning": "middleware not added", "error": _scrub(exc)}))
        if _is_two_way(agent):
            self._log("prompt", "skipped", None, 0.0,
                      note="skipped-bidi-stream: the two-way stream of a BidiAgent is not scanned; tool calls are")
            return
        logger.warning("prisma_airs %s", json.dumps({
            "warning": "the prompt leg runs on BeforeModelCallEvent: text Strands adds after the hooks (retrieved "
                       "memory, injected context, intervention text) is not scanned; use strands-agents 1.62 or "
                       "later for the middleware"}))

    def _keep_innermost(self, agent):
        """Keep the prompt leg the innermost Wrap middleware, so a Wrap middleware added after the agent was built
        cannot change the model input after the scan. Best effort: Strands keeps its registry private."""
        if agent not in self._wrapped:
            return
        try:
            handlers = agent._middleware_registry._handlers.get(InvokeModelStage)
            mine = [h for h in handlers or [] if getattr(h, "handler", None) is self._handler]
            if not mine:
                return
            last_wrap = max(i for i, h in enumerate(handlers) if getattr(h, "phase", None) == "wrap")
            if handlers.index(mine[-1]) < last_wrap:
                handlers.remove(mine[-1])
                handlers.append(mine[-1])
        except Exception:
            return

    def _on_multi_agent_initialized(self, event) -> None:
        self._cover(getattr(event, "source", None))

    def _cover(self, orchestrator):
        """Attach to every agent of a Swarm or a Graph, nested ones included. A node this provider cannot reach
        (one that runs elsewhere, or keeps no Strands hooks) fails here, before anything runs."""
        from strands.agent import Agent
        try:
            from strands.multiagent.base import MultiAgentBase
        except ImportError:  # pragma: no cover
            MultiAgentBase = None
        agents, problems = [], []

        def walk(owner, path, depth):
            nodes = getattr(owner, "nodes", None)
            if not isinstance(nodes, dict) or not nodes:
                problems.append("%s (no nodes this provider can reach)" % path)
                return
            for node_id, node in nodes.items():
                executor = getattr(node, "executor", None)
                where = "node %r of %s" % (node_id, path)
                if isinstance(executor, Agent):
                    agents.append(executor)
                elif MultiAgentBase is not None and isinstance(executor, MultiAgentBase) and depth < 16:
                    walk(executor, "%s (%s)" % (where, type(executor).__name__), depth + 1)
                else:
                    problems.append("%s (%s)" % (where, type(executor).__name__))

        walk(orchestrator, type(orchestrator).__name__, 0)
        if problems:
            raise TypeError(
                "PrismaAIRSHooks cannot scan %s: such a node runs outside this process or keeps no Strands hooks. "
                "Attach Prisma AIRS where that agent runs, and attach PrismaAIRSHooks to each local Agent instead "
                "of to the orchestrator." % "; ".join(problems))
        for agent in agents:
            with self._lock:
                known = agent in self._attached
            if not known:
                agent.hooks.add_hook(self)
                self._attach(agent)

    # -- per-invocation state ---------------------------------------------

    def _begin(self, agent, invocation_state):
        request_id, session_id = _runtime_ids()
        given = invocation_state if isinstance(invocation_state, dict) else {}
        app_user, conversation = (given.get(k) for k in INPUT_STATE_KEYS)
        invocation = {"transaction_id": request_id or str(uuid.uuid4()), "retries": 0,
                      "runtime_session_id": session_id,
                      "app_user": app_user if isinstance(app_user, str) and app_user else None,
                      "session_id": conversation if isinstance(conversation, str) and conversation else None}
        with self._lock:
            self._invocations[agent] = invocation
        return invocation

    def _invocation(self, agent, keep=False):
        """This invocation's state; outside an invocation (a direct tool call) a fresh one for this call."""
        invocation = self._invocations.get(agent)
        if invocation is None:
            request_id, session_id = _runtime_ids()
            invocation = {"transaction_id": request_id or str(uuid.uuid4()), "retries": 0,
                          "runtime_session_id": session_id, "app_user": None, "session_id": None}
            if keep:
                with self._lock:
                    self._invocations[agent] = invocation
        return invocation

    def _on_after_invocation(self, event) -> None:
        with self._lock:
            self._invocations.pop(event.agent, None)

    # -- the prompt leg -----------------------------------------------------

    async def _on_before_invocation(self, event: BeforeInvocationEvent) -> None:
        agent = event.agent
        self._begin(agent, getattr(event, "invocation_state", None))
        self._attach(agent)                      # a provider added after the agent was built
        if not self.scan_prompt or getattr(event, "cancel", False):
            return
        messages = getattr(event, "messages", None)
        if not isinstance(messages, list) or not messages:
            return
        try:
            segments = [s for message in messages for s in _message_segments(message)]
            reason = await self._judge(agent, segments, (), whole=False, new_input=True)
        except Exception as exc:  # never an exception out of the caller's agent(...) call
            reason = self._unreadable(agent, "prompt", "input could not be read: %s" % exc)
        if reason is not None:
            # The blocked input never enters the conversation, nor any session store: a placeholder turn takes its
            # place, and the model call of this invocation ends with the block notice. (A cancel here would leave
            # two assistant turns next to each other, which some model APIs reject on the next call.)
            event.messages = _withheld_input(messages)
            self._invocation(agent, keep=True)["withheld"] = reason
            self._remember(agent, [s for message in event.messages for s in _message_segments(message)])

    async def _wrap_model(self, context, next_fn):
        """InvokeModelStage Wrap middleware: the model input is scanned as the model receives it."""
        agent = context.agent
        reason = self._invocation(agent, keep=True).pop("withheld", None)     # input blocked before it was added
        if reason is None and (self.scan_prompt or self.scan_tool_specs):
            try:
                reason = await self._model_input(agent, context.system_prompt, context.messages,
                                                 context.tool_specs, context.model)
            except Exception as exc:  # never an exception out of the caller's agent(...) call
                reason = self._unreadable(agent, "prompt", "model input could not be read: %s" % exc)
        if reason is not None:
            message = {"role": "assistant", "content": [{"text": reason}]}
            self._note_notice(agent, reason)
            yield ModelStopReason(stop_reason="end_turn", message=message, usage=dict(_ZERO_USAGE),
                                  metrics={"latencyMs": 0})
            return
        async for event in next_fn(context):
            yield event

    async def _on_before_model(self, event: BeforeModelCallEvent) -> None:
        agent = event.agent
        self._attach(agent)
        if agent in self._wrapped:
            self._keep_innermost(agent)
            return
        # Strands without the middleware API: the prompt leg reads the conversation here instead.
        withheld = self._invocation(agent, keep=True).pop("withheld", None)
        if withheld is not None and not getattr(event, "cancel", False):
            event.cancel = withheld
            self._note_notice(agent, withheld)
            return
        if getattr(event, "cancel", False) or not (self.scan_prompt or self.scan_tool_specs):
            return
        try:
            registry = getattr(agent, "tool_registry", None)
            specs = registry.get_all_tool_specs() if self.scan_tool_specs and registry is not None else []
            system = getattr(agent, "system_prompt_content", None) or getattr(agent, "system_prompt", None)
            reason = await self._model_input(agent, system, getattr(agent, "messages", None), specs,
                                             getattr(agent, "model", None))
        except Exception as exc:
            reason = self._unreadable(agent, "prompt", "model input could not be read: %s" % exc)
        if reason is not None:
            event.cancel = reason
            self._note_notice(agent, reason)

    async def _model_input(self, agent, system, messages, specs, model):
        segments = []
        if self.scan_prompt:
            segments.append(_system_segment(system))
            listed = messages if isinstance(messages, (list, tuple)) else []
            if messages is not None and not isinstance(messages, (list, tuple)):
                segments[0].unreadable = True
            every = _takes_temporary_messages(model)
            latest = max((i for i, msg in enumerate(listed) if isinstance(msg, dict) and msg.get("role") == "user"),
                         default=-1)
            for i, message in enumerate(listed):
                segments.extend(_message_segments(message, read_injected=every or i == latest))
        tools = []
        if self.scan_tool_specs:
            for spec in specs or []:
                name = spec.get("name") if isinstance(spec, dict) else None
                tools.append((self._tool_identity(agent, None, name)[0], spec))
        return await self._judge(agent, segments, tools, whole=self.scan_prompt)

    async def _judge(self, agent, segments, tools, whole, new_input=False):
        """Judge model-bound content. `segments` are message and system prompt segments, `tools` (server, spec)
        pairs. Content already recorded as the same kind (scanned clean, or produced by this agent) is not sent
        again; content in the model input recorded as blocked blocks again without a scan. New input is judged
        afresh, and a block of it is not recorded: blocked new input never enters the conversation, so if it is sent
        again it is scanned again. Returns a block reason, or None."""
        api_key, endpoint, profile_name, profile_id = self._settings()
        record = _load_record(agent)
        seen = record["seen"]
        present, fresh, unreadable = set(), [], False
        for segment in segments:
            unreadable = unreadable or segment.unreadable
            if not segment.parts:
                continue
            key = _cache_key(api_key, endpoint, profile_name, profile_id, segment.kind, segment.text())
            if key not in present and key not in seen:
                fresh.append((key, segment))
            present.add(key)
        listed = []
        for server, spec in tools:
            text, cut = read_for_airs(_tool_spec_value(spec), as_json=True)
            unreadable = unreadable or cut
            if text is None:
                continue
            key = _cache_key(api_key, endpoint, profile_name, profile_id, "tools_list", text)
            if key not in present and key not in seen:
                listed.append((key, server, text))
            present.add(key)
        for entry in [] if new_input else record["blocked"]:
            if set(entry["keys"]) <= present:
                self._touch(agent, present)
                self._log("prompt", "block", self._invocation(agent)["transaction_id"], 0.0,
                          note="content blocked before is still in the model input")
                return entry["reason"]
        if unreadable and self.on_unscannable == "block":
            self._touch(agent, present)
            return self._unreadable(agent, "prompt", "content not readable as text")
        if whole and not unreadable and not any(s.parts for s in segments) and self.on_unscannable == "block":
            return self._unreadable(agent, "prompt", "no text to scan")
        parts, too_large = _scan_plan([s.text() for _, s in fresh], [s.sent_length() for _, s in fresh],
                                      self.chunk_chars)
        if too_large:
            self._touch(agent, present)
            return self._too_large(agent, "prompt")
        groups = {}
        for key, server, text in listed:
            groups.setdefault(server, []).append((key, text))
        items = [("prompt", {"prompt": part}, [k for k, _ in fresh]) for part in parts]
        items += [("tool_specs", item, keys)
                  for item, keys in _tools_list_contents(list(groups.items()), self.chunk_chars, MAX_URLS)]
        if not items:
            self._touch(agent, present)
            return None
        answers = await self._scan_all(agent, [(leg, item) for leg, item, _ in items])
        decision, verdict, leg = self._outcome(answers, [leg for leg, _, _ in items])
        record = _load_record(agent)
        record["seq"] += 1
        for key in present & set(record["seen"]):
            record["seen"][key] = record["seq"]
        reason = None
        if decision == "block":
            reason = self._reason(leg, verdict)
            for (item_leg, _, keys), answer in zip([] if new_input else items, answers):
                if answer.get("action") == "block" and keys \
                        and not any(set(e["keys"]) == set(keys) for e in record["blocked"]):
                    record["blocked"].append({"keys": sorted(set(keys)),
                                              "reason": self._reason(item_leg, answer["verdict"])})
        else:
            dirty = {k for (_, _, keys), answer in zip(items, answers) if not answer.get("clean") for k in keys}
            for _, _, keys in items:
                for key in keys:
                    if key not in dirty:
                        record["seen"][key] = record["seq"]
        _save_record(agent, record)
        return reason

    # -- the response leg ---------------------------------------------------

    async def _on_after_model(self, event: AfterModelCallEvent) -> None:
        try:
            await self._response_leg(event)
        except PrismaAirsResponseBlocked:
            raise
        except Exception as exc:  # a failure inside this leg follows on_unscannable, never a stray exception
            invocation = self._invocation(event.agent, keep=True)
            invocation["retries"] = 0
            if self._unreadable(event.agent, "response", "response could not be read: %s" % exc) is not None:
                raise await self._refused(event.agent, {"action": "block", "category": "unscannable"},
                                          invocation["transaction_id"], 0) from None

    async def _response_leg(self, event):
        agent = event.agent
        invocation = self._invocation(agent, keep=True)
        notice = invocation.pop("notice", None)
        stop = getattr(event, "stop_response", None)
        if stop is None:                   # a failed model call: nothing to scan
            invocation["retries"] = 0
            return
        message = getattr(stop, "message", None)
        if notice is not None and isinstance(message, dict) and message.get("content") == [{"text": notice}]:
            invocation["retries"] = 0      # this provider's own block notice, never scanned
            return
        if getattr(event, "retry", False):
            return                         # another hook already discards this reply
        # The reply is the agent's own assistant turn, whatever its role member says: it is recorded as one, so it
        # never stands in for the same text sent later as a user turn.
        if not self.scan_response:
            self._remember(agent, _message_segments(message, role="assistant"))
            return
        try:
            segments = _message_segments(message, role="assistant")
        except Exception:
            segments = [_Pieces("assistant")]
            segments[0].unreadable = True
        main, has_tool = segments[0], len(segments) > 1
        tid = invocation["transaction_id"]
        if main.unreadable and self.on_unscannable == "block":
            # Content in the reply that cannot be read as text. The same shape would come back on a retry, so
            # this fails closed at once.
            invocation["retries"] = 0
            self._log("response", "unscannable", tid, 0.0, note="content not readable as text")
            raise await self._refused(agent, {"action": "block", "category": "unscannable"}, tid, 0)
        if not main.parts:
            # A tool-use turn carries no text; the tool legs cover it. Skip, do not retry.
            invocation["retries"] = 0
            if not has_tool and not main.unreadable and self.on_unscannable == "block":
                self._log("response", "unscannable", tid, 0.0, note="no text to scan")
                raise await self._refused(agent, {"action": "block", "category": "unscannable"}, tid, 0)
            self._remember(agent, segments)
            return
        parts, too_large = _scan_plan([main.text()], [main.sent_length()], self.chunk_chars)
        if too_large:
            invocation["retries"] = 0
            self._log("response", "block", tid, 0.0, note="too_large")
            raise await self._refused(agent, {"action": "block", "category": "too_large"}, tid, 0)
        answers = await self._scan_all(agent, [("response", {"response": part}) for part in parts])
        decision, verdict, _ = self._outcome(answers, ["response"] * len(parts))
        if decision == "allow":
            invocation["retries"] = 0
            if all(a.get("clean") for a in answers):    # an allow that came from on_error is not recorded
                self._remember(agent, segments)
            return
        # Block: AfterModelCallEvent permits only a retry.
        count = invocation.get("retries", 0) + 1
        if count <= self.retry_limit:
            invocation["retries"] = count
            self._log("response", "retry", tid, 0.0, verdict=verdict,
                      note="retry %d/%d" % (count, self.retry_limit))
            event.retry = True
            return
        # Retries exhausted: fail closed. The blocked message is discarded by the framework and never added to
        # history. `count - 1` is the number of retries actually performed.
        invocation["retries"] = 0
        raise await self._refused(agent, verdict, tid, count - 1)

    async def _refused(self, agent, verdict, transaction_id, retries):
        """The error that ends the invocation when a reply stays blocked, once its turn is closed."""
        await self._close_turn(agent, self._reason("response", verdict))
        return PrismaAirsResponseBlocked(verdict, transaction_id, retries)

    async def _close_turn(self, agent, notice):
        """End the turn of a refused reply with the block notice. The reply itself never entered the conversation, so
        the user's turn is still open: left like that, it would go to the model again with the next question, for the
        same reply to be refused again."""
        messages = getattr(agent, "messages", None)
        if not isinstance(messages, list) or not messages or messages[-1].get("role") != "user":
            return
        message = {"role": "assistant", "content": [{"text": notice}]}
        try:
            add = getattr(agent, "_append_messages", None)      # Strands' own way: a session manager saves it too
            if add is not None:
                await add(message)
        except Exception as exc:  # closing the turn must not hide the block
            logger.warning("prisma_airs %s", json.dumps({"warning": "block notice not saved", "error": _scrub(exc)}))
        if messages[-1].get("role") == "user":
            messages.append(message)
        self._remember(agent, _message_segments(message))

    # -- the tool legs --------------------------------------------------------

    async def _on_before_tool(self, event: BeforeToolCallEvent) -> None:
        if getattr(event, "cancel_tool", False) or not self.scan_tool_input:
            return
        try:
            await self._tool_input_leg(event)
        except Exception as exc:  # a failure inside this leg follows on_unscannable
            reason = self._unreadable(event.agent, "tool_input", "tool input could not be read: %s" % exc)
            if reason is not None:
                event.cancel_tool = reason

    async def _tool_input_leg(self, event):
        agent = event.agent
        tool_use = event.tool_use if isinstance(getattr(event, "tool_use", None), dict) else {}
        name = tool_use.get("name") if isinstance(tool_use.get("name"), str) else "tool"
        server, invoked = self._tool_identity(agent, getattr(event, "selected_tool", None), name)
        arguments = tool_use.get("input")
        text, cut = read_for_airs({} if arguments is None else arguments, as_json=True)
        if text is None or cut:
            if self.on_unscannable == "block":
                event.cancel_tool = self._unreadable(agent, "tool_input", "tool input not readable as text",
                                                     tool=name)
                return
            if text is None:
                return
        parts, too_large = _scan_plan([text], [len(text)], self.chunk_chars)
        if too_large:
            event.cancel_tool = self._too_large(agent, "tool_input", tool=name)
            return
        metadata = {"ecosystem": TOOL_ECOSYSTEM, "method": "tools/call", "server_name": server,
                    "tool_invoked": invoked}
        answers = await self._scan_all(
            agent, [("tool_input", {"tool_event": {"metadata": dict(metadata), "input": part}}) for part in parts],
            tool_name=name)
        decision, verdict, _ = self._outcome(answers, ["tool_input"] * len(parts))
        if decision == "block":
            event.cancel_tool = self._reason("tool_input", verdict, tool=name)
        elif all(a.get("clean") for a in answers):
            self._remember(agent, _message_segments({"content": [{"toolUse": tool_use}]})[1:])

    async def _on_after_tool(self, event: AfterToolCallEvent) -> None:
        try:
            await self._tool_output_leg(event)
        except Exception as exc:  # a failure inside this leg follows on_unscannable
            reason = self._unreadable(event.agent, "tool_output", "tool output could not be read: %s" % exc)
            if reason is not None:
                tool_use = event.tool_use if isinstance(getattr(event, "tool_use", None), dict) else {}
                event.result = self._error_result(tool_use, reason)

    async def _tool_output_leg(self, event):
        agent = event.agent
        if getattr(event, "retry", False):
            return                         # this result is discarded and the tool runs again
        result = getattr(event, "result", None)
        if getattr(event, "cancel_message", None) or not self.scan_tool_output:
            self._remember_result(agent, result)
            return
        tool_use = event.tool_use if isinstance(getattr(event, "tool_use", None), dict) else {}
        name = tool_use.get("name") if isinstance(tool_use.get("name"), str) else "tool"
        server, invoked = self._tool_identity(agent, getattr(event, "selected_tool", None), name)
        pieces = _Pieces()
        try:
            _read_tool_result(result, pieces)
        except Exception:
            pieces.unreadable = True
        if pieces.unreadable and self.on_unscannable == "block":
            # The seat's promise is that a tool output never re-enters the model unscanned, so content that
            # cannot be read as text fails closed by replacing the result.
            self._replace(agent, event, tool_use,
                          self._unreadable(agent, "tool_output", "tool output not readable as text", tool=name))
            return
        if not pieces.parts:
            self._remember_result(agent, result)
            return
        output = pieces.text()
        parts, too_large = _scan_plan([output], [pieces.sent_length()], self.chunk_chars)
        if too_large:
            self._replace(agent, event, tool_use, self._too_large(agent, "tool_output", tool=name))
            return
        arguments = tool_use.get("input")
        given, _ = read_for_airs({} if arguments is None else arguments, as_json=True)
        metadata = {"ecosystem": TOOL_ECOSYSTEM, "method": "tools/call", "server_name": server,
                    "tool_invoked": invoked}
        if given is not None and len(given) + len(output) <= self.chunk_chars \
                and _url_count(given) + _url_count(output) <= MAX_URLS:
            events = [{"metadata": metadata, "input": given, "output": output}]
        else:   # the input was judged on its own leg; the output goes in chunks without it
            events = [{"metadata": dict(metadata), "output": part} for part in parts]
        answers = await self._scan_all(agent, [("tool_output", {"tool_event": e}) for e in events], tool_name=name)
        decision, verdict, _ = self._outcome(answers, ["tool_output"] * len(events))
        if decision == "block":
            # AfterToolCallEvent can replace the result: the blocked output never re-enters the model.
            self._replace(agent, event, tool_use, self._reason("tool_output", verdict, tool=name))
        elif all(a.get("clean") for a in answers):     # an allow that came from on_error is not recorded
            self._remember_result(agent, result)

    def _replace(self, agent, event, tool_use, reason):
        event.result = self._error_result(tool_use, reason)
        self._remember_result(agent, event.result)

    @staticmethod
    def _error_result(tool_use, text):
        return {
            "toolUseId": tool_use.get("toolUseId", ""),
            "status": "error",
            "content": [{"text": text}],
        }

    def _tool_identity(self, agent, tool, name):
        """(server_name, tool_invoked): an MCP tool's server and its own name; tool_server for any other tool."""
        if tool is None and isinstance(name, str):
            registry = getattr(getattr(agent, "tool_registry", None), "registry", None)
            tool = registry.get(name) if isinstance(registry, dict) else None
        identity = _mcp_identity(tool, name)
        server, invoked = identity if identity is not None else (None, name)
        return _meta_name(server or self.tool_server), _meta_name(invoked or "unknown")

    # -- the record -----------------------------------------------------------

    def _remember(self, agent, segments):
        """Record content this agent produced or a leg scanned clean, so the prompt leg does not send it again where
        it sits as the same kind of content."""
        api_key, endpoint, profile_name, profile_id = self._settings()
        record = _load_record(agent)
        for segment in segments:
            if segment.parts:
                key = _cache_key(api_key, endpoint, profile_name, profile_id, segment.kind, segment.text())
                record["seen"][key] = record["seq"]
        _save_record(agent, record)

    def _remember_result(self, agent, result):
        try:
            self._remember(agent, _message_segments({"content": [{"toolResult": result}]})[1:])
        except Exception:
            pass

    def _touch(self, agent, keys):
        record = _load_record(agent)
        record["seq"] += 1
        for key in keys & set(record["seen"]):
            record["seen"][key] = record["seq"]
        _save_record(agent, record)

    def _note_notice(self, agent, reason):
        """This provider's own block notice becomes an assistant turn: recognise it on the response leg and in
        later model input."""
        self._invocation(agent, keep=True)["notice"] = reason
        self._remember(agent, _message_segments({"role": "assistant", "content": [{"text": reason}]}))

    # -- scan plumbing ----------------------------------------------------

    def _settings(self):
        return (_api_key(), os.environ.get("PRISMA_AIRS_URL") or DEFAULT_ENDPOINT,
                self.profile_name or os.environ.get("PRISMA_AIRS_PROFILE_NAME"), self.profile_id)

    def _payload(self, invocation, ai_profile, item):
        """One scan request. Metadata values are fitted to the lengths AIRS accepts: a longer one is refused
        (HTTP 400), which blocks."""
        metadata = {"app_name": fit_field("%s-%s" % (APP_NAME_PREFIX, self.app_name)
                                          if self.app_name else APP_NAME_PREFIX, FIELD_LIMITS["app_name"])}
        app_user = invocation.get("app_user") or self.app_user
        if app_user:
            metadata["app_user"] = fit_field(app_user, FIELD_LIMITS["app_user"])
        if self.ai_model:
            metadata["ai_model"] = fit_field(self.ai_model, FIELD_LIMITS["ai_model"])
        agent_meta = dict(self.agent_meta)
        if "agent_arn" not in agent_meta:
            arn = _runtime_agent_arn()
            if arn:
                agent_meta["agent_arn"] = arn
        if agent_meta:
            metadata["agent_meta"] = {k: fit_field(v, FIELD_LIMITS[k]) for k, v in agent_meta.items()}
        payload = {"transaction_id": fit_field(invocation["transaction_id"], FIELD_LIMITS["transaction_id"]),
                   "ai_profile": dict(ai_profile), "metadata": metadata, "contents": [item]}
        session_id = invocation.get("session_id") or self.session_id or invocation.get("runtime_session_id")
        if session_id:
            payload["session_id"] = fit_field(session_id, FIELD_LIMITS["session_id"])
        return payload

    async def _scan_all(self, agent, items, tool_name=None):
        """Send each contents item as its own scan request (only the last item of a request is scanned), in
        parallel, all under this invocation's transaction id. Returns one answer per item: {"action", "verdict",
        "clean"} or {"error", "detail"}."""
        if not items:
            return []
        api_key, endpoint, profile_name, profile_id = self._settings()
        invocation = self._invocation(agent)
        tid = invocation["transaction_id"]
        ai_profile = {}
        if profile_id:
            ai_profile["profile_id"] = profile_id
        if profile_name:
            ai_profile["profile_name"] = profile_name
        if _unusable(api_key):
            # A key that cannot be sent is refused like a key AIRS rejects: it blocks whatever on_error says.
            self._log(items[0][0], "error", tid, 0.0, error=_KEY_UNUSABLE, tool_name=tool_name)
            return [{"error": "encode", "detail": _KEY_UNUSABLE} for _ in items]
        if not api_key or not ai_profile:
            detail = "PRISMA_AIRS_API_KEY / PRISMA_AIRS_PROFILE_NAME not set"
            self._log(items[0][0], "error", tid, 0.0, error=detail, tool_name=tool_name)
            return [{"error": "config", "detail": detail} for _ in items]
        loop = asyncio.get_running_loop()
        started = time.monotonic()
        # The scan client is blocking urllib. These callbacks run on the caller's event loop, so the scans go to
        # that loop's default executor: the leg still awaits every verdict before returning, but nothing else on
        # the loop is frozen meanwhile.
        results = await asyncio.gather(*[
            loop.run_in_executor(None, _scan, endpoint, api_key, self._payload(invocation, ai_profile, item),
                                 self.timeout)
            for _, item in items])
        elapsed = (time.monotonic() - started) * 1000.0
        answers = []
        for (leg, _), (verdict, error, detail) in zip(items, results):
            action = None
            if error is None:
                action = str(verdict.get("action", "")).lower()
                if "action" not in verdict:
                    error, detail = "bad_answer", "scan response carries no action verdict"
                elif action not in ("allow", "block"):
                    error, detail = "bad_answer", "unknown scan action %r" % action
                elif self.strict_verdict and action == "allow" and (
                        verdict.get("timeout") or verdict.get("error") or verdict.get("errors")
                        or str(verdict.get("category", "")).lower() in ("error", "timeout")):
                    services = verdict.get("errors") if isinstance(verdict.get("errors"), list) else []
                    services = ["%s:%s" % (e.get("feature"), e.get("status")) for e in services
                                if isinstance(e, dict)][:5]
                    error, detail = "degraded", "degraded scan under strict_verdict%s" % (
                        " (%s)" % ",".join(services) if services else "")
            if error is not None:
                self._log(leg, "error", tid, elapsed, error=detail, tool_name=tool_name)
                answers.append({"error": error, "detail": detail})
                continue
            self._log(leg, action, tid, elapsed, verdict=verdict, tool_name=tool_name)
            if self.on_verdict is not None:
                try:
                    self.on_verdict(leg, verdict)
                except Exception as exc:
                    logger.warning("prisma_airs %s", json.dumps(
                        {"warning": "on_verdict callback failed", "error": _scrub(exc)}))
            answers.append({"action": action, "verdict": verdict, "clean": action == "allow" and _cacheable(verdict)})
        return answers

    def _outcome(self, answers, legs):
        """(decision, verdict, leg): the first blocking verdict, else a refusal or an outage as a block verdict
        under its leg, else allow."""
        decision = _combine([{"action": a["action"]} if "action" in a else {"error": a["error"]}
                             for a in answers], self.on_error)
        if decision == "allow":
            return "allow", None, None
        for answer, leg in zip(answers, legs):
            if answer.get("action") == "block":
                return "block", answer["verdict"], leg
        failed = [(a, leg) for a, leg in zip(answers, legs) if "error" in a]
        refused = [(a, leg) for a, leg in failed if a["error"] not in _FOLLOW_ON_ERROR]
        answer, leg = (refused or failed)[0]
        return "block", {"action": "block", "category": "airs_error", "error": answer["detail"]}, leg

    def _unreadable(self, agent, leg, why, tool=None):
        """The on_unscannable posture for content that cannot be read: a block reason, or None under "allow"."""
        tid = self._invocation(agent)["transaction_id"]
        self._log(leg, "unscannable", tid, 0.0, tool_name=tool, note=why)
        if self.on_unscannable != "block":
            return None
        return self._reason(leg, {"action": "block", "category": "unscannable"}, tool=tool)

    def _too_large(self, agent, leg, tool=None):
        """A leg over the size cap is not sent and blocks, whatever on_unscannable says."""
        self._log(leg, "block", self._invocation(agent)["transaction_id"], 0.0, tool_name=tool, note="too_large")
        return self._reason(leg, {"action": "block", "category": "too_large"}, tool=tool)

    def _reason(self, leg, verdict, tool=None):
        detail = "%s scan, category=%s, scan_id=%s" % (
            leg, verdict.get("category"), verdict.get("scan_id"))
        if tool is not None:
            detail += ", tool=%s" % tool
        return "Blocked by Prisma AIRS (%s)." % detail

    @staticmethod
    def _log(leg, action, transaction_id, elapsed_ms, verdict=None, error=None,
             tool_name=None, note=None):
        record = {"leg": leg, "action": action, "transaction_id": transaction_id,
                  "ms": round(elapsed_ms, 1)}
        if tool_name:
            record["tool"] = tool_name
        if note:
            record["note"] = _scrub(note)
        if isinstance(verdict, dict):
            record["category"] = verdict.get("category")
            record["scan_id"] = verdict.get("scan_id")
            record["report_id"] = verdict.get("report_id")
            # A verdict field of an unexpected TYPE is loggable but unreadable:
            # summarising it must never raise out of a scan decision.
            detected = {}
            for side in ("prompt_detected", "response_detected"):
                flags = verdict.get(side)
                hits = [k for k, v in flags.items() if v] if isinstance(flags, dict) else []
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
            if verdict.get("timeout"):
                record["timeout"] = True
            if verdict.get("error"):
                record["error_flag"] = True
        if error is not None:
            record["error"] = _scrub(error)
        line = "prisma_airs %s" % json.dumps(record)
        (logger.info if action in ("allow", "retry") else logger.warning)(line)
