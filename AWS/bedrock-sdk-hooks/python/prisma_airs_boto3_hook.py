"""
Prisma AIRS scan hook for the Amazon Bedrock boto3 client.

Registers on the botocore event system of a client (or of a session, for every
client created from it), so that every Converse, ConverseStream, InvokeModel,
InvokeModelWithResponseStream and StartAsyncInvoke call made through it --
including calls a framework makes on the application's behalf -- is scanned by
Prisma AIRS:

  * before-call   the prompt is scanned; a blocked prompt never leaves the
                  process (the request is not signed, not sent, and never
                  billed -- botocore's request machinery is skipped)
  * after-call    the reply is scanned before the application sees it; a
                  blocked reply is withheld. Each tool call the model writes is
                  also scanned as a tool event. A streamed reply is scanned
                  when the stream ends, or held until the verdict.

JSON escapes are read before a scan, binary content is never sent as text, and
each piece of conversation history is scanned once per protected client. The
hook works alongside Bedrock Guardrails, including a guardrail enforced for an
account or an organization.

Single file, depends only on the standard library plus botocore (which boto3
always brings). Python 3.10 or later.

Environment variables (standard Prisma AIRS names):

    PRISMA_AIRS_API_KEY        required   API key from Strata Cloud Manager
    PRISMA_AIRS_PROFILE_NAME   required   security profile name (or pass profile_name=)
    PRISMA_AIRS_URL            optional   scan host of your deployment profile's region (default: US)

Usage:

    import boto3
    from prisma_airs_boto3_hook import protect_client, scan_context

    bedrock = protect_client(boto3.client("bedrock-runtime"), app_name="support-chat")

    with scan_context(session_id=conversation_id, app_user=user_id):
        bedrock.converse(...)   # scanned, both directions
"""

import bisect
import contextlib
import contextvars
import hashlib
import http.client
import io
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import OrderedDict

from botocore.response import StreamingBody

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
# own application name after it ("AWS-Bedrock-support-chat").
APP_NAME_PREFIX = "AWS-Bedrock"

_HOOK_OPERATIONS = ("Converse", "ConverseStream", "InvokeModel", "InvokeModelWithResponseStream",
                    "StartAsyncInvoke")
_STREAM_OPERATIONS = ("ConverseStream", "InvokeModelWithResponseStream")

# A scan request is at most 2 MB and holds at most 100 URLs, and only its last
# contents item is scanned: long text goes as several requests of at most
# chunk_chars characters each, which also keeps every request far below 2 MB.
MIN_CHUNK_CHARS, MAX_CHUNK_CHARS = 1000, 90000
MAX_LEG_WINDOWS = 21         # a leg longer than 21 windows of chunk_chars is too large to scan
MAX_LEG_CHUNKS = 29          # so is a leg whose decoded text needs more than 29 scans
CONTEXT_CHARS = 2000         # the newest user turn, sent beside the reply as context, is cut to this
CONTEXT_URLS = 10            # and to this many URLs, so a reply chunk keeps the rest of the URL budget
REPLY_MAX_URLS = MAX_URLS - CONTEXT_URLS
CACHE_ENTRIES = 4096         # verdict cache: text keys per protected client
CACHE_SECONDS = 600          # a profile edited in Strata Cloud Manager takes effect within this time
TOOL_ECOSYSTEM = "mcp"       # the only tool ecosystem the scan API accepts
DEFAULT_TOOL_SERVER = "bedrock-tools"
METADATA_CHARS = 128

_UNSCANNABLE = {"action": "block", "category": "unscannable"}
_TOO_LARGE = {"action": "block", "category": "too_large"}


class PrismaAirsBlocked(Exception):
    """Raised to the caller when a scan verdict blocks a model call."""

    def __init__(self, leg, verdict, transaction_id, operation=None):
        self.leg = leg
        self.verdict = verdict
        self.transaction_id = transaction_id
        self.operation = operation
        super().__init__(
            "blocked by Prisma AIRS on the %s leg of %s (category=%s scan_id=%s transaction_id=%s)"
            % (leg, operation or "a Bedrock call", verdict.get("category"),
               verdict.get("scan_id"), transaction_id)
        )


# --------------------------------------------------------------------------
# per-call attribution
# --------------------------------------------------------------------------

_CALL = contextvars.ContextVar("prisma_airs_call", default=None)


@contextlib.contextmanager
def scan_context(session_id=None, app_user=None):
    """Per-call attribution. Calls made inside the block, through any protected
    client, send this session_id and app_user instead of the values the client
    was protected with. A value left as None is inherited from an enclosing
    scan_context, or from the client. A context variable carries the values, so
    each thread and each asyncio task keeps its own."""
    values = dict(_CALL.get() or {})
    if session_id is not None:
        values["session_id"] = session_id
    if app_user is not None:
        values["app_user"] = app_user
    token = _CALL.set(values)
    try:
        yield
    finally:
        _CALL.reset(token)


# --------------------------------------------------------------------------
# reading requests and replies
#
# A walker turns a request or a reply into pieces of text, plus one unreadable
# flag. Every value is read with read_for_airs, so JSON escapes are read and
# binary runs are cut. Everything a walker meets is read, unreadable (the
# on_unscannable posture decides), skipped by name, or a label. Assistant turns
# and tool definitions are not read.
# --------------------------------------------------------------------------

_NOT_JSON = object()


def _not_a_number(name):
    raise ValueError("not JSON: " + name)


def _parse_json(raw):
    """A request or reply body parsed as strict JSON (no NaN or Infinity), or _NOT_JSON. Bytes must be UTF-8."""
    try:
        if isinstance(raw, (bytes, bytearray, memoryview)):
            raw = bytes(raw).decode("utf-8")
        if not isinstance(raw, str):
            return _NOT_JSON
        return json.loads(raw, parse_constant=_not_a_number)
    except (ValueError, RecursionError, UnicodeDecodeError):
        return _NOT_JSON


def _source_text(raw):
    """The characters of a body, for the length the size cap counts; None for bytes that are not UTF-8."""
    if isinstance(raw, str):
        return raw
    try:
        return bytes(raw).decode("utf-8")
    except (TypeError, ValueError):
        return None


def _blank(text):
    """Empty, white space, or nothing but [binary] placeholders and white space: nothing to scan."""
    return not text.replace(BINARY, "").strip()


class _Piece:
    """One piece of text sent for a scan. sent is its length as the caller wrote
    it, which the size cap counts (reading escapes adds no length). source and
    slot say where a masked copy can be written back; only top-level reply text
    has them."""

    __slots__ = ("text", "sent", "source", "slot")

    def __init__(self, text, sent, source=None, slot=None):
        self.text, self.sent, self.source, self.slot = text, sent, source, slot

    @property
    def maskable(self):
        return self.slot is not None


class _Segment:
    """The pieces of one turn joined with line breaks: what the verdict cache keys."""

    __slots__ = ("text", "sent")

    def __init__(self, text, sent):
        self.text, self.sent = text, sent


class _ToolCall:
    """A tool call the model wrote: its name and its arguments (a value, or with as_text JSON text to parse)."""

    __slots__ = ("name", "arguments", "as_text")

    def __init__(self, name, arguments, as_text=False):
        self.name, self.arguments, self.as_text = name, arguments, as_text


class _RequestWalk:
    __slots__ = ("dialect", "segments", "unreadable")

    def __init__(self, dialect, segments, unreadable):
        self.dialect, self.segments, self.unreadable = dialect, segments, unreadable


class _ReplyWalk:
    """The pieces of a reply, its unreadable flag and the tool calls met. failed says the reply could not be walked
    at all, so the tool calls in it are unknown. copies names the members that hold another copy of the reply's text
    (see _copies_of): with any, a masked copy is never written back."""

    __slots__ = ("dialect", "pieces", "unreadable", "calls", "body", "failed", "copies")

    def __init__(self, dialect, pieces, unreadable, calls, body, failed=False, copies=()):
        self.dialect, self.pieces, self.unreadable, self.calls, self.body = dialect, pieces, unreadable, calls, body
        self.failed, self.copies = failed, copies


class _Walk:
    """The pieces of one segment, the unreadable flag, and in replies the tool calls met."""

    def __init__(self, calls=None):
        self.pieces = []
        self.unreadable = False
        self.calls = calls

    def string(self, value, slot=None):
        """A member that must be a string."""
        if not isinstance(value, str):
            self.unreadable = True
        else:
            self.value(value, slot)

    def value(self, value, slot=None, as_json=False):
        """Any value, read with read_for_airs: its flag sets the unreadable flag, and its text is a piece unless
        blank. A piece whose reading cut anything is never maskable."""
        text, unreadable = read_for_airs(value, as_json)
        if unreadable:
            self.unreadable = True
        if text is None or _blank(text):
            return
        sent = min(len(value), len(text)) if isinstance(value, str) and not as_json else len(text)
        if slot is not None and not unreadable:
            self.pieces.append(_Piece(text, sent, value, slot))
        else:
            self.pieces.append(_Piece(text, sent))

    def json(self, value):
        """A JSON member (tool arguments, JSON tool results), read as our own decoded JSON text."""
        self.value(value, as_json=True)

    def bad(self):
        self.unreadable = True

    def call(self, name, arguments, as_text=False):
        if self.calls is not None:
            self.calls.append(_ToolCall(name, arguments, as_text))


class _Segments:
    def __init__(self):
        self.list = []
        self.unreadable = False

    def add(self, w):
        self.unreadable = self.unreadable or w.unreadable
        if w.pieces:
            self.list.append(_Segment("\n".join(p.text for p in w.pieces),
                                      sum(p.sent for p in w.pieces) + len(w.pieces) - 1))

    def one(self, fill):
        w = _Walk()
        fill(w)
        self.add(w)


def _given(d, k):
    """An optional member: null means the same as absent."""
    return isinstance(d, dict) and d.get(k) is not None


def _listed(w, value):
    """The items of a member that must be a list when it holds anything; any other value is unreadable (w.bad()).
    Empty values (null, false, 0, "", {}) hold nothing."""
    if isinstance(value, list):
        return value
    if value:
        w.bad()
    return []


def _text_item(w, item):
    """An item that must be {"text": str} (citations, search results, document content)."""
    if isinstance(item, dict) and set(item) == {"text"}:
        w.string(item["text"])
    else:
        w.bad()


# The members of each Converse union. A member a table does not list (a newer
# API's addition, or one botocore reports as unknown) makes the leg unreadable;
# the members listed beside it are still read.
_CONTENT_BLOCK = frozenset(("text", "toolUse", "toolResult", "document", "searchResult", "citationsContent",
                            "reasoningContent", "guardContent", "toolAddition", "toolRemoval", "cachePoint",
                            "image", "video", "audio"))
_SYSTEM_BLOCK = frozenset(("text", "guardContent", "cachePoint"))
_TOOL_RESULT_BLOCK = frozenset(("text", "json", "document", "searchResult", "image", "video"))
_LOCATION = frozenset(("web", "documentChar", "documentPage", "documentChunk", "searchResultLocation"))


def _converse_document(w, d):
    """A Converse document: name, context, and a text source; bytes and S3 sources are unreadable."""
    if not isinstance(d, dict):
        return w.bad()
    for k in ("name", "context"):
        if _given(d, k):
            w.string(d[k])
    src = d.get("source")
    if not isinstance(src, dict):
        return w.bad()
    if any(k not in ("text", "content") for k in src):
        w.bad()
    if _given(src, "text"):
        w.string(src["text"])
    elif isinstance(src.get("content"), list):
        for item in src["content"]:
            _text_item(w, item)
    else:
        w.bad()


def _search_result(w, sr, typed=False):
    """A search result: title, source, then its passages."""
    if not isinstance(sr, dict):
        return w.bad()
    for k in ("title", "source"):
        if _given(sr, k):
            w.string(sr[k])
    content = sr.get("content")
    if not isinstance(content, list):
        return w.bad()
    for item in content:
        if typed:
            _any_block(w, item)
        else:
            _text_item(w, item)


def _tool_result_item(w, item):
    """One item of a Converse tool result: text (JSON inside text is read in place), JSON, a document or a search
    result. Images and video are unreadable."""
    if not isinstance(item, dict) or not item:
        return w.bad()
    if any(k not in _TOOL_RESULT_BLOCK for k in item):
        w.bad()
    if "text" in item:
        w.string(item["text"])
    elif "json" in item:
        w.json(item["json"])
    elif "document" in item:
        _converse_document(w, item["document"])
    elif "searchResult" in item:
        _search_result(w, item["searchResult"])
    else:
        w.bad()


def _citation(w, c):
    """A citation: title, source, the cited passages, and a web location's URL and domain."""
    if not isinstance(c, dict):
        return w.bad()
    for k in ("title", "source"):
        if _given(c, k):
            w.string(c[k])
    for item in _listed(w, c.get("sourceContent")):
        _text_item(w, item)
    loc = c.get("location")
    if loc is None:
        return
    if not isinstance(loc, dict):
        return w.bad()
    if any(k not in _LOCATION for k in loc):
        w.bad()
    if "web" in loc:
        web = loc["web"]
        if not isinstance(web, dict):
            return w.bad()
        for k in ("url", "domain"):
            if _given(web, k):
                w.string(web[k])


def _converse_block(w, b, top=False):
    """A Converse content block, discriminated by member name."""
    if not isinstance(b, dict) or not b:
        return w.bad()
    if any(k not in _CONTENT_BLOCK for k in b):
        w.bad()
    if "text" in b:
        return w.string(b["text"], slot=(b, "text") if top else None)
    if "toolUse" in b:
        tu = b["toolUse"]
        if not isinstance(tu, dict) or not (_given(tu, "name") or "input" in tu):
            return w.bad()
        if _given(tu, "name"):
            w.string(tu["name"])
        if "input" in tu:
            w.json(tu["input"])
        return w.call(tu.get("name"), tu.get("input"))
    if "toolResult" in b:
        tr = b["toolResult"]
        if not isinstance(tr, dict) or not isinstance(tr.get("content"), list):
            return w.bad()
        for item in tr["content"]:
            _tool_result_item(w, item)
        return None
    if "document" in b:
        return _converse_document(w, b["document"])
    if "searchResult" in b:
        return _search_result(w, b["searchResult"])
    if "citationsContent" in b:
        cc = b["citationsContent"]
        if not isinstance(cc, dict):
            return w.bad()
        for item in _listed(w, cc.get("content")):
            _text_item(w, item)
        for c in _listed(w, cc.get("citations")):
            _citation(w, c)
        return None
    if "reasoningContent" in b:
        rc = b["reasoningContent"]
        if not isinstance(rc, dict) or any(k not in ("reasoningText", "redactedContent") for k in rc):
            return w.bad()
        if "reasoningText" in rc:
            rt = rc["reasoningText"]
            if isinstance(rt, dict):
                w.string(rt.get("text"))
            else:
                w.bad()
        return None                    # redactedContent: ciphertext only the provider reads, skipped
    if "guardContent" in b:
        gc = b["guardContent"]
        if not isinstance(gc, dict) or set(gc) != {"text"} or not isinstance(gc["text"], dict):
            return w.bad()
        return w.string(gc["text"].get("text"))
    for k in ("toolAddition", "toolRemoval"):
        if k in b:
            ref = b[k].get("tool") if isinstance(b[k], dict) else None
            if not isinstance(ref, dict):
                return w.bad()
            for m in ("name", "serverName"):
                if _given(ref, m):
                    w.string(ref[m])
            return None
    if "cachePoint" in b:
        cp = b["cachePoint"]
        if not isinstance(cp, dict) or any(k not in ("type", "ttl") for k in cp):
            w.bad()
        return None
    return w.bad()                     # image, video, audio


def _typed_block(w, b, top=False):
    """A block with a type string: the Messages-API dialect, and the content parts of chat-completions bodies."""
    kind = b["type"]
    if kind == "text":
        w.string(b.get("text"), slot=(b, "text") if top else None)
        for c in _listed(w, b.get("citations")):
            if not isinstance(c, dict):
                w.bad()
            elif _given(c, "cited_text"):
                w.string(c["cited_text"])
    elif kind == "thinking":
        w.string(b.get("thinking"))
    elif kind == "redacted_thinking":
        pass
    elif kind in ("tool_use", "server_tool_use", "mcp_tool_use"):
        if not (_given(b, "name") or "input" in b):
            return w.bad()
        if _given(b, "name"):
            w.string(b["name"])
        if kind == "mcp_tool_use" and _given(b, "server_name"):
            w.string(b["server_name"])
        if "input" in b:
            w.json(b["input"])
        w.call(b.get("name"), b.get("input"))
    elif kind in ("tool_result", "mcp_tool_result"):
        c = b.get("content")
        if isinstance(c, str):
            w.string(c)
        elif isinstance(c, list):
            for item in c:
                _any_block(w, item)
        elif c is not None:
            w.bad()
    elif kind == "document":
        for k in ("title", "context"):
            if _given(b, k):
                w.string(b[k])
        src = b.get("source")
        if not isinstance(src, dict):
            return w.bad()
        if src.get("type") == "text":
            w.string(src.get("data"))
        elif src.get("type") == "content":
            c = src.get("content")
            if isinstance(c, str):
                w.string(c)
            elif isinstance(c, list):
                for item in c:
                    _any_block(w, item)
            else:
                w.bad()
        else:
            w.bad()                    # base64, url, file
    elif kind == "search_result":
        _search_result(w, b, typed=True)
    else:
        w.bad()                        # image, image_url, input_audio, audio, video, file, and any other type
    return None


def _any_block(w, b, top=False):
    if isinstance(b, dict) and isinstance(b.get("type"), str):
        return _typed_block(w, b, top)
    return _converse_block(w, b, top)


def _blocks(w, blocks):
    """Content blocks, each by its kind. A block nested too deeply to walk (tool results inside tool results, hundreds
    of levels down) is unreadable; the blocks beside it and the other turns are still read."""
    for b in blocks:
        try:
            _any_block(w, b)
        except RecursionError:
            w.bad()


def _walk_messages(s, messages):
    """Every message but the assistant's, one segment each."""
    if not isinstance(messages, list):
        s.unreadable = True
        return
    for m in messages:
        if not isinstance(m, dict):
            s.unreadable = True
            continue
        if m.get("role") == "assistant":
            continue
        w = _Walk()
        if _given(m, "name"):          # a chat-completions participant name
            w.string(m["name"])
        content = m.get("content")
        if isinstance(content, str):
            w.string(content)
        elif isinstance(content, list):
            _blocks(w, content)
        else:
            w.bad()
        s.add(w)


def _walk_system(s, system):
    """A system prompt: a string, or blocks."""
    if system is None:
        return
    w = _Walk()
    if isinstance(system, str):
        w.string(system)
    elif isinstance(system, list):
        for b in system:
            if isinstance(b, dict) and not isinstance(b.get("type"), str) and any(k not in _SYSTEM_BLOCK for k in b):
                w.bad()
        _blocks(w, system)
    else:
        w.bad()
    s.add(w)


def _converse_request(body):
    """Converse and ConverseStream: the system prompt, the prompt variables in name order, then every message."""
    s = _Segments()
    _walk_system(s, body.get("system"))
    variables = body.get("promptVariables")
    if variables is not None:
        if not isinstance(variables, dict):
            s.unreadable = True
        else:
            for name in sorted(variables):
                v = variables[name]
                s.one(lambda w, v=v: w.string(v["text"]) if isinstance(v, dict) and set(v) == {"text"} else w.bad())
    if "messages" in body:
        _walk_messages(s, body["messages"])
    return _RequestWalk("converse", s.list, s.unreadable)


# Members the binary sweep leaves out: those skipped on purpose (signatures, ids,
# redacted reasoning) carry base64 by design.
_SKIP_LISTED = frozenset(("redactedContent", "toolUseId", "type", "status", "signature", "qualifiers", "format",
                          "citations", "cache_control", "id", "tool_use_id", "is_error"))


_DONE = object()


def _swept(value, request):
    """True when a string of a body, outside what the walkers skip on purpose, holds a binary run or a data URI, and
    when the body nests more than MAX_DEPTH levels deep (it cannot be checked). It keeps its own stack, one iterator
    per level, rather than recursing: no nesting can exhaust Python's stack and make the walk fail."""
    stack = [iter((value,))]
    while stack:
        node = next(stack[-1], _DONE)
        if node is _DONE:
            stack.pop()
            continue
        if len(stack) - 1 > MAX_DEPTH:
            return True
        if isinstance(node, str):
            if read_for_airs(node)[1]:
                return True
        elif isinstance(node, dict):
            if node.get("type") == "redacted_thinking":
                continue
            if request and node.get("role") in ("assistant", "CHATBOT"):
                continue
            stack.append(v for k, v in node.items() if k not in _SKIP_LISTED)
        elif isinstance(node, list):
            stack.append(iter(node))
    return False


_IMAGE_MEMBERS = frozenset(("image", "images", "inputImage", "conditionImage", "maskImage", "referenceImage",
                            "sourceImage", "video"))


def _present(v):
    return v is not None and v != "" and v != [] and v != {}


def _task_walk(s, node, depth=0):
    """Image and video generation: text members in name order; image members are unreadable."""
    if depth > MAX_DEPTH:
        s.unreadable = True
        return
    if isinstance(node, dict):
        for k in sorted(node):
            v = node[k]
            if k in ("text", "negativeText", "maskPrompt") and isinstance(v, str):
                s.one(lambda w, v=v: w.string(v))
            elif k in _IMAGE_MEMBERS:
                if _present(v):
                    s.unreadable = True
            else:
                _task_walk(s, v, depth + 1)
    elif isinstance(node, list):
        for item in node:
            _task_walk(s, item, depth + 1)


def _messages_walk(s, body):
    """A messages body (the Messages-API and chat-completions dialects, and others)."""
    _walk_system(s, body.get("system"))
    _walk_messages(s, body["messages"])


def _history_walk(s, body):
    """A body with a message and a chat history: preamble, documents, user and tool turns, tool results, message."""
    if _given(body, "preamble"):
        s.one(lambda w: w.string(body["preamble"]))
    lists = {}
    for key in ("documents", "chat_history", "tool_results"):
        value = body.get(key)
        if value is not None and not isinstance(value, list):
            s.unreadable = True
            value = None
        lists[key] = value or []
    for item in lists["documents"]:
        s.one(lambda w, item=item: w.json(item))
    for turn in lists["chat_history"]:
        if not isinstance(turn, dict):
            s.unreadable = True
            continue
        if turn.get("role") == "CHATBOT":
            continue
        w = _Walk()
        if _given(turn, "message"):
            w.string(turn["message"])
        if "tool_results" in turn:
            w.json(turn["tool_results"])
        s.add(w)
    for item in lists["tool_results"]:
        s.one(lambda w, item=item: w.json(item))
    s.one(lambda w: w.string(body["message"]))


def _embed_walk(s, body):
    """An embedding request: each text a segment; inputs items are text or objects of content parts."""
    texts, inputs = body.get("texts"), body.get("inputs")
    for name, value in (("texts", texts), ("inputs", inputs)):
        if value is not None and not isinstance(value, list):
            s.unreadable = True
    for t in texts if isinstance(texts, list) else []:
        s.one(lambda w, t=t: w.string(t))
    for item in inputs if isinstance(inputs, list) else []:
        if isinstance(item, str):
            s.one(lambda w, item=item: w.string(item))
            continue
        w = _Walk()
        content = item.get("content") if isinstance(item, dict) else None
        if not isinstance(content, list):      # an input object needs its content list: null too is unreadable
            w.bad()
            content = []
        _blocks(w, content)
        s.add(w)
    if _present(body.get("images")):
        s.unreadable = True


def _input_text_walk(s, body):
    """A body with inputText: text generation and text embeddings."""
    s.one(lambda w: w.string(body["inputText"]))
    if _present(body.get("inputImage")):
        s.unreadable = True


def _prompt_walk(s, body):
    """A body with a prompt string, then every other string member whose name ends in prompt, in name order."""
    s.one(lambda w: w.string(body["prompt"]))
    for name in sorted(k for k in body if k != "prompt" and k.endswith("prompt") and isinstance(body[k], str)):
        s.one(lambda w, name=name: w.string(body[name]))
    if any(_present(body.get(k)) for k in ("images", "image", "init_image", "mask")):
        s.unreadable = True


_REQUEST_DIALECTS = (
    ("task", lambda b: isinstance(b.get("taskType"), str), _task_walk),
    ("messages", lambda b: isinstance(b.get("messages"), list), _messages_walk),
    ("chat-history", lambda b: isinstance(b.get("message"), str), _history_walk),
    ("embed-texts", lambda b: isinstance(b.get("texts"), list) or isinstance(b.get("inputs"), list), _embed_walk),
    ("input-text", lambda b: isinstance(b.get("inputText"), str), _input_text_walk),
    ("prompt", lambda b: isinstance(b.get("prompt"), str), _prompt_walk),
)


def _invoke_request(body, fallback):
    """Every dialect whose test holds is walked and their segments joined; when none yields anything, fallback()."""
    s, names = _Segments(), []
    for name, test, walk in _REQUEST_DIALECTS:
        if test(body):
            part = _Segments()
            walk(part, body)
            if part.list or part.unreadable:
                names.append(name)
                s.list += part.list
                s.unreadable = s.unreadable or part.unreadable
    if not names:
        return fallback()
    return _RequestWalk("+".join(names), s.list, s.unreadable or _swept(body, True))


def _raw_walk(raw, request=True):
    """A body no dialect matched: its text, read (JSON in place, binary runs cut), as one segment."""
    text, unreadable = read_for_airs(raw)
    body = _parse_json(raw)
    if body is not _NOT_JSON and _swept(body, request):
        unreadable = True
    segments = []
    if text is not None and not _blank(text):
        source = _source_text(raw)
        segments.append(_Segment(text, min(len(source), len(text)) if source is not None else len(text)))
    return _RequestWalk("raw", segments, unreadable)


def _request_walk(operation, body):
    """The prompt leg's segments for a request body, or a skip marker. Never raises."""
    try:
        if operation in _HOOK_OPERATIONS and not isinstance(body, (bytes, bytearray, str)):
            return _RequestWalk("raw", [], True)    # a stream or file object: not read here
        if operation in ("Converse", "ConverseStream"):
            parsed = _parse_json(body)
            if not isinstance(parsed, dict):
                return _RequestWalk("converse", [], True)
            return _converse_request(parsed)
        if operation in ("InvokeModel", "InvokeModelWithResponseStream"):
            parsed = _parse_json(body)
            if not isinstance(parsed, dict):
                return _raw_walk(body)
            return _invoke_request(parsed, lambda: _raw_walk(body))
        if operation == "StartAsyncInvoke":
            parsed = _parse_json(body)
            if not isinstance(parsed, dict):
                return _RequestWalk("raw", [], True)
            model_input = parsed.get("modelInput")

            def fallback():
                text, unreadable = read_for_airs(model_input, as_json=True)
                found = [_Segment(text, len(text))] if text is not None and not _blank(text) else []
                return _RequestWalk("raw", found, unreadable)
            return _invoke_request(model_input, fallback) if isinstance(model_input, dict) else fallback()
        if operation == "InvokeModelWithBidirectionalStream":
            return "operation"
        return "untouched"
    except Exception:
        return _RequestWalk("raw", [], True)


def _all_hold(items, *names):
    """A non-empty list of objects that each hold one of these members."""
    return bool(items) and all(isinstance(i, dict) and any(n in i for n in names) for i in items)


def _each(w, items, member):
    for item in items:
        if isinstance(item, dict):
            w.string(item.get(member), slot=(item, member))
        else:
            w.bad()


def _strings_held(w, value):
    """Every string a value holds, each read as reply text: an object's members in name order, a list's items in
    order. Member names, numbers, true, false and null hold no text. A value nested more than MAX_DEPTH levels deep
    is unreadable. The walk keeps its own stack, so no nesting can exhaust Python's."""
    stack = [iter((value,))]
    while stack:
        node = next(stack[-1], _DONE)
        if node is _DONE:
            stack.pop()
            continue
        if len(stack) - 1 > MAX_DEPTH:
            return w.bad()
        if isinstance(node, str):
            w.value(node)
        elif isinstance(node, dict):
            stack.append(iter([node[k] for k in sorted(node, key=str)]))
        elif isinstance(node, list):
            stack.append(iter(node))
    return None


def _audio(w, audio):
    """A message's audio (Chat Completions style): its transcript is reply text; its data, the audio itself, cannot be
    read as text, like other binary content."""
    if audio is None:
        return
    if not isinstance(audio, dict):
        return w.bad()
    if audio.get("transcript") is not None:
        w.string(audio["transcript"])
    if _present(audio.get("data")):
        w.bad()


def _function(w, fn):
    """A chat-completions function call: its name and its arguments, which are JSON text read in place."""
    if _given(fn, "name"):
        w.string(fn["name"])
    if _given(fn, "arguments"):
        w.value(fn["arguments"])
    w.call(fn.get("name"), fn.get("arguments"), as_text=True)


def _choice(w, ch):
    """One choice of a chat-completions reply."""
    if not isinstance(ch, dict):
        return w.bad()
    msg = ch.get("message")
    if isinstance(msg, dict):
        c = msg.get("content")
        if isinstance(c, str):
            w.string(c, slot=(msg, "content"))
        elif isinstance(c, list):
            for part in c:
                _any_block(w, part)
        elif c is not None:
            w.bad()
        for k in ("reasoning_content", "reasoning", "refusal"):
            if msg.get(k) is not None:
                w.value(msg[k])
        _audio(w, msg.get("audio"))
        for key in ("tool_calls", "annotations"):
            if msg.get(key) is not None and not isinstance(msg[key], list):
                w.bad()
        for tc in msg.get("tool_calls") if isinstance(msg.get("tool_calls"), list) else []:
            fn = tc.get("function") if isinstance(tc, dict) else None
            if isinstance(fn, dict):
                _function(w, fn)
            else:
                w.bad()
        if msg.get("function_call") is not None:
            if isinstance(msg["function_call"], dict):
                _function(w, msg["function_call"])
            else:
                w.bad()
        for a in msg.get("annotations") if isinstance(msg.get("annotations"), list) else []:
            cite = a.get("url_citation") if isinstance(a, dict) else None
            if not isinstance(cite, dict):
                w.bad()
                continue
            for k in ("title", "url"):
                if _given(cite, k):
                    w.string(cite[k])
    elif msg is not None:
        w.bad()
    if _given(ch, "text"):
        w.string(ch["text"], slot=(ch, "text"))
    return None


def _copies_of(dialect, body):
    """The members of a reply that hold another copy of its text, by name: token lists with each token's probability
    (a choice's logprobs, a generation's token likelihoods, a completion's tokens), an audio transcript (a message's
    audio), the spans a text reply cites and the conversation it repeats (citations, chat_history), a guardrail's
    trace of what it matched and of the model's output, and the model's own members a Converse caller asked for.
    Masking cannot rewrite them, so a reply that holds one is withheld rather than masked, whether or not the copy
    holds the sensitive text. A member that is null or empty holds nothing."""
    found = []
    if not isinstance(body, dict):
        return found

    def check(containers, member, name):
        if name not in found and any(isinstance(c, dict) and _present(c.get(member)) for c in containers):
            found.append(name)

    def items(key):
        value = body.get(key)
        return [i for i in value if isinstance(i, dict)] if isinstance(value, list) else []

    if dialect == "converse":
        check([body], "additionalModelResponseFields", "additionalModelResponseFields")
        check([body.get("trace")], "guardrail", "trace.guardrail")
        return found
    check([body.get("amazon-bedrock-trace")], "guardrail", "amazon-bedrock-trace.guardrail")
    if dialect == "choices":
        check(items("choices"), "logprobs", "choices[].logprobs")
        check([c.get("message") for c in items("choices")], "audio", "choices[].message.audio")
    elif dialect == "generations":
        check(items("generations"), "token_likelihoods", "generations[].token_likelihoods")
    elif dialect == "completions":
        check([c.get("data") for c in items("completions")], "tokens", "completions[].data.tokens")
    elif dialect == "text":
        check([body], "citations", "citations")
        check([body], "chat_history", "chat_history")
    return found


def _raw_reply(raw):
    r = _raw_walk(raw, request=False)
    return _ReplyWalk("raw", [_Piece(s.text, s.sent) for s in r.segments], r.unreadable, [], None)


def _converse_reply(parsed):
    """A Converse reply: the content blocks of its message, then the strings of additionalModelResponseFields (the
    model's own members the caller asked for); top-level text can carry a masked copy."""
    calls = []
    w = _Walk(calls)
    output = parsed.get("output") if isinstance(parsed, dict) else None
    message = output.get("message") if isinstance(output, dict) else None
    content = message.get("content") if isinstance(message, dict) else None
    for b in content if isinstance(content, list) else []:
        _any_block(w, b, top=True)
    if _given(parsed, "additionalModelResponseFields"):
        _strings_held(w, parsed["additionalModelResponseFields"])
    return _ReplyWalk("converse", w.pieces, w.unreadable, calls, parsed, copies=_copies_of("converse", parsed))


def _invoke_reply(raw):
    """An InvokeModel reply, by the first dialect that matches (the model fixes a reply's shape)."""
    body = _parse_json(raw)
    if not isinstance(body, dict):
        return _raw_reply(raw)
    calls = []
    w = _Walk(calls)
    sweep = _swept(body, False)

    def done(dialect):
        return _ReplyWalk(dialect, w.pieces, w.unreadable or sweep, calls, body, copies=_copies_of(dialect, body))

    images = body.get("images")
    if isinstance(images, list) and images:
        return _ReplyWalk("image", [], True, [], body)
    if any(k in body for k in ("embedding", "embeddings", "embeddingsByType")):
        return "embedding"
    if isinstance(body.get("choices"), list):
        for ch in body["choices"]:
            _choice(w, ch)
        return done("choices")
    if isinstance(body.get("content"), list):
        for b in body["content"]:
            _any_block(w, b, top=True)
        return done("content")
    output = body.get("output")
    message = output.get("message") if isinstance(output, dict) else None
    if isinstance(message, dict) and isinstance(message.get("content"), list):
        for b in message["content"]:
            _any_block(w, b, top=True)
        return done("output-message")
    results = body.get("results")
    if isinstance(results, list) and _all_hold(results, "relevance_score", "relevanceScore"):
        return "rerank"
    if isinstance(results, list) and _all_hold(results, "outputText"):
        _each(w, results, "outputText")
        return done("results")
    if isinstance(body.get("generation"), str):
        w.string(body["generation"], slot=(body, "generation"))
        return done("generation")
    if isinstance(body.get("outputs"), list):
        _each(w, body["outputs"], "text")
        return done("outputs")
    if isinstance(body.get("generations"), list):
        _each(w, body["generations"], "text")
        return done("generations")
    tool_calls = body.get("tool_calls")
    if isinstance(body.get("text"), str) or isinstance(tool_calls, list):
        if isinstance(body.get("text"), str):
            w.string(body["text"], slot=(body, "text"))
        for tc in _listed(w, tool_calls):
            if not isinstance(tc, dict):
                w.bad()
                continue
            if _given(tc, "name"):
                w.string(tc["name"])
            if "parameters" in tc:
                w.json(tc["parameters"])
            w.call(tc.get("name"), tc.get("parameters"))
        if _given(body, "search_queries"):     # the queries the model wrote, read as the strings they hold
            _strings_held(w, body["search_queries"])
        return done("text")
    if isinstance(body.get("completions"), list):
        for item in body["completions"]:
            data = item.get("data") if isinstance(item, dict) else None
            if isinstance(data, dict):
                w.string(data.get("text"), slot=(data, "text"))
            else:
                w.bad()
        return done("completions")
    if isinstance(body.get("completion"), str):
        w.string(body["completion"], slot=(body, "completion"))
        return done("completion")
    return _raw_reply(raw)


def _reply_walk(operation, reply):
    """The response leg's pieces for a reply, or a skip marker. Never raises."""
    if operation in _STREAM_OPERATIONS:
        return "stream"                # wrapped instead: see _ScannedStream
    if operation == "StartAsyncInvoke":
        return "no-response"
    if operation == "InvokeModelWithBidirectionalStream":
        return "operation"
    try:
        if operation == "Converse":
            return _converse_reply(reply)
        return _invoke_reply(reply)
    except Exception:
        return _ReplyWalk("raw", [], True, [], None, failed=True)


# --------------------------------------------------------------------------
# size, history and verdicts
# --------------------------------------------------------------------------

class _Plan:
    __slots__ = ("chunks", "too_large", "context", "unscannable")

    def __init__(self, chunks_, too_large, context, unscannable):
        self.chunks, self.too_large, self.context, self.unscannable = chunks_, too_large, context, unscannable


def _windows(n, limit):
    """How many windows of `limit` characters a text of n characters needs."""
    step = limit - min(OVERLAP, limit // 2)
    return 1 if n <= limit else 1 + -(-(n - limit) // step)


def _context_of(segments):
    """The newest user turn, as context for the reply: its first 2,000 characters, cut before its 11th URL."""
    if not segments:
        return ""
    context = segments[-1].text[:CONTEXT_CHARS]
    starts = [m.start() for m in _URL.finditer(context)]
    return context[:starts[CONTEXT_URLS]] if len(starts) > CONTEXT_URLS else context


def _plan_leg(segments, cached, limit=CHUNK_CHARS, max_urls=MAX_URLS):
    """The chunks to scan for the segments the cache did not answer, joined in order. A leg longer than 21 windows
    as written, or needing more than 29 scans once read, is too large and is not sent."""
    todo = [i for i, hit in enumerate(cached) if not hit]
    text = "\n".join(segments[i].text for i in todo)
    parts = chunks(text, limit, max_urls) if text else []
    as_sent = sum(segments[i].sent for i in todo) + max(0, len(todo) - 1)
    too_large = bool(todo) and (_windows(as_sent, limit) > MAX_LEG_WINDOWS or len(parts) > MAX_LEG_CHUNKS)
    return _Plan([] if too_large else parts, too_large, _context_of(segments), not segments)


def _monotonic():
    return time.monotonic()


class _VerdictCache:
    """Keys of text that came back as a clean allow, for one protected client:
    thread safe, least recently used out first, each entry valid for ttl
    seconds. A block, an error, a degraded verdict and a masked result are never
    stored, so blocked text is scanned again on every call."""

    def __init__(self, max_entries=CACHE_ENTRIES, ttl=CACHE_SECONDS):
        self._entries = OrderedDict()
        self._lock = threading.Lock()
        self._max, self._ttl = max_entries, ttl

    def __len__(self):
        with self._lock:
            return len(self._entries)

    def has(self, key):
        now = _monotonic()
        with self._lock:
            stored = self._entries.get(key)
            if stored is None:
                return False
            if now - stored > self._ttl:
                del self._entries[key]
                return False
            self._entries.move_to_end(key)
            return True

    def store(self, key):
        now = _monotonic()
        with self._lock:
            self._entries[key] = now
            self._entries.move_to_end(key)
            while len(self._entries) > self._max:
                self._entries.popitem(last=False)


def _cache_key(api_key, endpoint, profile_name, profile_id, kind, text):
    """Everything that changes a verdict, and nothing that does not (ids, session, metadata)."""
    fields = (api_key or "", (endpoint or "").rstrip("/"), profile_name or "", profile_id or "", kind, text)
    return hashlib.sha256("\x00".join(fields).encode("utf-8", "surrogatepass")).hexdigest()


def _cacheable(v):
    """A clean allow: allow, not degraded, no errors, nothing masked."""
    return (isinstance(v, dict) and v.get("action") == "allow" and v.get("timeout") is not True
            and v.get("error") is not True and not v.get("errors")
            and v.get("category") not in ("error", "timeout") and v.get("masked") is not True
            and "prompt_masked_data" not in v and "response_masked_data" not in v)


def _degraded(v):
    return v.get("timeout") is True or v.get("error") is True or bool(v.get("errors"))


def _true_names(node, found, depth=0):
    if depth > MAX_DEPTH:
        return found
    if isinstance(node, dict):
        for k, v in node.items():
            if v is True:
                found.add(k)
            elif isinstance(v, (dict, list)):
                _true_names(v, found, depth + 1)
    elif isinstance(node, list):
        for item in node:
            _true_names(item, found, depth + 1)
    return found


def _dlp_only(verdict):
    """DLP is the only detection, over every detection container."""
    found = set()
    for k in ("prompt_detected", "response_detected", "tool_detected"):
        _true_names(verdict.get(k), found)
    return found == {"dlp"}


def _action(verdict):
    return str(verdict.get("action", "")).lower() if isinstance(verdict, dict) else ""


class _Answer:
    """One scan request's outcome: a verdict, an outage (a timeout, a connection
    failure, HTTP 5xx or 429, an unreadable answer, a degraded verdict under
    strict_verdict: these follow on_error) or a refusal (any other HTTP error, or
    a request that could not be built or encoded here: these always block, since
    content can provoke them; so does an API key an HTTP header cannot carry)."""

    __slots__ = ("kind", "verdict", "error")

    def __init__(self, kind, verdict=None, error=None):
        self.kind, self.verdict, self.error = kind, verdict, error


def _combine(answers, on_error):
    """A leg's decision over its scans: any block, then any refusal, then the on_error posture for any outage."""
    for a in answers:
        if a.kind == "verdict" and _action(a.verdict) == "block":
            return "block", a
    for a in answers:
        if a.kind == "refusal":
            return "block", a
    for a in answers:
        if a.kind == "outage":
            return ("block" if on_error == "block" else "allow"), a
    verdicts = [a for a in answers if a.kind == "verdict"]
    return "allow", (verdicts[-1] if verdicts else None)


# --------------------------------------------------------------------------
# masking write-back
# --------------------------------------------------------------------------

def _align(src, text):
    """Where each character of src stands in text, when text is src with spaces only inserted; else None."""
    pos, j = [], 0
    for ch in src:
        while j < len(text) and text[j] != ch:
            if text[j] != " ":
                return None
            j += 1
        if j == len(text):
            return None
        pos.append(j)
        j += 1
    return pos if all(c == " " for c in text[j:]) else None


def _x_marks(sent, masked):
    """The positions of the masked copy's X's, or None unless the copy has the length of the text sent, differs
    from it only by X's, and differs somewhere."""
    if not isinstance(masked, str) or len(masked) != len(sent):
        return None
    marks = [i for i, (a, b) in enumerate(zip(sent, masked)) if a != b]
    if not marks or any(masked[i] != "X" for i in marks):
        return None
    return marks


def _parses_as_json(s):
    try:
        return isinstance(json.loads(s), (dict, list, str))
    except (ValueError, RecursionError):
        return False


def _mask_pieces(pieces, masked):
    """Each piece's source with the masked copy's X's mapped back, or None (withhold) unless every X falls in a
    maskable piece whose text is its source with spaces only inserted, and JSON sources stay JSON."""
    sent = "\n".join(p.text for p in pieces)
    marks = _x_marks(sent, masked)
    if marks is None:
        return None
    out, start, covered = [], 0, 0
    for p in pieces:
        end = start + len(p.text)
        inside = bisect.bisect_left(marks, end) - bisect.bisect_left(marks, start)
        covered += inside
        if inside:
            pos = _align(p.source, p.text) if p.source is not None else None
            if pos is None:
                return None
            new = "".join(masked[start + j] for j in pos)
            if _parses_as_json(p.source) and not _parses_as_json(new):
                return None
            out.append(new)
        else:
            out.append(p.source)
        start = end + 1
    if covered != len(marks) or out == [p.source for p in pieces]:
        return None
    return out


def _masked_copy(verdict):
    masked = verdict.get("response_masked_data") if isinstance(verdict, dict) else None
    data = masked.get("data") if isinstance(masked, dict) else None
    return data if isinstance(data, str) and data else None


def _tool_masked(verdict):
    """True when a tool-event verdict carries a masked copy of the input."""
    td = verdict.get("tool_detected") if isinstance(verdict, dict) else None
    entries = (td.get("input_detected") or {}).get("detection_entries") if isinstance(td, dict) else None
    return isinstance(entries, list) and any(isinstance(e, dict) and isinstance(e.get("masked_data"), dict)
                                             for e in entries)


def _withheld(verdict):
    return {"action": "block", "category": "mask_unappliable",
            "scan_id": verdict.get("scan_id") if isinstance(verdict, dict) else None}


# --------------------------------------------------------------------------
# tool calls the model writes, as tool events
# --------------------------------------------------------------------------

def _meta(value):
    """A metadata string: lone surrogates become U+FFFD, so the request encodes as UTF-8."""
    return _whole(str(value))


def _call_arguments(call):
    """A tool call's arguments as a value: JSON text is parsed; missing or blank arguments are an empty object."""
    arguments = call.arguments
    if arguments is None:
        return {}
    if call.as_text and isinstance(arguments, str):
        if not arguments.strip():
            return {}
        parsed = _parse_json(arguments)
        return arguments if parsed is _NOT_JSON else parsed
    return arguments


def _tool_event_contents(server, name, arguments, limit=CHUNK_CHARS, max_urls=MAX_URLS):
    """The scan contents for one tool call: a tools/call tool event per chunk of its arguments, written as decoded
    JSON text. Returns (contents, unreadable, length of that text)."""
    text, unreadable = read_for_airs({} if arguments is None else arguments, as_json=True)
    if text is None:
        return [], True, 0
    metadata = {"ecosystem": TOOL_ECOSYSTEM, "method": "tools/call",
                "server_name": _meta(server)[:METADATA_CHARS], "tool_invoked": _meta(name)[:METADATA_CHARS]}
    contents = [{"tool_event": {"metadata": dict(metadata), "input": part}} for part in chunks(text, limit, max_urls)]
    return contents, unreadable, len(text)


# --------------------------------------------------------------------------
# streamed replies
# --------------------------------------------------------------------------

def _joined_input(parts):
    """The tool input a stream sent in pieces: parsed JSON, an empty object when there is none, else the text."""
    raw = "".join(parts)
    if not raw.strip():
        return {}
    parsed = _parse_json(raw)
    return raw if parsed is _NOT_JSON else parsed


def _streamed(pieces):
    """A member a stream sent in pieces (a tool call's name or arguments), as the reply not streamed holds it: its
    strings joined; a piece of another type is kept as it came (alone, it is the value; beside text, the joined text
    comes first, then each such piece), so the walker reads it, or finds it unreadable, as it does in that reply."""
    text = "".join(p for p in pieces if isinstance(p, str))
    values = [p for p in pieces if not isinstance(p, str)]
    if not values:
        return text
    if len(values) == 1 and not text:
        return values[0]
    return ([text] if text else []) + values


def _key(index, position):
    """The key a streamed item is assembled under: its index, or its position when the index is a list or an object,
    which cannot key anything."""
    return position if isinstance(index, (list, dict)) else index


class _ConverseStreamReply:
    """Assembles a ConverseStream reply (or Converse-shaped InvokeModel chunks) into a Converse reply."""

    _EVENTS = frozenset(("messageStart", "contentBlockStart", "contentBlockDelta", "contentBlockStop",
                         "messageStop", "metadata"))

    def __init__(self):
        self.blocks = {}
        self.unreadable = False
        self.max_index = -1
        self.fields = []               # the additionalModelResponseFields a messageStop event carries

    def add(self, event):
        """Takes one event; True when it is the one that reports completion."""
        if not isinstance(event, dict):
            self.unreadable = True
            return False
        for name, payload in event.items():
            if name == "contentBlockStart":
                self._start(payload)
            elif name == "contentBlockDelta":
                self._delta(payload)
            elif name == "messageStop" and _given(payload, "additionalModelResponseFields"):
                self.fields.append(payload["additionalModelResponseFields"])
            elif name not in self._EVENTS:
                self.unreadable = True
        return "messageStop" in event

    def _block(self, payload):
        index = payload.get("contentBlockIndex") if isinstance(payload, dict) else None
        if not isinstance(index, int) or isinstance(index, bool):
            self.unreadable = True
            return None
        self.max_index = max(self.max_index, index)
        return self.blocks.setdefault(index, {"kind": None, "text": [], "input": [], "results": [],
                                              "reasoning": [], "redacted": False, "citations": [], "start": {}})

    def _kind(self, block, kind):
        if block["kind"] in (None, kind):
            block["kind"] = kind
            return True
        self.unreadable = True         # two kinds of content in one block
        return False

    def _start(self, payload):
        block = self._block(payload)
        if block is None:
            return
        start = payload.get("start")
        if not isinstance(start, dict) or len(start) != 1:
            self.unreadable = True
            return
        (kind, info), = start.items()
        if kind in ("toolUse", "toolResult") and isinstance(info, dict) and self._kind(block, kind):
            block["start"] = info
        else:
            block["kind"] = "unreadable"   # an image, or a member this hook does not know
            self.unreadable = True

    def _delta(self, payload):
        block = self._block(payload)
        if block is None:
            return
        delta = payload.get("delta")
        if not isinstance(delta, dict):
            self.unreadable = True
            return
        for kind, value in delta.items():
            if kind == "text" and isinstance(value, str) and self._kind(block, "text"):
                block["text"].append(value)
            elif kind == "toolUse" and isinstance(value, dict) and isinstance(value.get("input", ""), str) \
                    and self._kind(block, "toolUse"):
                block["input"].append(value.get("input", ""))
            elif kind == "toolResult" and isinstance(value, list) and self._kind(block, "toolResult"):
                block["results"].extend(value)
            elif kind == "reasoningContent" and isinstance(value, dict) and self._kind(block, "reasoning"):
                text = value.get("text")
                if isinstance(text, str):
                    block["reasoning"].append(text)
                elif text is not None:
                    self.unreadable = True     # a reasoning text that is not a string
                if "redactedContent" in value:
                    block["redacted"] = True
                if any(k not in ("text", "redactedContent", "signature") for k in value):
                    self.unreadable = True     # a reasoning member this hook does not know
            elif kind == "citation" and isinstance(value, dict) and self._kind(block, "text"):
                block["citations"].append(value)
            else:
                self.unreadable = True     # an image delta, or a member this hook does not know

    def content(self):
        out = []
        for index in sorted(self.blocks):
            block = self.blocks[index]
            kind = block["kind"]
            if kind == "text":
                text = "".join(block["text"])
                if block["citations"]:
                    out.append({"citationsContent": {"content": [{"text": text}] if text else [],
                                                     "citations": block["citations"]}})
                else:
                    out.append({"text": text})
            elif kind == "toolUse":
                start = block["start"]
                out.append({"toolUse": {"toolUseId": start.get("toolUseId"), "name": start.get("name"),
                                        "input": _joined_input(block["input"])}})
            elif kind == "toolResult":
                items, texts = [], []
                for item in block["results"]:
                    if isinstance(item, dict) and set(item) == {"text"} and isinstance(item["text"], str):
                        texts.append(item["text"])
                        continue
                    if texts:
                        items.append({"text": "".join(texts)})
                        texts = []
                    items.append(item)
                if texts:
                    items.append({"text": "".join(texts)})
                out.append({"toolResult": {"toolUseId": block["start"].get("toolUseId"), "content": items}})
            elif kind == "reasoning":
                if block["reasoning"]:
                    out.append({"reasoningContent": {"reasoningText": {"text": "".join(block["reasoning"])}}})
        return out

    def walk(self):
        reply = {"output": {"message": {"role": "assistant", "content": self.content()}}}
        if self.fields:                # read like the same member of a Converse reply
            reply["additionalModelResponseFields"] = self.fields[0] if len(self.fields) == 1 else self.fields
        walk = _converse_reply(reply)
        walk.unreadable = walk.unreadable or self.unreadable
        return walk


# Members of a stream chunk that report progress, usage or completion and carry
# no text.
_CHUNK_LABELS = frozenset(("is_finished", "event_type", "finish_reason", "stop_reason", "completionReason",
                           "usage", "index", "id", "object", "created", "model", "system_fingerprint",
                           "generation_id", "prompt_token_count", "generation_token_count",
                           "inputTextTokenCount", "totalOutputTextTokenCount"))
# Members of a chat stream's events that are read elsewhere or repeat what is: a final stream-end event repeats the
# whole reply; citations repeat the reply's text; search results and documents repeat the request's documents, which
# the prompt leg scanned; tool-call chunks repeat the tool calls the stream then sends whole; search queries are
# gathered and read with the reply, as in the reply not streamed (see _chunk).
_EVENT_LABELS = {"stream-end": frozenset(("response",)),
                 "citation-generation": frozenset(("citations",)),
                 "search-queries-generation": frozenset(("search_queries",)),
                 "search-results": frozenset(("search_results", "documents")),
                 "tool-calls-chunk": frozenset(("tool_call_delta",))}
# Members Bedrock adds to a chunk (invocation metrics, a guardrail's action and trace) are not the model's.
_SERVICE_MEMBER = "amazon-bedrock-"


class _ChunkStreamReply:
    """Assembles the chunks of an InvokeModelWithResponseStream reply into the reply body of its dialect."""

    def __init__(self):
        self.unreadable = False
        self.kinds = []
        self.converse = _ConverseStreamReply()
        self.blocks = {}                # Messages-API events: each block as the model started it
        self.pieces = {}                # ... and what its deltas streamed, by index, apart from the model's members
        self.choices = {}               # chat-completions deltas
        self.joined = {}                # members whose pieces are concatenated
        self.indexed = {}               # outputs / generations items, by index
        self.tool_calls = []
        self.search_queries = []        # the search queries of a text stream, as each chunk carried them
        self.raw = []                   # chunks of no known shape, read as they are

    def _seen(self, kind):
        if kind not in self.kinds:
            self.kinds.append(kind)

    def bad(self):
        self.unreadable = True

    def add(self, event):
        """Takes one event; True when its chunk is the one that reports completion."""
        if not isinstance(event, dict):
            self.unreadable = True
            return False
        complete = False
        for name, payload in event.items():
            data = payload.get("bytes") if name == "chunk" and isinstance(payload, dict) else None
            if not isinstance(data, (bytes, bytearray)):
                self.unreadable = True
                continue
            complete = self._chunk(bytes(data)) or complete
        return complete

    def _chunk(self, data):
        obj = _parse_json(data)
        if not isinstance(obj, dict):
            if _source_text(data) is None:
                self.unreadable = True
            else:
                self._seen("raw")
                self.raw.append(data)
            return False
        complete = "amazon-bedrock-invocationMetrics" in obj
        obj = {k: v for k, v in obj.items() if not k.startswith(_SERVICE_MEMBER)}
        if not obj:
            return complete
        if isinstance(obj.get("type"), str):
            self._seen("messages")
            return self._message_event(obj) or complete
        if any(k in obj for k in _ConverseStreamReply._EVENTS):
            self._seen("converse")
            return self.converse.add(obj) or complete
        if isinstance(obj.get("choices"), list):
            self._seen("choices")
            return self._choices(obj["choices"]) or complete
        known = False
        for key in ("generation", "outputText", "completion", "text"):
            if isinstance(obj.get(key), str):
                self._seen(key)
                self.joined.setdefault(key, []).append(obj[key])
                known = True
        for key in ("outputs", "generations"):
            if isinstance(obj.get(key), list):
                self._seen(key)
                for position, item in enumerate(obj[key]):
                    index = _key(item.get("index", position), position) if isinstance(item, dict) else position
                    text = item.get("text") if isinstance(item, dict) else None
                    if isinstance(text, str):
                        self.indexed.setdefault(key, {}).setdefault(index, []).append(text)
                    else:
                        self.unreadable = True
                    if isinstance(item, dict) and (item.get("stop_reason") is not None
                                                   or item.get("finish_reason") is not None):
                        complete = True
                known = True
        if isinstance(obj.get("tool_calls"), list):
            self._seen("text")
            self.tool_calls.extend(obj["tool_calls"])
            known = True
        else:
            _listed(self, obj.get("tool_calls"))     # tool calls that are not a list: unreadable
        if obj.get("search_queries") is not None:     # the queries the model wrote, read with the reply's text
            self._seen("text")
            self.search_queries.append(obj["search_queries"])
        event = obj.get("event_type")
        labels = _CHUNK_LABELS | (_EVENT_LABELS.get(event, frozenset()) if isinstance(event, str) else frozenset())
        if not known and not set(obj) <= labels:
            self._seen("raw")
            self.raw.append(data)
        return complete or any(obj.get(k) is not None for k in ("stop_reason", "completionReason",
                                                                "finish_reason")) or obj.get("is_finished") is True

    def _message_event(self, obj):
        kind = obj["type"]
        if kind == "message_start":
            message = obj.get("message")
            if message is not None and not isinstance(message, dict):
                self.unreadable = True
            content = message.get("content") if isinstance(message, dict) else None
            for index, block in enumerate(_listed(self, content)):
                self.blocks[index] = dict(block) if isinstance(block, dict) else {"type": None}
            return False
        index = obj.get("index")
        if isinstance(index, bool):
            index = None                # true or false is no block index
        if kind == "content_block_start":
            block = obj.get("content_block")
            if isinstance(block, dict) and isinstance(index, int):
                self.blocks[index] = dict(block)
            else:
                self.unreadable = True
            return False
        if kind == "content_block_delta":
            delta = obj.get("delta")
            if not isinstance(delta, dict) or not isinstance(index, int):
                self.unreadable = True
                return False
            dtype = delta.get("type")
            if dtype == "text_delta" and isinstance(delta.get("text"), str):
                self.blocks.setdefault(index, {"type": "text", "text": ""})
                self._piece(index, "text", delta["text"])
            elif dtype == "input_json_delta" and isinstance(delta.get("partial_json"), str):
                self.blocks.setdefault(index, {"type": "tool_use"})
                self._piece(index, "input", delta["partial_json"])
            elif dtype == "thinking_delta" and isinstance(delta.get("thinking"), str):
                self.blocks.setdefault(index, {"type": "thinking", "thinking": ""})
                self._piece(index, "thinking", delta["thinking"])
            elif dtype == "signature_delta":
                pass
            elif dtype == "citations_delta" and isinstance(delta.get("citation"), dict):
                block = self.blocks.setdefault(index, {"type": "text", "text": ""})
                if not isinstance(block.get("citations"), list):
                    block["citations"] = _listed(self, block.get("citations"))
                block["citations"].append(delta["citation"])
            else:
                self.unreadable = True
            return False
        if kind in ("content_block_stop", "ping", "error"):
            return False
        if kind in ("message_delta", "message_stop"):
            return True
        self.unreadable = True
        return False

    def _piece(self, index, member, text):
        """A piece a delta streamed for a block's member (text, thinking, or the input's JSON text)."""
        self.pieces.setdefault(index, {}).setdefault(member, []).append(text)

    # The members of a streamed choice that are read as such, or that carry no text of their own.
    _CHOICE_MEMBERS = frozenset(("index", "delta", "message", "text", "finish_reason", "stop_reason", "logprobs"))

    @staticmethod
    def _padding(key, value):
        """True for a piece of a choice's obfuscation member that holds no free text (a string of at most 256
        characters without white space or "://"): random letters and digits some model services add to every chunk
        to even out chunk sizes. It carries no text, and its pieces joined can make one run long enough to read as
        binary, so it is not read. Any other value is read like any other member of the choice."""
        return (key == "obfuscation" and isinstance(value, str) and len(value) <= 256 and "://" not in value
                and not any(c in _WHITE for c in value))

    def _choices(self, choices):
        complete = False
        for position, ch in enumerate(choices):
            if not isinstance(ch, dict):
                self.unreadable = True
                continue
            state = self.choices.setdefault(_key(ch.get("index", position), position), {
                "content": [], "reasoning_content": [], "reasoning": [], "refusal": [], "text": [],
                "tool_calls": {}, "function_call": None, "annotations": [], "transcript": [], "beside": [],
                "other": {}})
            # Some models stream each piece as a whole message: it is read as the delta. A message beside a delta is
            # read too, whole, after the pieces (its text may be read twice, and its tool calls are scanned). A
            # delta or message that is not an object makes the reply unreadable, and its text is still read.
            parts = []
            for key in ("delta", "message"):
                value = ch.get(key)
                if isinstance(value, dict):
                    parts.append(value)
                elif value is not None:
                    self.unreadable = True
                    state["other"].setdefault(key, []).append(value)
            if parts:
                self._delta(state, parts[0])
            if len(parts) == 2:
                state["beside"].append(parts[1])
            for key, value in ch.items():   # a member the assembler does not know is read as well, padding not
                if key not in self._CHOICE_MEMBERS and value is not None and not self._padding(key, value):
                    state["other"].setdefault(key, []).append(value)
            text = ch.get("text")
            if isinstance(text, str):
                state["text"].append(text)
            elif text is not None:          # a text that is not a string, like a delta that is not an object
                self.unreadable = True
                state["other"].setdefault("text", []).append(text)
            if ch.get("finish_reason") is not None:
                complete = True
        return complete

    def _delta(self, state, delta):
        for key in ("content", "reasoning_content", "reasoning", "refusal"):
            value = delta.get(key)
            if isinstance(value, str):
                state[key].append(value)
            elif value is not None:
                self.unreadable = True
        for spot, tc in enumerate(_listed(self, delta.get("tool_calls"))):
            fn = tc.get("function") if isinstance(tc, dict) else None
            if not isinstance(fn, dict):
                self.unreadable = True
                continue
            call = state["tool_calls"].setdefault(_key(tc.get("index", spot), spot), {"name": [], "arguments": []})
            for key in ("name", "arguments"):
                if fn.get(key) is not None:     # a piece that is not a string is kept as it came: see _streamed
                    call[key].append(fn[key])
        fc = delta.get("function_call")
        if isinstance(fc, dict):
            if state["function_call"] is None:
                state["function_call"] = {"name": [], "arguments": []}
            for key in ("name", "arguments"):
                if fc.get(key) is not None:
                    state["function_call"][key].append(fc[key])
        elif fc is not None:
            self.unreadable = True              # a function call that is not an object
        state["annotations"].extend(_listed(self, delta.get("annotations")))
        audio = delta.get("audio")      # an audio reply streams its transcript in pieces, joined in order
        if isinstance(audio, dict):
            transcript = audio.get("transcript")
            if isinstance(transcript, str):
                state["transcript"].append(transcript)
            elif transcript is not None:
                self.unreadable = True
            if _present(audio.get("data")):
                self.unreadable = True  # the audio itself, like other binary content
        elif audio is not None:
            self.unreadable = True

    @staticmethod
    def _other_text(other):
        """The members of a choice outside its delta and message, one per line: the pieces of a member streamed as
        strings joined in order (like a delta), any other value as JSON text."""
        lines = []
        for values in other.values():
            if all(isinstance(v, str) for v in values):
                lines.append("".join(values))
            else:
                lines += [v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, separators=(",", ":"))
                          for v in values]
        return "\n".join(lines)

    def bodies(self):
        """The reply body each dialect seen assembles to."""
        out = []
        for kind in self.kinds:
            if kind == "messages":
                content = []
                for index in sorted(self.blocks):
                    block = dict(self.blocks[index])
                    pieces = self.pieces.get(index, {})
                    if "input" in pieces:
                        block["input"] = _joined_input(pieces["input"])
                    for key in ("text", "thinking"):
                        if key in pieces:
                            start = block.get(key)
                            if start is not None and not isinstance(start, str):
                                self.unreadable = True      # the block started with a value that is not text
                                start = ""
                            block[key] = (start or "") + "".join(pieces[key])
                    content.append(block)
                out.append({"content": content})
            elif kind == "converse":
                out.append({"output": {"message": {"role": "assistant", "content": self.converse.content()}}})
                self.unreadable = self.unreadable or self.converse.unreadable
            elif kind == "choices":
                choices = []
                for index in sorted(self.choices, key=str):
                    state = self.choices[index]
                    message = {key: "".join(state[key]) for key in ("content", "reasoning_content", "reasoning",
                                                                    "refusal") if state[key]}
                    if state["tool_calls"]:
                        message["tool_calls"] = [
                            {"function": {"name": _streamed(c["name"]), "arguments": _streamed(c["arguments"])}}
                            for _, c in sorted(state["tool_calls"].items(), key=lambda kv: str(kv[0]))]
                    if state["function_call"] is not None:
                        message["function_call"] = {k: _streamed(v) for k, v in state["function_call"].items()}
                    if state["annotations"]:
                        message["annotations"] = state["annotations"]
                    if state["transcript"]:
                        message["audio"] = {"transcript": "".join(state["transcript"])}
                    choice = {"message": message}
                    if state["text"]:
                        choice["text"] = "".join(state["text"])
                    choices.append(choice)
                    choices += [{"message": beside} for beside in state["beside"]]
                    if state["other"]:
                        choices.append({"text": self._other_text(state["other"])})
                out.append({"choices": choices})
            elif kind in ("generation", "completion"):
                out.append({kind: "".join(self.joined[kind])})
            elif kind == "outputText":
                out.append({"results": [{"outputText": "".join(self.joined[kind])}]})
            elif kind in ("outputs", "generations"):
                items = self.indexed.get(kind, {})
                out.append({kind: [{"text": "".join(items[i])} for i in sorted(items, key=str)]})
            elif kind == "text":
                body = {"tool_calls": self.tool_calls}
                if "text" in self.joined:
                    body["text"] = "".join(self.joined["text"])
                if self.search_queries:
                    body["search_queries"] = [q for value in self.search_queries
                                              for q in (value if isinstance(value, list) else [value])]
                out.append(body)
        return out

    def walk(self):
        pieces, calls, unreadable = [], [], self.unreadable or len(self.kinds) > 1
        for body in self.bodies():
            walk = _invoke_reply(json.dumps(body))
            if isinstance(walk, str):  # an embedding or a rerank result has nothing to read
                continue
            pieces += walk.pieces
            calls += walk.calls
            unreadable = unreadable or walk.unreadable
        for data in self.raw:
            text, flag = read_for_airs(data)
            unreadable = unreadable or flag
            if text is not None and not _blank(text):
                source = _source_text(data)
                pieces.append(_Piece(text, min(len(source), len(text)) if source is not None else len(text)))
        return _ReplyWalk("stream", pieces, unreadable or self.unreadable, calls, None)


class _ScannedStream:
    """The event stream of a streamed reply, scanned by the hook.

    observe (the default): events pass through as they arrive; the reply is
    assembled and scanned when the stream ends. Events from the one that reports
    completion onwards are held until the verdict, so a block ends the stream
    with PrismaAirsBlocked after the last content event and before completion.
    hold: every event is held until the verdict, so nothing is shown before it.
    Iterate it, close() it, or use the underlying stream's other methods."""

    def __init__(self, hook, inner, operation, state, parsed):
        self._hook, self._inner, self._operation = hook, inner, operation
        self._state, self._parsed = state, parsed
        self._events = None

    def __iter__(self):
        if self._events is None:
            self._events = self._run()
        return self._events

    def close(self):
        close = getattr(self._inner, "close", None)
        if close is not None:
            close()

    def __getattr__(self, name):
        inner = self.__dict__.get("_inner")
        if inner is None:
            raise AttributeError(name)
        return getattr(inner, name)

    def _run(self):
        reply = _ConverseStreamReply() if self._operation == "ConverseStream" else _ChunkStreamReply()
        holding = self._hook.stream_mode == "hold"
        held, lost = [], False
        for event in self._inner:
            try:
                complete = reply.add(event)
            except Exception as exc:
                _warn("stream assembly failed", exc, self._operation)
                reply.unreadable, complete, lost = True, False, True
            if complete:
                holding = True
            if holding:
                held.append(event)
            else:
                yield event
        try:
            walk = reply.walk()
            walk.failed = walk.failed or lost       # an event that was not assembled may have held a tool call
        except Exception as exc:
            _warn("stream assembly failed", exc, self._operation)
            walk = _ReplyWalk("stream", [], True, [], None, failed=True)
        outcome = self._hook._judge_safely(walk, self._state, self._operation, can_write_back=False)
        if outcome.action != "block":
            yield from held
            return
        verdict, transaction_id = outcome.verdict, self._state.get("transaction_id")
        if self._hook.on_block == "raise":
            raise PrismaAirsBlocked("response", verdict, transaction_id, self._operation)
        self._parsed.setdefault("ResponseMetadata", {})["PrismaAirs"] = {
            "blocked": True, "leg": "response", "category": verdict.get("category"),
            "scan_id": verdict.get("scan_id"), "transaction_id": transaction_id}
        notice = _withheld_notice(verdict)
        if self._operation != "ConverseStream":
            yield {"chunk": {"bytes": json.dumps({"prisma_airs_blocked": True, "message": notice}).encode("utf-8")}}
            return
        delivered = self._hook.stream_mode != "hold"
        index = reply.max_index + 1 if delivered else 0
        if not delivered:
            yield {"messageStart": {"role": "assistant"}}
        yield {"contentBlockDelta": {"delta": {"text": notice}, "contentBlockIndex": index}}
        yield {"contentBlockStop": {"contentBlockIndex": index}}
        yield {"messageStop": {"stopReason": "content_filtered"}}
        for event in held:
            if isinstance(event, dict) and "metadata" in event:
                yield event


def _withheld_notice(verdict):
    return ("The model response was withheld by Prisma AIRS (category=%s, scan_id=%s)."
            % (verdict.get("category"), verdict.get("scan_id")))


# --------------------------------------------------------------------------
# the scan call (same hardened client as the other AWS integrations)
# --------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would re-send x-pan-token to whatever host the 3xx names; refuse."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())

# A scan verdict is a few kilobytes; anything beyond this is a peer that is not
# the AIRS API, and reading it would spend the caller's latency budget.
_MAX_SCAN_RESPONSE_BYTES = 10 * 1024 * 1024


def _read_bounded(resp, deadline):
    """Read a response body under a wall-clock deadline and a size cap.

    `timeout=` on urlopen is a per-recv timeout: it resets on every successful
    read, so a peer that trickles the body holds the caller far past it and the
    on_error posture never gets to run. Taking one recv at a time and checking
    the clock between them bounds the whole read to the configured timeout plus
    at most one recv.
    """
    read_once = getattr(resp, "read1", None) or resp.read
    parts, total = [], 0
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError("timed out reading the scan response")
        part = read_once(65536)
        if not part:
            return b"".join(parts)
        total += len(part)
        if total > _MAX_SCAN_RESPONSE_BYTES:
            raise ValueError("scan response exceeded %d bytes" % _MAX_SCAN_RESPONSE_BYTES)
        parts.append(part)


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


def _post(endpoint, api_key, payload, timeout):
    """Send one scan request; an _Answer, never an exception. No error it reports carries the API key: a key an
    HTTP header cannot carry is refused before anything is built, the text of an exception raised while the request
    is built is never reported, and any other error text has the key replaced."""
    if not endpoint.lower().startswith("https://"):
        return _Answer("outage", error=_without_key("refusing non-HTTPS endpoint: %s" % endpoint, api_key))
    if not _sendable(api_key):
        return _Answer("refusal", error=_UNSENDABLE_KEY)
    try:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    except Exception:
        return _Answer("refusal", error="the scan request could not be encoded")
    url = endpoint.rstrip("/") + SCAN_PATH
    deadline = time.monotonic() + timeout
    try:
        request = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/json", "x-pan-token": api_key})
    except Exception:
        return _Answer("refusal", error=_UNBUILT)
    resp = None
    try:
        resp = _OPENER.open(request, timeout=timeout)
        with resp:
            body = _read_bounded(resp, deadline)
    except urllib.error.HTTPError as exc:
        text = ""
        try:
            text = exc.read(_MAX_SCAN_RESPONSE_BYTES).decode("utf-8", errors="replace")[:500]
        except Exception:
            pass
        kind = "outage" if exc.code == 429 or exc.code >= 500 else "refusal"
        return _Answer(kind, error=_without_key("HTTP %s from AIRS: %s" % (exc.code, text), api_key))
    except urllib.error.URLError as exc:
        return _Answer("outage", error=_without_key("network error reaching AIRS: %s" % exc.reason, api_key))
    except TimeoutError as exc:
        return _Answer("outage", error=_without_key("scan timed out after %ss: %s" % (timeout, exc), api_key))
    except http.client.InvalidURL:
        return _Answer("refusal", error=_UNBUILT)
    except ValueError as exc:
        if resp is None:
            # Python's HTTP client checks the request line and each header as it writes them, and its message
            # quotes the value it refused.
            return _Answer("refusal", error=_UNBUILT)
        return _Answer("outage", error=_without_key("scan failed: %s" % exc, api_key))
    except Exception as exc:
        return _Answer("outage", error=_without_key("scan failed: %s" % exc, api_key))
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        return _Answer("outage", error="unreadable scan response: %s" % exc)
    if not isinstance(parsed, dict):
        return _Answer("outage", error="unexpected scan response shape: %s" % type(parsed).__name__)
    return _Answer("verdict", parsed)


# --------------------------------------------------------------------------
# the hook
# --------------------------------------------------------------------------

def _register(events, hook):
    """Register both legs for every intercepted operation.

    The unique id makes the registration idempotent inside botocore itself: a
    client created from a protected session carries a copy of the session's
    registrations, so protecting that client as well adds nothing instead of
    scanning -- and billing, and logging -- every call twice.
    """
    for operation in _HOOK_OPERATIONS:
        events.register("before-call.bedrock-runtime.%s" % operation, hook.before_call,
                        unique_id="prisma-airs-before-%s" % operation)
        events.register("after-call.bedrock-runtime.%s" % operation, hook.after_call,
                        unique_id="prisma-airs-after-%s" % operation)


def protect_client(client, **config):
    """Register AIRS scanning on one bedrock-runtime client. Returns the client.
    Protecting the same client twice is a no-op, not a double scan; so is
    protecting a client created from an already protected session, which keeps
    the session's configuration."""
    if getattr(client, "_prisma_airs_protected", False):
        return client
    # Build the hook first: an invalid option must raise before the client is
    # marked protected, or a corrected retry would find the marker and register
    # nothing at all.
    hook = _Hook(config)
    _register(client.meta.events, hook)
    client._prisma_airs_protected = True
    return client


def protect_session(session, **config):
    """Register AIRS scanning on a boto3 Session: every bedrock-runtime client
    created from it afterwards is protected. Returns the session.
    Protecting the same session twice is a no-op, not a double scan."""
    if getattr(session, "_prisma_airs_protected", False):
        return session
    hook = _Hook(config)
    _register(session.events, hook)
    session._prisma_airs_protected = True
    return session


class _Outcome:
    __slots__ = ("action", "verdict", "sources", "log")

    def __init__(self, action, verdict=None, sources=None, log=None):
        self.action, self.verdict, self.sources, self.log = action, verdict, sources, log


class _Hook:
    _OPTIONS = frozenset(("app_name", "profile_name", "profile_id", "session_id", "app_user", "on_block",
                          "on_verdict", "on_error", "on_unscannable", "strict_verdict", "apply_masked_data",
                          "scan_prompt", "scan_response", "scan_tool_calls", "tool_server", "stream_mode",
                          "chunk_chars", "timeout"))

    def __init__(self, config):
        unknown = set(config) - self._OPTIONS
        if unknown:
            raise TypeError("unknown options: %s" % ", ".join(sorted(unknown)))
        self.app_name = config.get("app_name")
        self.profile_name = config.get("profile_name")
        self.profile_id = config.get("profile_id")
        self.session_id = config.get("session_id")
        self.app_user = config.get("app_user")
        self.on_block = config.get("on_block", "raise")
        self.on_verdict = config.get("on_verdict")
        self.on_error = config.get("on_error", "block")
        self.on_unscannable = config.get("on_unscannable", "block")
        self.strict_verdict = config.get("strict_verdict", False)
        self.apply_masked_data = config.get("apply_masked_data", False)
        self.scan_prompt = config.get("scan_prompt", True)
        self.scan_response = config.get("scan_response", True)
        self.scan_tool_calls = config.get("scan_tool_calls", True)
        self.tool_server = config.get("tool_server", DEFAULT_TOOL_SERVER)
        self.stream_mode = config.get("stream_mode", "observe")
        self.chunk_chars = config.get("chunk_chars", CHUNK_CHARS)
        self.timeout = config.get("timeout", 10.0)
        if self.on_block not in ("raise", "respond"):
            raise ValueError('on_block must be "raise" or "respond"')
        if self.on_error not in ("block", "allow"):
            raise ValueError('on_error must be "block" or "allow"')
        if self.on_unscannable not in ("block", "allow"):
            raise ValueError('on_unscannable must be "block" or "allow"')
        if self.stream_mode not in ("observe", "hold"):
            raise ValueError('stream_mode must be "observe" or "hold"')
        if isinstance(self.chunk_chars, bool) or not isinstance(self.chunk_chars, int) \
                or not MIN_CHUNK_CHARS <= self.chunk_chars <= MAX_CHUNK_CHARS:
            raise ValueError("chunk_chars must be an integer from %d to %d" % (MIN_CHUNK_CHARS, MAX_CHUNK_CHARS))
        if not isinstance(self.tool_server, str) or not self.tool_server.strip():
            raise ValueError("tool_server must be a non-empty string")
        self._cache = _VerdictCache()

    # -- configuration in effect for a call -------------------------------
    def _settings(self):
        return (_api_key(),
                os.environ.get("PRISMA_AIRS_URL") or DEFAULT_ENDPOINT,
                self.profile_name or os.environ.get("PRISMA_AIRS_PROFILE_NAME"),
                self.profile_id)

    def _call_metadata(self):
        values = _CALL.get() or {}
        return {"session_id": values.get("session_id", self.session_id),
                "app_user": values.get("app_user", self.app_user)}

    # -- leg 1: before the request is signed or sent ----------------------
    def before_call(self, model, params, **kwargs):
        operation = model.name
        if operation not in _HOOK_OPERATIONS:
            return None
        # Recorded before the scan_prompt gate: the response leg needs the model
        # id, the transaction id and the call's attribution even where only
        # egress is enforced.
        transaction_id = str(uuid.uuid4())
        context = kwargs.get("context")
        model_id = _model_id_from_request(operation, params)
        state = {"transaction_id": transaction_id, "model_id": model_id, "call": self._call_metadata(),
                 "context": None}
        if isinstance(context, dict):
            context["prisma_airs"] = state
        if not self.scan_prompt:
            return None
        walk = _request_walk(operation, params.get("body"))
        if isinstance(walk, str):
            return None
        if walk.unreadable and self.on_unscannable == "block":
            # Content that cannot be read as text rides in this request -- an
            # image, video, audio, a binary run, or a block shape this hook does
            # not recognize -- so the fail-closed posture governs.
            self._log("prompt", "unscannable", transaction_id, 0.0, operation=operation,
                      note="content that cannot be read as text")
            return self._blocked("prompt", dict(_UNSCANNABLE), transaction_id, operation, model_id)
        if not walk.segments:
            if walk.unreadable:
                self._log("prompt", "unscannable", transaction_id, 0.0, operation=operation,
                          note="nothing readable; passed under on_unscannable=allow")
                state["context"] = ""
                return None
            self._log("prompt", "unscannable", transaction_id, 0.0, operation=operation)
            if self.on_unscannable == "block":
                return self._blocked("prompt", dict(_UNSCANNABLE), transaction_id, operation, model_id)
            return None
        settings = self._settings()
        if not settings[0] or not (settings[2] or settings[3]):
            return self._missing_settings("prompt", transaction_id, operation, model_id)
        keys = [_cache_key(settings[0], settings[1], settings[2], settings[3], "prompt", s.text)
                for s in walk.segments]
        cached = [self._cache.has(k) for k in keys]
        plan = _plan_leg(walk.segments, cached, self.chunk_chars)
        if plan.too_large:
            self._log("prompt", "too_large", transaction_id, 0.0, operation=operation,
                      note="the leg exceeds the scan size cap and was not sent")
            return self._blocked("prompt", dict(_TOO_LARGE), transaction_id, operation, model_id)
        state["context"] = plan.context
        if not plan.chunks:
            self._log("prompt", "allow", transaction_id, 0.0, operation=operation, cache_hits=len(keys))
            return None
        started = time.monotonic()
        answers = self._scan_all("prompt", [{"prompt": c} for c in plan.chunks], transaction_id, operation,
                                 state["call"], model_id, settings)
        decision, reported = _combine(answers, self.on_error)
        hits = sum(cached)
        self._report("prompt", decision, reported, transaction_id, started, operation,
                     chunks=len(answers), cache_hits=hits)
        if decision == "block":
            return self._blocked("prompt", self._block_verdict(reported), transaction_id, operation, model_id)
        if answers and all(a.kind == "verdict" and _cacheable(a.verdict) for a in answers) \
                and len(answers) == len(plan.chunks):
            for key, hit in zip(keys, cached):
                if not hit:
                    self._cache.store(key)
        return None  # fall through to botocore's normal request path

    # -- leg 2: after the response is parsed, before the caller sees it ---
    def after_call(self, http_response, parsed, model, **kwargs):
        operation = model.name
        if operation not in _HOOK_OPERATIONS or operation == "StartAsyncInvoke":
            return
        if not (self.scan_response or self.scan_tool_calls) or not isinstance(parsed, dict):
            return
        if ((parsed.get("ResponseMetadata") or {}).get("PrismaAirs") or {}).get("blocked"):
            # Our own synthetic short-circuit response: botocore emits
            # after-call even for short-circuited calls, and re-scanning our
            # block notice would waste a scan and could overwrite the verdict.
            return
        if "Error" in parsed or getattr(http_response, "status_code", 200) >= 300:
            # An AWS error response carries no model output; scanning or
            # blocking it would only mask the real exception botocore is
            # about to raise to the caller.
            return
        context = kwargs.get("context")
        state = context.get("prisma_airs") if isinstance(context, dict) else None
        if not isinstance(state, dict):
            state = {"transaction_id": str(uuid.uuid4()), "model_id": None, "call": self._call_metadata(),
                     "context": None}
        if operation in _STREAM_OPERATIONS:
            key = "stream" if operation == "ConverseStream" else "body"
            if parsed.get(key) is not None:
                parsed[key] = _ScannedStream(self, parsed[key], operation, state, parsed)
            return
        raw = None
        if operation == "Converse":
            reply = parsed
        else:  # InvokeModel: parsed["body"] is a StreamingBody -- read and later restore
            try:
                body = parsed.get("body")
                raw = body.read() if hasattr(body, "read") else body
            except Exception as exc:
                _warn("could not read the response body", exc, operation)
            reply = raw if raw is not None else b""
            self._restore_invoke_body(parsed, raw)
        walk = _reply_walk(operation, reply)
        if walk in ("embedding", "rerank"):
            self._log("response", "skipped-" + walk, state["transaction_id"], 0.0, operation=operation)
            return
        outcome = self._judge_safely(walk, state, operation, can_write_back=True)
        if outcome.action == "masked":
            if self._write_back(parsed, walk, outcome.sources, operation):
                self._log("response", "masked", state["transaction_id"], **outcome.log)
                return
            self._log("response", "mask-unappliable", state["transaction_id"], **outcome.log)
            outcome = _Outcome("block", _withheld(outcome.verdict))
        if outcome.action == "block":
            self._deliver_response_block(parsed, outcome.verdict, state["transaction_id"], operation)

    # -- judging a reply ----------------------------------------------------
    def _judge_safely(self, walk, state, operation, can_write_back):
        """_judge, where an unexpected failure is treated like unreadable content instead of reaching the caller."""
        try:
            return self._judge(walk, state, operation, can_write_back)
        except Exception as exc:
            _warn("response scan failed", exc, operation)
            if self.on_unscannable == "block":
                return _Outcome("block", dict(_UNSCANNABLE))
            return _Outcome("allow")

    def _judge(self, walk, state, operation, can_write_back):
        """The response leg: the reply's text, then each tool call the model wrote as a tool event. Nothing is sent
        until every part can be read and fits the size cap; then every scan is sent, whatever the others answer.
        The outcome, in order: the first blocked tool call (its verdict is reported); a blocked reply that masking
        does not apply to; a refused scan, or a failed one under on_error="block"; masking; allow."""
        transaction_id = state.get("transaction_id")
        settings = self._settings()
        if isinstance(walk, str):
            walk = _ReplyWalk("raw", [], False, [], None)
        pieces = []
        if self.scan_response:
            if walk.unreadable and self.on_unscannable == "block":
                self._log("response", "unscannable", transaction_id, 0.0, operation=operation,
                          note="content that cannot be read as text")
                return _Outcome("block", dict(_UNSCANNABLE))
            if walk.pieces:
                pieces = walk.pieces
            elif walk.unreadable:
                self._log("response", "unscannable", transaction_id, 0.0, operation=operation,
                          note="nothing readable; passed under on_unscannable=allow")
            else:
                self._log("response", "unscannable", transaction_id, 0.0, operation=operation)
                if self.on_unscannable == "block":
                    return _Outcome("block", dict(_UNSCANNABLE))
        if walk.failed and self.scan_tool_calls and not self.scan_response:
            # A reply that could not be walked holds tool calls nobody knows, so they cannot be scanned. With the
            # reply scan on, the check above has applied the same posture: such a reply is unreadable.
            allowed = self.on_unscannable == "allow"
            self._log("response", "unscannable", transaction_id, 0.0, operation=operation, scan="tool_event",
                      note="a reply that could not be read: its tool calls cannot be scanned"
                      + ("; passed under on_unscannable=allow" if allowed else ""))
            if not allowed:
                return _Outcome("block", dict(_UNSCANNABLE))
        calls = walk.calls if self.scan_tool_calls and walk.calls else []
        if not pieces and not calls:
            return _Outcome("allow")
        if not settings[0] or not (settings[2] or settings[3]):
            return self._missing_reply_settings(transaction_id, operation)
        plan = None
        if pieces:
            segment = _Segment("\n".join(p.text for p in pieces), sum(p.sent for p in pieces) + len(pieces) - 1)
            plan = _plan_leg([segment], [False], self.chunk_chars, REPLY_MAX_URLS)
            if plan.too_large:
                self._log("response", "too_large", transaction_id, 0.0, operation=operation,
                          note="the reply exceeds the scan size cap and was not sent")
                return _Outcome("block", dict(_TOO_LARGE))
        tools = []
        for tool_call in calls:
            name, contents, stop = self._tool_call_contents(tool_call, transaction_id, operation)
            if stop is not None:
                return _Outcome("block", stop)
            if contents:
                tools.append((name, contents))
        reply, answers = (None, []) if plan is None else \
            self._judge_text(walk, plan, state, operation, can_write_back, settings)
        blocked = None
        for name, contents in tools:
            verdict, tool_answers = self._judge_tool_call(name, contents, state, operation, settings)
            answers = answers + tool_answers
            if blocked is None:
                blocked = verdict
        masking = reply if reply is not None and reply.action == "masked" else None
        if blocked is not None:
            return self._unmasked(masking, _Outcome("block", blocked), transaction_id, "a tool call was blocked")
        if reply is not None and reply.action == "block":
            return reply
        decision, failure = _combine([a for a in answers if a.kind != "verdict"], self.on_error)
        if decision == "block":
            return self._unmasked(masking, _Outcome("block", self._block_verdict(failure)), transaction_id,
                                  "a scan was refused or failed")
        if masking is None:
            return _Outcome("allow")
        if masking.sources is None:
            self._log("response", "mask-unappliable", transaction_id, **masking.log)
            return _Outcome("block", _withheld(masking.verdict))
        return masking

    def _unmasked(self, masking, outcome, transaction_id, why):
        """The outcome, once the reply's own verdict is logged when the reply was waiting to be masked."""
        if masking is not None:
            self._log("response", _action(masking.verdict) or "block", transaction_id,
                      note="masking not applied: " + why, **masking.log)
        return outcome

    def _judge_text(self, walk, plan, state, operation, can_write_back, settings):
        """The reply's chunks, every one sent. Returns (outcome, answers): the outcome is a block whose verdict
        stands; "masked" when masking applies (its sources None when the copy does not map back; the caller logs
        it); or None, when the decision rests with the answers and the other scans."""
        transaction_id = state.get("transaction_id")
        context = state.get("context")
        contents = [{"prompt": context, "response": c} if context else {"response": c} for c in plan.chunks]
        started = time.monotonic()
        answers = self._scan_all("response", contents, transaction_id, operation, state.get("call"),
                                 state.get("model_id"), settings, every=True)
        decision, reported = _combine(answers, self.on_error)
        verdict = reported.verdict if reported is not None and reported.kind == "verdict" else None
        copy = _masked_copy(verdict) if self.apply_masked_data else None
        single = len(plan.chunks) == 1 and len(answers) == 1
        if copy is None or (_action(verdict) == "block" and (not _dlp_only(verdict) or not single
                                                              or _degraded(verdict))):
            self._report("response", decision, reported, transaction_id, started, operation, chunks=len(answers))
            return (_Outcome("block", verdict) if _action(verdict) == "block" else None), answers
        log = {"elapsed_ms": (time.monotonic() - started) * 1000.0, "verdict": verdict, "operation": operation}
        sources = None
        if single and can_write_back and not _degraded(verdict):
            if walk.copies:
                # Another copy of the text stays in the reply whatever is written back: the reply is withheld.
                log["note"] = ("the reply holds another copy of its text that masking cannot rewrite: "
                               + ", ".join(walk.copies))
            else:
                sources = _mask_pieces(walk.pieces, copy)
        return _Outcome("masked", verdict, sources, log), answers

    def _tool_call_contents(self, tool_call, transaction_id, operation):
        """One tool call the model wrote, ready to scan: (name, tool-event contents, None), or (name, [], a block
        verdict) when it cannot be sent: arguments that cannot be read, or larger than the size cap."""
        name = tool_call.name if isinstance(tool_call.name, str) and tool_call.name.strip() else "unknown"
        contents, unreadable, length = _tool_event_contents(self.tool_server, name, _call_arguments(tool_call),
                                                            self.chunk_chars, MAX_URLS)
        extra = {"operation": operation, "scan": "tool_event", "tool": name}
        if unreadable and self.on_unscannable == "block":
            self._log("response", "unscannable", transaction_id, 0.0, note="tool arguments that cannot be read",
                      **extra)
            return name, [], dict(_UNSCANNABLE)
        if contents and (_windows(length, self.chunk_chars) > MAX_LEG_WINDOWS or len(contents) > MAX_LEG_CHUNKS):
            self._log("response", "too_large", transaction_id, 0.0, **extra)
            return name, [], dict(_TOO_LARGE)
        return name, contents, None

    def _judge_tool_call(self, name, contents, state, operation, settings):
        """One tool call's chunks, every one sent as a tool event. Returns (the verdict to report when one of them
        blocks, else None; the answers)."""
        transaction_id = state.get("transaction_id")
        extra = {"operation": operation, "scan": "tool_event", "tool": name}
        started = time.monotonic()
        answers = self._scan_all("response", contents, transaction_id, operation, state.get("call"),
                                 state.get("model_id"), settings, every=True)
        decision, reported = _combine(answers, self.on_error)
        verdict = reported.verdict if reported is not None and reported.kind == "verdict" else None
        if _action(verdict) == "block" and self.apply_masked_data and _tool_masked(verdict) and _dlp_only(verdict):
            # Tool arguments are never rewritten: masking them would hand the
            # tool other arguments than the model wrote. The reply is withheld.
            self._log("response", "mask-unappliable", transaction_id,
                      (time.monotonic() - started) * 1000.0, verdict=verdict, **extra)
            return _withheld(verdict), answers
        self._report("response", decision, reported, transaction_id, started, chunks=len(answers), **extra)
        return (verdict if _action(verdict) == "block" else None), answers

    # -- shared plumbing ---------------------------------------------------
    def _scan_all(self, leg, contents_list, transaction_id, operation, call, model_id, settings, every=False):
        """Scan each contents item as its own request, in order. Unless every is true, stop at the first block or
        refusal; the response leg sends every item, whatever the others answer."""
        answers = []
        for contents in contents_list:
            answer = self._scan_one(leg, contents, transaction_id, operation, call, model_id, settings)
            answers.append(answer)
            if not every and (answer.kind == "refusal"
                              or (answer.kind == "verdict" and _action(answer.verdict) == "block")):
                break
        return answers

    def _scan_one(self, leg, contents, transaction_id, operation, call, model_id=None, settings=None):
        api_key, endpoint, profile_name, profile_id = settings or self._settings()
        if not api_key or not (profile_name or profile_id):
            return _Answer("outage", error="PRISMA_AIRS_API_KEY / PRISMA_AIRS_PROFILE_NAME not set")
        ai_profile = {}
        if profile_id:
            ai_profile["profile_id"] = _meta(profile_id)
        if profile_name:
            ai_profile["profile_name"] = _meta(profile_name)
        # Metadata values are fitted to the lengths AIRS accepts: a longer one is refused (HTTP 400), which blocks.
        metadata = {"app_name": fit_field("%s-%s" % (APP_NAME_PREFIX, self.app_name) if self.app_name
                                          else APP_NAME_PREFIX, FIELD_LIMITS["app_name"])}
        call = call or self._call_metadata()
        if call.get("app_user"):
            metadata["app_user"] = fit_field(call["app_user"], FIELD_LIMITS["app_user"])
        if model_id:
            metadata["ai_model"] = fit_field(model_id, FIELD_LIMITS["ai_model"])
        payload = {"transaction_id": fit_field(transaction_id, FIELD_LIMITS["transaction_id"]),
                   "ai_profile": ai_profile, "metadata": metadata, "contents": [contents]}
        if call.get("session_id"):
            payload["session_id"] = fit_field(call["session_id"], FIELD_LIMITS["session_id"])
        answer = _post(endpoint, api_key, payload, self.timeout)
        if answer.kind != "verdict":
            return answer
        verdict = answer.verdict
        if "action" not in verdict:
            return _Answer("outage", verdict, "scan response carries no action verdict")
        action = _action(verdict)
        if action not in ("allow", "block"):
            return _Answer("outage", verdict, "unknown scan action %r" % action)
        if self.strict_verdict and action == "allow" and (
            verdict.get("timeout") or verdict.get("error") or verdict.get("errors")
            or str(verdict.get("category", "")).lower() in ("error", "timeout")
        ):
            return _Answer("outage", verdict, "degraded scan under strict_verdict (timeout=%s error=%s errors=%s)"
                           % (verdict.get("timeout"), verdict.get("error"), bool(verdict.get("errors"))))
        if self.on_verdict is not None:
            try:
                self.on_verdict(leg, verdict)
            except Exception as exc:
                logger.warning("prisma_airs %s", json.dumps(
                    {"warning": "on_verdict callback failed", "error": _without_key(str(exc))}))
        return answer

    @staticmethod
    def _block_verdict(answer):
        if answer is not None and answer.kind == "verdict":
            return answer.verdict
        return {"action": "block", "category": "airs_error",
                "error": _without_key(answer.error) if answer is not None else "no scan answer"}

    def _report(self, leg, decision, answer, transaction_id, started, operation=None, **extra):
        elapsed = (time.monotonic() - started) * 1000.0
        if extra.get("chunks", 0) <= 1:
            extra.pop("chunks", None)
        if not extra.get("cache_hits"):
            extra.pop("cache_hits", None)
        if answer is not None and answer.kind == "verdict":
            self._log(leg, _action(answer.verdict), transaction_id, elapsed, verdict=answer.verdict,
                      operation=operation, **extra)
        else:
            if answer is not None and answer.kind == "refusal":
                extra["refusal"] = True
            self._log(leg, "error", transaction_id, elapsed, operation=operation,
                      error=answer.error if answer is not None else "no scan answer", **extra)

    def _missing_settings(self, leg, transaction_id, operation, model_id):
        reason = "PRISMA_AIRS_API_KEY / PRISMA_AIRS_PROFILE_NAME not set"
        self._log(leg, "error", transaction_id, 0.0, error=reason, operation=operation)
        if self.on_error == "block":
            return self._blocked(leg, {"action": "block", "category": "airs_error", "error": reason},
                                 transaction_id, operation, model_id)
        return None

    def _missing_reply_settings(self, transaction_id, operation):
        reason = "PRISMA_AIRS_API_KEY / PRISMA_AIRS_PROFILE_NAME not set"
        self._log("response", "error", transaction_id, 0.0, error=reason, operation=operation)
        if self.on_error == "block":
            return _Outcome("block", {"action": "block", "category": "airs_error", "error": reason})
        return _Outcome("allow")

    def _write_back(self, parsed, walk, sources, operation):
        """Write the masked text into the reply, each piece at its own place. InvokeModel bodies are written back
        in their own dialect. False when the body cannot be written again (nothing is changed then)."""
        changes = [(p.slot, new) for p, new in zip(walk.pieces, sources)
                   if p.slot is not None and new is not None and new != p.source]
        if operation == "InvokeModel":
            if not isinstance(walk.body, dict):
                return False
            for (container, key), new in changes:
                container[key] = new
            try:
                data = json.dumps(walk.body, ensure_ascii=False, allow_nan=False).encode("utf-8")
            except (TypeError, ValueError):
                return False
            parsed["body"] = _fresh_body(data)
            return True
        for (container, key), new in changes:
            container[key] = new
        return True

    def _blocked(self, leg, verdict, transaction_id, operation, model_id):
        """Return value for before-call: raising or a synthetic (http, parsed) pair."""
        if self.on_block == "raise":
            raise PrismaAirsBlocked(leg, verdict, transaction_id, operation)
        message = ("This request was blocked by Prisma AIRS (%s scan, category=%s, scan_id=%s)."
                   % (leg, verdict.get("category"), verdict.get("scan_id")))
        meta = {"HTTPStatusCode": 200, "PrismaAirs": {
            "blocked": True, "leg": leg, "category": verdict.get("category"),
            "scan_id": verdict.get("scan_id"), "transaction_id": transaction_id}}
        if operation == "ConverseStream":
            # A minimal, valid event stream: the standard consumer loop plays
            # it back exactly like a real streamed reply.
            parsed = {"ResponseMetadata": meta, "stream": iter([
                {"messageStart": {"role": "assistant"}},
                {"contentBlockDelta": {"delta": {"text": message}, "contentBlockIndex": 0}},
                {"contentBlockStop": {"contentBlockIndex": 0}},
                {"messageStop": {"stopReason": "content_filtered"}},
            ])}
        elif operation == "InvokeModelWithResponseStream":
            chunk = json.dumps({"prisma_airs_blocked": True, "message": message}).encode("utf-8")
            parsed = {"ResponseMetadata": meta, "contentType": "application/json",
                      "body": iter([{"chunk": {"bytes": chunk}}])}
        elif operation == "InvokeModel":
            body = json.dumps({"prisma_airs_blocked": True, "message": message}).encode("utf-8")
            parsed = {"ResponseMetadata": meta, "contentType": "application/json",
                      "body": _fresh_body(body)}
        elif operation == "StartAsyncInvoke":
            # Nothing was started: the invocation ARN is empty and the block is
            # recorded under ResponseMetadata.PrismaAirs.
            parsed = {"ResponseMetadata": meta, "invocationArn": ""}
        else:
            parsed = {
                "ResponseMetadata": meta,
                "output": {"message": {"role": "assistant", "content": [{"text": message}]}},
                "stopReason": "content_filtered",
                "usage": {"inputTokens": 0, "outputTokens": 0, "totalTokens": 0},
            }
        return _SyntheticHttp(), parsed

    def _deliver_response_block(self, parsed, verdict, transaction_id, operation):
        """after-call cannot short-circuit; it blocks by raising or by rewriting parsed."""
        if self.on_block == "raise":
            raise PrismaAirsBlocked("response", verdict, transaction_id, operation)
        message = _withheld_notice(verdict)
        replaced = self._replace_response_text(parsed, message, operation)
        if operation == "Converse":
            # The caller receives a filtered reply, so it must not still read
            # "tool_use": an agent loop branching on stopReason would go hunting
            # for a tool call that is no longer there.
            parsed["stopReason"] = "content_filtered"
        meta = parsed.setdefault("ResponseMetadata", {})
        meta["PrismaAirs"] = {"blocked": True, "leg": "response",
                              "category": verdict.get("category"),
                              "scan_id": verdict.get("scan_id"),
                              "transaction_id": transaction_id}
        if not replaced:
            # The response shape could not carry the notice; the block is still
            # recorded under ResponseMetadata, which is the documented channel.
            self._log("response", "block-unappliable", transaction_id, 0.0,
                      operation=operation, note="response shape carries no text to replace")

    def _replace_response_text(self, parsed, text, operation):
        """The block path replaces the response outright: the model's own output
        is withheld, and leaving a toolUse block behind would hand the caller a
        tool call that nothing cleared."""
        if operation == "Converse":
            message = _converse_message(parsed)
            if message is not None and isinstance(message.get("content"), list):
                message["content"] = [{"text": text}]
                return True
            # An output shape we do not recognize still must not reach the
            # caller carrying the text the verdict withheld.
            parsed["output"] = {"message": {"role": "assistant",
                                            "content": [{"text": text}]}}
            return True
        if "body" in parsed:
            parsed["body"] = _fresh_body(
                json.dumps({"prisma_airs": "response replaced", "text": text}).encode("utf-8"))
            return True
        return False

    @staticmethod
    def _restore_invoke_body(parsed, raw):
        if raw is not None:
            parsed["body"] = _fresh_body(raw)

    @staticmethod
    def _log(leg, action, transaction_id, elapsed_ms=0.0, verdict=None, error=None,
             operation=None, note=None, **extra):
        record = {"leg": leg, "action": action, "transaction_id": transaction_id,
                  "ms": round(elapsed_ms, 1)}
        if note:
            record["note"] = note
        if operation:
            record["operation"] = operation
        record.update(extra)
        if isinstance(verdict, dict):
            try:
                record["category"] = verdict.get("category")
                record["scan_id"] = verdict.get("scan_id")
                record["report_id"] = verdict.get("report_id")
                detected = {}
                for side in ("prompt_detected", "response_detected"):
                    flags = verdict.get(side)
                    hits = [k for k, v in flags.items() if v is True] if isinstance(flags, dict) else []
                    if hits:
                        detected[side] = hits
                summary = (verdict.get("tool_detected") or {}).get("summary") or {}
                flags = summary.get("detections") if isinstance(summary, dict) else None
                hits = [k for k, v in flags.items() if v is True] if isinstance(flags, dict) else []
                if hits:
                    detected["tool_detected"] = hits
                if detected:
                    record["detected"] = detected
                if verdict.get("timeout"):
                    record["timeout"] = True
                if verdict.get("error"):
                    record["error_flag"] = True
            except Exception:
                # A verdict whose fields are not the documented shapes is still
                # loggable; summarising it must never break a scan decision.
                record["verdict"] = "unreadable"
        if error is not None:
            record["error"] = _without_key(error)
        line = "prisma_airs %s" % json.dumps(record, default=str)
        quiet = ("allow", "masked", "skipped-embedding", "skipped-rerank")
        (logger.info if action in quiet else logger.warning)(line)


def _converse_message(parsed):
    """The assistant message of a parsed Converse response, or None."""
    output = parsed.get("output")
    message = output.get("message") if isinstance(output, dict) else None
    return message if isinstance(message, dict) else None


def _model_id_from_request(operation, params):
    """The model id: from the serialized url_path /model/{modelId}/..., or StartAsyncInvoke's body."""
    path = params.get("url_path") or ""
    parts = path.split("/")
    if "model" in parts:
        index = parts.index("model") + 1
        return urllib.parse.unquote(parts[index]) if index < len(parts) and parts[index] else None
    if operation == "StartAsyncInvoke":
        body = _parse_json(params.get("body"))
        model_id = body.get("modelId") if isinstance(body, dict) else None
        return model_id if isinstance(model_id, str) and model_id else None
    return None


def _warn(what, exc, operation):
    """One warning line for a failure that degraded a leg but must not reach
    the caller as an exception."""
    logger.warning("prisma_airs %s", json.dumps(
        {"warning": what, "error": _without_key(str(exc)), "operation": operation}))


def _fresh_body(data):
    """A genuine botocore StreamingBody over in-memory bytes, so replaced
    InvokeModel bodies keep the full public API (iter_chunks, iter_lines, ...)."""
    if not isinstance(data, (bytes, bytearray)):
        data = str(data).encode("utf-8")
    return StreamingBody(io.BytesIO(data), len(data))


class _SyntheticHttp:
    """The http half of a short-circuited before-call response."""

    status_code = 200
    headers = {}
    content = b""

    def __init__(self):
        self.raw = None
