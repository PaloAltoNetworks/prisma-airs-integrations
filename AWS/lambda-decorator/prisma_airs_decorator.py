"""
Prisma AIRS decorator for AWS Lambda handlers.

Wraps a Python Lambda handler so that:

  1. the inbound prompt is scanned by Prisma AIRS *before* the handler body runs
     (a blocked prompt never reaches the handler -- or any model behind it), and
  2. the handler's response is scanned *before* Lambda returns it to the caller
     (a blocked response is withheld).

A Bedrock Agents action-group function is a tool: its event is the call the
agent makes, and its return value goes back to the agent's model. For those
events both legs are scanned as a tool_event, and a block is answered in the
action-group response format.

Every value reaches AIRS as the characters it stands for: JSON escapes are read
before a scan, long text is scanned in chunks of chunk_chars characters (20,000
by default), and binary content (a long base64 run, NUL bytes) is cut out and
follows the on_unscannable posture.

Single file, standard library only, Python 3.10 or later (any supported Lambda
Python runtime). Copy it into your deployment package next to your handler -- no
layer, no requirements.txt -- with any model provider the handler calls.

The decorator populates the full scan-request surface the platform can know:
transaction_id (the Lambda request id), session_id, metadata.app_name / app_user /
ai_model / user_ip (auto-extracted from API Gateway and ALB events) / agent_meta,
the AI profile by name or id, and per-content code_prompt / code_response /
grounding context. On the verdict side it enforces `action`, surfaces
detection-service `timeout` / `error` / `errors`, can treat degraded scans as
failures (strict_verdict), and can substitute DLP-masked output
(apply_masked_data).

Environment variables (standard Prisma AIRS names):

    PRISMA_AIRS_API_KEY        required   API key from Strata Cloud Manager
    PRISMA_AIRS_PROFILE_NAME   required   security profile name (or pass profile_name= / profile_id=)
    PRISMA_AIRS_URL            optional   regional endpoint, defaults to the US region

Usage:

    from prisma_airs_decorator import airs_protect

    @airs_protect(app_name="support-chat")
    def handler(event, context):
        ...
"""

import base64
import concurrent.futures
import functools
import json
import logging
import os
import time
import urllib.error
import urllib.request
import uuid

logger = logging.getLogger("prisma_airs")
if logger.level == logging.NOTSET:
    # Lambda's default (text) log config leaves the root level at WARNING;
    # without this, every INFO allow-line would be dropped before CloudWatch.
    logger.setLevel(logging.INFO)

DEFAULT_ENDPOINT = "https://service.api.aisecurity.paloaltonetworks.com"
SCAN_PATH = "/v1/scan/sync/request"

# Repo convention: app_name identifies the integration, and users append their
# own application name after it ("AWS-Lambda-support-chat").
APP_NAME_PREFIX = "AWS-Lambda"

# Keys the default extractors read when the event / result is a JSON object.
# Every key present is read, each as its own piece of the scan text. If your
# handler reads a different field, pass prompt_from= / response_from= so the
# scan sees exactly what the handler sees.
PROMPT_KEYS = ("prompt", "message", "input", "query", "question", "text")
RESPONSE_KEYS = ("response", "completion", "output", "answer", "reply", "message", "text")

# The scan API accepts exactly one tool ecosystem today: "mcp".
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
GROUNDING_CHARS = 20000  # a grounding context (context_from) beside each response chunk is cut to this ...
GROUNDING_URLS = 10      # ... and before its 11th URL; the response chunks get the rest of the 100 URLs
META_CHARS = 128        # tool_event server_name / tool_invoked

# Fixed sentences for a key that cannot be sent and a request that cannot be built. The HTTP layer quotes a header
# value it refuses, the key included, so its error text is never passed on.
_KEY_UNUSABLE = ("PRISMA_AIRS_API_KEY holds a control character (a line break inside the key, for example) that an "
                 "HTTP header cannot carry; set the key again")
_UNBUILDABLE = ("scan request could not be built: the API key or the endpoint holds a character an HTTP request "
                "cannot carry")
_KEY_MARK = "[api-key]"


class PrismaAirsBlocked(Exception):
    """Raised when a scan blocks an invocation that is not an HTTP proxy event
    or a Bedrock Agents action-group event.

    Raising -- rather than returning a block marker -- is what keeps the
    default safe on asynchronous event sources (SQS, SNS, EventBridge, S3,
    async invoke): Lambda engages retry, DLQ, and failure-destination
    semantics only when the invocation errors. A returned value would count
    as success and the event source would silently delete the messages.
    """

    def __init__(self, leg, verdict, transaction_id):
        self.leg = leg
        self.verdict = verdict
        self.transaction_id = transaction_id
        super().__init__(
            "blocked by Prisma AIRS on the %s leg (category=%s scan_id=%s transaction_id=%s)"
            % (leg, verdict.get("category"), verdict.get("scan_id"), transaction_id)
        )


class _Skip:
    """Sentinel: this leg is intentionally not scanned (not an extraction failure)."""


_SKIP = _Skip()

# Public alias: return SKIP from a custom prompt_from/response_from to say
# "this invocation intentionally carries nothing to scan" (e.g. health checks)
# without tripping the fail-closed on_unscannable posture.
SKIP = _SKIP


def _api_key():
    """(key, problem). PRISMA_AIRS_API_KEY with surrounding white space removed: a .env saved with CRLF line
    endings, or a secret file that ends in a line break, adds a CR or an LF. A key that still holds a control
    character cannot be sent; the problem says so in a fixed sentence that never holds the key."""
    key = (os.environ.get("PRISMA_AIRS_API_KEY") or "").strip()
    if any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in key):
        return None, _KEY_UNUSABLE
    return key or None, None


def _scrub(text):
    """text with the API key, as set and as stripped, replaced by a placeholder: a backstop for error text that
    quotes the key (an HTTP error body, a library's message) before it is logged or handed to the caller."""
    text = text if isinstance(text, str) else str(text)
    raw = os.environ.get("PRISMA_AIRS_API_KEY") or ""
    for key in sorted({raw, raw.strip()}, key=len, reverse=True):
        if key:
            text = text.replace(key, _KEY_MARK)
    return text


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
# event shapes
# --------------------------------------------------------------------------

def _is_agent_event(event):
    """True for a Bedrock Agents action-group event (API schema or function details). Other Lambda functions
    an agent calls (an output parser, for example) carry no action group and are handled like any event.

    Any direct caller can set these keys too, so the shape decides how the call is scanned and how a block is
    answered, never what is left unread: the event's own candidate keys are read beside the call."""
    return isinstance(event, dict) and "messageVersion" in event and isinstance(event.get("actionGroup"), str)


def _http_markers(event):
    """True when the event carries the markers of an HTTP proxy envelope (see _is_http_event), action-group
    events included."""
    if not isinstance(event, dict):
        return False
    ctx = event.get("requestContext")
    if not isinstance(ctx, dict):
        ctx = {}
    return bool(
        "httpMethod" in event                    # REST (v1) and ALB
        or "routeKey" in event                   # HTTP API (v2)
        or "http" in ctx                         # HTTP API (v2) / Function URL
        or "elb" in ctx                          # ALB target group
        or (event.get("version") == "2.0" and ctx)
        or ("body" in event and "requestContext" in event)  # any other proxy envelope
    )


def _is_http_event(event):
    """True for API Gateway (REST/HTTP/WebSocket), Function URL and ALB events.

    Recognized on the proxy envelope itself and not only on "body": an HTTP API
    (payload format 2.0) or Function URL event omits "body" entirely on a
    bodyless request -- a GET route, an OPTIONS preflight, an empty POST -- and
    those still have to receive the 403 rather than a raise the gateway renders
    as a generic 5xx. The final clause keeps every other envelope that carries a
    request context and a body, whose route marker sits somewhere this list does
    not name (an API Gateway WebSocket event puts routeKey inside
    requestContext). A Bedrock Agents action-group event also carries an
    httpMethod, but it is a tool call, not an HTTP request. These markers decide
    how a block is answered; what is read is every shape the event matches
    (_prompt_values).
    """
    return _http_markers(event) and not _is_agent_event(event)


def _decoded_body(envelope, raw):
    """A proxy envelope's body as text, base64-decoded when the envelope says so.

    Returns None when a flagged body is not valid base64 or does not decode to
    text (gzip, images, any binary media type): a blob is not scannable, so the
    leg must fail closed on the on_unscannable posture rather than scan -- or
    write a mask into -- the wrapper.
    """
    if not (isinstance(envelope, dict) and envelope.get("isBase64Encoded")):
        return raw
    if not isinstance(raw, str):
        return None
    try:
        return base64.b64decode(raw).decode("utf-8")
    except Exception:
        return None


def _encoded_body(envelope, text):
    """Re-wrap a rewritten body exactly the way the envelope it came from was wrapped."""
    if isinstance(envelope, dict) and envelope.get("isBase64Encoded") and isinstance(text, str):
        return base64.b64encode(text.encode("utf-8")).decode("ascii")
    return text


def _parsed(raw):
    """(True, value) when raw is JSON text (or already a value), else (False, None)."""
    if not isinstance(raw, str):
        return True, raw
    try:
        return True, json.loads(raw)
    except (ValueError, TypeError):
        return False, None


def _candidates(obj, keys):
    """[(path, value)] for every candidate key present with a value (null is absent), in key order;
    a string is its own single candidate."""
    if isinstance(obj, str):
        return [(("value",), obj)]
    if isinstance(obj, dict):
        return [(("key", k), obj[k]) for k in keys if obj.get(k) is not None]
    return []


def _body_values(raw, keys):
    """The candidate values of a proxy body: its members when it is a JSON object, the text itself when it
    is not JSON, the string when it is a JSON string literal."""
    ok, parsed = _parsed(raw)
    if not ok:
        return [(("raw",), raw)] if isinstance(raw, str) else []
    if isinstance(parsed, str):
        return [(("json",), parsed)]
    return _candidates(parsed, keys)


def _prompt_values(event):
    """What the default prompt extractor reads as prompt text, from every shape the event matches:
    ([(path, value)], unreadable).

    The body of anything that looks like an HTTP proxy envelope (its candidate keys, the text itself when it is
    not JSON, the string of a JSON string literal), then the event's own candidate keys. A direct invoke, an API
    Gateway REST passthrough or a Step Functions state hands the handler whatever the caller sent, envelope and
    action-group keys included, so no shape stands in for another. unreadable is True for a body flagged base64
    that does not decode to text. An action group's call is read apart, as a tool_event input (_agent_call)."""
    values, unreadable = [], False
    if _http_markers(event) and event.get("body") is not None:
        raw = _decoded_body(event, event["body"])
        if raw is None:
            unreadable = True       # a binary body: never scan the base64 wrapper
        else:
            values = [(("body",) + path, value) for path, value in _body_values(raw, PROMPT_KEYS)]
    return values + _candidates(event, PROMPT_KEYS), unreadable


def _response_values(result):
    """What the default response extractor reads: [(path, value)], None for a body that cannot be read, or
    SKIP for the handler's own error path (statusCode >= 400), which carries no model output."""
    if isinstance(result, dict) and "statusCode" in result:
        status = result.get("statusCode")
        if isinstance(status, int) and status >= 400:
            return _SKIP
        raw = result.get("body")
        if raw is None:
            return None
        raw = _decoded_body(result, raw)
        if raw is None:
            return None  # binary body: unscannable -- never scan the base64 wrapper
        return _body_values(raw, RESPONSE_KEYS)
    return _candidates(result, RESPONSE_KEYS)


def _agent_call(event):
    """The call an action group receives: the user's turn, and the parameters and request body the agent
    wrote. Session attributes are application data, not content, and are not read."""
    return {k: event[k] for k in ("inputText", "parameters", "requestBody") if event.get(k) is not None}


def _agent_output(result):
    """The part of an action group's return value that goes back to the agent's model: the response object, with
    the promptSessionAttributes the function returns, which Bedrock Agents can place in the agent's prompt. A
    return value of any other shape is read whole. sessionAttributes are application data and are not read."""
    if isinstance(result, dict) and "messageVersion" in result and isinstance(result.get("response"), dict):
        attributes = result.get("promptSessionAttributes")
        if attributes:
            return {"response": result["response"], "promptSessionAttributes": attributes}
        return result["response"]
    return result


def _meta_text(value, fallback):
    text = value if isinstance(value, str) and value.strip() else fallback
    return _whole(text)[:META_CHARS]


_AGENT_FIELDS = ("agent_id", "agent_version", "agent_arn")


def _agent_meta(meta):
    """metadata.agent_meta as sent: agent_id, agent_version and agent_arn fitted to the lengths AIRS accepts (a
    longer value is refused with HTTP 400, which blocks); any other member as given."""
    return {k: fit_field(v, FIELD_LIMITS[k]) if k in _AGENT_FIELDS and v is not None else v for k, v in meta.items()}


def _agent_tool(event):
    """(server_name, tool_invoked) of an action-group call: the action group, and the function or the
    operation (method and path)."""
    tool = event.get("function")
    if not (isinstance(tool, str) and tool.strip()):
        path, method = event.get("apiPath"), event.get("httpMethod")
        tool = path if isinstance(path, str) and path.strip() else None
        if tool and isinstance(method, str) and method.strip():
            tool = "%s %s" % (method, tool)
    return _meta_text(event.get("actionGroup"), "bedrock-agent"), _meta_text(tool, "unknown")


# --------------------------------------------------------------------------
# reading: every value as the characters it stands for
# --------------------------------------------------------------------------

def _blank(text):
    return text is None or not text.replace(BINARY, "").strip(_WHITE)


def _as_sent(value, text):
    """How much of a leg's size a piece counts: what was sent before reading, so readings add nothing."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        try:
            value = bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return len(text)
    if isinstance(value, str):
        return min(len(value), len(text))
    return len(text)


class _Piece:
    """One text a leg sends: its reading, the value it was read from, and where that value sits."""

    __slots__ = ("text", "source", "path", "unreadable", "count")

    def __init__(self, text, source, path, unreadable):
        self.text, self.source, self.path, self.unreadable = text, source, path, unreadable
        self.count = _as_sent(source, text)


def _read_values(values, as_json=False):
    """(pieces, unreadable) for [(path, value)]: each value through read_for_airs; blank pieces are dropped and
    only their unreadable flag stays."""
    pieces, unreadable = [], False
    for path, value in values:
        text, flag = read_for_airs(value, as_json=as_json)
        unreadable = unreadable or flag
        if not _blank(text):
            pieces.append(_Piece(text, value, path, flag))
    return pieces, unreadable


def _tool_values(value):
    """A tool payload: text and JSON text are read in place, anything else is written as JSON."""
    as_json = not isinstance(value, (str, bytes, bytearray, memoryview))
    return _read_values([(("tool",), value)], as_json=as_json)


def _joined(pieces):
    return "\n".join(p.text for p in pieces)


def _windows(n, limit):
    step = limit - min(OVERLAP, limit // 2)
    return 1 if n <= limit else 1 + -(-(n - limit) // step)


def _plan_groups(groups, limit, max_urls):
    """The chunks of each group of pieces a leg sends (an action group's call and prompt text go apart), or None
    when the leg is too large to send. The size cap counts the whole leg."""
    every = [p for group in groups for p in group]
    n = sum(p.count for p in every) + max(0, len(every) - 1)
    if _windows(n, limit) > MAX_WINDOWS:
        return None
    out = [chunks(_joined(group), limit, max_urls) if group else [] for group in groups]
    return out if 0 < sum(len(parts) for parts in out) <= MAX_SCANS else None


def _plan(pieces, limit, max_urls):
    """The chunks a leg sends, or None when the leg is too large to send."""
    groups = _plan_groups([pieces], limit, max_urls)
    return None if groups is None else groups[0]


def _urls(text):
    return len(_URL.findall(text)) if text else 0


def _head(text, chars, urls):
    """What rides beside each response chunk as context: the first `chars` characters of a text, cut right before
    its (urls + 1)th URL start."""
    head = text[:chars]
    starts = [m.start() for m in _URL.finditer(head)]
    return head[:starts[urls]] if len(starts) > urls else head


def _read_extra(value):
    """(text, unreadable) of a grounding context or pre-extracted code, read like everything else; the text is
    None when blank."""
    if value is None:
        return None, False
    text, unreadable = read_for_airs(value)
    return (None if _blank(text) else text), unreadable


# --------------------------------------------------------------------------
# masking: a masked copy is written back only where it maps to its source
# --------------------------------------------------------------------------

def _true_names(node, found):
    if isinstance(node, dict):
        for k, v in node.items():
            if v is True:
                found.add(k)
            elif isinstance(v, (dict, list)):
                _true_names(v, found)
    elif isinstance(node, list):
        for item in node:
            _true_names(item, found)
    return found


def _dlp_only(verdict):
    found = set()
    for side in ("prompt_detected", "response_detected", "tool_detected"):
        _true_names(verdict.get(side), found)
    return found == {"dlp"}


def _masked_copy(verdict, field):
    """The masked copy a verdict carries for `field`, when it may be applied: the verdict is not degraded and
    DLP is its only detection. None otherwise."""
    md = verdict.get(field)
    data = md.get("data") if isinstance(md, dict) else None
    if not (isinstance(data, str) and data):
        return None
    if verdict.get("timeout") is True or verdict.get("error") is True or verdict.get("errors"):
        return None
    return data if _dlp_only(verdict) else None


def _align(source, text):
    """Where each character of source stands in text, when text is source with spaces only inserted (as the
    reading inserts them after an escaped line break); None when text differs in any other way."""
    pos, j = [], 0
    for ch in source:
        while j < len(text) and text[j] != ch:
            if text[j] != " ":
                return None
            j += 1
        if j == len(text):
            return None
        pos.append(j)
        j += 1
    return pos if all(c == " " for c in text[j:]) else None


def _is_json(text):
    try:
        return isinstance(json.loads(text), (dict, list, str))
    except (ValueError, TypeError):
        return False


def _mask_pieces(pieces, masked):
    """{path: masked source} for the values a masked copy changes, or None when the copy cannot be written
    back: it is not the text sent with some characters replaced by X, an X falls between pieces or in a piece
    that is not its source with spaces inserted, a masked JSON text no longer parses, or nothing changes."""
    sent = _joined(pieces)
    if not isinstance(masked, str) or len(masked) != len(sent):
        return None
    marks = [i for i, (a, b) in enumerate(zip(sent, masked)) if a != b]
    if not marks or any(masked[i] != "X" for i in marks):
        return None
    changes, start, covered = {}, 0, 0
    for p in pieces:
        end = start + len(p.text)
        inside = [i for i in marks if start <= i < end]
        covered += len(inside)
        if inside:
            if p.unreadable or not isinstance(p.source, str):
                return None
            pos = _align(p.source, p.text)
            if pos is None:
                return None
            new = "".join(masked[start + j] for j in pos)
            if _is_json(p.source) and not _is_json(new):
                return None
            if new != p.source:
                changes[p.path] = new
        start = end + 1
    return changes if covered == len(marks) and changes else None


def _write_values(result, changes):
    """The result with each changed value written back where the default response extractor read it, re-wrapped
    the way it arrived; None when a value cannot be put back."""
    if isinstance(result, str):
        return changes.get(("value",)) if set(changes) == {("value",)} else None
    if not isinstance(result, dict):
        return None
    if "statusCode" not in result:
        out = dict(result)
        for path, value in changes.items():
            if path[0] != "key":
                return None
            out[path[1]] = value
        return out
    raw = _decoded_body(result, result.get("body"))
    if raw is None:
        return None  # a body we cannot decode is a body we cannot round-trip
    if set(changes) == {("raw",)}:
        body = changes[("raw",)]
    elif set(changes) == {("json",)}:
        body = json.dumps(changes[("json",)])
    else:
        ok, parsed = _parsed(raw)
        if not (ok and isinstance(parsed, dict)):
            return None
        parsed = dict(parsed)
        for path, value in changes.items():
            if path[0] != "key":
                return None
            parsed[path[1]] = value
        body = json.dumps(parsed) if isinstance(raw, str) else parsed
    out = dict(result)
    # Re-wrap as it arrived: plaintext under isBase64Encoded=true is an
    # envelope the gateway cannot decode.
    out["body"] = _encoded_body(result, body)
    return out


def _default_response_write(result, masked_text):
    """Write masked text into the shapes default_response_from reads, when they hold one candidate value
    (kept for callers of earlier versions; the decorator writes each masked field back itself)."""
    values = _response_values(result)
    if not isinstance(values, list) or len(values) != 1:
        return None
    return _write_values(result, {values[0][0]: masked_text})


# --------------------------------------------------------------------------
# default extractors (public: a custom extractor may start from these)
# --------------------------------------------------------------------------

def default_prompt_from(event):
    """Prompt text from an API Gateway/ALB proxy event, a Bedrock Agents action-group event or a direct-invoke
    payload: every shape the event matches (an action group's call as its JSON text, an envelope's body, the
    event's own candidate keys), read and joined with line breaks. None when there is nothing to read."""
    texts = []
    if _is_agent_event(event):
        call = read_for_airs(_agent_call(event), as_json=True)[0]
        if not _blank(call):
            texts.append(call)
    texts += [p.text for p in _read_values(_prompt_values(event)[0])[0]]
    return "\n".join(texts) if texts else None


def default_response_from(result):
    """Response text from an API Gateway-shaped result or a plain return value: every candidate key, read and
    joined with line breaks. None when there is nothing to read, SKIP for statusCode >= 400."""
    values = _response_values(result)
    if isinstance(values, _Skip):
        return values
    pieces = _read_values(values)[0] if values else []
    return _joined(pieces) if pieces else None


def default_user_ip_from(event, context=None):
    """End-user IP from the API Gateway v1/v2 or Function URL request context; otherwise (ALB) the last
    X-Forwarded-For entry, which is the address the load balancer itself saw. Earlier entries are whatever the
    client sent, so they are never used."""
    if not isinstance(event, dict):
        return None
    ctx = event.get("requestContext") if isinstance(event.get("requestContext"), dict) else {}
    http = ctx.get("http") if isinstance(ctx.get("http"), dict) else {}
    identity = ctx.get("identity") if isinstance(ctx.get("identity"), dict) else {}
    ip = http.get("sourceIp") or identity.get("sourceIp")
    if isinstance(ip, str) and ip:
        return ip
    found = None
    for field in ("headers", "multiValueHeaders"):
        headers = event.get(field)
        if not isinstance(headers, dict):
            continue
        for name, value in headers.items():
            if isinstance(name, str) and name.lower() == "x-forwarded-for":
                if isinstance(value, list):
                    value = value[-1] if value and isinstance(value[-1], str) else None
                if isinstance(value, str):
                    found = value
    if not found:
        return None
    return found.split(",")[-1].strip() or None


# --------------------------------------------------------------------------
# the scan call
# --------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would re-send x-pan-token to whatever host the 3xx names; refuse."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())

# A verdict is a few kilobytes; a body approaching this is a peer that will
# never finish. Same cap the other language integrations in this repo apply.
MAX_SCAN_RESPONSE_BYTES = 10 * 1024 * 1024
_READ_CHUNK = 65536


def _read_bounded(resp, deadline):
    """Read a scan response under a total deadline and a size cap.

    urlopen(timeout=) is a per-recv timeout: it restarts on every successful
    read, so a peer dribbling one byte at a time holds the handler far past
    `timeout` and the on_error posture is never reached. read1() returns what a
    single recv delivered, which is what lets the clock be checked in between.
    """
    read1 = getattr(resp, "read1", None)
    parts = []
    total = 0
    while True:
        part = read1(_READ_CHUNK) if read1 is not None else resp.read(_READ_CHUNK)
        if not part:
            return b"".join(parts)
        total += len(part)
        if total > MAX_SCAN_RESPONSE_BYTES:
            raise ValueError("scan response exceeded %d bytes" % MAX_SCAN_RESPONSE_BYTES)
        parts.append(part)
        if time.monotonic() >= deadline:
            raise TimeoutError("scan exceeded its time budget while reading the response")


def _utf8(value):
    """Every string of a request, with a lone surrogate (UTF-8 cannot carry one) written as U+FFFD."""
    if isinstance(value, str):
        return _whole(value)
    if isinstance(value, dict):
        return {(_whole(k) if isinstance(k, str) else k): _utf8(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_utf8(v) for v in value]
    return value


def _scan(endpoint, api_key, payload, timeout):
    """POST one scan request. Returns (verdict, None, False), or (None, error, refused).

    refused is True for an answer AIRS gave to the request itself -- an HTTP 3xx, or a 4xx other than 429 --
    and for a request that could not be built or encoded here. Content can provoke those, so they block whatever
    on_error says. Every other failure (timeout, connection failure, HTTP 5xx or 429, an unreadable answer)
    is an outage and follows on_error. An error raised while the request is built is reported as a fixed
    sentence (the HTTP layer quotes a header value it refuses, the key included); every other error text has the
    key scrubbed.
    """
    if not endpoint.lower().startswith("https://"):
        return None, _scrub("refusing non-HTTPS endpoint: %s" % endpoint), False
    url = endpoint.rstrip("/") + SCAN_PATH
    # One wall-clock budget for the whole call, not one per socket read.
    deadline = time.monotonic() + timeout
    try:
        data = json.dumps(_utf8(payload), ensure_ascii=False).encode("utf-8")
    except Exception as exc:
        return None, _scrub("scan request could not be encoded: %s" % exc), True
    try:
        request = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json", "x-pan-token": api_key},
            method="POST",
        )
    except Exception:
        return None, _UNBUILDABLE, True
    try:
        resp = _OPENER.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = _read_bounded(exc, deadline).decode("utf-8", errors="replace")[:500]
        except Exception:
            pass
        return None, _scrub("HTTP %s from AIRS: %s" % (exc.code, body)), exc.code != 429 and exc.code < 500
    except urllib.error.URLError as exc:
        return None, _scrub("network error reaching AIRS: %s" % exc.reason), False
    except ValueError:
        # Raised while the HTTP request is built: a header value or a URL it cannot carry.
        return None, _UNBUILDABLE, True
    except Exception as exc:  # a timeout, a reset connection, ...
        return None, _scrub("scan failed: %s" % exc), False
    try:
        with resp:
            parsed = json.loads(_read_bounded(resp, deadline).decode("utf-8"))
    except Exception as exc:  # a timeout, an oversized answer, bad JSON, ...
        return None, _scrub("scan failed: %s" % exc), False
    if not isinstance(parsed, dict):
        return None, "unexpected scan response shape: %s" % type(parsed).__name__, False
    return parsed, None, False


def _scan_all(endpoint, api_key, payloads, timeout):
    """Each payload as its own scan request (several in parallel); the answers in payload order."""
    if len(payloads) == 1:
        return [_scan(endpoint, api_key, payloads[0], timeout)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(MAX_PARALLEL, len(payloads))) as pool:
        return list(pool.map(lambda p: _scan(endpoint, api_key, p, timeout), payloads))


# --------------------------------------------------------------------------
# the decorator
# --------------------------------------------------------------------------

def airs_protect(
    app_name=None,
    profile_name=None,
    profile_id=None,
    prompt_from=None,
    response_from=None,
    session_id_from=None,
    app_user_from=None,
    ai_model=None,
    user_ip_from=None,
    agent_meta=None,
    context_from=None,
    code_prompt_from=None,
    code_response_from=None,
    on_block=None,
    on_verdict=None,
    on_error="block",
    on_unscannable="block",
    strict_verdict=False,
    apply_masked_data=False,
    response_write=None,
    scan_prompt=True,
    scan_response=True,
    timeout=10.0,
    chunk_chars=CHUNK_CHARS,
):
    """
    Scan a Lambda handler's inbound prompt and outbound response with Prisma AIRS.

    Identity & profile
      app_name          appended to "AWS-Lambda-" in metadata.app_name so SCM
                        logs identify both the integration and your application.
      profile_name      overrides PRISMA_AIRS_PROFILE_NAME.
      profile_id        AI profile UUID; either name or id must resolve.

    Extractors (all optional callables; return None when absent, SKIP to say
    "intentionally nothing to scan here")
      prompt_from(event)                -> str    text to scan before the handler
      response_from(result)             -> str    text to scan after the handler
      session_id_from(event, context)   -> str    conversation/session id (SCM correlation);
                                                  defaults to a Bedrock agent's sessionId
      app_user_from(event, context)     -> str    metadata.app_user (end user identity)
      user_ip_from(event, context)      -> str    metadata.user_ip; defaults to the
                                                  request-context source IP, or the
                                                  address an ALB added to X-Forwarded-For
      context_from(event)               -> str    grounding context for the response leg
                                                  (feeds the "ungrounded" detection); cut to
                                                  20,000 characters and 10 URLs
      code_prompt_from(event)           -> str    pre-extracted code from the prompt
      code_response_from(result)        -> str    pre-extracted code from the response

      The default extractors read every candidate key (PROMPT_KEYS,
      RESPONSE_KEYS) that is present, each value as text (an object or a list
      as its JSON text). On a Bedrock Agents action-group event they read the
      call (inputText, parameters, requestBody) and the response the function
      returns, with its promptSessionAttributes, and both legs go to AIRS as a
      tool_event. The prompt leg reads every shape an event matches: the body
      of anything that looks like an HTTP envelope and the event's own
      candidate keys, beside an action group's call, so keys a caller adds
      cannot hide the field the handler reads.

    Static metadata
      ai_model          string (or callable(event, context)) for metadata.ai_model.
      agent_meta        dict with agent_id / agent_version / agent_arn. Off by
                        default: a plain Lambda is not an AI agent. On an
                        action-group event the agent's id and version are used.

    Verdict handling
      on_block          callable(leg, verdict, event, context) -> replacement
                        return value. Default: HTTP 403 for proxy events, an
                        action-group response for Bedrock agents, and a raised
                        PrismaAirsBlocked for everything else so async event
                        sources keep retry/DLQ semantics.
      on_verdict        callable(leg, verdict) observer, called for every scan
                        verdict (allow or block) -- metrics, audit, alerting.
      on_error          "block" (default) or "allow" when AIRS is unreachable,
                        times out, answers 5xx or 429, or credentials are
                        missing. An answer AIRS refuses (3xx, other 4xx, such as
                        a rejected key or a request over its limits) always blocks,
                        and so does a key that holds a control character once
                        surrounding white space is removed.
      on_unscannable    "block" (default) or "allow" when no text can be
                        extracted, or when part of it is binary. Fail-closed so a
                        misconfigured extractor is caught on the first test.
      strict_verdict    when True, a verdict whose detection services report
                        timeout/error (the `timeout` and `error` flags, an
                        error/timeout category, or a populated per-service
                        `errors` array) is treated per on_error even if action
                        says "allow" -- a degraded scan is not proof of clean
                        content.
      apply_masked_data when True and the response leg's verdict carries
                        response_masked_data with DLP as its only detection, the
                        masked text REPLACES the handler's response instead of
                        blocking it. Each masked character is written back into
                        the field it came from; if any cannot be, the response is
                        withheld. Action-group results and responses scanned in
                        more than one chunk follow the verdict.
      response_write    callable(result, masked_text) -> new result, for
                        writing masked text into custom result shapes. Required
                        alongside a custom response_from: the default writer
                        will not guess which field a custom reader used.

    Toggles
      scan_prompt / scan_response       skip a leg entirely.
      timeout                           seconds per scan call.
      chunk_chars                       characters per scan (1,000 to 90,000;
                                        default 20,000). Longer text is scanned
                                        in several calls, in parallel.
    """
    if on_error not in ("block", "allow"):
        raise ValueError('on_error must be "block" or "allow"')
    if on_unscannable not in ("block", "allow"):
        raise ValueError('on_unscannable must be "block" or "allow"')
    if isinstance(chunk_chars, bool) or not isinstance(chunk_chars, int) or not CHUNK_MIN <= chunk_chars <= CHUNK_MAX:
        raise ValueError("chunk_chars must be an integer from %d to %d" % (CHUNK_MIN, CHUNK_MAX))

    extract_user_ip = user_ip_from or default_user_ip_from
    full_app_name = "%s-%s" % (APP_NAME_PREFIX, app_name) if app_name else APP_NAME_PREFIX

    def _maybe(fn, *args):
        if fn is None:
            return None
        try:
            value = fn(*args)
        except Exception as exc:
            logger.warning("prisma_airs %s", json.dumps(
                {"warning": "metadata extractor %s failed" % getattr(fn, "__name__", "?"),
                 "error": _scrub(exc)}))
            return None
        return value if isinstance(value, str) and value.strip() else None

    def _custom(fn, arg, leg, transaction_id):
        """A custom extractor's text as values, SKIP, or None when it gives no text."""
        try:
            extracted = fn(arg)
        except Exception as exc:
            _log_leg(leg, "extract-error", transaction_id, 0.0, error=str(exc))
            return None
        if isinstance(extracted, _Skip):
            return extracted
        if not isinstance(extracted, str) or not extracted.strip():
            return None
        return [(("custom",), extracted)]

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(event, context=None):
            api_key, key_problem = _api_key()
            profile = profile_name or os.environ.get("PRISMA_AIRS_PROFILE_NAME")
            endpoint = os.environ.get("PRISMA_AIRS_URL", DEFAULT_ENDPOINT)
            agent = _is_agent_event(event)

            # transaction_id: the platform's own unique id for this invocation, so a
            # scan in SCM matches a request in CloudWatch one-to-one.
            transaction_id = getattr(context, "aws_request_id", None) or str(uuid.uuid4())
            session_id = _maybe(session_id_from, event, context)
            if session_id is None and agent and isinstance(event.get("sessionId"), str) \
                    and event["sessionId"].strip():
                session_id = event["sessionId"]

            # Metadata values are fitted to the lengths AIRS accepts: a longer one is refused (HTTP 400), which blocks.
            metadata = {"app_name": fit_field(full_app_name, FIELD_LIMITS["app_name"])}
            app_user = _maybe(app_user_from, event, context)
            if app_user:
                metadata["app_user"] = fit_field(app_user, FIELD_LIMITS["app_user"])
            model = _maybe(ai_model, event, context) if callable(ai_model) else ai_model
            if isinstance(model, str) and model.strip():
                metadata["ai_model"] = fit_field(model, FIELD_LIMITS["ai_model"])
            user_ip = _maybe(extract_user_ip, event, context)
            if user_ip:
                metadata["user_ip"] = user_ip
            if isinstance(agent_meta, dict) and agent_meta:
                metadata["agent_meta"] = _agent_meta(agent_meta)
            elif agent_meta is None and agent and isinstance(event.get("agent"), dict):
                meta = {k: event["agent"].get(v) for k, v in (("agent_id", "id"), ("agent_version", "version"))
                        if isinstance(event["agent"].get(v), str) and event["agent"].get(v)}
                if meta:
                    metadata["agent_meta"] = _agent_meta(meta)

            ai_profile = {}
            if profile_id:
                ai_profile["profile_id"] = profile_id
            if profile:
                ai_profile["profile_name"] = profile

            def blocked(leg, verdict):
                if on_block is not None:
                    return on_block(leg, verdict, event, context)
                return _default_block_response(event, leg, verdict, transaction_id)

            def unscannable(leg):
                """None to go on, or the block when on_unscannable says so."""
                _log_leg(leg, "unscannable", transaction_id, 0.0, neutral=(on_unscannable == "allow"))
                if on_unscannable == "block":
                    return blocked(leg, {"action": "block", "category": "unscannable"})
                return None

            def scan_leg(leg, contents, masking=None, unreadable=False):
                """Scan each contents item as its own request and combine the answers: a block verdict wins
                (the first one is reported), then a refusal, then an outage under on_error. Returns
                ("allow", verdict or None) or ("block", verdict); with masking=(pieces, write), a single scan
                whose verdict carries an applicable masked copy returns ("masked", rewritten result)."""
                if key_problem is not None:
                    # A key that cannot be sent is refused like a key AIRS rejects: it blocks whatever on_error says.
                    _log_leg(leg, "error", transaction_id, 0.0, error=key_problem, refused=True)
                    return "block", {"action": "block", "category": "airs_error", "error": key_problem}
                if not api_key or not ai_profile:
                    reason = "PRISMA_AIRS_API_KEY / PRISMA_AIRS_PROFILE_NAME not set"
                    _log_leg(leg, "error", transaction_id, 0.0, error=reason)
                    if on_error == "block":
                        return "block", {"action": "block", "category": "airs_error", "error": reason}
                    return "allow", None
                base = {
                    # transaction_id and session_id are separate fields; the
                    # legacy tr_id field is never sent.
                    "transaction_id": fit_field(transaction_id, FIELD_LIMITS["transaction_id"]),
                    "ai_profile": ai_profile,
                    "metadata": metadata,
                }
                if session_id:
                    base["session_id"] = fit_field(session_id, FIELD_LIMITS["session_id"])
                started = time.monotonic()
                answers = _scan_all(endpoint, api_key, [dict(base, contents=[c]) for c in contents], timeout)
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
                    if error is None and strict_verdict and action == "allow" and (
                        verdict.get("timeout") or verdict.get("error") or verdict.get("errors")
                        or str(verdict.get("category", "")).lower() in ("error", "timeout")
                    ):
                        error = "degraded scan under strict_verdict (timeout=%s error=%s services=%s)" % (
                            verdict.get("timeout"), verdict.get("error"),
                            ",".join(_degraded_services(verdict)) or "-")
                    if error is not None:
                        if refused:
                            refusal = refusal or error
                        else:
                            outage = outage or error
                        continue
                    verdicts.append(verdict)
                    if action == "block" and first_block is None:
                        first_block = verdict
                    if on_verdict is not None:
                        try:
                            on_verdict(leg, verdict)
                        except Exception as exc:
                            logger.warning("prisma_airs %s", json.dumps(
                                {"warning": "on_verdict callback failed", "error": _scrub(exc)}))
                n = len(contents)
                if masking is not None and n == 1 and verdicts:
                    pieces, write = masking
                    masked = _masked_copy(verdicts[0], "response_masked_data")
                    if masked is not None:
                        changes = _mask_pieces(pieces, masked)
                        rewritten = write(changes) if changes else None
                        if rewritten is None:
                            _log_leg(leg, "mask-unappliable", transaction_id, elapsed, verdict=verdicts[0],
                                     session_id=session_id, unreadable=unreadable)
                            return "block", {"action": "block", "category": "mask_unappliable",
                                             "scan_id": verdicts[0].get("scan_id")}
                        _log_leg(leg, "masked", transaction_id, elapsed, verdict=verdicts[0], session_id=session_id,
                                 unreadable=unreadable)
                        return "masked", rewritten
                if first_block is not None:
                    _log_leg(leg, "block", transaction_id, elapsed, verdict=first_block, session_id=session_id,
                             chunks=n, unreadable=unreadable)
                    return "block", first_block
                if refusal is not None or outage is not None:
                    error = refusal or outage
                    _log_leg(leg, "error", transaction_id, elapsed, verdict=verdicts[0] if verdicts else None,
                             error=error, refused=refusal is not None, chunks=n, unreadable=unreadable)
                    if refusal is not None or on_error == "block":
                        return "block", {"action": "block", "category": "airs_error", "error": error}
                    return "allow", None
                _log_leg(leg, "allow", transaction_id, elapsed, verdict=verdicts[0], session_id=session_id,
                         chunks=n, scan_ids=[v.get("scan_id") for v in verdicts] if n > 1 else None,
                         unreadable=unreadable)
                return "allow", verdicts[0]

            def text_contents(leg, pieces, max_urls, first_extra, every_extra):
                """One contents item per chunk of the leg's text, or None when the leg is too large."""
                parts = _plan(pieces, chunk_chars, max_urls)
                if parts is None:
                    return None
                out = []
                for i, part in enumerate(parts):
                    item = {leg: part}
                    item.update(every_extra)
                    if i == 0:
                        item.update(first_extra)
                    out.append(item)
                return out

            def too_large(leg):
                _log_leg(leg, "too-large", transaction_id, 0.0)
                return blocked(leg, {"action": "block", "category": "too_large"})

            # ---- leg 1: the prompt (or the tool call), before the handler runs ----
            prompt_text, call_text, tool_meta = None, None, None
            if agent:
                server, tool = _agent_tool(event)
                tool_meta = {"ecosystem": TOOL_ECOSYSTEM, "method": "tools/call",
                             "server_name": server, "tool_invoked": tool}
            if scan_prompt:
                # Two groups of pieces: an action group's call, sent as a tool_event input, and prompt text. A
                # custom extractor gives one text, in the group of the event's kind. The default extractor reads
                # every shape the event matches, so keys a caller adds (an action group's, an HTTP envelope's)
                # cannot hide what the handler reads.
                calls, pieces, unreadable = [], [], False
                try:
                    if prompt_from is not None:
                        values = _custom(prompt_from, event, "prompt", transaction_id)
                        if isinstance(values, _Skip):
                            calls = None
                        elif values is not None:
                            read, unreadable = _read_values(values)
                            calls, pieces = (read, []) if agent else ([], read)
                    else:
                        if agent:
                            calls, unreadable = _tool_values(_agent_call(event))
                        values, body_unreadable = _prompt_values(event)
                        pieces, values_unreadable = _read_values(values)
                        unreadable = unreadable or body_unreadable or values_unreadable
                except Exception as exc:          # extraction never breaks the invocation
                    _log_leg("prompt", "extract-error", transaction_id, 0.0, error=str(exc))
                    calls, pieces, unreadable = [], [], False
                if calls is None:
                    _log_leg("prompt", "skipped", transaction_id, 0.0)
                elif not (calls or pieces) or (unreadable and on_unscannable == "block"):
                    out = unscannable("prompt")
                    if out is not None:
                        return out
                else:
                    code_prompt = None
                    if pieces:
                        code_prompt, code_unreadable = _read_extra(_maybe(code_prompt_from, event))
                        if code_unreadable:
                            unreadable = True
                            out = unscannable("prompt") if on_unscannable == "block" else None
                            if out is not None:
                                return out
                    groups = _plan_groups([calls, pieces], chunk_chars, MAX_URLS)
                    if groups is None:
                        return too_large("prompt")
                    if agent:
                        call_text = _joined(calls) if calls else None
                    else:
                        prompt_text = _joined(pieces)
                    contents = [{"tool_event": {"metadata": tool_meta, "input": part}} for part in groups[0]]
                    for i, part in enumerate(groups[1]):
                        item = {"prompt": part}
                        if i == 0 and code_prompt:
                            item["code_prompt"] = code_prompt
                        contents.append(item)
                    outcome, verdict = scan_leg("prompt", contents, unreadable=unreadable)
                    if outcome == "block":
                        return blocked("prompt", verdict)

            # ---- the handler itself -------------------------------------
            result = fn(event, context)

            # ---- leg 2: the response (or the tool result), before it leaves ----
            if scan_response:
                try:
                    if response_from is not None:
                        values = _custom(response_from, result, "response", transaction_id)
                    elif agent:
                        values = [(("output",), _agent_output(result))]
                    else:
                        values = _response_values(result)
                    if isinstance(values, _Skip):
                        pieces, unreadable = None, False
                    elif values is None:
                        pieces, unreadable = [], False
                    elif agent and response_from is None:
                        pieces, unreadable = _tool_values(values[0][1])
                    else:
                        pieces, unreadable = _read_values(values)
                except Exception as exc:
                    _log_leg("response", "extract-error", transaction_id, 0.0, error=str(exc))
                    pieces, unreadable = [], False
                if pieces is None:
                    _log_leg("response", "skipped", transaction_id, 0.0)
                elif not pieces or (unreadable and on_unscannable == "block"):
                    out = unscannable("response")
                    if out is not None:
                        return out
                else:
                    masking = None
                    if agent:
                        output_text = _joined(pieces)
                        parts = _plan(pieces, chunk_chars, MAX_URLS)
                        contents = None
                        if parts is not None:
                            if (len(parts) == 1 and call_text is not None
                                    and len(call_text) + len(output_text) <= chunk_chars
                                    and _urls(call_text) + _urls(output_text) <= MAX_URLS):
                                contents = [{"tool_event": {"metadata": tool_meta, "input": call_text,
                                                            "output": parts[0]}}]
                            else:
                                contents = [{"tool_event": {"metadata": tool_meta, "output": part}}
                                            for part in parts]
                    else:
                        # Send the prompt alongside the response: AIRS detections
                        # that need conversational context see both sides.
                        every = {}
                        if prompt_text:
                            every["prompt"] = _head(prompt_text, CONTEXT_CHARS, CONTEXT_URLS)
                        # Grounding context is context only: binary in it is cut out
                        # and never sent, but the leg is judged on the response. Like
                        # the prompt, it takes a fixed share of each request.
                        grounding = _read_extra(_maybe(context_from, event))[0]
                        if grounding:
                            grounding = _head(grounding, GROUNDING_CHARS, GROUNDING_URLS)
                            if not _blank(grounding):
                                every["context"] = grounding
                        code_response, code_unreadable = _read_extra(_maybe(code_response_from, result))
                        if code_unreadable:
                            unreadable = True
                            out = unscannable("response") if on_unscannable == "block" else None
                            if out is not None:
                                return out
                        # The response chunks get what is left of the 100 URLs a request may hold.
                        beside = list(every.values()) + ([code_response] if code_response else [])
                        budget = max(1, MAX_URLS - sum(_urls(v) for v in beside))
                        contents = text_contents("response", pieces, budget,
                                                 {"code_response": code_response} if code_response else {}, every)
                        if apply_masked_data:
                            masking = (pieces, lambda changes: _apply_masking(result, changes))
                    if contents is None:
                        return too_large("response")
                    outcome, verdict = scan_leg("response", contents, masking, unreadable=unreadable)
                    if outcome == "block":
                        return blocked("response", verdict)
                    if outcome == "masked":
                        result = verdict

            return result

        return wrapper

    def _apply_masking(result, changes):
        """Write each masked value back with the writer for this reader, then check through the reader that
        the values it reads now are exactly the masked ones. None when either fails."""
        try:
            if response_from is not None:
                # A custom reader gives one text, and only its writer knows where it came from.
                if response_write is None or set(changes) != {("custom",)}:
                    return None
                masked = changes[("custom",)]
                rewritten = response_write(result, masked)
                if rewritten is None:
                    return None
                reread = response_from(rewritten)
                return rewritten if isinstance(reread, str) and reread == masked else None
            before = _response_values(result)
            if response_write is not None:
                if len(changes) != 1:
                    return None
                rewritten = response_write(result, next(iter(changes.values())))
            else:
                rewritten = _write_values(result, changes)
            if rewritten is None:
                return None
            # Verify the substitution through the reader: a writer that rewrote
            # some other field would otherwise leave the sensitive original in
            # place and still log a "masked" audit line.
            after = _response_values(rewritten)
            if not isinstance(before, list) or not isinstance(after, list):
                return None
            expected = {path: changes.get(path, value) for path, value in before}
            return rewritten if dict(after) == expected else None
        except Exception:
            return None

    return decorator


# --------------------------------------------------------------------------
# block responses, logging
# --------------------------------------------------------------------------

def _block_details(leg, verdict, transaction_id):
    return {
        "blocked": True,
        "leg": leg,
        "category": verdict.get("category", "unknown"),
        "scan_id": verdict.get("scan_id"),
        "transaction_id": transaction_id,
        "message": "Request blocked by Prisma AIRS (%s scan)." % leg,
    }


def _agent_block_response(event, leg, verdict, transaction_id):
    """A block in the action-group response format, so the agent passes a neutral refusal to its model."""
    body = json.dumps(_block_details(leg, verdict, transaction_id))
    if isinstance(event.get("function"), str):
        response = {"actionGroup": event.get("actionGroup"), "function": event.get("function"),
                    "functionResponse": {"responseState": "REPROMPT", "responseBody": {"TEXT": {"body": body}}}}
    else:
        response = {"actionGroup": event.get("actionGroup"), "apiPath": event.get("apiPath"),
                    "httpMethod": event.get("httpMethod"), "httpStatusCode": 403,
                    "responseBody": {"application/json": {"body": body}}}
    out = {"messageVersion": "1.0", "response": response}
    for key in ("sessionAttributes", "promptSessionAttributes"):
        if isinstance(event.get(key), dict):
            out[key] = event[key]
    return out


def _default_block_response(event, leg, verdict, transaction_id):
    if _is_agent_event(event):
        return _agent_block_response(event, leg, verdict, transaction_id)
    if _is_http_event(event):
        return {
            "statusCode": 403,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps(_block_details(leg, verdict, transaction_id)),
        }
    # Non-HTTP events (direct invoke, SQS, SNS, EventBridge, ...): raise, so
    # async event sources get retry/DLQ semantics instead of a silent success.
    # Pass on_block= to return a value instead if your sync caller prefers one.
    raise PrismaAirsBlocked(leg, verdict, transaction_id)


def _degraded_services(verdict):
    """"feature:status" for each entry of a verdict's per-service `errors` array."""
    errors = verdict.get("errors")
    if not isinstance(errors, list):
        return []
    return ["%s:%s" % (e.get("feature"), e.get("status"))
            for e in errors if isinstance(e, dict)][:5]


# Outcomes that are routine on healthy traffic: a scan ran (or was skipped on
# purpose) and nothing was withheld. Everything else logs at WARNING.
_NEUTRAL_ACTIONS = ("allow", "skipped", "masked")


def _log_leg(leg, action, transaction_id, elapsed_ms, verdict=None, error=None, session_id=None,
             neutral=False, refused=False, chunks=None, scan_ids=None, unreadable=False):
    record = {"leg": leg, "action": action, "transaction_id": transaction_id, "ms": round(elapsed_ms, 1)}
    if unreadable:
        record["unreadable"] = True     # part of the leg was binary and was sent as [binary]
    if session_id:
        record["session_id"] = session_id
    if chunks and chunks > 1:
        record["chunks"] = chunks
    if scan_ids:
        record["scan_ids"] = scan_ids
    if isinstance(verdict, dict):
        record["category"] = verdict.get("category")
        record["scan_id"] = verdict.get("scan_id")
        record["report_id"] = verdict.get("report_id")
        # A verdict field of an unexpected type is loggable but unreadable:
        # logging must never break a scan decision the caller already made.
        try:
            detected = {}
            for side in ("prompt_detected", "response_detected"):
                side_hits = verdict.get(side)
                hits = [k for k, v in side_hits.items() if v] if isinstance(side_hits, dict) else []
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
            details = {}
            for side in ("prompt_detection_details", "response_detection_details"):
                d = verdict.get(side)
                if not isinstance(d, dict):
                    continue
                tgd = d.get("topic_guardrails_details")
                tg = tgd.get("blocked_topics") if isinstance(tgd, dict) else None
                toxd = d.get("toxic_content_details")
                tox = toxd.get("toxic_categories") if isinstance(toxd, dict) else None
                if tg:
                    details.setdefault(side, {})["blocked_topics"] = tg
                if tox:
                    details.setdefault(side, {})["toxic_categories"] = tox
            if details:
                record["details"] = details
        except Exception as exc:
            record["summary_error"] = _scrub(exc)
        if verdict.get("timeout"):
            record["timeout"] = True
        if verdict.get("error"):
            record["error_flag"] = True
        svc_errors = _degraded_services(verdict)
        if svc_errors:
            record["svc_errors"] = svc_errors
        # AIRS handed back a masked copy. Whether it was applied is the action:
        # "masked" only when it was written back.
        for flag, field in (("masked_copy", "response_masked_data"),
                            ("prompt_masked_copy", "prompt_masked_data")):
            md = verdict.get(field) or {}
            if isinstance(md, dict) and md.get("data"):
                record[flag] = True
    if refused:
        record["refused"] = True
    if error is not None:
        record["error"] = _scrub(error)
    line = "prisma_airs %s" % json.dumps(record, default=str)
    if neutral or action in _NEUTRAL_ACTIONS:
        logger.info(line)
    else:
        logger.warning(line)
