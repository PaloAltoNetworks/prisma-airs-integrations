"""
Prisma AIRS interceptor for Amazon Bedrock AgentCore Gateway (MCP, inference and HTTP traffic).

One Lambda function on both interception points of a gateway scans the traffic that passes it with Palo Alto
Networks Prisma AI Runtime Security (AIRS):

    MCP        REQUEST: tool arguments (a tool_event), prompt requests and other client requests, and the answers a
               client sends back to a server. RESPONSE: tool results (a tool_event, with the arguments beside them),
               tool lists and semantic search results (tools/list tool_events; a tool that is blocked is left out of
               the list), prompt messages and resource text,
               requests a server sends to the client, and JSON-RPC errors
    inference  the Chat Completions, Responses and Messages routes, Bedrock InvokeModel, and Converse through a
               passthrough target. REQUEST: everything the model will read (system text, user turns, the assistant
               turns of the history the client sends, tool results) and the tool definitions (tools/list
               tool_events). RESPONSE: the reply, each tool call the model wrote (a tool_event), and the citations
               and results of tools the provider ran (web search and fetch included); a streamed reply is assembled
               from its events first
    HTTP       AgentCore Runtime and other HTTP targets: the body decides how it is read, whatever the path ends with:
               MCP as the MCP traffic above, A2A by the text of its messages, tasks and artifacts (a reply also goes as
               a prompt, since another agent usually reads it), a body shaped like a model API's by that API's reader,
               any other JSON by its every string and number, as the agent reads it; nothing in a JSON-RPC body goes
               unread

Text bound for a model goes to Prisma AIRS as a prompt or a tool_event, which are checked for prompt injection; text
bound for a person (a model's reply, an elicitation) goes as a response. Nothing in a body goes unread because a reader
did not know where to look: every member a reader does not read is read too, at the top of a body (structured-output
schemas included) and inside its messages, content blocks, items and stream events, but the control parameters no
model or client reads (model, stream, temperature, the token limits and the like) and the ids, types, roles,
positions, reports and switches when they hold no free text; embedding vectors are never sent as text, and credentials
never (members named like credentials, and the credentials a URL carries). Strings reach Prisma AIRS as the
characters they stand for: JSON escapes are read before a scan. The text of text blocks, embedded resources, prompt
messages, resources and sampling messages goes as the model reads it, followed by the rest of the message as JSON, never
written into JSON again (where every quote would be an escape). A gzip, zlib or deflate body is decompressed (up to
GZIP_MAX_BYTES), and JSON is read in UTF-8, UTF-16 or UTF-32, every value of a repeated member name included. Images,
audio and other binary content cannot be read as text and follow PRISMA_AIRS_ON_UNSCANNABLE, as do compressed bodies
that cannot be decompressed, a member that holds a value of another type than its API gives it (a list member holding
a string, a text holding an object; the text beside it is still read, and a stream's assemblers read the value too),
and the batches of the gateway's STREAM response mode (a block cannot land before the client reads a batch). Errors
reaching Prisma AIRS fail closed unless PRISMA_AIRS_ON_ERROR=allow.

A block answers the client the way it expects. MCP: an isError result for tools/call, a JSON-RPC error (code
BLOCK_ERROR_CODE) for every other method, at HTTP 200, with the same JSON-RPC id (on MCP and A2A targets reached over
HTTP too). Inference and HTTP routes: HTTP 403 with an error in the client's own format (the error object of the Chat
Completions and Responses APIs, that of the Messages API, an AccessDeniedException for Bedrock InvokeModel and Converse,
{"error": {"message"}} for other JSON).
Each carries a neutral message with the scan ID. The interceptor never raises: a raised error would reach the client
as a gateway error.

Single file, standard library only, Python 3.10 or later. boto3, which the Lambda Python runtime provides, is imported
only to read the API key from AWS Secrets Manager when PRISMA_AIRS_API_KEY_SECRET_ARN is set.

Environment variables:

    PRISMA_AIRS_API_KEY             API key from Strata Cloud Manager, or
    PRISMA_AIRS_API_KEY_SECRET_ARN  a Secrets Manager secret holding it (the key, or JSON {"api_key": "..."})
    PRISMA_AIRS_PROFILE_NAME        AI security profile name, or
    PRISMA_AIRS_PROFILE_ID          AI security profile id
    PRISMA_AIRS_URL                 regional endpoint (default: the US endpoint)
    PRISMA_AIRS_ON_ERROR            block (default) | allow: Prisma AIRS unreachable, slow, rate-limited or garbled
    PRISMA_AIRS_ON_UNSCANNABLE      block (default) | allow: content that cannot be read as text
    PRISMA_AIRS_APPLY_MASKED_DATA   false (default) | true: write the masked copy into tool arguments and results,
                                    and into the user, system and tool-result text of inference and HTTP requests
                                    and the text of replies that are not streamed, when every other scan of the
                                    point passed cleanly and no copy of the text is left where it cannot be written
                                    (logprobs, audio): otherwise block
    PRISMA_AIRS_APP_NAME            metadata.app_name is "AWS-AgentCore-Gateway-" followed by this value
    PRISMA_AIRS_TIMEOUT_S           seconds per scan request (default 10)
    PRISMA_AIRS_CHUNK_CHARS         characters per scan (default 20000; 1000 to 90000)
    PRISMA_AIRS_IDENTITY            iam (default) | jwt-sub: metadata.app_user from the caller's IAM principal, or
                                    from the bearer token's sub claim (needs request headers passed through)
    PRISMA_AIRS_STRICT_VERDICT      false (default) | true: an allow whose detection services timed out or failed
                                    counts as an error
    PRISMA_AIRS_PROVIDER_WEB_TOOLS  allow (default) | block: refuse model requests (on the inference routes, and a
                                    model API's body on any path) that declare web search or fetch tools or MCP
                                    servers the model provider runs (what they fetch reaches the model unscanned)
    PRISMA_AIRS_ON_BLOCKED_TOOL     remove (default) | block: a tool list in which Prisma AIRS blocks a tool reaches
                                    the client without that tool, once the others were allowed on their own; block
                                    keeps the whole list back

Usage:

    Lambda handler: prisma_airs_gateway.handler          (both interception points)

    from prisma_airs_gateway import wrap                 (a gateway whose slots already hold your interceptor)
    handler = wrap(my_interceptor)
"""

import base64
import bisect
import concurrent.futures
import copy
import gzip
import hashlib
import hmac
import json
import logging
import os
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import OrderedDict
from dataclasses import dataclass, field

logger = logging.getLogger("prisma_airs")
if logger.level == logging.NOTSET:
    # Lambda's default log configuration leaves the root logger at WARNING; without this every INFO decision line
    # would be dropped before it reaches CloudWatch.
    logger.setLevel(logging.INFO)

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


# ---------------------------------------------------------------- constants

DEFAULT_URL = "https://service.api.aisecurity.paloaltonetworks.com"
SCAN_PATH = "/v1/scan/sync/request"
APP_NAME_PREFIX = "AWS-AgentCore-Gateway"
TOOL_ECOSYSTEM = "mcp"                      # the only tool_event ecosystem Prisma AIRS accepts
SEARCH_TOOL = "x_amz_bedrock_agentcore_search"
SEPARATOR = "___"                           # gateway tool names are <target>___<tool>
REQUEST, RESPONSE = "REQUEST", "RESPONSE"

# The JSON-RPC error code of a block (every method but tools/call). It sits outside JSON-RPC's reserved range
# (-32768 to -32000), where the JSON-RPC and MCP codes live, and differs from the gateway's own codes (-32002 and
# -20001 for a policy denial, -32602 for an unknown tool).
BLOCK_ERROR_CODE = -30403
# Where a block made on the REQUEST point carries its tag, so the RESPONSE point can recognise it (see _own_block).
BLOCK_MARKER = "com.paloaltonetworks/prisma-airs-block"
# Tag the blocks made on the REQUEST point (in result._meta, or in error.data), so that the RESPONSE point passes them
# without a second scan. With False no tag is sent, and the RESPONSE point scans such a block like any response.
TAG_OWN_BLOCKS = True
RESULT_TYPE_SINCE = "2026-07-28"            # MCP versions from this one expect resultType in a tool result

# How a tool argument or result too long for one scan is sent: as tool_event chunks, or as prompt chunks.
CHUNKED_TOOL_CONTENT = "tool_event"
MAX_PARALLEL_SCANS = 4                      # scans of one interception point that run at the same time
TIME_MARGIN_S = 2.0                         # kept from the Lambda's remaining time to return a block in time
DEFAULT_BUDGET_S = 60.0                     # the time budget when there is no Lambda context
MAX_ANSWER_BYTES = 10 * 1024 * 1024         # a verdict is a few kilobytes; more is a peer to stop reading
KEY_CACHE_S = 3600                          # the key read from Secrets Manager is kept this long per container
METADATA_CHARS = 128                        # server_name and tool_invoked are cut to this length

# Error classes that are outages (they follow PRISMA_AIRS_ON_ERROR). Every other error is a refusal and blocks.
OUTAGE_CLASSES = frozenset({"timeout", "connect", "http_5xx", "http_429", "bad_answer", "degraded"})

_PASS_BOTH = frozenset({"initialize", "ping", "server/discover", "logging/setLevel", "completion/complete",
                        "resources/subscribe", "resources/unsubscribe"})
_PASS_REQUEST = frozenset({"tools/list", "prompts/list", "resources/list", "resources/templates/list",
                           "resources/read"})
_PROTOCOL = ("_meta", "requestState")       # protocol metadata and opaque server state: never shown to a model
_NO_BODY_METHODS = ("GET", "DELETE", "HEAD", "OPTIONS")


# ---------------------------------------------------------------- configuration and decisions

@dataclass(frozen=True)
class Config:
    """Interceptor settings. Config.from_env() reads the environment; a dict passed as config= overrides it."""

    api_key: str = field(default=None, repr=False)          # never shown, so a logged Config cannot leak it
    api_key_secret_arn: str = None
    profile_name: str = None
    profile_id: str = None
    url: str = DEFAULT_URL
    on_error: str = "block"
    on_unscannable: str = "block"
    apply_masked_data: bool = False
    app_name: str = None
    timeout_s: float = 10.0
    chunk_chars: int = CHUNK_CHARS
    identity: str = "iam"
    strict_verdict: bool = False
    provider_web_tools: str = "allow"
    on_blocked_tool: str = "remove"
    problems: tuple = ()

    @property
    def full_app_name(self):
        return APP_NAME_PREFIX + "-" + self.app_name if self.app_name else APP_NAME_PREFIX

    @classmethod
    def from_env(cls, environ=None, **overrides):
        env = os.environ if environ is None else environ
        values = {}
        for name, var in _ENV.items():
            value = overrides.get(name)
            if value is None:
                value = env.get(var)
                value = value.strip() if isinstance(value, str) and value.strip() else None
            values[name] = value
        problems = ["unknown setting " + k for k in sorted(set(overrides) - set(_ENV) - {"problems"})]
        return _checked(values, problems)


_ENV = {"api_key": "PRISMA_AIRS_API_KEY", "api_key_secret_arn": "PRISMA_AIRS_API_KEY_SECRET_ARN",
        "profile_name": "PRISMA_AIRS_PROFILE_NAME", "profile_id": "PRISMA_AIRS_PROFILE_ID", "url": "PRISMA_AIRS_URL",
        "on_error": "PRISMA_AIRS_ON_ERROR", "on_unscannable": "PRISMA_AIRS_ON_UNSCANNABLE",
        "apply_masked_data": "PRISMA_AIRS_APPLY_MASKED_DATA", "app_name": "PRISMA_AIRS_APP_NAME",
        "timeout_s": "PRISMA_AIRS_TIMEOUT_S", "chunk_chars": "PRISMA_AIRS_CHUNK_CHARS",
        "identity": "PRISMA_AIRS_IDENTITY", "strict_verdict": "PRISMA_AIRS_STRICT_VERDICT",
        "provider_web_tools": "PRISMA_AIRS_PROVIDER_WEB_TOOLS", "on_blocked_tool": "PRISMA_AIRS_ON_BLOCKED_TOOL"}


def _checked(values, problems):
    """A Config from raw values; anything invalid is a problem, and a Config with problems blocks every call."""
    out = {}

    def text(name):
        v = values.get(name)
        if v is None:
            return None
        if not isinstance(v, str):
            problems.append(_ENV[name] + " must be text")
            return None
        return v.strip() or None

    for name in ("api_key", "api_key_secret_arn", "profile_name", "profile_id", "app_name"):
        out[name] = text(name)
    if out["api_key"] is not None and not _sendable(out["api_key"]):
        problems.append("PRISMA_AIRS_API_KEY " + UNSENDABLE_KEY)
        out["api_key"] = None
    url = text("url") or DEFAULT_URL
    if not url.lower().startswith("https://") or len(url) <= len("https://") or any(c.isspace() for c in url):
        problems.append("PRISMA_AIRS_URL must be an https:// URL")
        url = DEFAULT_URL
    out["url"] = url.rstrip("/")
    for name, allowed in (("on_error", ("block", "allow")), ("on_unscannable", ("block", "allow")),
                          ("identity", ("iam", "jwt-sub")), ("provider_web_tools", ("allow", "block")),
                          ("on_blocked_tool", ("remove", "block"))):
        v = values.get(name)
        v = allowed[0] if v is None else str(v).strip().lower()
        if v not in allowed:
            problems.append("%s must be %s" % (_ENV[name], " or ".join(allowed)))
            v = allowed[0]
        out[name] = v
    for name in ("apply_masked_data", "strict_verdict"):
        v = values.get(name)
        if v is None or isinstance(v, bool):
            out[name] = bool(v)
            continue
        word = str(v).strip().lower()
        if word in ("1", "true", "yes", "on"):
            out[name] = True
        elif word in ("0", "false", "no", "off"):
            out[name] = False
        else:
            problems.append(_ENV[name] + " must be true or false")
            out[name] = False
    try:
        t = 10.0 if values.get("timeout_s") is None else float(values["timeout_s"])
        if not 0 < t <= 900:
            raise ValueError
    except (TypeError, ValueError):
        problems.append("PRISMA_AIRS_TIMEOUT_S must be a number of seconds above 0")
        t = 10.0
    out["timeout_s"] = t
    try:
        n = values.get("chunk_chars")
        n = CHUNK_CHARS if n is None else n
        if isinstance(n, bool) or isinstance(n, float):
            raise ValueError
        n = int(n)
        if not 1000 <= n <= 90000:
            raise ValueError
    except (TypeError, ValueError):
        problems.append("PRISMA_AIRS_CHUNK_CHARS must be a whole number from 1000 to 90000")
        n = CHUNK_CHARS
    out["chunk_chars"] = n
    return Config(problems=tuple(problems), **out)


def _config(config):
    if config is None:
        return Config.from_env()
    if isinstance(config, Config):
        values = {name: getattr(config, name) for name in _ENV}
        return _checked(values, list(config.problems))
    if isinstance(config, dict):
        return Config.from_env(**config)
    return Config(problems=("config must be a Config, a dict or None",))


@dataclass
class Decision:
    """What the interceptor decided at one interception point.

    action    "allow" (scanned and allowed, or passed by a posture), "block", "mask" (the masked copy was written),
              "remove" (a tool list went on without its blocked tools) or "skip" (nothing to scan: a handshake, a
              notification, a list request, its own earlier block)
    output    the interceptor output to return to the gateway
    scan_ids  the Prisma AIRS scan IDs of this decision, in order
    reason    why, starting with a category: pass, verdict, masked, mask_unappliable, removed, unscannable, outage,
              refusal, time_budget, batch, malformed, configuration, customer_error or internal
    """

    action: str
    output: dict
    scan_ids: list = field(default_factory=list)
    reason: str = ""


class _Outcome:
    """How one scan request ended: a verdict, an outage, a refusal, or the time budget running out."""

    __slots__ = ("kind", "verdict", "detail")

    def __init__(self, kind, verdict=None, detail=""):
        self.kind = kind
        self.verdict = verdict
        self.detail = detail


def _action(verdict):
    return str(verdict.get("action", "")).lower() if isinstance(verdict, dict) else ""


def _combine(outcomes, on_error):
    """(action, category, outcome): a block verdict wins, then a refusal or the time budget (whatever on_error says),
    then an outage (on_error decides), otherwise allow."""
    for o in outcomes:
        if o.kind == "verdict" and _action(o.verdict) == "block":
            return "block", "verdict", o
    for o in outcomes:
        if o.kind in ("refusal", "time_budget"):
            return "block", o.kind, o
    for o in outcomes:
        if o.kind == "outage":
            return ("allow" if on_error == "allow" else "block"), "outage", o
    return "allow", "verdict", None


def _degraded(verdict):
    return bool(verdict.get("timeout") is True or verdict.get("error") is True or verdict.get("errors")
                or str(verdict.get("category", "")).lower() in ("error", "timeout"))


# ---------------------------------------------------------------- what is sent for each message

class _Plan:
    __slots__ = ("action", "category", "reason", "items", "labels", "mask", "listing", "cache_keys")

    def __init__(self):
        self.action, self.category, self.reason = "scan", "", ""
        self.items, self.labels, self.mask = [], set(), None
        self.listing = None             # the tool list the answer carries (a _Listing), to leave blocked tools out
        self.cache_keys = []            # verdict-cache keys of what the items carry, kept after a clean allow

    def passes(self, reason):
        self.action, self.reason = "pass", reason
        return self

    def blocks(self, category, reason):
        self.action, self.category, self.reason = "block", category, reason
        return self

    def jt(self, value):
        """Our JSON text of a value; binary cut out is labelled binary, a value that cannot be written unreadable."""
        text, unreadable = read_for_airs(value, as_json=True)
        if text is None:
            self.labels.add("unreadable")
        elif unreadable:
            self.labels.add("binary")
        return text

    def field(self, name, value, limit, max_urls):
        text = self.jt(value)
        for part in chunks(text, limit, max_urls) if text is not None else []:
            self.items.append({name: part})

    def model_text(self, texts, rest, parts=None):
        """Each text as the model reads it, then our JSON text of what is left, joined by line breaks. JSON inside a
        text is read in place, never written again as a JSON string. A text that is blank or nothing but [binary] once
        read is dropped, its label kept. parts, when given, receives (k, text, flagged) for each part joined, in
        order: k is the position in texts, or None for what is left; flagged says that binary was cut out of the text
        or that it starts with a data URI (what is left is mapped string by string, so it is never flagged whole)."""
        joined = []
        for k, value in enumerate(texts):
            text, unreadable = read_for_airs(value)
            if text is None:
                self.labels.add("unreadable")
                continue
            if unreadable:
                self.labels.add("binary")
            if text.replace(BINARY, "").strip(_WHITE):
                joined.append(text)
                if parts is not None:
                    parts.append((k, text, unreadable))
        if rest:
            text = self.jt(rest)
            if text is not None:
                joined.append(text)
                if parts is not None:
                    parts.append((None, text, False))
        return "\n".join(joined)

    def text_field(self, name, texts, rest, limit, max_urls):
        for part in chunks(self.model_text(texts, rest), limit, max_urls):
            self.items.append({name: part})


def _without(value, extra=()):
    if not isinstance(value, dict):
        return value
    return {k: v for k, v in value.items() if k not in _PROTOCOL and k not in extra}


def _meta_text(value):
    return _whole(str(value))[:METADATA_CHARS]


def _tool_names(name, gateway):
    """(server_name, tool_invoked): the target and the tool of a gateway tool name, split at the first separator."""
    if not isinstance(name, str) or not name:
        return _meta_text(gateway), "unknown"
    if SEPARATOR in name:
        target, tool = name.split(SEPARATOR, 1)
        return _meta_text(target or gateway), _meta_text(tool or "unknown")
    return _meta_text(gateway), _meta_text(name)


def _tool_event(server, tool, method="tools/call", inp=None, out=None):
    md = {"ecosystem": TOOL_ECOSYSTEM, "method": method, "server_name": server}
    if tool is not None:
        md["tool_invoked"] = tool
    event = {"metadata": md}
    if inp is not None:
        event["input"] = inp
    if out is not None:
        event["output"] = out
    return {"tool_event": event}


def _url_count(text):
    return len(_URL.findall(text))


def _strip_item(item, labels):
    """Binary MCP content is taken out before a scan; the label says what was taken."""
    if not isinstance(item, dict):
        return item
    kind = item.get("type")
    if kind in ("image", "audio"):
        labels.add(kind)
        return {"type": kind}
    resource = item.get("resource")
    if kind == "resource" and isinstance(resource, dict) and "blob" in resource:
        labels.add("resource_blob")
        return dict(item, resource={k: v for k, v in resource.items() if k != "blob"})
    if "blob" in item:
        labels.add("blob")
        return {k: v for k, v in item.items() if k != "blob"}
    return item


def _strip(payload, labels):
    """Binary content out of a result or request: content and contents lists, message contents, a task's result,
    the requests of an input_required result and the answers a client sends back."""
    if not isinstance(payload, dict):
        return payload
    out = dict(payload)
    for key in ("content", "contents"):
        value = out.get(key)
        if isinstance(value, list):
            out[key] = [_strip_item(i, labels) for i in value]
        elif key == "content" and isinstance(value, dict):
            out[key] = _strip_item(value, labels)
    messages = out.get("messages")
    if isinstance(messages, list):
        kept = []
        for m in messages:
            if isinstance(m, dict) and "content" in m:
                c = m["content"]
                m = dict(m, content=[_strip_item(i, labels) for i in c] if isinstance(c, list)
                         else _strip_item(c, labels))
            kept.append(m)
        out["messages"] = kept
    if isinstance(out.get("result"), dict):
        out["result"] = _strip(out["result"], labels)
    for key in ("inputRequests", "inputResponses"):
        value = out.get(key)
        if isinstance(value, dict):
            nested = {}
            for k, v in value.items():
                if isinstance(v, dict) and isinstance(v.get("params"), dict):
                    v = dict(v, params=_strip(v["params"], labels))
                nested[k] = _strip(v, labels)
            out[key] = nested
    return out


# Text bound for a model is sent as the model reads it: the text of each text block, embedded resource, prompt
# message, resource and sampling message by itself, then our JSON text of what is left of the message. Written inside
# JSON, every quote of a text that holds JSON would be an escape, and Prisma AIRS reads text as it is written.

def _taken(block):
    """(text, left): the text a model reads in one MCP content block, and what is left of the block (None when nothing
    is). A text block gives its text, an embedded resource the text of its resource. What is left counts as nothing
    when it holds no member but the type (and, for a resource, a resource that holds nothing more)."""
    if not isinstance(block, dict):
        return None, block
    if block.get("type") == "text" and isinstance(block.get("text"), str):
        left = {k: v for k, v in block.items() if k != "text"}
        return block["text"], (left if set(left) - {"type"} else None)
    resource = block.get("resource")
    if block.get("type") == "resource" and isinstance(resource, dict) and isinstance(resource.get("text"), str):
        inner = {k: v for k, v in resource.items() if k != "text"}
        left = dict(block, resource=inner)
        return resource["text"], (left if inner or set(block) - {"type", "resource"} else None)
    return None, block


def _split_blocks(blocks, texts, found=None, kept_at=None):
    """Each block's text into texts (its position into found), in order; the blocks that have something left (their
    positions into kept_at)."""
    kept = []
    for i, block in enumerate(blocks):
        text, left = _taken(block)
        if text is not None:
            texts.append(text)
            if found is not None:
                found.append(i)
        if left is not None:
            kept.append(left)
            if kept_at is not None:
                kept_at.append(i)
    return kept


def _split_result(result):
    """(texts, rest, paths, kept): the text of a tools/call result's text blocks and embedded resources, what is left
    of the result (isError false and resultType "complete" count as nothing), where each text stands in the result,
    and the position in the result's content of each block left in rest (None when content is not a list)."""
    texts, rest, found, kept = [], dict(result), [], None
    content = rest.get("content")
    if isinstance(content, list):
        kept = []
        left = _split_blocks(rest.pop("content"), texts, found, kept)
        if left:
            rest["content"] = left
    if rest.get("isError") is False:
        del rest["isError"]
    if rest.get("resultType") == "complete":
        del rest["resultType"]
    paths = [("content", i, "text") if content[i].get("type") == "text" else ("content", i, "resource", "text")
             for i in found]
    return texts, rest, paths, kept


def _split_messages(payload):
    """(texts, rest) of a prompts/get result or sampling parameters: the text of each message's content (one block or
    a list), and what is left. A message left with nothing but its role is left out."""
    texts, rest = [], dict(payload)
    if isinstance(rest.get("messages"), list):
        kept = []
        for message in rest.pop("messages"):
            if not isinstance(message, dict):
                kept.append(message)
                continue
            left = {k: v for k, v in message.items() if k != "content"}
            if isinstance(message.get("content"), list):
                content = _split_blocks(message["content"], texts) or None
            else:
                text, content = _taken(message.get("content"))
                if text is not None:
                    texts.append(text)
            if content is not None:
                left["content"] = content
            if set(left) - {"role"}:
                kept.append(left)
        if kept:
            rest["messages"] = kept
    return texts, rest


def _split_contents(result):
    """(texts, rest) of a resources/read result: the text of each resource, and what is left of each."""
    texts, rest = [], dict(result)
    if isinstance(rest.get("contents"), list):
        kept = []
        for item in rest.pop("contents"):
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                texts.append(item["text"])
                item = {k: v for k, v in item.items() if k != "text"}
                if not item:
                    continue
            kept.append(item)
        if kept:
            rest["contents"] = kept
    return texts, rest


# What Prisma AIRS reads of a tool in a tools/list event (measured on the live API): these members of MCP's, each with a
# value of the type MCP gives it. Any other member goes unread, and a value of another type refuses the whole event.
_MCP_TOOL = {"name": str, "title": str, "description": str, "inputSchema": dict, "outputSchema": dict,
             "annotations": dict, "_meta": dict}
_MCP_HINTS = {"title": str, "readOnlyHint": bool, "destructiveHint": bool, "idempotentHint": bool,
              "openWorldHint": bool}
_TOOL_HOLDERS = ("function", "custom", "toolSpec", "systemTool")    # the member some model APIs put a definition in
_INPUT_SCHEMAS = ("inputSchema", "parameters", "input_schema")      # what MCP and the model APIs call its parameters


def _mcp_tool(tool):
    """A tool of a list, or a tool definition written for a model API, as MCP lists a tool. The name, title,
    description, schemas and annotations go where MCP has them and everything else under _meta, which Prisma AIRS reads
    whole, so nothing of a definition goes unread whatever API it is written for."""
    if not isinstance(tool, dict):
        return {"name": "", "_meta": {"tool": tool}}
    holder = None if isinstance(tool.get("name"), str) else \
        next((k for k in _TOOL_HOLDERS if isinstance(tool.get(k), dict)), None)
    definition = tool[holder] if holder else tool
    schema = next((k for k in _INPUT_SCHEMAS if isinstance(definition.get(k), dict)), None)
    listed, rest = {}, {}
    for key, value in definition.items():
        member = "inputSchema" if key == schema else key
        if member not in _MCP_TOOL or not isinstance(value, _MCP_TOOL[member]):
            rest[key] = value
        elif member == "annotations":
            hints = {k: v for k, v in value.items() if k in _MCP_HINTS and isinstance(v, _MCP_HINTS[k])}
            listed[member] = hints
            if len(hints) < len(value):
                rest[key] = {k: v for k, v in value.items() if k not in hints}
        elif member in ("inputSchema", "outputSchema") and set(value) == {"json"} and isinstance(value["json"], dict):
            listed[member] = value["json"]
        else:
            listed[member] = value
    more = {"tool": {k: v for k, v in tool.items() if k != holder} if holder else {}, "definition": rest}
    more = {k: v for k, v in more.items() if v}
    listed.setdefault("name", "")
    if more:
        if "_meta" in listed:
            more["_meta"] = listed["_meta"]
        listed["_meta"] = more
    return listed


class _Listing:
    """The tool list an answer carries, kept so that a blocked tool can be left out of it. size: how many tools it
    holds; inside: True for a list that stands as JSON text in the one block of a search result, False for the tools of
    a tools/list result; paged: whether the list has other pages; message: the place of the answer among the messages
    of a reply over HTTP; scans: for each scan item that carries tools, their server (None for a part of one tool too
    large for a batch) and the (place in the list, JSON text) of each."""

    __slots__ = ("size", "inside", "paged", "message", "scans")

    def __init__(self, size, inside=False, paged=False):
        self.size, self.inside, self.paged, self.message, self.scans = size, inside, paged, 0, {}

    def moved(self, by, message):
        """The listing of one message of a reply, whose scan items follow by others in the plan of the whole reply."""
        self.message, self.scans = message, {i + by: carried for i, carried in self.scans.items()}
        return self


def _list_event(server, texts):
    return _tool_event(server, None, "tools/list", out="[" + ",".join(texts) + "]")


def _tools_list(plan, tools, gateway, limit, max_urls, name_of=None, listing=None):
    """Tools grouped by target, in batches of whole tools within limit characters and max_urls URL starts, each a
    bare JSON array of tools in MCP's shape; a tool too large for a batch goes as prompt chunks. name_of reads a tool's
    name (default: its name member). listing, when given, receives which tools each scan item carries."""
    groups = {}
    for place, tool in enumerate(tools):
        name = name_of(tool) if name_of else tool.get("name") if isinstance(tool, dict) else None
        group = name.split(SEPARATOR, 1)[0] if isinstance(name, str) and SEPARATOR in name else gateway
        groups.setdefault(group or gateway, []).append((place, tool))

    def send(server, batch):
        if not batch:
            return
        if listing is not None:
            listing.scans[len(plan.items)] = (server, batch)
        plan.items.append(_list_event(server, [text for _place, text in batch]))

    for group, members in groups.items():
        server = _meta_text(group)
        batch, size, urls = [], 0, 0
        for place, tool in members:
            text = plan.jt(_mcp_tool(tool))
            if text is None:
                continue
            n = _url_count(text)
            if len(text) + 2 > limit or n > max_urls:
                send(server, batch)
                batch, size, urls = [], 0, 0
                for part in chunks(text, limit, max_urls):
                    if listing is not None:
                        listing.scans[len(plan.items)] = (None, [(place, text)])
                    plan.items.append({"prompt": part})
                continue
            if batch and (size + 1 + len(text) > limit or urls + n > max_urls):
                send(server, batch)
                batch, size, urls = [], 0, 0
            size = size + 1 + len(text) if batch else 2 + len(text)
            urls += n
            batch.append((place, text))
        send(server, batch)


def _full(outcome, action):
    """True when a scan ended in this verdict and every detection ran."""
    return outcome.kind == "verdict" and _action(outcome.verdict) == action and not _degraded(outcome.verdict)


def _unfinished(outcome):
    return "a scan of it did not finish: " + (outcome.detail or "a detection timed out or failed")


def _findings(tools, verdict):
    """For each tool of a blocked tools/list event, whether something was found in it, or None when the answer does not
    say so for certain. Prisma AIRS answers with one entry per tool, in the order sent."""
    detected = verdict.get("tool_detected")
    side = detected.get("output_detected") if isinstance(detected, dict) else None
    entries = side.get("detection_entries") if isinstance(side, dict) else None
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries) \
            or [e.get("tool_invoked") for e in entries] != [json.loads(text).get("name") or "" for _p, text in tools]:
        return None
    found = [bool(_true_names(e.get("detections"), set())) for e in entries]
    return found if any(found) else None


LONE_SCANS = 10                 # tools with a finding that are scanned alone; when there are more, all count as blocked


def _blocked_tools(listing, outcomes, scan):
    """The tools to leave out of a list that Prisma AIRS blocked, as ({place in the list: JSON text}, None), once every
    other tool has a full allow; (None, why) when the whole list stays back. scan takes scan items and returns how each
    ended.

    What shared a scan with a blocked tool is scanned again without it. A finding is not yet a block, because a profile
    can allow what it detects: where several tools of one scan have a finding, each is scanned alone, and those that
    are allowed stay."""
    out, rest, several = {}, [], []
    for i, outcome in enumerate(outcomes):
        if _full(outcome, "allow"):
            continue
        if outcome.kind != "verdict" or _action(outcome.verdict) != "block":
            return None, _unfinished(outcome)
        server, tools = listing.scans.get(i, (None, ()))
        if not tools:
            return None, "what stands beside its tools was blocked"
        found = _findings(tools, outcome.verdict) if server is not None else [True]     # None: a part of one tool
        if found is None:
            return None, "the answer does not say which tool was blocked"
        flagged = [t for t, bad in zip(tools, found) if bad]
        if len(flagged) > 1:
            several.append((server, flagged))
        else:
            out.update(flagged)
        if len(flagged) < len(tools):
            rest.append((server, [t for t, bad in zip(tools, found) if not bad]))
    lone = [(server, [t]) for server, flagged in several for t in flagged]
    if len(lone) > LONE_SCANS:
        out.update(t for _server, (t,) in lone)
        lone, several = [], []
    ended = scan([_list_event(server, [text for _place, text in tools]) for server, tools in rest + lone])
    for outcome in ended[:len(rest)]:
        if not _full(outcome, "allow"):
            return None, "what is left of it was blocked too" if _action(outcome.verdict) == "block" \
                else _unfinished(outcome)
    out.update(t for (_server, (t,)), outcome in zip(lone, ended[len(rest):]) if not _full(outcome, "allow"))
    if any(not any(place in out for place, _text in flagged) for _server, flagged in several):
        return None, "no tool of it is blocked alone"
    if len(out) == listing.size and not listing.paged:
        return None, "no tool is left"
    return out, None


def _json_again(value, ascii_only=False):
    """A rewritten value as JSON text. Half a surrogate pair, which UTF-8 cannot carry, stays the escape it came as."""
    text = json.dumps(value, ensure_ascii=ascii_only, separators=(",", ":"), allow_nan=False)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return _json_again(value, True)
    return text


def _leave_out(result, listing, places):
    """The result without the tools at these places of its list; nothing else in it changes."""
    holder = _parse(result["content"][0]["text"]) if listing.inside else result
    holder["tools"] = [tool for i, tool in enumerate(holder["tools"]) if i not in places]
    if listing.inside:
        result["content"][0]["text"] = _json_again(holder)


NAMED_TOOLS = 10                # how many left-out tools the log line names
_PLAIN_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")            # the characters MCP gives tool names


def _left_out(out, listing):
    """What the log line says of the tools left out: their names, or the place in the list of one whose name is not a
    plain one (it can hold any text)."""
    named = []
    for place in sorted(out)[:NAMED_TOOLS]:
        name = json.loads(out[place]).get("name")
        named.append(name if isinstance(name, str) and _PLAIN_NAME.fullmatch(name) else "tool %d" % (place + 1))
    more = " and %d more" % (len(out) - NAMED_TOOLS) if len(out) > NAMED_TOOLS else ""
    return "removed: Prisma AIRS blocked %d of %d tools, left out of the list: %s%s" % (
        len(out), listing.size, ", ".join(named), more)


def _parse(text):
    try:
        return json.loads(text, parse_constant=_not_json)
    except (ValueError, RecursionError):
        return None


def _empty(value):
    return value is None or value == {} or value == [] or value == ""


def _tool_result(plan, server, tool, args, result, failed, limit, max_urls, output_only):
    """A tools/call result as a tool_event output: the text of its text blocks and embedded resources as the model
    reads it, then our JSON text of what is left; a JSON-RPC error as our JSON text. The input goes beside it when
    both fit one scan. An output sent in one scan without the input can take a masked copy, written back part by part
    (_mask_result): the layout says where each part of the output comes from."""
    layout = None
    if failed or not isinstance(result, dict):
        out = plan.jt(result)
    else:
        texts, rest, paths, kept = _split_result(result)
        parts = []
        out = plan.model_text(texts, rest, parts)
        layout = [("text", text, paths[k], texts[k], flagged) if k is not None else ("rest", text, rest, kept)
                  for k, text, flagged in parts]
    inp = None if output_only else plan.jt(args)
    if not out:                         # nothing a model reads
        return
    if inp is not None and len(inp) + len(out) <= limit and _url_count(inp) + _url_count(out) <= max_urls:
        plan.items.append(_tool_event(server, tool, inp=inp, out=out))
        return
    windows = chunks(out, limit, max_urls)
    for part in windows:
        if len(windows) > 1 and CHUNKED_TOOL_CONTENT == "prompt":
            plan.items.append({"prompt": part})
        else:
            plan.items.append(_tool_event(server, tool, out=part))
    if output_only and len(windows) == 1 and not failed:
        plan.mask = ("result", layout, out)


def _plan(leg, req, resp, gateway, limit, max_urls, output_only=False):
    """What one interception point sends Prisma AIRS: pass, block (with a category), or the scan items."""
    plan = _Plan()
    if not isinstance(req, dict):
        return plan.blocks("batch" if isinstance(req, list) else "malformed",
                           "batch: the body is a JSON-RPC batch" if isinstance(req, list)
                           else "malformed: the body is not a JSON-RPC object")
    method = req.get("method")
    params = req.get("params")
    if leg == "request":
        if not isinstance(method, str):                                  # a client's answer to the server
            parts = [p for p in _answer_parts(req) if not _empty(p)]     # its result, then its error
            if not parts:
                return plan.passes("pass: a message with no method and no content")
            for part in parts:
                plan.field("prompt", _strip(part, plan.labels), limit, max_urls)
            return plan
        if method in _PASS_BOTH or method.startswith("notifications/"):
            return plan.passes("pass: " + method)
        if method in _PASS_REQUEST:
            extra = _without(params, ("cursor", "uri")) if isinstance(params, dict) else params
            if _empty(extra):
                return plan.passes("pass: " + method + " request")
            plan.field("prompt", _strip(extra, plan.labels), limit, max_urls)
            return plan
        if method == "tools/call":
            call = params if isinstance(params, dict) else {}
            server, tool = _tool_names(call.get("name"), gateway)
            args = call.get("arguments", {}) if isinstance(params, dict) else ({} if params is None else params)
            text = plan.jt(args)
            parts = chunks(text, limit, max_urls) if text is not None else []
            for part in parts:
                plan.items.append(_tool_event(server, tool, inp=part))
            if len(parts) == 1 and isinstance(params, dict):
                plan.mask = ("arguments", args, text)
            extra = _without(call, ("name", "arguments"))
            if not _empty(extra):
                plan.field("prompt", _strip(extra, plan.labels), limit, max_urls)
            return plan
        sub = _without(params)
        if _empty(sub):
            return plan.passes("pass: " + method + " without parameters")
        plan.field("prompt", _strip(sub, plan.labels), limit, max_urls)
        return plan

    if not isinstance(method, str):                                      # the answer to a client's answer
        if resp is None:
            return plan.passes("pass: no response body")
        method = None
    elif method in _PASS_BOTH or method.startswith("notifications/"):
        return plan.passes("pass: " + method)
    if not isinstance(resp, dict):
        return plan.blocks("batch" if isinstance(resp, list) else "malformed",
                           "batch: the response is a JSON-RPC batch" if isinstance(resp, list)
                           else "malformed: the response is not a JSON-RPC object")
    sm = resp.get("method")
    if isinstance(sm, str):                                              # a request from the server
        if sm.startswith("notifications/") or sm == "ping":
            return plan.passes("pass: " + sm + " from the server")
        sub = _without(resp.get("params"))
        if _empty(sub):
            return plan.passes("pass: " + sm + " without parameters")
        if sm == "elicitation/create":                                   # bound for a person
            plan.field("response", sub, limit, max_urls)
        elif sm == "sampling/createMessage" and isinstance(sub, dict):  # messages bound for a model
            plan.text_field("prompt", *_split_messages(_strip(sub, plan.labels)), limit, max_urls)
        else:
            plan.field("prompt", _strip(sub, plan.labels), limit, max_urls)
        return plan
    result, error = _answer_parts(resp)
    if result is None:                                                   # no result: the error is the answer
        reason = _answer(plan, method, params, error, True, gateway, limit, max_urls, output_only)
    else:
        reason = _answer(plan, method, params, result, False, gateway, limit, max_urls, output_only)
        if error is not None:                                            # both: each is scanned
            _answer(plan, method, params, error, True, gateway, limit, max_urls, output_only)
            plan.mask, plan.listing, reason = None, None, None           # a rewrite needs one answer, not two
    return plan.passes(reason) if reason else plan


def _answer_parts(message):
    """(result, error) of a JSON-RPC answer, each None when the message does not carry it. JSON-RPC sends one of the
    two, but some libraries always write both (the error null) and a target can put an empty error next to its
    result, which clients then read. So an error member counts only when it holds something and never hides a
    result; an answer that carries both is scanned through both, and one without a result through its error."""
    raw, error = message.get("result"), message.get("error")
    if _empty(error):
        error = None
    if raw is None:
        return None, error
    return _without(raw), error


def _answer(plan, method, params, result, failed, gateway, limit, max_urls, output_only):
    """The scan items of one answer on the response point: a result of method, or (failed) a JSON-RPC error, which
    goes as our JSON text, unchanged. Returns the reason to pass when the answer holds nothing to scan."""
    if method == "tools/call":
        call = params if isinstance(params, dict) else {}
        name = call.get("name")
        server, tool = _tool_names(name, gateway)
        args = call.get("arguments", {}) if isinstance(params, dict) else ({} if params is None else params)
        if name == SEARCH_TOOL and not failed and isinstance(result, dict) and isinstance(result.get("content"), list):
            content = result["content"]
            at = next((i for i, c in enumerate(content) if isinstance(c, dict) and c.get("type") == "text"), None)
            hidden = []                             # what a repeated member name hid: then the text is read as it is
            found = _parse_kept(content[at]["text"], hidden) if at is not None \
                and isinstance(content[at].get("text"), str) else None
            if isinstance(found, dict) and isinstance(found.get("tools"), list) and not hidden:
                plan.listing = _Listing(len(found["tools"]), inside=True)
                _tools_list(plan, found["tools"], gateway, limit, max_urls, listing=plan.listing)
                beside = {k: v for k, v in found.items() if k != "tools"}
                block = dict(content[at], text=json.dumps(beside, ensure_ascii=False) if beside else "")
                block = [block] if beside or set(block) - {"type", "text"} else []
                rest = dict(result, content=content[:at] + block + content[at + 1:])
                if rest["content"] or set(rest) - {"content", "isError", "resultType"}:
                    plan.listing = None             # a tool could stand there again, allowed as a tool's result
                    _tool_result(plan, server, tool, args, _strip(rest, plan.labels), False, limit, max_urls,
                                 output_only)
                    plan.mask = None
                return None
        _tool_result(plan, server, tool, args, result if failed else _strip(result, plan.labels), failed, limit,
                     max_urls, output_only)
        return None
    if method == "tools/list" and not failed and isinstance(result, dict) and isinstance(result.get("tools"), list):
        cursor = params.get("cursor") if isinstance(params, dict) else None
        plan.listing = _Listing(len(result["tools"]), paged=bool(cursor or result.get("nextCursor")))
        _tools_list(plan, result["tools"], gateway, limit, max_urls, listing=plan.listing)
        beside = {k: v for k, v in result.items() if k != "tools"}
        if not _no_free_text(beside):
            plan.field("prompt", _strip(beside, plan.labels), limit, max_urls)
        return "pass: an empty tool list" if not plan.items and not plan.labels else None
    if _empty(result):
        return "pass: an empty result"
    if method in ("prompts/get", "resources/read") and not failed and isinstance(result, dict):
        stripped = _strip(result, plan.labels)                           # prompt messages and resource text
        split = _split_messages(stripped) if method == "prompts/get" else _split_contents(stripped)
        plan.text_field("prompt", *split, limit, max_urls)
        return None
    plan.field("prompt", result if failed else _strip(result, plan.labels), limit, max_urls)
    return None


def _contents_for(leg, request, response, gateway, limit=CHUNK_CHARS, max_urls=MAX_URLS, output_only=False):
    """The scan items of one interception point, as plain data (the shape the shared vectors describe)."""
    plan = _plan(leg, request, response, gateway, limit, max_urls, output_only)
    if plan.action == "pass":
        return {"action": "pass"}
    if plan.action == "block":
        return {"action": "block", "category": plan.category}
    return {"action": "scan", "contents": plan.items, "unreadable": sorted(plan.labels)}


# ---------------------------------------------------------------- masking

class _Withhold(Exception):
    pass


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


def _dlp_only(verdict, scope="all"):
    """True when sensitive data (dlp) is the only detection of the verdict."""
    if scope == "output":
        found = _true_names((verdict.get("tool_detected") or {}).get("output_detected"), set())
    else:
        found = set()
        for key in ("prompt_detected", "response_detected", "tool_detected"):
            _true_names(verdict.get(key), found)
    return found == {"dlp"}


def _marks(sent, masked):
    """The positions of the masked copy's X characters, or None when the copy is not a masked copy of sent."""
    if not isinstance(masked, str) or len(masked) != len(sent):
        return None
    marks = set()
    for i, (a, b) in enumerate(zip(sent, masked)):
        if a != b:
            if b != "X":
                return None
            marks.add(i)
    return marks or None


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


def _is_json(text):
    try:
        return isinstance(json.loads(text), (dict, list, str))
    except (ValueError, RecursionError):
        return False


def _remap(src, sent, masked):
    """The source value with the masked strings mapped back, and whether anything changed."""
    if isinstance(src, dict):
        if not (isinstance(sent, list) and isinstance(masked, list) and len(sent) == len(masked) == len(src)):
            raise _Withhold
        out, changed = {}, False
        for key, pair_s, pair_m in zip(sorted(src, key=lambda k: _whole(k) if isinstance(k, str) else str(k)),
                                       sent, masked):
            if not (isinstance(pair_s, tuple) and isinstance(pair_m, tuple)) or pair_s[0] != pair_m[0]:
                raise _Withhold
            out[key], c = _remap(src[key], pair_s[1], pair_m[1])
            changed = changed or c
        return out, changed
    if isinstance(src, (list, tuple)):
        if not (isinstance(sent, list) and isinstance(masked, list) and len(sent) == len(masked) == len(src)):
            raise _Withhold
        out, changed = [], False
        for s, sv, mv in zip(src, sent, masked):
            v, c = _remap(s, sv, mv)
            out.append(v)
            changed = changed or c
        return out, changed
    if sent == masked:
        return src, False
    if not (isinstance(src, str) and isinstance(sent, str) and isinstance(masked, str) and len(sent) == len(masked)):
        raise _Withhold
    reading = decode_json_text(src)
    outer, inner = _align(reading, sent), _align(src, reading)
    if outer is None or inner is None:
        raise _Withhold
    new = "".join(masked[outer[i]] for i in inner)
    if _is_json(src) and not _is_json(new):
        raise _Withhold
    return new, new != src


def _mask_value(value, sent, masked):
    """value with Prisma AIRS's masked copy of its JSON text (sent) written back; None when it does not map back
    exactly or changes nothing."""
    if _marks(sent, masked) is None:
        return None
    try:
        m = json.loads(masked, object_pairs_hook=list, parse_constant=_not_json)
        s = json.loads(sent, object_pairs_hook=list)
        new, changed = _remap(value, s, m)
    except (ValueError, RecursionError, TypeError, _Withhold):
        return None
    return new if changed else None


def _changed_strings(value, new, path):
    """(path, string) for each string of a value that its masked copy (new, of the same shape) changed."""
    if isinstance(value, dict):
        for key in value:
            yield from _changed_strings(value[key], new[key], path + (key,))
    elif isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            yield from _changed_strings(item, new[i], path + (i,))
    elif isinstance(value, str) and value != new:
        yield path, new


def _mask_result(layout, sent, masked):
    """Prisma AIRS's masked copy of a tool result's output (sent), as the changes to write into the result: (path,
    string) pairs; None when it does not map back exactly or changes nothing. The output is its parts joined by line
    breaks, so the copy is cut where each part stands. A text goes back into its own block's text (or its resource's)
    as any string of a JSON text does, and our JSON text of what is left goes back string by string, as tool arguments
    do. The line breaks between the parts must be left as they are, and a text that had binary cut out of it (or that
    starts with a data URI) must not change."""
    if not layout or "\n".join(part[1] for part in layout) != sent or _marks(sent, masked) is None:
        return None
    changes, start = [], 0
    try:
        for kind, text, *where in layout:
            end = start + len(text)
            if end < len(sent) and masked[end] != "\n":
                return None
            piece, start = masked[start:end], end + 1
            if piece == text:
                continue
            if kind == "text":
                path, source, flagged = where
                if flagged:
                    return None
                new, changed = _remap(source, text, piece)
                if changed:
                    changes.append((path, new))
                continue
            rest, kept = where
            new, _changed = _remap(rest, json.loads(text, object_pairs_hook=list),
                                   json.loads(piece, object_pairs_hook=list, parse_constant=_not_json))
            for path, value in _changed_strings(rest, new, ()):
                if kept is not None and len(path) > 1 and path[0] == "content":    # a block left in rest
                    path = ("content", kept[path[1]]) + path[2:]
                changes.append((path, value))
    except (ValueError, RecursionError, TypeError, IndexError, KeyError, _Withhold):
        return None
    return changes or None


def _masked_copy(verdict, side, sent):
    """The text sent with every detection entry's X positions applied, or None when an entry has no usable copy."""
    entries = (((verdict.get("tool_detected") or {}).get(side + "_detected")) or {}).get("detection_entries")
    if not isinstance(entries, list) or not entries:
        return None
    marks = set()
    for entry in entries:
        if not isinstance(entry, dict):
            return None
        data = (entry.get("masked_data") or {}).get("data") if isinstance(entry.get("masked_data"), dict) else None
        if data is None:
            if _true_names(entry.get("detections"), set()):
                return None
            continue
        found = _marks(sent, data)
        if found is None:
            return None
        marks |= found
    if not marks:
        return None
    return "".join("X" if i in marks else ch for i, ch in enumerate(sent))


def _has_copy(verdict, side):
    if verdict.get("masked") is True:
        return True
    entries = (((verdict.get("tool_detected") or {}).get(side + "_detected")) or {}).get("detection_entries")
    return isinstance(entries, list) and any(isinstance(e, dict) and isinstance(e.get("masked_data"), dict)
                                             for e in entries)


# Masking on http routes: the masked copy of a prompt or response item goes back into the plain strings its text was
# read from, as the Prisma AIRS SDK hooks write a reply back.

class _HttpMask:
    """Where a masked copy could go back: the plan item it would be the copy of (index), the pieces that item's text
    was joined from (by line breaks, in order), and the side of the verdict that carries the copy."""

    __slots__ = ("index", "pieces", "side")

    def __init__(self, index, pieces, side):
        self.index, self.pieces, self.side = index, pieces, side


def _masked_text(verdict, side):
    """The masked copy a verdict carries for the prompt or response it was sent, or None."""
    masked = verdict.get(side + "_masked_data") if isinstance(verdict, dict) else None
    data = masked.get("data") if isinstance(masked, dict) else None
    return data if isinstance(data, str) and data else None


def _x_marks(sent, masked):
    """The positions of the masked copy's X's, or None unless the copy has the length of the text sent, differs
    from it only by X's, and differs somewhere."""
    if not isinstance(masked, str) or len(masked) != len(sent):
        return None
    marks = [i for i, (a, b) in enumerate(zip(sent, masked)) if a != b]
    if not marks or any(masked[i] != "X" for i in marks):
        return None
    return marks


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
            pos = _align(p.source, p.text) if isinstance(p.source, str) else None
            if pos is None:
                return None
            new = "".join(masked[start + j] for j in pos)
            if _is_json(p.source) and not _is_json(new):
                return None
            out.append(new)
        else:
            out.append(p.source)
        start = end + 1
    if covered != len(marks) or out == [p.source for p in pieces]:
        return None
    return out


def _mask_applies(outcomes, index, on_error=None):
    """True when the item that could take a masked copy is the only one that did not pass: every other scan of the
    point allowed with a verdict whose detections all ran. Never after an outage (whatever PRISMA_AIRS_ON_ERROR says:
    on_error decides whether an unscanned call passes, not whether a copy may be written), a refusal, the time budget,
    or a detection that timed out or failed."""
    if index >= len(outcomes) or outcomes[index] is None or outcomes[index].kind != "verdict":
        return False
    for i, o in enumerate(outcomes):
        if i == index:
            continue
        if o is None or o.kind != "verdict" or _action(o.verdict) != "allow" or _degraded(o.verdict):
            return False
    return True


# Members that repeat a reply's text token by token (with each token's probability), and an audio reply's sound: a
# masked copy cannot be written into them, so a reply that carries them is blocked rather than masked. The token
# probabilities are never read either; a model's token list (completions data.tokens) and the model's own reply
# members a Converse caller asks for (additionalModelResponseFields) are read, but can hold the text split in tokens.
_TOKEN_COPIES = frozenset(("logprobs", "top_logprobs", "token_logprobs", "token_likelihoods"))
_SPLIT_COPIES = _TOKEN_COPIES | {"tokens", "additionalModelResponseFields"}
_AUDIO_COPIES = ("data", "transcript")


def _holds(value):
    """True when a value holds anything but null, false and empty strings, lists and objects."""
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
        elif node is not None and node is not False and node != "":
            return True
    return False


def _mask_spans(sent, masked):
    """The texts the masked copy replaced (each run of X's, as the text sent held it, without its white space)."""
    marks = _x_marks(sent, masked) or []
    spans, start = [], None
    for k, i in enumerate(marks):
        if start is None:
            start = i
        if k + 1 == len(marks) or marks[k + 1] != i + 1:
            span = sent[start:i + 1].strip(_WHITE)
            if len(span) >= 4 and span not in spans:
                spans.append(span)
            start = None
    return spans


def _left_copies(value, pieces, sources, spans, reply):
    """Where a body would still hold the masked text once the masked copy is written, or None: in a reply, token
    log probabilities or audio (they repeat its text and cannot be rewritten); anywhere, a string, member name or
    number that holds a replaced text and is not one of the strings the copy rewrites (a member that was not
    scanned, such as a credential member or a token)."""
    rewritten = {(id(p.slot[0]), p.slot[1]) for p, new in zip(pieces, sources)
                 if p.slot is not None and new is not None and new != p.source}
    digits = [d for d in ("".join(c for c in s if not c.isspace()) for s in spans) if len(d) >= 8 and d.isdigit()]
    stack = [(None, None, value)]
    while stack:
        container, key, node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if reply and k in _SPLIT_COPIES and isinstance(v, (dict, list)) and _holds(v):
                    return "token log probabilities" if k in _TOKEN_COPIES else "a token list (%s)" % k
                if reply and k == "audio" and isinstance(v, dict) and any(_holds(v.get(m)) for m in _AUDIO_COPIES):
                    return "audio"
                if isinstance(k, str) and any(s in k for s in spans):
                    return "a member name"
                stack.append((node, k, v))
        elif isinstance(node, list):
            stack.extend((node, i, v) for i, v in enumerate(node))
        elif isinstance(node, str):
            if (id(container), key) not in rewritten and any(s in node for s in spans):
                return "a member that was not scanned"
        elif isinstance(node, int) and not isinstance(node, bool) and digits:
            try:
                text = str(node)
            except ValueError:                      # more digits than Python writes: no copy of a short text
                continue
            if any(d in text for d in digits):
                return "a number"
    return None


# ---------------------------------------------------------------- inference and HTTP bodies: the readers
#
# A reader turns a request or a reply into pieces of text, plus labels for what it could not read. Every value is
# read with read_for_airs, so JSON escapes are read and binary runs are cut. Everything a reader meets is read, a label
# (PRISMA_AIRS_ON_UNSCANNABLE decides), skipped by name, or a parameter. The readers of model bodies are those of the
# Prisma AIRS SDK hooks for boto3, ported here and kept aligned with them by the shared test vectors. A gateway sees
# more than an SDK hook: with history=True the assistant turns of a request are read too (at a gateway the client
# writes the whole history), tool definitions are collected for a tools/list scan, and each piece of a reply says
# whether the model wrote it (role reply, sent as a response) or read it inside the provider (role read: citations and
# the results of tools the provider ran, sent as a prompt).

_NOT_JSON = object()
_DONE = object()
_UNSET = object()
_REPLY, _READ = "reply", "read"


def _parse_json(raw):
    """A body parsed as strict JSON (no NaN or Infinity), or _NOT_JSON. Bytes must be UTF-8."""
    try:
        if isinstance(raw, (bytes, bytearray, memoryview)):
            raw = bytes(raw).decode("utf-8")
        if not isinstance(raw, str):
            return _NOT_JSON
        return json.loads(raw, parse_constant=_not_json)
    except (ValueError, RecursionError, UnicodeDecodeError):
        return _NOT_JSON


def _blank(text):
    """Empty, white space, or nothing but [binary] placeholders and white space: nothing to scan."""
    return not text.replace(BINARY, "").strip()


class _Piece:
    """One piece of text a reader found. source and slot say where a masked copy could be written back (top-level
    reply text only); role says whether the model wrote the text or read it."""

    __slots__ = ("text", "source", "slot", "role")

    def __init__(self, text, source=None, slot=None, role=_REPLY):
        self.text, self.source, self.slot, self.role = text, source, slot, role

    @property
    def maskable(self):
        return self.slot is not None


class _Segment:
    """The pieces of one message or input item joined with line breaks; assistant when the model wrote it. pieces
    are those pieces (text, and where a masked copy could go back), in order."""

    __slots__ = ("text", "assistant", "pieces")

    def __init__(self, text, assistant=False, pieces=None):
        self.text, self.assistant = text, assistant
        self.pieces = pieces if pieces is not None else [_Piece(text)]


class _ToolCall:
    """A tool call the model wrote: its name and arguments (a value, or with as_text JSON text to parse). server names
    the server of a call the provider ran on one; output is the result of a call the provider ran (None for a call the
    client runs: its result comes back in the next request); ref is the id a provider-run tool's result names."""

    __slots__ = ("name", "arguments", "as_text", "server", "output", "ref")

    def __init__(self, name, arguments, as_text=False, server=None, output=None, ref=None):
        self.name, self.arguments, self.as_text, self.server, self.output = name, arguments, as_text, server, output
        self.ref = ref


class _RequestWalk:
    """The segments of a request, why parts of it could not be read, and its tool definitions ((server, tool) pairs;
    server None for the route's own)."""

    __slots__ = ("dialect", "segments", "labels", "tools")

    def __init__(self, dialect, segments, labels, tools=None):
        self.dialect, self.segments, self.labels, self.tools = dialect, segments, set(labels), list(tools or [])

    @property
    def unreadable(self):
        return bool(self.labels)


class _ReplyWalk:
    """The pieces of a reply, why parts of it could not be read, the tool calls the model wrote, and the tools a
    provider-run server listed."""

    __slots__ = ("dialect", "pieces", "labels", "calls", "body", "tools")

    def __init__(self, dialect, pieces, labels, calls, body, tools=None):
        self.dialect, self.pieces, self.labels, self.calls, self.body = dialect, pieces, set(labels), calls, body
        self.tools = list(tools or [])

    @property
    def unreadable(self):
        return bool(self.labels)


class _Walk:
    """The pieces of one segment, the labels of what could not be read, and in replies the tool calls met."""

    def __init__(self, calls=None, request=False):
        self.pieces, self.labels, self.calls, self.role = [], set(), calls, _REPLY
        self.request = request          # a request: user, system and tool-result text keeps where it stands

    @property
    def unreadable(self):
        return bool(self.labels)

    def string(self, value, slot=None):
        """A member that must be a string."""
        if not isinstance(value, str):
            self.labels.add("unrecognized")
        else:
            self.value(value, slot)

    def value(self, value, slot=None, as_json=False):
        """Any value, read with read_for_airs: a cut binary run is labelled binary, a value too deep to write
        unreadable; its text is a piece unless blank. A piece whose reading cut anything is never maskable."""
        text, cut = read_for_airs(value, as_json)
        if cut:
            self.labels.add("binary" if text is not None else "unreadable")
        if text is None or _blank(text):
            return
        if slot is not None and not cut:
            self.pieces.append(_Piece(text, value, slot, self.role))
        else:
            self.pieces.append(_Piece(text, role=self.role))

    def json(self, value):
        """A JSON member (tool arguments, JSON tool results), read as our own decoded JSON text."""
        self.value(value, as_json=True)

    def bad(self, label="unrecognized"):
        self.labels.add(label)

    def call(self, name, arguments, as_text=False, server=None, output=None, ref=None):
        if self.calls is not None:
            self.calls.append(_ToolCall(name, arguments, as_text, server, output, ref))


class _Segments:
    def __init__(self):
        self.list, self.labels = [], set()

    @property
    def unreadable(self):
        return bool(self.labels)

    def add(self, w, assistant=False):
        """A walk's pieces as one segment; the model's own turns (assistant) never take a masked copy."""
        self.labels |= w.labels
        if w.pieces:
            pieces = [_Piece(p.text) for p in w.pieces] if assistant else list(w.pieces)
            self.list.append(_Segment("\n".join(p.text for p in w.pieces), assistant, pieces))

    def one(self, fill):
        w = _Walk(request=True)
        fill(w)
        self.add(w)


def _given(d, k):
    """An optional member: null means the same as absent."""
    return isinstance(d, dict) and d.get(k) is not None


def _text_item(w, item):
    """An item that must be {"text": str} (citations, search results, document content)."""
    if isinstance(item, dict) and set(item) == {"text"}:
        w.string(item["text"])
    else:
        w.bad()


def _reading(w, fill, *args):
    """fill(w, *args), with the pieces it adds marked as content the model read (citations, provider-run results)."""
    role, w.role = w.role, _READ
    try:
        return fill(w, *args)
    finally:
        w.role = role


# The members of each Converse union. A member a table does not list (a newer API's addition) makes the leg
# unreadable; the members listed beside it are still read.
_CONTENT_BLOCK = frozenset(("text", "toolUse", "toolResult", "document", "searchResult", "citationsContent",
                            "reasoningContent", "guardContent", "toolAddition", "toolRemoval", "cachePoint",
                            "image", "video", "audio"))
_SYSTEM_BLOCK = frozenset(("text", "guardContent", "cachePoint"))
_TOOL_RESULT_BLOCK = frozenset(("text", "json", "document", "searchResult", "image", "video"))
_LOCATION = frozenset(("web", "documentChar", "documentPage", "documentChunk", "searchResultLocation"))
_POSITIONS = ("documentChar", "documentPage", "documentChunk", "searchResultLocation")
_MEDIA = {"image": "image", "image_url": "image", "input_image": "image", "input_audio": "audio", "audio": "audio",
          "video": "video", "file": "file", "input_file": "file"}


def _media_member(block):
    return next((k for k in ("image", "video", "audio") if k in block), "unrecognized")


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
        w.bad("document")
    if _given(src, "text"):
        w.string(src["text"], slot=(src, "text") if w.request else None)
    elif isinstance(src.get("content"), list):
        for item in src["content"]:
            _text_item(w, item)
    else:
        w.bad("document")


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
        w.string(item["text"], slot=(item, "text") if w.request else None)
    elif "json" in item:
        w.json(item["json"])
    elif "document" in item:
        _converse_document(w, item["document"])
    elif "searchResult" in item:
        _search_result(w, item["searchResult"])
    else:
        w.bad(_media_member(item))


def _listed(w, value):
    """The items of a member that must be a list when it holds anything; any other value is unrecognized."""
    if isinstance(value, list):
        return value
    if value:
        w.bad()
    return []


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
        return None
    if not isinstance(loc, dict):
        return w.bad()
    if any(k not in _LOCATION for k in loc):
        w.bad()
    if any(loc.get(k) is not None and not isinstance(loc[k], dict) for k in _POSITIONS):
        w.bad()                         # a position in a document or a search result is an object
    if "web" in loc:
        web = loc["web"]
        if not isinstance(web, dict):
            return w.bad()
        for k in ("url", "domain"):
            if _given(web, k):
                w.string(web[k])
    return None


def _tool_result_items(w, items):
    for item in items:
        _tool_result_item(w, item)


def _converse_block(w, b, top=False):
    """A Converse content block, discriminated by member name."""
    if not isinstance(b, dict) or not b:
        return w.bad()
    if any(k not in _CONTENT_BLOCK for k in b):
        w.bad()
    if "text" in b:
        return w.string(b["text"], slot=(b, "text") if top or w.request else None)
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
        return _reading(w, _tool_result_items, tr["content"])      # in a reply: a tool the provider ran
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
            _reading(w, _citation, c)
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
        return None                    # redactedContent: ciphertext only the provider reads, never read or edited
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
    return w.bad(_media_member(b))     # image, video, audio


def _typed_citation(w, c):
    """A citation: the cited text, the URL and title of a web result, the source of a search result, the title of a
    document. Its encrypted index is the provider's: never read or edited."""
    for k in ("cited_text", "url", "title", "source", "document_title"):
        if _given(c, k):
            w.string(c[k])


def _typed_content(w, c):
    if isinstance(c, str):
        w.string(c)
    elif isinstance(c, list):
        for item in c:
            _any_block(w, item)
    elif c is not None:
        w.bad()


def _typed_block(w, b, top=False):
    """A block with a type string: the Messages API dialect, and the content parts of Chat Completions bodies."""
    kind = b["type"]
    if kind == "text":
        w.string(b.get("text"), slot=(b, "text") if top or w.request else None)
        for c in _listed(w, b.get("citations")):
            if not isinstance(c, dict):
                w.bad()
            else:
                _reading(w, _typed_citation, c)
    elif kind == "thinking":
        w.string(b.get("thinking"))    # its signature is the provider's: never read or edited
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
        w.call(b.get("name"), b.get("input"), server=b.get("server_name") if kind == "mcp_tool_use" else None,
               ref=b.get("id") if kind == "server_tool_use" else None)
    elif kind == "tool_result":
        if isinstance(b.get("content"), str) and w.request:
            w.string(b["content"], slot=(b, "content"))
        else:
            _typed_content(w, b.get("content"))
    elif kind == "mcp_tool_result":
        _reading(w, _typed_content, b.get("content"))      # in a reply: a tool the provider ran
    elif kind.endswith("_tool_result"):                     # web search, web fetch, code execution: the provider ran it
        _server_result(w, b, kind)
    elif kind == "document":
        for k in ("title", "context"):
            if _given(b, k):
                w.string(b[k])
        src = b.get("source")
        if not isinstance(src, dict):
            return w.bad()
        if src.get("type") == "text":
            w.string(src.get("data"), slot=(src, "data") if w.request else None)
        elif src.get("type") == "content":
            c = src.get("content")
            if isinstance(c, (str, list)):
                _typed_content(w, c)
            else:
                w.bad()
        else:
            w.bad("document")          # base64, url, file
    elif kind == "search_result":
        _search_result(w, b, typed=True)
    elif kind == "refusal":
        w.string(b.get("refusal"))
    else:
        w.bad(_MEDIA.get(kind, "unknown_type"))    # images, audio, files, and types this version does not read
    return None


# Members of a provider-run tool's result that hold no text, or that only the provider reads.
_RESULT_PLACES = frozenset(("type", "tool_use_id", "file_id", "encrypted_content", "encrypted_index", "error_code",
                            "retrieved_at", "media_type"))


def _ordered_strings(value, skip=frozenset(), labels=None):
    """Every string of a JSON value in document order, leaving out the members named in skip; a value nested more than
    MAX_DEPTH levels deep is read no deeper, and labels (when given) receives unreadable."""
    out, stack = [], [iter((value,))]
    while stack:
        node = next(stack[-1], _DONE)
        if node is _DONE:
            stack.pop()
            continue
        if len(stack) > MAX_DEPTH:
            if labels is not None:
                labels.add("unreadable")
            break
        if isinstance(node, str):
            out.append(node)
        elif isinstance(node, dict):
            stack.append(v for k, v in node.items() if k not in skip)
        elif isinstance(node, list):
            stack.append(iter(node))
    return out


def _result_text(w, value):
    """A member of a provider-run tool's result that must be a string: [the string]; null holds nothing; any other
    value is unrecognized, and its strings are still read."""
    if isinstance(value, str):
        return [value]
    if value is None:
        return []
    w.bad()
    return _ordered_strings(value, _RESULT_PLACES, w.labels)


def _free_text(value):
    """A string member that only reports (the age of a search result, the time a page was fetched): [the string] when
    it is free text, else nothing."""
    return [value] if isinstance(value, str) and not _token(value) else []


def _paired_call(w, ref):
    """The call a provider-run tool's result answers (the server_tool_use block it names), in a reply."""
    if w.calls is None or not isinstance(ref, str):
        return None
    return next((c for c in reversed(w.calls) if c.ref == ref), None)


def _server_result(w, block, kind):
    """The result of a tool the provider ran (Messages API server tools): the titles and URLs of web search results,
    the URL, title and text of a fetched page (a PDF follows PRISMA_AIRS_ON_UNSCANNABLE), a result's age or fetch time
    when it holds free text, every string of other results (code execution output); encrypted content never. In a
    reply it is the output of the call it answers; elsewhere (a request's history, a result with no call) it is text
    the model read."""
    content, texts = block.get("content"), []
    if kind == "web_search_tool_result" and isinstance(content, list):
        for result in content:
            if not isinstance(result, dict):
                w.bad()
                continue
            texts += _result_text(w, result.get("title")) + _result_text(w, result.get("url")) + \
                _free_text(result.get("page_age"))
    elif kind == "web_fetch_tool_result" and isinstance(content, dict) and content.get("type") == "web_fetch_result":
        document = content.get("content")
        if document is not None and not isinstance(document, dict):
            w.bad()                     # the page is an object: any other value is still read
            texts += _ordered_strings(document, _RESULT_PLACES, w.labels)
        document = document if isinstance(document, dict) else {}
        texts += _result_text(w, content.get("url")) + _result_text(w, document.get("title")) + \
            _free_text(content.get("retrieved_at"))
        source = document.get("source")
        if isinstance(source, dict) and source.get("type") == "text" and isinstance(source.get("data"), str):
            texts.append(source["data"])
        elif isinstance(source, dict) and source.get("type") == "content":
            texts += _ordered_strings(source.get("content"), _RESULT_PLACES, w.labels)
        elif source is not None:
            w.bad("document")
    else:
        if kind in ("web_search_tool_result", "web_fetch_tool_result") and content is not None \
                and not isinstance(content, dict):
            w.bad()                     # results, a fetched page or an error object: any other value is still read
        texts = _ordered_strings(content, _RESULT_PLACES, w.labels)
    call = _paired_call(w, block.get("tool_use_id"))
    if call is not None:
        if texts:                       # a second result for one call adds to the first
            call.output = "\n".join(([call.output] if isinstance(call.output, str) else []) + texts)
        return
    _reading(w, _read_all, texts)


def _read_all(w, texts):
    for text in texts:
        w.string(text)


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
            w.bad("unreadable")


def _function(w, fn):
    """A function call: its name and its arguments, which are JSON text read in place."""
    if _given(fn, "name"):
        w.string(fn["name"])
    if _given(fn, "arguments"):
        w.value(fn["arguments"])
    w.call(fn.get("name"), fn.get("arguments"), as_text=True)


def _assistant_extras(w, m):
    """What an assistant turn carries beside its content: reasoning, a refusal, and the tool calls it wrote."""
    for k in ("reasoning_content", "reasoning", "refusal"):
        if m.get(k) is not None:
            w.value(m[k])
    calls = m.get("tool_calls")
    if calls is not None and not isinstance(calls, list):
        w.bad()
    for tc in calls if isinstance(calls, list) else []:
        fn = tc.get("function") if isinstance(tc, dict) else None
        if isinstance(fn, dict):
            _function(w, fn)
        else:
            w.bad()
    if m.get("function_call") is not None:
        if isinstance(m["function_call"], dict):
            _function(w, m["function_call"])
        else:
            w.bad()


def _walk_messages(s, messages, history=False):
    """Every message but the assistant's, one segment each; with history, the assistant's too."""
    if not isinstance(messages, list):
        s.labels.add("unrecognized")
        return
    for m in messages:
        if not isinstance(m, dict):
            s.labels.add("unrecognized")
            continue
        assistant = m.get("role") == "assistant"
        if assistant and not history:
            continue
        w = _Walk(request=True)
        if _given(m, "name"):          # a Chat Completions participant name
            w.string(m["name"])
        content = m.get("content")
        if isinstance(content, str):
            w.string(content, slot=(m, "content"))
        elif isinstance(content, list):
            _blocks(w, content)
        elif not (assistant and content is None):     # an assistant turn that only calls tools has no content
            w.bad()
        if assistant:
            _assistant_extras(w, m)
        s.add(w, assistant)


def _walk_system(s, system, holder=None):
    """A system prompt: a string (holder: the body that holds it, where a masked copy could go back), or blocks."""
    if system is None:
        return
    w = _Walk(request=True)
    if isinstance(system, str):
        w.string(system, slot=(holder, "system") if holder is not None else None)
    elif isinstance(system, list):
        for b in system:
            if isinstance(b, dict) and not isinstance(b.get("type"), str) and any(k not in _SYSTEM_BLOCK for k in b):
                w.bad()
        _blocks(w, system)
    else:
        w.bad()
    s.add(w)


def _converse_request(body, history=False):
    """Converse and ConverseStream: the system prompt, the prompt variables in name order, then every message."""
    s = _Segments()
    _walk_system(s, body.get("system"), body)
    variables = body.get("promptVariables")
    if variables is not None:
        if not isinstance(variables, dict):
            s.labels.add("unrecognized")
        else:
            for name in sorted(variables):
                v = variables[name]
                s.one(lambda w, v=v: w.string(v["text"]) if isinstance(v, dict) and set(v) == {"text"} else w.bad())
    if "messages" in body:
        _walk_messages(s, body["messages"], history)
    return _RequestWalk("converse", s.list, s.labels)


# Members the binary sweep leaves out: those skipped on purpose (signatures, ids, redacted or encrypted reasoning, the
# encrypted index of a citation) carry base64 by design.
_SKIP_LISTED = frozenset(("redactedContent", "toolUseId", "type", "status", "signature", "qualifiers", "format",
                          "citations", "cache_control", "id", "tool_use_id", "is_error", "encrypted_content",
                          "encrypted_index"))


def _swept(value, request, history=False):
    """Why a body cannot be read through a member no reader reads: "binary" when a string of it, outside what the
    readers skip on purpose, holds a binary run or a data URI; "unreadable" when it nests more than MAX_DEPTH levels
    deep; None otherwise. It keeps its own stack, one iterator per level, rather than recursing."""
    stack = [iter((value,))]
    while stack:
        node = next(stack[-1], _DONE)
        if node is _DONE:
            stack.pop()
            continue
        if len(stack) - 1 > MAX_DEPTH:
            return "unreadable"
        if isinstance(node, str):
            text, cut = read_for_airs(node)
            if cut:
                return "binary" if text is not None else "unreadable"
        elif isinstance(node, dict):
            if node.get("type") == "redacted_thinking":
                continue
            if request and not history and node.get("role") in ("assistant", "CHATBOT"):
                continue
            stack.append(v for k, v in node.items() if k not in _SKIP_LISTED)
        elif isinstance(node, list):
            stack.append(iter(node))
    return None


_IMAGE_MEMBERS = frozenset(("image", "images", "inputImage", "conditionImage", "maskImage", "referenceImage",
                            "sourceImage", "video"))


def _present(v):
    return v is not None and v != "" and v != [] and v != {}


def _task_node(s, node, depth):
    if depth > MAX_DEPTH:
        s.labels.add("unreadable")
        return
    if isinstance(node, dict):
        for k in sorted(node):
            v = node[k]
            if k in ("text", "negativeText", "maskPrompt") and isinstance(v, str):
                s.one(lambda w, v=v: w.string(v))
            elif k in _IMAGE_MEMBERS:
                if _present(v):
                    s.labels.add("image")
            else:
                _task_node(s, v, depth + 1)
    elif isinstance(node, list):
        for item in node:
            _task_node(s, item, depth + 1)


def _task_walk(s, body, history=False):
    """Image and video generation: text members in name order; image members are unreadable."""
    _task_node(s, body, 0)


def _messages_walk(s, body, history=False):
    """A messages body (the Messages API and Chat Completions dialects, and other models' messages bodies)."""
    _walk_system(s, body.get("system"), body)
    _walk_messages(s, body["messages"], history)


def _history_walk(s, body, history=False):
    """A body with a message and a chat history: preamble, documents, user and tool turns (with history, the model's
    turns too), tool results, message."""
    if _given(body, "preamble"):
        s.one(lambda w: w.string(body["preamble"], slot=(body, "preamble")))
    lists = {}
    for key in ("documents", "chat_history", "tool_results"):
        value = body.get(key)
        if value is not None and not isinstance(value, list):
            s.labels.add("unrecognized")
            value = None
        lists[key] = value or []
    for item in lists["documents"]:
        s.one(lambda w, item=item: w.json(item))
    for turn in lists["chat_history"]:
        if not isinstance(turn, dict):
            s.labels.add("unrecognized")
            continue
        model_turn = turn.get("role") == "CHATBOT"
        if model_turn and not history:
            continue
        w = _Walk(request=True)
        if _given(turn, "message"):
            w.string(turn["message"], slot=(turn, "message"))
        if "tool_results" in turn:
            w.json(turn["tool_results"])
        if model_turn and "tool_calls" in turn:
            w.json(turn["tool_calls"])
        s.add(w, model_turn)
    for item in lists["tool_results"]:
        s.one(lambda w, item=item: w.json(item))
    s.one(lambda w: w.string(body["message"], slot=(body, "message")))


def _embed_walk(s, body, history=False):
    """An embedding request: each text a segment; inputs items are text or objects of content parts."""
    texts, inputs = body.get("texts"), body.get("inputs")
    for value in (texts, inputs):
        if value is not None and not isinstance(value, list):
            s.labels.add("unrecognized")
    for t in texts if isinstance(texts, list) else []:
        s.one(lambda w, t=t: w.string(t))
    for item in inputs if isinstance(inputs, list) else []:
        if isinstance(item, str):
            s.one(lambda w, item=item: w.string(item))
            continue
        w = _Walk(request=True)
        content = item.get("content") if isinstance(item, dict) else None
        if isinstance(content, list):
            _blocks(w, content)
        else:
            w.bad()                     # an input object carries its content: any other value, null too, is unreadable
        s.add(w)
    if _present(body.get("images")):
        s.labels.add("image")


def _input_text_walk(s, body, history=False):
    """A body with inputText: text generation and text embeddings."""
    s.one(lambda w: w.string(body["inputText"], slot=(body, "inputText")))
    if _present(body.get("inputImage")):
        s.labels.add("image")


def _prompt_walk(s, body, history=False):
    """A body with a prompt string, then every other string member whose name ends in prompt, in name order."""
    s.one(lambda w: w.string(body["prompt"], slot=(body, "prompt")))
    for name in sorted(k for k in body if k != "prompt" and k.endswith("prompt") and isinstance(body[k], str)):
        s.one(lambda w, name=name: w.string(body[name], slot=(body, name)))
    if any(_present(body.get(k)) for k in ("images", "image", "init_image", "mask")):
        s.labels.add("image")


_REQUEST_DIALECTS = (
    ("task", lambda b: isinstance(b.get("taskType"), str), _task_walk),
    ("messages", lambda b: isinstance(b.get("messages"), list), _messages_walk),
    ("chat-history", lambda b: isinstance(b.get("message"), str), _history_walk),
    ("embed-texts", lambda b: isinstance(b.get("texts"), list) or isinstance(b.get("inputs"), list), _embed_walk),
    ("input-text", lambda b: isinstance(b.get("inputText"), str), _input_text_walk),
    ("prompt", lambda b: isinstance(b.get("prompt"), str), _prompt_walk),
)


def _raw_walk(raw, request=True, history=False):
    """A body no dialect matched: its text, read (JSON in place, binary runs cut), as one segment."""
    text, cut = read_for_airs(raw)
    labels = set()
    if cut:
        labels.add("binary" if text is not None else "unreadable")
    body = _parse_json(raw)
    if body is not _NOT_JSON and not labels:
        swept = _swept(body, request, history)
        if swept:
            labels.add(swept)
    segments = [_Segment(text)] if text is not None and not _blank(text) else []
    return _RequestWalk("raw", segments, labels)


def _invoke_request(body, raw, history=False):
    """A model request body (InvokeModel, and the Chat Completions and Messages routes, whose bodies have the same
    shapes): every dialect whose test holds is walked and their segments joined; when none yields anything, or the
    body is not a JSON object, its raw text."""
    if not isinstance(body, dict):
        return _raw_walk(raw, True, history)
    s, names = _Segments(), []
    for name, test, walk in _REQUEST_DIALECTS:
        if test(body):
            part = _Segments()
            walk(part, body, history)
            if part.list or part.labels:
                names.append(name)
                s.list += part.list
                s.labels |= part.labels
    if not names:
        return _raw_walk(raw, True, history)
    if not s.labels:
        swept = _swept(body, True, history)
        if swept:
            s.labels.add(swept)
    return _RequestWalk("+".join(names), s.list, s.labels)


def _all_hold(items, *names):
    """A non-empty list of objects that each hold one of these members."""
    return bool(items) and all(isinstance(i, dict) and any(n in i for n in names) for i in items)


def _each(w, items, member):
    for item in items:
        if isinstance(item, dict):
            w.string(item.get(member), slot=(item, member))
        else:
            w.bad()


def _url_citation(w, cite):
    for k in ("title", "url"):
        if _given(cite, k):
            w.string(cite[k])


def _choice(w, ch):
    """One choice of a Chat Completions reply."""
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
            _reading(w, _url_citation, cite)
        _audio(w, msg.get("audio"))
    elif msg is not None:
        w.bad()
    if _given(ch, "text"):
        w.string(ch["text"], slot=(ch, "text"))
    return None


def _audio(w, audio):
    """An audio reply: its transcript is reply text (never masked: the sound says it too); its sound follows
    PRISMA_AIRS_ON_UNSCANNABLE, whatever its length."""
    if audio is None:
        return
    if not isinstance(audio, dict):
        w.bad("audio")
        return
    if audio.get("transcript") is not None:
        w.string(audio["transcript"])
    if _present(audio.get("data")):
        w.bad("audio")


def _raw_reply(raw):
    r = _raw_walk(raw, request=False)
    return _ReplyWalk("raw", [_Piece(s.text) for s in r.segments], r.labels, [], None)


def _converse_reply(parsed):
    """A Converse reply: the content blocks of its message; top-level text can carry a masked copy."""
    calls = []
    w = _Walk(calls)
    output = parsed.get("output") if isinstance(parsed, dict) else None
    message = output.get("message") if isinstance(output, dict) else None
    content = message.get("content") if isinstance(message, dict) else None
    for b in _listed(w, content):
        _any_block(w, b, top=True)
    return _ReplyWalk("converse", w.pieces, w.labels, calls, parsed)


def _invoke_reply(body, raw):
    """A model reply (InvokeModel, Chat Completions, Messages), by the first dialect that matches (the model fixes a
    reply's shape); "embedding" or "rerank" for replies that hold no text."""
    if not isinstance(body, dict):
        return _raw_reply(raw)
    calls = []
    w = _Walk(calls)

    def done(dialect):
        swept = None if w.labels else _swept(body, False)
        return _ReplyWalk(dialect, w.pieces, w.labels | ({swept} if swept else set()), calls, body)

    images = body.get("images")
    if isinstance(images, list) and images:
        return _ReplyWalk("image", [], {"image"}, [], body)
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
        elif body.get("text") is not None:
            w.bad()
        for tc in _listed(w, tool_calls):
            if not isinstance(tc, dict):
                w.bad()
                continue
            if _given(tc, "name"):
                w.string(tc["name"])
            if "parameters" in tc:
                w.json(tc["parameters"])
            w.call(tc.get("name"), tc.get("parameters"))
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


# The Responses API (new here: the SDK hooks have no such route). A request holds instructions, a prompt template's
# variables and input items; a reply holds output items. Items the model wrote (reasoning, tool calls, the web searches
# and MCP calls the provider ran) are read as the assistant turns of a request's history; encrypted reasoning and
# compacted history are the provider's and are never read or edited.
_RESPONSES_MODEL_ITEMS = frozenset(("reasoning", "function_call", "custom_tool_call", "web_search_call", "mcp_call",
                                    "mcp_approval_request"))
_WEB_FETCH_ACTIONS = frozenset(("open_page", "find", "find_in_page"))


def _responses_annotation(w, a):
    if not isinstance(a, dict):
        return w.bad()
    kind = a.get("type")
    if kind == "url_citation":
        return _url_citation(w, a)
    if kind in ("file_citation", "container_file_citation", "file_path"):
        if _given(a, "filename"):
            w.string(a["filename"])
        return None
    return w.bad()


def _responses_part(w, part, top=False):
    """One content part of a Responses message, tool output or reasoning item."""
    if not isinstance(part, dict) or not isinstance(part.get("type"), str):
        return w.bad()
    kind = part["type"]
    if kind in ("input_text", "output_text", "summary_text", "reasoning_text", "text"):
        maskable = (top and kind == "output_text") or (w.request and kind in ("input_text", "output_text", "text"))
        w.string(part.get("text"), slot=(part, "text") if maskable else None)
        annotations = part.get("annotations")
        if annotations is not None and not isinstance(annotations, list):
            w.bad()
        for a in annotations if isinstance(annotations, list) else []:
            _reading(w, _responses_annotation, a)
    elif kind == "refusal":
        w.string(part.get("refusal"))
    else:
        w.bad(_MEDIA.get(kind, "unknown_type"))
    return None


def _responses_output(w, out, holder=None):
    """A tool output: a string (JSON inside it read in place; holder: the item that holds it) or content parts."""
    if isinstance(out, str):
        w.string(out, slot=(holder, "output") if holder is not None else None)
    elif isinstance(out, list):
        for part in out:
            _responses_part(w, part)
    elif out is not None:
        w.bad()


def _web_search_call(w, item, history):
    """A web search or page fetch the provider ran: its action (the queries, the URL opened) as a call, and the sources
    and results it found as the call's output; in a request's history, all of it as text."""
    action = item.get("action")
    if action is None:
        return None
    if not isinstance(action, dict):
        return w.bad()
    query = {k: v for k, v in action.items() if k != "sources"}
    sources, results = action.get("sources"), item.get("results")
    w.json(query)
    output = sources if results is None else {"sources": sources, "results": results}
    if history and output is not None:
        w.json(output)
    tool = "web_fetch" if isinstance(action.get("type"), str) and action["type"] in _WEB_FETCH_ACTIONS \
        else "web_search"
    return w.call(tool, query, output=output)


def _responses_model_item(w, item, kind, history=False):
    """An item the model wrote: reasoning (its summary and text), a function or custom tool call, a web search the
    provider ran, an MCP call the provider ran or asks approval for."""
    if kind == "reasoning":
        for key in ("summary", "content"):
            parts = item.get(key)
            if parts is not None and not isinstance(parts, list):
                w.bad()
            for part in parts if isinstance(parts, list) else []:
                _responses_part(w, part)
    elif kind == "function_call":
        _function(w, item)
    elif kind == "custom_tool_call":
        if _given(item, "name"):
            w.string(item["name"])
        if _given(item, "input"):
            w.value(item["input"])
        w.call(item.get("name"), item.get("input"), as_text=True)
    elif kind == "web_search_call":
        _web_search_call(w, item, history)
    else:                               # mcp_call, mcp_approval_request
        server = item.get("server_label") if isinstance(item.get("server_label"), str) else None
        if _given(item, "name"):
            w.string(item["name"])
        if _given(item, "arguments"):
            w.value(item["arguments"])
        output = None
        if kind == "mcp_call":
            output = item.get("output") if item.get("output") is not None else item.get("error")
            if history and output is not None:
                w.value(output)
        w.call(item.get("name"), item.get("arguments"), as_text=True, server=server, output=output)


def _responses_tools(w, item, tools):
    """The tools an MCP server the provider calls listed."""
    listed = item.get("tools")
    if not isinstance(listed, list):
        return w.bad()
    server = item.get("server_label") if isinstance(item.get("server_label"), str) else None
    tools.extend((server or None, t) for t in listed)
    return None


def _responses_input(s, item, tools):
    """One input item of a Responses request, as one segment."""
    if not isinstance(item, dict):
        s.labels.add("unrecognized")
        return
    kind = item.get("type")
    if kind is None and "role" in item:
        kind = "message"
    kind = kind if isinstance(kind, str) else "?"           # a type that is not a string names no known item
    w = _Walk(request=True)
    if kind == "message":
        content = item.get("content")
        if isinstance(content, str):
            w.string(content, slot=(item, "content"))
        elif isinstance(content, list):
            for part in content:
                _responses_part(w, part)
        else:
            w.bad()
        s.add(w, item.get("role") == "assistant")
    elif kind in ("function_call_output", "custom_tool_call_output"):
        _responses_output(w, item.get("output"), item)
        s.add(w)
    elif kind in _RESPONSES_MODEL_ITEMS:
        _responses_model_item(w, item, kind, history=True)
        s.add(w, True)
    elif kind == "mcp_list_tools":
        _responses_tools(w, item, tools)
        s.add(w)
    elif kind == "mcp_approval_response":
        if _given(item, "reason"):
            w.string(item["reason"])
        s.add(w)
    elif kind not in ("item_reference", "compaction"):     # a stored item's id; a history the provider encrypted
        s.labels.add("unknown_type")


def _responses_request(body):
    """A Responses request: instructions, the prompt template's variables in name order, then one segment per input
    item; its tool definitions, an MCP tool under its server label."""
    s = _Segments()
    tools = [(t.get("server_label") if isinstance(t, dict) and t.get("type") == "mcp"
              and isinstance(t.get("server_label"), str) else None, t) for t in _tools_of(body, s.labels)]
    instructions = body.get("instructions")
    if isinstance(instructions, str):
        s.one(lambda w: w.string(instructions, slot=(body, "instructions")))
    elif isinstance(instructions, list):
        for item in instructions:
            _responses_input(s, item, tools)
    elif instructions is not None:
        s.labels.add("unrecognized")
    prompt = body.get("prompt")
    if prompt is not None:
        variables = prompt.get("variables") if isinstance(prompt, dict) else None
        if not isinstance(prompt, dict) or (variables is not None and not isinstance(variables, dict)):
            s.labels.add("unrecognized")
        for name in sorted(variables) if isinstance(variables, dict) else []:
            v = variables[name]
            s.one(lambda w, v=v, name=name: w.string(v, slot=(variables, name)) if isinstance(v, str)
                  else _responses_part(w, v))
    inp = body.get("input")
    if isinstance(inp, str):
        s.one(lambda w: w.string(inp, slot=(body, "input")))
    elif isinstance(inp, list):
        for item in inp:
            _responses_input(s, item, tools)
    elif inp is not None:
        s.labels.add("unrecognized")
    if not s.labels:
        swept = _swept(body, True, True)
        if swept:
            s.labels.add(swept)
    return _RequestWalk("responses", s.list, s.labels, tools)


def _responses_reply(body):
    """A Responses reply: each output item; None when the body holds no output list (an error is read raw)."""
    output = body.get("output")
    if not isinstance(output, list):
        return None
    calls, tools = [], []
    w = _Walk(calls)
    for item in output:
        if not isinstance(item, dict):
            w.bad()
            continue
        kind = item.get("type") if isinstance(item.get("type"), str) else "?"
        if kind == "message":
            content = item.get("content")
            if isinstance(content, list):
                for part in content:
                    _responses_part(w, part, top=True)
            elif content is not None:
                w.bad()
        elif kind in _RESPONSES_MODEL_ITEMS:
            _responses_model_item(w, item, kind)
        elif kind == "mcp_list_tools":
            _responses_tools(w, item, tools)
        elif kind == "image_generation_call":
            w.bad("image")
        elif kind != "compaction":
            w.bad("unknown_type")
    swept = None if w.labels else _swept(body, False)
    return _ReplyWalk("responses", w.pieces, w.labels | ({swept} if swept else set()), calls, body, tools)


def _number(n):
    return int.__repr__(n) if isinstance(n, int) else float.__repr__(n)


def _leaves(value, w):
    """Every string and number of a JSON value, in document order, as an agent reads it: member names are structure,
    true, false and null hold no text, number arrays (embedding vectors) are never sent as text, and credentials never
    (members named like credentials are left out, URLs lose theirs). A string keeps where it stands, so a masked copy
    could go back, unless a credential was taken out of it."""
    stack = [iter(((None, None, value),))]
    while stack:
        entry = next(stack[-1], _DONE)
        if entry is _DONE:
            stack.pop()
            continue
        if len(stack) - 1 > MAX_DEPTH:
            w.bad("unreadable")
            return
        container, key, node = entry
        if _number_array(node):
            continue
        if isinstance(node, str):
            safe = _url_safe(node)
            w.string(safe, slot=(container, key) if container is not None and safe == node else None)
        elif isinstance(node, bool) or node is None:
            continue
        elif isinstance(node, (int, float)):
            w.value(_number(node))
        elif isinstance(node, dict):
            stack.append((node, k, v) for k, v in node.items() if k not in _CREDENTIAL_MEMBERS)
        elif isinstance(node, list):
            stack.append((node, i, v) for i, v in enumerate(node))


def _generic_request(value):
    """Any other JSON request (AgentCore Runtime, passthrough targets): its strings and numbers, one segment."""
    w = _Walk(request=True)
    _leaves(value, w)
    s = _Segments()
    s.add(w)
    return _RequestWalk("json", s.list, s.labels)


def _generic_reply(value):
    w = _Walk()
    _leaves(value, w)
    return _ReplyWalk("json", w.pieces, w.labels, [], value)


# Streamed replies. In BUFFERED response mode the gateway hands the RESPONSE point a streamed reply once, whole, after
# the target finished: its events are assembled into the reply of their dialect and read like it. Events are read by
# their shape, not by the route: on a translated route the framing is the client's and the payload the target's. The
# assemblers of model streams are those of the Prisma AIRS SDK hooks for boto3; the Responses API's stream and the
# streams of HTTP targets are assembled here. An event no assembler knows is read as text, never dropped.

_CONVERSE_EVENTS = frozenset(("messageStart", "contentBlockStart", "contentBlockDelta", "contentBlockStop",
                              "messageStop", "metadata"))


def _joined_input(parts):
    """The tool input a stream sent in pieces: parsed JSON, an empty object when there is none, else the text."""
    raw = "".join(parts)
    if not raw.strip():
        return {}
    parsed = _parse_json(raw)
    return raw if parsed is _NOT_JSON else parsed


class _ConverseStream:
    """Assembles Converse stream events (ConverseStream, or Converse-shaped InvokeModel chunks) into a Converse reply.
    Consecutive text blocks are joined as a streaming client shows them: a Converse-shaped InvokeModel stream can send
    each text delta under a block index of its own."""

    def __init__(self):
        self.blocks, self.labels = {}, set()
        self.raw = []                           # what an event holds beside what the assembler reads: read as text

    def add(self, event):
        if not isinstance(event, dict):
            self.labels.add("unrecognized")
            return
        for name, payload in event.items():
            if name in _CONVERSE_EVENTS and payload is not None and not isinstance(payload, dict):
                self.labels.add("unrecognized")         # every event's body is an object: still read
                _unread(payload, self.raw)
            elif name == "contentBlockStart":
                self._start(payload)
            elif name == "contentBlockDelta":
                self._delta(payload)
            elif name == "messageStart":                # its role, read only when it holds free text
                _left(payload, (), self.raw)
            elif name == "contentBlockStop":
                _left(payload, (), self.raw, _BLOCK_IDS)
            elif name in ("messageStop", "metadata"):   # the stop reason and the reports, likewise
                _left(payload, (), self.raw, _NESTED_IDS | _CONVERSE_REPORTS)
            elif name not in _CONVERSE_EVENTS:
                self.labels.add("unrecognized")
                _unread(payload, self.raw)

    def _block(self, payload):
        index = payload.get("contentBlockIndex") if isinstance(payload, dict) else None
        if not isinstance(index, int) or isinstance(index, bool):
            self.labels.add("unrecognized")
            return None
        return self.blocks.setdefault(index, {"kind": None, "text": [], "input": [], "results": [], "reasoning": [],
                                              "citations": [], "start": {}})

    def _kind(self, block, kind):
        if block["kind"] in (None, kind):
            block["kind"] = kind
            return True
        self.labels.add("unrecognized")        # two kinds of content in one block
        return False

    def _start(self, payload):
        block = self._block(payload)
        if block is None:
            _unread(payload, self.raw)
            return
        _left(payload, ("start",), self.raw, _BLOCK_IDS)
        start = payload.get("start")
        if not isinstance(start, dict) or len(start) != 1:
            self.labels.add("unrecognized")
            _unread(start, self.raw)
            return
        (kind, info), = start.items()
        if kind in ("toolUse", "toolResult") and isinstance(info, dict) and self._kind(block, kind):
            block["start"] = info
            _left(info, ("name",), self.raw)
        else:
            block["kind"] = "unreadable"       # an image, or a member this version does not know
            self.labels.add("unrecognized")
            _unread(info, self.raw)

    def _delta(self, payload):
        block = self._block(payload)
        if block is None:
            _unread(payload, self.raw)
            return
        _left(payload, ("delta",), self.raw, _BLOCK_IDS)
        delta = payload.get("delta")
        if not isinstance(delta, dict):
            self.labels.add("unrecognized")
            _unread(delta, self.raw)
            return
        for kind, value in delta.items():
            if kind == "text" and isinstance(value, str) and self._kind(block, "text"):
                block["text"].append(value)
            elif kind == "toolUse" and isinstance(value, dict) and isinstance(value.get("input", ""), str) \
                    and self._kind(block, "toolUse"):
                block["input"].append(value.get("input", ""))
                _left(value, ("input",), self.raw)
            elif kind == "toolResult" and isinstance(value, list) and self._kind(block, "toolResult"):
                block["results"].extend(value)
            elif kind == "reasoningContent" and isinstance(value, dict) and self._kind(block, "reasoning"):
                text = _stream_text(value.get("text"), self.labels, self.raw)
                if text is not None:
                    block["reasoning"].append(text)
                _left(value, ("text",), self.raw)
            elif kind == "citation" and isinstance(value, dict) and self._kind(block, "text"):
                block["citations"].append(value)
            else:
                self.labels.add("unrecognized")
                if kind not in _NEVER_READ:
                    _unread(value, self.raw)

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
                elif out and set(out[-1]) == {"text"}:
                    out[-1] = {"text": out[-1]["text"] + text}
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
            elif kind == "reasoning" and block["reasoning"]:
                out.append({"reasoningContent": {"reasoningText": {"text": "".join(block["reasoning"])}}})
        return out


# Members of a stream chunk that report progress, usage or completion (left out when they hold no free text).
_CHUNK_LABELS = frozenset(("is_finished", "event_type", "finish_reason", "stop_reason", "completionReason",
                           "usage", "index", "id", "object", "created", "model", "system_fingerprint",
                           "generation_id", "prompt_token_count", "generation_token_count",
                           "inputTextTokenCount", "totalOutputTextTokenCount"))
# Members of a chat stream's events that repeat what is read elsewhere: a final stream-end event repeats the whole
# reply; citations repeat the reply's text; search queries, search results and documents repeat the request's
# documents, which the request point scanned; tool-call chunks repeat the tool calls the stream then sends whole. What
# they hold beyond the reply's text and the request's strings is read.
_EVENT_LABELS = {"stream-end": frozenset(("response",)),
                 "citation-generation": frozenset(("citations",)),
                 "search-queries-generation": frozenset(("search_queries",)),
                 "search-results": frozenset(("search_results", "documents")),
                 "tool-calls-chunk": frozenset(("tool_call_delta",))}
# Members Bedrock adds to a chunk (invocation metrics, a guardrail's action and trace) are not the model's: read only
# when they hold free text.
_SERVICE_MEMBER = "amazon-bedrock-"
# Members of a chunk beside its choices or its text that report rather than say (left out when they hold no free text;
# every other member is read).
_CHUNK_REPORTS = _CHUNK_LABELS | {"service_tier", "obfuscation", "prompt_filter_results", "stop", "log_id"}
# The members of a stream choice's delta (or message) the assembler reads (its role is read only when it holds free
# text, like the ids).
_DELTA_READS = frozenset(("content", "reasoning_content", "reasoning", "refusal", "tool_calls", "function_call",
                          "annotations", "audio"))


class _ChunkStream:
    """Assembles the events of a model stream (an SSE body, or the chunks of an AWS event stream) into the reply body
    of each dialect it shows: Messages API events, Converse events, Chat Completions chunks, and the text members of
    other models' chunks. Text events, and events of no known shape, are read as text."""

    def __init__(self):
        self.labels, self.kinds = set(), []
        self.converse = _ConverseStream()
        self.blocks, self.choices, self.messages, self.joined, self.indexed = {}, {}, {}, {}, {}
        self.parts = {}                 # what each block's deltas sent, kept apart from the block the model sent
        self.tool_calls, self.raw, self.model = [], [], None
        self.repeats = []               # what events repeat of the reply or the request (_EVENT_LABELS)

    def _seen(self, kind):
        if kind not in self.kinds:
            self.kinds.append(kind)

    def add(self, value):
        if not isinstance(value, dict):
            self.raw.append(value)
            return
        service = {k: v for k, v in value.items() if isinstance(k, str) and k.startswith(_SERVICE_MEMBER)}
        told = {k: v for k, v in service.items() if not _no_free_text(v)}
        if told:                                        # never a label: the service, not the model, adds them
            self.raw.append(told)
        obj = {k: v for k, v in value.items() if k not in service}
        if not obj:
            return
        if isinstance(obj.get("model"), str) and obj["model"].strip():
            self.model = obj["model"]
        if isinstance(obj.get("type"), str):
            self._seen("messages")
            self._message_event(obj)
            return
        if any(k in obj for k in _CONVERSE_EVENTS):
            self._seen("converse")
            self.converse.add(obj)
            return
        if isinstance(obj.get("choices"), list):
            self._seen("choices")
            self._choices(obj["choices"])
            rest = {k: v for k, v in obj.items() if k != "choices" and not (k in _CHUNK_REPORTS and _no_free_text(v))}
            if rest:                                    # what a chunk holds beside its choices (citations, notes)
                self.raw.append(rest)
            return
        reads = set()
        for key in ("generation", "outputText", "completion", "text"):
            if isinstance(obj.get(key), str):
                self._seen(key)
                self.joined.setdefault(key, []).append(obj[key])
                reads.add(key)
        for key in ("outputs", "generations"):
            if isinstance(obj.get(key), list):
                self._seen(key)
                for position, item in enumerate(obj[key]):
                    text = item.get("text") if isinstance(item, dict) else None
                    if isinstance(text, str):
                        index = self._key(item.get("index", position), position)
                        self.indexed.setdefault(key, {}).setdefault(index, []).append(text)
                        _left(item, ("text",), self.raw, _NESTED_IDS | _CHUNK_REPORTS)   # an item beside its text
                    else:
                        self.labels.add("unrecognized")
                        _unread(item, self.raw)
                reads.add(key)
        if isinstance(obj.get("tool_calls"), list):
            self._seen("text")
            self.tool_calls.extend(obj["tool_calls"])
            reads.add("tool_calls")
        # A member these chunks read that holds another value (texts are strings, the others lists) is unrecognized,
        # and still read: with the whole chunk when nothing else of it is known.
        wrong = [k for k in ("generation", "outputText", "completion", "text")
                 if obj.get(k) is not None and not isinstance(obj[k], str)]
        wrong += [k for k in ("outputs", "generations", "tool_calls") if obj.get(k) and not isinstance(obj[k], list)]
        if wrong:
            self.labels.add("unrecognized")
        event = obj.get("event_type")
        repeats = _EVENT_LABELS.get(event, frozenset()) if isinstance(event, str) else frozenset()
        if not reads and not set(obj) <= _CHUNK_LABELS | repeats:
            self.raw.append(obj)
            return
        for key in wrong:
            _unread(obj[key], self.raw)
        # What a chunk holds beside its text: every member but the reports that hold no free text, and what it repeats.
        rest = {k: v for k, v in obj.items() if k not in reads and k not in wrong and k not in repeats
                and not (k in _CHUNK_REPORTS and _no_free_text(v))}
        if rest:
            self.raw.append(rest)
        self.repeats += [obj[k] for k in sorted(repeats) if k in obj]

    def _message_event(self, obj):
        """One Messages API event; what it holds beside what is assembled (but ids, positions and reports that hold
        no free text) is read as text."""
        kind = obj["type"]
        if kind == "message_start":
            message = obj.get("message")
            if isinstance(message, dict):
                if isinstance(message.get("model"), str) and message["model"].strip():
                    self.model = message["model"]
                for index, block in enumerate(_stream_list(message.get("content"), self.labels, self.raw)):
                    if isinstance(block, dict):
                        self.blocks[index] = dict(block)
                    else:
                        self.labels.add("unrecognized")     # a block is an object: any other value is still read
                        _unread(block, self.raw)
            elif message is not None:
                self.labels.add("unrecognized")
                _unread(message, self.raw)
            _left(obj, ("message",), self.raw)
            _left(message, ("content",), self.raw, _NESTED_IDS | _REPLY_CONTROL["content"])
            return
        index = obj.get("index")
        if kind == "content_block_start":
            block = obj.get("content_block")
            if isinstance(block, dict) and isinstance(index, int):
                if index in self.blocks:                # the block this index held before is still read
                    _unread(self.blocks[index], self.raw)
                self.blocks[index] = dict(block)
            else:
                self.labels.add("unrecognized")
                _unread(block, self.raw)
            _left(obj, ("content_block",), self.raw)
            return
        if kind == "content_block_delta":
            _left(obj, ("delta",), self.raw)
            delta = obj.get("delta")
            if not isinstance(delta, dict) or not isinstance(index, int):
                self.labels.add("unrecognized")
                _unread(delta, self.raw)
                return
            dtype = delta.get("type")
            if dtype == "text_delta" and isinstance(delta.get("text"), str):
                self._part(index, "text", {"type": "text", "text": ""}).append(delta["text"])
                _left(delta, ("text",), self.raw)
            elif dtype == "input_json_delta" and isinstance(delta.get("partial_json"), str):
                self._part(index, "input", {"type": "tool_use"}).append(delta["partial_json"])
                _left(delta, ("partial_json",), self.raw)
            elif dtype == "thinking_delta" and isinstance(delta.get("thinking"), str):
                self._part(index, "thinking", {"type": "thinking", "thinking": ""}).append(delta["thinking"])
                _left(delta, ("thinking",), self.raw)
            elif dtype == "signature_delta":
                _left(delta, (), self.raw)      # the provider's signature: never read or edited
            elif dtype == "citations_delta" and isinstance(delta.get("citation"), dict):
                self._part(index, "citations", {"type": "text", "text": ""}).append(delta["citation"])
                _left(delta, ("citation",), self.raw)
            else:
                self.labels.add("unrecognized")
                _unread(delta, self.raw)
            return
        if kind == "error":
            error = obj.get("error")
            if isinstance(error, dict) and isinstance(error.get("message"), str):
                self.raw.append(error["message"])
                _left(error, ("message",), self.raw)    # what the error and its event hold beside the message
                _left(obj, ("error",), self.raw)
            else:
                self.raw.append(obj)
            return
        if kind == "message_delta":
            delta = obj.get("delta")
            if delta is not None and not isinstance(delta, dict):
                self.labels.add("unrecognized")
                _unread(delta, self.raw)
            _left(obj, ("delta",), self.raw, _NESTED_IDS | {"context_management"})
            _left(delta, (), self.raw, _NESTED_IDS | _REPLY_CONTROL["content"] | {"stop_details"})
            return
        if kind not in ("content_block_stop", "ping", "message_stop"):
            self.labels.add("unrecognized")
        _left(obj, (), self.raw)

    def _choices(self, choices):
        """Each choice of a chunk: its delta, and its message too when it carries one (some models stream whole
        message pieces, some both; text in both is read twice, the tool calls of either are read); a delta or message
        that is not an object is unreadable; any other member a choice holds is read."""
        for position, ch in enumerate(choices):
            if not isinstance(ch, dict):
                self.labels.add("unrecognized")
                continue
            key = self._key(ch.get("index", position), position)
            for member, states in (("delta", self.choices), ("message", self.messages)):
                part = ch.get(member)
                if part is None:
                    continue
                if not isinstance(part, dict):
                    self.labels.add("unrecognized")
                    _unread(part, self.raw)             # still read: allow never passes it unread
                    continue
                self._piece(states.setdefault(key, self._state()), part)
            text = _stream_text(ch.get("text"), self.labels, self.raw)
            if text is not None:
                self.choices.setdefault(key, self._state())["text"].append(text)
            rest = {k: v for k, v in ch.items() if k not in _CHOICE_READS and k not in _REPEATS_TEXT
                    and not (k in _CHOICE_CONTROL and _no_free_text(v))}
            if rest:
                self.raw.append(rest)

    @staticmethod
    def _state():
        return {"content": [], "reasoning_content": [], "reasoning": [], "refusal": [], "text": [], "tool_calls": {},
                "function_call": None, "annotations": [], "transcript": [], "sound": False}

    def _piece(self, state, delta):
        """One delta (or message piece) of a choice into its state; what it holds beside what is assembled (but ids
        and switches that hold no free text) is read as text."""
        for key in ("content", "reasoning_content", "reasoning", "refusal"):
            text = _stream_text(delta.get(key), self.labels, self.raw)
            if text is not None:
                state[key].append(text)
        for spot, tc in enumerate(_stream_list(delta.get("tool_calls"), self.labels, self.raw)):
            fn = tc.get("function") if isinstance(tc, dict) else None
            if not isinstance(fn, dict):
                self.labels.add("unrecognized")
                _unread(tc, self.raw)
                continue
            call = state["tool_calls"].setdefault(self._key(tc.get("index", spot), spot),
                                                  {"name": [], "arguments": []})
            self._call_pieces(call, fn)
            _left(tc, ("function",), self.raw)
        fc = delta.get("function_call")
        if isinstance(fc, dict):
            if state["function_call"] is None:
                state["function_call"] = {"name": [], "arguments": []}
            self._call_pieces(state["function_call"], fc)
        elif fc is not None:
            self.labels.add("unrecognized")
            _unread(fc, self.raw)
        state["annotations"].extend(_stream_list(delta.get("annotations"), self.labels, self.raw))
        audio = delta.get("audio")                      # an audio reply: its transcript in pieces, its sound
        if isinstance(audio, dict):
            transcript = _stream_text(audio.get("transcript"), self.labels, self.raw)
            if transcript is not None:
                state["transcript"].append(transcript)
            state["sound"] = state["sound"] or _present(audio.get("data"))
            _left(audio, ("transcript", "data"), self.raw)
        elif audio is not None:
            self.labels.add("audio")
        _left(delta, _DELTA_READS, self.raw)

    def _key(self, value, position):
        """An index that can order a stream's pieces, else (labelled unrecognized) the piece's position."""
        if isinstance(value, (int, str)) and not isinstance(value, bool):
            return value
        self.labels.add("unrecognized")
        return position

    def _call_pieces(self, call, fn):
        """A function call's name and arguments pieces into call; what fn holds beside them is read as text."""
        for key in ("name", "arguments"):
            text = _stream_text(fn.get(key), self.labels, self.raw)
            if text is not None:
                call[key].append(text)
        _left(fn, _FUNCTION_READS, self.raw)

    def _part(self, index, kind, default):
        """The list the deltas of one kind for a block are joined in. It is kept apart from the block the model sent,
        so no member of that block can stand in for it; default is the block a delta that comes first stands for."""
        self.blocks.setdefault(index, default)
        return self.parts.setdefault(index, {"text": [], "input": [], "thinking": [], "citations": []})[kind]

    def _joined(self, block, parts):
        """A block with what its deltas sent: text and thinking after the start's, citations after the start's, the
        input in place of the start's (which is still read). A start value they cannot follow (text that is not a
        string, citations that are not a list) is unrecognized, and still read; null and empty values hold nothing."""
        for key in ("text", "thinking"):
            if parts[key]:
                start = block.get(key)
                if start is not None and not isinstance(start, str):
                    self.labels.add("unrecognized")
                    _unread(start, self.raw)
                    start = None
                block[key] = (start or "") + "".join(parts[key])
        if parts["input"]:
            _unread(block.get("input"), self.raw)
            block["input"] = _joined_input(parts["input"])
        if parts["citations"]:
            start = block.get("citations")
            block["citations"] = (start if isinstance(start, list) else []) + parts["citations"]
            if start and not isinstance(start, list):
                self.labels.add("unrecognized")
                _unread(start, self.raw)

    def bodies(self):
        """The reply body each dialect seen assembles to."""
        out = []
        for kind in self.kinds:
            if kind == "messages":
                content = []
                for index in sorted(self.blocks):
                    block = dict(self.blocks[index])
                    if index in self.parts:
                        self._joined(block, self.parts[index])
                    content.append(block)
                out.append({"content": content})
            elif kind == "converse":
                out.append({"output": {"message": {"role": "assistant", "content": self.converse.content()}}})
                self.labels |= self.converse.labels
            elif kind == "choices":
                choices = []
                for index in sorted(set(self.choices) | set(self.messages), key=str):
                    for state in (self.choices.get(index), self.messages.get(index)):
                        if state is None:
                            continue
                        message = {key: "".join(state[key]) for key in ("content", "reasoning_content", "reasoning",
                                                                        "refusal") if state[key]}
                        if state["tool_calls"]:
                            message["tool_calls"] = [
                                {"function": {"name": "".join(c["name"]), "arguments": "".join(c["arguments"])}}
                                for _, c in sorted(state["tool_calls"].items(), key=lambda kv: str(kv[0]))]
                        if state["function_call"] is not None:
                            message["function_call"] = {k: "".join(v) for k, v in state["function_call"].items()}
                        if state["annotations"]:
                            message["annotations"] = state["annotations"]
                        if state["transcript"] or state["sound"]:
                            message["audio"] = {"transcript": "".join(state["transcript"])}
                            if state["sound"]:
                                message["audio"]["data"] = "audio"      # the sound was there: it cannot be read
                        choice = {"message": message}
                        if state["text"]:
                            choice["text"] = "".join(state["text"])
                        choices.append(choice)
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
                out.append(body)
        return out

    def walk(self, said=None):
        """The stream as a reply walk. said: the strings of the client's request (what an event may repeat)."""
        pieces, calls, labels = [], [], set()
        bodies = self.bodies()
        labels |= self.labels
        if len(self.kinds) > 1:
            labels.add("unrecognized")          # one stream, two dialects
        known = set()
        for body in bodies:
            walk = _invoke_reply(body, json.dumps(body))
            if isinstance(walk, str):           # an embedding or a rerank result has nothing to read
                continue
            _read_rest(walk, _nested_reply(walk.dialect, body))    # what a block holds beside what is assembled
            pieces += walk.pieces
            for c in walk.calls:                # a message repeating its delta's tool call: one scan
                same = tuple(json.dumps(v, sort_keys=True, default=str) for v in (c.name, c.arguments))
                if same not in known:
                    known.add(same)
                    calls.append(c)
            labels |= walk.labels
        w = _Walk()
        for value in self.raw + self.converse.raw:
            _read_event(w, value)
        read = {p.text for p in pieces + w.pieces}
        for value in self.repeats:          # what an event repeats: the free text the reply and request do not hold
            for text in _free_strings(value, w.labels):
                if text not in read and not (said is not None and text in said):
                    w.string(text)
                    read.add(text)
        return _ReplyWalk("stream", pieces + w.pieces, labels | w.labels, calls,
                          {"model": self.model} if self.model else None)


def _read_event(w, value):
    """An event no assembler knows: a text as the model reads it, anything else as every string and number in it."""
    if isinstance(value, str):
        w.string(value)
    elif isinstance(value, (dict, list)):
        _leaves(value, w)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        w.value(_number(value))


_RESPONSE_STATES = frozenset(("response.created", "response.queued", "response.in_progress", "response.completed",
                              "response.incomplete", "response.failed"))
_RESPONSE_ENDS = frozenset(("response.completed", "response.incomplete", "response.failed"))


def _is_responses_event(name, value):
    kind = value.get("type") if isinstance(value, dict) else None
    return (isinstance(kind, str) and kind.startswith("response.")) or (isinstance(name, str)
                                                                       and name.startswith("response."))


def _index(value):
    """A stream index as a key: an integer or text as it is, anything else as its JSON text."""
    if value is None or (isinstance(value, (int, str)) and not isinstance(value, bool)):
        return value
    return json.dumps(value, sort_keys=True, default=str)


def _position(key):
    return (0, key, "") if isinstance(key, int) and not isinstance(key, bool) else (1, 0, str(key))


def _sig(value):
    """A value's JSON text: two members say the same when their names and these are equal. A value nested too deeply
    to write is like no other (it is then read, and reading it labels it unreadable)."""
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except RecursionError:
        return "\x00%d" % id(value)


def _responses_stream(events, said=None):
    """A Responses API stream (named events, or unnamed ones whose type is inside the data). The response object of
    response.completed (or incomplete, or failed) is the whole reply; a stream that ended without one is read from its
    whole items (output_item.done, else output_item.added). Text sent in deltas or .done events, and annotations, that
    the reply's readers did not read are read beside it (a member no reader reads does not count as read), so nothing a
    client renders goes unread; so are the final response's other members, but what it only repeats of the request
    (said: the request's strings; instructions, tools and the other parameters it echoes), what the response's earlier
    states say that it does not say again (never the request they echo), the free text of the items a client met before
    the end, and what each event holds beside what is assembled; ids, positions and reports only when they hold free
    text."""
    final, done, added, model = None, {}, {}, None
    deltas, texts, annotations, others, labels = OrderedDict(), [], [], [], set()
    states, met = [], []                # other states of the response (and whether each is an end); their items
    for name, value in events:
        if not isinstance(value, dict):
            others.append(value)
            continue
        kind = value.get("type") if isinstance(value.get("type"), str) else (name if isinstance(name, str) else "")
        if value.get("type") is not None and not isinstance(value["type"], str):
            labels.add("unrecognized")                  # an event's type is a string: any other value is still read
            others.append(value["type"])
        if kind in _RESPONSE_STATES:
            response = value.get("response")
            _left(value, ("response",), others, _EVENT_IDS)     # what a state event holds beside its response
            if isinstance(response, dict):
                if isinstance(response.get("model"), str) and response["model"].strip():
                    model = response["model"]
                if kind in _RESPONSE_ENDS and isinstance(response.get("output"), list):
                    if final is not None:               # an end before the last one
                        states.append((final, True))
                        met += final["output"]
                    final = response
                else:                                   # an earlier state, or an end whose output is not a list
                    states.append((response, kind in _RESPONSE_ENDS))
                    met += _stream_list(response.get("output"), labels, others)
                error = response.get("error")
                if error is not None and not isinstance(error, dict):
                    labels.add("unrecognized")          # an error is an object: any other value is still read
                if error is not None:
                    others.append(error)
            elif response is not None:
                labels.add("unrecognized")
                others.append(response)
            continue
        if kind in ("response.output_item.added", "response.output_item.done"):
            (done if kind.endswith(".done") else added)[_index(value.get("output_index"))] = value.get("item")
            _left(value, ("item",), others, _EVENT_IDS)
            continue
        if kind == "response.output_text.annotation.added":
            annotations.append(value.get("annotation"))
            _left(value, ("annotation",), others, _EVENT_IDS)
            continue
        if kind.endswith(".delta") and isinstance(value.get("delta"), str):
            key = (kind[:-6], _index(value.get("output_index")),
                   _index(value.get("content_index", value.get("summary_index"))))
            deltas.setdefault(key, []).append(value["delta"])
            _left(value, ("delta",), others, _EVENT_IDS)        # what a delta event holds beside its text
            continue
        rest = {k: v for k, v in value.items() if k not in _TOKEN_COPIES and not (k in _EVENT_IDS
                                                                                 and _no_free_text(v))}
        if kind.endswith((".done", ".added")) and kind.startswith("response."):
            part = rest.pop("part", None)
            found = [rest]
            if isinstance(part, dict):                  # a content part: its text, annotations and other members
                annotations += _stream_list(part.get("annotations"), labels, others)
                found.append({k: v for k, v in part.items() if k not in _TOKEN_COPIES and k != "annotations"
                              and not (k in _EVENT_IDS and _no_free_text(v))})
            elif part is not None:
                labels.add("unrecognized")              # a part is an object: any other value is still read
                others.append(part)
            rest = {}
            for members in found:
                texts.extend(v for v in members.values() if isinstance(v, str))
                extra = {k: v for k, v in members.items() if not isinstance(v, str)}
                if extra:
                    others.append(extra)
        if rest:
            others.append(rest)
    items = final["output"] if final is not None else \
        [done[i] if i in done else added[i] for i in sorted(set(done) | set(added), key=_position)]
    body = {"output": [i for i in items if i is not None]}
    if model:
        body["model"] = model
    walk = _responses_reply(body)
    covered = {p.text for p in walk.pieces}             # what was read, not every string the final response holds
    w = _Walk(walk.calls)
    whole = [i for _k, i in sorted(done.items(), key=lambda kv: _position(kv[0]))
             if final is not None and i is not None and i not in body["output"]]
    if whole:                           # items a client met whole, which the final response does not repeat
        side = _responses_reply({"output": whole})
        walk.tools += side.tools
        seen = {p.text for p in walk.pieces}
        w.pieces += [p for p in side.pieces if p.text not in seen]
        w.labels |= side.labels
        known = [(c.name, json.dumps(c.arguments, sort_keys=True, default=str)) for c in walk.calls]
        walk.calls += [c for c in side.calls
                       if (c.name, json.dumps(c.arguments, sort_keys=True, default=str)) not in known]
        covered |= {p.text for p in side.pieces}
    for parts in deltas.values():
        text = "".join(parts)
        if text not in covered:
            w.string(text)
            covered.add(text)
    for text in texts:
        if text not in covered:
            w.string(text)
            covered.add(text)
    nested = _nested_reply("responses", body) + _nested_reply("responses", {"output": whole})
    left = []
    for a in annotations:               # a streamed annotation: what of it was not read already
        if not isinstance(a, dict):
            labels.add("unrecognized")  # an annotation is an object: any other value is still read
            if a is not None:
                others.append(a)
            continue
        reads = _annotation_reads(a)
        if not reads:
            labels.add("unrecognized")  # a type this version does not read: all of it is read below
        for k in reads:                 # its title and URL, or its file name, as content the model read
            v = a.get(k)
            if isinstance(v, str):
                if v not in covered:
                    _reading(w, _read_all, [v])
                    covered.add(v)
            elif v is not None:
                labels.add("unrecognized")      # a title, URL or file name is a string: any other value is still read
                others.append(v)
        _left(a, reads, left)
    held = {_sig(part) for part in nested} if left else set()
    for part in left:                   # its other members, unless an item's annotation said the same
        if _sig(part) not in held:
            w.json(_readable(part))
    said_members = set()
    if final is not None:               # what the final response holds beside its output (its error is read above)
        for part in _reply_rest("responses", {k: v for k, v in final.items() if k != "error"}, said):
            w.json(_readable(part))
            said_members |= {(k, _sig(v)) for k, v in part.items()}
    # What another state of the response says that the final one does not say again: an end follows the final one's
    # rule, an earlier state (created, queued, in progress) never has the request it echoes read (instructions, tools).
    for response, end in states:
        skip = ("error", "output") + (() if end else tuple(_ECHOED))
        for part in _reply_rest("responses", {k: v for k, v in response.items() if k not in skip}, said):
            fresh = {k: v for k, v in part.items() if (k, _sig(v)) not in said_members}
            if fresh:
                w.json(_readable(fresh))
                said_members |= {(k, _sig(v)) for k, v in fresh.items()}
    shown = {_sig(i) for i in body["output"]} if added or met else set()
    for item in list(added.values()) + met:     # an item a client met that the reply read above does not hold
        if item is not None and _sig(item) not in shown:
            for text in _free_strings(item, labels):
                if text not in covered:
                    w.string(text)
                    covered.add(text)
    for part in nested:
        w.json(_readable(part))         # what its items hold beside what the reader reads
    for value in others:
        _read_event(w, value)
    return _ReplyWalk("responses", walk.pieces + w.pieces, walk.labels | w.labels | labels, walk.calls, body,
                      walk.tools)


def _text_delta(value):
    """The text of an event that carries one piece of a text, by its kind (a text event, or a Converse text delta
    wrapped as an agent's event); (None, None) for any other event."""
    if isinstance(value, str):
        return "text", value
    inner = value.get("event") if isinstance(value, dict) and len(value) == 1 else None
    delta = inner.get("contentBlockDelta") if isinstance(inner, dict) and len(inner) == 1 else None
    delta = delta.get("delta") if isinstance(delta, dict) else None
    if isinstance(delta, dict) and set(delta) == {"text"} and isinstance(delta["text"], str):
        return "delta", delta["text"]
    return None, None


def _generic_stream(events):
    """The stream of an HTTP target (an AgentCore Runtime agent's SSE, a passthrough target's): event by event, as the
    agent wrote them. Runs of text events, and of the text deltas of a model stream an agent passes on, are joined as
    a client shows them; every other event gives its strings and numbers."""
    w = _Walk()
    run, run_kind = [], None
    for _name, value in events:
        kind, text = _text_delta(value)
        if kind is not None and kind == run_kind:
            run.append(text)
            continue
        if run:
            w.string("".join(run))
        run, run_kind = ([text], kind) if kind is not None else ([], None)
        if kind is None:
            _read_event(w, value)
    if run:
        w.string("".join(run))
    return _ReplyWalk("json", w.pieces, w.labels, [], None)


_MESSAGES_EVENTS = frozenset(("message_start", "content_block_start", "content_block_delta", "content_block_stop",
                              "message_delta", "message_stop", "ping", "error"))


def _model_stream(events):
    """True when every event of a stream is one model API's: all Responses events, all Chat Completions chunks, all
    Messages events or all Converse events (a target on a path that names no API, or an agent passing a model stream
    on)."""
    kinds = set()
    for name, value in events:
        if name == _EXCEPTION:
            continue
        if _is_responses_event(name, value):
            kinds.add("responses")
        elif isinstance(value, dict) and isinstance(value.get("choices"), list):
            kinds.add("choices")
        elif isinstance(value, dict) and isinstance(value.get("type"), str) and value["type"] in _MESSAGES_EVENTS:
            kinds.add("messages")
        elif isinstance(value, dict) and value and all(k in _CONVERSE_EVENTS or str(k).startswith(_SERVICE_MEMBER)
                                                       for k in value) and any(k in _CONVERSE_EVENTS for k in value):
            kinds.add("converse")
        else:
            return False
    return len(kinds) == 1


def _stream_reply(route, stream, said=None):
    """A streamed reply as a walk: a Responses API stream, a model stream, or an HTTP target's events (a model stream
    by its events' shape when the path names no API); the text an SSE client would not show is read too, and the
    values repeated member names hid. said: the strings of the client's request, to tell what a reply only repeats."""
    if route.kind == "http" and not _model_stream(stream.events):
        walk = _generic_stream(stream.events)
    elif any(_is_responses_event(name, value) for name, value in stream.events):
        walk = _responses_stream(stream.events, said)
    else:
        assembler = _ChunkStream()
        for name, value in stream.events:
            if name == _EXCEPTION:
                assembler.raw.append(value)
            else:
                assembler.add(value)
        walk = assembler.walk(said)
    w = _Walk()
    if stream.stray:
        w.string("\n".join(stream.stray))
    if stream.shadowed:
        _leaves(stream.shadowed, w)
    walk.pieces += [_Piece(p.text) for p in w.pieces]
    walk.labels |= w.labels
    return walk


# JSON-RPC on HTTP targets. A passthrough or Runtime target that speaks MCP or A2A carries JSON-RPC 2.0, told apart by
# its method: MCP goes through the planner of the gateway's own MCP traffic, A2A through the reader below. tasks/get
# and tasks/cancel exist in both: MCP names its task taskId, A2A id. A JSON-RPC answer a client posts (no method) is
# MCP: only an MCP server sends requests a client answers.
_A2A_METHODS = frozenset((
    "message/send", "message/stream", "tasks/get", "tasks/cancel", "tasks/resubscribe",
    "tasks/pushNotificationConfig/set", "tasks/pushNotificationConfig/get", "tasks/pushNotificationConfig/list",
    "tasks/pushNotificationConfig/delete", "agent/getAuthenticatedExtendedCard",
    "SendMessage", "SendStreamingMessage", "GetTask", "ListTasks", "CancelTask", "SubscribeToTask",
    "CreateTaskPushNotificationConfig", "SetTaskPushNotificationConfig", "GetTaskPushNotificationConfig",
    "ListTaskPushNotificationConfig", "DeleteTaskPushNotificationConfig", "GetExtendedAgentCard"))
_MCP_METHODS = frozenset((
    "initialize", "ping", "tools/list", "tools/call", "prompts/list", "prompts/get", "resources/list",
    "resources/templates/list", "resources/read", "resources/subscribe", "resources/unsubscribe", "completion/complete",
    "logging/setLevel", "sampling/createMessage", "elicitation/create", "roots/list", "server/discover", "tasks/get",
    "tasks/result", "tasks/list", "tasks/cancel"))


# The members a JSON-RPC message may hold. The protocol is the client's word: a body that holds anything else is read
# like any other JSON (every string), so that naming a method never hides what a target that is not a JSON-RPC
# server would read.
_RPC_REQUEST = frozenset(("jsonrpc", "id", "method", "params"))
_RPC_ANSWER = frozenset(("jsonrpc", "id", "result", "error"))


def _rpc_message(m):
    """True for a JSON-RPC 2.0 request, notification or answer that holds nothing but its members."""
    if not isinstance(m, dict) or m.get("jsonrpc") != "2.0":
        return False
    if isinstance(m.get("method"), str):
        return set(m) <= _RPC_REQUEST
    return ("result" in m or "error" in m) and set(m) <= _RPC_ANSWER


def _rpc_parts(m):
    """What a client can take a message of a reply for: an answer, a request (or notification), or both, each with the
    members JSON-RPC gives it. Clients accept a message with a member of its own beside them, so that takes none out of
    the planner's sight; the member itself is read by _unread_items. Empty for any other value."""
    parts = []
    if isinstance(m, dict):
        for sent, members in (("result" in m or "error" in m, _RPC_ANSWER), (isinstance(m.get("method"), str),
                                                                             _RPC_REQUEST)):
            if sent:
                parts.append(dict({k: v for k, v in m.items() if k in members}, jsonrpc="2.0"))
    return parts


def _rpc_kind(value):
    """"mcp" or "a2a" for a JSON-RPC 2.0 message (or, for MCP, a batch) of that protocol; None for any other body."""
    if isinstance(value, list):
        if value and all(_rpc_message(m) for m in value) and any(_rpc_kind(m) == "mcp" for m in value):
            return "mcp"
        return None
    if not _rpc_message(value):
        return None
    method = value.get("method")
    if not isinstance(method, str):
        return "mcp"
    if method in ("tasks/get", "tasks/cancel"):
        params = value.get("params")
        return "mcp" if isinstance(params, dict) and "taskId" in params else "a2a"
    if method in _A2A_METHODS:
        return "a2a"
    if method in _MCP_METHODS or method.startswith("notifications/"):
        return "mcp"
    return None


# The members of each A2A object that the reader reads by name, or that hold no text (ids, roles, states, flags, the
# kind discriminator, media types). Every other member is read by its strings and numbers: the reader never skips
# what a newer version, or a target that is not an A2A agent, could put there.
_A2A_MESSAGE = frozenset(("kind", "role", "messageId", "taskId", "contextId", "referenceTaskIds", "extensions", "parts",
                          "content", "metadata"))
_A2A_PART = frozenset(("kind", "text", "data", "metadata"))
_A2A_FILE = frozenset(("name", "filename", "uri", "url", "bytes", "raw", "mimeType", "mediaType"))
_A2A_TASK = frozenset(("kind", "id", "contextId", "status", "artifacts", "history", "metadata"))
_A2A_STATUS = frozenset(("state", "timestamp", "message"))
_A2A_STATUS_UPDATE = frozenset(("kind", "taskId", "contextId", "final", "status", "metadata"))
_A2A_ARTIFACT_UPDATE = frozenset(("kind", "taskId", "contextId", "append", "lastChunk", "artifact", "metadata"))
_A2A_ARTIFACT = frozenset(("artifactId", "name", "description", "parts", "metadata", "extensions"))
_A2A_PARAMS = frozenset(("message", "configuration", "metadata", "id", "taskId", "historyLength",
                         "pushNotificationConfig", "pushNotificationConfigId", "tenant"))
_A2A_CONFIGURATION = frozenset(("acceptedOutputModes", "historyLength", "blocking", "pushNotificationConfig"))
# The credentials of a push-notification configuration (where the agent posts task updates): never read, never sent.
_PUSH_SECRETS = frozenset(("token", "authentication", "credentials"))
_A2A_EVENTS = {"task": "task", "message": "message", "statusUpdate": "status-update",
               "artifactUpdate": "artifact-update"}


def _push_safe(value, depth=0):
    """A JSON value with the credentials of every push-notification configuration in it (an object with a url and a
    token or authentication) left out."""
    if depth > MAX_DEPTH:
        return value
    if isinstance(value, dict):
        secret = "url" in value and any(k in value for k in _PUSH_SECRETS)
        return {k: _push_safe(v, depth + 1) for k, v in value.items() if not (secret and k in _PUSH_SECRETS)}
    if isinstance(value, list):
        return [_push_safe(v, depth + 1) for v in value]
    return value


def _a2a_rest(w, obj, known):
    """The members of an A2A object the reader does not read by name: their strings and numbers."""
    if isinstance(obj, dict):
        rest = {k: v for k, v in obj.items() if k not in known}
        if rest:
            _leaves(_push_safe(rest), w)


def _a2a_part(w, part):
    """One part: text (0.3 kind text, 1.0 text), data (as our JSON text, member names included: agents hand data parts
    to their models as JSON; credentials and number arrays left out), a file by its name and URL (its bytes follow
    PRISMA_AIRS_ON_UNSCANNABLE), then the part's metadata and any other member."""
    if not isinstance(part, dict):
        return w.bad()
    kind = part.get("kind")
    if kind in (None, "text") and isinstance(part.get("text"), str):
        w.string(part["text"], slot=(part, "text"))
        _a2a_rest(w, part, _A2A_PART)
    elif kind == "data" or (kind is None and "data" in part):
        if part.get("data") is not None:
            w.json(_readable(part["data"]))
        _a2a_rest(w, part, _A2A_PART)
    elif kind == "file" or (kind is None and any(k in part for k in ("file", "url", "raw", "uri", "bytes"))):
        f = part.get("file") if isinstance(part.get("file"), dict) else part
        if part.get("file") is not None and f is part:      # a file is an object: any other value is still read
            w.bad()
            _read_event(w, part["file"])
        for k in ("name", "filename", "uri", "url"):
            if isinstance(f.get(k), str):
                w.string(f[k])
        if _present(f.get("bytes")) or _present(f.get("raw")):
            w.bad("file")
        _a2a_rest(w, f, _A2A_FILE | _A2A_PART | {"file"})       # a shape not named here: a URL, or bytes cut
        if f is not part:
            _a2a_rest(w, part, _A2A_PART | {"file"})
    else:
        _a2a_rest(w, part, frozenset(("kind", "metadata")))
    if part.get("metadata") is not None:
        _leaves(part["metadata"], w)
    return None


def _a2a_message(w, message):
    """A message: its parts and its content (parts in 0.3, parts or content in 1.0: both are read, whichever is
    present, absent or null; one that is not a list is unrecognized and still read), its metadata, any other
    member."""
    if not isinstance(message, dict):
        return w.bad()
    for key in ("parts", "content"):
        parts = message.get(key)
        if isinstance(parts, list):
            for part in parts:
                _a2a_part(w, part)
        elif parts is not None:
            w.bad()
            _read_event(w, parts)
    if message.get("metadata") is not None:
        _leaves(message["metadata"], w)
    _a2a_rest(w, message, _A2A_MESSAGE)
    return None


def _a2a_status(w, status):
    """A task status: its message and any other member (a reason, a summary)."""
    if isinstance(status, dict):
        if status.get("message") is not None:
            _a2a_message(w, status["message"])
        _a2a_rest(w, status, _A2A_STATUS)
    elif status is not None:
        w.bad()


def _a2a_artifact(artifacts, artifact, append):
    """An artifact into the table of the reply's artifacts: the chunks of a streamed one (append) join the last; the
    name and description of every chunk and of every artifact under the same id are kept (a client shows the last)."""
    if not isinstance(artifact, dict) or not isinstance(artifact.get("parts", []), list):
        artifacts.setdefault(len(artifacts), {"bad": artifact})
        return
    key = artifact.get("artifactId") if isinstance(artifact.get("artifactId"), str) else len(artifacts)
    entry = artifacts.setdefault(key, {"labels": [], "chunks": [], "metadata": []})
    if "bad" in entry:
        return
    for k in ("name", "description"):
        label = artifact.get(k)
        if label is not None and not (isinstance(label, str) and label in entry["labels"]):
            entry["labels"].append(label)
    parts = artifact.get("parts") or []
    if append and entry["chunks"]:
        entry["chunks"][-1].extend(parts)
    else:
        entry["chunks"].append(list(parts))
    for extra in (artifact.get("metadata"), {k: v for k, v in artifact.items() if k not in _A2A_ARTIFACT} or None):
        if extra is not None:
            entry["metadata"].append(extra)


def _a2a_artifacts(w, artifacts):
    """The reply's artifacts: every name and description they were given, the text of each one's chunks joined as a
    client joins them, other parts one by one, then metadata and any other member."""
    for entry in artifacts.values():
        if "bad" in entry:                  # not an object, or parts that are not a list
            w.bad()
            _read_event(w, _push_safe(entry["bad"]))
            continue
        for label in entry["labels"]:
            _read_event(w, _push_safe(label))
        for parts in entry["chunks"]:
            run = []
            for part in parts:
                if isinstance(part, dict) and part.get("kind") in (None, "text") \
                        and isinstance(part.get("text"), str) and set(part) <= {"kind", "text"}:
                    run.append(part)
                    continue
                _a2a_run(w, run)
                run = []
                _a2a_part(w, part)
            _a2a_run(w, run)
        for metadata in entry["metadata"]:
            _leaves(_push_safe(metadata), w)


def _a2a_run(w, run):
    if len(run) == 1:
        w.string(run[0]["text"], slot=(run[0], "text"))
    elif run:
        w.string("".join(p["text"] for p in run))


def _a2a_unwrap(result):
    """(kind, object) of an A2A result: 0.3 names its kind, 1.0 wraps it (task, message, statusUpdate,
    artifactUpdate) or returns a task or message as it is."""
    if not isinstance(result, dict):
        return None, result
    kind = result.get("kind")
    if isinstance(kind, str):
        return kind, result
    if len(result) == 1:
        (key, inner), = result.items()
        if key in _A2A_EVENTS and isinstance(inner, dict):
            return _A2A_EVENTS[key], inner
    if "status" in result and any(k in result for k in ("artifacts", "history", "contextId")):
        return "task", result
    if isinstance(result.get("parts"), list) and "role" in result:
        return "message", result
    return None, result


def _a2a_result(w, result, artifacts):
    kind, obj = _a2a_unwrap(result)
    if kind == "task":
        _a2a_status(w, obj.get("status"))
        artifact_list = obj.get("artifacts")
        if artifact_list is not None and not isinstance(artifact_list, list):
            w.bad()
        for a in artifact_list if isinstance(artifact_list, list) else []:
            _a2a_artifact(artifacts, a, False)
        history = obj.get("history")
        if history is not None and not isinstance(history, list):
            w.bad()
        for m in history if isinstance(history, list) else []:
            _a2a_message(w, m)
        known = _A2A_TASK
    elif kind == "message":
        _a2a_message(w, obj)
        return
    elif kind == "status-update":
        _a2a_status(w, obj.get("status"))
        known = _A2A_STATUS_UPDATE
    elif kind == "artifact-update":
        _a2a_artifact(artifacts, obj.get("artifact"), obj.get("append") is True)
        known = _A2A_ARTIFACT_UPDATE
    elif isinstance(obj, dict) and isinstance(obj.get("tasks"), list):
        for task in obj["tasks"]:
            _a2a_result(w, task if isinstance(task, dict) and "kind" in task else {"task": task}, artifacts)
        _a2a_rest(w, obj, frozenset(("tasks",)))
        return
    else:
        _read_event(w, _push_safe(obj))
        return
    if obj.get("metadata") is not None:
        _leaves(obj["metadata"], w)
    _a2a_rest(w, obj, known)


def _a2a_context(value):
    """The contextId an A2A message, task or event names, or None."""
    for node in (value, (value.get("params") or {}).get("message") if isinstance(value, dict)
                 and isinstance(value.get("params"), dict) else None):
        if isinstance(node, dict):
            _kind, obj = _a2a_unwrap(node.get("result", node))
            for holder in (obj, node):
                if isinstance(holder, dict) and isinstance(holder.get("contextId"), str) and holder["contextId"]:
                    return holder["contextId"]
    return None


def _a2a_request(value):
    """An A2A request: the text of its message, the URL a push-notification configuration names (its credentials
    never), its metadata, and any other member of its parameters."""
    s = _Segments()
    params = value.get("params")
    if params is not None and not isinstance(params, dict):
        s.one(lambda w: _read_event(w, params))
        return _RequestWalk("a2a", s.list, s.labels)
    params = params or {}
    if params.get("message") is not None:
        s.one(lambda w: _a2a_message(w, params["message"]))
    config = params.get("configuration")
    push = config.get("pushNotificationConfig") if isinstance(config, dict) else None
    push = push if isinstance(push, dict) else params.get("pushNotificationConfig")
    if isinstance(push, dict):
        s.one(lambda w: _a2a_rest(w, push, _PUSH_SECRETS | {"id"}))
    if params.get("metadata") is not None:
        s.one(lambda w: _leaves(params["metadata"], w))
    s.one(lambda w: _a2a_rest(w, config, _A2A_CONFIGURATION))
    s.one(lambda w: _a2a_rest(w, params, _A2A_PARAMS))
    return _RequestWalk("a2a", s.list, s.labels)


def _a2a_reply(messages):
    """An A2A reply (one JSON-RPC answer, or the answers of a stream): the text of its tasks, messages and events,
    the artifacts with their chunks joined; an error by every string and number in it."""
    w, artifacts = _Walk(), OrderedDict()
    for message in messages:
        if not isinstance(message, dict):
            _read_event(w, message)
        elif "result" in message:
            _a2a_result(w, message["result"], artifacts)
            if message.get("error") is not None:        # an error beside a result: a client may show either
                _read_event(w, _push_safe(message["error"]))
            _a2a_rest(w, message, _RPC_ANSWER)
        elif message.get("error") is not None:
            _read_event(w, message["error"])
            _a2a_rest(w, message, _RPC_ANSWER)
        else:
            _a2a_rest(w, message, frozenset(("jsonrpc", "id")))
    _a2a_artifacts(w, artifacts)
    return _ReplyWalk("a2a", w.pieces, w.labels, [], messages[0] if len(messages) == 1 else None)


def _tools_of(body, labels=None):
    """The tool definitions of a request body: tools (every dialect that has them), functions (the older Chat
    Completions member) and toolConfig.tools (Converse and model bodies). A cache point is not a tool. labels, when
    given, receives unrecognized for a tool list that is not a list, or a toolConfig that is not an object (null,
    false, 0 and empty values hold nothing)."""
    config = body.get("toolConfig")
    found = []
    if labels is not None and config and not isinstance(config, dict):
        labels.add("unrecognized")
    for listed in (body.get("tools"), body.get("functions"), config.get("tools") if isinstance(config, dict) else None):
        if labels is not None and listed and not isinstance(listed, list):
            labels.add("unrecognized")
        for tool in listed if isinstance(listed, list) else []:
            if not (isinstance(tool, dict) and set(tool) == {"cachePoint"}):
                found.append(tool)
    return found


def _tool_name(tool):
    """A tool definition's name, wherever its dialect keeps it."""
    if not isinstance(tool, dict):
        return None
    for holder in (tool, tool.get("function"), tool.get("toolSpec"), tool.get("systemTool")):
        if isinstance(holder, dict) and isinstance(holder.get("name"), str):
            return holder["name"]
    return None


# Members of a tool definition that hold credentials for the tool's server (the Responses API's MCP tool): never sent.
_TOOL_SECRETS = ("headers", "authorization", "authorization_token")


def _tool_definition(tool):
    """A tool definition as it is sent: without the members that hold its server's credentials, every URL in it
    without the credentials a URL can carry (a server_url's user information and key, token, secret or signature
    query members). Nothing else changes: a schema property named like a credential is part of what the model reads."""
    if not isinstance(tool, dict):
        return tool

    def safe(node, depth):
        if isinstance(node, str):
            return _url_safe(node)
        if depth > MAX_DEPTH:
            return node
        if isinstance(node, dict):
            return {k: safe(v, depth + 1) for k, v in node.items()}
        if isinstance(node, list):
            return [safe(v, depth + 1) for v in node]
        return node
    try:
        return safe({k: v for k, v in tool.items() if k not in _TOOL_SECRETS}, 0)
    except RecursionError:
        return {k: v for k, v in tool.items() if k not in _TOOL_SECRETS}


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


# ---------------------------------------------------------------- http routes
#
# The same function receives the gateway's http events: inference routes and HTTP targets (AgentCore Runtime and
# passthrough targets). Their bodies are the client's raw bytes in base64. The path decides how a block answers, and
# on the inference routes how a body is read: inference paths start with v1 or model (the gateway drops its /inference
# prefix, URL-decodes model ids and drops a trailing slash); every other path starts with an HTTP target's name, and
# there the body decides how it is read (JSON-RPC first, then a model API's shape, whatever the path ends with). A
# target named v1 or model would read as an inference route.
#
# _http_body decodes a body (base64, then gzip, zlib or deflate, then JSON in UTF-8, UTF-16 or UTF-32, an SSE text or
# AWS event-stream frames); _read_request and _read_reply pick a reader (on an HTTP target by protocol, MCP and A2A
# JSON-RPC, or by the body's shape) and read what it does not; _http_plan turns the walk into scan items, with the
# verdict cache at the REQUEST point and, with masking on, where a masked copy would go back (an _HttpMask).

_CHAT, _MESSAGES, _BEDROCK, _JSON = "chat", "messages", "bedrock", "json"      # the error format each client reads
_MODEL_OPERATIONS = {"invoke": "invoke", "invoke-with-response-stream": "invoke", "converse": "converse",
                     "converse-stream": "converse"}
_V1_ROUTES = {("chat", "completions"): ("chat_completions", _CHAT), ("responses",): ("responses", _CHAT),
              ("messages",): ("messages", _MESSAGES), ("models",): ("models", _CHAT)}
_INFERENCE = frozenset(("chat_completions", "responses", "messages", "invoke", "converse", "models"))
SESSION_HEADER = "x-amzn-bedrock-agentcore-runtime-session-id"
MCP_SESSION_HEADER = "mcp-session-id"
CONTEXT_CHARS = 2000            # the newest user turn, sent beside a reply as context, is cut to this
CONTEXT_URLS = 10               # and to this many URLs, so a reply chunk keeps the rest of the URL budget
_ARN_HEAD = re.compile(r"arn:[^:/\s]*:[^:/\s]*:[^:/\s]*:[^:/\s]*:")      # partition, service, region and account
_MODEL_FIELDS = frozenset(("id", "object", "created", "owned_by"))


class _Route:
    """How a path is read: kind (chat_completions, responses, messages, invoke, converse, models, or http for every
    other path), client (the error format a block takes), target (the HTTP target named first in the path) and model
    (the model id in a Bedrock path)."""

    __slots__ = ("kind", "client", "target", "model")

    def __init__(self, kind, client, target=None, model=None):
        self.kind, self.client, self.target, self.model = kind, client, target, model


def _model_route(rest, target):
    if len(rest) >= 2 and rest[-1] in _MODEL_OPERATIONS:
        return _Route(_MODEL_OPERATIONS[rest[-1]], _BEDROCK, target, urllib.parse.unquote("/".join(rest[:-1])))
    return _Route("http", _BEDROCK, target)


def _route(path):
    """The route of a path as the interceptor sees it."""
    parts = path.strip("/").split("/") if isinstance(path, str) and path.strip("/") else []
    if not parts:
        return _Route("http", _JSON)
    head, rest = parts[0], parts[1:]
    if head == "v1":
        kind, client = _V1_ROUTES.get(tuple(rest), ("http", _CHAT))
        return _Route(kind, client)
    if head == "model":
        return _model_route(rest, None)
    if rest[:1] == ["model"]:
        route = _model_route(rest[1:], head)
        if route.kind != "http":
            return route
    if rest[:1] == ["v1"] and tuple(rest[1:]) in _V1_ROUTES:
        kind, client = _V1_ROUTES[tuple(rest[1:])]
        return _Route(kind, client, head)
    return _Route("http", _JSON, head)


def _model_name(value):
    """A model id as metadata: an ARN-style id loses its partition, service, region and account."""
    if not isinstance(value, str) or not value.strip():
        return None
    return _ARN_HEAD.sub("", value.strip())


# The ARN of an AgentCore Runtime agent: partition, service, region, account, then runtime/{id}.
_RUNTIME_ARN = re.compile(r"arn:([^:/\s]+):([^:/\s]+):([^:/\s]*):[^:/\s]*:runtime/([^/\s]+)")


def _runtime_agent(route, path):
    """agent_meta for an AgentCore Runtime target that the long-form path names (/{target}/runtimes/{runtime
    ARN}/invocations, the ARN decoded by the gateway or still escaped): the runtime's id, and its ARN with the account
    left out (an account id is never sent or logged); None for any other path."""
    if route.kind != "http" or route.target is None or not isinstance(path, str):
        return None
    parts = path.strip("/").split("/")
    if len(parts) < 4 or parts[1] != "runtimes" or parts[-1] != "invocations":
        return None
    m = _RUNTIME_ARN.fullmatch(urllib.parse.unquote("/".join(parts[2:-1])))
    if m is None:
        return None
    return {"agent_id": m.group(4), "agent_arn": "arn:%s:%s:%s::runtime/%s" % m.groups()}


def _target_of(model):
    """The target that prefixes a model id (target/model), or None (an ARN's head holds colons)."""
    if isinstance(model, str) and "/" in model:
        head = model.split("/", 1)[0]
        if head and ":" not in head:
            return head
    return None


class _Body:
    """A decoded body: value is the parsed JSON (or _NOT_JSON), text the decoded text (None when it is not text),
    stream the events of a streamed reply (or None), coding how the body came compressed (None, "gzip", "zlib" or
    "deflate"), shadowed the values a repeated member name hid (a parser that keeps the first value reads them), wide
    whether it is JSON written in UTF-16 or UTF-32."""

    __slots__ = ("value", "text", "stream", "coding", "shadowed", "wide")

    def __init__(self, value=_NOT_JSON, text=None, stream=None, coding=None, shadowed=(), wide=False):
        self.value, self.text, self.stream, self.coding, self.shadowed = value, text, stream, coding, list(shadowed)
        self.wide = wide


def _members(shadowed):
    """A JSON object hook that keeps the last value of a repeated member name, as most parsers do, and puts every
    value it replaces into shadowed, so that they are read too."""
    def build(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                shadowed.append(out[key])
            out[key] = value
        return out
    return build


def _loads(text, shadowed):
    """Strict JSON (no NaN or Infinity) with every value of a repeated member name kept: the last in the value, the
    others in shadowed. Raises ValueError or RecursionError as json.loads does."""
    return json.loads(text, parse_constant=_not_json, object_pairs_hook=_members(shadowed))


def _parse_kept(raw, shadowed):
    """_parse_json, with the values repeated member names hide put into shadowed."""
    try:
        if isinstance(raw, (bytes, bytearray, memoryview)):
            raw = bytes(raw).decode("utf-8")
        if not isinstance(raw, str):
            return _NOT_JSON
        return _loads(raw, shadowed)
    except (ValueError, RecursionError, UnicodeDecodeError):
        return _NOT_JSON


def _wide_json(data, shadowed):
    """(text, value) of JSON written in UTF-16 or UTF-32, told by its byte order mark or by the zero bytes of its first
    characters, as JSON parsers that read bytes tell it; None for anything else."""
    encoding = json.detect_encoding(bytes(data[:4]))
    if not encoding.startswith(("utf-16", "utf-32")):
        return None
    try:
        text = bytes(data).decode(encoding)
    except UnicodeDecodeError:
        return None
    text = text[1:] if text[:1] == "﻿" else text
    kept = []
    try:
        value = _loads(text, kept)
    except (ValueError, RecursionError):
        return None
    shadowed.extend(kept)
    return text, value


# A compressed body is decompressed whole before it is read, up to this many bytes: the gateway sends no event larger
# than its 6 MB Lambda limit, so no body it passes uncompressed is larger. A body that would decompress beyond it, or
# cannot be decompressed, is unscannable. gzip is told by its first two bytes, zlib by its two-byte header and deflate
# without a header by decompressing whole into text.
GZIP_MAX_BYTES = 6 * 1024 * 1024
_GZIP_MAGIC = b"\x1f\x8b"
_OVER = object()                    # what a body that would decompress beyond the cap gives


def _zlib_header(data):
    """True when the first two bytes are a zlib header (deflate, a window size zlib allows, a valid check)."""
    return len(data) >= 2 and data[0] & 0x0F == 8 and data[0] >> 4 <= 7 and (data[0] * 256 + data[1]) % 31 == 0


def _inflate(data, wbits, cap=None):
    """The bytes of a deflate body (zlib with its header for wbits 15, raw for -15), decompressed whole; _OVER when
    they would exceed cap bytes (GZIP_MAX_BYTES by default); None when the bytes are not one whole deflate stream."""
    cap = GZIP_MAX_BYTES if cap is None else cap
    try:
        unzip = zlib.decompressobj(wbits)
        out = unzip.decompress(bytes(data), cap + 1)            # never more than one byte past the cap
        if len(out) > cap or unzip.unconsumed_tail:
            return _OVER
        if not unzip.eof or unzip.unused_data:
            return None
    except zlib.error:
        return None
    return out


def _gunzip(data, cap=None):
    """The bytes of a gzip body, every member in order; None when it cannot be decompressed whole within cap bytes
    (GZIP_MAX_BYTES by default), when bytes follow its last member, or when what it holds is compressed again."""
    cap = GZIP_MAX_BYTES if cap is None else cap
    out, total, rest = [], 0, bytes(data)
    try:
        while rest:
            if rest[:2] != _GZIP_MAGIC:
                return None
            unzip = zlib.decompressobj(16 + zlib.MAX_WBITS)
            part = unzip.decompress(rest, cap + 1 - total)       # never more than one byte past the cap
            total += len(part)
            if total > cap or unzip.unconsumed_tail or not unzip.eof:
                return None
            out.append(part)
            rest = unzip.unused_data
    except zlib.error:
        return None
    data = b"".join(out)
    return None if data[:2] == _GZIP_MAGIC else data


_LINE_BREAKS = re.compile(r"\r\n|\r|\n")
_KEEP_ALIVE = re.compile(r"(?i)ping|keep-?alive|heartbeat")


def _sse_events(text):
    """(events, stray) of an SSE text, read as the event-stream format says: events as (name, data, lines) in order
    (name None for an unnamed event; data its data lines joined by line breaks, lines the places of those lines in the
    text; an event the text ends without a blank line counts too), stray the text an SSE client does not hand on but a
    plain HTTP client shows: lines that are not SSE fields, comments (but keep-alives), and event names and ids that
    are free text."""
    events, stray, name, data, lines = [], [], None, [], []
    for place, line in enumerate(_LINE_BREAKS.split(text[1:] if text[:1] == "\ufeff" else text)):
        if not line:
            if data:
                events.append((name, "\n".join(data), lines))
            name, data, lines = None, [], []
            continue
        if line[0] == ":":
            comment = line[1:].strip()
            if comment and not _KEEP_ALIVE.fullmatch(comment):
                stray.append(comment)
            continue
        key, colon, value = line.partition(":")
        if colon and value[:1] == " ":
            value = value[1:]
        if key == "data":
            data.append(value)
            lines.append(place)
        elif key in ("event", "id"):
            if key == "event":
                name = value or None
            if any(c.isspace() for c in value):         # free text, not a name or an id
                stray.append(value)
        elif key != "retry":
            stray.append(line)
    if data:
        events.append((name, "\n".join(data), lines))
    return events, stray


def _sse_with(text, lines, data):
    """An SSE text with the data of one event replaced (lines: the places of its data lines); every other line, and
    every line break, stays as it was."""
    parts = re.split("(%s)" % _LINE_BREAKS.pattern, text)           # line, break, line, break, ..., line
    parts[2 * lines[0]] = "data: " + data
    for place in lines[1:]:
        parts[2 * place:2 * place + 2] = [""] * len(parts[2 * place:2 * place + 2])
    return "".join(parts)


_HEADER_WIDTHS = {2: 1, 3: 2, 4: 4, 5: 8, 8: 8, 9: 16}


def _frame_headers(raw):
    """The headers of one AWS event-stream frame, or None when they cannot be read."""
    headers, i, size = {}, 0, len(raw)
    try:
        while i < size:
            n = raw[i]
            name = raw[i + 1:i + 1 + n].decode("utf-8")
            kind = raw[i + 1 + n]
            i += 2 + n
            if kind in (0, 1):
                value = kind == 0
            elif kind in (6, 7):
                width = int.from_bytes(raw[i:i + 2], "big")
                if i + 2 + width > size:
                    return None
                value = bytes(raw[i + 2:i + 2 + width])
                value = value.decode("utf-8") if kind == 7 else value
                i += 2 + width
            elif kind in _HEADER_WIDTHS:
                width = _HEADER_WIDTHS[kind]
                if i + width > size:
                    return None
                value = bytes(raw[i:i + width]) if kind == 9 else int.from_bytes(raw[i:i + width], "big", signed=True)
                i += width
            else:
                return None
            headers[name] = value
    except (IndexError, UnicodeDecodeError):
        return None
    return headers


def _event_frames(data):
    """(frames, complete) of an AWS event stream: each frame as (headers, payload bytes), in order. complete is False
    when the bytes end inside a frame, a checksum does not match or a header cannot be read; the frames before it
    are kept."""
    frames, pos, size = [], 0, len(data)
    while pos < size:
        if size - pos < 16:
            return frames, False
        total, length = struct.unpack_from(">II", data, pos)
        end = pos + total
        if total < 16 or length > total - 16 or end > size \
                or zlib.crc32(data[pos:pos + 8]) != struct.unpack_from(">I", data, pos + 8)[0] \
                or zlib.crc32(data[pos:end - 4]) != struct.unpack_from(">I", data, end - 4)[0]:
            return frames, False
        headers = _frame_headers(data[pos + 12:pos + 12 + length])
        if headers is None:
            return frames, False
        frames.append((headers, bytes(data[pos + 12 + length:end - 4])))
        pos = end
    return frames, True


class _Stream:
    """A streamed reply decoded: its events as (name, value) pairs, value the event's JSON (an SSE event's data, a
    frame's payload, a chunk's bytes) or its text when it is not JSON; stray the text an SSE client would not show
    but a plain one would; shadowed the values repeated member names hid in its events; lines where the data of each
    SSE event stands (_sse_events)."""

    __slots__ = ("kind", "events", "stray", "shadowed", "lines")

    def __init__(self, kind, events, stray=(), shadowed=(), lines=()):
        self.kind, self.events, self.stray, self.shadowed = kind, events, list(stray), list(shadowed)
        self.lines = list(lines)


_EXCEPTION = ":exception"           # the name of an event-stream frame that reports an error


def _sse_stream(text):
    events, stray = _sse_events(text)
    out, shadowed, places = [], [], []
    for name, data, lines in events:
        if data.strip() == "[DONE]":                    # the end of a stream, not an event
            continue
        value = _parse_kept(data, shadowed)
        out.append((name, data if value is _NOT_JSON else value))
        places.append(lines)
    return _Stream("sse", out, stray, shadowed, places)


def _payload_value(payload, labels, shadowed=None):
    """A frame's payload as JSON (the values repeated member names hide put into shadowed), or its text; None
    (labelled not_text) for bytes that are not UTF-8."""
    value = _parse_kept(payload, shadowed if shadowed is not None else [])
    if value is not _NOT_JSON:
        return value
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        labels.add("not_text")
        return None


def _event_stream(data, labels):
    """The events of an AWS event stream. A chunk (InvokeModelWithResponseStream) carries the model's event as base64
    bytes, any padding beside them; a ConverseStream frame carries its event's body under the event's name; exception
    and error frames carry a message. Frames that cannot be decoded label the stream event_stream."""
    frames, complete = _event_frames(data)
    if not complete:
        labels.add("event_stream")
    out, shadowed = [], []
    for headers, payload in frames:
        kind = headers.get(":message-type", "event")
        if kind == "error":
            out.append((_EXCEPTION, {"message": headers.get(":error-message"), "code": headers.get(":error-code")}))
            continue
        value = _payload_value(payload, labels, shadowed)
        if value is None:
            continue
        name = headers.get(":event-type")
        if name is not None and not isinstance(name, str):
            labels.add("event_stream")                  # the event type is a string header: the payload is still read
            name = None
        if kind == "exception":
            out.append((_EXCEPTION, value))
            continue
        if name == "chunk" and isinstance(value, dict) and "bytes" in value:
            try:
                inner = base64.b64decode(value["bytes"], validate=True)
            except (ValueError, TypeError):
                labels.add("event_stream")
                continue
            value = _payload_value(inner, labels, shadowed)
            if value is None:
                continue
        elif isinstance(name, str) and name in _CONVERSE_EVENTS:
            value = {name: value}
        out.append((name, value))
    return _Stream("event_stream", out, shadowed=shadowed)


# What a client makes of a compressed body depends on the reply's Content-Encoding header: with it the client unpacks the
# body, without it the client reads the bytes. The interceptor tells compression by the bytes, so a body made to read
# differently in the two ways would be scanned as one and read as the other. These are the codings clients undo.
_CLIENT_CODINGS = {"gzip": "gzip", "x-gzip": "gzip", "deflate": "deflate", "br": "br", "zstd": "zstd",
                   "compress": "compress", "x-compress": "compress"}
_CHARACTER = (rb"(?:[\t\x20-\x7e]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3})")
_TEXT_RUN = re.compile(rb"(?:%s|[\r\n]){24,}" % _CHARACTER)
_DATA_LINE = re.compile(rb"[\r\n]data:(%s+)" % _CHARACTER)


def _header_values(response, name):
    """Every text a reply's header of this name holds, however often it comes."""
    headers, out = response.get("headers"), []
    for key, value in headers.items() if isinstance(headers, dict) else ():
        if isinstance(key, str) and key.lower() == name:
            out += [text for text in (value if isinstance(value, list) else [value]) if isinstance(text, str)]
    return out


def _named_codings(response):
    """The codings a client will undo, in the order the Content-Encoding header of a reply names them."""
    words = re.split(r"[,\s]+", ",".join(_header_values(response, "content-encoding")).lower())
    return [_CLIENT_CODINGS[word] for word in words if word in _CLIENT_CODINGS]


# Clients decode a text by the character set its content type names. In these, ASCII is written as in UTF-8, so what was
# read here is what such a client reads; UTF-16 and UTF-32 are read here in JSON only.
_CHARSET = re.compile(r"(?i)charset\s*=\s*[\"']?([^\s;,\"']+)")
_ASCII_CHARSETS = frozenset(("utf-8", "utf8", "us-ascii", "ascii", "iso-8859-1", "iso8859-1", "latin-1", "latin1",
                             "windows-1252", "cp1252"))


def _other_charset(response, body):
    """True when the content type of a reply names a character set in which a client would read it differently."""
    kinds = _header_values(response, "content-type") + [k for k in (response.get("contentType"),) if isinstance(k, str)]
    named = [found.lower() for kind in kinds for found in _CHARSET.findall(kind)]
    return any(not (body.wide and name.startswith(("utf-16", "utf16", "utf-32", "utf32")))
               and name not in _ASCII_CHARSETS for name in named)


def _hides_text(packed, data):
    """True when a compressed body holds, in its own bytes, text that it does not hold once unpacked: 24 characters in
    a row, or the data of an event. Compression leaves none, but for data it stores as it is, whose text is then in
    both, with up to 8 bytes of the format around it that can look like text."""
    found = [run[8:-8] for run in _TEXT_RUN.findall(packed)] + [line[:-8] for line in _DATA_LINE.findall(packed)]
    return any(text not in data for text in found)


def _http_body(raw, content_type, labels, named=()):
    """A body as the event carries it (base64 text), decoded. A compressed body is decompressed first (gzip, zlib,
    or deflate without a header, each within GZIP_MAX_BYTES); JSON is read in UTF-8, UTF-16 or UTF-32, every value of a
    repeated member name kept; a streamed reply (an SSE text or an AWS event stream, by the reply's content type) is
    decoded into its events. labels receives why it cannot be read: not_base64, gzip or deflate (a compressed body
    that cannot be decompressed whole within GZIP_MAX_BYTES), content_encoding (named, the codings the reply's header
    names, are not how it was decompressed here), hidden_text (no coding is named and the compressed bytes hold other
    text), event_stream (frames that cannot be decoded), not_text (bytes that are not text), not_json (text that is not
    JSON: its text is still read, and scanned when PRISMA_AIRS_ON_UNSCANNABLE=allow), unreadable (JSON nested too
    deeply to parse)."""
    try:
        packed = data = base64.b64decode(raw, validate=True)
    except (ValueError, TypeError):
        labels.add("not_base64")
        return _Body()
    coding = None
    if data[:2] == _GZIP_MAGIC:
        data, coding = _gunzip(data), "gzip"
        if data is None:
            labels.add("gzip")
            return _Body()
    elif _zlib_header(data):
        found = _inflate(data, zlib.MAX_WBITS)
        if found is _OVER:
            labels.add("deflate")
            return _Body()
        if found is not None:
            data, coding = found, "zlib"
    kind = content_type.split(";", 1)[0].strip().lower() if isinstance(content_type, str) else ""
    body = _decoded(data, kind, labels, coding)
    if body is None:
        found = _inflate(data, -zlib.MAX_WBITS) if coding is None else None     # deflate written without a header?
        if found is _OVER:
            labels.add("deflate")
            return _Body()
        inner_labels = set()
        if found and found.strip():                     # it is one only when it holds text
            body = _decoded(found, kind, inner_labels, "deflate")
        if body is None:
            labels.add("not_text")
            body = _Body()
        else:
            labels |= inner_labels
            data, coding = found, "deflate"
    if named:
        if list(named) != ["deflate" if coding == "zlib" else coding]:
            labels.add("content_encoding")
    elif coding is not None and _hides_text(packed, data):
        labels.add("hidden_text")
    return body


def _decoded(data, kind, labels, coding):
    """A decompressed body read as text: JSON (UTF-8, or UTF-16 or UTF-32), an SSE text or an AWS event stream (by the
    reply's content type), other text (labelled not_json); None for bytes that are not text."""
    if not data.strip():
        return _Body(text="", coding=coding)
    shadowed = []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is not None:
        if text[:1] == "\ufeff":                       # a byte order mark is not part of the JSON
            text = text[1:]
        try:
            return _Body(_loads(text, shadowed), text, coding=coding, shadowed=shadowed)
        except RecursionError:
            labels.add("unreadable")
            return _Body()
        except ValueError:
            shadowed = []
    if kind != "application/vnd.amazon.eventstream" and (text is None or "\x00" in text):
        wide = _wide_json(data, shadowed)
        if wide is not None:
            return _Body(wide[1], wide[0], coding=coding, shadowed=shadowed, wide=True)
    if kind == "application/vnd.amazon.eventstream":
        return _Body(stream=_event_stream(data, labels), coding=coding)
    if text is None:
        return None
    if kind == "text/event-stream":
        return _Body(text=text, stream=_sse_stream(text), coding=coding)
    labels.add("not_json")
    return _Body(text=text, coding=coding)


def _model_list(value):
    """True for the gateway's model list: a list of model entries that hold nothing but ids and their labels."""
    if not isinstance(value, dict) or set(value) - {"object", "data"} or value.get("object", "list") != "list":
        return False
    data = value.get("data")
    return isinstance(data, list) and bool(data) and all(
        isinstance(m, dict) and m.get("object") == "model" and not set(m) - _MODEL_FIELDS for m in data)


# ---------------------------------------------------------------- read by default
#
# Nothing in a body goes unread because a reader did not know where to look. On an HTTP target's path the body decides
# how it is read: JSON-RPC first (MCP, A2A), then the reader of a model API when the body has that API's shape,
# whatever the path ends with, else every string and number; on the inference routes the path names the API, and a
# body without that API's shape is read for every string and number. A model reader reads the members it knows; every
# other member is read too, as our JSON text (in a request one prompt segment ahead of the messages, so the newest user
# turn stays last; in a reply reply text), except the control parameters of the API (model, stream, temperature, the
# token limits and the like) when they hold no free text: no model or client reads them. In a reply, the members that
# only report (ids, the model, stop reasons, usage) are left out the same way, and a member that only repeats what the
# client's request said (the request a Responses reply echoes) is not read again. Number arrays (embedding vectors)
# and credentials are never read. A body whose readers find nothing is still read for any free text it holds.

_TOKEN_CHARS = 256
_WHITE_CHAR = re.compile("[%s]" % re.escape(_WHITE))
# Members that hold credentials (for a tool's server, a push-notification endpoint, the target itself): never sent.
_CREDENTIAL_MEMBERS = frozenset(("headers", "authorization", "authorization_token", "token", "access_token",
                                 "refresh_token", "client_secret", "api_key", "apiKey", "password", "credentials",
                                 "authentication"))


def _token(text):
    """True for a string that holds no free text: at most 256 characters, no white space, no URL (an id, a version, a
    name, a switch)."""
    return len(text) <= _TOKEN_CHARS and "://" not in text and not _WHITE_CHAR.search(text)


def _no_free_text(value):
    """True when a value holds no free text: numbers, true, false, null and tokens, in lists and in objects whose member
    names are tokens too."""
    stack = [value]
    while stack:
        node = stack.pop()
        if node is None or isinstance(node, (bool, int, float)):
            continue
        if isinstance(node, str):
            if not _token(node):
                return False
        elif isinstance(node, dict):
            for key, item in node.items():
                if not isinstance(key, str) or not _token(key):
                    return False
                stack.append(item)
        elif isinstance(node, list):
            stack.extend(node)
        else:
            return False
    return True


def _number_array(value):
    """True for a number array: two or more numbers and nothing else, at least one written with a fraction or an
    exponent (an embedding vector). It is never sent as text; whole numbers alone (ids, digits) are read."""
    return isinstance(value, list) and len(value) > 1 and any(isinstance(x, float) for x in value) and all(
        isinstance(x, (int, float)) and not isinstance(x, bool) for x in value)


# A query or fragment member whose name looks like a credential (a key, a token, a secret, a signature, a password).
_URL_SECRET = re.compile(r"(?i)key|token|secret|sig|passw|pwd|credential|auth")


def _safe_url(url):
    """A URL without the credentials it can carry: its user information, and the query and fragment members named like
    keys, tokens, secrets or signatures. A URL category is a matter of the host and the path."""
    url = _URL_CREDENTIALS.sub(r"\1", url)
    head, hashed, fragment = url.partition("#")
    base, asked, query = head.partition("?")

    def kept(part):
        return "&".join(p for p in re.split(r"[&;]", part) if p and not _URL_SECRET.search(p.split("=", 1)[0]))
    query, fragment = kept(query) if asked else "", kept(fragment) if hashed else ""
    return base + ("?" + query if query else "") + ("#" + fragment if fragment else "")


def _url_safe(text):
    """A text whose URLs carry no credentials (_safe_url)."""
    return _URL_TEXT.sub(lambda m: _safe_url(m.group(0)), text) if "://" in text else text


def _readable(value):
    """A value as it is read: members that hold credentials, and number arrays, left out; URLs without their
    credentials. A value too deep to copy is left as it is (reading it then labels it unreadable)."""
    def copy_of(node, depth):
        if depth > MAX_DEPTH:
            return node
        if isinstance(node, str):
            return _url_safe(node)
        if isinstance(node, dict):
            out = {}
            for key, item in node.items():
                if key not in _CREDENTIAL_MEMBERS and not _number_array(item):
                    out[key] = copy_of(item, depth + 1)
            return out
        if isinstance(node, list):
            out = []
            for item in node:
                if not _number_array(item):
                    out.append(copy_of(item, depth + 1))
            return out
        return node
    try:
        return copy_of(value, 0)
    except RecursionError:
        return value


def _controls(name, control):
    """True for a control parameter's name: listed for the API, or a version or beta switch (a name ending in _version,
    _beta or Version)."""
    return name in control or (isinstance(name, str) and name.endswith(("_version", "_beta", "Version")))


def _rest(body, reads, control):
    """The members of a body its reader does not read, but the control parameters that hold no free text."""
    return {k: v for k, v in body.items() if k not in reads and not (_controls(k, control) and _no_free_text(v))}


# The members each request reader reads, and the control parameters of each API.
_TOOL_MEMBERS = frozenset(("tools", "functions", "toolConfig"))                 # read as tool definitions
_TOOL_CONFIG_READS = frozenset(("tools",))                                     # toolConfig: its tools, as definitions
_TOOL_CONFIG_CONTROL = frozenset(("toolChoice",))                              # and its tool choice, a switch
_REQUEST_READS = {"messages": frozenset(("messages", "system")),
                  "chat-history": frozenset(("preamble", "documents", "chat_history", "tool_results", "message")),
                  "embed-texts": frozenset(("texts", "inputs", "images")),
                  "input-text": frozenset(("inputText", "inputImage")),
                  "prompt": frozenset(("prompt", "images", "image", "init_image", "mask")),
                  "converse": frozenset(("system", "promptVariables", "messages")),
                  "responses": frozenset(("instructions", "prompt", "input"))}
_SAMPLING = frozenset(("model", "stream", "stream_options", "temperature", "top_p", "top_k", "n", "seed", "stop",
                       "max_tokens", "user", "metadata", "service_tier"))
_REQUEST_CONTROL = {
    "messages": _SAMPLING | {"max_completion_tokens", "presence_penalty", "frequency_penalty", "logit_bias",
                             "logprobs", "top_logprobs", "store", "parallel_tool_calls", "tool_choice",
                             "function_call", "safety_identifier", "prompt_cache_key", "prompt_cache_retention",
                             "reasoning_effort", "verbosity", "modalities", "audio", "stop_sequences", "thinking",
                             "container", "context_management", "inferenceConfig"},
    "chat-history": _SAMPLING | {"p", "k", "stop_sequences", "frequency_penalty", "presence_penalty", "return_prompt",
                                 "raw_prompting", "search_queries_only", "prompt_truncation", "force_single_step",
                                 "citation_quality", "safety_mode"},
    "embed-texts": frozenset(("model", "input_type", "truncate", "embedding_types", "output_dimension",
                              "max_tokens")),
    "input-text": frozenset(("textGenerationConfig", "dimensions", "normalize", "embeddingTypes",
                             "embeddingConfig")),
    "prompt": _SAMPLING | {"max_gen_len", "max_tokens_to_sample", "stop_sequences", "repetition_penalty",
                           "presence_penalty", "frequency_penalty"},
    "converse": frozenset(("inferenceConfig", "guardrailConfig", "additionalModelResponseFieldPaths",
                           "requestMetadata", "performanceConfig", "serviceTier")),
    "responses": _SAMPLING | {"max_output_tokens", "max_tool_calls", "top_logprobs", "parallel_tool_calls",
                              "tool_choice", "store", "truncation", "safety_identifier", "prompt_cache_key",
                              "prompt_cache_retention", "background", "include", "previous_response_id",
                              "conversation", "reasoning"}}
_TASK_TEXT = ("text", "negativeText", "maskPrompt")


def _task_strings(node, out, depth=0):
    """The free text of an image or video task that its reader leaves out (it reads text, negativeText and
    maskPrompt; image members are unreadable)."""
    if depth > MAX_DEPTH:
        return
    items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
    for key, item in items:
        if isinstance(node, dict) and (key in _IMAGE_MEMBERS or (key in _TASK_TEXT and isinstance(item, str))):
            continue
        if isinstance(item, str):
            if not _token(item):
                out.append(item)
        else:
            _task_strings(item, out, depth + 1)


def _request_rest(reader, body):
    """What a model request holds beyond what its readers read and its control parameters that hold no free text, as
    one walk (our JSON text, credentials and number arrays left out), or None."""
    names = [n for n, test, _walk in _REQUEST_DIALECTS if test(body)] if reader == "invoke" else [reader]
    reads, control, texts = set(_TOOL_MEMBERS), set(), []
    for name in names:
        if name == "task":                              # its reader walks every member
            reads.update(body)
            _task_strings(body, texts)
            continue
        reads |= _REQUEST_READS[name]
        control |= _REQUEST_CONTROL[name]
        if name == "prompt":
            reads.update(k for k, v in body.items() if isinstance(k, str) and k.endswith("prompt")
                         and isinstance(v, str))
    left = _rest(body, reads, control)
    config = body.get("toolConfig")
    if isinstance(config, dict):                        # what a tool configuration holds beside its tools
        extra = _rest(config, _TOOL_CONFIG_READS, _TOOL_CONFIG_CONTROL)
        if extra:
            left["toolConfig"] = extra
    rest = _readable(left)
    w = _Walk(request=True)
    if rest:
        w.json(rest)
    for text in texts:
        w.string(text)
    return w if w.pieces or w.labels else None


# The members each reply reader reads, and those of each reply that report rather than say (ids, the model, the stop
# or finish reason, usage, metrics).
_REPLY_READS = {"choices": frozenset(("choices",)), "content": frozenset(("content",)),
                "output-message": frozenset(("output",)), "converse": frozenset(("output",)),
                "results": frozenset(("results",)), "generation": frozenset(("generation",)),
                "outputs": frozenset(("outputs",)), "generations": frozenset(("generations",)),
                "text": frozenset(("text", "tool_calls")), "completions": frozenset(("completions",)),
                "completion": frozenset(("completion",)), "responses": frozenset(("output",))}
_REPORTS = frozenset(("id", "object", "type", "role", "created", "created_at", "completed_at", "model", "status",
                      "usage", "metrics", "service_tier", "system_fingerprint", "stop_reason", "stop_sequence",
                      "stop_details", "stopReason", "finish_reason", "obfuscation"))
# The request parameters a Responses reply repeats: not read again when they say only what the request said.
_ECHOED = frozenset(("instructions", "tools", "tool_choice", "text", "prompt", "reasoning", "metadata", "include",
                     "truncation", "temperature", "top_p", "top_logprobs", "max_output_tokens", "max_tool_calls",
                     "parallel_tool_calls", "previous_response_id", "prompt_cache_key", "prompt_cache_retention",
                     "safety_identifier", "user", "store", "background", "conversation", "frequency_penalty",
                     "presence_penalty"))
_CONVERSE_REPORTS = _REPORTS | {"additionalModelResponseFields", "trace", "performanceConfig", "serviceTier"}
_REPLY_CONTROL = {"choices": _REPORTS | {"prompt_filter_results"},
                  "content": _REPORTS | {"container", "context_management"},
                  "output-message": _CONVERSE_REPORTS, "converse": _CONVERSE_REPORTS,
                  "results": _REPORTS | {"inputTextTokenCount"},
                  "generation": _REPORTS | {"prompt_token_count", "generation_token_count"},
                  "outputs": _REPORTS, "generations": _REPORTS, "completions": _REPORTS,
                  "text": _REPORTS | {"generation_id", "response_id", "meta", "is_finished"},
                  "completion": _REPORTS | {"stop", "log_id"},
                  "responses": _REPORTS | _ECHOED | {"error", "incomplete_details", "billing", "tool_usage",
                                                     "moderation"}}
_CHOICE_READS = frozenset(("message", "delta", "text"))
_CHOICE_CONTROL = frozenset(("index", "finish_reason", "stop_reason", "native_finish_reason", "matched_stop",
                             "obfuscation", "content_filter_results"))
# What repeats a reply's text token by token (with each token's probability): never read again.
_REPEATS_TEXT = frozenset(("logprobs",))


class _Said:
    """Every string and member name of the client's request, to tell what a reply only repeats; collected the first
    time it is asked."""

    __slots__ = ("value", "found")

    def __init__(self, value):
        self.value, self.found = value, None

    def __contains__(self, text):
        if self.found is None:
            self.found, stack = set(), [self.value]
            while stack:
                node = stack.pop()
                if isinstance(node, str):
                    self.found.add(node)
                elif isinstance(node, dict):
                    for key, item in node.items():
                        if isinstance(key, str):
                            self.found.add(key)
                        stack.append(item)
                elif isinstance(node, list):
                    stack.extend(node)
        return text in self.found


def _repeats(value, said):
    """True when every free-text string and member name of a value is one the client's request held."""
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if not _token(node) and node not in said:
                return False
        elif isinstance(node, dict):
            for key, item in node.items():
                if isinstance(key, str) and not _token(key) and key not in said:
                    return False
                stack.append(item)
        elif isinstance(node, list):
            stack.extend(node)
    return True


def _reply_rest(dialect, body, said=None):
    """What a model reply holds beyond what its reader read (and, in a Chat Completions reply, what each choice holds
    beyond its message), but the members that report and hold no free text, the token-by-token copy of the text, and
    the members that only repeat the client's request (said: its strings): the values to read as reply text."""
    reads = _REPLY_READS.get(dialect)
    if reads is None or not isinstance(body, dict):
        return []
    control, rest = _REPLY_CONTROL[dialect], {}
    for key, value in body.items():
        if key in reads or (_controls(key, control) and _no_free_text(value)):
            continue
        if dialect == "responses" and key in _ECHOED and said is not None and _repeats(value, said):
            continue
        rest[key] = value
    found = [rest] if rest else []
    for ch in body["choices"] if dialect == "choices" and isinstance(body.get("choices"), list) else []:
        if isinstance(ch, dict):
            extra = {k: v for k, v in ch.items() if k not in _CHOICE_READS and k not in _REPEATS_TEXT
                     and not (k in _CHOICE_CONTROL and _no_free_text(v))}
            if extra:
                found.append(extra)
    return found


def _read_rest(walk, values):
    """Values a reader did not read, as our JSON text, into a reply walk (credentials and number arrays left out)."""
    w = _Walk()
    for value in values:
        w.json(_readable(value))
    walk.pieces += w.pieces
    walk.labels |= w.labels


# Members that are never read (signatures, ciphertext only the provider reads) or never sent (credentials).
_NEVER_READ = frozenset(("signature", "redactedContent", "encrypted_content", "encrypted_index")) | _CREDENTIAL_MEMBERS


# ---------------------------------------------------------------- read by default, inside what a reader walks
#
# The readers read the members they know of each message, content block, Responses item, prompt template and
# annotation. Every other member of those is read too, as our JSON text of what is left (a request's in one prompt
# segment ahead of the messages, a reply's as reply text): a target that reads more than an API defines (a custom
# passthrough target, a framework that hands a whole message to its model) is never handed text the scan did not see.
# Left out: the members that name, place or switch an object (ids, types, roles, statuses, cache switches, media types,
# positions) when they hold no free text, the token-by-token copies of a reply's text, and the members never read.
# This pass walks the structure beside the readers, which stay those of the SDK hooks.

_NESTED_IDS = frozenset(("id", "type", "role", "status", "index", "object", "tool_call_id", "call_id", "tool_use_id",
                         "toolUseId", "approval_request_id", "item_id", "file_id", "container_id", "cache_control",
                         "cachePoint", "format", "media_type", "mime_type", "mimeType", "mediaType", "detail",
                         "start_index", "end_index", "is_error", "approve", "prefix", "partial", "citations", "audio",
                         "version", "qualifiers", "created", "model", "usage", "stop_reason", "stop_sequence",
                         "finish_reason", "logprob", "annotations", "obfuscation", "output_index", "content_index",
                         "sequence_number", "summary_index", "caller", "phase", "expires_at", "p"))
# Left out only when they hold no free text too: what places a Converse stream event's block, a Responses stream event
# and a citation in a document or search result, the age and fetch time of a provider-run tool's result, and the label
# of an MCP server the provider calls (a name the readers take for the call, not text they read).
_BLOCK_IDS = _NESTED_IDS | {"contentBlockIndex"}
_EVENT_IDS = _NESTED_IDS | {"annotation_index"}
_POSITION_IDS = _NESTED_IDS | {"documentIndex", "searchResultIndex", "start", "end"}
_RESULT_IDS = _NESTED_IDS | {"page_age", "retrieved_at"}
_ITEM_IDS = _NESTED_IDS | {"server_label"}
# A role is not among what the readers read: they take it to place a message, so it is read only when it holds free
# text, like the ids.
_MESSAGE_READS = frozenset(("content", "name"))
_ASSISTANT_READS = _MESSAGE_READS | {"reasoning_content", "reasoning", "refusal", "tool_calls", "function_call"}
_REPLY_MESSAGE_READS = frozenset(("content", "reasoning_content", "reasoning", "refusal", "tool_calls",
                                  "function_call", "annotations", "audio"))
_CALL_READS = frozenset(("function",))
_FUNCTION_READS = frozenset(("name", "arguments"))
# What the readers read of each typed block (the Messages API, and the content parts of Chat Completions).
_TYPED_READS = {"text": frozenset(("text", "citations")), "thinking": frozenset(("thinking",)),
                "tool_use": frozenset(("name", "input")), "server_tool_use": frozenset(("name", "input")),
                "mcp_tool_use": frozenset(("name", "input", "server_name")), "tool_result": frozenset(("content",)),
                "mcp_tool_result": frozenset(("content",)), "document": frozenset(("title", "context", "source")),
                "search_result": frozenset(("source", "title", "content")), "refusal": frozenset(("refusal",)),
                "image": frozenset(("source",)), "image_url": frozenset(("image_url",)),
                "input_audio": frozenset(("input_audio",)), "audio": frozenset(("source", "audio")),
                "video": frozenset(("source", "video")), "file": frozenset(("file", "source")),
                "container_upload": frozenset()}
_DOCUMENT_SOURCE = frozenset(("data", "content", "url"))
# What the readers read of each Converse block member, and of the Responses API's items and parts.
_CONVERSE_READS = {"toolUse": frozenset(("name", "input")), "toolResult": frozenset(("content",)),
                   "document": frozenset(("name", "context", "source")),
                   "searchResult": frozenset(("source", "title", "content")),
                   "citationsContent": frozenset(("content", "citations")),
                   "reasoningContent": frozenset(("reasoningText",)), "guardContent": frozenset(("text",)),
                   "toolAddition": frozenset(("tool",)), "toolRemoval": frozenset(("tool",)),
                   "image": frozenset(("source",)), "video": frozenset(("source",)), "audio": frozenset(("source",))}
_CONVERSE_SOURCE = frozenset(("text", "content", "bytes", "s3Location"))
_CITATION_READS = frozenset(("title", "source", "sourceContent", "location"))
_RESPONSES_READS = {"message": frozenset(("content",)), "function_call_output": frozenset(("output",)),
                    "custom_tool_call_output": frozenset(("output",)), "reasoning": frozenset(("summary", "content")),
                    "function_call": frozenset(("name", "arguments")), "custom_tool_call": frozenset(("name", "input")),
                    "web_search_call": frozenset(("action", "results")),
                    "mcp_call": frozenset(("name", "arguments", "output", "error")),
                    "mcp_approval_request": frozenset(("name", "arguments")),
                    "mcp_list_tools": frozenset(("tools",)), "mcp_approval_response":
                    frozenset(("reason",)), "item_reference": frozenset(), "image_generation_call":
                    frozenset(("result",))}
_PART_READS = {"input_text": frozenset(("text", "annotations")), "output_text": frozenset(("text", "annotations")),
               "summary_text": frozenset(("text",)), "reasoning_text": frozenset(("text",)),
               "text": frozenset(("text", "annotations")), "refusal": frozenset(("refusal",)),
               "input_image": frozenset(("image_url",)), "input_file": frozenset(("file_data", "file_url")),
               "input_audio": frozenset(("input_audio",))}
# What the readers read of each type of Responses annotation, in the order they read it (an annotation of another type
# is unrecognized, and all of it is read beside).
_ANNOTATION_READS = {"url_citation": ("title", "url"), "file_citation": ("filename",),
                     "container_file_citation": ("filename",), "file_path": ("filename",)}


def _annotation_reads(a):
    kind = a.get("type") if isinstance(a, dict) else None
    return _ANNOTATION_READS.get(kind, ()) if isinstance(kind, str) else ()


def _left(obj, reads, out, ids=_NESTED_IDS):
    """The members of obj its reader did not read, into out as one object: but the members that name, place or
    switch it (ids) when they hold no free text, the members never read, token copies, and empty values."""
    if not isinstance(obj, dict):
        return
    rest = {k: v for k, v in obj.items() if k not in reads and k not in _NEVER_READ and k not in _TOKEN_COPIES
            and _present(v) and not (k in ids and _no_free_text(v))}
    if rest:
        out.append(rest)


def _unread(value, out):
    """A value no assembler reads, into out to be read: an object as _left leaves it, anything else as it is."""
    if isinstance(value, dict):
        _left(value, (), out)
    elif _present(value):
        out.append(value)


def _stream_list(value, labels, out):
    """The items of a stream member that must be a list. Any other value that holds anything is unrecognized (into
    labels) and still read (into out); null, false, 0 and empty values hold nothing."""
    if isinstance(value, list):
        return value
    if value:
        labels.add("unrecognized")
        _unread(value, out)
    return []


def _stream_text(value, labels, out):
    """A stream member that must be a string: the string, or None. Any other value but null is unrecognized (into
    labels) and still read (into out)."""
    if isinstance(value, str):
        return value
    if value is not None:
        labels.add("unrecognized")
        _unread(value, out)
    return None


def _nested_block(b, out, depth=0):
    """What the readers leave in one content block (typed or Converse), and in the blocks it holds."""
    if depth > MAX_DEPTH or not isinstance(b, dict):
        return
    kind = b.get("type")
    if isinstance(kind, str):
        if kind == "redacted_thinking" or kind == "compaction":
            return                                      # ciphertext only the provider reads
        if kind.endswith("_tool_result") and kind != "mcp_tool_result" and kind != "tool_result":
            return _nested_server_result(b, out)
        reads = _TYPED_READS.get(kind)
        if reads is None:                               # a type this version does not read: all of it
            reads = frozenset()
        _left(b, reads, out)
        content = b.get("content")
        if kind in ("tool_result", "mcp_tool_result", "search_result") and isinstance(content, list):
            for inner in content:
                _nested_block(inner, out, depth + 1)
        if kind == "document" and isinstance(b.get("source"), dict):
            source = b["source"]
            _left(source, _DOCUMENT_SOURCE, out)
            if isinstance(source.get("content"), list):
                for inner in source["content"]:
                    _nested_block(inner, out, depth + 1)
        for c in b.get("citations") if kind == "text" and isinstance(b.get("citations"), list) else []:
            _left(c, ("cited_text", "url", "title", "source", "document_title"), out, _NESTED_IDS |
                  {"document_index", "start_char_index", "end_char_index", "start_page_number", "end_page_number",
                   "start_block_index", "end_block_index", "search_result_index"})
        return None
    _left(b, _CONTENT_BLOCK | {"text"}, out)            # a Converse block: members it does not know (labelled)
    for name, reads in _CONVERSE_READS.items():
        inner = b.get(name)
        if not isinstance(inner, dict):
            continue
        _left(inner, reads, out)
        if name in ("document", "image", "video", "audio") and isinstance(inner.get("source"), dict):
            _left(inner["source"], _CONVERSE_SOURCE, out)
        if name == "reasoningContent" and isinstance(inner.get("reasoningText"), dict):
            _left(inner["reasoningText"], ("text",), out)
        if name == "guardContent" and isinstance(inner.get("text"), dict):
            _left(inner["text"], ("text",), out)
        if name in ("toolAddition", "toolRemoval") and isinstance(inner.get("tool"), dict):
            _left(inner["tool"], ("name", "serverName"), out)
        if name == "citationsContent":
            for c in inner.get("citations") if isinstance(inner.get("citations"), list) else []:
                _left(c, _CITATION_READS, out)
                location = c.get("location") if isinstance(c, dict) else None
                if isinstance(location, dict):          # a web page beside its URL and domain; a position
                    _left(location.get("web"), ("url", "domain"), out)
                    for kind in _POSITIONS:
                        _left(location.get(kind), (), out, _POSITION_IDS)
        for item in inner.get("content") if name in ("toolResult", "searchResult") and isinstance(
                inner.get("content"), list) else []:
            if isinstance(item, dict) and ("document" in item or "searchResult" in item):
                _nested_block(item, out, depth + 1)
            elif isinstance(item, dict):
                _left(item, _TOOL_RESULT_BLOCK, out)


def _string_member(obj, name):
    """(name,) when obj holds a string under name, else ()."""
    return (name,) if isinstance(obj, dict) and isinstance(obj.get(name), str) else ()


def _nested_server_result(b, out):
    """What the readers leave in the result of a tool the provider ran: the members of each web search result but its
    title and URL, of a fetched page but its URL, title and text (every string of other results is read)."""
    _left(b, ("content",), out)
    content = b.get("content")
    # A page's age or fetch time that is a string is the reader's (read when it is free text); any other value is read
    # here when it holds free text.
    if b.get("type") == "web_search_tool_result":
        for result in content if isinstance(content, list) else []:
            _left(result, ("url", "title") + _string_member(result, "page_age"), out, _RESULT_IDS)
    elif b.get("type") == "web_fetch_tool_result" and isinstance(content, dict):
        _left(content, ("url", "content") + _string_member(content, "retrieved_at"), out, _RESULT_IDS)
        document = content.get("content")
        _left(document, ("source", "title"), out)
        if isinstance(document, dict):
            _left(document.get("source"), _DOCUMENT_SOURCE, out)


def _nested_messages(messages, out, reply=False):
    """What the readers leave in each message: its members, its content blocks, the tool calls it wrote."""
    for m in messages if isinstance(messages, list) else []:
        if not isinstance(m, dict):
            continue
        model = reply or m.get("role") == "assistant"
        _left(m, _REPLY_MESSAGE_READS if reply else _ASSISTANT_READS if model else _MESSAGE_READS, out)
        content = m.get("content")
        for b in content if isinstance(content, list) else []:
            _nested_block(b, out)
        if model:
            for tc in m.get("tool_calls") if isinstance(m.get("tool_calls"), list) else []:
                _left(tc, _CALL_READS, out)
                if isinstance(tc, dict):
                    _left(tc.get("function"), _FUNCTION_READS, out)
            _left(m.get("function_call"), _FUNCTION_READS, out)
        if reply:
            for a in m.get("annotations") if isinstance(m.get("annotations"), list) else []:
                _left(a, ("url_citation",), out)
                if isinstance(a, dict):
                    _left(a.get("url_citation"), ("url", "title"), out)
            _left(m.get("audio"), _AUDIO_COPIES, out)   # an audio reply beside its transcript and its sound


def _nested_part(part, out):
    """What the readers leave in a content part of the Responses API (and its annotations)."""
    if not isinstance(part, dict):
        return
    kind = part.get("type")
    _left(part, _PART_READS.get(kind, frozenset()) if isinstance(kind, str) else frozenset(), out)
    for a in part.get("annotations") if isinstance(part.get("annotations"), list) else []:
        _left(a, _annotation_reads(a), out)


def _nested_items(items, out):
    """What the readers leave in each Responses item: its members (all of an item of a type this version does not
    read, which is labelled too), its content parts and annotations."""
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        kind = item.get("type")
        if kind is None and "role" in item:
            kind = "message"
        if kind == "compaction":
            continue
        reads = _RESPONSES_READS.get(kind, frozenset()) if isinstance(kind, str) else frozenset()
        if kind == "mcp_call" and item.get("output") is not None:
            reads = reads - {"error"}                   # the reader reads an MCP call's error only in place of output
        _left(item, reads, out, _ITEM_IDS)
        for key in ("content", "summary", "output"):
            parts = item.get(key)
            for part in parts if isinstance(parts, list) else []:
                _nested_part(part, out)


def _nested_request(reader, body):
    """What a model request's readers leave inside its messages, blocks, items and prompt template: a list of
    objects, each to be read as our JSON text."""
    out = []
    if not isinstance(body, dict):
        return out
    if reader == "responses":
        if isinstance(body.get("instructions"), list):
            _nested_items(body["instructions"], out)
        prompt = body.get("prompt")
        if isinstance(prompt, dict):
            _left(prompt, ("variables",), out)
            variables = prompt.get("variables")
            for value in variables.values() if isinstance(variables, dict) else []:
                _nested_part(value, out)
        _nested_items(body.get("input"), out)
        return out
    if isinstance(body.get("system"), list):
        for b in body["system"]:
            _nested_block(b, out)
    if reader == "converse" or isinstance(body.get("messages"), list):
        _nested_messages(body.get("messages"), out)
    for turn in body.get("chat_history") if isinstance(body.get("chat_history"), list) else []:
        model = isinstance(turn, dict) and turn.get("role") == "CHATBOT"
        _left(turn, ("message", "tool_results", "tool_calls") if model else ("message", "tool_results"), out)
    for item in body.get("inputs") if isinstance(body.get("inputs"), list) else []:
        _left(item, ("content",), out)
        for b in item.get("content") if isinstance(item, dict) and isinstance(item.get("content"), list) else []:
            _nested_block(b, out)
    return out


_ITEM_TEXT = {"results": "outputText", "outputs": "text", "generations": "text"}


def _nested_reply(dialect, body):
    """What a model reply's reader leaves inside its messages, blocks, items and choices: a list of objects, each to be
    read as our JSON text (reply text)."""
    out = []
    if not isinstance(body, dict):
        return out
    if dialect == "responses":
        _nested_items(body.get("output"), out)
    elif dialect == "choices":
        for ch in body.get("choices") if isinstance(body.get("choices"), list) else []:
            if isinstance(ch, dict) and isinstance(ch.get("message"), dict):
                _nested_messages([ch["message"]], out, reply=True)
            if isinstance(ch, dict):                    # a delta in a reply that is not streamed: no reader reads it
                _unread(ch.get("delta"), out)
    elif dialect == "content":
        for b in body.get("content") if isinstance(body.get("content"), list) else []:
            _nested_block(b, out)
    elif dialect in ("converse", "output-message"):
        output = body.get("output")
        if isinstance(output, dict):
            _left(output, ("message",), out)
            message = output.get("message")
            if isinstance(message, dict):
                _left(message, ("content",), out)
                for b in message.get("content") if isinstance(message.get("content"), list) else []:
                    _nested_block(b, out)
    elif dialect in _ITEM_TEXT:
        for item in body.get(dialect) if isinstance(body.get(dialect), list) else []:
            _left(item, (_ITEM_TEXT[dialect],), out, _NESTED_IDS | _REPORTS | {"tokenCount", "completionReason"})
    elif dialect == "completions":
        for item in body.get("completions") if isinstance(body.get("completions"), list) else []:
            _left(item, ("data",), out, _NESTED_IDS | {"finishReason"})
            if isinstance(item, dict):
                _left(item.get("data"), ("text", "tokens"), out)
    elif dialect == "text":
        for tc in body.get("tool_calls") if isinstance(body.get("tool_calls"), list) else []:
            _left(tc, ("name", "parameters"), out)
    return out


def _free_strings(value, labels):
    """The free text of a value: every string and member name that is not a token, in document order (URLs without
    their credentials), leaving out the members that are never read and redacted thinking; labels receives unreadable
    for a value nested more than MAX_DEPTH levels deep."""
    out, stack = [], [iter((value,))]
    while stack:
        node = next(stack[-1], _DONE)
        if node is _DONE:
            stack.pop()
            continue
        if len(stack) > MAX_DEPTH:
            labels.add("unreadable")
            break
        if isinstance(node, str):
            if not _token(node):
                out.append(_url_safe(node))
        elif isinstance(node, dict):
            if node.get("type") == "redacted_thinking":
                continue
            names = [_url_safe(k) for k in node if isinstance(k, str) and k not in _NEVER_READ and not _token(k)]
            out.extend(names)
            stack.append(v for k, v in node.items() if k not in _NEVER_READ)
        elif isinstance(node, list):
            stack.append(iter(node))
    return out


def _inference_route(route):
    """True for the gateway's own inference routes (/v1/... and /model/..., no target), whose path names the API."""
    return route.target is None and route.kind in ("chat_completions", "messages", "invoke", "converse", "responses")


def _responses_body(value):
    """A Responses request: input (a text, or a list of items), instructions or a prompt template, and no messages."""
    if isinstance(value.get("messages"), list):
        return False
    inp = value.get("input")
    return isinstance(inp, str) or (isinstance(inp, list) and all(isinstance(i, dict) for i in inp)) \
        or isinstance(value.get("instructions"), (str, list)) or isinstance(value.get("prompt"), dict)


def _converse_body(value):
    return isinstance(value.get("messages"), list) or isinstance(value.get("system"), list) \
        or isinstance(value.get("promptVariables"), dict)


def _model_body(value, messages_only=False):
    """A request one of the model reader's dialects reads; messages_only: a messages body (Chat Completions, Messages,
    Converse-shaped), the only one that counts on a path whose API is not named (the others belong to model ids)."""
    if messages_only:
        return isinstance(value.get("messages"), list)
    return any(test(value) for _name, test, _walk in _REQUEST_DIALECTS)


def _request_reader(route, value):
    """How a request is read: "a2a", "responses", "converse" or "invoke" (the model reader), or None (every string and
    number). The inference routes name their API; on any other path the body decides, the path's operation choosing
    only between readers whose shape the body has."""
    inference = _inference_route(route)
    if not inference and _rpc_kind(value) == "a2a":
        return "a2a"
    if not isinstance(value, dict):
        return None
    if inference:
        if route.kind == "responses":
            return "responses" if _responses_body(value) else None
        if route.kind == "converse":
            return "converse" if _converse_body(value) else None
        return "invoke" if _model_body(value) else None
    if route.kind == "converse" and _converse_body(value):
        return "converse"
    if _responses_body(value):
        return "responses"
    if _model_body(value, messages_only=route.kind != "invoke"):
        return "invoke"
    return None


def _read_request(route, body):
    """The reader of a request body (an A2A request by the A2A reader, a model request by its API's reader, plus what
    that reader does not read); None when nothing of it could be decoded."""
    value = body.value
    if value is _NOT_JSON:
        return _raw_walk(body.text, True, True) if body.text else None
    reader = _request_reader(route, value)
    if reader == "a2a":
        walk = _a2a_request(value)
    elif reader == "responses":
        walk = _responses_request(value)
    elif reader == "converse":
        walk = _converse_request(value, history=True)
    elif reader == "invoke":
        walk = _invoke_request(value, body.text, history=True)
        if walk.dialect == "raw":                       # its dialects read nothing: the rest and any free text below
            walk = _RequestWalk("raw", [], walk.labels)
    else:
        walk = _generic_request(value)
    first = []
    if reader in ("converse", "invoke"):
        walk.tools = [(None, t) for t in _tools_of(value, walk.labels)]
    if reader in ("responses", "converse", "invoke"):
        extra = _request_rest(reader, value)
        if extra is not None:
            first.append(extra)
        nested = _nested_request(reader, value)         # what the readers leave inside messages, blocks and items
        if nested:
            inside = _Walk(request=True)
            for left in nested:
                inside.json(_readable(left))
            first.append(inside)
        if not walk.segments and not walk.tools and not walk.labels and extra is None and not nested:
            loose = _Walk(request=True)                 # the readers found nothing: any free text it holds
            for text in _free_strings(value, loose.labels):
                loose.string(text)
            first.append(loose)
    if body.shadowed:                                   # what a parser keeping the first of a repeated name reads
        hidden = _Walk(request=True)
        _leaves(body.shadowed, hidden)
        first.append(hidden)
    for w in reversed(first):
        walk.labels |= w.labels
        if w.pieces:
            text = "\n".join(p.text for p in w.pieces)
            walk.segments.insert(0, _Segment(text, False, [_Piece(text)]))
    return walk


def _rpc_messages(body):
    """The JSON-RPC messages of a reply: the body (a batch stays one message), or each event of an SSE stream; None
    when the body is not JSON."""
    if body.stream is not None:
        return [value for _name, value in body.stream.events]
    return None if body.value is _NOT_JSON else [body.value]


_VECTOR_MEMBERS = ("embedding", "embeddings", "embeddingsByType")


def _vectors(value):
    """True for what an embedding member holds: numbers, and strings without white space or a URL (base64 vectors),
    in lists and objects."""
    stack = [value]
    while stack:
        node = stack.pop()
        if node is None or isinstance(node, (bool, int, float)):
            continue
        if isinstance(node, str):
            if "://" in node or _WHITE_CHAR.search(node):
                return False
        elif isinstance(node, dict):
            for key, item in node.items():
                if not isinstance(key, str) or not _token(key):
                    return False
                stack.append(item)
        elif isinstance(node, list):
            stack.extend(node)
        else:
            return False
    return True


def _embedding_list(value):
    """A list of embeddings ({"object": "list", "data": [{"object": "embedding", "embedding": ...}]})."""
    data = value.get("data")
    return isinstance(data, list) and bool(data) and all(isinstance(d, dict) and d.get("object") == "embedding"
                                                         for d in data)


def _media_reply(value):
    """A reply of embeddings, rerank scores or generated images: True when the model reader should see it."""
    images = value.get("images")
    return any(k in value for k in _VECTOR_MEMBERS) or _embedding_list(value) or (isinstance(images, list) and images) \
        or (isinstance(value.get("results"), list) and _all_hold(value["results"], "relevance_score",
                                                                 "relevanceScore"))


# What an embedding, rerank or image reply may hold beside its vectors, scores or images (ids, the model, usage, the
# order of results), and what each entry of a list of embeddings or of rerank results may hold.
_MEDIA_REPORTS = frozenset(("id", "object", "model", "usage", "index", "created", "response_type", "meta", "error",
                            "inputTextTokenCount", "seeds", "finish_reasons"))
_EMBEDDING_ENTRY = frozenset(("object", "index", "embedding"))
_RERANK_ENTRY = frozenset(("index", "relevance_score", "relevanceScore"))


def _reports_only(members):
    """True when every member is one an embedding, rerank or image reply reports with, holding no free text."""
    return all(k in _MEDIA_REPORTS for k in members) and _no_free_text(members)


def _media_only(value):
    """"embedding" or "rerank" for a reply that holds nothing but vectors or scores, and ids, the model and usage; an
    image walk for one that holds nothing but generated images and those; None for any other reply."""
    vectors = [k for k in _VECTOR_MEMBERS if k in value]
    if vectors:
        rest = {k: v for k, v in value.items() if k not in vectors}
        return "embedding" if all(_vectors(value[k]) for k in vectors) and _reports_only(rest) else None
    if _embedding_list(value):
        entries = all(set(d) <= _EMBEDDING_ENTRY and _vectors(d.get("embedding"))
                      and _no_free_text({k: v for k, v in d.items() if k != "embedding"}) for d in value["data"])
        return "embedding" if entries and _reports_only({k: v for k, v in value.items() if k != "data"}) else None
    results = value.get("results")
    if isinstance(results, list) and _all_hold(results, "relevance_score", "relevanceScore"):
        entries = all(set(r) <= _RERANK_ENTRY and _no_free_text(r) for r in results)
        return "rerank" if entries and _reports_only({k: v for k, v in value.items() if k != "results"}) else None
    images = value.get("images")
    if isinstance(images, list) and images and all(isinstance(i, str) for i in images) \
            and _reports_only({k: v for k, v in value.items() if k != "images"}):
        return _ReplyWalk("image", [], {"image"}, [], value)
    return None


def _without_media(value):
    """(reply, images, copied): a reply without its embedding vectors (top-level members, or the embedding of each
    entry of a list of embeddings) and its generated images; images says whether there were any; copied whether the
    reply had to be copied to leave them out (a masked copy could then not be written back). A reply that holds none
    is the reply itself."""
    vectors = [k for k in _VECTOR_MEMBERS if k in value and _vectors(value[k])]
    images = isinstance(value.get("images"), list) and bool(value["images"])
    entries = _embedding_list(value)
    if not vectors and not images and not entries:
        return value, False, False
    out = {k: v for k, v in value.items() if k not in vectors and not (images and k == "images")}
    if entries:
        out["data"] = [{k: v for k, v in d.items() if not (k == "embedding" and _vectors(v))} for d in out["data"]]
    return out, images, True


def _invoke_reply_body(value, strict=False):
    """True when one of the model reader's reply dialects holds; strict, on a path that names no model API: only a
    Chat Completions reply (choices of objects), a Messages reply (with its type) or a Converse-shaped one."""
    choices = value.get("choices")
    if isinstance(choices, list):
        return not strict or all(isinstance(c, dict) for c in choices)
    if isinstance(value.get("content"), list):
        return not strict or value.get("type") == "message"
    output = value.get("output")
    if isinstance(output, dict) and isinstance(output.get("message"), dict) \
            and isinstance(output["message"].get("content"), list):
        return True
    if strict:
        return False
    results = value.get("results")
    return (isinstance(results, list) and _all_hold(results, "outputText")) or isinstance(value.get("generation"), str) \
        or isinstance(value.get("outputs"), list) or isinstance(value.get("generations"), list) \
        or isinstance(value.get("text"), str) or isinstance(value.get("tool_calls"), list) \
        or isinstance(value.get("completions"), list) or isinstance(value.get("completion"), str)


def _responses_reply_body(value):
    output = value.get("output")
    return isinstance(output, list) and (value.get("object") == "response" or (bool(output) and all(
        isinstance(i, dict) and isinstance(i.get("type"), str) for i in output)))


def _converse_reply_body(value):
    output = value.get("output")
    return isinstance(output, dict) and isinstance(output.get("message"), dict)


def _reply_reader(route, value):
    """How a reply is read: "responses", "converse" or "invoke" (the model reader, embedding, rerank and image replies
    included), or None (every string and number). The inference routes name their API; on any other path the reply
    decides."""
    if not isinstance(value, dict):
        return None
    media = _media_reply(value)
    if _inference_route(route):
        if route.kind == "responses":
            return "responses" if isinstance(value.get("output"), list) else None
        if route.kind == "converse":
            return "converse" if _converse_reply_body(value) else "invoke" if media else None
        return "invoke" if media or _invoke_reply_body(value) else None
    if _responses_reply_body(value):
        return "responses"
    if route.kind == "converse" and _converse_reply_body(value):
        return "converse"
    return "invoke" if media or _invoke_reply_body(value, strict=route.kind != "invoke") else None


def _model_reply(route, value, said):
    """A complete reply read by its reader, plus what that reader does not read: a walk, or "embedding" or "rerank"
    for a reply that holds nothing else."""
    reader = _reply_reader(route, value)
    if reader is None:
        return _generic_reply(value)
    if reader == "responses":
        walk = _responses_reply(value)
        _read_rest(walk, _reply_rest("responses", value, said) + _nested_reply("responses", value))
        return walk
    if reader == "converse":
        walk = _converse_reply(value)
        _read_rest(walk, _reply_rest("converse", value, said) + _nested_reply("converse", value))
        return walk
    only = _media_only(value)
    if only is not None:
        return only
    reply, images, copied = _without_media(value)
    walk = _invoke_reply(reply, "") if _invoke_reply_body(reply) else None
    if walk is None or isinstance(walk, str) or walk.dialect == "raw":     # no reply dialect, or scores beside text
        walk = _generic_reply(reply)
    else:
        _read_rest(walk, _reply_rest(walk.dialect, reply, said) + _nested_reply(walk.dialect, reply))
    if images:
        walk.labels.add("image")
    if copied:                                          # strings of a copy: a masked copy could not go back
        walk.pieces = [_Piece(p.text, role=p.role) for p in walk.pieces]
    return walk


def _read_reply(route, body, rpc=None, asked=None):
    """The reader of a reply body (an A2A reply by the A2A reader, a model reply by its API's reader plus what that
    reader does not read): a walk, "embedding" or "rerank", or None when nothing could be decoded. asked: the client's
    request, decoded, to tell what a reply only repeats."""
    if rpc == "a2a" and _rpc_messages(body):
        walk = _a2a_reply(_rpc_messages(body))
        if body.stream is not None and body.stream.stray:       # what an SSE client would not show, a plain one would
            w = _Walk()
            w.string("\n".join(body.stream.stray))
            walk.pieces += w.pieces
            walk.labels |= w.labels
        return walk
    said = _Said(asked.value) if asked is not None and asked.value is not _NOT_JSON else None
    if body.stream is not None:
        return _stream_reply(route, body.stream, said)
    value = body.value
    if value is _NOT_JSON:
        return _raw_reply(body.text) if body.text else None
    if route.kind == "http" and _agent_card(value):          # read by the calling agent's model: also a prompt
        walk = _generic_reply(value)
        walk.dialect = "a2a"
        return walk
    walk = _model_reply(route, value, said)
    if isinstance(walk, str):
        return walk
    if walk.dialect != "json" and not walk.pieces and not walk.calls and not walk.tools and not walk.labels:
        w = _Walk()                                     # the readers found nothing: any free text it holds
        for text in _free_strings(value, w.labels):
            w.string(text)
        walk.pieces += w.pieces
        walk.labels |= w.labels
    if body.shadowed:                                   # what a parser keeping the first of a repeated name reads
        w = _Walk()
        _leaves(body.shadowed, w)
        walk.pieces += [_Piece(p.text) for p in w.pieces]      # never written back: they are not in the body
        walk.labels |= w.labels
    return walk


def _context(route, asked):
    """The newest user turn of the client's request (its last segment the model did not write), as context for the
    reply: its first 2,000 characters, cut before its 11th URL."""
    walk = _read_request(route, asked)
    segments = [s for s in walk.segments if not s.assistant] if walk is not None else []
    if not segments:
        return ""
    context = segments[-1].text[:CONTEXT_CHARS]
    starts = [m.start() for m in _URL.finditer(context)]
    return context[:starts[CONTEXT_URLS]] if len(starts) > CONTEXT_URLS else context


def _output_text(plan, output):
    """The result of a tool the provider ran: a string as the model reads it, anything else as our JSON text."""
    if isinstance(output, str):
        text, cut = read_for_airs(output)
        if cut:
            plan.labels.add("binary" if text is not None else "unreadable")
        return text if text is not None and not _blank(text) else None
    return plan.jt(output)


def _call_items(plan, tool_call, server, limit, max_urls):
    """A tool call the model wrote as tools/call tool_event input; a call the provider ran also carries its result as
    the output. Input and output go in one scan when they fit together, otherwise each in its own chunks."""
    srv, tool = _tool_names(tool_call.name, tool_call.server or server)
    inp = plan.jt(_call_arguments(tool_call))
    out = _output_text(plan, tool_call.output) if tool_call.output is not None else None
    if inp is not None and out and len(inp) + len(out) <= limit and _url_count(inp) + _url_count(out) <= max_urls:
        plan.items.append(_tool_event(srv, tool, inp=inp, out=out))
        return
    for part in chunks(inp, limit, max_urls) if inp else []:
        plan.items.append(_tool_event(srv, tool, inp=part))
    for part in chunks(out, limit, max_urls) if out else []:
        plan.items.append(_tool_event(srv, tool, out=part))


def _http_tools(plan, tools, server, limit, max_urls):
    """Tool definitions ((server, tool) pairs) as tools/list tool_events: a provider-run server's tools under its name,
    the others by the target in their name (target___tool) or under the route's server. Credentials never go."""
    groups = {}
    for named, tool in tools:
        groups.setdefault(named, []).append(_tool_definition(tool))
    for named, listed in groups.items():
        _tools_list(plan, listed, named or server, limit, max_urls, _tool_name)


# The verdict cache (REQUEST point of inference and HTTP routes). A scan this container already sent and Prisma AIRS
# allowed cleanly is not sent again when exactly the same scan comes again. A scan is keyed as it is sent (the content
# of that scan: one chunk of a request's text, one batch of tool definitions), never by message, so the cache never
# changes what is scanned together: a history is scanned as it comes, and text allowed in pieces is scanned again when
# it comes joined. What it saves: a request sent again, the chunks of a long history that did not change, tool
# definitions sent with every turn. Keys hold everything that changes a verdict (the key, the endpoint, the profile
# name and id, the scan kind, the content) and nothing that does not; blocks, errors, degraded and masked verdicts are
# never kept. Per container: another container scans again, so nothing reaches the model without a scan by the
# container that passes it.
CACHE_ENTRIES = 4096            # keys kept per container, the least recently used out first
CACHE_SECONDS = 600             # a profile edited in Strata Cloud Manager takes effect within this time


def _now():
    return time.monotonic()


class _VerdictCache:
    """Keys of text that came back as a clean allow: thread safe, least recently used out first, each entry valid
    for ttl seconds."""

    def __init__(self, max_entries=None, ttl=None):
        self._entries = OrderedDict()
        self._lock = threading.Lock()
        self._max = CACHE_ENTRIES if max_entries is None else max_entries
        self._ttl = CACHE_SECONDS if ttl is None else ttl

    def __len__(self):
        with self._lock:
            return len(self._entries)

    def clear(self):
        with self._lock:
            self._entries.clear()

    def has(self, key):
        now = _now()
        with self._lock:
            stored = self._entries.get(key)
            if stored is None:
                return False
            if now - stored > self._ttl:
                del self._entries[key]
                return False
            self._entries.move_to_end(key)
            return True

    def store(self, keys):
        now = _now()
        with self._lock:
            for key in keys:
                self._entries[key] = now
                self._entries.move_to_end(key)
            while len(self._entries) > self._max:
                self._entries.popitem(last=False)


_VERDICTS = _VerdictCache()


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


class _Cached:
    """The verdict cache as one REQUEST point sees it: hit() says whether an item was allowed before (and notes the
    key of one that was not); with no key to hand, nothing is cached."""

    def __init__(self, call):
        cfg, key = call.cfg, call.api_key()[0]
        self.settings = (key, cfg.url, cfg.profile_name, cfg.profile_id) if key else None
        self.missed, self.hits = [], 0

    def hit(self, kind, text):
        if self.settings is None:
            return False
        key = _cache_key(*self.settings, kind, text)
        if _VERDICTS.has(key):
            self.hits += 1
            return True
        self.missed.append(key)
        return False


def _web_tools(body):
    """The tools a request asks the model provider to run that bring outside content into the model: web_search and
    web_fetch, by tool type (the Responses and Messages APIs and model bodies that carry them), a Converse system tool
    for web grounding, Chat Completions web_search_options, and MCP servers the provider calls (the Responses API's
    mcp tool type, the Messages API's mcp_servers and its mcp_ tool types)."""
    found = set()
    if not isinstance(body, dict):
        return found
    for tool in _tools_of(body):
        kind = tool.get("type") if isinstance(tool, dict) else None
        if isinstance(kind, str) and kind.startswith(("web_search", "web_fetch")):
            found.add("web_fetch" if kind.startswith("web_fetch") else "web_search")
        elif isinstance(kind, str) and (kind == "mcp" or kind.startswith("mcp_")):
            found.add("mcp")
        system = tool.get("systemTool") if isinstance(tool, dict) else None
        if isinstance(system, dict) and isinstance(system.get("name"), str) and system["name"].endswith("_grounding"):
            found.add("web_search")
    if body.get("web_search_options") is not None:
        found.add("web_search")
    if _present(body.get("mcp_servers")):
        found.add("mcp")
    return found


_URL_TEXT = re.compile(r"[Hh][Tt][Tt][Pp][Ss]?://[^\s\"'<>`\\]+")
# What a URL can carry that is a credential (user and password, a key in the query) is left out of the list, and so
# are the members that hold credentials: a URL category is a matter of the host and the path.
_URL_CREDENTIALS = re.compile(r"^([A-Za-z]+://)[^/?#@]*@")


def _url_items(plan, value, texts, limit, max_urls):
    """Every URL in the strings of a request that no item of the plan already carries, as prompt items: a provider-run
    fetch tool may fetch any URL a request holds, wherever it stands."""
    texts = list(texts) + [found for item in plan.items for found in
                           (item.get("prompt"), (item.get("tool_event") or {}).get("output")) if found]
    urls = []
    for text in _ordered_strings(value, _CREDENTIAL_MEMBERS, plan.labels):
        for m in _URL_TEXT.finditer(text):
            url = _URL_CREDENTIALS.sub(r"\1", m.group(0).rstrip(".,;:!?)]}")).split("?", 1)[0].split("#", 1)[0]
            if url not in urls and not any(url in t for t in texts):
                urls.append(url)
    for part in chunks("\n".join(urls), limit, max_urls) if urls else []:
        plan.items.append({"prompt": part})


def _item_texts(items):
    """The texts scan items carry (prompt, response, tool_event input and output)."""
    out = []
    for item in items:
        event = item.get("tool_event") if isinstance(item.get("tool_event"), dict) else {}
        out += [t for t in (item.get("prompt"), item.get("response"), event.get("input"), event.get("output"))
                if isinstance(t, str)]
    return out


def _beside(plan, values):
    """(values, items) for _unread_items when a part of a message can be written again: a tool list that loses its
    blocked tools, or tool arguments or a tool's result that are masked. That part went whole in scans of its own, and
    what they carry says nothing about a second copy of the same text, which stays in the message as it is. So the
    message comes without that part, and the items without those scans."""
    if plan.listing is not None:
        place, scans = plan.listing.message, plan.listing.scans
        part, kept = "result", lambda k: k != ("content" if plan.listing.inside else "tools")
    elif isinstance(plan.mask, tuple):
        place, scans = 0, (0,)                          # the one scan of the arguments or the result
        part, kept = ("params", lambda k: k != "arguments") if plan.mask[0] == "arguments" else \
            ("result", lambda k: k in _PROTOCOL)        # what the planner leaves out of a result
    else:
        return values, plan.items
    message = values[place]
    left = {k: v for k, v in message[part].items() if kept(k)} if isinstance(message[part], dict) else None
    return (values[:place] + [dict(message, **{part: left})] + values[place + 1:],
            [item for i, item in enumerate(plan.items) if i not in scans])


def _unread_items(plan, values, limit, max_urls):
    """On an HTTP target, the free text of a JSON-RPC body (or of the messages of a reply) that no item of the plan
    carries, as prompt items: the interceptor cannot check that a target speaks the protocol a body names, so nothing
    in it goes unread. Tokens (ids, versions, names, cursors, method names) and credentials are left out, and binary
    content the plan already labels. What stands beside a part that can be written again is read for itself, whatever
    that part repeats of it (_beside)."""
    values, items = _beside(plan, values)
    texts, unread = _item_texts(items), _Walk()
    for value in values:
        for text in _free_strings(_push_safe(value), unread.labels):
            quoted = json.dumps(text, ensure_ascii=False)[1:-1]
            if any(text in t or quoted in t for t in texts):
                continue
            if plan.labels and read_for_airs(text)[1]:
                continue
            unread.string(text)
            texts.append(text)
    plan.labels |= unread.labels
    joined = "\n".join(p.text for p in unread.pieces)
    for part in chunks(joined, limit, max_urls) if joined else []:
        plan.items.append({"prompt": part})
    if plan.action == "pass" and plan.items:            # it passed on its method, but carries text
        plan.action, plan.reason = "scan", ""
    return plan


_NO_TEXT = "pass: nothing in the body holds text to read (ids, numbers, switches and signatures only)"


def _gateway_model_list(call, value):
    """True for the gateway's own model list: a model list (_model_list) that answers a request without a body or
    /v1/models, sent by the gateway itself (no header but its content type; a target's answer carries the target's
    headers), whose entries name models by ids that hold no free text."""
    if not _model_list(value) or not (call.request is None or call.route.kind == "models"):
        return False
    headers = call.response.get("headers") if isinstance(call.response, dict) else None
    if isinstance(headers, dict) and {str(k).lower() for k in headers} - {"content-type"}:
        return False
    return all(isinstance(m.get("id"), str) and _token(m["id"]) for m in value["data"])


def _http_plan(call, limit, max_urls):
    """What one interception point of an http route sends Prisma AIRS: pass, block (with a category), or the scan
    items. A request: everything the model or agent will read, as prompt, and the tool definitions. A reply: the text
    the model or agent wrote as response (beside the newest user turn), what the model read inside the provider as
    prompt, each tool call as a tool_event. A body that is not empty passes only when nothing in it holds text."""
    plan = _Plan()
    route = call.route
    if call.point == REQUEST:
        raw = call.request_body
        if raw is None:
            return plan.passes("pass: a request without a body")
        if not isinstance(raw, str):
            return plan.blocks("malformed", "malformed: the request body is not base64 text")
        body = call.asked(_http_body(raw, None, plan.labels))
        call.found_model(body.value, _NOT_JSON)
        if body.text == "" and not plan.labels:
            return plan.passes("pass: an empty request body")
        rpc = call.jsonrpc()
        if rpc == "mcp":                                # the MCP planner, with the target as the server
            call.session_id = call.session_id or call.mcp_session
            mcp = _plan("request", body.value, None, call.server, limit, max_urls)
            extra = _unnamed_params(body.value) if mcp.action == "pass" else None
            if extra is not None:                       # what a target that is not an MCP server could read
                mcp = _Plan()
                mcp.field("prompt", _strip(extra, mcp.labels), limit, max_urls)
            mcp.labels |= plan.labels
            return mcp if mcp.action == "block" else _unread_items(mcp, [body.value] + body.shadowed, limit,
                                                                   max_urls)
        if rpc == "a2a":
            call.session_id = call.session_id or _a2a_context(body.value)
        # Provider-run tools on every route shape: the inference routes, and a model API's body on any path.
        model = route.kind in _INFERENCE or _request_reader(route, body.value) in ("responses", "converse", "invoke")
        web = _web_tools(body.value) if model else set()
        if web and call.cfg.provider_web_tools == "block":
            return plan.blocks("provider_web_tools", "provider_web_tools: the request declares a provider-run %s tool "
                               "(PRISMA_AIRS_PROVIDER_WEB_TOOLS=block)" % " and ".join(sorted(web)))
        walk = _read_request(route, body)
        if walk is not None:
            plan.labels |= walk.labels
            cache = _Cached(call)
            text = "\n".join(s.text for s in walk.segments)
            parts = chunks(text, limit, max_urls) if text else []
            # The cache keys each scan as it is sent: a history is scanned as it comes, never in pieces allowed alone.
            fresh = [part for part in parts if not cache.hit("prompt", part)]
            for part in fresh:
                plan.items.append({"prompt": part})
            if call.cfg.apply_masked_data and parts == [text] and fresh == parts:   # the text in one scan: maskable
                plan.mask = _HttpMask(0, [p for seg in walk.segments for p in seg.pieces], "prompt")
            listed = len(plan.items)
            _http_tools(plan, walk.tools, call.server, limit, max_urls)
            plan.items[listed:] = [i for i in plan.items[listed:]
                                   if not cache.hit("tools/list", json.dumps(i, sort_keys=True, ensure_ascii=False))]
            if "web_fetch" in web:                      # the provider may fetch any URL the request holds
                _url_items(plan, body.value, [s.text for s in walk.segments], limit, max_urls)
            plan.cache_keys = cache.missed
            if cache.hits and not plan.items and not plan.labels:
                return plan.passes("pass: every item was allowed before by this container (verdict cache)")
        if rpc == "a2a":
            _unread_items(plan, [body.value] + body.shadowed, limit, max_urls)
        if not plan.items and not plan.labels:
            return plan.passes(_NO_TEXT)
        return plan
    raw = call.response.get("body")
    if raw is None or raw == "":
        return plan.passes("pass: a response without a body")
    if not isinstance(raw, str):
        return plan.blocks("malformed", "malformed: the response body is not base64 text")
    body = _http_body(raw, call.content_type, plan.labels, _named_codings(call.response))
    if _other_charset(call.response, body):
        plan.labels.add("charset")
    call.reply(body)
    asked = call.asked()
    call.found_model(asked.value, body.value)
    if body.text == "" and not plan.labels:
        return plan.passes("pass: an empty response body")
    if _gateway_model_list(call, body.value):
        return plan.passes("pass: a model list")
    rpc = call.jsonrpc()
    if rpc is None and route.kind == "http":
        shown = _json_rpc(asked.value, body)
        rpc = call.jsonrpc(shown) if shown else None
    hidden = body.shadowed + (body.stream.shadowed if body.stream is not None else [])
    if rpc == "mcp":
        call.session_id = call.session_id or call.mcp_session
        mcp = _mcp_reply(call, asked.value if isinstance(asked.value, (dict, list)) else {}, body, plan.labels,
                         limit, max_urls)
        if mcp is not None:
            return mcp if mcp.action == "block" else _unread_items(mcp, _rpc_messages(body) + hidden, limit,
                                                                   max_urls)
    walk = _read_reply(route, body, rpc, asked)
    if isinstance(walk, str):                           # "embedding" or "rerank": vectors or scores, no text
        return plan.passes("pass: %s reply holds no text" % ("an embedding" if walk == "embedding" else "a rerank"))
    if walk is None:
        return plan
    if body.stream is not None and isinstance(walk.body, dict):
        call.found_model(asked.value, walk.body)        # the model a stream names
    if walk.dialect == "a2a":
        found = [_a2a_context(m) for m in _rpc_messages(body)] + [_a2a_context(asked.value)]
        call.session_id = call.session_id or next((c for c in found if c), None)
    plan.labels |= walk.labels
    # What answers an MCP or A2A client is usually read by the calling agent's model, whatever form it comes in.
    for_a_model = rpc is not None or walk.dialect == "a2a"
    masking = call.cfg.apply_masked_data
    # With masking on, the reply goes without the request beside it: the event carries the client's original request,
    # not the masked one the target got.
    context = "" if masking else _context(route, asked)
    reply = "\n".join(p.text for p in walk.pieces if p.role == _REPLY)
    parts = chunks(reply, limit, max_urls - _url_count(context)) if reply else []
    for part in parts:
        plan.items.append({"prompt": context, "response": part} if context else {"response": part})
    if masking and parts == [reply] and body.stream is None and not for_a_model:
        plan.mask = _HttpMask(0, [p for p in walk.pieces if p.role == _REPLY], "response")
    if for_a_model:                                     # as a prompt too, where injections are looked for
        read = "\n".join(p.text for p in walk.pieces)
    else:
        read = "\n".join(p.text for p in walk.pieces if p.role == _READ)
    for part in chunks(read, limit, max_urls) if read else []:
        plan.items.append({"prompt": part})
    for tool_call in walk.calls:
        _call_items(plan, tool_call, call.server, limit, max_urls)
    _http_tools(plan, walk.tools, call.server, limit, max_urls)
    if rpc == "a2a":
        _unread_items(plan, (_rpc_messages(body) or []) + hidden, limit, max_urls)
    if not plan.items and not plan.labels:
        return plan.passes(_NO_TEXT)
    return plan


# The members of the parameters (and answers) of the MCP methods that pass unscanned. On an HTTP target the interceptor
# cannot check that the target is an MCP server, so anything else they carry is read.
_PASS_PARAMS = {"initialize": frozenset(("protocolVersion", "capabilities", "clientInfo")), "ping": frozenset(),
                "server/discover": frozenset(), "logging/setLevel": frozenset(("level",)),
                "completion/complete": frozenset(("ref", "argument", "context")),
                "resources/subscribe": frozenset(("uri",)), "resources/unsubscribe": frozenset(("uri",)),
                "tools/list": frozenset(("cursor",)), "prompts/list": frozenset(("cursor",)),
                "resources/list": frozenset(("cursor",)), "resources/templates/list": frozenset(("cursor",)),
                "resources/read": frozenset(("uri",))}
_NOTIFICATION_PARAMS = frozenset(("requestId", "reason", "progressToken", "progress", "total", "message"))
_PASS_RESULTS = {"initialize": frozenset(("protocolVersion", "capabilities", "serverInfo")),
                 "server/discover": frozenset(("protocolVersion", "protocolVersions", "supportedVersions",
                                               "capabilities", "serverInfo"))}


def _unnamed_params(message):
    """What an MCP request that passes carries beyond what its method defines, or None."""
    method, params = message.get("method"), message.get("params")
    if params is None or not isinstance(method, str):
        return None
    if not isinstance(params, dict):
        return params
    known = _NOTIFICATION_PARAMS if method.startswith("notifications/") else _PASS_PARAMS.get(method, frozenset())
    extra = {k: v for k, v in params.items() if k not in known and k not in _PROTOCOL}
    return extra or None


def _answer_rest(asked, message):
    """What an answer to an MCP method that passes carries beyond what the method defines (the instructions of an
    initialize answer included), and its error: the parts to read."""
    method = asked.get("method") if isinstance(asked, dict) else None
    result, error = _answer_parts(message)
    out = []
    if isinstance(result, dict):
        known = _PASS_RESULTS.get(method, frozenset())
        rest = {k: v for k, v in result.items() if k not in known}
        if not _empty(rest):
            out.append(rest)
    elif not _empty(result):
        out.append(result)
    if error is not None:
        out.append(error)
    return out


def _agent_card(value):
    """True for an A2A agent card: its name, its skills, and what an agent card declares beside them."""
    return isinstance(value, dict) and isinstance(value.get("name"), str) and isinstance(value.get("skills"), list) \
        and any(k in value for k in ("protocolVersion", "capabilities", "defaultInputModes"))


def _json_rpc(asked, body):
    """The protocol of a reply that holds a JSON-RPC 2.0 message, alone or in a batch, though its request did not show
    one; None for any other reply. The request may hold a member of its own beside a known method. A request without a
    body opened or resumed a stream, which only MCP has: the answer to an earlier call can come on it. A method that is
    known for neither protocol is told by its answer, so that the credentials an A2A answer can hold are never sent."""
    sent = [one for m in _rpc_messages(body) or [] for one in (m if isinstance(m, list) else [m])]
    if not any(_rpc_parts(m) and m.get("jsonrpc") == "2.0" for m in sent):
        return None
    known = [kind for kind in map(_rpc_kind, _rpc_parts(asked)) if kind]
    if known or asked is _NOT_JSON:
        return known[0] if known else "mcp"
    return "a2a" if any(isinstance(m, dict) and _a2a_unwrap(m.get("result"))[0] in _A2A_EVENTS.values()
                        for m in sent) else "mcp"


def _mcp_reply(call, asked, body, labels, limit, max_urls):
    """The MCP planner over each JSON-RPC message of a reply (one answer, or the messages of an SSE stream), with the
    target as the server. An event of a stream that is no message is read as a prompt, every string and number of it.
    A batch is refused, as on the gateway's MCP route. A masked copy can only go into a reply that is one JSON answer,
    a tool list without its blocked tools into any reply that holds one list. None when the reply holds no JSON-RPC
    message (it is read like any body)."""
    messages = _rpc_messages(body) or []
    if any(isinstance(m, list) and any(_rpc_parts(one) for one in m) for m in messages):
        return _Plan().blocks("batch", "batch: the response is a JSON-RPC batch")
    if not any(_rpc_parts(m) for m in messages):
        return None
    plan, reasons, listings = _Plan(), [], []
    plan.labels |= labels
    for place, message in enumerate(messages):
        parts = _rpc_parts(message)
        if not parts:
            odd = _Walk()
            _read_event(odd, message)
            plan.labels |= odd.labels
            text = "\n".join(p.text for p in odd.pieces)
            for part in chunks(text, limit, max_urls) if text else []:
                plan.items.append({"prompt": part})
        for part in parts:
            server = "method" in part                   # a request or notification the server sends
            one = _plan("response", {} if server else asked, part, call.server, limit, max_urls,
                        call.cfg.apply_masked_data)
            if one.action == "pass" and not server:
                rest = _answer_rest(asked, part)
                if rest:                                # an answer the client reads, to a method that passes
                    one = _Plan()
                    for value in rest:
                        one.field("prompt", _strip(value, one.labels), limit, max_urls)
            if one.action == "block":
                one.labels |= plan.labels
                return one
            if one.action == "pass":
                reasons.append(one.reason)
                continue
            if one.listing is not None:
                listings.append(one.listing.moved(len(plan.items), place))
            plan.items += one.items
            plan.labels |= one.labels
            if len(messages) == 1 and body.stream is None:
                plan.mask = one.mask
    if len(listings) == 1:                              # of two, which one the client takes is not known here
        plan.listing = listings[0]
    if body.stream is not None and body.stream.stray:           # what an SSE client would not show, a plain one would
        text, cut = read_for_airs("\n".join(body.stream.stray))
        if cut:
            plan.labels.add("binary" if text is not None else "unreadable")
        for part in chunks(text, limit, max_urls) if text and not _blank(text) else []:
            plan.items.append({"prompt": part})
    if not plan.items and not plan.labels:
        return plan.passes(reasons[-1] if reasons else "pass: a stream with no message")
    return plan


def _http_block_body(client, message):
    """A block in the client's own error format."""
    if client == _CHAT:
        return {"error": {"message": message, "type": "permission_error", "code": "403"}}
    if client == _MESSAGES:
        return {"type": "error", "error": {"type": "permission_error", "message": message}}
    if client == _BEDROCK:
        return {"message": message, "__type": "AccessDeniedException"}
    return {"error": {"message": message}}


def _compressed(data, coding):
    """Bytes compressed the way a body came (coding "gzip", "zlib" or "deflate"; None: as they are)."""
    if coding == "gzip":
        return gzip.compress(data, mtime=0)
    if coding == "zlib":
        return zlib.compress(data)
    if coding == "deflate":
        packer = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -zlib.MAX_WBITS)
        return packer.compress(data) + packer.flush()
    return data


def _http_block_output(body, status=403, encoding=None):
    """A block on an http route: status 403 (5xx and 429 would be retried by the SDKs; a JSON-RPC answer goes at 200),
    contentType always set (a stream request would otherwise keep its stream type on our JSON), a base64 body, no
    headers (none reach the client). encoding "gzip" or "zlib": the body is compressed, because it replaces a reply
    whose Content-Encoding header (gzip, or deflate) the gateway still hands the client."""
    data = _compressed(json.dumps(body, ensure_ascii=True, separators=(",", ":")).encode("ascii"), encoding)
    return {"interceptorOutputVersion": "1.0", "http": {"transformedGatewayResponse": {
        "statusCode": status, "contentType": "application/json", "body": base64.b64encode(data).decode("ascii")}}}


def _reply_encoding(point, response):
    """"gzip" or "zlib" when a RESPONSE-point block replaces a reply the target sent with Content-Encoding gzip or
    deflate (the gateway forwards the target's headers after a rewrite, that one included; HTTP's deflate is the zlib
    format), else None. Other codings cannot be written here: a block replacing such a reply stays plain, and the
    client fails to decode it (it still never sees the reply)."""
    headers = response.get("headers") if point == RESPONSE and isinstance(response, dict) else None
    value = _header(headers, "content-encoding") if isinstance(headers, dict) else None
    value = value.strip().lower() if isinstance(value, str) else None
    return "gzip" if value in ("gzip", "x-gzip") else "zlib" if value == "deflate" else None


def _jsonrpc_block_body(rpc, value, point, category, scan_id, reference):
    """A block on a JSON-RPC route, as the gateway's MCP route answers: MCP by its method (an isError result for
    tools/call, a JSON-RPC error otherwise), A2A by a JSON-RPC error; the request's id either way."""
    request = value if isinstance(value, dict) else {}
    method = request.get("method") if rpc == "mcp" and isinstance(request.get("method"), str) else None
    return _block_body(method, request.get("id"), _version(request), point, category, scan_id, reference)


def _stream_block_output(response, first=True):
    """A block of a streamed batch (STREAM response mode): every event blanked (a body would be refused); the first
    batch also sets status 403 and contentType, the only batch whose status reaches the client."""
    events = response.get("events") if isinstance(response, dict) else None
    out = {"events": [{} for _ in events] if isinstance(events, list) else []}
    if first:
        out = {"statusCode": 403, "contentType": "application/json", "events": out["events"]}
    return {"interceptorOutputVersion": "1.0", "http": {"transformedGatewayResponse": out}}


# STREAM response mode: the batches of one reply carry the same envelope (status, headers, request, request id), so the
# first batch is told apart by its first event, which opens the stream in every model dialect and in A2A. An agent's
# own events open nothing: then the first batch is the first this container sees for the gateway's request id (the
# batches of one reply run one after another, in one container, as measured). The container remembers this many.
STREAM_SEEN = 1024
_STREAMS = OrderedDict()
_STREAMS_LOCK = threading.Lock()
_OPENING_TYPES = frozenset(("message_start", "response.created", "response.queued"))


def _opens_stream(events):
    """True when a batch's first event opens a stream (a Chat Completions chunk that names the role, Messages
    message_start, a Converse messageStart, a Responses response.created, an A2A task or message), False when it is
    one that follows in its dialect, None when nothing tells."""
    first = events[0] if isinstance(events, list) and events else None
    data = first.get("data") if isinstance(first, dict) else None
    if not isinstance(data, dict):
        return None
    kind = data.get("type")
    if isinstance(kind, str):
        if kind in _OPENING_TYPES:
            return True
        if kind.startswith(("content_block_", "message_", "response.")) or kind in ("ping", "error"):
            return False
        return None
    if any(k in data for k in _CONVERSE_EVENTS):
        return "messageStart" in data
    choices = data.get("choices")
    if isinstance(choices, list):
        delta = choices[0].get("delta") if choices and isinstance(choices[0], dict) else None
        return isinstance(delta, dict) and "role" in delta
    if data.get("jsonrpc") == "2.0" and "result" in data:
        kind, _obj = _a2a_unwrap(data["result"])
        if kind in ("task", "message"):
            return True
        if kind in ("status-update", "artifact-update"):
            return False
    return None


def _first_batch(call):
    """True when a batch may be the first of its reply: its first event opens the stream, or this container has seen
    no batch of this request before. The gateway ignores the status of later batches (its documentation), so a doubt
    goes to the status."""
    opens = _opens_stream(call.response.get("events") if isinstance(call.response, dict) else None)
    seen = False
    if call.request_id:
        with _STREAMS_LOCK:
            seen = call.request_id in _STREAMS
            _STREAMS[call.request_id] = True
            _STREAMS.move_to_end(call.request_id)
            while len(_STREAMS) > STREAM_SEEN:
                _STREAMS.popitem(last=False)
    return opens is True or not seen


def _http_transaction_id(path, body):
    text = "\x00".join((path if isinstance(path, str) else "", body if isinstance(body, str) else ""))
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:32]


# ---------------------------------------------------------------- the API key

_KEY_CACHE = {}
_KEY_LOCK = threading.Lock()

# The key is read with the white space around it removed (a .env saved with CRLF, a secret file that ends in a
# newline). One that still holds a control character cannot travel as an HTTP header: it is refused with a fixed
# message, never with its value, and blocks every call whatever the postures say, like any other invalid setting.
UNSENDABLE_KEY = "holds a control character or another character an HTTP header cannot carry"
_SECRET_UNSENDABLE = "the API key secret " + UNSENDABLE_KEY
# What stands for the key in any text that is logged or returned, should a text ever carry it (see _scrub).
KEY_PLACEHOLDER = "[api key]"
_SCRUB_MIN = 8              # shorter values are no real key, and replacing them would garble every line


def _sendable(key):
    """True when an HTTP header can carry the key: printable characters of Latin-1 only."""
    return all(" " <= c <= "~" or "\xa0" <= c <= "\xff" for c in key)


def _scrub(text, keys):
    """A backstop: each key in a text that is logged or returned becomes KEY_PLACEHOLDER. No message of this file is
    built from a key; this keeps one out should an answer or an exception ever echo it."""
    if isinstance(text, str):
        for key in keys:
            if isinstance(key, str) and len(key) >= _SCRUB_MIN:
                for form in (key, json.dumps(key, ensure_ascii=False)[1:-1]):     # as written, and inside JSON
                    text = text.replace(form, KEY_PLACEHOLDER)
    return text


def _key_from_secret(value):
    if not isinstance(value, str) or not value.strip():
        return None
    parsed = _parse(value)
    if isinstance(parsed, dict):
        for name in ("PRISMA_AIRS_API_KEY", "api_key"):
            if isinstance(parsed.get(name), str) and parsed[name].strip():
                return parsed[name].strip()
        return None
    return value.strip()


def _api_key(cfg):
    """(key, problem). The key from PRISMA_AIRS_API_KEY, or read once per container from Secrets Manager."""
    if cfg.api_key:
        return cfg.api_key, None
    arn = cfg.api_key_secret_arn
    if not arn:
        return None, "no API key (set PRISMA_AIRS_API_KEY or PRISMA_AIRS_API_KEY_SECRET_ARN)"
    with _KEY_LOCK:
        hit = _KEY_CACHE.get(arn)
        if hit and time.monotonic() - hit[1] < KEY_CACHE_S:
            return hit[0], None
    try:
        import boto3
        try:
            from botocore.config import Config as _BotoConfig
            bounded = {"config": _BotoConfig(connect_timeout=2, read_timeout=3,
                                             retries={"total_max_attempts": 2, "mode": "standard"})}
        except ImportError:
            bounded = {}
        parts = arn.split(":")
        region = parts[3] if len(parts) > 5 and parts[3] else None
        answer = boto3.client("secretsmanager", region_name=region, **bounded).get_secret_value(SecretId=arn)
        key = _key_from_secret(answer.get("SecretString"))
    except Exception as exc:
        return None, "the API key secret could not be read (%s)" % type(exc).__name__
    if not key:
        return None, "the API key secret holds no key"
    if not _sendable(key):
        return None, _SECRET_UNSENDABLE
    with _KEY_LOCK:
        _KEY_CACHE[arn] = (key, time.monotonic())
    return key, None


def _forget_key(cfg):
    if cfg.api_key_secret_arn:
        with _KEY_LOCK:
            _KEY_CACHE.pop(cfg.api_key_secret_arn, None)


# ---------------------------------------------------------------- the scan call

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would send x-pan-token to whatever host the answer names; refuse it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


class _TooLarge(Exception):
    pass


def _read_bounded(resp, stop):
    """Read an answer one socket read at a time, against one deadline and a size cap."""
    read = getattr(resp, "read1", None) or resp.read
    parts, total = [], 0
    while True:
        if time.monotonic() >= stop:
            raise TimeoutError("the answer took longer than the scan timeout")
        part = read(65536)
        if not part:
            return b"".join(parts)
        total += len(part)
        if total > MAX_ANSWER_BYTES:
            raise _TooLarge()
        parts.append(part)


def _request_bytes(payload):
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


def _payload(item, call, cfg):
    """The scan request. Metadata values are fitted to the lengths AIRS accepts: a longer one is refused (HTTP 400)."""
    payload = {"transaction_id": fit_field(call.txid, FIELD_LIMITS["transaction_id"]), "ai_profile": {},
               "metadata": {"app_name": fit_field(cfg.full_app_name, FIELD_LIMITS["app_name"])}, "contents": [item]}
    if cfg.profile_id:
        payload["ai_profile"]["profile_id"] = _whole(cfg.profile_id)
    if cfg.profile_name:
        payload["ai_profile"]["profile_name"] = _whole(cfg.profile_name)
    if call.app_user:
        payload["metadata"]["app_user"] = fit_field(call.app_user, FIELD_LIMITS["app_user"])
    model = getattr(call, "ai_model", None)
    if model:
        payload["metadata"]["ai_model"] = fit_field(model, FIELD_LIMITS["ai_model"])
    agent = getattr(call, "agent_meta", None)
    if agent:
        payload["metadata"]["agent_meta"] = {k: fit_field(v, FIELD_LIMITS[k]) for k, v in agent.items()}
    if call.session_id:
        payload["session_id"] = fit_field(call.session_id, FIELD_LIMITS["session_id"])
    return payload


_IAM_PATH = re.compile(r"^(arn:[^:]+:iam::[0-9]*:(?:role|user)/)(?:.*/)?([^/]+)$")


def _principal(arn):
    """An IAM role or user ARN without its path (role names are unique in an account), so a long path such as the
    one of an SSO role cannot push the name out of the fitted app_user."""
    m = _IAM_PATH.match(arn)
    return m.group(1) + m.group(2) if m else arn


def _scan_one(item, call, cfg, key, deadline):
    """One scan request: a verdict, an outage (follows on_error), a refusal (blocks) or the time budget (blocks)."""
    left = deadline - time.monotonic()
    if left <= 0.05:
        return _Outcome("time_budget", detail="no time left for a scan")
    capped = left < cfg.timeout_s
    timeout = min(cfg.timeout_s, left)
    # Errors raised while the request is built are reported by fixed sentences: their text can hold the key.
    try:
        data = _request_bytes(_payload(item, call, cfg))
    except Exception as exc:
        return _Outcome("refusal", detail="the scan request could not be encoded (%s)" % type(exc).__name__)
    try:
        req = urllib.request.Request(cfg.url + SCAN_PATH, data=data, method="POST",
                                     headers={"Content-Type": "application/json", "Accept": "application/json",
                                              "x-pan-token": key})
    except Exception:
        return _Outcome("refusal", detail="the scan request could not be built")
    stop = time.monotonic() + timeout
    late = "time_budget" if capped else "outage"
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw = _read_bounded(resp, stop)
    except urllib.error.HTTPError as exc:
        code = exc.code
        try:
            exc.close()
        except Exception:
            pass
        if code == 429 or code >= 500:
            return _Outcome("outage", detail="HTTP %d from Prisma AIRS" % code)
        if code in (401, 403):
            _forget_key(cfg)
        return _Outcome("refusal", detail="HTTP %d from Prisma AIRS" % code)
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            return _Outcome(late, detail="no answer within %.1f s" % timeout)
        return _Outcome("outage", detail="Prisma AIRS unreachable (%s)" % type(exc.reason).__name__)
    except TimeoutError:
        return _Outcome(late, detail="no answer within %.1f s" % timeout)
    except _TooLarge:
        return _Outcome("outage", detail="the answer is larger than %d bytes" % MAX_ANSWER_BYTES)
    except Exception as exc:
        return _Outcome("outage", detail="Prisma AIRS unreachable (%s)" % type(exc).__name__)
    try:
        verdict = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return _Outcome("outage", detail="the answer is not JSON")
    if not isinstance(verdict, dict) or _action(verdict) not in ("allow", "block"):
        return _Outcome("outage", detail="the answer carries no allow or block verdict")
    if cfg.strict_verdict and _action(verdict) == "allow" and _degraded(verdict):
        return _Outcome("outage", verdict=verdict, detail="a degraded allow (PRISMA_AIRS_STRICT_VERDICT)")
    return _Outcome("verdict", verdict=verdict)


def _stops(outcome):
    return (outcome.kind == "verdict" and _action(outcome.verdict) == "block") or \
        outcome.kind in ("refusal", "time_budget")


def _scan_all(items, call, cfg, key, deadline, every=False):
    """Every item as its own scan request, a few at a time; the first block ends the wait, unless every (a masked
    copy needs every verdict of the point, in order)."""
    if len(items) == 1:
        return [_scan_one(items[0], call, cfg, key, deadline)]
    outcomes = [None] * len(items)
    stopped = False
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=min(MAX_PARALLEL_SCANS, len(items)))
    try:
        futures = {pool.submit(_scan_one, item, call, cfg, key, deadline): i for i, item in enumerate(items)}
        pending = set(futures)
        while pending and not stopped:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            done, pending = concurrent.futures.wait(pending, timeout=left,
                                                    return_when=concurrent.futures.FIRST_COMPLETED)
            for f in done:
                outcome = f.result()
                outcomes[futures[f]] = outcome
                if _stops(outcome) and not every:
                    stopped = True
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    if stopped:
        return [o for o in outcomes if o is not None]
    return [o if o is not None else _Outcome("time_budget", detail="the time budget ran out before every scan "
                                                                     "finished") for o in outcomes]


# ---------------------------------------------------------------- one gateway call

def _custom(context):
    cc = getattr(context, "client_context", None)
    custom = cc.get("custom") if isinstance(cc, dict) else getattr(cc, "custom", None)
    return custom if isinstance(custom, dict) else {}


def _header(headers, name):
    for k, v in headers.items():
        if isinstance(k, str) and k.lower() == name:
            if isinstance(v, list):
                v = v[0] if v else None
            return v if isinstance(v, str) else None
    return None


def _jwt_sub(headers):
    """The sub claim of the bearer token the gateway already validated; the token itself is never kept."""
    auth = _header(headers, "authorization")
    if not auth or not auth[:7].lower() == "bearer ":
        return None
    parts = auth[7:].strip().split(".")
    if len(parts) < 2:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except Exception:
        return None
    sub = claims.get("sub") if isinstance(claims, dict) else None
    return sub if isinstance(sub, str) and sub else None


def _maybe_json(value):
    if isinstance(value, str):
        parsed = _parse(value)
        if isinstance(parsed, (dict, list)):
            return parsed
    return value


def _version(body):
    params = body.get("params") if isinstance(body, dict) else None
    meta = params.get("_meta") if isinstance(params, dict) else None
    v = meta.get("io.modelcontextprotocol/protocolVersion") if isinstance(meta, dict) else None
    return v if isinstance(v, str) else ""


def _transaction_id(request_id, caller, body, raw):
    if request_id:
        return request_id
    try:
        rid = body.get("id") if isinstance(body, dict) else None
        method = body.get("method") if isinstance(body, dict) else None
        params = body.get("params") if isinstance(body, dict) else body
        text = json.dumps([caller, rid, method, params], sort_keys=True, separators=(",", ":"), default=str)
    except (TypeError, ValueError, RecursionError):
        text = raw if isinstance(raw, str) else repr(type(body))
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:32]


class _Call:
    """One gateway call at one interception point, read from the event and the Lambda context."""

    def __init__(self, event, context, point, cfg, started):
        mcp = event["mcp"]
        req = mcp.get("gatewayRequest") if isinstance(mcp.get("gatewayRequest"), dict) else {}
        self.point, self.cfg, self.started = point, cfg, started
        self.http_method = req.get("httpMethod")
        self.has_body = req.get("body") is not None
        self.body_original = req.get("body")
        self.body = _maybe_json(self.body_original)
        headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
        resp = mcp.get("gatewayResponse")
        self.response = resp if isinstance(resp, dict) else None
        self.response_body = _maybe_json(self.response.get("body")) if self.response else None
        self.response_status = self.response.get("statusCode") if self.response else None
        identity = ((req.get("context") or {}).get("identity") or {}) if isinstance(req.get("context"), dict) \
            else {}
        caller = identity.get("awsPrincipalArn") if isinstance(identity, dict) else None
        caller = _principal(caller) if isinstance(caller, str) and caller else None
        custom = _custom(context)
        rid = custom.get("REQUEST_ID")
        self.request_id = rid if isinstance(rid, str) and rid else None
        arn = custom.get("GATEWAY_ARN")
        self.gateway = arn.rsplit("/", 1)[-1] if isinstance(arn, str) and "/" in arn and arn.rsplit("/", 1)[-1] \
            else "gateway"
        body = self.body if isinstance(self.body, dict) else {}
        self.method = body.get("method") if isinstance(body.get("method"), str) else None
        self.rpc_id = body.get("id")
        self.version = _version(body)
        self.tool = None
        if self.method == "tools/call" and isinstance(body.get("params"), dict):
            name = body["params"].get("name")
            self.tool = _meta_text(name) if isinstance(name, str) else None
        self.app_user = (_jwt_sub(headers) if cfg.identity == "jwt-sub" else None) or caller
        sid = _header(headers, "mcp-session-id")
        self.session_id = sid if sid else None
        raw = (mcp.get("rawGatewayRequest") or {}).get("body") if isinstance(mcp.get("rawGatewayRequest"), dict) \
            else None
        self.txid = _transaction_id(self.request_id, caller, self.body, raw)
        self._key = None

    def api_key(self):
        """(key, problem), read at most once per call."""
        if self._key is None:
            self._key = _api_key(self.cfg)
        return self._key

    def keys(self):
        """The keys this call knows, for _scrub."""
        return (self.cfg.api_key, self._key[0] if self._key else None)

    # -- outputs
    def passthrough(self):
        if self.point == REQUEST:
            return _request_output(self.body_original)
        return _response_output(self.response.get("body") if self.response else None, self.response_status)

    def block_output(self, category, scan_id):
        scan_id = _scrub(scan_id, self.keys())
        body = _block_body(self.method, self.rpc_id, self.version, self.point, category, scan_id, self.txid)
        if TAG_OWN_BLOCKS and self.point == REQUEST and self.request_id and not self.cfg.problems:
            key, _problem = self.api_key()
            if key:
                _tag(body, key, self.request_id)
        status = 200 if self.point == REQUEST or self.response_status is not None else None
        return _response_output(body, status)

    # -- decisions
    def decide(self, action, output, scan_ids, reason):
        keys = self.keys()
        decision = Decision(action, output, [_scrub(s, keys) for s in scan_ids], _scrub(reason, keys))
        _log(self.point, self.method, decision, self.txid, self.started, self.tool, keys)
        return decision

    def skip(self, reason):
        return self.decide("skip", self.passthrough(), [], reason)

    def allow(self, reason, scan_ids=()):
        return self.decide("allow", self.passthrough(), scan_ids, reason)

    def block(self, category, reason, scan_ids=(), scan_id=None):
        return self.decide("block", self.block_output(category, scan_id), scan_ids, reason)

    def masked(self, target, value, scan_ids):
        if target == "arguments":
            body = copy.deepcopy(self.body)
            if isinstance(body.get("params"), dict):
                body["params"]["arguments"] = value
            output = _request_output(body)
            where = "tool arguments"
        else:                                   # (path, string) pairs in the result; everything else stays as it was
            body = copy.deepcopy(self.response_body)
            for path, text in value:
                node = body["result"]
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = text
            output = _response_output(body, self.response_status)
            where = "tool result"
        return self.decide("mask", output, scan_ids, "masked: the masked copy from Prisma AIRS replaced the " + where)

    def removed(self, listing, places, scan_ids, reason):
        """The answer without the tools at these places of its list; everything else stays as it was."""
        body = copy.deepcopy(self.response_body)
        _leave_out(body["result"], listing, places)
        return self.decide("remove", _response_output(body, self.response_status), scan_ids, reason)


def _request_output(body):
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}


def _response_output(body, status):
    out = {"body": body}
    if status is not None:
        out["statusCode"] = status
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayResponse": out}}


def _message(point, category, scan_id, reference):
    what = "request" if point == REQUEST else "response"
    if scan_id:
        return "Blocked by Prisma AIRS: the %s was not allowed by the security policy (scan ID %s)." % (what, scan_id)
    if category == "unscannable":
        return "Blocked by Prisma AIRS: the %s holds content that cannot be scanned (reference %s)." % (what, reference)
    if category == "provider_web_tools":
        return ("Blocked by Prisma AIRS: the request declares a provider-run web tool, which this gateway does not "
                "allow (reference %s)." % reference)
    return "Blocked by Prisma AIRS: the %s could not be scanned (reference %s)." % (what, reference)


def _block_body(method, rpc_id, version, point, category, scan_id, reference):
    message = _message(point, category, scan_id, reference)
    if method == "tools/call":
        result = {"content": [{"type": "text", "text": message}], "isError": True}
        if version >= RESULT_TYPE_SINCE:
            result["resultType"] = "complete"
        return {"jsonrpc": "2.0", "id": rpc_id, "result": result}
    return {"jsonrpc": "2.0", "id": rpc_id,
            "error": {"code": BLOCK_ERROR_CODE, "message": message, "data": {"scan_id": scan_id,
                                                                            "reference": reference}}}


def _canonical(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("ascii")


def _signature(key, request_id, body):
    derived = hmac.new(key.encode("utf-8"), b"prisma-airs-gateway block tag v1", hashlib.sha256).digest()
    return hmac.new(derived, request_id.encode("utf-8") + b"\x00" + _canonical(body), hashlib.sha256).hexdigest()


def _tag(body, key, request_id):
    """Tag our own block with an HMAC keyed from the API key and bound to the gateway's request id."""
    signature = _signature(key, request_id, body)
    if isinstance(body.get("result"), dict):
        body["result"]["_meta"] = {BLOCK_MARKER: signature}
    elif isinstance(body.get("error"), dict) and isinstance(body["error"].get("data"), dict):
        body["error"]["data"][BLOCK_MARKER] = signature


def _own_block(call):
    """True when the response body is exactly the block this interceptor returned on the REQUEST point of this
    gateway request. An untagged body, a changed one, or one from another request is scanned like any response."""
    body = call.response_body
    if not call.request_id or not isinstance(body, dict):
        return False
    stripped = copy.deepcopy(body)
    signature = None
    result, error = stripped.get("result"), stripped.get("error")
    if isinstance(result, dict) and isinstance(result.get("_meta"), dict) and set(result["_meta"]) == {BLOCK_MARKER}:
        signature = result.pop("_meta")[BLOCK_MARKER]
    elif isinstance(error, dict) and isinstance(error.get("data"), dict) and BLOCK_MARKER in error["data"]:
        signature = error["data"].pop(BLOCK_MARKER)
    if not isinstance(signature, str):
        return False
    key, _problem = call.api_key()
    if not key:
        return False
    return hmac.compare_digest(signature, _signature(key, call.request_id, stripped))


class _HttpCall:
    """One gateway call on an http route (inference, AgentCore Runtime, passthrough targets) at one point, read from
    the event and the Lambda context. Headers are read for the session id and the bearer token's sub only, never kept
    or logged; http events carry no caller principal, so app_user is that sub or nothing."""

    def __init__(self, event, context, point, cfg, started):
        http = event["http"]
        req, resp = http.get("gatewayRequest"), http.get("gatewayResponse")
        self.point, self.cfg, self.started = point, cfg, started
        self.request = req if isinstance(req, dict) else None
        self.response = resp if isinstance(resp, dict) else None
        path = self.request.get("path") if self.request else None
        self.route = _route(path)
        self.request_body = self.request.get("body") if self.request else None
        headers = self.request.get("headers") if self.request else None
        headers = headers if isinstance(headers, dict) else {}
        answer = self.response.get("headers") if self.response else None
        answer = answer if isinstance(answer, dict) else {}
        kind = self.response.get("contentType") if self.response else None
        self.content_type = kind if isinstance(kind, str) else None
        self.streaming = self.response is not None and (self.response.get("isStreamingResponse") is True
                                                        or isinstance(self.response.get("events"), list))
        custom = _custom(context)
        rid = custom.get("REQUEST_ID")
        self.request_id = rid if isinstance(rid, str) and rid else None
        arn = custom.get("GATEWAY_ARN")
        self.gateway = arn.rsplit("/", 1)[-1] if isinstance(arn, str) and "/" in arn and arn.rsplit("/", 1)[-1] \
            else "gateway"
        self.app_user = _jwt_sub(headers) if cfg.identity == "jwt-sub" else None
        self.session_id = _header(answer, SESSION_HEADER) or _header(headers, SESSION_HEADER) or None
        # The MCP session (the server's answer names it; the client's request, when the gateway passes its headers):
        # the session_id of MCP traffic over HTTP, once the body shows MCP.
        self.mcp_session = _header(answer, MCP_SESSION_HEADER) or _header(headers, MCP_SESSION_HEADER) or None
        self.agent_meta = _runtime_agent(self.route, path)
        self.txid = self.request_id or _http_transaction_id(path, self.request_body)
        self.ai_model = None
        self.server = self.route.target or self.gateway
        self._key = None
        self._asked, self._rpc, self._reply = None, _UNSET, None

    def reply(self, body):
        """The decoded reply body a masked copy would be written into."""
        self._reply = body

    def body_value(self):
        """The decoded body of this point (the request at REQUEST, the reply at RESPONSE): where a masked copy goes."""
        body = self.asked() if self.point == REQUEST else self._reply
        return body.value if isinstance(body, _Body) else None

    def asked(self, body=None):
        """The client's request body, decoded once (body: the decoding the REQUEST point already made)."""
        if body is not None:
            self._asked = body
        elif self._asked is None:
            self._asked = _http_body(self.request_body, None, set()) if isinstance(self.request_body, str) \
                else _Body()
        return self._asked

    def jsonrpc(self, kind=_UNSET):
        """"mcp" or "a2a" when an HTTP target speaks JSON-RPC of that protocol (by the client's request, on any path
        that names a target or no inference API; kind: what the reply showed when there was no request), else None."""
        if kind is not _UNSET:
            self._rpc = kind
        elif self._rpc is _UNSET:
            self._rpc = None if _inference_route(self.route) else _rpc_kind(self.asked().value)
        return self._rpc

    def found_model(self, asked, replied):
        """ai_model on inference routes: the reply's model when it names one, else the requested model (the body's,
        else the path's). Tool events go under the target that prefixes the requested model, when there is one."""
        if self.route.kind not in _INFERENCE:
            return
        named = asked.get("model") if isinstance(asked, dict) else None
        named = named if isinstance(named, str) and named.strip() else self.route.model
        model = replied.get("model") if isinstance(replied, dict) else None
        self.ai_model = _model_name(model if isinstance(model, str) and model.strip() else named)
        self.server = self.route.target or _target_of(named) or self.gateway

    def api_key(self):
        """(key, problem), read at most once per call."""
        if self._key is None:
            self._key = _api_key(self.cfg)
        return self._key

    def keys(self):
        return (self.cfg.api_key, self._key[0] if self._key else None)

    # -- outputs
    def passthrough(self):
        return {"interceptorOutputVersion": "1.0", "http": {}}

    def block_output(self, category, scan_id):
        if self.streaming:
            return _stream_block_output(self.response, _first_batch(self))
        scan_id = _scrub(scan_id, self.keys())
        rpc = self.jsonrpc()
        tag = TAG_OWN_BLOCKS and self.point == REQUEST and self.request_id and not self.cfg.problems
        key = self.api_key()[0] if tag else None
        if rpc:                                         # a JSON-RPC answer at HTTP 200, tagged where MCP tags it
            body = _jsonrpc_block_body(rpc, self.asked().value, self.point, category, scan_id, self.txid)
            if key:
                _tag(body, key, self.request_id)
            return _http_block_output(body, 200, _reply_encoding(self.point, self.response))
        body = _http_block_body(self.route.client, _message(self.point, category, scan_id, self.txid))
        if key:
            body[BLOCK_MARKER] = _signature(key, self.request_id, body)
        return _http_block_output(body, encoding=_reply_encoding(self.point, self.response))

    # -- decisions
    def decide(self, action, output, scan_ids, reason):
        keys = self.keys()
        decision = Decision(action, output, [_scrub(s, keys) for s in scan_ids], _scrub(reason, keys))
        extra = {"route": self.route.kind}
        if self.route.target:
            extra["target"] = _meta_text(self.route.target)
        if self.ai_model:
            extra["model"] = fit_field(self.ai_model, FIELD_LIMITS["ai_model"])
        method = None
        if self._rpc not in (_UNSET, None) and isinstance(self._asked, _Body) and isinstance(self._asked.value, dict):
            found = self._asked.value.get("method")
            method = _meta_text(found) if isinstance(found, str) else None
        _log(self.point, method, decision, self.txid, self.started, None, keys, extra)
        return decision

    def skip(self, reason):
        return self.decide("skip", self.passthrough(), [], reason)

    def allow(self, reason, scan_ids=()):
        return self.decide("allow", self.passthrough(), scan_ids, reason)

    def block(self, category, reason, scan_ids=(), scan_id=None):
        return self.decide("block", self.block_output(category, scan_id), scan_ids, reason)

    def masked(self, target, value, scan_ids):
        """The body with the masked copy written in, as JSON again (compressed again when it came compressed), base64:
        the request the target gets (REQUEST; the gateway sets the new length), or the reply the client gets
        (RESPONSE; its status and headers are kept). target: "pieces" (strings of the body by where they stand),
        or on an MCP target "arguments" or "result" as on the MCP route."""
        try:
            data, where = self._masked_body(target, value)
        except Exception as exc:
            return self.block("mask_unappliable", "mask_unappliable: the masked copy could not be written into the "
                                                  "body (%s)" % type(exc).__name__, scan_ids)
        part = "transformedGatewayRequest" if self.point == REQUEST else "transformedGatewayResponse"
        return self.decide("mask", {"interceptorOutputVersion": "1.0", "http": {part: {"body": data}}}, scan_ids,
                           "masked: the masked copy from Prisma AIRS replaced the " + where)

    def _masked_body(self, target, value):
        body = self.asked() if self.point == REQUEST else self._reply
        if target == "pieces":
            pieces, sources = value
            for piece, new in zip(pieces, sources):
                if piece.slot is not None and new is not None and new != piece.source:
                    container, key = piece.slot
                    container[key] = new
            doc, where = body.value, "text of the " + ("request" if self.point == REQUEST else "reply")
        elif target == "arguments":
            doc, where = copy.deepcopy(body.value), "tool arguments"
            doc["params"]["arguments"] = value
        else:                                           # (path, string) pairs in the result
            doc, where = copy.deepcopy(body.value), "tool result"
            for path, text in value:
                node = doc["result"]
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = text
        return self._encoded(_json_again(doc), body), where

    @staticmethod
    def _encoded(text, body):
        """A rewritten body as the event carries one: compressed again the way it came, base64."""
        return base64.b64encode(_compressed(text.encode("utf-8"), body.coding)).decode("ascii")

    def removed(self, listing, places, scan_ids, reason):
        """The reply without the tools at these places of its list; its status and headers are kept, and every other
        line of an event stream."""
        try:
            body = self._reply
            answer = copy.deepcopy(_rpc_messages(body)[listing.message])
            _leave_out(answer["result"], listing, places)
            # In a stream only ASCII: some clients take other characters for a line break.
            text = _json_again(answer) if body.stream is None else \
                _sse_with(body.text, body.stream.lines[listing.message], _json_again(answer, ascii_only=True))
            data = self._encoded(text, body)
        except Exception as exc:
            return self.block("internal", "internal: the tool list could not be written back (%s)"
                              % type(exc).__name__, scan_ids)
        return self.decide("remove", {"interceptorOutputVersion": "1.0", "http": {
            "transformedGatewayResponse": {"body": data}}}, scan_ids, reason)

    def stream_batch(self):
        """A batch of a streamed reply in STREAM response mode. A block cannot land before the client reads what a
        batch carries (only the first batch sets the status; text already sent stays sent), so batches are not
        scanned and follow PRISMA_AIRS_ON_UNSCANNABLE: allow passes the batch on unchanged; block answers the first
        batch with status 403 and every event blanked, and blanks every event of the later ones."""
        reason = "unscannable: a streamed batch (STREAM response mode) is not scanned"
        if self.cfg.on_unscannable == "allow":
            return self.decide("allow", self.passthrough(), [], reason + "; PRISMA_AIRS_ON_UNSCANNABLE=allow")
        return self.block("unscannable", reason)


def _own_http_block(call):
    """True when the response body is exactly the block this interceptor returned on the REQUEST point of this
    gateway request (the gateway hands it to the RESPONSE point as the response). The tag sits at the top of the
    body, or where the MCP route puts it in a JSON-RPC answer (result._meta, error.data); an untagged body, a changed
    one, or one from another request is read like any response."""
    raw = call.response.get("body") if call.response else None
    if not call.request_id or not isinstance(raw, str):
        return False
    try:
        body = json.loads(base64.b64decode(raw, validate=True).decode("utf-8"))
    except (ValueError, TypeError, UnicodeDecodeError, RecursionError):
        return False
    if not isinstance(body, dict):
        return False
    signature, result, error = body.pop(BLOCK_MARKER, None), body.get("result"), body.get("error")
    if signature is None and isinstance(result, dict) and isinstance(result.get("_meta"), dict) \
            and set(result["_meta"]) == {BLOCK_MARKER}:
        signature = result.pop("_meta")[BLOCK_MARKER]          # where a JSON-RPC block made here carries it
    elif signature is None and isinstance(error, dict) and isinstance(error.get("data"), dict):
        signature = error["data"].pop(BLOCK_MARKER, None)
    if not isinstance(signature, str) or not signature.isascii():
        return False
    key, _problem = call.api_key()
    if not key:
        return False
    return hmac.compare_digest(signature, _signature(key, call.request_id, body))


def _log(point, method, decision, txid, started, tool=None, keys=(), extra=None):
    record = {"point": point, "method": method, "action": decision.action, "scan_ids": decision.scan_ids,
              "reason": decision.reason, "transaction_id": txid, "ms": round((time.monotonic() - started) * 1000, 1)}
    if tool:
        record["tool"] = tool
    if extra:
        record.update(extra)
    line = _scrub("prisma_airs " + json.dumps(record, ensure_ascii=False, default=str), keys)
    loud = decision.action in ("block", "remove") or decision.reason.startswith("outage")
    (logger.warning if loud else logger.info)(line)


def _deadline(context, started):
    remaining = getattr(context, "get_remaining_time_in_millis", None)
    if callable(remaining):
        try:
            return started + float(remaining()) / 1000.0 - TIME_MARGIN_S
        except Exception:
            pass
    return started + DEFAULT_BUDGET_S


def _point_of(event):
    if isinstance(event, dict):
        for kind in ("mcp", "http"):
            part = event.get(kind)
            if isinstance(part, dict):
                return RESPONSE if part.get("gatewayResponse") is not None else REQUEST
    return REQUEST


def _is_http(event):
    return isinstance(event, dict) and not isinstance(event.get("mcp"), dict) and isinstance(event.get("http"), dict)


def _not_mcp(event, cfg, point, started):
    """Events with neither an MCP nor an http payload: malformed, they block."""
    txid = "-"
    body = _block_body(None, None, "", point, "malformed", None, txid)
    decision = Decision("block", _response_output(body, 200), [], "malformed: the event holds no MCP payload")
    _log(point, None, decision, txid, started, keys=(cfg.api_key,))
    return decision


def _decide_http(event, context, cfg, point, started, deadline):
    """One interception point of an http route."""
    call = _HttpCall(event, context, point, cfg, started)
    if cfg.problems:
        return call.block("configuration", "configuration: " + "; ".join(cfg.problems))
    if point == REQUEST and call.request is None:
        return call.block("malformed", "malformed: the event holds no gateway request")
    if point == RESPONSE and call.response is None:
        return call.block("malformed", "malformed: the event holds no gateway response")
    if call.streaming:
        return call.stream_batch()
    if point == RESPONSE and _own_http_block(call):
        return call.skip("pass: the block this interceptor returned on the request point")
    try:
        plan = _http_plan(call, cfg.chunk_chars, MAX_URLS)
    except Exception as exc:
        return call.block("internal", "internal: the message could not be read (%s)" % type(exc).__name__)
    return _judge(call, plan, cfg, deadline, point)


def _decide(event, context, config, point):
    started = time.monotonic()
    deadline = _deadline(context, started)
    cfg = _config(config)
    if _is_http(event):
        return _decide_http(event, context, cfg, point, started, deadline)
    if not isinstance(event, dict) or not isinstance(event.get("mcp"), dict):
        return _not_mcp(event, cfg, point, started)
    call = _Call(event, context, point, cfg, started)
    if cfg.problems:
        return call.block("configuration", "configuration: " + "; ".join(cfg.problems))
    if point == RESPONSE and call.response is None:
        return call.block("malformed", "malformed: the event holds no gateway response")
    request_body = call.body
    if not call.has_body and call.http_method in _NO_BODY_METHODS:
        if point == REQUEST:
            return call.skip("pass: %s without a message body" % call.http_method)
        request_body = {}                   # what a stream opened without a body carries is still read
    if point == RESPONSE and _own_block(call):
        return call.skip("pass: the block this interceptor returned on the request point")
    output_only = point == RESPONSE and cfg.apply_masked_data
    try:
        plan = _plan("request" if point == REQUEST else "response", request_body, call.response_body,
                     call.gateway, cfg.chunk_chars, MAX_URLS, output_only)
    except Exception as exc:
        return call.block("internal", "internal: the message could not be read (%s)" % type(exc).__name__)
    return _judge(call, plan, cfg, deadline, point)


def _scan_ids(outcomes):
    return [o.verdict["scan_id"] for o in outcomes
            if o.verdict is not None and isinstance(o.verdict.get("scan_id"), str)]


def _judge(call, plan, cfg, deadline, point):
    """The decision of one interception point once its plan is known (the same for MCP and http routes): pass or
    block as planned, apply the unscannable posture, scan every item, combine the verdicts, leave the blocked tools out
    of a tool list whose other tools are then allowed on their own, mask when it applies."""
    if plan.action == "pass":
        return call.skip(plan.reason)
    if plan.action == "block":
        return call.block(plan.category, plan.reason)
    labels = ", ".join(sorted(plan.labels))
    if "unreadable" in plan.labels:
        # Nesting is chosen by the sender, like padding: content too deep to read never picks the posture.
        return call.block("unscannable", "unscannable: content nested too deeply to read (blocked whatever "
                                         "PRISMA_AIRS_ON_UNSCANNABLE says)")
    if plan.labels and cfg.on_unscannable == "block":
        return call.block("unscannable", "unscannable: " + labels)
    if not plan.items:
        if plan.labels:
            return call.allow("unscannable: %s; PRISMA_AIRS_ON_UNSCANNABLE=allow" % labels)
        return call.skip("pass: nothing to scan")
    key, problem = call.api_key()
    if problem == _SECRET_UNSENDABLE:                   # an invalid key, not a missing one: whatever the postures
        return call.block("configuration", "configuration: " + problem)
    if not problem and not (cfg.profile_name or cfg.profile_id):
        problem = "no AI security profile (set PRISMA_AIRS_PROFILE_NAME or PRISMA_AIRS_PROFILE_ID)"
    if problem:
        if cfg.on_error == "allow":
            return call.allow("outage: %s; PRISMA_AIRS_ON_ERROR=allow" % problem)
        return call.block("outage", "outage: " + problem)
    http_mask = plan.mask if cfg.apply_masked_data and isinstance(plan.mask, _HttpMask) else None
    listing = plan.listing if cfg.on_blocked_tool == "remove" else None
    outcomes = _scan_all(plan.items, call, cfg, key, deadline, every=http_mask is not None or listing is not None)
    scan_ids = _scan_ids(outcomes)
    action, category, which = _combine(outcomes, cfg.on_error)
    note = ("; unscannable: %s; PRISMA_AIRS_ON_UNSCANNABLE=allow" % labels) if plan.labels else ""
    if action == "allow":
        if category == "outage":
            return call.allow("outage: %s; PRISMA_AIRS_ON_ERROR=allow%s" % (which.detail, note), scan_ids)
        if plan.cache_keys and all(o.kind == "verdict" and _cacheable(o.verdict) for o in outcomes):
            _VERDICTS.store(plan.cache_keys)
        return call.allow("verdict: allowed by Prisma AIRS%s" % note, scan_ids)
    if category != "verdict":
        return call.block(category, "%s: %s" % (category, which.detail), scan_ids)
    whole = ""
    if listing is not None:
        def scan(items):
            ended = _scan_all(items, call, cfg, key, deadline, every=True) if items else []
            scan_ids.extend(_scan_ids(ended))
            return ended
        out, why = _blocked_tools(listing, outcomes, scan)
        if out is not None:
            return call.removed(listing, out, scan_ids, _left_out(out, listing) + note)
        whole = "; the whole list, because " + why
    if http_mask is not None and _mask_applies(outcomes, http_mask.index, cfg.on_error):
        verdict = outcomes[http_mask.index].verdict
        copy_text = _masked_text(verdict, http_mask.side)
        if copy_text is not None and _dlp_only(verdict) and not _degraded(verdict):
            sources = _mask_pieces(http_mask.pieces, copy_text)
            scan_id = verdict.get("scan_id") if isinstance(verdict.get("scan_id"), str) else None
            if sources is None:
                return call.block("mask_unappliable", "mask_unappliable: the masked copy does not map back onto the "
                                                      "content (scan ID %s)" % scan_id, scan_ids, scan_id)
            sent = "\n".join(p.text for p in http_mask.pieces)
            left = _left_copies(call.body_value(), http_mask.pieces, sources, _mask_spans(sent, copy_text),
                                http_mask.side == "response")
            if left is not None:
                return call.block("mask_unappliable", "mask_unappliable: the masked text also stands where no masked "
                                                      "copy can be written (%s) (scan ID %s)" % (left, scan_id),
                                  scan_ids, scan_id)
            return call.masked("pieces", (http_mask.pieces, sources), scan_ids)
    verdict = which.verdict
    scan_id = verdict.get("scan_id") if isinstance(verdict.get("scan_id"), str) else None
    side = "input" if point == REQUEST else "output"
    if (cfg.apply_masked_data and isinstance(plan.mask, tuple) and len(plan.items) == 1 and len(outcomes) == 1
            and _has_copy(verdict, side) and _dlp_only(verdict) and not _degraded(verdict)):
        target, source, sent = plan.mask
        copy_text = _masked_copy(verdict, side, sent)
        value = None
        if copy_text is not None and target == "arguments":
            value = _mask_value(source, sent, copy_text)
        elif copy_text is not None and target == "result":          # source: where each part of the output is from
            value = _mask_result(source, sent, copy_text)
        if value is not None:
            return call.masked(target, value, scan_ids)
        return call.block("mask_unappliable", "mask_unappliable: the masked copy does not map back onto the "
                                              "content (scan ID %s)" % scan_id, scan_ids, scan_id)
    detail = verdict.get("category")
    return call.block("verdict", "verdict: blocked by Prisma AIRS (category %s)%s" % (detail, whole), scan_ids, scan_id)


# The block of last resort on an http route, built from constants only.
_HTTP_LAST_RESORT = {"interceptorOutputVersion": "1.0", "http": {"transformedGatewayResponse": {
    "statusCode": 403, "contentType": "application/json", "body": base64.b64encode(
        b'{"error":{"message":"Blocked by Prisma AIRS: the request could not be scanned (reference -)."}}'
    ).decode("ascii")}}}


def _http_emergency(event, point, exc):
    """An http block built with nothing but the event: in the client's format when its path can be read (a JSON-RPC
    answer when an HTTP target's request is JSON-RPC), with every event of a streamed batch blanked."""
    reason = "internal: %s" % type(exc).__name__
    try:
        http = event["http"]
        response = http.get("gatewayResponse")
        if isinstance(response, dict) and (response.get("isStreamingResponse") is True
                                           or isinstance(response.get("events"), list)):
            try:                    # a batch that shows it continues a stream gets no status (only the first sets one)
                first = _opens_stream(response.get("events")) is not False
            except Exception:
                first = True
            output = _stream_block_output(response, first)
        else:
            request = http.get("gatewayRequest")
            path = request.get("path") if isinstance(request, dict) else None
            route = _route(path)
            encoding = _reply_encoding(point, response)
            output = _http_block_output(_http_block_body(route.client, _message(point, "internal", None, "-")),
                                        encoding=encoding)
            try:
                raw = request.get("body") if isinstance(request, dict) else None
                value = _http_body(raw, None, set()).value if isinstance(raw, str) else _NOT_JSON
                rpc = None if _inference_route(route) else _rpc_kind(value)
                if rpc:
                    output = _http_block_output(_jsonrpc_block_body(rpc, value, point, "internal", None, "-"), 200,
                                                encoding)
            except Exception:
                pass
    except Exception:
        output = copy.deepcopy(_HTTP_LAST_RESORT)
    try:
        logger.warning("prisma_airs " + json.dumps({"point": point, "method": None, "action": "block", "scan_ids": [],
                                                    "reason": reason}))
    except Exception:
        pass
    return output, reason


def _emergency(event, point, exc):
    """A block built with nothing but the event, for when the interceptor's own code failed."""
    if _is_http(event):
        return _http_emergency(event, point, exc)
    rpc_id, method, version = None, None, ""
    try:
        body = event["mcp"]["gatewayRequest"]["body"]
        if isinstance(body, dict):
            rpc_id, method, version = body.get("id"), body.get("method"), _version(body)
    except Exception:
        pass
    reason = "internal: %s" % type(exc).__name__
    output = _response_output(_block_body(method if isinstance(method, str) else None, rpc_id, version, point,
                                          "internal", None, "-"), 200)
    try:
        logger.warning("prisma_airs " + json.dumps({"point": point, "method": method if isinstance(method, str)
                                                    else None, "action": "block", "scan_ids": [], "reason": reason}))
    except Exception:
        pass
    return output, reason


def _guarded(event, context, config, point):
    try:
        return _decide(event, context, config, point)
    except Exception as exc:
        output, reason = _emergency(event, point, exc)
        return Decision("block", output, [], reason)


# ---------------------------------------------------------------- public API

def handler(event, context):
    """The Lambda handler, for both interception points. It never raises."""
    point = _point_of(event)
    try:
        return _decide(event, context, None, point).output
    except Exception as exc:
        return _emergency(event, point, exc)[0]


def scan_request(event, config=None):
    """The REQUEST point's decision for an interceptor event. Never raises."""
    return _guarded(event, None, config, REQUEST)


def scan_response(event, config=None):
    """The RESPONSE point's decision for an interceptor event. Never raises."""
    return _guarded(event, None, config, RESPONSE)


def _with_body(event, point, body):
    """The event with the request body (REQUEST) or the response body (RESPONSE) replaced (base64 on http routes)."""
    out = dict(event)
    if _is_http(event):
        http = dict(out["http"])
        part = "gatewayRequest" if point == REQUEST else "gatewayResponse"
        http[part] = dict(http.get(part) or {}, body=body)
        out["http"] = http
        return out
    mcp = dict(out["mcp"])
    if point == REQUEST:
        mcp["gatewayRequest"] = dict(mcp.get("gatewayRequest") or {}, body=body)
        raw = mcp.get("rawGatewayRequest")
        if isinstance(raw, dict):
            mcp["rawGatewayRequest"] = dict(raw, body=json.dumps(body, ensure_ascii=False))
    else:
        mcp["gatewayResponse"] = dict(mcp.get("gatewayResponse") or {}, body=body)
    out["mcp"] = mcp
    return out


def _invalid(output, point, kind):
    """Why a wrapped interceptor's output cannot be handed to the gateway, or None."""
    if not isinstance(output, dict):
        return "returned %s, not an interceptor output" % type(output).__name__
    if output.get("interceptorOutputVersion") != "1.0":
        return "returned no interceptorOutputVersion 1.0"
    payload = output.get(kind)
    if not isinstance(payload, dict):
        return "returned no %s object" % kind
    if kind != "mcp":
        return _invalid_http(payload, point)
    if set(payload) - {"transformedGatewayRequest", "transformedGatewayResponse"}:
        return "returned unknown members in mcp"
    if "transformedGatewayResponse" in payload:
        return None if isinstance(payload["transformedGatewayResponse"], dict) else \
            "returned a transformedGatewayResponse that is not an object"
    if "transformedGatewayRequest" in payload:
        if point == RESPONSE:
            return "returned a transformedGatewayRequest on the response point"
        req = payload["transformedGatewayRequest"]
        return None if isinstance(req, dict) and "body" in req else "returned a transformedGatewayRequest without body"
    return None


def _base64_text(value):
    if not isinstance(value, str):
        return False
    try:
        base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        return False
    return True


def _invalid_http(payload, point):
    """Why an http output cannot be handed to the gateway, or None. A body must be base64 text: a plain body gives the
    client the gateway's HTTP 400."""
    if set(payload) - {"transformedGatewayRequest", "transformedGatewayResponse"}:
        return "returned unknown members in http"
    for part in ("transformedGatewayResponse", "transformedGatewayRequest"):
        if part not in payload:
            continue
        if part == "transformedGatewayRequest" and point == RESPONSE:
            return "returned a transformedGatewayRequest on the response point"
        value = payload[part]
        if not isinstance(value, dict):
            return "returned a %s that is not an object" % part
        if value.get("body") is not None and not _base64_text(value["body"]):
            return "returned a %s body that is not base64" % part
    return None


def wrap(customer_handler, config=None):
    """A handler that runs the Prisma AIRS scan around your own interceptor, for a gateway whose interception slots
    your interceptor already holds.

    REQUEST:  the client's request is scanned before your code runs (credentials your code adds never reach
              Prisma AIRS); a block returns at once and your code is not called; a masked request reaches your code
              masked.
    RESPONSE: the target's answer is scanned before your code changes it; a block returns at once, and a tool list
              reaches your code without the tools that were left out.
    Your own block stays a block. An exception in your code, or an output the gateway would not accept, blocks.
    """
    if not callable(customer_handler):
        raise TypeError("wrap() takes the interceptor function to protect")

    def wrapped(event, context=None):
        point = _point_of(event)
        try:
            decision = _decide(event, context, config, point)
        except Exception as exc:
            return _emergency(event, point, exc)[0]
        if decision.action == "block":
            return decision.output
        kind = "http" if isinstance(event, dict) and not isinstance(event.get("mcp"), dict) else "mcp"
        given = event
        rewritten = decision.action in ("mask", "remove")
        if rewritten:
            given = _with_body(event, point, _body_of(decision.output))
        try:
            output = customer_handler(given, context)
            problem = _invalid(output, point, kind)
        except Exception as exc:
            problem = "raised %s" % type(exc).__name__
        if problem:
            return _customer_failure(event, context, config, point, problem)
        if kind == "mcp" and not output["mcp"]:
            # An empty answer passes a request through, but at RESPONSE it would give the client an empty body:
            # hand back the response (or the masked request) instead.
            if point == RESPONSE or rewritten:
                return decision.output
        if kind == "http" and rewritten:
            return _keep_rewritten(output, decision.output, point)
        return output

    wrapped.__name__ = getattr(customer_handler, "__name__", "wrapped")
    wrapped.__doc__ = getattr(customer_handler, "__doc__", None)
    wrapped.__wrapped__ = customer_handler
    return wrapped


def _keep_rewritten(output, ours, point):
    """A wrapped interceptor's answer after the masked copy was written, or a tool list went on without its blocked
    tools: an empty answer, or a transformed request (REQUEST) or response (RESPONSE) without a body, would let the
    original body through, so ours goes in."""
    part = "transformedGatewayRequest" if point == REQUEST else "transformedGatewayResponse"
    if not output["http"]:
        return ours
    piece = output["http"].get(part)
    if isinstance(piece, dict) and piece.get("body") is None:
        output = copy.deepcopy(output)
        output["http"][part]["body"] = ours["http"][part]["body"]
    return output


def _body_of(output):
    payload = output["mcp"] if isinstance(output.get("mcp"), dict) else output["http"]
    part = payload.get("transformedGatewayRequest") or payload.get("transformedGatewayResponse")
    return part["body"]


def _customer_failure(event, context, config, point, problem):
    started = time.monotonic()
    try:
        cfg = _config(config)
        call = (_HttpCall if _is_http(event) else _Call)(event, context, point, cfg, started)
        return call.block("customer_error", "customer_error: the wrapped interceptor " + problem).output
    except Exception as exc:
        return _emergency(event, point, exc)[0]
