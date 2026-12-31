"""Prisma AIRS for IBM ContextForge: one synchronous scan, and the verdict.

The request follows pan.dev's sync scan API (POST /v1/scan/sync/request, header x-pan-token). Only HTTP 200 with a JSON
object whose action is exactly allow or block is a verdict; an allow that reports an error or a time-out is a failure.
400 or 413 is content Prisma AIRS refused, with two exceptions: a 400 about the profile ("AI Profile not found") is a
configuration problem, like 401 or 403 (a rejected key), and a 400 about another field of the scan request itself is a
failure that neither failOpen nor onScanError passes. Anything else, no answer within the deadline included, is a failure.
A request that could not be sent at all is never a failure (which failOpen would pass): a body that can't be built is
content not inspected, a key that can't be sent is a configuration problem. The call never raises.

Prisma AIRS counts its limits in UTF-8 bytes (measured on 11 December 2026), although its messages say characters.
"""
import asyncio
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Tuple

import httpx

from .settings import KEY_ENV, config_message

SCAN_TIMEOUT_S = 5.0                    # one scan's whole deadline: connect, send and the full answer
APP_PREFIX = "ContextForge-"            # app_name is ContextForge-<appName>, the <VENDOR>-<CUSTOMER_APP> form
DEFAULT_USER = "contextforge"           # app_user when the gateway knows no user
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
NAME_BYTES = 100                        # UTF-8 bytes: app_user, app_name, agent_id, agent_version, tr_id
MAX_FIELD_BYTES = 2097152               # UTF-8 bytes: each content field (a prompt, a tool event's input or output)
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
TR_ID_RE = re.compile(r"[\x21-\x7e]+")  # printable ASCII, no spaces
# Prisma AIRS's HTTP 400 for the scan request's own fields: an id or a name over its limit, or a malformed request.
OWN_FIELDS_RE = re.compile(r"transaction|session|app[ _]?user|app[ _]?name|model[ _]?name|ai_model|user[ _]?ip|agent|metadata|"
                           r"request format", re.I)


# ---- sizes ----------------------------------------------------------------------------------------------------------

def over_bytes(s: str, limit: int) -> bool:
    """Whether s is over limit UTF-8 bytes. It is encoded only when it could be: a character is at most 4 bytes. A lone
    surrogate counts 3, like the replacement character it becomes."""
    return len(s) > limit or (len(s) * 4 > limit and len(s.encode("utf-8", "surrogatepass")) > limit)


def cut_bytes(s: str, limit: int) -> str:
    """The longest start of s within limit UTF-8 bytes; no character is split."""
    if not over_bytes(s, limit):
        return s
    raw = s.encode("utf-8", "surrogatepass")
    while limit and raw[limit] & 0xC0 == 0x80:               # inside a character: back to its first byte
        limit -= 1
    return raw[:limit].decode("utf-8", "surrogatepass")


def chars(text: str) -> int:
    """The characters of a text as it was sent."""
    return len(getattr(text, "raw", text))


def too_large(text: str, max_chars: int) -> str:
    """Why text can't be scanned whole: over maxScanChars, counted without what the plugin added to it (raw), or over Prisma
    AIRS's own limit for a field. Empty when it can."""
    if chars(text) > max_chars:
        return f"over maxScanChars ({chars(text)} characters)"
    if over_bytes(text, MAX_FIELD_BYTES):
        return f"over Prisma AIRS's limit of {MAX_FIELD_BYTES:,} UTF-8 bytes ({len(text)} characters)"
    return ""


def _name(v: str) -> str:
    """A name Prisma AIRS takes as it is: 1 to 100 UTF-8 bytes, no control characters. Empty (left out) when it isn't."""
    v = v.strip()
    return "" if CONTROL_RE.search(v) or over_bytes(v, NAME_BYTES) else v


# ---- the scan -------------------------------------------------------------------------------------------------------

def scan_body(entry: Mapping[str, Any], *, profile: str, app_name: str, app_user: str, agent_id: str,
              agent_version: str, tr_id: str) -> dict:
    """The JSON of one scan request: the entry, the profile (by id when it is a UUID), the metadata and tr_id.

    No value from outside may make Prisma AIRS refuse the request: a user or agent id it would not take is left out, an
    agent version is cut, and tr_id (the gateway's request ID, which some setups take from a client's header) is sent only
    as printable ASCII, cut to 100 characters."""
    meta = {"app_name": APP_PREFIX + app_name, "app_user": _name(app_user) or DEFAULT_USER, "ai_model": "unknown"}
    agent_id, agent_version = _name(agent_id), cut_bytes(agent_version, NAME_BYTES)
    if agent_id:
        meta["agent_meta"] = {"agent_id": agent_id}
        if agent_version:
            meta["agent_meta"]["agent_version"] = agent_version
    body = {}
    if TR_ID_RE.fullmatch(tr_id):
        body["tr_id"] = tr_id[:NAME_BYTES]
    body["ai_profile"] = {"profile_id": profile.lower()} if UUID_RE.match(profile) else {"profile_name": profile}
    body["metadata"] = meta
    body["contents"] = [dict(entry)]
    return body


@dataclass(frozen=True)
class Answer:
    status: Optional[int]
    body: Any
    note: str = ""
    local: str = ""                    # nothing was sent: "request" (the body can't be built) or "key" (the header can't)
    text: str = ""                     # the start of an answer that is not HTTP 200 (a 400's reason)


async def post_scan(client: httpx.AsyncClient, url: str, key: str, body: Mapping[str, Any]) -> Answer:
    """POST one scan within SCAN_TIMEOUT_S in all. Never raises: no answer (refused, reset, too slow, anything) is
    status None with a note; a request that could not be sent at all says why in local."""
    try:
        data = json.dumps(body, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    except Exception as e:                                   # noqa: BLE001 - content Prisma AIRS could not be sent
        return Answer(None, None, f"the scan request could not be built ({type(e).__name__})", local="request")
    try:
        r = await asyncio.wait_for(
            client.post(url, content=data, headers={"x-pan-token": key, "Content-Type": "application/json"},
                        timeout=SCAN_TIMEOUT_S),
            SCAN_TIMEOUT_S)
    except asyncio.TimeoutError:
        return Answer(None, None, f"no answer from Prisma AIRS within {SCAN_TIMEOUT_S:g} s")
    except (UnicodeError, httpx.LocalProtocolError) as e:   # the key is the only header value that varies
        return Answer(None, None, f"the key can't be sent as a header ({type(e).__name__})", local="key")
    except Exception as e:                                   # noqa: BLE001 - every failure to answer is a failure
        return Answer(None, None, f"no answer from Prisma AIRS ({type(e).__name__})")
    try:
        parsed = r.json()
    except Exception:                                        # noqa: BLE001 - a body that isn't JSON is judged below
        parsed = None
    text = ""
    if r.status_code != 200:
        try:
            text = r.text[:2000]
        except Exception:                                    # noqa: BLE001 - a reason is optional
            text = ""
    return Answer(r.status_code, parsed, "", text=text)


@dataclass(frozen=True)
class Judgement:
    outcome: str                       # allow | block | refused | config | failure
    note: str
    status: Optional[int]
    body: Optional[dict]
    message: str = ""                  # a config refusal's client message, when it names a setting
    own: bool = False                  # a failure of the scan request itself, which failOpen does not pass


def _reason(a: Answer) -> str:
    """The text of an answer that is not a verdict. It is only matched: never shown to a client, never logged."""
    if a.text or a.body is None:
        return a.text or ""
    try:
        return json.dumps(a.body, default=str)
    except Exception:                                        # noqa: BLE001 - a reason is optional
        return ""


def judge(a: Answer) -> Judgement:
    s = a.status
    if s is None:
        if a.local == "key":
            return Judgement("config", a.note, None, None, config_message(KEY_ENV))
        if a.local == "request":
            return Judgement("refused", a.note, None, None)
        return Judgement("failure", a.note or "no answer from Prisma AIRS", None, None)
    if s == 400 and "profile" in _reason(a).lower():
        return Judgement("config", "Prisma AIRS did not find the security profile (HTTP 400)", s, None,
                         config_message("currentProfile"))
    if s == 400 and OWN_FIELDS_RE.search(_reason(a)):
        return Judgement("failure", "Prisma AIRS refused the scan request's own fields (HTTP 400)", s, None, own=True)
    if s in (400, 413):
        return Judgement("refused", f"Prisma AIRS refused the content (HTTP {s})", s, None)
    if s in (401, 403):
        return Judgement("config", f"Prisma AIRS rejected the key (HTTP {s})", s, None)
    if s != 200:
        return Judgement("failure", f"Prisma AIRS answered HTTP {s}", s, None)
    b = a.body
    if not isinstance(b, dict):
        return Judgement("failure", "an answer that is not a JSON object", s, None)
    action = b.get("action")
    if action not in ("allow", "block"):
        return Judgement("failure", "an answer with no action", s, b)
    if action == "allow" and (b.get("error") is True or b.get("timeout") is True or b.get("category") in ("error", "timeout")):
        return Judgement("failure", "an allow that reports an error or a time-out", s, b)
    return Judgement(action, "", s, b)


def _flags(obj: Any, prefix: str, out: list) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if v is True and isinstance(k, str) and (prefix + k) not in out:
                out.append(prefix + k)


def _entries(body: Any, which: str) -> list:
    td = body.get("tool_detected") if isinstance(body, dict) else None
    side = td.get(which) if isinstance(td, dict) else None
    ents = side.get("detection_entries") if isinstance(side, dict) else None
    return [e for e in ents if isinstance(e, dict)] if isinstance(ents, list) else []


def detections(body: Any) -> Tuple[str, ...]:
    """Detection names: prompt.<name>, response.<name>, tool_input.<name>, tool_output.<name>, or tool.<name> from the
    summary when there are no entries."""
    if not isinstance(body, dict):
        return ()
    out = []
    _flags(body.get("prompt_detected"), "prompt.", out)
    _flags(body.get("response_detected"), "response.", out)
    ins, outs = _entries(body, "input_detected"), _entries(body, "output_detected")
    for e in ins:
        _flags(e.get("detections"), "tool_input.", out)
    for e in outs:
        _flags(e.get("detections"), "tool_output.", out)
    td = body.get("tool_detected")
    if not ins and not outs and isinstance(td, dict) and isinstance(td.get("summary"), dict):
        _flags(td["summary"].get("detections"), "tool.", out)
    return tuple(out)


def masked_copy(body: Any, side: str) -> Optional[str]:
    """The masked copy Prisma AIRS returned for one side: prompt, tool_input or tool_output; else None."""
    if not isinstance(body, dict):
        return None
    if side == "prompt":
        md = body.get("prompt_masked_data")
        return md["data"] if isinstance(md, dict) and isinstance(md.get("data"), str) else None
    which = {"tool_input": "input_detected", "tool_output": "output_detected"}.get(side)
    for e in _entries(body, which) if which else []:
        md = e.get("masked_data")
        if isinstance(md, dict) and isinstance(md.get("data"), str):
            return md["data"]
    return None
