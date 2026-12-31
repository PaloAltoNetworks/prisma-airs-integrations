"""Prisma AIRS for IBM ContextForge: the plugin.

One CPEX plugin, PrismaAIRS, that ContextForge runs in its own process (kind plugins.prisma_airs.plugin.PrismaAIRSPlugin).
Before a tool runs it checks the tool's definition (an allow is kept for an hour) and the arguments; after, the arguments
and the result; it checks a prompt's arguments and its rendered messages, and a resource's address and content. Each check
is one Prisma AIRS sync scan. The outcome is allow, a masked copy, or a refusal the gateway enforces (a block, or a refusal
because Prisma AIRS could not inspect or scan it, or because a setting is wrong).

It never raises: anything unexpected is a refusal (fail closed), because a plugin's exception reaches clients as text.
It never fails to load over a setting: a setting it can't read refuses every call and names the setting. It writes one
log line per check on the logger prisma_airs: names, ids and outcomes; never content, keys, tokens, users or profiles.
"""
import asyncio
import json
import logging
import os
import time
from collections import OrderedDict
from dataclasses import replace
from typing import Any, Optional
from urllib.parse import urlsplit

import httpx
from cpex.framework import (Plugin, PluginConfig, PluginContext, PluginResult, PromptPosthookPayload, PromptPosthookResult,
                            PromptPrehookPayload, PromptPrehookResult, ResourcePostFetchPayload, ResourcePostFetchResult,
                            ResourcePreFetchPayload, ResourcePreFetchResult, ToolPostInvokePayload, ToolPostInvokeResult,
                            ToolPreInvokePayload, ToolPreInvokeResult)

from .content import (address_text, args_from_masked, args_texts, args_with_texts, binary_note, definition_text, join_segments,
                      prompt_texts, prompt_with_texts, resource_texts, resource_with_texts, result_from_masked, scan_text,
                      split_masked, tool_input_text, tool_output_text)
from .decide import MONITORED, Decision, decide, violation
from .scan import MAX_FIELD_BYTES, Judgement, chars, cut_bytes, judge, over_bytes, post_scan, scan_body, too_large
from .settings import KEY_ENV, Settings, config_message, read_settings

LOG = logging.getLogger("prisma_airs")
VERSION = "panw-airs-cf1"
DEFINITION_TTL_S = 3600            # a tool definition's allow is kept this long (per definition, profile and endpoint)
DEFINITION_CACHE = 1024            # at most this many kept
# One connection per scan under way: httpx's own limit (100) would make a burst of calls wait for each other, and waiting
# counts against a scan's deadline, so they would be refused although Prisma AIRS answers.
LIMITS = httpx.Limits(max_connections=None, max_keepalive_connections=100)
STATE_INPUT = "prisma_airs.input"  # what the arguments looked like when they left for the server
STATE_VERDICT = "prisma_airs.verdict"
SIZE = {"request": "This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.",
        "response": "This response is larger than Prisma AIRS is set to inspect, so it was withheld."}
NO_BLOCKS = ("transform", "audit", "fire_and_forget")      # the gateway does not enforce a plugin's block in these modes
NO_REWRITES = ("concurrent", "audit", "fire_and_forget")   # nor apply its rewrites in these


def _log(level: int, fields: dict) -> None:
    LOG.log(level, "prisma_airs %s", json.dumps(fields, separators=(",", ":"), ensure_ascii=True, default=str))


def _meta(context: PluginContext, key: str) -> Any:
    md = getattr(context.global_context, "metadata", None)
    return md.get(key) if isinstance(md, dict) else None


def _attr(o: Any, name: str) -> Any:
    return o.get(name) if isinstance(o, dict) else getattr(o, name, None)


def _server_name(context: PluginContext, tool: Any) -> str:
    """The gateway's name for an MCP server; else the host of a REST tool's URL (never its user info); else contextforge."""
    name = _attr(_meta(context, "gateway"), "name")
    if isinstance(name, str) and name.strip():
        return name.strip()[:100]
    url = _attr(tool, "url") if tool is not None else None
    try:
        host = urlsplit(str(url)).netloc.rsplit("@", 1)[-1] if url else ""
    except ValueError:
        host = ""
    return host[:100] if host else "contextforge"


def _user(context: PluginContext) -> str:
    try:
        e = context.user_email
    except Exception:                                        # noqa: BLE001 - no user is the default user
        e = None
    return e if isinstance(e, str) else ""


def _tool_event(method: str, server: str, name: Optional[str] = None, input: Optional[str] = None,
                output: Optional[str] = None) -> dict:
    t = {"metadata": {"ecosystem": "mcp", "method": method, "server_name": server}}
    if name:
        t["metadata"]["tool_invoked"] = str(name)
    if input is not None:
        t["input"] = input
    if output is not None:
        t["output"] = output
    return {"tool_event": t}


def _name(payload: Any) -> str:
    for attr in ("name", "prompt_id"):
        v = getattr(payload, attr, None)
        if isinstance(v, str):
            return v[:200]
    uri = getattr(payload, "uri", None)
    if isinstance(uri, str):
        try:
            return urlsplit(uri).scheme + ":"                 # the scheme only: a resource's address can carry data
        except ValueError:
            return ""
    return ""


def _pass(note: str) -> Decision:
    return Decision("allow", "", note, None, (), "", "", "")


def _verdict(d: Decision) -> str:
    """The before-call verdict kept for after the call. Arguments that a setting let through (failOpen, onScanError) were
    never allowed by Prisma AIRS."""
    return "not scanned" if d.via in ("failOpen", "onScanError") else d.outcome


class PrismaAIRSPlugin(Plugin):
    """Prisma AIRS checks on ContextForge's tool, prompt and resource hooks."""

    def __init__(self, config: PluginConfig) -> None:
        super().__init__(config)
        self._key = (os.environ.get(KEY_ENV) or "").strip()
        try:
            self._settings = read_settings(config.config, bool(self._key))
        except Exception:                                    # noqa: BLE001 - read_settings never raises; a backstop
            self._settings = Settings(problem="config")
        self._transport = None                               # tests replace the HTTP transport
        self._client: Optional[httpx.AsyncClient] = None
        self._client_loop = None
        self._clock = time.monotonic
        self._definitions: "OrderedDict[str, float]" = OrderedDict()
        if not self._settings.ok:
            _log(logging.ERROR, {"v": VERSION, "event": "settings", "problem": self._settings.problem,
                                 "note": "every call is refused until this setting is fixed"})

    async def initialize(self) -> None:
        return None

    async def shutdown(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            try:
                await client.aclose()
            except Exception:                                # noqa: BLE001
                pass

    # ---- the hooks ContextForge calls -------------------------------------------------------------------------------

    async def tool_pre_invoke(self, payload: ToolPreInvokePayload, context: PluginContext) -> ToolPreInvokeResult:
        return await self._guard("tool_pre_invoke", "request", self._tool_pre, payload, context)

    async def tool_post_invoke(self, payload: ToolPostInvokePayload, context: PluginContext) -> ToolPostInvokeResult:
        return await self._guard("tool_post_invoke", "response", self._tool_post, payload, context)

    async def prompt_pre_fetch(self, payload: PromptPrehookPayload, context: PluginContext) -> PromptPrehookResult:
        return await self._guard("prompt_pre_fetch", "request", self._prompt_pre, payload, context)

    async def prompt_post_fetch(self, payload: PromptPosthookPayload, context: PluginContext) -> PromptPosthookResult:
        return await self._guard("prompt_post_fetch", "response", self._prompt_post, payload, context)

    async def resource_pre_fetch(self, payload: ResourcePreFetchPayload, context: PluginContext) -> ResourcePreFetchResult:
        return await self._guard("resource_pre_fetch", "request", self._resource_pre, payload, context)

    async def resource_post_fetch(self, payload: ResourcePostFetchPayload, context: PluginContext) -> ResourcePostFetchResult:
        return await self._guard("resource_post_fetch", "response", self._resource_post, payload, context)

    # ---- the frame: settings, failures, enforcement, the log line ---------------------------------------------------

    async def _guard(self, hook, leg, fn, payload, context):
        t0 = self._clock()
        try:
            if not self._settings.ok:
                d = Decision("config", "config", "settings: " + str(self._settings.problem), None, (), "", "", "")
                return self._finish(hook, leg, "settings", d, None, payload, context, t0, message=self._settings.message)
            return await fn(hook, leg, payload, context, t0)
        except Exception as e:                               # noqa: BLE001 - fail closed, without the exception's text
            try:
                d = Decision("failure", "failure", "the plugin failed: " + type(e).__name__, None, (), "", "", "")
                return self._finish(hook, leg, "check", d, None, payload, context, t0)
            except Exception:                                # noqa: BLE001 - the last backstop
                if self._settings.mode == "monitor":
                    return PluginResult()
                return PluginResult(continue_processing=False, violation=violation("failure", leg))

    def _plugin_mode(self) -> str:
        m = self.mode
        return str(getattr(m, "value", m))

    def _finish(self, hook, leg, part, d: Decision, rewrite, payload, context, t0, scans=0, chars=0, status=None,
                message=None, extra="") -> PluginResult:
        s = self._settings
        pmode = self._plugin_mode()
        outcome, note = d.outcome, d.note
        if message is None and d.message:
            message = d.message
        if outcome == "mask" and rewrite is None:
            outcome, note = "block", "the masked text could not be written back exactly"
        if outcome == "mask" and pmode == "concurrent":
            outcome, note = "block", "the gateway runs this plugin in mode concurrent, which drops rewrites"
        kind = outcome if outcome in ("block", "refused", "failure", "config") else ""
        notes = [x for x in (note, extra) if x]
        if kind and pmode in NO_BLOCKS:
            notes.append(f"the gateway runs this plugin in mode {pmode}, which does not enforce blocks")
        if outcome == "mask" and pmode in NO_REWRITES:
            notes.append(f"the gateway runs this plugin in mode {pmode}, which does not apply rewrites")
        monitor = s.mode == "monitor"
        logged = MONITORED.get(outcome, outcome) if monitor else outcome
        g = context.global_context
        fields = {"v": VERSION, "hook": hook, "part": part, "mode": s.mode, "plugin_mode": pmode, "outcome": logged,
                  "kind": kind, "detections": ",".join(d.detections), "category": d.category, "scan_id": d.scan_id,
                  "airs_status": status if status is not None else "", "chars": chars, "scans": scans,
                  "masked": outcome == "mask" and not monitor, "ms": int((self._clock() - t0) * 1000), "name": _name(payload),
                  "request_id": str(getattr(g, "request_id", "") or ""), "server_id": str(getattr(g, "server_id", "") or ""),
                  "note": "; ".join(notes)}
        if d.via:
            fields["via"] = d.via
        _log(logging.INFO if logged in ("allow", "mask") else logging.WARNING, fields)
        if monitor or outcome == "allow":
            return PluginResult()
        if outcome == "mask":
            return PluginResult(modified_payload=payload.model_copy(update=rewrite))
        return PluginResult(continue_processing=False,
                            violation=violation(kind, leg, message=message if kind in ("config", "refused") else None,
                                                scan_id=d.scan_id))

    def _applies(self, d: Decision, rewrite) -> bool:
        """Whether a mask decision is written for real (enforce mode, a rewrite that fits, a mode that applies it)."""
        return (d.outcome == "mask" and rewrite is not None and self._settings.mode != "monitor"
                and self._plugin_mode() not in NO_REWRITES)

    # ---- Prisma AIRS ------------------------------------------------------------------------------------------------

    def _http(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        if self._client is None or self._client_loop is not loop:
            self._client = httpx.AsyncClient(transport=self._transport, follow_redirects=False, limits=LIMITS)
            self._client_loop = loop
        return self._client

    async def _scan(self, entry: dict, profile: str, context: PluginContext, setting: str = "currentProfile") -> Judgement:
        """One scan under the profile that setting names; a profile Prisma AIRS can't find is refused naming it."""
        s = self._settings
        body = scan_body(entry, profile=profile, app_name=s.app_name, app_user=_user(context), agent_id=s.agent_id,
                         agent_version=s.agent_version, tr_id=str(getattr(context.global_context, "request_id", "") or ""))
        j = judge(await post_scan(self._http(), s.scan_url, self._key, body))
        if j.outcome == "config" and j.status == 400:
            j = replace(j, message=config_message(setting))
        return j

    def _tool_setting(self) -> str:
        s = self._settings
        return "toolProfile" if s.tool_profile != s.profile else "currentProfile"

    def _oversize(self, hook, leg, part, side, text, why, payload, context, t0, extra="", pre_verdict=None):
        """A check of text over a size limit (why) with truncationFailClosed: refused without a scan (onScanError=allow
        lets it pass)."""
        d = decide(Judgement("refused", why, None, None), side=side, settings=self._settings, can_mask=False,
                   pre_verdict=pre_verdict)
        return self._finish(hook, leg, part, d, None, payload, context, t0, 0, chars(text), None, message=SIZE[leg], extra=extra), d

    def _start(self, text) -> str:
        """The start of a text over a size limit, as much as fits, read like any other text."""
        return cut_bytes(scan_text(text.raw[:self._settings.max_scan_chars]), MAX_FIELD_BYTES)

    # ---- definitions ------------------------------------------------------------------------------------------------

    def _cached(self, k: str) -> bool:
        exp = self._definitions.get(k)
        if exp is None:
            return False
        if exp <= self._clock():
            self._definitions.pop(k, None)
            return False
        self._definitions.move_to_end(k)
        return True

    def _remember(self, k: str) -> None:
        self._definitions[k] = self._clock() + DEFINITION_TTL_S
        self._definitions.move_to_end(k)
        while len(self._definitions) > DEFINITION_CACHE:
            self._definitions.popitem(last=False)

    async def _definition(self, hook, payload, context, t0, tool, server) -> Optional[PluginResult]:
        """The tool's definition as a one-tool tools/list, unless this version was allowed in the last hour. A refusal when
        refusals are enforced, else None (the argument check then runs)."""
        s = self._settings
        text, key = definition_text(tool)
        ck = "|".join((key, s.tool_profile, s.endpoint))
        if self._cached(ck):
            return None
        why = too_large(text, s.max_scan_chars)
        if why:
            if s.trunc_fail_closed:
                r, d = self._oversize(hook, "request", "definition", "definition", text, why, payload, context, t0)
                return None if d.outcome == "allow" or not self._enforced() else r
            entry = {"prompt": self._start(text)}
        else:
            entry = _tool_event("tools/list", server, output=text)
        j = await self._scan(entry, s.tool_profile, context, self._tool_setting())
        d = decide(j, side="definition", settings=s, can_mask=False)
        if d.outcome == "allow" and not d.via:
            self._remember(ck)
        r = self._finish(hook, "request", "definition", d, None, payload, context, t0, 1, chars(text), j.status)
        return None if d.outcome == "allow" or not self._enforced() else r

    def _enforced(self) -> bool:
        """Whether a refusal stops the call: enforce mode, in a gateway mode that enforces blocks. When it doesn't (monitor,
        or the permissive switch), the next check still runs, so its masks are applied where the gateway applies them."""
        return self._settings.mode != "monitor" and self._plugin_mode() not in NO_BLOCKS

    # ---- tools ------------------------------------------------------------------------------------------------------

    async def _tool_pre(self, hook, leg, payload, context, t0):
        s = self._settings
        tool = _meta(context, "tool")
        server = _server_name(context, tool)
        if s.check_definitions and tool is not None:
            r = await self._definition(hook, payload, context, t0, tool, server)
            if r is not None:
                return r
        extra = "the gateway gave no tool record: its definition was not checked" if s.check_definitions and tool is None else ""
        args = payload.args or {}
        itext = tool_input_text(args)
        extra = "; ".join(x for x in (extra, binary_note(itext.left) if itext.left else "") if x)
        if not args:
            context.state[STATE_INPUT], context.state[STATE_VERDICT] = "", "allow"
            return self._finish(hook, leg, "arguments", _pass("no arguments to scan"), None, payload, context, t0, extra=extra)
        why = too_large(itext, s.max_scan_chars)
        if why:
            if s.trunc_fail_closed:
                r, d = self._oversize(hook, leg, "arguments", "tool_input", itext, why, payload, context, t0, extra=extra)
                context.state[STATE_INPUT], context.state[STATE_VERDICT] = itext, _verdict(d)
                return r
            entry, side, can = {"prompt": self._start(itext)}, "prompt", False
        else:
            entry, side, can = _tool_event("tools/call", server, name=payload.name, input=itext), "tool_input", True
        j = await self._scan(entry, s.tool_profile, context, self._tool_setting())
        d = decide(j, side=side, settings=s, can_mask=can)
        rewrite = None
        if d.outcome == "mask":
            new = args_from_masked(d.masked, args)
            rewrite = {"args": new} if new is not None else None
        applied = self._applies(d, rewrite)
        context.state[STATE_INPUT] = tool_input_text(rewrite["args"]) if applied else itext
        context.state[STATE_VERDICT] = _verdict(d)
        return self._finish(hook, leg, "arguments", d, rewrite, payload, context, t0, 1, chars(itext), j.status, extra=extra)

    async def _tool_post(self, hook, leg, payload, context, t0):
        s = self._settings
        tool = _meta(context, "tool")
        server = _server_name(context, tool)
        otext, nbin = tool_output_text(payload.result)
        state = context.state if isinstance(context.state, dict) else {}
        itext, pre = state.get(STATE_INPUT), state.get(STATE_VERDICT)
        notes = []
        if itext is None:
            notes.append("no check ran before this call")
        if itext and (chars(itext) + chars(otext) > s.max_scan_chars or over_bytes(itext, MAX_FIELD_BYTES)):
            itext = None
            notes.append("the arguments were left out of this scan (size)")
        if nbin:
            notes.append(binary_note(nbin))
        why = too_large(otext, s.max_scan_chars)
        if why:
            if s.trunc_fail_closed:
                return self._oversize(hook, leg, "result", "tool_output", otext, why, payload, context, t0,
                                      extra="; ".join(notes), pre_verdict=pre)[0]
            entry, side, can = {"prompt": self._start(otext)}, "prompt", False
        else:
            entry = _tool_event("tools/call", server, name=payload.name, input=itext or None, output=otext)
            side, can = "tool_output", True
        j = await self._scan(entry, s.tool_profile, context, self._tool_setting())
        d = decide(j, side=side, settings=s, can_mask=can, pre_verdict=pre)
        rewrite = None
        if d.outcome == "mask":
            new = result_from_masked(d.masked, payload.result)
            rewrite = {"result": new} if new is not None else None
        return self._finish(hook, leg, "result", d, rewrite, payload, context, t0, 1, chars(otext) + chars(itext or ""),
                            j.status, extra="; ".join(notes))

    # ---- text: prompts and resources --------------------------------------------------------------------------------

    async def _text(self, hook, leg, part, values, payload, context, t0, write, extra=""):
        """Scan text segments as a prompt under currentProfile; write(parts) builds the rewrite for a mask (or None)."""
        s = self._settings
        text = join_segments(values)
        if not text:
            return self._finish(hook, leg, part, _pass("nothing to scan"), None, payload, context, t0, extra=extra)
        can, why = True, too_large(text, s.max_scan_chars)
        if why:
            if s.trunc_fail_closed:
                return self._oversize(hook, leg, part, "prompt", text, why, payload, context, t0, extra=extra)[0]
            can = False
        j = await self._scan({"prompt": text if can else self._start(text)}, s.profile, context, "currentProfile")
        d = decide(j, side="prompt", settings=s, can_mask=can)
        rewrite = None
        if d.outcome == "mask":
            parts = split_masked(d.masked, values)
            rewrite = write(parts) if parts is not None else None
        return self._finish(hook, leg, part, d, rewrite, payload, context, t0, 1, chars(text), j.status, extra=extra)

    async def _prompt_pre(self, hook, leg, payload, context, t0):
        pieces = args_texts(payload.args or {})
        left = sum(p.seen.left for p in pieces)

        def write(parts):
            new = args_with_texts(pieces, parts)
            return {"args": new} if new is not None else None
        return await self._text(hook, leg, "arguments", [p.seen for p in pieces], payload, context, t0, write,
                                extra=binary_note(left) if left else "")

    async def _prompt_post(self, hook, leg, payload, context, t0):
        pieces, nbin = prompt_texts(payload.result)

        def write(parts):
            new = prompt_with_texts(payload.result, pieces, parts)
            return {"result": new} if new is not None else None
        return await self._text(hook, leg, "messages", [p.seen for p in pieces], payload, context, t0, write,
                                extra=binary_note(nbin) if nbin else "")

    async def _resource_pre(self, hook, leg, payload, context, t0):
        # For a resource template, the values a client puts in the address go to the MCP server. The hook isn't told whether
        # the address is one the gateway lists, so every address is checked. A masked one would fetch something else: a block.
        return await self._text(hook, leg, "address", [address_text(str(payload.uri))], payload, context, t0, lambda parts: None)

    async def _resource_post(self, hook, leg, payload, context, t0):
        pieces, note, readable = resource_texts(payload.content, payload.uri)
        if not readable:
            d = decide(Judgement("refused", "resource content in a shape the plugin can't read", None, None), side="prompt",
                       settings=self._settings, can_mask=False)
            return self._finish(hook, leg, "content", d, None, payload, context, t0)

        def write(parts):
            new = resource_with_texts(payload.content, pieces, parts)
            return {"content": new} if new is not None else None
        return await self._text(hook, leg, "content", [p.seen for p in pieces], payload, context, t0, write, extra=note)
