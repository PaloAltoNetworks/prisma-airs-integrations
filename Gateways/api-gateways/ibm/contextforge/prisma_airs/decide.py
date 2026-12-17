"""Prisma AIRS for IBM ContextForge: the decision on one judged answer, and the violation a refusal becomes.

The rules, in order: an allow that carries a masked copy is masked (or blocked where the text can't be rewritten); a
block whose detections are all sensitive data becomes a mask when applyDlpMasking is on; after a tool call, a block whose
detections are all the arguments' passes when the arguments were allowed before the call; a failure passes only with
failOpen, content Prisma AIRS could not inspect only with onScanError=allow. Two never pass: a configuration problem, and
a failure of the scan request itself (Judgement.own), because a client could cause one to skip the scan.

What clients see (measured): the violation's reason and description in a tool's error text, its description on /rpc,
with the HTTP status and JSON-RPC code below. Never 503: ContextForge's SSE and WebSocket relays retry 503 and would run
the tool again.
"""
from dataclasses import dataclass
from typing import Optional, Tuple

from cpex.framework import PluginViolation

from .scan import Judgement, detections, masked_copy
from .settings import Settings

KEY_MESSAGE = "Prisma AIRS is not configured correctly, so it refused this request. Prisma AIRS rejected the key."

MESSAGES = {
    ("block", "request"): "Request blocked by Prisma AIRS security policy.",
    ("block", "response"): "Response blocked by Prisma AIRS security policy.",
    ("refused", "request"): "Prisma AIRS could not inspect this request, so it was not forwarded.",
    ("refused", "response"): "Prisma AIRS could not inspect this response, so it was withheld.",
    ("failure", "request"): "Prisma AIRS could not scan this request, so it was not forwarded.",
    ("failure", "response"): "Prisma AIRS could not scan this response, so it was withheld.",
}
REASONS = {"block": "Blocked by Prisma AIRS", "refused": "Not inspected by Prisma AIRS",
           "failure": "Prisma AIRS unavailable", "config": "Prisma AIRS not configured"}
CODES = {"block": "PRISMA_AIRS_BLOCK", "refused": "PRISMA_AIRS_REFUSED", "failure": "PRISMA_AIRS_FAILURE",
         "config": "PRISMA_AIRS_CONFIG"}
HTTP = {"block": 403, "refused": 403, "failure": 500, "config": 500}
JSONRPC = {"block": -32001, "refused": -32001, "failure": -32003, "config": -32003}
# Monitor mode logs each decision by what enforcement would have done.
MONITORED = {"block": "monitored_block", "mask": "mask_not_applied", "failure": "failed_open", "refused": "gap_unenforced",
             "config": "config_unenforced"}


@dataclass(frozen=True)
class Decision:
    outcome: str                       # allow | mask | block | refused | failure | config
    kind: str                          # the refusal's kind, "" when it passes
    note: str
    masked: Optional[str]
    detections: Tuple[str, ...]
    category: str
    scan_id: str
    via: str                           # "", failOpen, onScanError, input-only
    message: str = ""                  # a config refusal's client message that names a setting


def decide(j: Judgement, *, side: str, settings: Settings, can_mask: bool, pre_verdict: Optional[str] = None) -> Decision:
    """side: prompt (prompt text, prompt results, resources), tool_input, tool_output, or definition (never rewritten)."""
    body = j.body if isinstance(j.body, dict) else None
    dets = detections(body)
    outcome, note, via, out_masked = j.outcome, j.note, "", None
    if side == "definition":
        can_mask = False
    masked = masked_copy(body, "tool_output" if side == "definition" else side)
    only_dlp = bool(dets) and all(d.endswith(".dlp") for d in dets)
    if outcome == "allow" and masked is not None:
        if can_mask:
            outcome, out_masked = "mask", masked
        else:
            outcome, note = "block", "Prisma AIRS asked to mask text that can't be rewritten here"
    elif outcome == "block" and masked is not None and settings.apply_mask and only_dlp and can_mask:
        outcome, out_masked = "mask", masked
    if (outcome == "block" and side == "tool_output" and dets and all(d.startswith("tool_input.") for d in dets)
            and pre_verdict in ("allow", "mask")):
        outcome, note, via = "allow", "only the arguments were flagged, and they were allowed before the call", "input-only"
    if outcome == "failure" and settings.fail_open and not j.own:
        outcome, note, via = "allow", "failed open: " + note, "failOpen"
    if outcome == "refused" and settings.on_scan_error == "allow":
        outcome, note, via = "allow", "gap allowed: " + note, "onScanError"
    kind = outcome if outcome in ("block", "refused", "failure", "config") else ""
    category = body.get("category") if body and isinstance(body.get("category"), str) else ""
    scan_id = body.get("scan_id") if body and isinstance(body.get("scan_id"), str) else ""
    return Decision(outcome, kind, note, out_masked, dets, category, scan_id, via, j.message if outcome == "config" else "")


def violation(kind: str, leg: str, message: Optional[str] = None, scan_id: str = "") -> PluginViolation:
    """The violation for a refusal: kind block | refused | failure | config; leg request (before) or response (after).
    message replaces the standard text (a config refusal names the setting; a size refusal says so)."""
    if kind == "config":
        desc = message or KEY_MESSAGE
    else:
        desc = message or MESSAGES[(kind, "response" if leg == "response" else "request")]
    return PluginViolation(reason=REASONS[kind], description=desc, code=CODES[kind],
                           details={"kind": kind, "scan_id": scan_id or ""},
                           http_status_code=HTTP[kind], mcp_error_code=JSONRPC[kind])
