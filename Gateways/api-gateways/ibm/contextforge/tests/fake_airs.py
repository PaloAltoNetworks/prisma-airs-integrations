"""A stand-in for the Prisma AIRS scan API, on httpx's own MockTransport: queued answers, recorded requests. The key a
request carries is compared with the expected one and never stored."""
import asyncio
import json
import re

import httpx

ALLOW = {"action": "allow", "category": "benign", "scan_id": "scan-allow", "report_id": "R-allow"}
CARD = re.compile(r"(?<!\w)4111 1111 1111 1111(?!\w)")


class FakeAirs:
    def __init__(self, key="k" * 48):
        self.key = key
        self.queue = []
        self.requests = []
        self.default = (200, ALLOW)
        self.finds_card = False                              # answer as on_the_card() does instead of with the default

    def answer(self, status, body=None, raw=None, headers=None):
        self.queue.append(("answer", status, body, raw, headers))
        return self

    def raise_(self, exc):
        self.queue.append(("raise", exc))
        return self

    def slow(self, seconds, status=200, body=None):
        """An answer that arrives after `seconds` (the plugin's scan deadline should cut it off)."""
        self.queue.append(("slow", seconds, status, ALLOW if body is None else body))
        return self

    def handler(self, request):
        try:
            sent = json.loads(request.content.decode("utf-8"))
        except ValueError:
            sent = None
        self.requests.append({"url": str(request.url), "method": request.method, "json": sent,
                              "key_ok": request.headers.get("x-pan-token") == self.key,
                              "key_len": len(request.headers.get("x-pan-token", "")),
                              "content_type": request.headers.get("content-type"), "ascii": request.content.isascii(),
                              "timeout": request.extensions.get("timeout")})
        default = (200, on_the_card(sent)) if self.finds_card else self.default
        item = self.queue.pop(0) if self.queue else ("answer", default[0], default[1], None, None)
        if item[0] == "raise":
            raise item[1]
        if item[0] == "slow":
            _, seconds, status, body = item

            async def later():
                await asyncio.sleep(seconds)
                return httpx.Response(status, json=body)
            return later()
        _, status, body, raw, headers = item
        if raw is not None:
            return httpx.Response(status, content=raw, headers=headers or {"content-type": "text/html"})
        return httpx.Response(status, json=body, headers=headers)

    @property
    def transport(self):
        return httpx.MockTransport(self.handler)

    def bodies(self):
        return [r["json"] for r in self.requests]


def block(dets=None, side="prompt", masked=None, category="malicious", scan_id="scan-block"):
    """A Prisma AIRS block answer: detections on one side; side is prompt, response, tool_input or tool_output."""
    dets = dets or {"dlp": True}
    b = {"action": "block", "category": category, "scan_id": scan_id, "report_id": "R-block"}
    _fill(b, side, dets, masked)
    return b


def on_the_card(sent):
    """A verdict on the test card: finds it only where it stands free; the masked copy is as long as the text."""
    c = sent["contents"][0]
    event = c.get("tool_event") or {}
    for side, text in (("tool_input", event.get("input")), ("tool_output", event.get("output")), ("prompt", c.get("prompt"))):
        if text and CARD.search(text):
            return block(side=side, masked=CARD.sub("X" * 19, text))
    return ALLOW


def allow_masked(side, masked, dets=None):
    b = dict(ALLOW)
    _fill(b, side, dets or {"dlp": True}, masked)
    return b


def _fill(b, side, dets, masked):
    if side in ("prompt", "response"):
        b[side + "_detected"] = dets
        if masked is not None:
            b[side + "_masked_data"] = {"data": masked}
    else:
        which = "input_detected" if side == "tool_input" else "output_detected"
        entry = {"detections": dets, "tool_invoked": "t"}
        if masked is not None:
            entry["masked_data"] = {"data": masked}
        b["tool_detected"] = {which: {"detection_entries": [entry]}, "summary": {"detections": dets}}
