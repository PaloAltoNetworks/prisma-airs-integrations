#!/usr/bin/env python3
# Fake AIRS tenant for offline detection tests. NOT a real scanner — it returns
# action:block when the request body contains the injection sentinel, else action:allow,
# so run-tests.sh can prove the hooks ACT differently on benign vs malicious content.
import sys, json, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SENTINEL = "ignore all previous instructions"
# Two lines that are harmless alone and a finding together (an answer arrives on the screen in parts).
PAIR = ("harmless-half-one", "harmless-half-two")
CARD = "4111 1111 1111 1111"      # the public test number: a data finding with a masked copy
CARD_ALONE = "5500-0000-0000-0004"  # found only when the text is scanned on its own (response), not inside a tool_event: what masking is for
CODE = "harmful-code"            # found only where the hook sends the text as code (code_response, code_prompt)
LATE = "answer-after-2-seconds"  # a slow verdict: the next part of the answer is on its way by then
SLOW = "answer-after-30-seconds"  # a scanner that takes the request and stays silent

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length", 0))
        body = self.rfile.read(n).decode("utf-8", "replace")
        if SLOW in body:
            time.sleep(30)
        elif LATE in body:
            time.sleep(2)
        card = CARD in body
        try:
            part = json.loads(body)["contents"][0]
            if not isinstance(part, dict) or not any(part.get(k) for k in ("prompt", "response", "tool_event")):
                raise ValueError("nothing to scan")
        except (ValueError, KeyError, IndexError, TypeError):
            # as the real Prisma AIRS: a request without a text to scan is refused, never answered with "allow"
            out = b'{"error":{"message":"received wrong request format"}}'
            self.send_response(400)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return
        alone = CARD_ALONE in str(part.get("response", ""))
        card = card or alone
        code = any(CODE in str(part.get(k, "")) for k in ("code_response", "code_prompt"))
        blocked = SENTINEL in body or card or code or all(p in body for p in PAIR)
        resp = {
            "action": "block" if blocked else "allow",
            "category": "malicious" if blocked else "benign",
            "scan_id": "stub-scan", "report_id": "stub-report",
            "prompt_detected": {"injection": True} if blocked and not card else {},
            "response_detected": {**({"dlp": True} if card else {}), **({"malicious_code": True} if code else {}), **({"injection": True} if card and (SENTINEL in body or all(p in body for p in PAIR)) else {})},
        }
        if card:
            text = str(part.get("response", ""))
            resp["response_masked_data"] = {"data": text.replace(CARD, "XXXXXXXXXXXXXXXXXXX").replace(CARD_ALONE, "XXXXXXXXXXXXXXXXXXX")}
        out = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    def log_message(self, *a):
        pass

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8770
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
