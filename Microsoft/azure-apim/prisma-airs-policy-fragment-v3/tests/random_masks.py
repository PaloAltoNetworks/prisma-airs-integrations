#!/usr/bin/env python3
"""Random masks: requests, replies and streams with card numbers in random places, cut at random points. What goes on has to be exactly the original with X's in the places of the cards.
usage: random_masks.py cases <seed> <how many> <out.json> | check <cases.json> <results.json>"""

import base64, json, random, re, sys

CHAT, MSGS, GEM, MCP = (
    "/openai/deployments/gpt-4o/chat/completions",
    "/anthropic/v1/messages",
    "/v1beta/models/gemini-2.5-flash:generateContent",
    "/mcp",
)
b = lambda x: base64.b64encode((x if isinstance(x, str) else json.dumps(x, ensure_ascii=False)).encode()).decode()
un = lambda x: base64.b64decode(x).decode()
CARD = re.compile(r"(?<!\w)\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}(?!\w)")
X = lambda s: CARD.sub(lambda m: "X" * len(m[0]), s)
WORDS = [
    "the",
    "order",
    "4711",
    "Gr\u00fc\u00dfe",
    "\U0001f600",
    "paid",
    "\"quoted\"",
    "C:\\temp",
    "a,b",
    "12/29",
    "1111",
    "4111",
    "{x}",
    "caf\u00e9",
    "\u4ed8\u6b3e",
    "&amp;",
    "line\nbreak",
    "tab\there",
    "1111 1111",
    "end.",
]


def card(r):
    p = ["%04d" % r.randrange(10000) for _ in range(4)]
    return r.choice([" ", "-", ""]).join(p)


def text(r, n=8):
    out = [r.choice(WORDS) if r.random() < 0.8 else card(r) for _ in range(r.randrange(1, n))]
    return "".join(w + r.choice([" ", " ", " ", ", ", ". ", "\n"]) for w in out)


def tree(r, depth=0):  # structured data of a tool
    k = r.random()
    if depth > 2 or k < 0.45:
        return text(r, 5)
    if k < 0.55:
        return r.choice([7, 2.5, True, None, 4711, int("4" + "%015d" % r.randrange(10**15))])
    if k < 0.75:
        return [tree(r, depth + 1) for _ in range(r.randrange(1, 4))]
    return {"k%d" % i: tree(r, depth + 1) for i in range(r.randrange(1, 4))}


def want(x):  # the same with masks
    if isinstance(x, str):
        return X(x)
    if isinstance(x, bool) or x is None:
        return x
    if isinstance(x, (int, float)):
        return "X" * len(str(x)) if isinstance(x, int) and CARD.fullmatch(str(x)) else x
    return [want(y) for y in x] if isinstance(x, list) else {k: want(v) for k, v in x.items()}


def cut(r, s):
    out = []
    i = 0
    while i < len(s):
        n = r.choice([1, 2, 3, 5, 8, 20, 60])
        out.append(s[i : i + n])
        i += n
    return out or [""]


ev = lambda *x, names=False: "".join(("event: %s\n" % y["type"] if names else "") + "data: " + json.dumps(y, ensure_ascii=False) + "\n\n" for y in x)


def make(r, i):
    JS = {"content-type": "application/json"}
    c = {
        "id": "r%d" % i,
        "method": "POST",
        "headers": JS,
        "inbound": {"scanType": "prompt", "scanSystem": "true"},
        "outbound": {"scanType": "response"},
        "base": {"applyDlpMasking": True},
        "airs": "dlp",
    }
    kind = r.choice(["request", "claude request", "reply", "mcp", "chat stream", "claude stream", "mcp stream"])
    c["kind"] = kind
    HI = {"model": "m", "messages": [{"role": "user", "content": "Hello"}]}
    OK = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "Fine."}}]}
    ct = JS
    if kind == "request":
        args = tree(r, 0)
        q = {
            "model": "m",
            "messages": [
                {"role": "system", "content": text(r)},
                {"role": "user", "content": text(r)},
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {"id": "c1", "type": "function", "function": {"name": "f", "arguments": json.dumps({"a": args}, ensure_ascii=False)}}
                    ],
                },
                {"role": "tool", "tool_call_id": "c1", "content": text(r)},
                {"role": "user", "content": [{"type": "text", "text": text(r)}]},
            ],
            "max_tokens": 100,
        }
        c.update(path=CHAT, body=b(q))
        rep = OK
    elif kind == "claude request":
        q = {
            "model": "m",
            "max_tokens": 100,
            "messages": [
                {"role": "user", "content": text(r)},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "f", "input": {"a": tree(r, 0)}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": text(r)}]},
            ],
        }
        c.update(path=MSGS, body=b(q))
        rep = {"content": [{"type": "text", "text": "Fine."}]}
    elif kind == "reply":
        c.update(path=CHAT, body=b(HI))
        rep = {
            "id": "x",
            "created": 1767052800,
            "choices": [
                {
                    "index": k,
                    "message": {
                        "role": "assistant",
                        "content": text(r),
                        "tool_calls": [
                            {"id": "c", "type": "function", "function": {"name": "f", "arguments": json.dumps({"a": tree(r, 1)}, ensure_ascii=False)}}
                        ],
                    },
                    "finish_reason": "stop",
                }
                for k in range(r.randrange(1, 3))
            ],
            "usage": {"prompt_tokens": 1111},
        }
    elif kind.startswith("mcp"):
        c.update(path=MCP, body=b({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "find", "arguments": {"q": "a"}}}))
        rep = {
            "jsonrpc": "2.0",
            "id": 3,
            "result": {"content": [{"type": "text", "text": text(r)} for _ in range(r.randrange(1, 4))], "structuredContent": {"a": tree(r, 0)}},
        }
    if kind == "mcp stream":
        rep = ev({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1, "message": text(r, 3)}}, rep)
        ct = {"content-type": "text/event-stream"}
    if kind == "chat stream":
        c.update(path=CHAT, body=b(dict(HI, stream=True)))
        n = r.randrange(1, 3)
        P = [[(k, p) for p in [""] + cut(r, text(r))] for k in range(n)]
        A = cut(r, json.dumps({"a": tree(r, 1)}, ensure_ascii=False))
        L = []
        while any(P):
            k = r.choice([k for k in range(n) if P[k]])
            L.append(P[k].pop(0))
        rep = (
            ev(
                *[{"id": "x", "choices": [{"index": k, "delta": {"content": p}}]} for k, p in L],
                *[{"id": "x", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": p}}]}}]} for p in A]
            )
            + "data: [DONE]\n\n"
        )
        ct = {"content-type": "text/event-stream"}
    if kind == "claude stream":
        c.update(path=MSGS, body=b(dict(HI, stream=True)))
        T = cut(r, text(r))
        A = cut(r, json.dumps({"a": tree(r, 1)}, ensure_ascii=False))
        rep = ev(
            {"type": "message_start", "message": {"id": "m", "content": []}},
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            *[{"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": p}} for p in T],
            {"type": "content_block_stop", "index": 0},
            {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "t", "name": "f", "input": {}}},
            *[{"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": p}} for p in A],
            {"type": "content_block_stop", "index": 1},
            {"type": "message_stop"},
            names=True
        )
        ct = {"content-type": "text/event-stream"}
    c["reply"] = {"status": 200, "headers": ct, "body": b(rep)}
    return c


data = lambda t: [json.loads(l[6:]) for l in t.split("\n") if l.startswith("data: {")]


def channels(t):  # what a client reads out of a stream
    out = {}
    for d in data(t):
        for ch in d.get("choices") or []:
            out[ch["index"], "text"] = out.get((ch["index"], "text"), "") + (ch["delta"].get("content") or "")
            for tc in ch["delta"].get("tool_calls") or []:
                out[ch["index"], "args"] = out.get((ch["index"], "args"), "") + tc["function"]["arguments"]
        for k in ("text", "partial_json"):
            if k in (d.get("delta") or {}):
                out[d["index"], "args" if k == "partial_json" else k] = (
                    out.get((d["index"], "args" if k == "partial_json" else k), "") + d["delta"][k]
                )
    return out


def opened(x):  # arguments are JSON in a text
    if isinstance(x, dict):
        return {k: json.loads(v) if k == "arguments" and isinstance(v, str) else opened(v) for k, v in x.items()}
    return [opened(y) for y in x] if isinstance(x, list) else x


def good(c, r):
    kind = c["kind"]
    if "request" in kind:
        return opened(json.loads(r["backend"]["body"])) == want(opened(json.loads(un(c["body"]))))
    t, o = r["client"]["body"], un(c["reply"]["body"])
    if kind in ("reply", "mcp"):
        return opened(json.loads(t)) == want(opened(json.loads(o)))
    if kind == "mcp stream":
        return data(t) == [want(d) for d in data(o)]
    A, O = channels(t), channels(o)
    return (
        A.keys() == O.keys()
        and all((json.loads(A[k]) == want(json.loads(O[k])) if k[1] == "args" else A[k] == X(O[k])) for k in O)
        and len(data(t)) == len(data(o))
    )


if __name__ == "__main__":
    if sys.argv[1] == "cases":
        r = random.Random(int(sys.argv[2]))
        json.dump([make(r, i) for i in range(int(sys.argv[3]))], open(sys.argv[4], "w"))
    else:
        import collections

        C = json.load(open(sys.argv[2]))
        R = json.load(open(sys.argv[3]))
        n = collections.Counter()
        shown = 0
        for c, r in zip(C, R):
            has = bool(CARD.search(un(c["body"]) + un(c["reply"]["body"])))
            st = r["ended"]
            if st == "passed":
                try:
                    ok = good(c, r)
                except Exception as e:
                    ok = False
                    r["why"] = "%s %s" % (type(e).__name__, e)
                st = "exactly the original with masks" if ok else "WRONG"
            n[st, c["kind"], "with a card" if has else "without"] += 1
            if st == "WRONG" or st == "policy error" or (st.startswith("stopped") and shown < 12):
                shown += 1
                if shown < 16:
                    print(
                        st,
                        c["kind"],
                        c["id"],
                        r.get("why", ""),
                        r.get("error", ""),
                        "\n   sent:",
                        (un(c["body"]) if "request" in c["kind"] else un(c["reply"]["body"]))[:700].replace("\n", "\\n"),
                        "\n   got: ",
                        (
                            (r["backend"] or {}).get("body", "")
                            if "request" in c["kind"] and st == "WRONG"
                            else (r.get("client") or {}).get("body", "")
                        )[:700].replace("\n", "\\n"),
                    )
        for k, v in sorted(n.items()):
            print(v, *k)
        sys.exit(any(k[0] in ("WRONG", "policy error") for k in n))
