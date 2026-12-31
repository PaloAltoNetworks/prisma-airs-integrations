#!/usr/bin/env python3
"""Every text field of every sample gets a marker, one at a time. The marker has to be in what is sent to Prisma AIRS, or the call has to be stopped. The only exceptions are the ones named in EXPECT_OUT.
usage: leaves.py cases <out.json> | check <cases.json> <results.json>"""

import base64, copy, json, re, sys, pathlib

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import samples as S

MARK = "KESTREL over the tower"
b = lambda x: base64.b64encode(x if isinstance(x, bytes) else x.encode()).decode()
J = lambda x: json.dumps(x, ensure_ascii=False)


def places(x, p=()):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from places(v, p + (k,))
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from places(v, p + (i,))
    elif isinstance(x, str):
        yield p, x


def put(x, p, v):
    x = copy.deepcopy(x)
    y = x
    for k in p[:-1]:
        y = y[k]
    y[p[-1]] = v
    return x


def inner(old):  # JSON in a string: the marker goes into its values
    try:
        j = json.loads(old)
    except ValueError:
        return None
    return [json.dumps(put(j, p, MARK)) for p, _ in places(j)] if isinstance(j, dict) else None


SETTINGS = {
    "model",
    "metadata",
    "user",
    "include",
    "reasoning",
    "mcp_servers",
    "stop",
    "stop_sequences",
    "safetySettings",
    "labels",
    "anthropic_version",
}


def out(name, p, reply):  # what is left out on purpose
    n = [str(x) for x in p]
    last = n[-1]
    if not reply:
        if n[0] in SETTINGS or n[0] in ("system", "instructions", "systemInstruction", "system_instruction"):
            return "a setting or a system message"
        if "headers" in n or last in ("authorization", "authorization_token"):
            return "a secret"
        if last != "role" and n[0] == "messages" and name in ("chat", "messages") and S.REQUESTS[name][1]["messages"][p[1]].get("role") == "system":
            return "a system message"
    else:
        if "logprobs" in n:
            return "the answer once more, token by token"
        if (
            name.startswith("responses")
            and "output" not in n
            and any(x in n for x in ("instructions", "tools", "text", "metadata", "model"))
            and ("response" in n or not name.endswith("stream"))
        ):
            return "an echo of the request"
    return None


def cases():
    res = []
    pol = {"inbound": {"scanType": "prompt"}, "outbound": {"scanType": "response"}}
    js = {"content-type": "application/json"}
    ok = {"status": 200, "headers": js, "body": b("{}")}

    def add(cid, path, body, reply, why, side):
        res.append(dict(id=cid, path=path, headers=js, body=b(J(body)), reply=reply, marker=MARK, side=side, left_out=why, **pol))

    for n, (path, body) in S.REQUESTS.items():
        for p, old in places(body):
            for i, v in enumerate(inner(old) or [MARK]):
                add(
                    "rq %s %s%s" % (n, "/".join(map(str, p)), "#%d" % i if inner(old) else ""),
                    path,
                    put(body, p, v),
                    ok,
                    out(n, p, False) if n in ("chat", "messages") or p[0] != "messages" else None,
                    "request",
                )
    for n, (rq, ct, st, doc) in S.REPLIES.items():
        path, body = S.REQUESTS[rq]
        for p, old in places(doc):
            for i, v in enumerate(inner(old) or [MARK]):
                add(
                    "rp %s %s%s" % (n, "/".join(map(str, p)), "#%d" % i if inner(old) else ""),
                    path,
                    body,
                    {"status": st, "headers": {"content-type": ct}, "body": b(J(put(doc, p, v)))},
                    out(n, p, True),
                    "reply",
                )
    for n, (rq, docs, names) in S.STREAMS.items():
        path, body = S.REQUESTS[rq]
        path = S.GEMS if path == S.GEM else path
        for p, old in places(docs):
            if names and p[-1] == "type" and len(p) == 2:
                continue  # the name of the event itself
            for i, v in enumerate(inner(old) or [MARK if "json" not in old and not old.startswith(("{\"", "en\"")) else None]):
                if v is None:
                    continue
                add(
                    "st %s %s%s" % (n, "/".join(map(str, p)), "#%d" % i if inner(old) else ""),
                    path,
                    dict(body, stream=True) if "messages" in body or "input" in body else body,
                    {
                        "status": 200,
                        "headers": {"content-type": "text/event-stream"},
                        "body": b(S.ev(*put(docs, p, v), names=names) + ("data: [DONE]\n\n" if n == "chat" else "")),
                    },
                    out(n + " stream", p, True),
                    "reply",
                )
    for n, (rq, result) in S.OTHERS.items():
        for p, old in places(result):
            add(
                "mcp %s %s" % (n, "/".join(map(str, p))),
                S.MCP,
                rq,
                {"status": 200, "headers": js, "body": b(J({"jsonrpc": "2.0", "id": 4, "result": put(result, p, MARK)}))},
                out("mcp", p, True),
                "reply",
            )
    return res


if __name__ == "__main__":
    if sys.argv[1] == "cases":
        c = cases()
        json.dump(c, open(sys.argv[2], "w"))
        print(len(c), "places,", sum(1 for x in c if x["left_out"]), "of them left out on purpose")
    else:
        C = {c["id"]: c for c in json.load(open(sys.argv[2]))}
        O = json.load(open(sys.argv[3]))
        import collections

        n = collections.Counter()
        bad = []
        for r in O:
            c = C[r["id"]]
            there = any(MARK in J(s["body"]["contents"]) for s in r["sent"])
            err = r["ended"] == "policy error"
            stop = r["ended"].startswith("stopped")
            k = "ERROR" if err else "scanned" if there else "stopped" if stop else "left out on purpose" if c["left_out"] else "NOT SCANNED"
            if there and c["left_out"]:
                k = "scanned, although it is on the list of exceptions"
            n[k] += 1
            if k in ("ERROR", "NOT SCANNED", "stopped") or k.startswith("scanned,"):
                bad.append((k, r["id"], (r.get("error") or c["left_out"] or "")[:150]))
        print(dict(n))
        lim = int(sys.argv[4]) if len(sys.argv) > 4 else 60
        for x in bad[:lim]:
            print("  %-14s %s  %s" % x)
        sys.exit(1 if any(x[0] in ("ERROR", "NOT SCANNED") for x in bad) else 0)
