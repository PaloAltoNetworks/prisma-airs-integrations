#!/usr/bin/env python3
"""The two example policies as they are published, with the fragments they include. usage: policies.py cases <policy> <out.json> | check <policy> <results.json>"""

import base64, json, sys

b = lambda x: base64.b64encode(json.dumps(x).encode()).decode()
JSON = {"content-type": "application/json"}
ALLOW = {"status": 200, "body": {"action": "allow", "error": False, "errors": [], "timeout": False}}
BLOCK = {"status": 200, "body": {"action": "block"}}
EXPIRED = {"status": 401, "body": {}}
BUSY = {"status": 429, "body": {}}
LONG = " ".join("word%05d" % i for i in range(5000))  # three scans
LONGER = " ".join("word%05d" % i for i in range(40000))  # 21 scans


def case(name, question, answer, airs=None, login=None):
    c = {"id": name, "path": "/v1/chat/completions", "headers": JSON, "body": b({"messages": [{"role": "user", "content": question}]})}
    c["reply"] = {"status": 200, "headers": JSON, "body": b({"choices": [{"message": {"content": answer}}]})}
    if airs:
        c["airs"] = airs
    if login:
        c["login"] = login
    return c


# name: (case, how it ends, status, what else has to be true)
profiles = lambda r: [s["body"]["ai_profile"]["profile_name"] for s in r["sent"]]
used = lambda r: [s["token"].replace("Bearer ", "") for s in r["sent"]]
CASES = [
    (case("harmless", "Hello", "Fine."), "passed", 200, lambda r: profiles(r) == ["prompt-profile", "response-profile"]),
    (case("attack in the prompt", "BLOCKME", "Fine."), "stopped in inbound", 403, lambda r: "This contains content" in r["client"]["body"]),
    (
        case("attack in the reply", "Hello", "BLOCKME"),
        "stopped in outbound",
        403,
        lambda r: '{"error":"PRISMA AIRS SECURITY ALERT: RESPONSE BLOCKED","details":{' in r["client"]["body"],
    ),
    (case("no answer from Prisma AIRS", "Hello", "Fine.", ["down"]), "stopped in inbound", 500, lambda r: True),
]
OAUTH = [
    (case("one token for both sections", "Hello", "Fine."), "passed", 200, lambda r: used(r) == ["tok-1", "tok-1"] and len(r["tokens"]) == 2),
    (case("a token that has expired", "Hello", "Fine.", [EXPIRED, ALLOW]), "passed", 200, lambda r: used(r) == ["tok-1", "tok-2", "tok-2"]),
    (case("a new token doesn't help either", "Hello", "Fine.", [EXPIRED]), "stopped in inbound", 500, lambda r: used(r) == ["tok-1", "tok-2"]),
    (
        case("a long text and an expired token", LONG, "Fine.", [EXPIRED] * 3 + [ALLOW]),
        "passed",
        200,
        lambda r: used(r) == ["tok-1"] * 3 + ["tok-2"] * 4,
    ),
    (
        case("a long text, an expired token, then a block", LONG, "Fine.", [EXPIRED] * 3 + [ALLOW, BLOCK, ALLOW]),
        "stopped in inbound",
        403,
        lambda r: used(r) == ["tok-1"] * 3 + ["tok-2"] * 3,
    ),
    (
        case("the token expires between two rounds", LONGER, "Fine.", [ALLOW] * 16 + [EXPIRED] * 5 + [ALLOW]),
        "passed",
        200,
        lambda r: used(r) == ["tok-1"] * 21 + ["tok-2"] * 6,
    ),
    (
        case("the sign-in fails", "Hello", "Fine.", login="fails"),
        "stopped in inbound",
        502,
        lambda r: r["client"]["body"].startswith('{"error":"PRISMA AIRS: AIRS OAuth token fetch failed (HTTP 503).'),
    ),
    (
        case("a busy tenant and an expired token", "Hello", "Fine.", [BUSY, EXPIRED, BUSY, ALLOW]),
        "passed",
        200,
        lambda r: used(r) == ["tok-1"] * 2 + ["tok-2"] * 3,
    ),
]
todo = CASES + (OAUTH if "oauth" in sys.argv[2] else [])
if sys.argv[1] == "cases":
    json.dump([c for c, *_ in todo], open(sys.argv[3], "w"))
else:
    bad = 0
    for r, (c, ended, status, true) in zip(json.load(open(sys.argv[3])), todo):
        ok = r["ended"] == ended and r["client"]["status"] == status and true(r)
        bad += not ok
        if not ok:
            print("FAIL  %s: %s, HTTP %s %s" % (r["id"], r["ended"], (r.get("client") or {}).get("status"), r.get("error", "")))
    print("%s: %d of %d cases as expected" % (sys.argv[2], len(todo) - bad, len(todo)))
    sys.exit(bool(bad))
