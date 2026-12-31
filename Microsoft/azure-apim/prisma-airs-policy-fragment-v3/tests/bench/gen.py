"""Turns every C# expression of APIM policy files into a compiled method, so the real C# compiler and the real Newtonsoft.Json run them.
usage: gen.py <out.cs> <policy or fragment file> [...]        The text of an expression is its key; the runner (Run.cs) reads the same files as XML.
"""

import hashlib, re, sys, xml.etree.ElementTree as ET

out, files = sys.argv[1], sys.argv[2:]
seen, named = {}, {"airs-api": "stub-key"}


def read(p):
    t = open(p, encoding="utf-8-sig").read()
    t = re.sub(r"\{\{([\w-]+)\}\}", lambda m: named.get(m[1].lower(), "nv-" + m[1]), t)
    return ET.fromstring(t)


def take(s):
    s = (s or "").strip()
    if s.startswith("@(") and s.endswith(")"):
        seen.setdefault(s, "return " + s[2:-1] + ";")
    elif s.startswith("@{") and s.endswith("}"):
        seen.setdefault(s, s[2:-1])


for f in files:
    for e in read(f).iter():
        take(e.text)
        for v in e.attrib.values():
            take(v)
with open(out, "w", encoding="utf-8") as f:
    f.write(
        "using System;\nusing System.Collections.Generic;\nusing System.Linq;\nusing System.Text.RegularExpressions;\nusing Newtonsoft.Json;\nusing Newtonsoft.Json.Linq;\npublic static class Expr {\n  public static readonly Dictionary<string, Func<Ctx, object>> All = new Dictionary<string, Func<Ctx, object>>();\n"
    )
    for i, (k, body) in enumerate(seen.items()):
        f.write("  static object E%d(Ctx context) {\n%s\n  }\n" % (i, body.replace("DateTime.UtcNow", "Clock.Now")))  # the simulated clock of Run.cs
    f.write("  static Expr() {\n")
    for i, k in enumerate(seen):
        f.write('    All["%s"] = E%d;\n' % (hashlib.sha256(k.encode()).hexdigest(), i))
    f.write("  }\n}\n")
print(len(seen), "expressions,", sum(map(len, seen)), "characters")
