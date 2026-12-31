"""Turns a policy in the raw style of the portal (quotes, < and line breaks inside the expressions) into well-formed XML. usage: toxml.py <in> <out>"""

import re, sys
from xml.sax.saxutils import escape

t = open(sys.argv[1], encoding="utf-8-sig").read()
out = []
i = 0
import xml.etree.ElementTree as ET

try:
    ET.fromstring(t)
    open(sys.argv[2], "w", encoding="utf-8").write(t)
    print("well-formed as it is")
    sys.exit(0)
except ET.ParseError:
    pass


def end(s, k):  # s[k] is the bracket behind the @; returns the place behind its partner
    pair = {"(": ")", "{": "}"}
    stack = []
    while k < len(s):
        c = s[k]
        if s.startswith("/*", k):
            k = s.index("*/", k) + 2
            continue
        if s.startswith("//", k) and s[k - 1] != ":":
            k = s.index("\n", k)
            continue
        if c == "@" and s[k + 1] == '"':
            k += 2
            while not (s[k] == '"' and s[k + 1] != '"'):
                k += 2 if s[k] == '"' else 1
            k += 1
            continue
        if c == '"':
            k += 1
            while s[k] != '"':
                k += 2 if s[k] == "\\" else 1
            k += 1
            continue
        if c == "'":
            k += 1
            while s[k] != "'":
                k += 2 if s[k] == "\\" else 1
            k += 1
            continue
        if c in "([{":
            stack.append(c)
        elif c in ")]}":
            stack.pop()
            if not stack:
                return k + 1
        k += 1
    raise SystemExit("no end: " + s[k - 200 : k])


while i < len(t):
    if t.startswith("<!--", i):
        j = t.index("-->", i) + 3
        out.append("<!-- -->")
        i = j
        continue
    m = re.compile(r'="(@[({])').match(t, i)
    if m:
        j = end(t, i + 3)
        assert t[j] == '"', t[i : i + 80] + " ... " + t[j - 40 : j + 5]
        out.append('="' + escape(t[i + 2 : j], {'"': "&quot;", "\n": "&#10;"}) + '"')
        i = j + 1
        continue
    m = re.compile(r">(\s*)(@[({])").match(t, i)
    if m:
        j = end(t, m.start(2) + 1)
        out.append(">" + m[1] + escape(t[m.start(2) : j]))
        i = j
        continue
    out.append(t[i])
    i += 1
open(sys.argv[2], "w", encoding="utf-8").write("".join(out))
import xml.etree.ElementTree as ET

print("well-formed,", sum(1 for _ in ET.parse(sys.argv[2]).iter()), "elements")
