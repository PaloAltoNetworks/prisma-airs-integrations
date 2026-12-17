"""Prisma AIRS for IBM ContextForge: what each hook sends to Prisma AIRS, and how a masked copy is written back.

Tool arguments, tool results and tool definitions go as raw JSON (measured: Prisma AIRS returns masked copies of raw JSON
with the same shape). Prompts and resources go as pieces of text joined with newlines: each text, and as JSON whatever else
comes with a message or a resource (other items, links, _meta, annotations), which is never rewritten. Encoded payloads
(image and audio data, resource blobs) are read the ways a client could read them (blob_text): bytes that hold text are
scanned as that text and never rewritten, and bytes that are not text are left out as "<binary, N characters>".

The scan gets a text as the model reads it. JSON written here gets a space between an escape and the word or number after it
(scan_json); a text with escapes of its own is followed by the parts around them, read (reread); a data: URL is scanned as the
text it holds, or without the picture or other file in it (_data_url). A masked copy is written back only when it fits exactly:
the same JSON shape, the same lengths and separators, everything that can't be rewritten unchanged, and no mask that only an
added part has; otherwise the caller blocks. A resource in a shape with nothing readable is reported as unreadable, so the
caller can refuse it. Everything here takes time in proportion to the input: it runs on the gateway's only event loop.
"""
import base64
import binascii
import codecs
import hashlib
import json
import math
import re
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple
from urllib.parse import unquote_plus, unquote_to_bytes

Path = Tuple[Any, ...]
# Where a text stands: in a field for encoded data, in what a server sent, or in what a client sent.
SLOT, ANSWER, REQUEST = "slot", "answer", "request"
SMALL = 4096                       # characters of base64: a file a server sent in a text stays as written up to here
# The subtypes that are text, judged whole. An Office file's type contains "xml", but the file is a zip archive.
_TEXT_SUBTYPE = re.compile(
    r"(?:.*\+)?(?:json|xml|yaml|csv)|xml-(?:dtd|external-parsed-entity)|svg|"
    r"(?:x-)?(?:json|xml|yaml|csv|jsonl|jsonlines|ndjson|json-seq|javascript|ecmascript|sh|python|www-form-urlencoded|"
    r"sql|graphql|toml)")

# The charsets a payload is decoded with when its media type names one (in lower case, with hyphens). Character sets only,
# each decoded in linear time: some of the other names Python takes are no character sets (unicode_escape, rot13), and
# punycode's time grows with the square of the input.
CHARSETS = {"utf-8": "utf-8", "utf8": "utf-8", "us-ascii": "ascii", "ascii": "ascii",
            "latin1": "iso-8859-1", "latin-1": "iso-8859-1",
            "utf-16": "utf-16", "utf-16le": "utf-16-le", "utf-16be": "utf-16-be",
            "utf-32": "utf-32", "utf-32le": "utf-32-le", "utf-32be": "utf-32-be",
            "shift-jis": "cp932", "sjis": "cp932", "x-sjis": "cp932", "windows-31j": "cp932", "cp932": "cp932",
            "euc-jp": "euc-jp", "iso-2022-jp": "iso-2022-jp", "gb2312": "gb18030", "gbk": "gb18030", "gb18030": "gb18030",
            "big5": "big5hkscs", "big5-hkscs": "big5hkscs", "euc-kr": "cp949", "ks-c-5601-1987": "cp949", "cp949": "cp949"}
CHARSETS.update({f"iso-8859-{n}": f"iso-8859-{n}" for n in range(1, 17) if n != 12})
CHARSETS.update({f"{p}{n}": f"cp{n}" for p in ("windows-", "cp") for n in range(1250, 1259)})
# Byte order marks. UTF-32's little-endian one starts like UTF-16's.
_MARKS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE, codecs.BOM_UTF32_BE)
_ONE_BYTE = ("ascii", "iso-8859", "cp125")                    # in these, every ASCII byte is its own character
_BEYOND_ASCII = re.compile(r"[^\x00-\x7f\ufffd]")
_NOT_BASE64 = re.compile(r"[^A-Za-z0-9+/]+")
# A space inside a line: words, although their letters pass for base64.
_WORDS = re.compile(r"\S[ \t]+\S")
# A NUL beside every character of a stretch: UTF-16 or UTF-32 read as something narrower.
_ZEROS = re.compile(r"(\0{0,3})([^\0](?:\0{1,3}[^\0]){4,})(\0{0,3})")
_NO_TEXT = re.compile(r"[\x00-\x08\x0e-\x1f\x7f-\x9f\ufffd]")
_RUNS = re.compile(r"[^\x00-\x08\x0e-\x1f\x7f-\x9f\ufffd]{3,}")
# A data: URL, taken apart as URL parsers do it: everything before the first comma is its head, and line breaks don't count.
_DATA_URL = re.compile(r"[\x00- ]*d[\t\n\r]*a[\t\n\r]*t[\t\n\r]*a[\t\n\r]*:([^,]*),", re.I)
# In JSON text: a string in it may hold a backslash or a terminal's sequence, or be a data: URL.
_INSIDE = re.compile(r"\\\\|\\u001b|\x9b|d(?:\\[tnr])*a(?:\\[tnr])*t(?:\\[tnr])*a(?:\\[tnr])*:", re.I)
# How files that are no text start: pictures, sound, films, fonts, documents and archives.
_FILES = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"BM", b"II*\0", b"MM\0*", b"\0\0\1\0", b"\0\0\0", b"ID3", b"\xff\xfb", b"\xff\xf3",
          b"OggS", b"fLaC", b"\x1aE\xdf\xa3", b"wOFF", b"wOF2", b"OTTO", b"\0\1\0\0", b"%PDF", b"PK\3\4", b"\x1f\x8b")
# What a file's base64 can spell: words of one style in a row (IgnoreThis or ignore/this, IGNORE+THIS) and numbers, with the
# letters or digits they need. Nothing here can backtrack far: a run of letters is tried once.
_ROWS = re.compile(r"(?<![a-z])[a-z]*([a-z])\1{4}[a-z]*|(?<![A-Z])[A-Z]*([A-Z])\2{4}[A-Z]*")
_SPELLED = ((re.compile(r"(?:[A-Z][a-z]++|[a-z]{2,}+)(?:[+/]?+(?:[A-Z][a-z]++|[a-z]{2,}+))*+"), 26),
            (re.compile(r"(?<![A-Z])[A-Z]{3,}(?![a-z~])(?:[+/][A-Z]{3,}(?![a-z~]))*"), 17),
            (re.compile(r"[0-9]++(?:[+/][0-9]++)*+"), 13))
AROUND_WORDS = 100                 # characters of the base64 on each side of such words that are scanned with them
# Media types that say nothing by themselves. Any other one that comes with a resource is scanned: a server can write words
# there.
_COMMON_TYPES = frozenset("""
    text/plain text/markdown text/html text/css text/csv text/xml text/javascript application/json application/xml
    application/yaml application/x-yaml application/javascript application/pdf application/zip application/gzip
    application/octet-stream application/msword application/vnd.ms-excel application/vnd.ms-powerpoint
    application/vnd.openxmlformats-officedocument.wordprocessingml.document
    application/vnd.openxmlformats-officedocument.spreadsheetml.sheet
    application/vnd.openxmlformats-officedocument.presentationml.presentation
    image/png image/jpeg image/gif image/webp image/bmp image/tiff image/svg+xml
    audio/mpeg audio/wav audio/x-wav audio/ogg video/mp4 video/webm""".split())
# An escape as JSON text writes it, when the text is walked from left to right: a backslash with what it escapes.
_PAIR = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(.))", re.S)
_LETTERS = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
# A terminal's control sequences, one after the other: ESC [, parameters and a letter, as colours have it; or ESC and what else
# it can start. Neither runs on over a quote: in JSON text, the next string starts there.
_TERMINAL = re.compile(r'(?:\x1b\[[0-?]*[ !#-/]*"?[@-~]|\x1b[ !#-/]*[0-~])+')
# In JSON text: an escape right before a word or a number, and a terminal's sequence right before a number.
_BEFORE_A_WORD = re.compile(r'(?<!\\)((?:\\\\)*\\(?:(?:[bfnrt]|u00[01][0-9a-fA-F](?!\[))(?=[^\s"\\])|'
                    r'u001[bB]\[[0-?]*[ !#-/]*[A-Za-z](?=[0-9])))')
# In any text: an escape to read, on this level or a deeper one (JSON inside JSON doubles the backslashes); and the same or a
# terminal's sequence.
_ESCAPE = re.compile(r'(?<!\\)\\+(?:u[0-9a-fA-F]{4}|[bfnrt](?=[^\s"\\])|/)')
_TO_READ = re.compile(_ESCAPE.pattern + r"|[\x1b\x9b](?=[ -~])")
_SURROGATE = re.compile("[\ud800-\udfff]")
AROUND = 256                       # characters on each side of an escape that are scanned again
LEVELS = 4                         # JSON inside JSON, read level by level
# The optional fields of MCP's messages and resources, under both spellings: empty ones are nothing to scan.
_OPTIONAL = frozenset(("annotations", "meta", "_meta", "name", "title", "description", "mime_type", "mimeType", "size", "icons",
                       "uri", "id", "text", "blob", "last_modified", "lastModified"))


def binary_note(n: int) -> str:
    return f"left out of the scan: {n} binary payload{'' if n == 1 else 's'} (bytes that are not text)"


def _json_value(v: Any) -> str:
    return base64.b64encode(v).decode("ascii") if isinstance(v, (bytes, bytearray)) else str(v)


def _plain(v: Any) -> Any:
    """A JSON-shaped copy: mapping subclasses become dicts, bytes become base64, other values JSON can't carry become text."""
    return json.loads(json.dumps(v, ensure_ascii=False, default=_json_value))


def _set(d: Any, path: Path, v: Any) -> None:
    for p in path[:-1]:
        d = d[p]
    d[path[-1]] = v


# ---- escapes --------------------------------------------------------------------------------------------------------
# JSON's escapes are read before a scan, so a word or a number never runs into the letter of the escape before it, and \uXXXX
# and \/ go as the characters they stand for: the scan gets a text as the model reads it. A terminal's control sequences
# (colours, say) are taken out as a terminal does it, and the text goes with them in it too.

def _character(m: Any) -> str:
    """What an escape stands for; a backslash that escapes nothing stays."""
    return chr(int(m[1], 16)) if m[1] else _LETTERS.get(m[2], m[0])


def _whole(text: str) -> str:
    """A pair of surrogates becomes its character, a lone one U+FFFD."""
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace") if _SURROGATE.search(text) else text


def _unescaped(text: str) -> str:
    """Each escape as what it stands for, and U+009B, a terminal's one-character ESC [, as these two."""
    return _PAIR.sub(_character, text).replace("\x9b", "\x1b[")


def _taken_out(m: Any) -> str:
    """What stays where a terminal's sequences stood: nothing, or a space between a word and a number (or its mask, an X)."""
    before, after = m.string[m.start() - 1:m.start()], m.string[m.end():m.end() + 1]
    return " " if (before.isalpha() or before == "_") and (after.isdigit() or after == "X") else ""


def _on_a_terminal(text: str) -> str:
    """A text without a terminal's sequences."""
    return _TERMINAL.sub(_taken_out, text) if "\x1b" in text else text


def reread(text: str) -> str:
    """The parts of a text around its escapes and a terminal's sequences, with the escapes read as a JSON parser reads them, level
    by level: what each level gives, with the sequences and without them, one after the other and nothing twice. "" when there is
    nothing to read."""
    if "\\" not in text and "\x1b" not in text and "\x9b" not in text:
        return ""
    parts: List[str] = []
    start, stop = 0, -1                                       # of the part that is open
    for m in _TO_READ.finditer(text):
        if m.start() - AROUND > stop:
            if stop >= 0:
                parts.append(text[start:stop])
            start = max(m.start() - AROUND, 0)
        stop = min(m.end() + AROUND, len(text))
    if stop < 0:
        return ""
    # A sequence can end in a digit or a backslash, and one can stand inside an escape: each level is read on from both.
    part = "\n".join(parts + [text[start:stop]])
    whole = part.replace("\x9b", "\x1b[")
    shown = _on_a_terminal(whole)
    readings = {part: None, whole: None, shown: None}
    for _ in range(LEVELS):
        same, whole = shown == whole, _unescaped(whole)
        without = _on_a_terminal(whole)
        shown = without if same else _on_a_terminal(_unescaped(shown))
        readings.update(dict.fromkeys((whole, without, shown)))
        if not _ESCAPE.search(whole) and not _ESCAPE.search(shown):
            break
    return _whole(_lines(*list(readings)[1:]))


class Scan(str):
    """A text for a scan. raw is the same without what is added here to make it legible: maxScanChars counts raw, and a scan of
    the start alone is cut from it. left is how many files it leaves out because they are no text."""
    raw: str
    left: int


def _scan(text: str, raw: str, left: int = 0) -> Scan:
    s = Scan(text)
    s.raw, s.left = raw, left
    return s


def _lines(*parts: str) -> str:
    return "\n".join(p for p in parts if p)


def _made(text: str, place: str, mime_type: Any = None) -> Tuple[str, str, int]:
    """What is scanned for a text: the text itself, or what stands in the place of a data: URL; what is added to the text: the
    parts around its escapes, read again, and what a data: URL holds; and whether a file is left out."""
    instead, added, left = _data_url(text, place, mime_type)
    return (instead, "", left) if instead else (text, _lines(reread(text), added), 0)


def scan_text(text: str, place: str = ANSWER, mime_type: Any = None) -> Scan:
    """What is scanned for a text that a masked copy may be written back to."""
    shown, more, left = _made(text, place, mime_type)
    return _scan(shown + "\n" + more if more else shown, shown, left)


def scan_name(name: str) -> Scan:
    """What is scanned for a name in JSON: itself first, whatever it holds, so that no two names look the same."""
    instead, added, left = _data_url(name)
    more = _lines(reread(name), "" if left else instead, added)
    return _scan(name + "\n" + more if more else name, name)


def unmasked(masked: str, text: str, place: str = ANSWER) -> Optional[str]:
    """The text from the masked copy of scan_text(text, place), without what was added. None when a mask can't be written back:
    one in what stands in a data: URL's place, or one that only the added part has (written back, the text would still hold what
    it covers)."""
    shown, more, _ = _made(text, place)
    if shown is not text:
        return text if masked == shown else None
    if not more:
        return masked
    n = len(text)
    out, part = masked[:n], masked[n + 1:]
    same = _made(out, place)[1]
    if masked[n:n + 1] == "\n" and len(part) == len(more) == len(same) and all(
            c == a or c == b for c, a, b in zip(part, more, same)):
        return out
    return None


def _is_json(text: str) -> bool:
    try:
        json.loads(text.strip().lstrip("\ufeff"), strict=False, parse_int=str, parse_float=str, parse_constant=str)
        return True
    except (ValueError, RecursionError):
        return False


def scan_fixed(text: str) -> Scan:
    """What is scanned for a text that is never rewritten. JSON is read in place, which leaves it JSON and adds next to
    nothing: an escaped slash and a \\uXXXX become their character (a quote and a backslash keep their short escape), and a
    space follows an escape that stands right before a word."""
    def read(m):
        if not m[1]:
            return "/" if m[2] == "/" else m[0]
        c = chr(int(m[1], 16))
        if c in '"\\':
            return "\\" + c
        return m[0] if c < " " else c
    legible = text
    if "\\" in text and _is_json(text):
        # reread() takes a terminal's sequence out; a space behind it here could stand inside a number.
        legible = _BEFORE_A_WORD.sub(lambda m: m[1] if "[" in m[1] else m[1] + " ", _whole(_PAIR.sub(read, text)))
    return _scan(_lines(legible, reread(legible)), text)


# ---- JSON values: tool arguments, results and definitions -----------------------------------------------------------

class _Encoded(Scan):
    """What is scanned in place of an encoded payload, and the payload: never rewritten."""
    payload: str


def _encoded(seen: Scan, payload: str) -> _Encoded:
    e = _Encoded(seen)
    e.raw, e.left, e.payload = seen.raw, seen.left, payload
    return e


def _walk(v: Any, name: Any, value: Any) -> Any:
    """A JSON value with name() applied to every name in it and value() to every string."""
    if isinstance(v, str):
        return value(v)
    if isinstance(v, dict):
        return {name(k): _walk(x, name, value) for k, x in v.items()}
    return [_walk(x, name, value) for x in v] if isinstance(v, list) else v


def _json(v: Any, place: str) -> Scan:
    """JSON for a scan, before spaces go in: each string and name in it as it is scanned."""
    text = json.dumps(v, ensure_ascii=False)
    if not _INSIDE.search(text):
        return _scan(text, text)
    left: List[int] = []

    def value(s):
        if not isinstance(s, Scan):
            s = scan_text(s, place)
            left.append(s.left)
        return s
    seen = _walk(v, scan_name, value)
    raw = _walk(seen, lambda k: k.raw, lambda s: s.raw)
    return _scan(json.dumps(seen, ensure_ascii=False), json.dumps(raw, ensure_ascii=False), sum(left))


def scan_json(v: Any, place: str = ANSWER) -> Scan:
    """JSON for a scan: what each string holds is read, and a space follows each escape that stands right before a word."""
    text = _json(v, place)
    return _scan(_BEFORE_A_WORD.sub(r"\1 ", text), text.raw, text.left)


def _put_back(masked: Any, plain: Any, place: str) -> Any:
    """plain with the masks of the masked copy of its scan. Raises ValueError when the copy doesn't have the same shape and
    names, when a value that is no string differs, or when a mask can't be written back."""
    if isinstance(plain, dict):
        if isinstance(masked, dict) and masked.keys() == {scan_name(k) for k in plain}:
            return {k: _put_back(masked[scan_name(k)], v, place) for k, v in plain.items()}
    elif isinstance(plain, list):
        if isinstance(masked, list) and len(masked) == len(plain):
            return [_put_back(m, v, place) for m, v in zip(masked, plain)]
    elif isinstance(plain, _Encoded):
        if isinstance(masked, str) and masked == plain:
            return plain.payload
    elif isinstance(plain, str):
        text = unmasked(masked, plain, place) if isinstance(masked, str) else None
        if text is not None:
            return text
    elif type(masked) is type(plain) and masked == plain:
        return plain
    raise ValueError("the masked copy does not fit")


def _from_masked(masked: Any, plain: Any, place: str) -> Any:
    """plain with the masks of the masked copy of scan_json(plain, place), or None when it doesn't fit exactly."""
    text = _json(plain, place)
    spaces = [m.end() + i for i, m in enumerate(_BEFORE_A_WORD.finditer(text))]                     # where scan_json put them
    try:
        if spaces:
            if len(masked) != len(text) + len(spaces) or any(masked[i] != " " for i in spaces):
                return None
            masked = "".join(masked[a:b] for a, b in zip([0] + [i + 1 for i in spaces], spaces + [len(masked)]))
        return _put_back(json.loads(masked), plain, place)
    except (ValueError, TypeError):
        return None


def tool_input_text(args: Optional[Mapping[str, Any]]) -> Scan:
    return scan_json(_plain(args if args is not None else {}), REQUEST)


def args_from_masked(masked: str, original: Optional[Mapping[str, Any]]) -> Optional[dict]:
    """The masked arguments, when the masked JSON fits them exactly; else None."""
    out = _from_masked(masked, _plain(original if original is not None else {}), REQUEST)
    return out if isinstance(out, dict) else None


# ---- encoded payloads -----------------------------------------------------------------------------------------------

def _is_text_type(mt: Any) -> bool:
    """Whether a media type names text: text/*, a +json, +xml, +yaml or +csv suffix, or one of the subtypes above."""
    mt = "".join(str(mt or "").lower().split(";")[0].split())
    return mt.startswith("text/") or bool(_TEXT_SUBTYPE.fullmatch(mt.split("/", 1)[-1]))


def _charset(mt: Any) -> str:
    for part in str(mt or "").split(";")[1:]:
        k, _, v = part.partition("=")
        if k.strip().lower() == "charset" and v.strip():
            return v.strip().strip("\"'").lower().replace("_", "-")
    return ""


def _utf16(raw: bytes) -> List[str]:
    """UTF-16 in the order its byte order mark names, or in both."""
    if raw.startswith(_MARKS[0]):
        return ["utf-16-le"]
    return ["utf-16-be"] if raw.startswith(_MARKS[1]) else ["utf-16-le", "utf-16-be"]


def _codecs(mt: Any, raw: bytes) -> List[str]:
    """The codecs for the charset a media type names, when it is one of CHARSETS."""
    named = CHARSETS.get(_charset(mt))
    return _utf16(raw) if named == "utf-16" else ["utf-32-le", "utf-32-be"] if named == "utf-32" else [named] if named else []


def _joined(m: Any) -> str:
    """The letters of a stretch on a line of their own. In the middle of plain text, the one at either end can belong to the
    stretch or to the text beside it: both."""
    s = m[2].replace("\0", "")
    return f"\n{s}\n" if m[1] or m[3] else f"{s[0]}\n{s[:-1]}\n{s[1:]}\n{s[-1]}"


def _clean(text: str) -> str:
    """A decoded text without its byte order mark, a stretch of UTF-16 or UTF-32 in it as its letters. Any other NUL parts two
    texts, and stays."""
    text = text.lstrip("\ufeff")
    return _ZEROS.sub(_joined, text).strip("\n") if "\0" in text else text


def _garbled(text: str) -> bool:
    """Whether more than a tenth of a text are characters nobody reads: bytes that were no text in this reading."""
    return len(_NO_TEXT.findall(text)) * 10 > len(text)


def _is_utf8(raw: bytes) -> bool:
    try:
        raw.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def _readable(text: str) -> str:
    """A text, or only its readable stretches when it is garbled."""
    return " ".join(_RUNS.findall(text)) if _garbled(text) else text


def _texts(raw: bytes, mime_type: Any) -> List[str]:
    """Every text a client could read in these bytes; none for bytes that are not text. Valid UTF-8, and bytes with a UTF-16
    or UTF-32 byte order mark, are text whatever the media type says. Under a text type, the charset it names is read too, and
    bytes that are not UTF-8 throughout are read as a lenient client reads them. A mark, or NULs, can mean UTF-16 or UTF-32, or
    stand at the start of something else: both are read."""
    mark, text_type = raw.startswith(_MARKS), _is_text_type(mime_type)
    names = _codecs(mime_type, raw) if text_type else []
    out: List[str] = []
    try:
        out.append(_clean(raw.decode("utf-8")))
    except UnicodeDecodeError:
        loose = raw.decode("utf-8", "replace") if mark or text_type else ""
        if mark:
            out.append(_readable(_clean(loose)).strip("\ufffd\n"))
        elif _BEYOND_ASCII.search(loose):
            out.append(_clean(loose))
        elif text_type and not (names and all(n.startswith(_ONE_BYTE) for n in names)):
            out.append(_clean(raw.decode("latin-1")))
    if mark or (out and b"\0" in raw):
        names += [n for n in _utf16(raw) if n not in names]
    return out + [_clean(raw.decode(n, "replace")) for n in names]


def _b64(s: str) -> Tuple[List[bytes], bool]:
    """Base64 read the way clients read it (whitespace ignored, standard or URL-safe letters, padding optional), and whether it
    is written as base64 at all. Lenient decoders skip any other character; some stop at the first padding, some go on after
    it: both readings."""
    t = "".join(s.split()).rstrip("=").replace("-", "+").replace("_", "/")
    parts = [_NOT_BASE64.sub("", x) for x in t.split("=")]
    raws = [binascii.a2b_base64(x + "=" * (-len(x) % 4)) for x in (x[:-1] if len(x) % 4 == 1 else x for x in parts)]
    good = not _NOT_BASE64.search(t) and len(t) % 4 != 1 and not _WORDS.search(s)
    return raws[:1] + ([b"".join(raws)] if len(raws) > 1 else []), good


def _loose(raws: Sequence[bytes], mime_type: Any) -> List[str]:
    """The texts in what lenient decoders make of something that may not be base64 at all: nothing that only looks like one."""
    out: List[str] = []
    for raw in raws:
        texts = _texts(raw, mime_type) if len(raw) > 5 else []
        if texts and _is_utf8(raw):                           # text by its bytes: only what nobody reads in it goes
            out.append(_readable(texts.pop(0)))
        out += [x for x in texts if not _garbled(x)]
    return out


def _read(texts: Sequence[str], depth: int = 1) -> Scan:
    """These texts for a scan, each once and one after the other; none of them is ever rewritten. One that is a data: URL itself
    is read too, depth times at most."""
    seen, raw, left = [], [], 0
    for x in dict.fromkeys(texts):
        instead, added, file = _data_url(x, depth=depth) if depth else ("", "", 0)
        seen.append(_lines(instead or scan_fixed(x), added))
        raw.append(instead or x)
        left += file
    return _scan(_lines(*seen), _lines(*raw), left)


def _row(m: Any) -> str:
    """Five equal letters in a row are a file's zeros: the run they stand in is no word. A capital before a small letter begins
    the next one."""
    if m[1]:
        return "~" * len(m[0])
    keep = m.string[m.end():m.end() + 1].islower()
    return "=" * (len(m[0]) - keep) + m[0][-1] * keep


def _sayable(w: str) -> bool:
    """Whether letters can be words: some vowels, no six consonants in a row, hardly any pair that languages don't write, and no
    short pattern over and over, as the tables and flat colours of a picture make."""
    again = sum(a == w[i] or (i > 3 and a == w[i - 4]) for i, a in enumerate(w[4:]))
    return (0.25 < len(re.findall("[aeiouy]", w, re.I)) / len(w) < 0.6 and again < 0.4 * len(w)
            and not re.search("[^aeiouy+/]{6}", w, re.I) and len(re.findall("aa|ii|uu|q(?!u)", w, re.I)) < 2)


def _spelled(s: str) -> str:
    """The words and numbers that a file's base64 spells. Where a file's base64 stands in a text, a model is shown its letters, so
    the words they spell are scanned inside their stretch of the base64. Chance makes such words too, more of them in a larger
    file, so they must be longer there. Of 2,354 ordinary pictures scanned this way, 34 were blocked (1.4%)."""
    longer = max(0, int(1.36 * math.log2(len(s) / 50000) + 0.5)) if s else 0
    whole, found = _ROWS.sub(_row, s), []
    for pattern, least in _SPELLED:
        for m in pattern.finditer(whole):
            w = m[0]
            if len(w) >= least and (least == 13 or len(w) >= least + longer):
                size = len(w) - w.count("+") - w.count("/")
                if size >= least if least == 13 else size >= least + longer and _sayable(w):
                    found.append((max(m.start() - AROUND_WORDS, 0), m.end() + AROUND_WORDS))
    out: List[List[int]] = []
    for start, end in sorted(found):
        if out and start <= out[-1][1]:
            out[-1][1] = end
        else:
            out.append([start, end])
    return "\n".join(s[start:end] for start, end in out)


def _data_url(text: str, place: str = ANSWER, mime_type: Any = None, depth: int = 2) -> Tuple[str, str, int]:
    """For a data: URL: what is scanned in its place ("" when it is scanned as written), what is added to it, and whether it is a
    file that is left out. mime_type is that of the slot it stands in, which may say text where the URL doesn't.

    It is read as URL parsers read it (%XX, odd heads, a fragment) and as lenient base64 decoders do. Proper base64 of a text is
    scanned as that text, and proper base64 of a file that holds no text as a placeholder. Outside a slot, a model is shown the
    letters, so the file has to start like one of a known kind and be written as files are (no - or _), the words its letters
    spell are scanned too, and a small one that a server sent stays as written. Anything else is scanned as written, followed by
    the texts it could hold."""
    m = _DATA_URL.match(text)
    if not m:
        return "", "", 0
    head, data = text[:m.end()], text[m.end():]
    raw = unquote_to_bytes(data.partition("#")[0])
    letters = raw.decode("latin-1")
    raws, good = _b64(letters)
    own = m[1].strip()
    types = ["text/plain" + own if own[:1] in ("", ";") else own]                          # the type of a URL without one
    types += [mime_type] if _is_text_type(mime_type) else []
    found = [x for kind in types for x in _loose(raws, kind)]
    if good and "#" not in data and re.search(r";\s*base64\s*$", re.sub(r"[\t\n\r]", "", own), re.I):
        wordy = re.search("[-_]", letters)
        words = "" if place == SLOT else data if wordy else _spelled("".join(letters.split()))
        if found and _is_utf8(raws[0]) and not _garbled(raws[0].decode("utf-8")):
            return _lines(head + _read(found, depth - 1), words, reread(head)), "", 0
        if not found and (place == SLOT or raws[0].startswith(_FILES) and not wordy):
            if place == ANSWER and len(data) <= SMALL:
                return "", "", 0
            return _lines(f"{head}<binary, {len(data)} characters>", words, reread(head)), "", 1
    found += [x for kind in types for x in _texts(raw, kind)]
    return "", str(_read([x for x in found if x not in text], depth - 1)), 0


def blob_text(blob: Any, mime_type: Any = None) -> Optional[Scan]:
    """What is scanned for an encoded payload (an upstream's base64 string, or ContextForge's own bytes): each text a client
    could read in it, once, joined with newlines. None for bytes that are not text. A string that isn't written as base64 is
    scanned as written, too, and a data: URL is read as one."""
    if isinstance(blob, (bytes, bytearray)):
        out = _texts(bytes(blob), mime_type)
    elif isinstance(blob, str) and _DATA_URL.match(blob):
        return scan_text(blob, SLOT, mime_type)
    elif isinstance(blob, str):
        raws, good = _b64(blob)
        out = _texts(raws[0], mime_type) if good else [blob] + _loose(raws, mime_type)
    else:
        return None
    return _read(out) if out else None


# ---- tool results ---------------------------------------------------------------------------------------------------

class Slot(NamedTuple):
    """An encoded payload in a content item: where it is, and what is scanned in its place."""
    path: Path
    seen: _Encoded


def _slot(path: Path, v: str, mime: Any) -> Slot:
    seen = blob_text(v, mime)
    if seen is None:
        seen = _scan(f"<binary, {len(v)} characters>", f"<binary, {len(v)} characters>", 1)
    return Slot(path, _encoded(seen, v))


def _named(d: Mapping[str, Any], *names: str) -> List[str]:
    """The names in d that are one of these in any letter case: some clients match names without it."""
    return [k for k in d if isinstance(k, str) and k.casefold() in names]


def _mime(d: Mapping[str, Any]) -> Any:
    return d.get("mimeType") or next((d[k] for k in _named(d, "mimetype", "mime_type") if d[k]), None)


def _item_slots(item: Any, path: Path) -> List[Slot]:
    """The encoded payloads in one content item at path: an image's or an audio clip's data, a resource's blob."""
    if not isinstance(item, dict):
        return []
    kinds = [item[k] for k in _named(item, "type")]
    out = [(path, item, k) for k in _named(item, "data")] if "image" in kinds or "audio" in kinds else []
    if "resource" in kinds:
        for p, r in [(path, item)] + [(path + (k,), item[k]) for k in _named(item, "resource")]:
            out += [(p, r, k) for k in _named(r, "blob")] if isinstance(r, dict) else []
    return [_slot(p + (k,), d[k], _mime(d)) for p, d, k in out if isinstance(d[k], str)]


def _slots(d: Any) -> List[Slot]:
    content = d.get("content") if isinstance(d, dict) else None
    return [s for i, item in enumerate(content) for s in _item_slots(item, ("content", i))] if isinstance(content, list) else []


def _marked(result: Any) -> Tuple[Any, int]:
    """The plain result with its encoded payloads replaced by what is scanned for them, and how many of those were left
    out."""
    plain = _plain(result if result is not None else {})
    slots = _slots(plain)
    for s in slots:
        _set(plain, s.path, s.seen)
    return plain, sum(s.seen.left for s in slots)


def tool_output_text(result: Any) -> Tuple[Scan, int]:
    """The result as raw JSON, each encoded payload replaced by the text it holds or a placeholder; and the number of payloads
    left out."""
    plain, nbin = _marked(result)
    text = scan_json(plain)
    return text, nbin + text.left


def result_from_masked(masked: str, original: Any) -> Optional[dict]:
    """The masked result, when it fits exactly and is a result the gateway uses (a dict with content); else None."""
    plain, _ = _marked(original)
    return _from_masked(masked, plain, ANSWER) if isinstance(plain, dict) and "content" in plain else None


# ---- text segments (prompt arguments, prompt messages, resources) ---------------------------------------------------

def join_segments(values: Sequence[str]) -> Scan:
    return _scan("\n".join(values), "\n".join(getattr(v, "raw", v) for v in values))


def split_masked(masked: Any, values: Sequence[str]) -> Optional[List[str]]:
    """The masked text cut back into the segments, when it has the same total length and the separating newlines are
    where they were; else None."""
    if not isinstance(masked, str):
        return None
    if len(masked) != sum(len(v) for v in values) + max(len(values) - 1, 0):
        return None
    out, pos = [], 0
    for i, v in enumerate(values):
        out.append(masked[pos:pos + len(v)])
        pos += len(v)
        if i < len(values) - 1:
            if masked[pos] != "\n":
                return None
            pos += 1
    return out


# ---- prompts and resources ------------------------------------------------------------------------------------------

class Piece(NamedTuple):
    """One text of a rendered prompt or a resource, what is scanned for it, and where a masked copy is written back: None for
    what can't be rewritten (the text of an encoded payload, and as JSON whatever else comes with a message or a
    resource)."""
    path: Optional[Path]
    text: str
    seen: Scan
    place: str = ANSWER


def _text(path: Path, text: str, place: str = ANSWER) -> Piece:
    return Piece(path, text, scan_text(text, place), place)


def _beside(d: Mapping[str, Any], *taken: str) -> dict:
    """What d holds beside the fields already taken; optional fields that are empty are nothing to scan."""
    return {k: v for k, v in d.items() if k not in taken and not (k in _OPTIONAL and v in (None, {}, []))}


def _as_json(v: Any) -> Piece:
    return Piece(None, v, _read([v])) if isinstance(v, str) else Piece(None, "", scan_json(v))


def _rewritten(pieces: Sequence[Piece], parts: Sequence[str]) -> Optional[List[str]]:
    """The text of each piece from its part of a masked copy; None when a mask can't be written back."""
    out: List[str] = []
    for p, part in zip(pieces, parts):
        text = unmasked(part, p.text, p.place) if p.path is not None else p.text if part == p.seen else None
        if text is None:
            return None
        out.append(text)
    return out


def args_texts(args: Mapping[str, Any]) -> List[Piece]:
    """A prompt's arguments: each name (which can't be rewritten) and its value. ContextForge forwards a gateway prompt's
    whole argument map upstream, names included."""
    return [p for k, v in args.items()
            for p in (Piece(None, str(k), scan_name(str(k))), _text((k,), v if isinstance(v, str) else str(v), REQUEST))]


def args_with_texts(pieces: Sequence[Piece], parts: Sequence[str]) -> Optional[dict]:
    """The arguments with their masked values; None when a mask can't be written back."""
    texts = _rewritten(pieces, parts)
    return None if texts is None else {p.path[0]: t for p, t in zip(pieces, texts) if p.path is not None}


def _prompt_value(result: Any) -> Any:
    return _plain(result.model_dump() if hasattr(result, "model_dump") else result)


def _message(m: Any, path: Path) -> Tuple[List[Piece], int]:
    """One prompt message: its text (or an embedded resource's), then the rest of it as JSON when there is any, each encoded
    payload replaced as in a tool result; and the number of payloads left out."""
    if not isinstance(m, dict):
        return ([] if m is None else [_as_json(m)]), 0
    out: List[Piece] = []
    rest = _beside(m, "content", *(("role",) if m.get("role") in ("user", "assistant") else ()))
    c, nbin = m.get("content"), 0
    for item in c if isinstance(c, list) else [c]:
        for s in _item_slots(item, ()):
            _set(item, s.path, s.seen)
            nbin += s.seen.left
    if isinstance(c, dict):
        r = c.get("resource") if c.get("type") == "resource" else None
        if isinstance(r, dict) and isinstance(r.get("text"), str):
            out.append(_text(path + ("content", "resource", "text"), r["text"]))
            c = dict(_beside(c, "resource"), resource=_beside(r, "text"))
        elif isinstance(c.get("text"), str):
            out.append(_text(path + ("content", "text"), c["text"]))
            c = _beside(c, "text", *(("type",) if c.get("type") == "text" else ()))
        else:
            c = _beside(c)
    if c not in (None, {}):
        rest["content"] = c
    return out + ([_as_json(rest)] if rest else []), nbin


def prompt_texts(result: Any) -> Tuple[List[Piece], int]:
    """The pieces of a rendered prompt (each message, then the description, then anything else), and the number of binary
    payloads left out. A result in another shape is scanned as it is."""
    d = _prompt_value(result)
    if not isinstance(d, dict):
        return ([] if d is None else [_as_json(d)]), 0
    out: List[Piece] = []
    nbin, msgs, desc = 0, d.get("messages"), d.get("description")
    for i, m in enumerate(msgs if isinstance(msgs, list) else []):
        pieces, n = _message(m, ("messages", i))
        out += pieces
        nbin += n
    if isinstance(desc, str) and desc:
        out.append(_text(("description",), desc))
    rest = _beside(d, *(("messages",) if isinstance(msgs, list) else ()), *(("description",) if isinstance(desc, str) else ()))
    if rest:
        out.append(_as_json(rest))
    return out, nbin + sum(p.seen.left for p in out)


def prompt_with_texts(result: Any, pieces: Sequence[Piece], parts: Sequence[str]) -> Optional[dict]:
    """The rendered prompt as a plain dict (the gateway validates it back into its model) with the masked parts written
    back; None when a mask can't be."""
    d, texts = _prompt_value(result), _rewritten(pieces, parts)
    if not isinstance(d, dict) or texts is None:
        return None
    try:
        for p, t in zip(pieces, texts):
            if p.path is not None:
                _set(d, p.path, t)
    except (KeyError, IndexError, TypeError):
        return None
    return d


def address_text(uri: str) -> Scan:
    """A resource's address as the client sent it and, when that differs, as a server reads it (percent-decoded)."""
    return join_segments([scan_text(x, REQUEST) for x in dict.fromkeys((uri, unquote_plus(uri)))])


def _rfield(o: Any, name: str) -> Any:
    return o.get(name) if isinstance(o, Mapping) else getattr(o, name, None)


def _rhas(o: Any, name: str) -> bool:
    return name in o if isinstance(o, Mapping) else hasattr(o, name)


def _common_type(v: str) -> bool:
    base, _, param = v.partition(";")
    key, _, label = param.partition("=")
    return base.strip().lower() in _COMMON_TYPES and (not param.strip() or (
        key.strip().lower() == "charset" and label.strip().strip("\"'").lower().replace("_", "-") in CHARSETS))


def _with_resource(content: Any, uri: str) -> dict:
    """What comes with a resource beside its text or blob: _meta, annotations, an address other than the one asked for, a
    media type that isn't a common one. An ordinary resource has none. A value is left out only when it is exactly the
    ordinary one, never for its name or its form."""
    if isinstance(content, Mapping):
        d = {k: v for k, v in content.items() if k not in ("text", "blob")}
    elif hasattr(content, "model_dump"):
        d = content.model_dump(exclude={"text", "blob", "id"})          # ContextForge's own id, which no client gets
    else:
        d = {k: v for k, v in getattr(content, "__dict__", {}).items() if k not in ("text", "blob")}
    ordinary = {"type": lambda v: v == "resource", "uri": lambda v: v == str(uri),
                "mime_type": _common_type, "mimeType": _common_type}
    return _beside({k: v for k, v in _plain(d).items() if not (k in ordinary and isinstance(v, str) and ordinary[k](v))})


def resource_texts(content: Any, uri: str) -> Tuple[List[Piece], str, bool]:
    """(pieces, a note for bytes left out, readable) for a resource read from uri: its text, the text its blob holds, then
    what comes with it. A model or a mapping is read alike. readable is False for content with no text or blob to read (a
    list, a number, an unknown object): the caller refuses it rather than pass it unscanned."""
    if content is None:
        return [], "", True
    if isinstance(content, str):
        return _resource([_text((), content)], 0)
    if isinstance(content, (bytes, bytearray)):
        t = blob_text(content)
        return _resource([Piece(None, t, t)], 0) if t is not None else _resource([], 1)
    if not (_rhas(content, "text") or _rhas(content, "blob")):
        return [], "", False
    text, blob = _rfield(content, "text"), _rfield(content, "blob")
    if not (text is None or isinstance(text, str)) or not (blob is None or isinstance(blob, (str, bytes, bytearray))):
        return [], "", False
    pieces, left = [], 0
    if isinstance(text, str):
        pieces.append(_text(("text",), text))
    if blob is not None:
        t = blob_text(blob, _rfield(content, "mime_type") or _rfield(content, "mimeType"))
        if t is None:
            left = 1
        else:
            pieces.append(Piece(None, t, t))
    rest = _with_resource(content, uri)
    for k in _named(rest, "blob"):                           # a blob under another spelling of its name
        if isinstance(rest[k], str):
            rest[k] = _slot((k,), rest[k], _mime(rest)).seen
            left += rest[k].left
    return _resource(pieces + ([_as_json(rest)] if rest else []), left)


def _resource(pieces: List[Piece], left: int) -> Tuple[List[Piece], str, bool]:
    """A readable resource: its pieces, and the note for the files left out of them."""
    left += sum(p.seen.left for p in pieces)
    return pieces, binary_note(left) if left else "", True


def resource_with_texts(content: Any, pieces: Sequence[Piece], parts: Sequence[str]) -> Any:
    """The resource with its masked text; None when a mask can't be written back (one in a blob, or in anything else that came
    with the text)."""
    texts = _rewritten(pieces, parts)
    if texts is None:
        return None
    if isinstance(content, str):
        return texts[0]
    if isinstance(content, Mapping) and isinstance(content.get("text"), str):
        return dict(content, text=texts[0])
    if isinstance(getattr(content, "text", None), str) and hasattr(content, "model_copy"):
        return content.model_copy(update={"text": texts[0]})
    return None


# ---- tool definitions -----------------------------------------------------------------------------------------------

def _field(o: Any, *names: str) -> Any:
    for n in names:
        v = o.get(n) if isinstance(o, Mapping) else getattr(o, n, None)
        if v is not None:
            return v
    return None


def definition_text(tool: Any) -> Tuple[Scan, str]:
    """One tool definition in the form of a tools/list answer (a bare JSON array of one), from the tool record ContextForge
    hands the hook, and its sha256 key: the key changes when the name, description, schemas or annotations change, not when
    only a version number does. ContextForge 1.1.1 and 1.1.3 leave a tool's title and _meta out of that record. Clients see
    the title in the list, and the _meta of an MCP App's tool, so neither is checked (a title is read here in case a later
    version hands it over)."""
    d: Dict[str, Any] = {"name": _field(tool, "name")}
    for out_key, names in (("title", ("title",)), ("description", ("description",)),
                           ("inputSchema", ("input_schema", "inputSchema")),
                           ("outputSchema", ("output_schema", "outputSchema")), ("annotations", ("annotations",))):
        v = _field(tool, *names)
        if v is not None and v != {}:
            d[out_key] = v
    d = _plain(d)
    key = hashlib.sha256(json.dumps(d, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
    return scan_json([d]), key
