"""Public text: every file of the package is fit to publish.

Words that must not appear are listed by hash, so this file does not carry them either. The shared vectors file
(fixtures/vectors.json) is opaque test data, kept byte for byte, and is left out.
"""
import hashlib
import json
import re

import gateway_testkit as kit

FORBIDDEN_WORDS = {
    "053ea4804ef1bb33", "19e05df6b2e5fb94", "26cb941323ef3be9", "2f64000c252b33ed", "40a7e9acb06295d6",
    "5a5110ebe1544b31", "5d72436256ada538", "60965168ce762e94", "6f7ac1823da81d2e", "72e8088a05b38ae3",
    "7d3194f79e645c42", "920510199770f4d6", "a51146d38077ff99", "a8182c1c17bb2847", "bf24385098410391",
    "c70eca6b0f88f44d", "c857d09db23e6822", "c9ad8f2cc1294afa", "cd3c713eb08245fe", "e12ce8285efc67c6",
    "e3ff07c79afb63ab", "fc5a1047f5919892",
}
# written backwards, so that this file holds none of them
BAD_TEXT = [t[::-1] for t in ("swa-sria", "sbal-sria", "/sresu/", "\\sresu\\", "/emoh/", ".ue.ipa.ecivres")]
IDS = re.compile(r"\b[RTCWHMAKDFQB]\d{1,2}[a-e]?\b|\bR\d-\d+\b|\bp0\d\b")
ALLOWED_ICONS = {chr(0x2705), chr(0x26A0), chr(0xFE0F), chr(0x274C)}       # the coverage table's three marks


def files():
    for path in sorted(kit.PKG.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc" \
                or ".pytest_cache" in path.parts or path.relative_to(kit.PKG).parts[:2] == ("deploy", "dist"):
            continue
        if path.name == "vectors.json" or ".pytest_cache" in path.parts:
            continue
        yield path, path.read_text(encoding="utf-8")


def words(text):
    """The words of a text: each run of letters and digits, and the letter runs and digit runs inside it, so that a
    name followed by a version (a word like brief55 spelled with a model's name) is caught too."""
    found = set()
    for token in re.findall(r"[a-z0-9]+", text.lower()):
        found.add(token)
        found.update(re.findall(r"[a-z]+|[0-9]+", token))
    return found


def forbidden(text):
    return sorted(w for w in words(text) if hashlib.sha256(w.encode()).hexdigest()[:16] in FORBIDDEN_WORDS)


def test_no_private_names_local_paths_or_vendor_names():
    for path, text in files():
        lowered = text.lower()
        assert not forbidden(text), (path, forbidden(text))
        assert not forbidden(str(path.relative_to(kit.PKG))), path
        for bad in BAD_TEXT:
            assert bad not in lowered, (path, bad)
        assert not re.search(r"\bNOTES\b", text), path


def test_recorded_http_bodies_once_decoded_hold_no_vendor_names():
    for path in sorted((kit.FIXTURES / "gateway-http").glob("*.json")):
        for text in kit.decoded_bodies(json.loads(path.read_text(encoding="utf-8"))):
            assert not forbidden(text), (path.name, forbidden(text))
            assert not any(bad in text.lower() for bad in BAD_TEXT), path.name


def test_the_word_splitting_catches_a_name_written_with_a_version():
    assert words("poet-x55 abc12def") >= {"poet", "x55", "x", "55", "abc12def", "abc", "12", "def"}


def test_no_rule_or_plan_ids_outside_the_recorded_fixtures():
    for path, text in files():
        if "fixtures" in path.parts:
            continue
        found = IDS.findall(text)
        assert not found, (path, found[:5])


def test_no_emoji_except_the_coverage_marks_in_the_readme():
    for path, text in files():
        odd = {ch for ch in text if 0x2190 <= ord(ch) <= 0x2BFF or 0x1F000 <= ord(ch) <= 0x1FAFF or ord(ch) == 0xFE0F}
        if path.name == "README.md":
            odd -= ALLOWED_ICONS
        assert not odd, (path, sorted(odd))


UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
# request ids 1..., scan and report ids 2..., session ids 3..., transaction ids 4...; profile ids all zeros
PLACEHOLDER_ID = re.compile(r"(?:[1-4]0000000-0000-4000-8000|00000000-0000-0000-0000)-[0-9]{12}")


def test_recorded_events_and_answers_carry_placeholder_ids_only():
    for folder in ("gateway", "airs"):
        for path in sorted((kit.FIXTURES / folder).glob("*.json")):
            for found in UUID.findall(path.read_text(encoding="utf-8")):
                assert PLACEHOLDER_ID.fullmatch(found), (path.name, found)


def test_each_recorded_call_keeps_one_request_id_on_both_points_and_calls_keep_theirs_apart():
    by_call = {}
    for path in sorted((kit.FIXTURES / "gateway").glob("*.json")):
        rid = json.loads(path.read_text(encoding="utf-8"))["client_context"]["custom"]["REQUEST_ID"]
        by_call.setdefault(path.stem.split("_", 1)[1], set()).add(rid)
    assert all(len(ids) == 1 for ids in by_call.values()), by_call
    assert len(set().union(*by_call.values())) == len(by_call)


def test_the_reading_helper_is_embedded_once_between_its_markers():
    source = (kit.PKG / "prisma_airs_gateway.py").read_text(encoding="utf-8")
    assert source.count("# --- airs_text (shared) ---") == 1
    assert source.count("# --- end airs_text ---") == 1
