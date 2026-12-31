"""The README, the module docstring and the examples say what the code does today."""
import pathlib
import re

import prisma_airs_decorator as dec

PACKAGE = pathlib.Path(__file__).resolve().parents[1]
README = (PACKAGE / "README.md").read_text(encoding="utf-8")
DOC = dec.__doc__
TEXT_FILES = [p for p in PACKAGE.rglob("*") if p.is_file() and p.suffix in (".py", ".md", ".sh", ".example")
              and "tests" not in p.relative_to(PACKAGE).parts]
OLD_EU_HOST = "service.api." + "eu." + "aisecurity"
MODEL_ID = re.compile(r"\b[a-z]{2,7}\.[a-z0-9-]+\.[a-z0-9.-]+:\d+")


def squash(text):
    return " ".join(text.split())


def test_the_python_floor_is_current():
    assert "Python 3.10" in README
    assert "3.9" not in README
    assert "python3.x" not in README and "python3.x" not in DOC


def test_the_regional_hosts_are_the_ones_pan_dev_lists():
    for p in TEXT_FILES:
        assert OLD_EU_HOST not in p.read_text(encoding="utf-8"), p.name
    assert "https://service-de.api.aisecurity.paloaltonetworks.com" in README
    assert "AI Security > API Applications" in (PACKAGE / "examples" / "env.example").read_text(encoding="utf-8")


def test_tr_id_is_described_as_the_separate_legacy_field_it_is():
    code = (PACKAGE / "prisma_airs_decorator.py").read_text(encoding="utf-8")
    assert "current name of the legacy" not in README
    assert "being retired" not in code and "supersedes the legacy" not in code
    assert "tr_id" in README and "never sent" in squash(README)


def test_the_readme_describes_every_candidate_key_being_read():
    flat = squash(README)
    assert "take the first non-empty string" not in flat
    assert "rather than becoming a silent bypass" not in flat
    assert "every candidate key" in flat


def test_size_limits_are_documented():
    flat = squash(README)
    assert "Large payloads are not truncated" not in flat
    assert "20,000 characters" in flat and "too_large" in flat


def test_the_default_chunk_size_and_the_leg_caps_are_documented_as_the_code_has_them():
    flat, doc = squash(README), squash(DOC)
    assert dec.CHUNK_CHARS == 20000 and (dec.MAX_WINDOWS, dec.MAX_SCANS) == (21, 29)
    assert "chunk_chars=20000," in README and "(20,000 characters by default)" in flat
    assert "more than 21 windows of `chunk_chars` (about 400,000 characters at the default), or more than 29 scans" \
        in flat
    assert "more than 21 windows or 29 scans" in flat and "one more per 20,000 characters" in flat
    assert "(20,000 by default)" in doc
    assert "default 20,000" in squash(dec.airs_protect.__doc__)
    for old in ("50,000", "50000", "30,000", "30000"):
        assert old not in README and old not in doc, old


def test_long_metadata_values_are_documented_as_shortened_with_a_hash_suffix():
    configuration = README.split("## Configuration")[1].split("\n## ")[0]
    lines = [line for line in configuration.splitlines() if "shortened" in line]
    assert len(lines) == 1
    assert "SHA-256" in lines[0] and "distinct" in lines[0]
    for field in ("app_name", "app_user", "ai_model", "session_id", "transaction_id", "agent_id", "agent_version",
                  "agent_arn"):
        assert "`%s`" % field in lines[0], field


def test_action_groups_and_batch_sources_are_documented():
    flat = squash(README)
    assert "Not sent, on purpose" not in flat
    assert "deliberately absent" not in DOC
    assert "action group" in flat and "batchItemFailures" in flat


def test_the_seat_is_described_as_python_only():
    first = README.split("## Coverage")[0]
    assert "any AI handler hosted on AWS Lambda" not in first
    assert "Python" in first
    assert "Node.js" in README.split("## Limitations")[1]


def test_unreadable_content_and_voice_streams_are_named_in_the_limitations():
    limits = squash(README.split("## Limitations")[1]).lower()
    assert "on_unscannable" in limits and "images" in limits and "audio" in limits
    assert "voice" in limits


def test_model_ids_come_only_from_the_environment():
    for p in TEXT_FILES:
        text = p.read_text(encoding="utf-8")
        assert not MODEL_ID.search(text), (p.name, MODEL_ID.search(text))
        assert not re.search(r'BEDROCK_MODEL_ID"\s*,\s*"[^"]+"', text), p.name


def test_no_internal_working_notes_are_referenced():
    internal = "NOT" + "ES/"
    for p in TEXT_FILES:
        assert internal not in p.read_text(encoding="utf-8"), p.name


def test_every_event_shape_and_the_grounding_share_are_documented_as_the_code_has_them():
    flat = squash(README)
    assert "reads every shape an event matches" in flat
    assert "`promptSessionAttributes` it returns" in flat and "`sessionAttributes` are application data" in flat
    assert "Session attributes are application data and are not read" not in flat
    assert (dec.GROUNDING_CHARS, dec.GROUNDING_URLS) == (20000, 10)
    assert "grounding context (`context_from`) cut to its first 20,000 characters" in flat
    assert "cut before the 101st URL" not in flat


def test_the_way_the_key_is_read_is_documented():
    flat = squash(README)
    assert "CRLF" in flat and "control character" in flat
    assert "No log line, error or block verdict ever carries the key" in flat
