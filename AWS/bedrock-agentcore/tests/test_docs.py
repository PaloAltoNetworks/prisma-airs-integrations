"""The README, the module docstring and the example say what the code and AWS do today."""
import ast
import pathlib
import re

import prisma_airs_agentcore as ac

PACKAGE = pathlib.Path(__file__).resolve().parents[1]
README = (PACKAGE / "README.md").read_text(encoding="utf-8")
DOC = ac.__doc__
EXAMPLE = PACKAGE / "examples" / "agent_entrypoint.py"
TEXT_FILES = [p for p in PACKAGE.rglob("*") if p.is_file() and p.suffix in (".py", ".md", ".sh", ".example")
              and "tests" not in p.relative_to(PACKAGE).parts]
OLD_EU_HOST = "service.api." + "eu." + "aisecurity"
MODEL_ID = re.compile(r"\b[a-z]{2,7}\.[a-z0-9-]+\.[a-z0-9.-]+:\d+")


def squash(text):
    return " ".join(text.split())


def test_no_seat_is_called_the_only_one_that_sees_tool_calls():
    flat, doc = squash(README), squash(DOC)
    for claim in ("only AWS integration that scans tool calls", "only seat positioned",
                  "where no SDK-client hook can see it"):
        assert claim not in flat
    assert "first seat that sees tool calls" not in doc


def test_agentcore_gateway_is_named_as_a_seat_that_sees_tool_calls():
    flat, doc = squash(README), squash(DOC)
    assert "This is inherent" not in flat and "no universal seam" not in flat and "no universal seam" not in doc
    assert "AgentCore Gateway" in flat


def test_the_guard_is_described_as_python_and_runtime_as_any_language():
    assert "AgentCore runs Python" not in README and "AgentCore runs Python" not in DOC
    assert "Python 3.10" in README and "3.9" not in README


def test_key_storage_advice_names_identity_and_secrets_manager():
    flat = squash(README)
    assert "AgentCore Identity" in flat and "Secrets Manager" in flat and "GetAgentRuntime" in flat


def test_the_regional_hosts_are_the_ones_pan_dev_lists():
    for p in TEXT_FILES:
        assert OLD_EU_HOST not in p.read_text(encoding="utf-8"), p.name
    assert "https://service-de.api.aisecurity.paloaltonetworks.com" in README
    assert "AI Security > API Applications" in (PACKAGE / "examples" / "env.example").read_text(encoding="utf-8")


def test_size_limits_and_reading_are_documented():
    flat = squash(README)
    assert "20,000 characters" in flat and "too_large" in flat
    assert "JSON escapes" in flat


def test_the_default_chunk_size_and_the_leg_caps_are_documented_as_the_code_has_them():
    flat, doc = squash(README), squash(DOC)
    assert ac.CHUNK_CHARS == 20000 and (ac.MAX_WINDOWS, ac.MAX_SCANS) == (21, 29)
    assert "chunk_chars=20000," in README and "(20,000 characters by default)" in flat
    assert "more than 21 windows of `chunk_chars` (about 400,000 characters at the default), or more than 29 scans" \
        in flat
    assert "more than 21 windows or 29 scans" in flat and "one more per 20,000 characters" in flat
    assert "(20,000 by default)" in doc
    assert "default 20,000" in squash(ac.PrismaAirsGuard.__doc__)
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


def test_unreadable_content_and_voice_streams_are_named_in_the_limitations():
    limits = squash(README.split("## Limitations")[1]).lower()
    assert "on_unscannable" in limits and "images" in limits and "audio" in limits and "bytes" in limits
    assert "voice" in limits


def _client_calls(nodes):
    found = []
    for node in nodes:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "client":
                found.append(sub)
    return found


def test_the_example_creates_its_bedrock_client_inside_the_handler():
    tree = ast.parse(EXAMPLE.read_text(encoding="utf-8"))
    module_level = [n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    assert _client_calls(module_level) == []
    handler = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "handler")
    assert _client_calls([handler])


def test_model_ids_come_only_from_the_environment():
    for p in TEXT_FILES:
        text = p.read_text(encoding="utf-8")
        assert not MODEL_ID.search(text), (p.name, MODEL_ID.search(text))
        assert not re.search(r'BEDROCK_MODEL_ID"\s*,\s*"[^"]+"', text), p.name


def test_no_internal_working_notes_are_referenced():
    internal = "NOT" + "ES/"
    for p in TEXT_FILES:
        assert internal not in p.read_text(encoding="utf-8"), p.name
