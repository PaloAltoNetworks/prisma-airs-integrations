"""The README and the module docstring describe what the provider does today."""
import inspect
import pathlib
import re

from conftest import m

ROOT = pathlib.Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
ENV_EXAMPLE = (ROOT / "examples" / "env.example").read_text(encoding="utf-8")
EXAMPLE = (ROOT / "examples" / "agent.py").read_text(encoding="utf-8")
FLAT = " ".join(README.split())


def test_the_response_leg_is_described_as_a_choice_of_this_provider():
    for outdated in ("not a design choice", "capability boundary, read from the SDK", "never rewritten",
                     "buffer at a gateway"):
        assert outdated not in FLAT
    assert "capability boundary in the framework" not in " ".join((m.__doc__ or "").split())
    assert "can now replace a reply" in FLAT
    assert "retries only" in FLAT


def test_every_switch_the_readme_names_exists():
    named = {a or b for a, b in re.findall(r"`(scan_[a-z_]+)|\b(scan_[a-z_]+)=", README)}
    accepted = set(inspect.signature(m.PrismaAIRSHooks.__init__).parameters)
    assert named and named <= accepted
    assert {"scan_prompt", "scan_response", "scan_tool_input", "scan_tool_output", "scan_tool_specs"} <= named


def test_the_readme_says_where_to_keep_the_key():
    assert "AgentCore Identity" in FLAT and "Secrets Manager" in FLAT


def test_regional_hosts():
    assert "service-de.api.aisecurity.paloaltonetworks.com" in README
    assert "service.api.eu" not in README and "service.api.eu" not in ENV_EXAMPLE


def test_limits_name_binary_content_and_two_way_streams():
    assert "on_unscannable" in FLAT
    assert re.search(r"images?, audio", FLAT)
    assert "BidiAgent" in FLAT and "skipped and logged" in FLAT


def test_versions_and_per_call_identity_are_documented():
    assert "Python 3.10" in FLAT and "1.62" in FLAT and "1.70" in FLAT
    assert "prisma_airs_app_user" in FLAT and "prisma_airs_session_id" in FLAT


def test_long_metadata_values_are_documented_as_shortened_with_a_hash_suffix():
    configuration = README.split("## Configuration")[1].split("\n## ")[0]
    lines = [line for line in configuration.splitlines() if "shortened" in line]
    assert len(lines) == 1
    assert "SHA-256" in lines[0] and "distinct" in lines[0]
    for field in ("app_name", "app_user", "ai_model", "session_id", "transaction_id", "agent_id", "agent_version",
                  "agent_arn"):
        assert "`%s`" % field in lines[0], field


def test_the_default_chunk_size_and_the_size_cap_are_documented_as_the_code_has_them():
    assert m.CHUNK_CHARS == 20000 and (m.MAX_WINDOWS, m.MAX_CHUNKS) == (21, 29)
    assert "chunk_chars=20000," in README
    assert "needs more than 21 chunks (about 400,000 characters at the default size)" in FLAT
    assert "(default 20,000; 1,000 to 90,000)" in " ".join(m.PrismaAIRSHooks.__doc__.split())
    for old in ("50,000", "50000", "30,000", "30000"):
        assert old not in README, old


def test_the_example_takes_its_model_id_from_the_environment_only():
    assert not re.search(r"BEDROCK_MODEL_ID\"\s*,\s*\"", EXAMPLE)
    assert "BEDROCK_MODEL_ID" in EXAMPLE


def test_the_record_kinds_strict_verdict_and_the_key_are_documented():
    assert "Each digest covers the kind of content too" in FLAT
    assert "if it is sent again it is scanned again" in FLAT
    assert "populated per-service errors array" in FLAT and "populated per-service `errors` array" in FLAT
    assert "populated per-service errors array" in " ".join(m.PrismaAIRSHooks.__doc__.split())
    assert "CRLF" in FLAT and "No log line, block reason or exception ever carries the key" in FLAT
