"""The documentation states what the hook does today: hosts, version floor, operations, switches and limits."""
import pathlib
import re

from conftest import H

PACKAGE = pathlib.Path(__file__).resolve().parents[1]
README = (PACKAGE / "README.md").read_text(encoding="utf-8")
FAMILY = (PACKAGE.parent / "README.md").read_text(encoding="utf-8")
ENV_EXAMPLE = (PACKAGE / "examples" / "env.example").read_text(encoding="utf-8")
SOURCE = pathlib.Path(H.__file__).read_text(encoding="utf-8")
EXAMPLES = "\n".join(p.read_text(encoding="utf-8") for p in sorted((PACKAGE / "examples").glob("*.py")))
VALIDATE = (PACKAGE / "scripts" / "validate.py").read_text(encoding="utf-8")


def coverage(text, phase):
    row = re.search(r"^\| %s \| (\S+) \|" % re.escape(phase), text, re.M)
    return row and row.group(1)


def test_the_eu_host_is_the_current_one_and_the_old_one_is_gone():
    for text in (README, FAMILY, ENV_EXAMPLE, SOURCE, EXAMPLES, VALIDATE):
        assert "service.api.eu." not in text
    assert "https://service-de.api.aisecurity.paloaltonetworks.com" in README
    assert "https://service-de.api.aisecurity.paloaltonetworks.com" in ENV_EXAMPLE
    assert "AI Security > API Applications" in ENV_EXAMPLE


def test_the_python_floor_is_3_10():
    assert "Python 3.10+" in README and "3.9" not in README


def test_the_guardrail_is_no_longer_called_a_request_parameter_someone_can_forget():
    for text in (README, FAMILY, SOURCE):
        flat = text.replace("*", "")
        assert "guardrail is a request parameter" not in flat and "silently unguarded" not in flat
        assert "enforced for" in flat


def test_the_operations_covered_and_the_paths_no_hook_sees_are_named():
    for operation in ("Converse", "ConverseStream", "InvokeModel", "InvokeModelWithResponseStream",
                      "StartAsyncInvoke"):
        assert "`%s`" % operation in README
    assert "every Amazon Bedrock model invocation" not in README
    assert "every Amazon Bedrock model invocation" not in FAMILY
    for limit in ("Chat Completions", "bidirectional", "aioboto3"):
        assert limit in README


def test_the_coverage_rows_agree_and_tool_calls_are_not_marked_unsupported():
    for phase in ("Prompt", "Response", "Streaming", "Pre-tool call", "Post-tool call"):
        assert coverage(README, phase) == coverage(FAMILY, phase), phase
    unsupported = "\u274c"
    assert coverage(README, "Pre-tool call") != unsupported and coverage(README, "Post-tool call") != unsupported


def test_escapes_are_described_as_read_and_the_old_fallback_claim_is_gone():
    for text in (README, FAMILY, EXAMPLES, SOURCE):
        assert "too much rather than too little" not in text
    assert "JSON escapes are read before a scan" in README


def test_the_new_switches_and_limits_are_documented():
    for name in ("scan_tool_calls", "tool_server", "stream_mode", "chunk_chars", "scan_context", "on_unscannable",
                 "skipped-embedding", "mask-unappliable", "too_large", "2 MB", "100 URLs"):
        assert name in README, name


def test_the_default_chunk_size_and_the_leg_caps_are_documented_as_the_code_has_them():
    flat = " ".join(README.split())
    assert H.CHUNK_CHARS == 20000 and (H.MAX_LEG_WINDOWS, H.MAX_LEG_CHUNKS) == (21, 29)
    assert "chunk_chars=20000," in README and "(20,000 by default;" in flat
    assert "A leg longer than 21 windows as written, or needing more than 29 requests once read" in flat
    for text in (README, FAMILY):
        for old in ("50,000", "50000", "30,000", "30000"):
            assert old not in text, old


def test_tool_events_are_documented_as_sent_whatever_the_reply_scan_answers():
    flat = " ".join(README.split())
    assert "Every tool event is sent even when the reply scan blocks, so each tool call gets its own verdict; when " \
        "a tool call is blocked, its verdict is the one the block reports." in flat


def test_strict_verdict_is_documented_as_counting_the_per_service_errors_array():
    line = next(line for line in README.splitlines() if line.strip().startswith("strict_verdict="))
    assert "timeout" in line and "populated per-service errors" in line


def test_long_metadata_values_are_documented_as_shortened_with_a_hash_suffix():
    configuration = README.split("## Configuration")[1].split("\n## ")[0]
    lines = [line for line in configuration.splitlines() if "shortened" in line]
    assert len(lines) == 1
    assert "SHA-256" in lines[0] and "distinct" in lines[0]
    for field in ("app_name", "app_user", "ai_model", "session_id", "transaction_id"):
        assert "`%s`" % field in lines[0], field


def test_model_ids_come_from_the_environment():
    for text in (EXAMPLES, VALIDATE, ENV_EXAMPLE):
        assert not re.search(r"\b[a-z0-9-]+\.[a-z0-9-]+-v\d+:\d+\b", text)


def test_the_validate_script_compiles_and_keeps_its_checks():
    compile(VALIDATE, "validate.py", "exec")
    for check in ("injection blocked pre-flight", "shaped block response", "invoke_model blocked",
                  "unknown-dialect fallback blocked", "system-prompt injection blocked",
                  "earlier-user-turn injection blocked", "opaque multimodal fails closed", "benign allowed through",
                  "unreachable AIRS blocks", 'on_error="allow" opt-out', "session_id echoes in the verdict"):
        assert check in VALIDATE, check
