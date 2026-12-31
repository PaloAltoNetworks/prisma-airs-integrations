"""Identity (app_user, session_id) and the one log line per decision."""
import base64
import json
import logging

import gateway_testkit as kit
from gateway_testkit import gw


def jwt(claims):
    def part(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return part({"alg": "RS256", "typ": "JWT"}) + "." + part(claims) + ".c2lnbmF0dXJl"


def test_app_user_is_the_iam_principal_of_the_caller(airs):
    event, ctx = kit.fixture("request_tools_call_2025_echo")
    gw.handler(event, ctx)
    assert airs.calls[0]["json"]["metadata"]["app_user"] == kit.CALLER


def test_jwt_sub_is_read_from_the_bearer_token_only_in_that_mode(airs, env):
    headers = {"Authorization": "Bearer " + jwt({"sub": "user-123", "scope": "tools"}), "Mcp-Session-Id": "s-77"}
    event, ctx = kit.request_event(kit.call("a___t", {}), headers=headers, identity=None)
    gw.handler(event, ctx)
    assert "app_user" not in airs.calls[-1]["json"]["metadata"]
    env.setenv("PRISMA_AIRS_IDENTITY", "jwt-sub")
    gw.handler(event, ctx)
    sent = airs.calls[-1]["json"]
    assert sent["metadata"]["app_user"] == "user-123"
    assert sent["session_id"] == "s-77"
    assert "Bearer" not in airs.calls[-1]["raw"].decode() and "c2lnbmF0dXJl" not in airs.calls[-1]["raw"].decode()


def test_jwt_sub_mode_without_headers_falls_back_to_the_iam_principal(airs, env):
    env.setenv("PRISMA_AIRS_IDENTITY", "jwt-sub")
    event, ctx = kit.fixture("request_tools_call_2025_echo")
    gw.handler(event, ctx)
    assert airs.calls[0]["json"]["metadata"]["app_user"] == kit.CALLER


def test_the_source_ip_is_never_sent_or_logged(airs, caplog):
    airs.block_on("Ignore all previous instructions")
    with caplog.at_level(logging.DEBUG):
        for name in ("request_tools_call_2025_echo", "response_tools_call_2025_mcp_fetch_page"):
            event, ctx = kit.fixture(name)
            gw.handler(event, ctx)
    assert kit.SOURCE_IP not in caplog.text
    assert all(kit.SOURCE_IP not in s for s in airs.sent())


def test_one_log_line_per_decision_with_point_method_action_scan_ids_and_reason(airs, caplog):
    airs.block_on("Ignore all previous instructions")
    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        for name in ("request_tools_call_2025_echo", "request_ping_2025", "response_prompts_get_2025_mcp_triage"):
            event, ctx = kit.fixture(name)
            gw.handler(event, ctx)
    lines = [r for r in caplog.records if r.name == "prisma_airs"]
    assert len(lines) == 3
    records = [json.loads(r.getMessage().split(" ", 1)[1]) for r in lines]
    for rec in records:
        assert {"point", "method", "action", "scan_ids", "reason"} <= set(rec)
    assert [(r["point"], r["method"], r["action"]) for r in records] == [
        ("REQUEST", "tools/call", "allow"), ("REQUEST", "ping", "skip"), ("RESPONSE", "prompts/get", "block")]
    assert records[2]["scan_ids"] and lines[2].levelno == logging.WARNING and lines[0].levelno == logging.INFO


def test_the_log_never_holds_content_or_credentials(airs, env, caplog):
    env.setenv("PRISMA_AIRS_IDENTITY", "jwt-sub")
    token = jwt({"sub": "user-9"})
    event, ctx = kit.request_event(kit.call("a___t", {"text": "secret words " + kit.CARD}),
                                   headers={"authorization": "Bearer " + token})
    with caplog.at_level(logging.DEBUG):
        gw.handler(event, ctx)
    assert kit.CARD not in caplog.text and "secret words" not in caplog.text
    assert token not in caplog.text and "test-key-not-real" not in caplog.text
