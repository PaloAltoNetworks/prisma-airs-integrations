"""The API key never reaches a log line, an error or a verdict copy. It is read with surrounding white space stripped
(a .env saved with CRLF line ends, or a secret file that ends in a line break, leaves one behind); a key that still
holds a control character is refused with a fixed sentence, without a scan; the text of an exception raised while the
scan request is built is never reported; and any error text that quotes the key has it replaced by a placeholder."""
import io
import json
import socket
import urllib.request

import pytest

from conftest import ac

KEY = "placeholder-api-key-never-logged"


def refuse(*args, **kwargs):
    raise ConnectionRefusedError(61, "network access is disabled in these tests")


@pytest.fixture(autouse=True)
def _offline(monkeypatch, caplog):
    """No socket can connect, the profile is set, and every log line of the guard is kept."""
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setenv("PRISMA_AIRS_PROFILE_NAME", "test-profile")
    monkeypatch.delenv("PRISMA_AIRS_URL", raising=False)
    monkeypatch.delenv("OTEL_RESOURCE_ATTRIBUTES", raising=False)
    caplog.set_level("INFO", logger="prisma_airs")


@pytest.fixture
def real_http(monkeypatch):
    """The guard's own HTTPS client, with Python's header checks, and no proxy. Sockets are disabled, so a request
    that passes the checks fails to connect and nothing leaves the process."""
    monkeypatch.setattr(ac, "_OPENER", urllib.request.build_opener(urllib.request.ProxyHandler({}), ac._NoRedirect()))


class Recorder:
    """Records each scan request and answers it with an allow, or raises what it is given."""

    def __init__(self, raises=None):
        self.headers, self.raises = [], raises

    def open(self, request, timeout=None):
        if self.raises is not None:
            raise self.raises
        self.headers.append(dict(request.header_items()))
        return io.BytesIO(json.dumps({"action": "allow", "category": "benign", "scan_id": "s-1"}).encode("utf-8"))


def assert_no_key(caplog, blocked, *parts):
    texts = (caplog.text, str(blocked.value), json.dumps(blocked.value.verdict), repr(blocked.value.verdict))
    for part in parts:
        for text in texts:
            assert part not in text


@pytest.mark.parametrize("end", ["\r", "\n", "\r\n"], ids=["cr", "lf", "crlf"])
@pytest.mark.parametrize("leg", ["prompt", "tool_input"])
def test_a_key_ending_in_a_line_break_fails_closed_and_never_reaches_a_log_line_or_an_error(
        real_http, caplog, monkeypatch, end, leg):
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY + end)
    guard = ac.PrismaAirsGuard(app_name="t")
    with pytest.raises(ac.PrismaAirsBlocked) as blocked:
        guard.scan_prompt("hello") if leg == "prompt" else guard.scan_tool_input("lookup", {"id": 7})
    assert blocked.value.verdict["category"] == "airs_error"
    assert_no_key(caplog, blocked, KEY)


def test_the_key_is_sent_with_surrounding_white_space_stripped(monkeypatch):
    recorder = Recorder()
    monkeypatch.setattr(ac, "_OPENER", recorder)
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", "  " + KEY + "\r\n")
    assert ac.PrismaAirsGuard(app_name="t").scan_prompt("hello")["action"] == "allow"
    assert [h["X-pan-token"] for h in recorder.headers] == [KEY]


@pytest.mark.parametrize("inside", ["\r", "\n", "\t", "\x1b", "\x7f", "\x85"], ids=["cr", "lf", "tab", "esc", "del",
                                                                                    "nel"])
def test_a_key_that_still_holds_a_control_character_is_refused_without_a_scan(monkeypatch, caplog, inside):
    recorder = Recorder()
    monkeypatch.setattr(ac, "_OPENER", recorder)
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY[:10] + inside + KEY[10:])
    with pytest.raises(ac.PrismaAirsBlocked) as blocked:
        ac.PrismaAirsGuard(app_name="t", on_error="allow").scan_prompt("hello")
    assert blocked.value.verdict == {"action": "block", "category": "airs_error",
                                     "error": "the API key holds characters an HTTP header cannot carry"}
    assert recorder.headers == []
    assert_no_key(caplog, blocked, KEY[:10], KEY[10:])


def test_through_the_real_client_a_key_with_a_line_break_inside_is_refused_even_under_on_error_allow(
        real_http, caplog, monkeypatch):
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY[:10] + "\r\n" + KEY[10:])
    with pytest.raises(ac.PrismaAirsBlocked) as blocked:
        ac.PrismaAirsGuard(app_name="t", on_error="allow").scan_response("Fine.", prompt="hello")
    assert blocked.value.verdict["category"] == "airs_error"
    assert_no_key(caplog, blocked, KEY[:10], KEY[10:])


def test_a_value_error_raised_while_the_request_is_written_is_a_refusal_reported_as_a_fixed_sentence(
        monkeypatch, caplog):
    monkeypatch.setattr(ac, "_OPENER", Recorder(raises=ValueError("Invalid header value b'%s'" % KEY)))
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY)
    with pytest.raises(ac.PrismaAirsBlocked) as blocked:
        ac.PrismaAirsGuard(app_name="t", on_error="allow").scan_prompt("hello")
    assert blocked.value.verdict["error"] == "the scan request could not be built (check PRISMA_AIRS_URL)"
    assert_no_key(caplog, blocked, KEY)


def test_an_endpoint_no_request_can_be_built_for_is_a_refusal_reported_as_a_fixed_sentence(
        real_http, caplog, monkeypatch):
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY)
    monkeypatch.setenv("PRISMA_AIRS_URL", "https://scan.example:port")
    with pytest.raises(ac.PrismaAirsBlocked) as blocked:
        ac.PrismaAirsGuard(app_name="t", on_error="allow").scan_prompt("hello")
    assert blocked.value.verdict["error"] == "the scan request could not be built (check PRISMA_AIRS_URL)"
    assert_no_key(caplog, blocked, KEY)


def test_any_error_text_that_quotes_the_key_has_it_replaced(monkeypatch, caplog):
    monkeypatch.setattr(ac, "_OPENER", Recorder(raises=RuntimeError("the proxy turned away the token %s" % KEY)))
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY)
    with pytest.raises(ac.PrismaAirsBlocked) as blocked:
        ac.PrismaAirsGuard(app_name="t").scan_prompt("hello")
    assert blocked.value.verdict["error"] == "scan failed: the proxy turned away the token [api key]"
    assert_no_key(caplog, blocked, KEY)
