"""The API key never reaches a log line, an exception or a verdict copy.

A key read from a .env saved with CRLF line endings, or from a secret file that ends in a line break, carries a trailing
CR or LF. The HTTP layer refuses such a header value and names the value in its error, so no such error text may be
passed on. The key is read with surrounding white space removed, and a key that still holds a control character is
refused with a fixed message.
"""
import http.client
import json
import logging
import types
import urllib.error

import pytest

from conftest import INJECTION, dec, when

KEY = "test-key-5f2c9a7e41d8"


def header_checked(fake):
    """The stub behind the real HTTP layer's header check. Nothing is sent: the request line is never ended."""
    def open(request, timeout=None):
        conn = http.client.HTTPConnection("airs.invalid")
        conn.putrequest(request.get_method(), request.selector, skip_host=True, skip_accept_encoding=True)
        for name, value in request.header_items():
            conn.putheader(name, value)
        return fake.open(request, timeout)
    return types.SimpleNamespace(open=open)


def everything_said(caplog, blocked):
    """Every log line, the exception message and the verdict copy the caller gets."""
    return caplog.text + str(blocked) + json.dumps(blocked.verdict)


@pytest.mark.parametrize("end", ["\r", "\n", "\r\n"], ids=["CR", "LF", "CRLF"])
def test_a_key_ending_in_a_line_break_is_stripped_and_never_logged(airs, monkeypatch, caplog, end):
    caplog.set_level(logging.INFO, logger="prisma_airs")
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY + end)
    monkeypatch.setattr(dec, "_OPENER", header_checked(airs))
    airs.respond = when(("Ignore all previous", "prompt_block_injection"))

    @dec.airs_protect(app_name="t", scan_response=False)
    def handler(event, context=None):
        return "ok"

    with pytest.raises(dec.PrismaAirsBlocked) as blocked:
        handler({"prompt": INJECTION})
    assert KEY not in everything_said(caplog, blocked.value)
    assert blocked.value.verdict["category"] == "malicious"          # the scan was sent, with the key stripped
    assert airs.requests[0]["headers"]["x-pan-token"] == KEY
    assert handler({"prompt": "hello"}) == "ok"


@pytest.mark.parametrize("end", ["\r", "\n"], ids=["CR", "LF"])
@pytest.mark.parametrize("where", ["network-error", "http-error-body"])
def test_error_text_that_holds_the_key_is_scrubbed_before_it_is_logged_or_raised(airs, monkeypatch, caplog, end,
                                                                                 where):
    caplog.set_level(logging.INFO, logger="prisma_airs")
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY + end)
    if where == "network-error":
        def refuse(request, timeout=None):
            raise urllib.error.URLError("proxy refused token %s" % (KEY + end))
        monkeypatch.setattr(dec, "_OPENER", types.SimpleNamespace(open=refuse))
    else:
        airs.respond = lambda body: (401, "unknown token " + KEY + end)

    @dec.airs_protect(app_name="t", scan_response=False)
    def handler(event, context=None):
        return "ok"

    with pytest.raises(dec.PrismaAirsBlocked) as blocked:
        handler({"prompt": "hello"})
    assert KEY not in everything_said(caplog, blocked.value)
    assert blocked.value.verdict["category"] == "airs_error"


@pytest.mark.parametrize("inside", ["\n", "\t", "\x1b", "\x7f"], ids=["LF", "TAB", "ESC", "DEL"])
def test_a_key_that_still_holds_a_control_character_is_refused_with_a_fixed_message(airs, monkeypatch, caplog,
                                                                                    inside):
    caplog.set_level(logging.INFO, logger="prisma_airs")
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY[:8] + inside + KEY[8:])
    monkeypatch.setattr(dec, "_OPENER", header_checked(airs))

    @dec.airs_protect(app_name="t", scan_response=False, on_error="allow")
    def handler(event, context=None):
        return "ok"

    with pytest.raises(dec.PrismaAirsBlocked) as blocked:
        handler({"prompt": "hello"})
    assert airs.requests == []
    assert blocked.value.verdict["category"] == "airs_error"
    assert "control character" in blocked.value.verdict["error"]
    said = everything_said(caplog, blocked.value)
    assert KEY[:8] not in said and KEY[9:] not in said


def test_an_error_raised_while_building_the_request_is_reported_as_a_fixed_sentence(airs, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger="prisma_airs")
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY)

    def refuse(request, timeout=None):
        raise ValueError("Invalid header value b'%s\\r'" % KEY[:12])         # as the HTTP layer words it

    monkeypatch.setattr(dec, "_OPENER", types.SimpleNamespace(open=refuse))

    @dec.airs_protect(app_name="t", scan_response=False, on_error="allow")
    def handler(event, context=None):
        return "ok"

    with pytest.raises(dec.PrismaAirsBlocked) as blocked:       # a request that cannot be built blocks
        handler({"prompt": "hello"})
    said = everything_said(caplog, blocked.value)
    assert "Invalid header value" not in said and KEY[:12] not in said
    assert blocked.value.verdict["category"] == "airs_error"
