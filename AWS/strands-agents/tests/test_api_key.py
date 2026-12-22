"""The API key never reaches a log line, an exception or a block reason.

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

from conftest import POISON, answer, blocked, make_agent, m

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


@pytest.mark.parametrize("end", ["\r", "\n", "\r\n"], ids=["CR", "LF", "CRLF"])
def test_a_key_ending_in_a_line_break_is_stripped_and_never_logged(airs, monkeypatch, caplog, end):
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY + end)
    monkeypatch.setattr(m, "_OPENER", header_checked(airs))
    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        agent, model, _ = make_agent("fine")
        result = agent(POISON)
    assert KEY not in caplog.text and KEY not in str(result)
    assert blocked(result) and "category=malicious" in str(result)       # the scan was sent, with the key stripped
    assert airs.requests[0]["headers"]["X-pan-token"] == KEY
    assert model.calls == []
    assert not blocked(agent("hello"))


@pytest.mark.parametrize("end", ["\r", "\n"], ids=["CR", "LF"])
def test_error_text_that_holds_the_key_is_scrubbed_in_logs_and_exceptions(airs, monkeypatch, caplog, end):
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY + end)
    airs.queue = [(200, answer("prompt_allow")["answer"]),                       # the new input
                  urllib.error.URLError("proxy refused token %s" % (KEY + end))]  # the reply
    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        agent, model, _ = make_agent("fine", provider=m.PrismaAIRSHooks(app_name="test", retry_limit=0))
        with pytest.raises(m.PrismaAirsResponseBlocked) as caught:
            agent("hello")
    said = caplog.text + str(caught.value) + json.dumps(caught.value.verdict)
    assert KEY not in said
    assert caught.value.verdict["category"] == "airs_error"


@pytest.mark.parametrize("inside", ["\n", "\t", "\x1b", "\x7f"], ids=["LF", "TAB", "ESC", "DEL"])
def test_a_key_that_still_holds_a_control_character_is_refused_with_a_fixed_message(airs, monkeypatch, caplog,
                                                                                    inside):
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY[:8] + inside + KEY[8:])
    monkeypatch.setattr(m, "_OPENER", header_checked(airs))
    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        agent, model, _ = make_agent("fine", provider=m.PrismaAIRSHooks(app_name="test", on_error="allow"))
        result = agent("hello")
    assert blocked(result) and model.calls == [] and airs.requests == []
    assert "control character" in caplog.text
    assert KEY[:8] not in caplog.text and KEY[9:] not in caplog.text


def test_an_error_raised_while_building_the_request_is_reported_as_a_fixed_sentence(airs, monkeypatch, caplog):
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY)

    def refuse(request, timeout=None):
        raise ValueError("Invalid header value b'%s\\r'" % KEY[:12])           # as the HTTP layer words it

    monkeypatch.setattr(m, "_OPENER", types.SimpleNamespace(open=refuse))
    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        agent, model, _ = make_agent("fine", provider=m.PrismaAIRSHooks(app_name="test", on_error="allow"))
        result = agent("hello")
    assert blocked(result) and model.calls == []             # a request that cannot be built blocks
    assert "Invalid header value" not in caplog.text and KEY[:12] not in caplog.text
