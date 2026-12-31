"""The API key never reaches a log line, an error or a verdict copy. It is read with surrounding white space stripped
(a .env saved with CRLF line ends, or a secret file that ends in a line break, leaves one behind); a key that still
holds a control character is refused with a fixed sentence, without a scan; the text of an exception raised while the
scan request is built is never reported; and any error text that quotes the key has it replaced by a placeholder."""
import json
import urllib.request

import pytest

from conftest import MODEL, H, user

KEY = "placeholder-api-key-never-logged"


@pytest.fixture
def real_http(monkeypatch):
    """The hook's own HTTPS client, with Python's header checks, and no proxy. Sockets are disabled in these tests,
    so a request that passes the checks fails to connect and nothing leaves the process."""
    monkeypatch.setattr(H, "_OPENER", urllib.request.build_opener(urllib.request.ProxyHandler({}), H._NoRedirect()))


def ask(client, fake):
    fake.converse([{"text": "ok"}])
    return client.converse(modelId=MODEL, messages=[user("hello")])


def assert_no_key(caplog, blocked, *parts):
    texts = (caplog.text, str(blocked.value), json.dumps(blocked.value.verdict), repr(blocked.value.verdict))
    for part in parts:
        for text in texts:
            assert part not in text


@pytest.mark.parametrize("end", ["\r", "\n", "\r\n"], ids=["cr", "lf", "crlf"])
def test_a_key_ending_in_a_line_break_fails_closed_and_never_reaches_a_log_line_or_an_error(
        bedrock, real_http, monkeypatch, caplog, end):
    caplog.set_level("INFO", logger="prisma_airs")
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY + end)
    client, fake = bedrock()
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, fake)
    assert blocked.value.verdict["category"] == "airs_error" and fake.sent == []
    assert_no_key(caplog, blocked, KEY)


def test_the_key_is_sent_with_surrounding_white_space_stripped(bedrock, airs, monkeypatch):
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", "  " + KEY + "\r\n")
    client, fake = bedrock()
    ask(client, fake)
    assert len(airs.requests) == 2 and {r["headers"]["X-pan-token"] for r in airs.requests} == {KEY}


@pytest.mark.parametrize("inside", ["\r", "\n", "\t", "\x1b", "\x7f", "\x85"], ids=["cr", "lf", "tab", "esc", "del",
                                                                                    "nel"])
def test_a_key_that_still_holds_a_control_character_is_refused_without_a_scan(
        bedrock, airs, monkeypatch, caplog, inside):
    caplog.set_level("INFO", logger="prisma_airs")
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY[:10] + inside + KEY[10:])
    client, fake = bedrock(on_error="allow")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, fake)
    assert blocked.value.verdict["category"] == "airs_error"
    assert blocked.value.verdict["error"] == "the API key holds characters an HTTP header cannot carry"
    assert airs.requests == [] and fake.sent == []
    assert_no_key(caplog, blocked, KEY[:10], KEY[10:])


def test_through_the_real_client_a_key_with_a_line_break_inside_is_refused_even_under_on_error_allow(
        bedrock, real_http, monkeypatch, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY[:10] + "\r\n" + KEY[10:])
    client, fake = bedrock(on_error="allow")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, fake)
    assert blocked.value.verdict["category"] == "airs_error" and fake.sent == []
    assert_no_key(caplog, blocked, KEY[:10], KEY[10:])


def test_a_value_error_raised_while_the_request_is_written_is_a_refusal_reported_as_a_fixed_sentence(
        bedrock, airs, monkeypatch, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY)
    airs.queue.append(ValueError("Invalid header value b'%s'" % KEY))
    client, fake = bedrock(on_error="allow")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, fake)
    assert blocked.value.verdict["error"] == "the scan request could not be built (check PRISMA_AIRS_URL)"
    assert fake.sent == []
    assert_no_key(caplog, blocked, KEY)


def test_an_endpoint_no_request_can_be_built_for_is_a_refusal_reported_as_a_fixed_sentence(
        bedrock, real_http, monkeypatch, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY)
    monkeypatch.setenv("PRISMA_AIRS_URL", "https://scan.example:port")
    client, fake = bedrock(on_error="allow")
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, fake)
    assert blocked.value.verdict["error"] == "the scan request could not be built (check PRISMA_AIRS_URL)"
    assert fake.sent == []
    assert_no_key(caplog, blocked, KEY)


def test_any_error_text_that_quotes_the_key_has_it_replaced(bedrock, airs, monkeypatch, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", KEY)
    airs.queue.append(RuntimeError("the proxy turned away the token %s" % KEY))
    client, fake = bedrock()
    with pytest.raises(H.PrismaAirsBlocked) as blocked:
        ask(client, fake)
    assert blocked.value.verdict["error"] == "scan failed: the proxy turned away the token [api key]"
    assert_no_key(caplog, blocked, KEY)
