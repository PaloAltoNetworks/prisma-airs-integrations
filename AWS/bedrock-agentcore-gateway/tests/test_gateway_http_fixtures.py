"""The recorded http events (fixtures/gateway-http) are fit to publish and pair up as recorded.

They were scrubbed when recorded (example account, gateway and targets, a documentation address, placeholder request
and trace ids); provider and model names were replaced by placeholders when they were copied here. The words that
must not appear anywhere in the package are checked for every file by test_gateway_public_text.py.
"""
import json
import re

import gateway_testkit as kit

FOLDER = kit.FIXTURES / "gateway-http"
UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
PLACEHOLDER = re.compile(r"00000000-0000-4000-8000-[0-9]{12}")
TWELVE_DIGITS = re.compile(r"(?<![0-9-])[0-9]{12}(?![0-9])")
IPV4 = re.compile(r"(?<![0-9.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![0-9.])")


def recorded():
    paths = sorted(FOLDER.glob("*.json"))
    assert paths
    return paths


def scrubbed(name, text):
    for found in UUID.findall(text):
        assert PLACEHOLDER.fullmatch(found), (name, found)
    assert set(TWELVE_DIGITS.findall(text)) <= {"123456789012"}, name
    assert all(ip.startswith("192.0.2.") for ip in IPV4.findall(text)), name


def test_recorded_http_events_carry_placeholder_ids_the_example_account_and_a_documentation_address():
    for path in recorded():
        scrubbed(path.name, path.read_text(encoding="utf-8"))


def test_the_bodies_of_recorded_http_events_once_decoded_carry_placeholder_ids_only():
    for path in recorded():                     # base64, gzip, event-stream frames and the chunks inside them
        for text in kit.decoded_bodies(json.loads(path.read_text(encoding="utf-8"))):
            scrubbed(path.name, text)


def test_each_recorded_http_call_keeps_one_request_id_on_both_points():
    by_call = {}
    for path in recorded():
        doc = json.loads(path.read_text(encoding="utf-8"))
        assert "event" in doc and "http" in doc["event"], path.name
        by_call.setdefault(path.stem.split("_", 1)[1], set()).add(doc["client_context"]["custom"]["REQUEST_ID"])
    assert all(len(ids) == 1 for ids in by_call.values()), by_call
