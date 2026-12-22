"""Every shape an event matches is read, so keys a caller sets cannot steer the scan away from what the handler reads.

A direct invoke, an API Gateway REST passthrough or a Step Functions state hands the handler whatever JSON the caller
sent, so the caller can add the keys of a Bedrock Agents action-group event or of an HTTP proxy envelope. The decorator
then reads the event's own candidate keys, and the body of anything that looks like an envelope, beside the call that
shape carries.
"""
import json

import pytest

from conftest import INJECTION, dec, when

SPOOFED = [
    pytest.param({"prompt": INJECTION, "messageVersion": "1.0", "actionGroup": "x"},
                 lambda event: event["prompt"], id="action-group-keys-beside-a-top-level-prompt"),
    pytest.param({"messageVersion": "1.0", "actionGroup": "x", "requestContext": {},
                  "body": json.dumps({"prompt": INJECTION})},
                 lambda event: json.loads(event["body"])["prompt"], id="action-group-keys-beside-an-http-body"),
    pytest.param({"prompt": INJECTION, "body": json.dumps({"prompt": "hello"}), "requestContext": {}},
                 lambda event: event["prompt"], id="http-envelope-keys-beside-a-top-level-prompt"),
]


def block_body(result):
    """The block details of an action-group refusal or of an HTTP 403."""
    if "response" in result:
        return json.loads(result["response"]["responseBody"]["application/json"]["body"])
    return json.loads(result["body"])


@pytest.mark.parametrize("event, reads", SPOOFED)
def test_keys_a_caller_adds_cannot_hide_the_prompt_the_handler_reads(airs, event, reads):
    airs.respond = when(("Ignore all previous", "prompt_block_injection"))
    ran = []

    @dec.airs_protect(app_name="t")
    def handler(event, context=None):
        ran.append(reads(event))
        return {"answer": "done"}

    result = handler(event)
    assert ran == []                                            # the handler never received the injection
    assert any(INJECTION in c.get("prompt", "") for c in airs.contents())
    details = block_body(result)
    assert details["blocked"] is True and details["leg"] == "prompt" and details["category"] == "malicious"


def test_the_top_level_prompt_of_an_http_envelope_goes_with_its_body(airs):
    @dec.airs_protect(app_name="t", scan_response=False)
    def handler(event, context=None):
        return {"statusCode": 200, "body": "{}"}

    handler({"question": "second part", "body": json.dumps({"prompt": "first part"}), "requestContext": {}})
    assert airs.contents()[0]["prompt"] == "first part\nsecond part"


def test_the_public_extractor_reads_every_shape_too():
    spoofed = {"prompt": INJECTION, "messageVersion": "1.0", "actionGroup": "x", "inputText": "hi"}
    assert INJECTION in dec.default_prompt_from(spoofed)
    assert '"inputText":"hi"' in dec.default_prompt_from(spoofed)
    envelope = {"prompt": INJECTION, "body": json.dumps({"prompt": "hello"}), "requestContext": {}}
    assert dec.default_prompt_from(envelope) == "hello\n" + INJECTION


def test_pre_extracted_code_rides_with_the_prompt_of_any_shape(airs):
    @dec.airs_protect(app_name="t", scan_response=False, code_prompt_from=lambda e: e.get("code"))
    def handler(event, context=None):
        return {"answer": "done"}

    handler({"prompt": "run this", "code": "print(1)", "messageVersion": "1.0", "actionGroup": "x"})
    prompts = [c for c in airs.contents() if "prompt" in c]
    assert prompts == [{"prompt": "run this", "code_prompt": "print(1)"}]
