"""AIRS answers HTTP 400 for metadata values over their byte limits, which would block every call: values are fitted."""
import hashlib

import gateway_testkit as kit
from gateway_testkit import gw

SSO_ROLE = ("arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/us-west-2/"
            "AWSReservedSSO_ExampleAdministratorAccess_0123456789abcdef")
LONG_SESSION_ROLE = "arn:aws:sts::111122223333:assumed-role/example-agent-role/" + "s" * 90


def fitted(value, limit=100):
    data = value.encode("utf-8")
    return data[:limit - 17].decode("utf-8", "ignore") + "~" + hashlib.sha256(data).hexdigest()[:16]


def sent_metadata(airs, event, ctx):
    out = gw.handler(event, ctx)
    assert not kit.is_block(out)
    return airs.calls[-1]["json"]


def test_an_iam_role_arn_with_a_path_is_sent_without_the_path(airs):
    event, ctx = kit.request_event(kit.call("a___t", {"q": "x"}), identity=SSO_ROLE)
    sent = sent_metadata(airs, event, ctx)
    assert sent["metadata"]["app_user"] == \
        "arn:aws:iam::111122223333:role/AWSReservedSSO_ExampleAdministratorAccess_0123456789abcdef"


def test_a_long_app_user_is_fitted_to_100_bytes_and_still_scanned(airs):
    event, ctx = kit.request_event(kit.call("a___t", {"q": "x"}), identity=LONG_SESSION_ROLE)
    sent = sent_metadata(airs, event, ctx)
    assert sent["metadata"]["app_user"] == fitted(LONG_SESSION_ROLE)
    assert len(sent["metadata"]["app_user"].encode("utf-8")) <= 100


def test_long_app_name_session_and_transaction_ids_are_fitted(airs, env):
    env.setenv("PRISMA_AIRS_APP_NAME", "a" * 120)
    rid = "r" * 150
    headers = {"Mcp-Session-Id": "m" * 150}
    event, ctx = kit.request_event(kit.call("a___t", {"q": "x"}), headers=headers, custom={"REQUEST_ID": rid})
    sent = sent_metadata(airs, event, ctx)
    for value in (sent["metadata"]["app_name"], sent["session_id"], sent["transaction_id"]):
        assert len(value.encode("utf-8")) <= 100
        assert value[-17] == "~" and all(c in "0123456789abcdef" for c in value[-16:])
