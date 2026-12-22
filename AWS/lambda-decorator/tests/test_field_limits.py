"""Metadata values longer than Prisma AIRS accepts are shortened, so the scan is still sent.

AIRS refuses a scan request (HTTP 400) when a metadata value is longer than its field takes in UTF-8 bytes, and the
decorator blocks on a refusal. The responder below refuses such requests the same way. A longer value goes as its
first bytes, cut at a character boundary, then "~" and the first 16 hex digits of the SHA-256 of the whole value, so
it stays readable and distinct.
"""
import hashlib
import re
import types

from conftest import dec

# The longest value AIRS takes for each field the decorator sends, in UTF-8 bytes.
TOP_LIMITS = {"session_id": 100, "transaction_id": 100}
METADATA_LIMITS = {"app_name": 100, "app_user": 100, "ai_model": 100}
AGENT_LIMITS = {"agent_id": 256, "agent_version": 50, "agent_arn": 2048}
SUFFIX = re.compile(r"~[0-9a-f]{16}\Z")
LONG_USER = "user-" + "u" * 145                     # 150 characters
LONG_SESSION = "conversation-" + "c" * 137          # 150 characters
LONG_AGENT_ID = "agent-" + "i" * 294                # 300 characters
LONG_VERSION = "v" * 150
LONG_ARN = "arn:aws:bedrock:us-east-1:111122223333:agent/" + "r" * 2100


def shortened(value, limit):
    data = value.encode("utf-8")
    return data[:limit - 17].decode("utf-8", "ignore") + "~" + hashlib.sha256(data).hexdigest()[:16]


def fits(value, limit):
    return len(value.encode("utf-8")) <= limit and bool(SUFFIX.search(value))


def _over(value, limit):
    return value is not None and len(str(value).encode("utf-8")) > limit


def strict(default="prompt_allow"):
    """A responder that refuses a value longer than its field takes (HTTP 400), as the live service does."""
    def respond(body):
        meta = body.get("metadata") or {}
        agent = meta.get("agent_meta") or {}
        over = [k for k, n in TOP_LIMITS.items() if _over(body.get(k), n)]
        over += [k for k, n in METADATA_LIMITS.items() if _over(meta.get(k), n)]
        over += [k for k, n in AGENT_LIMITS.items() if _over(agent.get(k), n)]
        if over:
            respond.refused.append(over)
            return 400, {"error": {"message": "value too long"}}
        return default
    respond.refused = []
    return respond


def test_long_user_session_and_agent_values_are_shortened_and_the_scan_goes_through(airs):
    airs.respond = strict()

    @dec.airs_protect(app_name="t", app_user_from=lambda e, c: LONG_USER, session_id_from=lambda e, c: LONG_SESSION,
                      agent_meta={"agent_id": LONG_AGENT_ID, "agent_version": LONG_VERSION, "agent_arn": LONG_ARN})
    def handler(event, context=None):
        return "All fine."

    assert handler({"prompt": "hello"}) == "All fine."
    assert len(airs.bodies) == 2 and airs.respond.refused == []     # the prompt and the response leg
    for body in airs.bodies:
        assert body["metadata"]["app_user"] == shortened(LONG_USER, 100)
        assert body["session_id"] == shortened(LONG_SESSION, 100)
        assert body["metadata"]["agent_meta"] == {"agent_id": shortened(LONG_AGENT_ID, 256),
                                                  "agent_version": shortened(LONG_VERSION, 50),
                                                  "agent_arn": shortened(LONG_ARN, 2048)}
        assert fits(body["metadata"]["app_user"], 100) and fits(body["session_id"], 100)
        for field, limit in AGENT_LIMITS.items():
            assert fits(body["metadata"]["agent_meta"][field], limit), field


def test_a_long_request_id_app_name_and_model_id_are_shortened(airs):
    airs.respond = strict()
    model = "arn:aws:bedrock:us-east-1:111122223333:custom-model/" + "m" * 120
    request_id = "request-" + "q" * 142

    @dec.airs_protect(app_name="a" * 150, ai_model=model, scan_response=False)
    def handler(event, context=None):
        return "ok"

    assert handler({"prompt": "hello"}, types.SimpleNamespace(aws_request_id=request_id)) == "ok"
    assert airs.respond.refused == []
    body = airs.bodies[0]
    assert body["transaction_id"] == shortened(request_id, 100)
    assert body["metadata"]["app_name"] == shortened(dec.APP_NAME_PREFIX + "-" + "a" * 150, 100)
    assert body["metadata"]["ai_model"] == shortened(model, 100)


def test_a_model_id_from_a_callable_is_shortened(airs):
    airs.respond = strict()
    model = "arn:aws:bedrock:us-east-1:111122223333:custom-model/" + "m" * 120

    @dec.airs_protect(app_name="t", ai_model=lambda e, c: model, scan_response=False)
    def handler(event, context=None):
        return "ok"

    assert handler({"prompt": "hello"}) == "ok" and airs.respond.refused == []
    assert airs.bodies[0]["metadata"]["ai_model"] == shortened(model, 100)


def test_an_action_group_events_session_and_agent_are_shortened(airs):
    airs.respond = strict(default="tools_list_allow")
    event = {"messageVersion": "1.0", "agent": {"name": "support", "id": "A" * 300, "alias": "TSTALIASID",
                                                "version": "V" * 60},
             "inputText": "Refund order 7", "sessionId": LONG_SESSION, "actionGroup": "billing",
             "function": "refund_order", "parameters": [{"name": "order", "type": "string", "value": "7"}],
             "sessionAttributes": {}, "promptSessionAttributes": {}}

    @dec.airs_protect(app_name="t", scan_response=False)
    def handler(event, context=None):
        return {"messageVersion": "1.0", "response": {"actionGroup": "billing", "function": "refund_order",
                                                      "functionResponse": {"responseBody": {"TEXT": {
                                                          "body": "refunded"}}}}}

    assert handler(event)["response"]["functionResponse"]["responseBody"]["TEXT"]["body"] == "refunded"
    assert airs.respond.refused == []
    body = airs.bodies[0]
    assert body["session_id"] == shortened(LONG_SESSION, 100)
    assert body["metadata"]["agent_meta"] == {"agent_id": shortened("A" * 300, 256),
                                              "agent_version": shortened("V" * 60, 50)}


def test_each_agent_field_keeps_its_own_limit_and_other_members_are_kept(airs):
    airs.respond = strict()
    agent_id, arn = "agent-" + "i" * 244, "arn:aws:bedrock:us-east-1:111122223333:agent/" + "r" * 150
    given = {"agent_id": agent_id, "agent_version": "v" * 50, "agent_arn": arn, "team": "support"}

    @dec.airs_protect(app_name="t", agent_meta=given, scan_response=False)
    def handler(event, context=None):
        return "ok"

    assert handler({"prompt": "hello"}) == "ok" and airs.respond.refused == []
    assert airs.bodies[0]["metadata"]["agent_meta"] == given


def test_characters_are_never_cut_and_surrogate_pairs_are_joined_first(airs):
    airs.respond = strict()

    @dec.airs_protect(app_name="t", scan_response=False, app_user_from=lambda e, c: "\ud840\udc00" * 75,
                      session_id_from=lambda e, c: "\u00e9" * 150)
    def handler(event, context=None):
        return "ok"

    assert handler({"prompt": "hello"}) == "ok" and airs.respond.refused == []
    body = airs.bodies[0]
    assert body["metadata"]["app_user"] == "\U00020000" * 20 + shortened("\U00020000" * 75, 100)[-17:]
    assert body["session_id"] == "\u00e9" * 41 + shortened("\u00e9" * 150, 100)[-17:]
