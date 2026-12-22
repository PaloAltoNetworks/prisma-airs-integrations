"""STREAM response mode: batches of a streamed reply follow PRISMA_AIRS_ON_UNSCANNABLE.

In STREAM mode the gateway hands the RESPONSE point a streamed reply in batches of events, one after another, and
only the first batch can set the status the client gets; text already sent stays sent. So batches are not scanned:
allow passes each batch on unchanged; block answers the first batch with status 403, contentType application/json and
every event blanked ({}), and blanks every event of the later ones. The envelope of the first batch is the same as
that of the later ones (the same status, headers, request and request id, measured); what tells the first apart is
its first event, which opens the stream in every model dialect and in A2A. An agent's own events (an AgentCore Runtime
target) open nothing; there the first batch is the first this container sees for the gateway's request id (the
batches of one reply ran in one container, measured).
"""
import collections
import copy

import pytest

import gateway_testkit as kit
from gateway_testkit import gw

OPENING = ["response_chat_completions_stream_max2", "response_messages_brief55_stream_max2",
           "response_invoke_stream_star_max2", "response_invoke_stream_poet_brief55_max2",
           "response_invoke_stream_translated_mantle_max2", "response_responses_stream_max2",
           "response_responses_web_search_ergo_stream_max2", "response_a2a_message_stream_max2"]


@pytest.fixture(autouse=True)
def fresh_container(monkeypatch):
    monkeypatch.setattr(gw, "_STREAMS", collections.OrderedDict())


def later(name, after_first=True):
    """A later batch of the same reply: the recorded first batch without the event that opened the stream. With
    after_first the first batch has gone through this container before, as the gateway sends them."""
    event, ctx = kit.http_fixture(name)
    if after_first:
        gw.handler(copy.deepcopy(event), ctx)
    response = event["http"]["gatewayResponse"]
    assert len(response["events"]) >= 2
    response["events"] = response["events"][1:]
    return event, ctx


def resp_of(output):
    return output["http"]["transformedGatewayResponse"]


@pytest.mark.parametrize("name", OPENING)
def test_the_first_batch_opens_its_stream_and_a_block_sets_the_status(airs, name):
    event, ctx = kit.http_fixture(name)
    events = event["http"]["gatewayResponse"]["events"]
    assert event["http"]["gatewayResponse"]["isStreamingResponse"] is True and event["http"]["gatewayResponse"]["statusCode"] == 200
    assert gw._opens_stream(events) is True
    decision = gw._guarded(event, ctx, None, gw.RESPONSE)
    assert decision.action == "block" and decision.reason.startswith("unscannable")
    assert resp_of(decision.output) == {"statusCode": 403, "contentType": "application/json",
                                        "events": [{} for _ in events]}
    assert airs.calls == []


@pytest.mark.parametrize("name", OPENING)
def test_a_later_batch_continues_its_stream_and_a_block_only_blanks_its_events(airs, name):
    event, ctx = later(name)
    events = event["http"]["gatewayResponse"]["events"]
    assert gw._opens_stream(events) is False
    assert resp_of(gw.handler(event, ctx)) == {"events": [{} for _ in events]}
    assert airs.calls == []


@pytest.mark.parametrize("name", OPENING[:2])
def test_a_later_batch_in_a_container_that_saw_no_batch_of_its_reply_sets_the_status_the_gateway_ignores(airs, name):
    event, ctx = later(name, after_first=False)
    assert resp_of(gw.handler(event, ctx))["statusCode"] == 403


def test_an_agents_own_events_open_nothing_so_the_first_batch_this_container_sees_is_the_first(airs):
    event, ctx = kit.http_fixture("response_runtime_sse_max2")
    events = event["http"]["gatewayResponse"]["events"]
    assert gw._opens_stream(events) is None
    assert resp_of(gw.handler(event, ctx)) == {"statusCode": 403, "contentType": "application/json",
                                               "events": [{} for _ in events]}
    assert resp_of(gw.handler(copy.deepcopy(event), ctx)) == {"events": [{} for _ in events]}
    other = kit.Context(dict(kit.http_load("response_runtime_sse_max2")["client_context"]["custom"],
                             REQUEST_ID="00000000-0000-4000-8000-000000000998"))
    assert "statusCode" in resp_of(gw.handler(copy.deepcopy(event), other))      # another reply


def test_the_container_remembers_a_bounded_number_of_streams(airs, monkeypatch):
    monkeypatch.setattr(gw, "STREAM_SEEN", 3)
    event, _ctx = kit.http_fixture("response_runtime_sse_max2")
    custom = kit.http_load("response_runtime_sse_max2")["client_context"]["custom"]
    for n in range(10):
        gw.handler(copy.deepcopy(event), kit.Context(dict(custom, REQUEST_ID="00000000-0000-4000-8000-%012d" % n)))
    assert len(gw._STREAMS) == 3


@pytest.mark.parametrize("name", OPENING + ["response_runtime_sse_max2"])
def test_allow_passes_every_batch_on_unchanged(airs, env, name):
    env.setenv("PRISMA_AIRS_ON_UNSCANNABLE", "allow")
    event, ctx = kit.http_fixture(name)
    decision = gw.scan_response(event)
    assert decision.action == "allow" and decision.output == kit.PASS_HTTP
    assert decision.reason == "unscannable: a streamed batch (STREAM response mode) is not scanned; " \
                              "PRISMA_AIRS_ON_UNSCANNABLE=allow"
    if name != "response_runtime_sse_max2":
        assert gw.handler(later(name)[0], ctx) == kit.PASS_HTTP
    assert airs.calls == []


def test_a_configuration_problem_blocks_a_later_batch_by_blanking_its_events(airs, env):
    env.setenv("PRISMA_AIRS_ON_ERROR", "sometimes")
    event, ctx = later("response_messages_brief55_stream_max2")
    resp = resp_of(gw.handler(event, ctx))
    assert resp == {"events": [{} for _ in event["http"]["gatewayResponse"]["events"]]}


@pytest.mark.parametrize("events", [[], [{"data": "plain"}], [{"event": "x"}], ["not an object"],
                                    [{"data": {"choices": "odd"}}], [{"data": {"jsonrpc": "2.0", "result": 5}}],
                                    [{"data": {"type": 7}}]])
def test_odd_batches_never_raise_and_keep_the_stream_shape(airs, events):
    event, ctx = kit.http_fixture("response_chat_completions_stream_max2")
    event["http"]["gatewayResponse"]["events"] = events
    resp = resp_of(gw.handler(event, ctx))
    assert "body" not in resp and resp["events"] == [{} for _ in events]


def test_a_reply_that_is_not_streamed_stays_buffered_in_stream_mode_and_is_read(airs):
    event, ctx = kit.http_fixture("response_chat_completions_plain")
    assert event["http"]["gatewayResponse"]["isStreamingResponse"] is False
    assert gw.handler(event, ctx) == kit.PASS_HTTP and len(airs.calls) == 1


def test_the_emergency_block_of_a_later_batch_only_blanks_its_events(airs, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("internal failure")
    monkeypatch.setattr(gw, "_decide", broken)
    event, ctx = later("response_messages_brief55_stream_max2")
    resp = resp_of(gw.handler(event, ctx))
    assert resp == {"events": [{} for _ in event["http"]["gatewayResponse"]["events"]]}
    event, ctx = kit.http_fixture("response_messages_brief55_stream_max2")
    assert resp_of(gw.handler(event, ctx))["statusCode"] == 403


@pytest.mark.parametrize("data", [
    {"jsonrpc": "2.0", "id": 1, "result": {"kind": "status-update", "taskId": "t", "status": {"state": "working"}}},
    {"choices": [], "usage": {"total_tokens": 3}},
    {"type": "error", "error": {"type": "overloaded_error", "message": "busy"}},
])
def test_a_first_batch_whose_first_event_looks_like_a_continuation_still_sets_the_status(airs, data):
    event, ctx = kit.http_fixture("response_chat_completions_stream_max2")
    event["http"]["gatewayResponse"]["events"] = [{"data": data}]
    assert gw._opens_stream(event["http"]["gatewayResponse"]["events"]) is False
    resp = resp_of(gw.handler(event, ctx))
    assert resp == {"statusCode": 403, "contentType": "application/json", "events": [{}]}
    assert resp_of(gw.handler(copy.deepcopy(event), ctx)) == {"events": [{}]}       # the next batch of that reply
