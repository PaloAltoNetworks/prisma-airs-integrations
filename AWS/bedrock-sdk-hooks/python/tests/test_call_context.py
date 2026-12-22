"""session_id and app_user per call: scan_context() sets them for the calls made inside it (a context variable, so
threads and asyncio tasks each keep their own), over the values the client was protected with."""
import threading

from conftest import MODEL, H, converse_stream_events, user


def call(client, fake, text="hello"):
    fake.converse([{"text": "ok"}])
    client.converse(modelId=MODEL, messages=[user(text)])


def test_scan_context_sets_session_and_user_for_calls_inside_it(bedrock, airs):
    client, fake = bedrock(session_id="client-session", app_user="client-user")
    with H.scan_context(session_id="conversation-42", app_user="alice@example.com"):
        call(client, fake, "first")
    call(client, fake, "second")
    bodies = airs.bodies()
    assert [(b.get("session_id"), b["metadata"].get("app_user")) for b in bodies] == [
        ("conversation-42", "alice@example.com"), ("conversation-42", "alice@example.com"),
        ("client-session", "client-user"), ("client-session", "client-user")]


def test_an_inner_context_overrides_only_what_it_sets(bedrock, airs):
    client, fake = bedrock()
    with H.scan_context(session_id="outer", app_user="outer-user"):
        with H.scan_context(app_user="inner-user"):
            call(client, fake)
    body = airs.bodies()[0]
    assert body["session_id"] == "outer" and body["metadata"]["app_user"] == "inner-user"


def test_threads_keep_their_own_context(bedrock, airs):
    client, fake = bedrock()
    barrier = threading.Barrier(4)

    def run(i):
        with H.scan_context(session_id="session-%d" % i, app_user="user-%d" % i):
            barrier.wait()
            call(client, fake, "question from %d" % i)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    pairs = {(b["session_id"], b["metadata"]["app_user"]) for b in airs.bodies()}
    assert pairs == {("session-%d" % i, "user-%d" % i) for i in range(4)}


def test_a_stream_read_after_the_context_ends_keeps_the_call_values(bedrock, airs):
    client, fake = bedrock()
    fake.converse_stream(converse_stream_events("Sure."))
    with H.scan_context(session_id="conversation-7"):
        reply = client.converse_stream(modelId=MODEL, messages=[user("hi")])
    list(reply["stream"])
    assert [b.get("session_id") for b in airs.bodies()] == ["conversation-7", "conversation-7"]


def test_without_any_value_no_session_or_user_is_sent(bedrock, airs):
    client, fake = bedrock()
    call(client, fake)
    body = airs.bodies()[0]
    assert "session_id" not in body and "app_user" not in body["metadata"]
