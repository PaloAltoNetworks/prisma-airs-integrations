"""History does not grow the scans: each piece of content is scanned once per protected client (a verdict cache that
holds clean allows only), and the response leg sends the newest user turn alone as context."""
import threading

import pytest

from conftest import INJECTION, MODEL, H, fixture, log_records, user


def converse(client, fake, messages, reply="ok"):
    fake.converse([{"text": reply}])
    return client.converse(modelId=MODEL, messages=messages)


def prompts(airs):
    return [c["prompt"] for c in airs.contents() if "response" not in c and "tool_event" not in c]


def test_each_turn_is_scanned_once_per_client(bedrock, airs, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    client, fake = bedrock()
    first = [user("What is the refund window?")]
    converse(client, fake, first, reply="Thirty days.")
    second = first + [{"role": "assistant", "content": [{"text": "Thirty days."}]}, user("And for sale items?")]
    converse(client, fake, second)
    assert prompts(airs) == ["What is the refund window?", "And for sale items?"]
    prompt_logs = [r for r in log_records(caplog) if r["leg"] == "prompt"]
    assert prompt_logs[-1].get("cache_hits") == 1


def test_a_call_whose_turns_are_all_known_sends_no_prompt_scan(bedrock, airs, caplog):
    caplog.set_level("INFO", logger="prisma_airs")
    client, fake = bedrock()
    converse(client, fake, [user("hello")])
    converse(client, fake, [user("hello")])
    assert prompts(airs) == ["hello"]
    last = [r for r in log_records(caplog) if r["leg"] == "prompt"][-1]
    assert last["action"] == "allow" and last.get("cache_hits") == 1


def test_a_blocked_text_is_scanned_again_on_every_call(bedrock, airs):
    client, fake = bedrock()
    for _ in range(2):
        with pytest.raises(H.PrismaAirsBlocked):
            client.converse(modelId=MODEL, messages=[user(INJECTION)])
    assert prompts(airs) == [INJECTION, INJECTION]
    assert fake.sent == []


@pytest.mark.parametrize("style", ["raise", "respond"])
def test_a_blocked_turn_left_in_the_history_blocks_the_next_call_until_it_is_cut(bedrock, airs, style):
    """What an agent framework that keeps the user's message after a blocked call runs into."""
    client, fake = bedrock(on_block=style)
    history = [user("hello"), {"role": "assistant", "content": [{"text": "Hi."}]}]

    def ask(messages):
        fake.converse([{"text": "ok"}])
        try:
            return client.converse(modelId=MODEL, messages=messages)["stopReason"] != "content_filtered"
        except H.PrismaAirsBlocked:
            return False

    refused = history + [user(INJECTION)]
    assert ask(refused) is False
    left = refused + [{"role": "assistant", "content": [{"text": "Blocked."}]}]
    assert ask(left + [user("What is the refund window?")]) is False
    assert ask(history + [user("What is the refund window?")]) is True


def test_an_allow_that_came_from_an_outage_is_not_cached(bedrock, airs):
    import socket
    client, fake = bedrock(on_error="allow")
    airs.queue.append(socket.timeout("timed out"))
    converse(client, fake, [user("hello")])
    converse(client, fake, [user("hello")])
    assert prompts(airs) == ["hello", "hello"]


def test_a_degraded_allow_is_not_cached(bedrock, airs):
    client, fake = bedrock()
    degraded = fixture("prompt_allow")["answer"]
    degraded["timeout"] = True
    airs.queue.append((200, degraded))
    converse(client, fake, [user("hello")])
    converse(client, fake, [user("hello")])
    assert prompts(airs) == ["hello", "hello"]


def test_the_cache_key_follows_the_profile_and_the_key(bedrock, airs, monkeypatch):
    client, fake = bedrock()
    converse(client, fake, [user("hello")])
    monkeypatch.setenv("PRISMA_AIRS_PROFILE_NAME", "another-profile")
    converse(client, fake, [user("hello")])
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", "another-key")
    converse(client, fake, [user("hello")])
    assert prompts(airs) == ["hello", "hello", "hello"]


def test_each_protected_client_has_its_own_cache(bedrock, airs):
    one, fake_one = bedrock()
    two, fake_two = bedrock()
    converse(one, fake_one, [user("hello")])
    converse(two, fake_two, [user("hello")])
    assert prompts(airs) == ["hello", "hello"]


def test_cache_entries_expire_after_ten_minutes(bedrock, airs, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(H, "_monotonic", lambda: clock[0])
    client, fake = bedrock()
    converse(client, fake, [user("hello")])
    clock[0] += 599
    converse(client, fake, [user("hello")])
    clock[0] += 2
    converse(client, fake, [user("hello")])
    assert prompts(airs) == ["hello", "hello"]


def test_the_cache_keeps_the_most_recently_used_entries():
    cache = H._VerdictCache(max_entries=3, ttl=600)
    for key in ("a", "b", "c"):
        cache.store(key)
    assert cache.has("a")                    # a is now the most recently used
    cache.store("d")                         # evicts b, the least recently used
    assert [k for k in "abcd" if cache.has(k)] == ["a", "c", "d"]


def test_the_cache_holds_at_most_4096_entries_by_default():
    cache = H._VerdictCache()
    for i in range(5000):
        cache.store("key-%d" % i)
    assert len(cache) == 4096 and not cache.has("key-0") and cache.has("key-4999")


def test_the_response_leg_sends_only_the_newest_user_turn_as_context(bedrock, airs):
    client, fake = bedrock()
    converse(client, fake, [user("an old question"), {"role": "assistant", "content": [{"text": "an answer"}]},
                            user("the newest question")])
    response = [c for c in airs.contents() if "response" in c][0]
    assert response["prompt"] == "the newest question"


def test_the_context_is_cut_to_2000_characters_and_ten_urls(bedrock, airs):
    client, fake = bedrock()
    urls = " ".join("https://site%d.example/page" % i for i in range(12))
    converse(client, fake, [user(urls + " " + "and some words " * 200)])
    context = [c for c in airs.contents() if "response" in c][0]["prompt"]
    assert len(context) <= 2000 and context.count("https://") == 10


def test_response_chunks_hold_at_most_90_urls(bedrock, airs):
    client, fake = bedrock()
    converse(client, fake, [user("list the links")],
             reply=" ".join("https://site%d.example/" % i for i in range(150)))
    chunks = [c["response"] for c in airs.contents() if "response" in c]
    assert len(chunks) == 2 and all(c.count("https://") <= 90 for c in chunks)


def test_without_a_prompt_scan_no_context_is_sent(bedrock, airs):
    client, fake = bedrock(scan_prompt=False)
    converse(client, fake, [user("hello")])
    assert airs.contents() == [{"response": "ok"}]


def test_concurrent_calls_never_get_another_calls_verdict(bedrock, airs):
    client, fake = bedrock(on_block="respond")
    errors, results = [], {}

    def run(i):
        try:
            text = INJECTION if i % 2 else "harmless question %d" % (i // 2 % 3)
            if i % 2 == 0:
                fake.converse([{"text": "fine %d" % i}])
            reply = client.converse(modelId=MODEL, messages=[user(text)])
            results[i] = reply.get("ResponseMetadata", {}).get("PrismaAirs", {}).get("blocked", False)
        except Exception as exc:              # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert all(results[i] is bool(i % 2) for i in range(16))
    assert prompts(airs).count(INJECTION) == 8          # every blocked call was scanned, none answered from the cache
