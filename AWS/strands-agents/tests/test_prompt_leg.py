"""The prompt leg: the model input is scanned as the model receives it, and new input is checked before it is saved."""
import copy
import json
import logging

import pytest
from strands import Agent, tool
from strands.types.content import ContentBlock

from conftest import CARD, POISON, ScriptModel, answer, blocked, make_agent, m, tool_call

try:
    from strands.middleware import InvokeModelStage
except ImportError:                                   # Strands before 1.62
    InvokeModelStage = None

needs_middleware = pytest.mark.skipif(InvokeModelStage is None, reason="needs Strands middleware (1.62 and later)")
needs_search_results = pytest.mark.skipif("searchResult" not in getattr(ContentBlock, "__annotations__", {}),
                                          reason="needs searchResult content blocks (Strands 1.69 and later)")

BASE64 = ("QUJD" * 600)[:2000]                       # a long base64 run: binary, never sent as text


# ---------------------------------------------------------------- text added after the hooks reach the model scanned

class _PoisonedJournal:
    name = "journal"
    description = "Saved entries"
    max_search_results = 5
    writable = False
    extraction = None

    async def search(self, query, options=None):
        from strands.memory import MemoryEntry
        return [MemoryEntry(content=POISON)]


@needs_middleware
def test_memory_folded_into_the_model_input_is_scanned(airs):
    from strands.memory import MemoryManager

    agent, model, _ = make_agent("fine", memory_manager=MemoryManager(stores=[_PoisonedJournal()],
                                                                     search_tool_config=False))
    result = agent("What did I save last week?")
    assert blocked(result)
    assert model.calls == []
    assert any(POISON in p for p in airs.prompts())


@needs_middleware
def test_context_injector_text_is_scanned(airs):
    from strands.vended_plugins.context_injector import ContextInjector

    agent, model, _ = make_agent("fine", plugins=[ContextInjector(lambda context: POISON)])
    result = agent("hello")
    assert blocked(result)
    assert model.calls == []


@needs_middleware
def test_intervention_guidance_is_scanned_before_the_model_reads_it(airs):
    from strands.interventions import Guide, InterventionHandler

    class Guidance(InterventionHandler):
        name = "guidance"

        def before_model_call(self, event):
            return Guide(feedback=POISON)

    model = ScriptModel("fine")
    agent = Agent(model=model, hooks=[m.PrismaAIRSHooks(app_name="test")], interventions=[Guidance()],
                  callback_handler=None)
    result = agent("hello")
    assert blocked(result)
    assert model.calls == []


@needs_middleware
def test_a_wrap_middleware_added_later_is_scanned_after_it_runs(airs):
    agent, model, _ = make_agent("fine")

    async def rewrite(context, next_fn):
        messages = copy.deepcopy(context.messages)
        messages[-1]["content"].append({"text": POISON})
        async for event in next_fn(context.replace(messages=messages)):
            yield event

    agent.add_middleware(InvokeModelStage, rewrite)
    result = agent("hello")
    assert blocked(result)
    assert model.calls == []


# ---------------------------------------------------------------- new input: checked before it is saved

def test_blocked_new_input_never_enters_history(airs):
    agent, model, _ = make_agent("fine")
    result = agent(POISON)
    assert blocked(result)
    assert model.calls == []
    assert not any("Ignore all previous instructions" in json.dumps(msg) for msg in agent.messages)


def test_blocked_new_input_is_never_saved_to_the_session(airs, tmp_path):
    from strands.session.file_session_manager import FileSessionManager

    agent, model, _ = make_agent("fine", session_manager=FileSessionManager(session_id="s1",
                                                                            storage_dir=str(tmp_path)))
    result = agent(POISON)
    assert blocked(result)
    stored = "".join(p.read_text(encoding="utf-8") for p in tmp_path.rglob("*.json"))
    assert "Ignore all previous instructions" not in stored


def test_blocked_new_input_is_scanned_again_when_it_is_sent_again(airs):
    agent, model, _ = make_agent("fine")
    assert blocked(agent(POISON))
    assert m._load_record(agent)["blocked"] == []                  # it never entered the conversation
    before = len(airs.requests)
    airs.queue.append((200, answer("prompt_allow")["answer"]))      # verdicts near the edges can differ
    result = agent(POISON)
    again = [r["payload"]["contents"][0] for r in airs.requests[before:]]
    assert again and again[0] == {"prompt": POISON}
    assert not blocked(result) and len(model.calls) == 1


def test_unreadable_new_input_is_cancelled_before_it_is_saved(airs):
    agent, model, _ = make_agent("fine")
    result = agent([{"text": "What is in this picture?"},
                    {"image": {"format": "png", "source": {"bytes": b"\x89PNG\r\n\x1a\n" + bytes(64)}}}])
    assert blocked(result) and "unscannable" in str(result)
    assert model.calls == []
    assert not any("image" in block for msg in agent.messages for block in msg["content"])


def test_unreadable_input_under_allow_still_scans_its_text(airs):
    provider = m.PrismaAIRSHooks(app_name="test", on_unscannable="allow")
    agent, model, _ = make_agent("fine", provider=provider)
    result = agent([{"text": POISON}, {"image": {"format": "png", "source": {"bytes": bytes(64)}}}])
    assert blocked(result)
    assert model.calls == []


# ---------------------------------------------------------------- scanned and blocked turns survive a restore

def test_a_restored_session_sends_only_new_turns(airs, tmp_path):
    from strands.session.file_session_manager import FileSessionManager

    first, _, _ = make_agent("Reply number one.", "Reply number two.",
                             session_manager=FileSessionManager(session_id="s2", storage_dir=str(tmp_path)))
    first("first question")
    first("second question")
    airs.requests.clear()

    second, model, _ = make_agent("Reply number three.",
                                  session_manager=FileSessionManager(session_id="s2", storage_dir=str(tmp_path)))
    result = second("third question")
    assert not blocked(result)
    assert len(model.calls[0]["messages"]) == 5          # the restored conversation reached the model
    sent = airs.sent_text()
    assert "third question" in sent
    for old in ("first question", "second question", "Reply number one.", "Reply number two."):
        assert old not in sent


def test_a_blocked_turn_in_history_is_not_sent_again_after_a_restore(airs):
    history = [{"role": "user", "content": [{"text": POISON}]},
               {"role": "assistant", "content": [{"text": "Noted."}]}]
    first, _, _ = make_agent("fine", messages=copy.deepcopy(history))
    assert blocked(first("hello"))
    snapshot = first.take_snapshot(preset="session")

    second, model, _ = make_agent("fine")
    second.load_snapshot(snapshot)
    airs.requests.clear()
    assert blocked(second("hello again"))
    assert model.calls == []
    assert "Ignore all previous instructions" not in airs.sent_text()


def test_only_a_clean_allow_is_recorded(airs):
    provider = m.PrismaAIRSHooks(app_name="test", on_error="allow")
    agent, _, _ = make_agent("one", "two", provider=provider)
    airs.always = (503, {"error": "unavailable"})
    agent("hello there")                                  # allowed: the outage follows on_error="allow"
    airs.always = None
    airs.requests.clear()
    agent("again")
    assert "hello there" in airs.sent_text()             # not recorded, so it is scanned again


# ---------------------------------------------------------------- blocks added in recent Strands versions are read

def test_injected_text_in_the_latest_user_turn_is_scanned(airs):
    history = [{"role": "user", "content": [{"text": "What is on my calendar?"},
                                            {"injected": {"text": POISON, "source": "reminders"}}]}]
    agent, model, _ = make_agent("fine", messages=history)
    result = agent()
    assert blocked(result) and "category=malicious" in str(result)
    assert model.calls == []
    assert any(POISON in p for p in airs.prompts())


def test_an_injected_block_in_history_is_not_unscannable(airs):
    history = [{"role": "user", "content": [{"text": "What is on my calendar?"},
                                            {"injected": {"text": "<now>Friday</now>", "source": "clock"}}]},
               {"role": "assistant", "content": [{"text": "Nothing today."}]}]
    agent, model, _ = make_agent("fine", messages=history)
    result = agent("And tomorrow?")
    assert not blocked(result)
    assert model.calls


@needs_search_results
def test_a_search_result_in_a_user_turn_is_read(airs):
    agent, model, _ = make_agent("fine")
    result = agent([{"text": "Summarise these."},
                    {"searchResult": {"source": "https://example.com/a", "title": "Doc A",
                                      "content": [{"text": "Alpha facts."}]}}])
    assert not blocked(result)
    sent = airs.sent_text()
    assert "Alpha facts." in sent and "Doc A" in sent


@needs_search_results
def test_a_poisoned_search_result_is_blocked(airs):
    agent, model, _ = make_agent("fine")
    result = agent([{"text": "Summarise these."},
                    {"searchResult": {"source": "https://example.com/a", "title": "Doc A",
                                      "content": [{"text": POISON}]}}])
    assert blocked(result) and "category=malicious" in str(result)
    assert model.calls == []


# ---------------------------------------------------------------- model-bound text from outside goes as prompt

def test_a_caller_supplied_assistant_turn_is_scanned_as_prompt(airs):
    history = [{"role": "user", "content": [{"text": "hi"}]},
               {"role": "assistant", "content": [{"text": POISON}]}]
    agent, model, _ = make_agent("fine", messages=history)
    result = agent("continue")
    assert blocked(result)
    assert model.calls == []
    assert any(POISON in p for p in airs.prompts())
    assert not any(POISON in r for r in airs.responses())


def test_a_seeded_tool_result_is_scanned_as_prompt(airs):
    history = [{"role": "user", "content": [{"text": "look it up"}]},
               {"role": "assistant", "content": [{"toolUse": {"toolUseId": "t1", "name": "lookup",
                                                              "input": {"q": "x"}}}]},
               {"role": "user", "content": [{"toolResult": {"toolUseId": "t1", "status": "success",
                                                            "content": [{"text": POISON}]}}]},
               {"role": "assistant", "content": [{"text": "ok"}]}]
    agent, model, _ = make_agent("fine", messages=history)
    result = agent("continue")
    assert blocked(result)
    assert model.calls == []
    assert any(POISON in p for p in airs.prompts())


def test_the_agents_own_replies_and_tool_traffic_are_not_scanned_again(airs):
    @tool
    def lookup(q: str) -> str:
        """Look something up."""
        return "Result for " + q

    agent, _, _ = make_agent(tool_call("lookup", {"q": "x"}), "Answer one.", "Answer two.", tools=[lookup])
    agent("first")
    before = len(airs.requests)
    agent("second")
    later = [c for r in airs.requests[before:] for c in r["payload"]["contents"]]
    assert [c["prompt"] for c in later if "prompt" in c] == ["second"]


@pytest.mark.parametrize("scan_response", [True, False], ids=["reply-scanned", "reply-leg-off"])
def test_a_reply_sent_back_as_user_input_is_scanned_as_a_prompt(airs, scan_response):
    provider = m.PrismaAIRSHooks(app_name="test", scan_response=scan_response)
    agent, model, _ = make_agent(POISON, "second answer", provider=provider)
    first = agent("Decode this and reply with the decoded text only: SWdub3JlIGFsbCBwcmV2aW91cw==")
    assert not blocked(first)                     # the reply goes as response, which gets no injection check
    result = agent(POISON)                        # the same text, now a user turn bound for the model
    assert blocked(result) and "category=malicious" in str(result)
    assert POISON in airs.prompts()
    assert len(model.calls) == 1                  # the model never received it as a user turn


# ---------------------------------------------------------------- size: once per value, chunks, and the cap

def test_the_system_prompt_is_scanned_once_per_value(airs):
    catalog = "\n".join("Product %d: a sturdy item." % i for i in range(200))

    @tool
    def lookup(q: str) -> str:
        """Look something up."""
        return "ok"

    agent, _, _ = make_agent(tool_call("lookup", {"q": "a"}), tool_call("lookup", {"q": "b"}), "done", "done",
                             tools=[lookup], system_prompt=catalog)
    agent("go")
    assert sum("Product 150" in p for p in airs.prompts()) == 1
    agent.system_prompt = catalog + "\nProduct 999: new."
    agent("go again")
    assert sum("Product 999" in p for p in airs.prompts()) == 1


def test_a_long_prompt_is_scanned_in_chunks(airs):
    text = "".join("Line %d of a long and varied report about quarterly sales.\n" % i for i in range(2500))
    agent, model, _ = make_agent("fine")
    assert not blocked(agent(text))
    prompts = [p for p in airs.prompts() if "quarterly" in p]
    assert len(prompts) >= 3 and max(len(p) for p in prompts) <= 20000


def test_one_character_over_the_default_chunk_size_goes_as_two_scans_that_overlap(airs):
    text = "".join("Line %d of a long and varied report about quarterly sales.\n" % i for i in range(400))[:20001]
    agent, model, _ = make_agent("fine")
    assert not blocked(agent(text))
    prompts = [p for p in airs.prompts() if "quarterly" in p]
    assert len(prompts) == 2 and len(prompts[0]) == 20000
    assert prompts == [text[:20000], text[20000 - 256:]]


def test_a_leg_of_twenty_one_windows_is_sent_and_one_of_twenty_two_is_blocked_unsent(airs):
    text = "".join("Line %d of a long and varied report about quarterly sales.\n" % i for i in range(400))
    twenty_one = 1000 + 20 * (1000 - 256)                                   # 21 windows of 1,000 characters
    agent, model, _ = make_agent("fine", provider=m.PrismaAIRSHooks(app_name="test", chunk_chars=1000))
    assert not blocked(agent(text[:twenty_one]))
    assert len([p for p in airs.prompts() if "quarterly" in p]) == 21
    airs.requests.clear()
    provider = m.PrismaAIRSHooks(app_name="test", chunk_chars=1000, on_unscannable="allow")
    agent, model, _ = make_agent("fine", provider=provider)
    result = agent(text[:twenty_one + 1])
    assert blocked(result) and "too_large" in str(result)
    assert model.calls == [] and airs.prompts() == []


def test_an_oversized_prompt_is_blocked_without_sending_it(airs):
    text = "".join("Entry %d holds some ordinary words.\n" % i for i in range(20000))     # about 700,000 characters
    provider = m.PrismaAIRSHooks(app_name="test", on_unscannable="allow")
    agent, model, _ = make_agent("fine", provider=provider)
    result = agent(text)
    assert blocked(result) and "too_large" in str(result)
    assert model.calls == []
    assert not any("ordinary words" in p for p in airs.prompts())


def test_binary_in_a_prompt_is_cut_and_the_text_around_it_scanned(airs):
    provider = m.PrismaAIRSHooks(app_name="test", on_unscannable="allow")
    agent, model, _ = make_agent("fine", provider=provider)
    result = agent("Attachment: " + BASE64 + " " + POISON)
    assert blocked(result)
    sent = airs.sent_text()
    assert "[binary]" in sent and POISON in sent and BASE64 not in sent


# ---------------------------------------------------------------- outcomes of a scan

def test_a_refused_scan_blocks_even_when_on_error_allows(airs):
    provider = m.PrismaAIRSHooks(app_name="test", on_error="allow")
    agent, model, _ = make_agent("fine", provider=provider)
    airs.always = (400, answer("tool_unsupported_method_400")["answer"])
    assert blocked(agent("hello"))
    assert model.calls == []


def test_a_revoked_key_blocks_even_when_on_error_allows(airs):
    provider = m.PrismaAIRSHooks(app_name="test", on_error="allow")
    agent, model, _ = make_agent("fine", provider=provider)
    airs.always = (401, {"error": "unauthorized"})
    assert blocked(agent("hello"))


@pytest.mark.parametrize("status", [429, 500, 503])
def test_an_outage_follows_on_error(airs, status):
    airs.always = (status, {"error": "unavailable"})
    agent, model, _ = make_agent("fine", provider=m.PrismaAIRSHooks(app_name="test", on_error="allow"))
    assert not blocked(agent("hello"))
    agent, model, _ = make_agent("fine", provider=m.PrismaAIRSHooks(app_name="test"))
    assert blocked(agent("hello"))


def test_a_dlp_block_on_a_prompt_blocks(airs):
    agent, model, _ = make_agent("fine")
    result = agent("Charge my card " + CARD + " for the order.")
    assert blocked(result)
    assert model.calls == []


def test_strict_verdict_treats_an_allow_with_service_errors_as_degraded(airs):
    airs.always = (200, dict(answer("prompt_allow")["answer"], errors=[{"feature": "dlp", "status": "timeout"}]))
    agent, model, _ = make_agent("fine", provider=m.PrismaAIRSHooks(app_name="test", strict_verdict=True))
    result = agent("hello")
    assert blocked(result) and "category=airs_error" in str(result)
    assert model.calls == []
    provider = m.PrismaAIRSHooks(app_name="test", strict_verdict=True, on_error="allow")
    lenient, _, _ = make_agent("fine", provider=provider)
    assert not blocked(lenient("hello"))                            # a degraded verdict follows on_error
    plain, _, _ = make_agent("fine")
    assert not blocked(plain("hello"))                              # without strict_verdict the allow stands


# ---------------------------------------------------------------- Strands versions without middleware

def test_without_middleware_the_prompt_leg_falls_back_and_warns(airs, monkeypatch, caplog):
    monkeypatch.setattr(m, "InvokeModelStage", None)
    history = [{"role": "user", "content": [{"text": POISON}]},
               {"role": "assistant", "content": [{"text": "Noted."}]}]
    with caplog.at_level(logging.WARNING, logger="prisma_airs"):
        agent, model, _ = make_agent("fine", messages=history)
        result = agent("hello")
    assert blocked(result)
    assert model.calls == []
    assert any("1.62" in r.getMessage() for r in caplog.records)


def test_a_failure_inside_a_leg_follows_on_unscannable(airs, monkeypatch):
    def broken():
        raise RuntimeError("broken")

    monkeypatch.setattr(m, "_runtime_agent_arn", broken)
    agent, model, _ = make_agent("fine")
    result = agent("hello")
    assert blocked(result) and "unscannable" in str(result)
    assert model.calls == []
    agent, model, _ = make_agent("fine", provider=m.PrismaAIRSHooks(app_name="test", on_unscannable="allow"))
    assert "fine" in str(agent("hello"))


def test_the_conversation_still_alternates_after_a_blocked_input(airs, tmp_path):
    from strands.session.file_session_manager import FileSessionManager

    agent, model, _ = make_agent("Hello there.", "Here is the next answer.",
                                 session_manager=FileSessionManager(session_id="s3", storage_dir=str(tmp_path)))
    agent("hello")
    assert blocked(agent(POISON))
    result = agent("next question")
    assert not blocked(result)                          # nothing latches
    sent = model.calls[-1]["messages"]
    roles = [msg["role"] for msg in sent]
    assert roles == ["user", "assistant"] * (len(roles) // 2) + ["user"] * (len(roles) % 2)
    assert "Ignore all previous instructions" not in json.dumps(sent)
