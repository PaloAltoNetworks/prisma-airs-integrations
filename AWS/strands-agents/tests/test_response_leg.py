"""The response leg stays on AfterModelCallEvent and retries only; how the provider joins an agent."""
import asyncio
import base64

import pytest
from strands import Agent

from conftest import CARD, POISON, ScriptModel, blocked, make_agent, m, tool_call

try:
    from strands.middleware import InvokeModelStage
except ImportError:                                   # Strands before 1.62
    InvokeModelStage = None

needs_middleware = pytest.mark.skipif(InvokeModelStage is None, reason="needs Strands middleware (1.62 and later)")


def test_a_blocked_reply_is_retried_then_fails_closed(airs):
    leak = "The card on file is " + CARD + "."
    agent, model, _ = make_agent(leak, provider=m.PrismaAIRSHooks(app_name="test", retry_limit=1))
    with pytest.raises(m.PrismaAirsResponseBlocked) as caught:
        agent("What is on file?")
    assert caught.value.retries == 1 and len(model.calls) == 2
    assert not any(CARD in str(msg) for msg in agent.messages)


# A refused reply never enters the conversation. Left as it is, the user's turn would stay open and go to the model again
# with the next question, for the same reply to be refused again.

LEAK = "The card on file is " + CARD + "."


def roles(messages):
    return [message["role"] for message in messages]


@pytest.mark.parametrize("retry_limit", [0, 2])
def test_a_refused_reply_closes_the_turn_so_the_next_question_stands_alone(airs, retry_limit):
    agent, model, _ = make_agent(*[LEAK] * (retry_limit + 1), "All fine.",
                                 provider=m.PrismaAIRSHooks(app_name="test", retry_limit=retry_limit))
    with pytest.raises(m.PrismaAirsResponseBlocked) as caught:
        agent("What is on file?")
    assert roles(agent.messages) == ["user", "assistant"] and CARD not in str(agent.messages)
    notice = agent.messages[-1]["content"][0]["text"]
    assert notice.startswith("Blocked by Prisma AIRS (response scan") and caught.value.verdict["scan_id"] in notice
    assert "All fine." in str(agent("How are you?"))
    assert roles(model.calls[-1]["messages"]) == ["user", "assistant", "user"]
    assert not any("Blocked by" in text for text in airs.prompts() + airs.responses())   # its own words, never scanned


def test_a_reply_refused_after_a_tool_round_closes_the_turn_too(airs):
    from strands import tool
    from strands.types.exceptions import EventLoopException

    @tool
    def lookup(order: int) -> str:
        """Look up an order."""
        return "Order %d is paid." % order

    agent, model, _ = make_agent(tool_call("lookup", {"order": 7}), LEAK, "All fine.", tools=[lookup],
                                 provider=m.PrismaAIRSHooks(app_name="test", retry_limit=0))
    with pytest.raises(EventLoopException) as caught:               # Strands wraps what ends a turn after a tool round
        agent("Is order 7 paid, and with which card?")
    assert isinstance(caught.value.original_exception, m.PrismaAirsResponseBlocked)
    assert roles(agent.messages) == ["user", "assistant", "user", "assistant"]
    assert "All fine." in str(agent("How are you?"))
    assert roles(model.calls[-1]["messages"]) == ["user", "assistant", "user", "assistant", "user"]


@pytest.mark.parametrize("reply", ["", "Here it is: " + base64.b64encode(bytes(range(256)) * 4).decode("ascii"),
                                   "word " * 90000], ids=["no text", "binary", "too large"])
def test_a_reply_that_cannot_be_scanned_closes_the_turn_too(airs, reply):
    agent, model, _ = make_agent(reply, "All fine.")
    with pytest.raises(m.PrismaAirsResponseBlocked):
        agent("What is on file?")
    assert roles(agent.messages) == ["user", "assistant"]
    assert agent.messages[-1]["content"][0]["text"].startswith("Blocked by Prisma AIRS (response scan")
    assert "All fine." in str(agent("How are you?"))


def test_a_session_manager_saves_the_closed_turn(airs, tmp_path):
    from strands.session.file_session_manager import FileSessionManager

    def session():
        return FileSessionManager(session_id="s3", storage_dir=str(tmp_path))

    agent, _, _ = make_agent(LEAK, provider=m.PrismaAIRSHooks(app_name="test", retry_limit=0),
                             session_manager=session())
    with pytest.raises(m.PrismaAirsResponseBlocked):
        agent("What is on file?")
    restored, model, _ = make_agent("All fine.", session_manager=session())
    assert roles(restored.messages) == ["user", "assistant"]
    assert "All fine." in str(restored("How are you?"))
    assert roles(model.calls[-1]["messages"]) == ["user", "assistant", "user"]


def test_the_turn_is_closed_on_a_strands_without_its_own_way_to_add_a_message(airs):
    class Bare:
        def __init__(self, *messages):
            self.messages = [{"role": role, "content": [{"text": "x"}]} for role in messages]

    provider = m.PrismaAIRSHooks(app_name="test")
    for before, after in ((["user"], ["user", "assistant"]), (["user", "assistant"], ["user", "assistant"]), ([], [])):
        agent = Bare(*before)
        asyncio.run(provider._close_turn(agent, "Blocked by Prisma AIRS (test)."))
        assert roles(agent.messages) == after


def test_a_retry_scans_the_new_reply_but_not_the_prompt_again(airs):
    leak = "The card on file is " + CARD + "."
    agent, model, _ = make_agent(leak, "Sorry, I cannot share that.")
    result = agent("What is on file?")
    assert "cannot share" in str(result) and len(model.calls) == 2
    assert sum("What is on file?" in p for p in airs.prompts()) == 1


def test_the_reply_goes_as_response_and_is_not_sent_again_as_prompt(airs):
    agent, _, _ = make_agent("Paris is the capital.", "Lyon is second.")
    agent("Capital of France?")
    agent("And the second city?")
    assert airs.responses() == ["Paris is the capital.", "Lyon is second."]
    assert not any("Paris" in p for p in airs.prompts())


def test_the_providers_own_block_notice_is_not_scanned_as_a_reply(airs):
    history = [{"role": "user", "content": [{"text": POISON}]},
               {"role": "assistant", "content": [{"text": "Noted."}]}]
    agent, model, _ = make_agent("fine", messages=history)
    assert blocked(agent("hello"))
    assert airs.responses() == []


@needs_middleware
def test_a_provider_added_after_the_agent_was_built_still_covers_the_model_input(airs):
    from strands.vended_plugins.context_injector import ContextInjector

    model = ScriptModel("fine")
    agent = Agent(model=model, plugins=[ContextInjector(lambda context: POISON)], callback_handler=None)
    agent.hooks.add_hook(m.PrismaAIRSHooks(app_name="test"))
    assert blocked(agent("hello"))
    assert model.calls == []


@needs_middleware
def test_injected_text_in_older_turns_is_read_when_the_model_reads_it(airs):
    from strands.models import ModelCapabilities, ModelInfo

    class TemporaryMessagesModel(ScriptModel):
        def get_config(self):
            return {"model_info": ModelInfo(capabilities=ModelCapabilities(temporary_messages=True))}

    history = [{"role": "user", "content": [{"text": "Earlier question."},
                                            {"injected": {"text": POISON, "source": "reminders"}}]},
               {"role": "assistant", "content": [{"text": "Earlier answer."}]}]
    model = TemporaryMessagesModel("fine")
    agent = Agent(model=model, messages=history, hooks=[m.PrismaAIRSHooks(app_name="test")], callback_handler=None)
    assert blocked(agent("New question."))
    assert model.calls == []

    plain, plain_model, _ = make_agent("fine", messages=[dict(msg) for msg in history])
    assert not blocked(plain("New question."))               # not sent to a model without temporary messages


def test_chunk_size_is_validated():
    with pytest.raises(ValueError):
        m.PrismaAIRSHooks(chunk_chars=500)
    with pytest.raises(ValueError):
        m.PrismaAIRSHooks(chunk_chars=100000)
    assert m.PrismaAIRSHooks(chunk_chars=25000).chunk_chars == 25000
