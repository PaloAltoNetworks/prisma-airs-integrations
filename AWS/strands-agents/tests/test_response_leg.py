"""The response leg stays on AfterModelCallEvent and retries only; how the provider joins an agent."""
import pytest
from strands import Agent

from conftest import CARD, POISON, ScriptModel, blocked, make_agent, m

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
