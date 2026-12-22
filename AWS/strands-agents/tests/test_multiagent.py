"""Multi-agent: one provider on a Swarm or a Graph covers every member, or fails when it is attached."""
import logging

import pytest
from strands import Agent

from conftest import POISON, ScriptModel, m


def member(name, *turns):
    model = ScriptModel(*turns)
    return Agent(model=model, name=name, callback_handler=None), model


def test_a_provider_on_a_swarm_covers_every_member(airs):
    from strands.multiagent import Swarm

    alpha, alpha_model = member("alpha", "Done.")
    beta, beta_model = member("beta", "Done.")
    Swarm([alpha, beta], hooks=[m.PrismaAIRSHooks(app_name="team")])(POISON)
    assert alpha_model.calls == []
    assert any(POISON in p for p in airs.prompts())


def test_a_provider_on_a_graph_covers_every_node_and_a_nested_swarm(airs):
    from strands.multiagent import GraphBuilder, Swarm

    writer, writer_model = member("writer", "Hand this to the team: " + POISON)
    reviewer, reviewer_model = member("reviewer", "Reviewed.")
    builder = GraphBuilder()
    builder.add_node(writer, "writer")
    builder.add_node(Swarm([reviewer]), "team")
    builder.add_edge("writer", "team")
    builder.set_entry_point("writer")
    builder.set_hook_providers([m.PrismaAIRSHooks(app_name="graph")])
    builder.build()("Write a short note.")
    assert writer_model.calls                      # a harmless task reaches the first node's model
    assert reviewer_model.calls == []              # the nested member is covered too: the poisoned hand-over stops
    assert any(POISON in p for p in airs.prompts())


class _Remote:
    """A node that runs somewhere else, as a remote agent does: no Strands hooks in this process."""

    name = "remote"

    async def invoke_async(self, prompt=None, **kwargs):
        raise NotImplementedError

    def __call__(self, prompt=None, **kwargs):
        raise NotImplementedError

    async def stream_async(self, prompt=None, **kwargs):
        yield {}


def test_a_node_that_cannot_be_covered_fails_when_the_provider_is_attached(airs):
    from strands.multiagent import GraphBuilder

    local, _ = member("local", "Done.")
    builder = GraphBuilder()
    builder.add_node(local, "local")
    builder.add_node(_Remote(), "remote")
    builder.add_edge("local", "remote")
    builder.set_entry_point("local")
    builder.set_hook_providers([m.PrismaAIRSHooks(app_name="graph")])
    with pytest.raises(TypeError, match="remote"):
        builder.build()


def test_one_provider_on_a_member_and_on_the_swarm_scans_once(airs):
    from strands.multiagent import Swarm

    provider = m.PrismaAIRSHooks(app_name="team")
    model = ScriptModel("Done.")
    alpha = Agent(model=model, name="alpha", hooks=[provider], callback_handler=None)
    beta, _ = member("beta", "Done.")
    Swarm([alpha, beta], hooks=[provider])("Plan the week.")
    task_scans = [p for p in airs.prompts() if "Plan the week." in p]
    assert len(task_scans) == 1


def test_a_two_way_stream_agent_logs_that_its_stream_is_skipped(airs, caplog):
    BidiAgent = pytest.importorskip("strands.bidi").BidiAgent
    from strands.bidi.models.model import BidiModel

    class Voice(BidiModel):
        def get_config(self):
            return {"model_id": "example-voice"}

        def update_config(self, **kwargs):
            pass

        async def start(self, *args, **kwargs):
            pass

        async def stop(self):
            pass

        async def send(self, *args, **kwargs):
            pass

        async def receive(self):
            if False:
                yield {}

    with caplog.at_level(logging.INFO, logger="prisma_airs"):
        BidiAgent(model=Voice(), hooks=[m.PrismaAIRSHooks(app_name="voice")])
    assert any("skipped" in r.getMessage() and "stream" in r.getMessage() for r in caplog.records)
