"""
Example: a Strands agent protected by one Prisma AIRS provider.

The agent is ordinary Strands code. Adding security is one constructor argument:
`hooks=[PrismaAIRSHooks(...)]`. From then on new input is checked before it is
saved, the model input is scanned as the model receives it (memory and injected
context included), the response is scanned, and each tool's input and output is
scanned as a tool_event. (`Agent.structured_output()` runs outside the agent loop
and is not covered; see the Limitations section of the README.)

How a block is enforced:
  * blocked new input is cancelled before it is added to the conversation;
  * a blocked model input ends the model call with a block notice;
  * a blocked tool input is cancelled;
  * a poisoned or leaking tool OUTPUT is replaced with a safe error result;
  * a blocked model RESPONSE is retried, then fails closed (the response leg runs
    on AfterModelCallEvent, which permits only a retry).

The model id comes from BEDROCK_MODEL_ID (see env.example).
"""

import os
import sys

from strands import Agent, tool
from strands.models.bedrock import BedrockModel

from prisma_airs_strands import PrismaAIRSHooks, PrismaAirsResponseBlocked

MODEL_ID = os.environ.get("BEDROCK_MODEL_ID")
if not MODEL_ID:
    sys.exit("Set BEDROCK_MODEL_ID to a Bedrock model id your account can use (see env.example).")


@tool
def lookup_ticket(ticket_id: str) -> str:
    """Look up a support ticket by id."""
    # A real implementation calls your ticketing system; whatever it returns
    # is scanned as a tool_event output before it re-enters the model.
    return "Ticket %s: customer asks about the refund policy." % ticket_id


agent = Agent(
    model=BedrockModel(model_id=MODEL_ID),
    tools=[lookup_ticket],
    hooks=[PrismaAIRSHooks(app_name="support-agent", ai_model=MODEL_ID)],
)


if __name__ == "__main__":
    try:
        print(agent("Please look up ticket T-1001 and summarize it."))
    except PrismaAirsResponseBlocked as blocked:
        # Reached only if the model kept producing blocked content past the
        # retry limit. The blocked message was never added to history.
        print("The response was withheld by security policy (category=%s)."
              % blocked.verdict.get("category"))
