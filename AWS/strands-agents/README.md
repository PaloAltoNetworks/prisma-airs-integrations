# Strands Agents Integration with Prisma AIRS

A `HookProvider` for the [Strands Agents SDK](https://strandsagents.com) that scans a Strands agent with Palo Alto Networks Prisma AI Runtime Security (AIRS): the input of each invocation, the model input as the model receives it, the model response, each tool call's input and output as first-class `tool_event`s, and the tool specs the model reads. Adding it is one constructor argument -- `hooks=[PrismaAIRSHooks(...)]` -- and one provider on a `Swarm` or a `Graph` covers every member agent. (`Agent.structured_output()` runs outside the agent loop and is not covered -- see [Limitations](#limitations).)

One file. The scan client is standard library; the Strands hook types are imported at load, so the SDK must be installed to import the module. Python 3.10 or later; `strands-agents` 1.62 or later for full prompt coverage (tested with 1.70) -- see [Versions](#versions).

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | ✅ | New input is checked at `BeforeInvocationEvent`, before it is added to the conversation or saved by a session manager; blocked input is replaced by a placeholder turn and the invocation ends with the block notice, so the blocked text is never kept. The model input is judged again where it is final, and whatever in it was not scanned before is sent: an `InvokeModelStage` Wrap middleware sees the system prompt and every message as the model receives them -- retrieved memory, injected context, intervention guidance and caller-supplied history included -- and the tool specs, as a `tools/list` tool event. A block ends the model call with a block notice; the model is not called |
| Response | ⚠️ | `AfterModelCallEvent` permits only `retry`: a blocked response is **discarded and the model retried**, up to `retry_limit`, then the invocation fails closed. The discarded message is not added to the conversation; Strands streams tokens to the callback handler as they are produced, so a stream consumer may see them before the verdict -- see Limitations |
| Streaming | ⚠️ | Prompt and tool legs are unaffected; a streamed response is scanned by the same retry mechanism, after its events were emitted -- see Limitations |
| Pre-tool call | ✅ | `BeforeToolCallEvent` -- a blocked tool input sets `cancel_tool`; the tool does not run |
| Post-tool call | ✅ | `AfterToolCallEvent` -- a blocked tool output **replaces `result`** with a safe error result, so a poisoned or leaking result never re-enters the model; a result carrying content that cannot be read as text is replaced on the same path, under `on_unscannable` |

The tool legs are the reason to reach for this seat: a tool result is scanned as a `tool_event`, so AIRS returns a tool-specific verdict (`context poisoning`, `credential leakage`) instead of seeing it as plain text. An MCP tool reports its own server and tool name; other tools report `tool_server`.

Every text goes to AIRS as the characters it stands for: JSON escapes are read before a scan, and binary content (a long base64 run, NUL bytes) is cut out and follows `on_unscannable`. Text bound for the model goes as `prompt` or `tool_event`; only the reply, which is bound for the user, goes as `response`.

## Architecture

**Where it stands**

```mermaid
flowchart TB
    U["agent(prompt)"]
    subgraph loop["Strands agent loop"]
        direction TB
        BI["BeforeInvocationEvent<br/>check new input"]
        MW["InvokeModelStage middleware<br/>scan model input + tool specs"]
        MC["model call"]
        AM["AfterModelCallEvent<br/>scan response"]
        BT["BeforeToolCallEvent<br/>scan tool input"]
        T["tool executes"]
        AT["AfterToolCallEvent<br/>scan tool output"]
        BI --> MW --> MC --> AM
        MC -.tool use.-> BT --> T --> AT -.result.-> MW
    end
    AIRS["Prisma AIRS<br/>/v1/scan/sync/request"]
    U --> BI
    BI <-.-> AIRS
    MW <-.-> AIRS
    AM <-.-> AIRS
    BT <-.-> AIRS
    AT <-.-> AIRS
    classDef airs fill:#FA582D,stroke:#C93F1A,color:#fff
    classDef seat fill:#1a7f37,stroke:#116329,color:#fff
    class AIRS airs
    class BI,MW,AM,BT,AT seat
```

**How each leg blocks**

```mermaid
sequenceDiagram
    autonumber
    participant L as Strands loop
    participant H as PrismaAIRSHooks
    participant A as Prisma AIRS

    Note over L,H: new input -- replaced before it is saved
    L->>H: BeforeInvocationEvent
    H->>A: scan new input
    A-->>H: block
    H-->>L: event.messages = placeholder turn  (blocked text not added or saved)

    Note over L,H: model input -- the call ends with a block notice
    L->>H: InvokeModelStage (Wrap)
    H->>A: scan what is new in the model input
    A-->>H: block
    H-->>L: block notice instead of the model call

    Note over L,H: response leg -- retries only
    L->>H: AfterModelCallEvent
    H->>A: scan response
    A-->>H: block
    H-->>L: event.retry = True  (discard; retry_limit, then fail closed)

    Note over L,H: post-tool leg -- can substitute
    L->>H: AfterToolCallEvent
    H->>A: scan tool output
    A-->>H: block (context poisoning)
    H-->>L: event.result = safe error result
```

## How each leg is enforced

The prompt leg runs as an `InvokeModelStage` Wrap middleware, registered after every plugin the agent was built with, so it sees the model input after memory, context injection and every other Input middleware have changed it. The other legs run on hook events, each registered last (`HookOrder.SDK_LAST`), so the scan sees a tool call or a result after every intervention and hook that can rewrite it; a call another hook has already cancelled is not scanned. What a hook event lets this provider write decides how it blocks:

| Event | Writable | So a block can |
|-------|----------|----------------|
| `BeforeInvocationEvent` | `messages`, `cancel` | replace blocked input with a placeholder turn before it enters the conversation; the model call then ends with the block notice |
| `InvokeModelStage` (Wrap) | the events it yields | end the model call with a block notice instead of calling the model |
| `AfterModelCallEvent` | `retry` **only** | discard + retry -- **not** substitute |
| `BeforeToolCallEvent` | `cancel_tool`, `selected_tool`, `tool_use` | stop the tool call |
| `AfterToolCallEvent` | `result`, `retry` | **replace** the tool result |

The response leg stays on `AfterModelCallEvent` and retries only. Strands middleware (1.62 and later) can now replace a reply and hold a stream until a verdict; this provider does not do that yet, because holding every stream until the scan returns is a visible change for every streaming user. It is a later option.

## Setup

### Prerequisites

- Prisma AIRS API key and security profile ([Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com))
- Python 3.10 or later and `strands-agents` installed (1.62 or later for full prompt coverage)

### Installation

Copy [`prisma_airs_strands.py`](./prisma_airs_strands.py) into your project and add the provider:

```python
from strands import Agent
from prisma_airs_strands import PrismaAIRSHooks

agent = Agent(tools=[...], hooks=[PrismaAIRSHooks(app_name="support-agent")])
```

That is the whole surface: one class, one constructor argument. See [`examples/agent.py`](./examples/agent.py).

### Configure environment

| Variable | Required | Description |
|----------|----------|-------------|
| `PRISMA_AIRS_API_KEY` | yes | API key from Strata Cloud Manager |
| `PRISMA_AIRS_PROFILE_NAME` | yes | AIRS security profile name (or pass `profile_name=` / `profile_id=`) |
| `PRISMA_AIRS_URL` | no | Regional endpoint. Defaults to the US region, `https://service.api.aisecurity.paloaltonetworks.com`; EU: `https://service-de.api.aisecurity.paloaltonetworks.com`. Other regions: see the [Prisma AIRS API documentation](https://pan.dev/airs/). HTTPS enforced, redirects refused |

**Keep the key out of plain configuration.** On AgentCore Runtime, environment variables are returned by `GetAgentRuntime` to anyone allowed to read the runtime's configuration. Store the key in AgentCore Identity (an API key credential provider) or in AWS Secrets Manager, and export it to `os.environ["PRISMA_AIRS_API_KEY"]` at start-up; the provider reads the variable on every scan.

The key is read without surrounding white space, so the line break that a `.env` saved with CRLF line endings, or a secret file, adds does no harm. A key that still holds a control character is refused before anything is sent, and the leg blocks, as with a key AIRS rejects. No log line, block reason or exception ever carries the key.

### Verify

```bash
cp examples/env.example .env   # fill in, then:  set -a; source .env; set +a
python3 scripts/validate.py
```

Live checks against the Prisma AIRS API -- **no AWS account**: a scripted local model provider stands in for Bedrock so a real Strands agent runs the real hook lifecycle.

## Configuration

```python
PrismaAIRSHooks(
    app_name="support-agent",  # -> metadata.app_name = "AWS-Strands-support-agent"
    profile_name=None,         # overrides PRISMA_AIRS_PROFILE_NAME
    profile_id=None,           # AI profile UUID
    session_id=None,           # -> session_id for SCM correlation (default: the AgentCore Runtime session id)
    app_user=None,             # -> metadata.app_user
    ai_model=None,             # -> metadata.ai_model
    agent_arn=None,            # -> metadata.agent_meta.agent_arn (also agent_id / agent_version);
                               #    defaults to the AgentCore Runtime ARN
    on_error="block",          # "block" | "allow" when AIRS is unreachable, overloaded or answers unreadably
    on_unscannable="block",    # "block" | "allow" for content that cannot be read as text
    strict_verdict=False,      # treat a degraded verdict as on_error: timeout/error flags, an error/timeout
                               #    category, or a populated per-service errors array
    on_verdict=None,           # callable(leg, verdict) observer for every scan
    retry_limit=2,             # response-leg retries before failing closed
    tool_server="strands-tools",  # server_name for tools that do not come from an MCP server
    timeout=10.0,              # seconds per scan call
    scan_prompt=True,          # new input and the model input
    scan_response=True,        # model replies
    scan_tool_input=True,      # each tool call's input
    scan_tool_output=True,     # each tool call's result
    scan_tool_specs=True,      # the tool specs the model receives, as a tools/list tool event
    chunk_chars=20000,         # characters per scan when a text is split (1,000 to 90,000)
)
```

**Switches.** `scan_prompt`, `scan_response`, `scan_tool_input`, `scan_tool_output` and `scan_tool_specs` turn one leg off each. Turn a leg off only where another seat already scans it (an AI gateway for model traffic, an MCP gateway for tool calls and tool lists). A leg that is off is not scanned as prompt either.

**Per-call identity.** `session_id` and `app_user` can also be set per invocation: `agent(prompt, invocation_state={"prisma_airs_app_user": "user-7", "prisma_airs_session_id": "conversation-3"})`. Per-call values win over the constructor's.

**Correlation.** Every scan of one invocation carries the same `transaction_id`; on AgentCore Runtime it is the runtime's request id, `session_id` defaults to the runtime session id, and `metadata.agent_meta.agent_arn` to the runtime ARN.

**Long values.** Prisma AIRS refuses a scan request whose metadata value is longer than it accepts in bytes of UTF-8 -- 100 for `app_name`, `app_user`, `ai_model`, `session_id` and `transaction_id`, 256 for `agent_id`, 50 for `agent_version` and 2,048 for `agent_arn` -- and a refusal blocks, so a longer value is shortened before it is sent: its first bytes, 17 fewer than the limit and cut at a character boundary, then `~` and the first 16 hex digits of its SHA-256, a hash suffix that keeps shortened values distinct.

**Scanned once.** The provider keeps a record of what it has scanned and what the agent itself produced -- its replies, the tool calls and results its tool legs scanned, its own block notices -- in `agent.state` under the key `prisma_airs`. The record holds SHA-256 digests of the text, never the text. Each digest covers the kind of content too (a user turn, an assistant turn, a tool call, a tool result, a tool spec), so text counts as scanned only where it sits as the same kind: a reply, which goes to AIRS as `response` and gets no prompt-injection check, is scanned as a prompt when the same text comes back as user input. Session managers save `agent.state`, so after a restore the conversation is not sent to AIRS again. Text is recorded as scanned only after a clean allow; an error, or an allow under `on_error="allow"`, leaves it to be scanned on the next call. Content in the conversation that AIRS blocked is recorded as blocked, and blocks again without being sent again (blocked new input never enters the conversation, so if it is sent again it is scanned again). The system prompt and each tool spec are scanned once per distinct value. Assistant turns and tool results the agent did not produce itself (a caller-supplied history, `Agent(messages=...)`, a session written elsewhere) are scanned as prompt.

**Tool specs.** Each tool's name, description and schemas are scanned as a `tools/list` tool event, grouped by MCP server, in batches. A tool whose spec AIRS blocks blocks every model call while it is registered: remove or fix the tool.

**Tool turns are not "unscannable".** A model turn that only requests a tool carries no plain text and is covered by the tool legs, so the response leg skips it instead of blocking it.

**Content that cannot be read as text** -- images, audio, video, documents held as bytes, binary in a text -- follows the `on_unscannable` posture wherever it appears: new input is cancelled, the model call ends with a block notice, the response leg raises `PrismaAirsResponseBlocked`, and the tool-output leg replaces the result. Binary inside a text is cut out and shown as `[binary]`, and the text around it is still scanned. Both content walkers are allowlists: a block type added to Strands after this file was written is unreadable, so it fails closed instead of vanishing while the leg reports a clean allow.

**Size.** Text longer than `chunk_chars` is scanned in overlapping chunks, each its own scan request; any blocked chunk blocks the leg. A leg whose text, as written, needs more than 21 chunks (about 400,000 characters at the default size) is not sent: it blocks with category `too_large`, whatever `on_unscannable` says.

**Fail-closed by default.** Missing credentials, an unreachable or erroring AIRS API, and a verdict without an `action` all block unless you choose `on_error="allow"`. A refusal -- an HTTP 4xx other than 429, such as a revoked key (401, 403), or a request AIRS will not take -- blocks whatever `on_error` says, and so do a key that holds a control character and a request that cannot be built. `strict_verdict=True` treats a degraded verdict -- the `timeout`/`error` flags, an `error`/`timeout` category, or a populated per-service `errors` array -- as an outage that follows `on_error`, even when its action is allow.

## Multi-agent

Attach one provider to a `Swarm` or a `Graph` and it covers every member agent, those of a nested `Swarm` or `Graph` included:

```python
from strands.multiagent import GraphBuilder, Swarm

swarm = Swarm([researcher, writer], hooks=[PrismaAIRSHooks(app_name="team")])

builder = GraphBuilder()
builder.add_node(researcher, "research")
builder.add_node(writer, "write")
builder.add_edge("research", "write")
builder.set_hook_providers([PrismaAIRSHooks(app_name="pipeline")])
graph = builder.build()
```

A member the provider cannot reach -- a remote agent, or any node that keeps no Strands hooks in this process -- raises `TypeError` when the orchestrator is built, naming the node. Attach Prisma AIRS where that agent runs, and attach the provider to each local agent instead. One provider instance can be attached to an agent and to its orchestrator; it registers once.

**Agents used as tools.** A sub-agent's input and output are scanned as the parent's tool call, and its own model and tool calls only when it has the provider too: attach it to the sub-agent as well. Tokens a sub-agent streams reach the parent's stream before the parent's after-tool verdict.

**BidiAgent.** A `BidiAgent` runs a two-way (voice) stream that fires no model-call events: its stream is skipped and logged, and only its tool legs are scanned.

## Logging

One line per scan, `INFO` for allows and retries, `WARNING` for blocks, errors and skips, carrying the leg (`prompt`, `tool_specs`, `response`, `tool_input`, `tool_output`), the `transaction_id`, and -- for tool legs -- the tool name, verdict, and threat list:

```
[WARNING] prisma_airs {"leg": "tool_output", "action": "block", "transaction_id": "...", "ms": 640.2, "tool": "lookup_ticket", "tool_verdict": "malicious", "category": "malicious", "scan_id": "...", "report_id": "R...", "detected": {"tool_threats": ["context poisoning"]}}
```

## Testing

```bash
python3 -m pytest tests            # offline: a real Strands Agent on a scripted model, AIRS stubbed with recorded answers
python3 scripts/validate.py        # live: needs PRISMA_AIRS_API_KEY and PRISMA_AIRS_PROFILE_NAME
```

The live checks run through a real agent: a benign prompt completes; an injection prompt is stopped before it is saved; a leaking response is discarded and retried, then fails closed; a poisoned tool output is replaced and its `context poisoning` threat surfaced; an unreachable endpoint fails closed; and one check for each behaviour of this release -- decoded tool text, retrieved memory and injected context, a restored session, `searchResult` blocks, the system prompt scanned once, a chunked tool output, a `Swarm` and an uncoverable `Graph` node, tool specs and a poisoned tool description, `scan_tool_input=False`, an intervention that rewrites a tool call, one transaction id per invocation, a caller-supplied assistant turn, and binary in a tool output.

## Limitations

- **The response leg retries only.** `AfterModelCallEvent` permits writing only `retry`. A blocked response is thrown away and the model is called again, up to `retry_limit`; after that the invocation raises `PrismaAirsResponseBlocked` (fail-closed). After a tool round Strands raises it inside an `EventLoopException`, as its `original_exception`. The block notice is added to the conversation as the agent's turn, so the refused question does not go to the model again with the next one, and a session manager saves it like any turn. A model that keeps producing blocked content will exhaust the retries -- tune `retry_limit` for your risk tolerance and latency budget. Strands middleware can now replace a reply; this provider does not use that yet (see [How each leg is enforced](#how-each-leg-is-enforced)).
- **Streamed tokens reach the callback handler before the verdict.** Strands streams tokens to the agent's callback handler (the default `PrintingCallbackHandler` prints them) as the model produces them, so the response leg's discard-and-retry removes the message from history and from the return value, but cannot unsend tokens a stream consumer already received. Prompt and tool legs are unaffected.
- **`Agent.structured_output()` is not covered.** Strands calls the model directly for `structured_output()` / `structured_output_async()`, outside the agent loop, so no leg of this provider runs. Both are deprecated in favour of `agent(prompt, structured_output_model=MyModel)`, which runs through the agent loop and **is** scanned -- use that form.
- **Content blocked inside the conversation keeps blocking.** New input that AIRS blocks never enters the conversation: a placeholder turn takes its place, so the conversation still alternates and the next turn runs normally. Content that is already in it -- a caller-supplied history, text an app writes into the history -- and that AIRS blocks would reach the model on every later call, so every later model call ends with the block notice, without sending it to AIRS again. Remove the message, or start a new conversation, to clear it.
- **A long history handed over at once is scanned at once.** A conversation the provider has not seen before -- `Agent(messages=...)`, a session saved without this provider -- is scanned on its first model call, in chunks. Above the size cap (about 400,000 characters at the default chunk size) that call blocks with `too_large`; shorten the history, or let a conversation manager trim it. A conversation the provider follows from the start is scanned turn by turn and never reaches the cap this way.
- **Images, audio, video and binary content** follow `on_unscannable`, because AIRS reads text. An agent whose conversation legitimately carries images, documents or video wants `on_unscannable="allow"`; under the default each model call that carries one is blocked. A two-way voice stream (`BidiAgent`) is skipped and logged.
- **A source-code detector can fire on tool input.** `tool_event.input` is a JSON object by construction, and on a profile with the source-code detector enabled that shape can be flagged on its own merits. The before-tool leg then cancels a benign call. Use a profile without that detector for the tool legs, or set `scan_tool_input=False` where another seat scans tool calls. The validation harness reports this case as a profile-dependent warning rather than a failure.
- **You get the framework's tool boundary.** Pre-tool cancels and post-tool replacement are exactly what the events allow; a tool's *side effect* has already happened by the after-tool leg -- that leg protects the model from the result, not the outside world from the tool. Scan a tool's input (before-tool) to gate the call itself.
- **Text added by a Wrap middleware registered after the agent was built** is scanned: the provider keeps its own middleware innermost. It relies on Strands' middleware registry for that; register your own middleware before the agent is built, or as a plugin, to be independent of it.
- **Latency.** New input adds one scan per invocation; the model input adds a scan only when something new reaches the model (the system prompt or a tool spec the first time, memory or injected text, a history that came from outside); each response adds one; each tool round adds two (input, output). A response retry scans only the new reply.

## Versions

Python 3.10 or later. The prompt leg uses the public middleware of `strands-agents` 1.62 and later. On earlier versions (from 1.52) the provider still works: the prompt leg runs on `BeforeModelCallEvent` and logs a coverage warning, because text Strands adds after the hooks (retrieved memory, injected context, intervention guidance) is then not scanned. The offline tests pass on 1.70, and on 1.52 with the tests that need newer Strands features skipped.

## Resources

- [Prisma AIRS API Reference](https://pan.dev/airs/)
- [Strands Agents SDK](https://strandsagents.com)
- [Strands hook system](https://strandsagents.com/latest/documentation/docs/user-guide/concepts/agents/hooks/)
- [Strands middleware](https://strandsagents.com/docs/user-guide/sdk/agents/middleware/)
- [Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com)
