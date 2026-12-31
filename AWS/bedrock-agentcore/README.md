# Amazon Bedrock AgentCore Integration with Prisma AIRS

A guard for Python agents running on Amazon Bedrock AgentCore Runtime that scans all **four legs** of the agent loop with Palo Alto Networks Prisma AI Runtime Security (AIRS): the prompt going to the model, the model's response, and **each tool call's input and output as a `tool_event`**. A poisoned tool result or a credential leaked by an external system is caught here as a tool event with its own verdict (`context poisoning`, `credential leakage`), before it re-enters the model.

One file, standard library only, Python 3.10 or later. AgentCore Runtime hosts agents in any language; this guard is for agents written in Python. Your agent brings its own model SDK, the guard brings nothing.

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | ✅ | `scan_prompt()` before the model call; a blocked prompt raises before the model is invoked |
| Response | ✅ | `scan_response()` after the model call, with the prompt as context |
| Streaming | ⚠️ | Non-streamed model calls are fully covered; for a streamed response, scan each buffered chunk or the assembled text (you control the loop, so you choose the granularity) |
| Pre-tool call | ✅ | `scan_tool_input()` before a tool runs -- the input is sent as a `tool_event` |
| Post-tool call | ✅ | `scan_tool_output()` before the result re-enters the model -- text, JSON, bytes and generator output, sent as a `tool_event` |

Tool calls get their own verdict here, as they do in the [strands-agents](../strands-agents/) integration and in an interceptor on AgentCore Gateway; the SDK-client hooks see the same tool results only as message text on the next request. The guard is the deepest of the AWS integrations and the narrowest in fit: you place the calls, and only the loop you instrument is covered.

## Architecture

**Where it stands**

```mermaid
flowchart TB
    U["Invocation payload"]
    subgraph rt["AgentCore Runtime (your entrypoint)"]
        direction TB
        P["scan_prompt"]
        M["model call (Bedrock)"]
        R["scan_response"]
        TI["scan_tool_input"]
        T["tool executes"]
        TO["scan_tool_output"]
        P --> M --> R
        M -.tool use.-> TI --> T --> TO -.result.-> M
    end
    AIRS["Prisma AIRS<br/>/v1/scan/sync/request"]
    U --> P
    P <-.-> AIRS
    R <-.-> AIRS
    TI <-.-> AIRS
    TO <-.-> AIRS
    classDef airs fill:#FA582D,stroke:#C93F1A,color:#fff
    classDef seat fill:#1a7f37,stroke:#116329,color:#fff
    class AIRS airs
    class P,R,TI,TO seat
```

**A guarded tool call**

```mermaid
sequenceDiagram
    autonumber
    participant L as Agent loop
    participant G as PrismaAirsGuard
    participant A as Prisma AIRS
    participant T as Tool (external system)
    participant M as Model

    L->>G: scan_tool_input(name, args)
    G->>A: tool_event {input}
    A-->>G: allow
    G->>T: (loop runs the tool)
    T-->>L: result (may be attacker-influenced)
    L->>G: scan_tool_output(name, args, result)
    G->>A: tool_event {input, output}
    alt tool result is poisoned / leaks a secret
        A-->>G: block (context poisoning / credential leakage)
        G-->>L: raise PrismaAirsBlocked
        Note over M: the poisoned result never re-enters the model
    else clean
        A-->>G: allow
        G-->>L: return; result feeds back to the model
    end
```

## Where the guard fits

AgentCore now offers seats that enforce outside the agent's code: an **AgentCore Gateway** interceptor sees every tool call, and the model traffic, that crosses the gateway, and agents built on the AgentCore harness can deny a tool call from its lifecycle hooks. The guard covers what none of those see: the loop you write yourself, with tools that run inside your process and model calls made directly from your code. It treats a tool call as a `tool_event`, which is what lets AIRS return a tool-specific verdict (`context poisoning`, `credential leakage`) instead of seeing the tool result merely as text in the next prompt. Use it beside a gateway interceptor when your agent mixes in-process tools with tools behind a gateway.

The guard reads the AgentCore request id and session id from the runtime context automatically (so a scan in Strata Cloud Manager lines up with an invocation in the AgentCore logs), and derives the runtime's agent ARN from its OTEL resource attributes into `metadata.agent_meta.agent_arn` -- pass `agent_arn=` only to override or when running off-runtime.

## Setup

### Prerequisites

- Prisma AIRS API key and security profile ([Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com), **AI Security > API Applications**)
- A Python 3.10+ agent on Amazon Bedrock AgentCore Runtime (the guard uses only the standard library)

### Installation

Copy [`prisma_airs_agentcore.py`](./prisma_airs_agentcore.py) into your agent's deployment package and place the guard in your loop:

```python
from prisma_airs_agentcore import PrismaAirsGuard, PrismaAirsBlocked

guard = PrismaAirsGuard(app_name="support-agent", agent_arn=MY_AGENT_ARN)

try:
    guard.scan_prompt(user_text)
    reply = model_call(user_text)
    guard.scan_response(reply, prompt=user_text)
except PrismaAirsBlocked as blocked:
    return safe_refusal(blocked)
```

Or wrap a tool so both tool legs are automatic:

```python
@guard.guard_tool(server_name="crm")
def lookup_ticket(ticket_id: str) -> dict:
    ...
```

The wrapper matches the tool it decorates. An `async def` tool is wrapped by an `async def` wrapper that awaits the tool before scanning its output -- and runs the scan itself in a worker thread, so the runtime's event loop keeps serving while AIRS is called. A generator or async-generator tool is wrapped by a generator of the same kind that drains the tool and scans the whole output before yielding the first item. In every shape the output leg scans a materialized result, never a coroutine or a generator object.

See [`examples/agent_entrypoint.py`](./examples/agent_entrypoint.py) for a complete guarded Converse tool loop.

### Configure environment

| Variable | Required | Description |
|----------|----------|-------------|
| `PRISMA_AIRS_API_KEY` | yes | API key from Strata Cloud Manager |
| `PRISMA_AIRS_PROFILE_NAME` | yes | AIRS security profile name (or pass `profile_name=` / `profile_id=`) |
| `PRISMA_AIRS_URL` | no | The scan endpoint for your deployment profile's region. Defaults to US (`https://service.api.aisecurity.paloaltonetworks.com`); EU (Germany) is `https://service-de.api.aisecurity.paloaltonetworks.com`; the other regions are listed on [pan.dev](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/). HTTPS enforced, redirects refused |

**Storing the key.** AgentCore Runtime returns a runtime's environment variables in `GetAgentRuntime`, so anyone allowed to read the runtime's configuration can read a key set there. For production, keep the key in **AgentCore Identity** (an API key credential provider) or in **AWS Secrets Manager**, and put it into `os.environ["PRISMA_AIRS_API_KEY"]` inside your entrypoint before the first scan -- the guard reads the variable on every call. With AgentCore Identity, the SDK's `requires_api_key` decorator fetches the key while a request is served (the workload identity it needs exists only then). Apply it inside the entrypoint: it creates AWS clients when it decorates, and on AgentCore Runtime clients belong inside the handler:

```python
from bedrock_agentcore.identity import requires_api_key

@app.entrypoint
def handler(payload):
    if not os.environ.get("PRISMA_AIRS_API_KEY"):
        @requires_api_key(provider_name="prisma-airs")   # the name of your API key credential provider
        def airs_key(*, api_key):
            return api_key
        os.environ["PRISMA_AIRS_API_KEY"] = airs_key()
    ...
```

With Secrets Manager, create the client inside the entrypoint too and cache the value for the life of the process (the example does this when `PRISMA_AIRS_API_KEY_SECRET_ARN` is set).

### Verify

```bash
cp examples/env.example .env   # fill in, then:  set -a; source .env; set +a
python3 scripts/validate.py
```

Checks against the live API -- **no AWS account or AgentCore runtime required**: the four legs are plain scan calls, exercised as the loop would call them.

## Configuration

```python
PrismaAirsGuard(
    app_name="support-agent",  # -> metadata.app_name = "AWS-AgentCore-support-agent"
    profile_name=None,         # overrides PRISMA_AIRS_PROFILE_NAME
    profile_id=None,           # AI profile UUID
    agent_arn=None,            # -> metadata.agent_meta.agent_arn (auto-derived on-runtime)
    agent_id=None,             # -> metadata.agent_meta.agent_id
    agent_version=None,        # -> metadata.agent_meta.agent_version
    app_user=None,             # -> metadata.app_user (one value per guard)
    ai_model=None,             # -> metadata.ai_model
    on_error="block",          # "block" | "allow" when AIRS is unreachable / errors
    on_unscannable="block",    # "block" | "allow" when there is no text, or part of it is not text
    strict_verdict=False,      # treat a degraded verdict (detection-service timeout/error) as on_error
    on_verdict=None,           # callable(leg, verdict) observer for every scan
    timeout=10.0,              # seconds per scan call
    chunk_chars=20000,         # characters per scan, 1,000 to 90,000
)
```

Every `scan_*` method returns the verdict dict on allow and raises `PrismaAirsBlocked` (carrying `leg`, `verdict`, `transaction_id`) on block. `guard_tool()` binds a tool's arguments to their parameter names before scanning, so the input reads as data rather than as call structure. `session_id` and `transaction_id` can be passed per call (they default to the runtime's session and request ids); `app_user` and `ai_model` are set per guard, so a guard shared by many users attributes every scan to the one `app_user` it was given.

**Long values.** Prisma AIRS refuses a scan request whose metadata value is longer than it accepts in bytes of UTF-8 -- 100 for `app_name`, `app_user`, `ai_model`, `session_id` and `transaction_id`, 256 for `agent_id`, 50 for `agent_version` and 2,048 for `agent_arn` -- and a refusal blocks, so a longer value is shortened before it is sent: its first bytes, 17 fewer than the limit and cut at a character boundary, then `~` and the first 16 hex digits of its SHA-256, a hash suffix that keeps shortened values distinct.

**Which leg for which text.** Text bound for the model -- the user's turn, a retrieved document, a memory, an instruction your loop adds -- goes through `scan_prompt()` or, for tool results, `scan_tool_output()`, where AIRS applies its prompt and tool checks. `scan_response()` is for the model's reply on its way to the user.

**What reaches AIRS.** Every value goes as the characters it stands for: JSON escapes are read before a scan (JSON text is read in place and stays JSON), objects and lists are written as compact JSON with non-ASCII characters kept as they are, and bytes are decoded as UTF-8. Tool input goes as its JSON text (a string argument as its text); tool output goes as its text when the tool returns a string or bytes, and as JSON otherwise. Binary content -- a run of 1,024 or more base64 characters, NUL bytes, a `data:` URI, bytes that are not UTF-8 -- is never sent as text: it follows `on_unscannable`, blocked by default before anything is sent; under `"allow"` the text around a base64 run is still scanned with the run shown as `[binary]`, and bytes with no text at all pass unscanned. Text longer than `chunk_chars` (20,000 characters by default) is scanned in several requests that overlap by 256 characters, in parallel, with one `transaction_id`; any blocked chunk blocks the leg. A generator tool's items go in batches of whole items, each a JSON array within the same limit. A leg that would need more than 21 windows of `chunk_chars` (about 400,000 characters at the default), or more than 29 scans, is not sent: it is blocked with category `too_large`, whatever `on_unscannable` says. The response leg carries the first 2,000 characters of the prompt as context beside each chunk, and a tool output carries its input beside it when both fit in one scan.

**Fail-closed by default.** Missing credentials, an unreachable AIRS API, a scan that exceeds its `timeout`, an HTTP 5xx or 429, and a verdict without an `action` all block unless you choose `on_error="allow"`. An answer AIRS refuses -- an HTTP 3xx, or a 4xx other than 429, such as a rejected API key or a request over AIRS's limits -- always blocks, even under `on_error="allow"`, because content can provoke it. The API key is read with the white space around it stripped (a `.env` saved with CRLF line ends leaves a carriage return behind); a key that still holds a control character always blocks too, and the key never appears in a log line or an error.

**Empty content follows `on_unscannable` on the model legs**, and each leg is judged on its own field: an empty prompt blocks `scan_prompt()`, and an empty model turn blocks `scan_response()` even when a prompt is passed as context. The **tool legs always scan whatever the tool call carries** -- a `tool_event` still names the tool and its server, so a tool that legitimately takes no arguments or returns nothing is scanned, not blocked. The exceptions there are a tool result the guard cannot read -- bytes that are not text, binary content -- and one it cannot materialize -- a coroutine or a generator handed back in place of a value: both are unscannable output and follow `on_unscannable` rather than being scanned as a placeholder.

## Logging

One line per leg, `INFO` for allows and for unscannable content the posture lets through, `WARNING` for blocks and errors, carrying the leg, `transaction_id`, and -- for tool legs -- the tool name, tool verdict, and threat list. A leg scanned in several requests adds `chunks` and `scan_ids`; a leg with a binary part cut out adds `"unreadable": true`; an error AIRS refused adds `"refused": true`; a leg too large to scan logs `too-large`:

```
[WARNING] prisma_airs {"leg": "tool_output", "action": "block", "transaction_id": "...", "ms": 631.0, "tool": "read_ticket", "tool_verdict": "malicious", "category": "malicious", "scan_id": "...", "report_id": "R...", "detected": {"tool_threats": ["context poisoning"]}}
```

## Testing

```bash
python3 -m pytest tests          # offline: AIRS stubbed with recorded answers of the real service
python3 scripts/validate.py      # live AIRS API
```

Live checks across the four legs: benign prompt allowed, injection prompt blocked (before-model), leaking response blocked (after-model), benign tool input allowed (before-tool), **poisoned tool output blocked as context poisoning and a credential-leaking tool output blocked (after-tool)**, the `guard_tool` wrapper firing both tool legs, and fail-closed behavior on an unreachable endpoint. They also check that a card after an escaped line break in a tool output, in bytes returned by a tool, and in non-Latin text is found; that bytes which are not text are blocked without a scan; that a generator's long output is scanned in batches; and that a rejected key blocks even under `on_error="allow"`.

## Limitations

- **You place the calls.** Unlike the SDK hooks, nothing is automatic beyond the tools you wrap with `guard_tool`. A leg you do not call is a leg not scanned. Tools and models reached through AgentCore Gateway can be enforced at the gateway, and harness agents through their lifecycle hooks; the guard covers in-process tools and direct model calls.
- **Python only.** AgentCore Runtime hosts agents written in any language; the guard is a Python module.
- **Tool ecosystem.** The scan API accepts one tool ecosystem today, `mcp`; the guard sends that value for every tool leg. Tool events are still scanned for any Python tool, MCP-based or not -- the field is a protocol label, not a gate on your tool implementation.
- **A source-code detector will fire on tool input.** `tool_event.input` is a JSON object by construction, and on a profile with the source-code detector enabled that shape can be flagged on its own merits -- a tool called with arguments as ordinary as `{"x": "x"}` is enough. The input leg then blocks before the tool runs, so the output leg never happens and a benign tool call is denied. This is the profile's policy rather than a fault in the guard, but it makes such a profile unsuitable for agentic tool scanning: use a profile without that detector for the tool legs, or scan tool output only. The validation harness reports this case as a profile-dependent warning rather than a failure.
- **Streaming.** For a streamed model response you choose when to scan (per buffered chunk or on the assembled text); the guard does not intercept the stream for you.
- **Images, audio and binary content cannot be read as text.** Images, audio, documents returned as bytes that are not UTF-8, and base64 or NUL runs inside text follow `on_unscannable` -- blocked by default. Two-way voice streams (bidirectional audio sessions) are not scanned as audio; scan their text transcripts with `scan_prompt()` and `scan_response()` if your loop has them.
- **Generator tools are buffered.** `guard_tool` drains a generator or async-generator tool and scans its complete output before yielding the first item. Both tool legs therefore fire when the generator is first iterated, and an unbounded generator cannot be guarded this way: scan such a stream yourself with `scan_tool_output()` per buffered chunk.
- **A scan is a blocking call.** The async wrappers offload it to a worker thread so the runtime's event loop keeps serving; a sync tool's scan blocks the calling thread for its duration.
- **Lazy tool results.** A tool that *returns* a coroutine or a generator rather than a value has produced nothing to scan, so `guard_tool` treats it as unscannable output and blocks by default -- return a materialized value, or scan the drained result yourself. Other lazy iterators (`map`, `filter`, `itertools`, a custom `__iter__`) are not recognized as lazy and are written as their text, which for most of them means their `repr`; materialize those in the tool.
- **Size limits.** AIRS accepts at most 2 MB and 100 URLs per scan request. The guard keeps each request inside them (chunks of `chunk_chars` characters, cut before the 101st URL), and blocks a leg as `too_large` when it would need more than 21 windows or 29 scans. A grounding `context` passed to `scan_response()` goes beside every response chunk as it is; keep it within those limits.
- **Latency.** Each leg adds at least one scan call, one more per 20,000 characters of text (sent in parallel, at most 4 at a time); a tool round adds two legs (input + output). `timeout=` bounds the connect and, separately, the response read -- the body is taken one socket read at a time against a wall-clock deadline, so a peer that trickles bytes costs at most about twice `timeout` rather than stalling the caller indefinitely -- and a scan response is capped at 10 MB; exceeding either follows the `on_error` posture. Budget accordingly.

## Resources

- [Prisma AIRS API Reference](https://pan.dev/airs/)
- [Prisma AIRS regional endpoints](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/)
- [Amazon Bedrock AgentCore](https://docs.aws.amazon.com/bedrock-agentcore/)
- [Prisma AIRS tool_event scanning](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/)
- [Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com)
