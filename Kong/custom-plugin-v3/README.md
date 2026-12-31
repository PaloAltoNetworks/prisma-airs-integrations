# Kong Custom Plugin (v3) Integration with Prisma AIRS

A Kong Gateway plugin that scans LLM and MCP traffic through **Prisma AIRS AI Runtime
Security (API Intercept)** and enforces the verdict inline, on both the request and
the response leg.

Fails closed by default, scans both legs, can send masked text on instead of blocking a
call, returns MCP denials in-protocol so a client session survives them, and ships a
583-assertion test suite that runs in one command.

Coming from 0.4.0? See [Upgrading from 0.4.0](#upgrading-from-040): more is scanned by
default.

---

## Coverage

> For detection categories and use cases, see the
> [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | Yes | Every text in the request, before it reaches the model: all messages, tool results, earlier tool calls, tool definitions, schemas, documents. `scan_message_roles` says whose messages count, see [What is scanned](#what-is-scanned). |
| Response | Yes | Every text in the reply, before the client gets it: every choice, reasoning, tool calls, error messages. |
| Streaming | Partly | Streams of any format **are** scanned, also with `ai-proxy` on the route: the pieces are put together first. Scanning is not token-by-token, and the client gets the whole reply at once. |
| Pre-tool call | Yes | MCP: everything a client sends is scanned **before** the server gets it, and refused in-protocol with the caller's own request id. See [MCP method coverage](#mcp-method-coverage). |
| Post-tool call | Yes | MCP: every message of a reply, tool results as well as lists of tools, resources and prompts, and instructions. A poisoned tool description is refused before it reaches the model. |

### What is scanned

Everything in a request and in a reply is read, except what is named here. So a new kind
of block, item or event is scanned from its first day.

- **Left out:** the address and the headers of a call, the settings of a request (`model`,
  `metadata`, `stop` ...), technical members with a technical value (`"type": "text"`,
  ids), pictures, sound, PDF, Word and other files that are no text, and what an address
  refers to. Text files are read, in Base64 or in a form. The record in the log names the
  types of the documents that weren't read (`unread_files`).
- **Roles:** by default everything but the system message of the application, whose
  instructions ("never reveal ...") can look like an attack. Add `system` to
  `scan_message_roles` when callers can write system messages.
- **The whole conversation:** a caller can write anything into the older messages, so
  they are scanned with every call. `scan_history: false` scans only what came after the
  last answer of the model.
- **Long texts** go out in pieces of `sse_max_scan_chars` characters (20,000),
  `scan_concurrency` of them at the same time (8), the newest first.
- **Refused, because it can't be scanned:** a body that is no valid JSON (forms are read, if
  their boundaries are clear),
  that isn't UTF-8 or is nested deeper than 200 levels, a packed request
  (`Content-Encoding`), texts as token numbers (some libraries send them for embeddings), a
  reply in another packing than gzip, a WebSocket connection, and a redirect of an MCP
  server. The client would follow it past the gateway.

A body goes on byte for byte as it came. Only a masked value is replaced.

> [!IMPORTANT]
> **Kong shows this plugin only the replies that come through it.** If another plugin on the
> route answers in place of the backend (`aws-lambda`, `request-termination`,
> `proxy-cache`), the reply isn't scanned. The plugin can't stop that, but it writes a scan
> gap to the log.

### MCP method coverage

Every MCP message that carries text is scanned on both legs. Which *shape* it is
scanned as depends on what the AIRS API accepts.

AIRS validates `tool_event.metadata.method` against an allowlist of exactly
`tools/call` and `tools/list`. Those two keep the richer tool-event shape, which
carries the tool name and arguments as structure. Everything else is scanned as a
**prompt** instead: the text still reaches an MCP server and then a model, so it is
the content that matters.

| JSON-RPC message | Scanned as | Legs |
|---|---|---|
| `tools/call` | `tool_event` | request + response |
| `tools/list` | `tool_event`, the list of tools | response |
| `resources/read`, `prompts/get`, `completion/complete` | `prompt` | request + response |
| `sampling/createMessage`, `elicitation/create`, and the answers to them (see the note below) | `prompt` | request + response |
| `initialize`, `resources/list`, `prompts/list`, `resources/templates/list`, `roots/list` | `prompt` | request if it carries text, response |
| any other method, notifications included | `prompt` | whatever carries text |
| a stream that the client fetches with `GET` | `tool_event`, as the result of a tool | response |

A message without any text, such as `ping`, costs no scan.

**A refused call gets an answer:** HTTP 200 with a JSON-RPC error, as MCP provides for it.
The program gets an error for this one call, and its session goes on (tested with the
official libraries, Python 1.30 and 2.4 and TypeScript 1.32). A message without an id has no
answer in MCP, so it ends with HTTP 403.

**A server can't speak first.** Kong passes a reply on only when it is complete. So a
question that a server asks in the middle of a call (`sampling/createMessage`,
`elicitation/create`) doesn't reach the client in time, and a client that asks for a stream
of server messages with `GET` gets HTTP 405, MCP's answer for "there is no such stream". The
rest of an interrupted answer (`Last-Event-ID`) is fetched and scanned like every other
reply. In monitor mode, and with `on_scan_error: allow`, such a stream goes on message by
message without a scan, and the log says so. Over HTTPS, Kong itself holds short messages
back, with and without this plugin, unless the route has `response_buffering: false` or the
server sends `X-Accel-Buffering: no`.

Measured against a live tenant: a prompt injection in a `resources/read` URI, in
`prompts/get` arguments, in a `completion/complete` value, in a vendor method's
params or in `tools/call` arguments is refused **before the MCP server executes it**,
in-protocol, as JSON-RPC error `-32001` carrying the caller's own request id. A
poisoned tool *description* in a `tools/list` reply, and poisoned `instructions` in
an `initialize` reply, are both refused on the way back.

> [!NOTE]
> **Prompts and replies are checked for different things.** A prompt is checked for
> attacks on the model, a reply above all for data that must not leave. When you write a
> test to prove that enforcement works, use a text your profile blocks *in that
> direction*.

---

## Masking

Prisma AIRS masks sensitive data only in a profile that blocks it: masking needs a basic
DLP profile and the action *Block* (see
[Palo Alto's documentation](https://docs.paloaltonetworks.com/prisma-airs/ai-runtime-security/airs-api/api-intercept-create-configure-security-profile)).
It then sends a masked copy of the text, but its verdict is still "block". With
`apply_dlp_masking: true` the call goes on with the masked text.

| What Prisma AIRS finds | Without the setting | With `apply_dlp_masking: true` |
|---|---|---|
| A card number in a request | HTTP 403 | The model gets `XXXXXXXXXXXXXXXXXXX` instead of the number |
| A card number in a reply (streamed or not), or in the result of an MCP tool | HTTP 403 | The client gets `XXXXXXXXXXXXXXXXXXX` instead of the number |
| A card number and something else, such as a prompt injection | HTTP 403 | HTTP 403 |
| A card number with a second copy that can't be masked, for example in a file | HTTP 403 | HTTP 403, `"reason": "mask-incomplete"` |
| A card number that can't be masked at all | HTTP 403 | HTTP 403, `"reason": "mask-unsafe"` |

Every copy of the value in the whole request or reply is masked: in older messages, other
choices, tool arguments, the reasoning text, and in a stream that brings it in several
pieces.

It stays blocked in any case:

- what a client sends to an MCP server, and a list of tools
- a request in a form
- a value in the thinking text of Claude: the signature next to it would no longer fit
- 1,000 findings or more in one scan
- a value that stands in the pieces of a list, such as the tokens of a text generation server
- a scan in which a detection of Prisma AIRS failed or timed out

Before you switch it on:

- **Switch masking on in the profile, too.** If every such call ends with `mask-unsafe`,
  that is the reason.
- **Masking is less than a block.** The rest of the text goes on. If a text with sensitive
  data must never get through, leave the setting off.
- **The model and its tools work with the X's.** A coding agent that reads a file with a
  test card number can write the X's back into the file. Next to a card number, Prisma
  AIRS also masked other numbers in our tests that look like a tax or an ID number, in
  program code, too.
- **In JSON, a number becomes a text:** `{"card": 4111111111111111}` turns into
  `{"card": "XXXXXXXXXXXXXXXX"}`.
- **Nobody tells the client.** The record in Kong's log does: the scan has
  `"action": "block"`, `"outcome": "masked"` and `"masked": true`.

---

Additional capabilities beyond the standard phases:

| Capability | Description |
|------------|-------------|
| Observe-only rollout | `enforcement_mode: monitor` scans and records without blocking or masking. |
| Masking | Off by default (`apply_dlp_masking`), see [Masking](#masking). |
| Regional endpoints | `region` selects the AIRS tenant region by name instead of transcribing a hostname. |
| Per-request profile routing | Bound by a map or an allowlist from the claim of a token that an auth plugin has checked, with a mandatory fallback. See [Choosing the profile by a claim](docs/DEPLOYMENT.md#4a-choosing-the-profile-by-a-claim). |
| Structured evidence | One machine-readable `airs` object per request on Kong's log serializer. |
| Any provider | OpenAI (chat, Responses, legacy completions, conversations), Azure OpenAI, Anthropic Messages, Google Gemini, Bedrock Converse, Cohere, Mistral and others: the texts are found by reading everything, not by knowing the format. |
| Busy tenants | Above the limits of your tenant, Prisma AIRS answers HTTP 429. The piece is tried again every second, for up to `rate_limit_wait_s` seconds without any progress. |

---

## Which flavor to deploy

Three deployable flavors ship in this directory. They differ by **where they sit in
Kong's plugin chain**, which decides what they can see.

```mermaid
graph TD
  C["client request<br/>provider-native shape"]
  P["prisma-airs-intercept<br/>PRIORITY 890<br/>sees the caller's raw body"]
  A["ai-proxy<br/>PRIORITY 770<br/>normalises to OpenAI shape"]
  V["prisma-airs-intercept-postproxy<br/>PRIORITY 760<br/>sees the normalised body"]
  M["the model"]
  C --> P --> A --> V --> M
  style P fill:#E7F1F5,stroke:#0F6E8C,stroke-width:2px
```

| Flavor | Directory | Priority | Sees | MCP | Streaming | Use when |
|---|---|:---:|---|:---:|:---:|---|
| **Primary** | `plugin/prisma-airs-intercept/` | 890 | the caller's raw provider body | yes | yes, buffered | The default. Any route, with or without `ai-proxy`. |
| **Companion** | `plugin/prisma-airs-intercept-postproxy/` | 760 | `ai-proxy`'s normalised body | no | no, refuses | You run `ai-proxy` and want to scan what the model actually received after normalisation. |
| **Request-callout** | `plugin/request-callout/` | n/a | the request leg only | no | no | The gateway cannot load custom Lua at all. Config-only, prompt scanning only. |

What this page says about scanning and masking is about the primary flavor (3.0.0). The
other two read less. The companion reads the text of the newest user turn and the text of
every answer. It doesn't read files and documents beside that text, a model's reasoning,
the titles of sources, tool calls, earlier turns or system messages. The request-callout
flavor reads the newest user turn.

The two v3 Lua flavors above install side by side on one gateway and can be used on
different routes: they declare distinct plugin names, so a data plane can no longer be
running one while an operator believes it is running the other.

**That does not extend to v1 and v2.** The primary flavor declares the plugin name
`prisma-airs-intercept` — the same name declared by `Kong/custom-plugin` (v1) and
`Kong/custom-plugin-v2`, all three of which install to
`kong/plugins/prisma-airs-intercept/` and are enabled by the same `KONG_PLUGINS` entry.
Installing v3's primary therefore **replaces** whichever of them is on the gateway
rather than joining it, and the priority carried by that name changes with it:
**1000 → 890** coming from v2, **760 → 890** coming from v1. Kong runs `access`
handlers in descending priority, so anything on your routes whose priority falls
between the old number and the new one changes sides relative to the scan. See
[Upgrading from v1 or v2](docs/DEPLOYMENT.md#1a-upgrading-from-v1-or-v2).

---

## Prerequisites

| | |
|---|---|
| **Gateway** | Kong Gateway **3.x**, able to load a custom Lua plugin. Built and verified on **3.14**. The live checks of the primary flavor also pass on 3.4, 3.7 to 3.13 and 3.15 to 3.17; before 3.12 there are a few things to know, see [Kong versions](docs/DEPLOYMENT.md#1e-kong-versions). The OSS `kong` image stops at 3.9; `kong/kong-gateway` runs licence-free in free mode and has the newer versions. |
| **Topology** | Traditional, DB-less or hybrid — all three are supported and verified. Konnect **Serverless** cannot load custom Lua at all; use the `request-callout` flavor there. |
| **Lua** | `lua-resty-http` must be available to the gateway. Kong registers it as a rock, so `luarocks make` resolves it from the image. `lua-cjson` comes from OpenResty and is deliberately *not* declared — see [Why `lua-cjson` is not a declared dependency](docs/DEPLOYMENT.md). |
| **Build** | `luarocks`, to install the rock. Running the test suite additionally needs `luajit` and a `lua-cjson` built against it. |
| **Network** | Outbound HTTPS (443) from **every data plane** to your AIRS regional host — see [Network egress](docs/DEPLOYMENT.md#3b-network-egress) for the three hostnames to allowlist. |
| **Tenant** | Access to Strata Cloud Manager, a configured **Security Profile**, and a **Prisma AIRS API Key** for an API Intercept application. |

The API key is supplied to the gateway as an environment variable and referenced from
config as a vault reference. With the shipped example
`api_key: "{vault://env/prisma-airs-api-key}"`, the variable Kong reads is
**`PRISMA_AIRS_API_KEY`**, and it must be set on every data plane — Kong resolves the
reference locally and never transports the secret.

---

## Configuration Steps

### Step 1: Install the plugin

Run from **this directory**. `luarocks make` resolves the rockspec's `build.modules`
paths relative to the current directory, and those paths are directory-relative.

```bash
luarocks make plugin/prisma-airs-intercept/prisma-airs-intercept-3.0.0-1.rockspec

# and the companion lineage, if you are deploying it
luarocks make plugin/prisma-airs-intercept-postproxy/prisma-airs-intercept-postproxy-0.3.1-1.rockspec
```

To produce an artifact you can checksum, ship and roll back to:

```bash
luarocks pack prisma-airs-intercept 3.0.0-1
sha256sum prisma-airs-intercept-3.0.0-1.all.rock
```

### Step 2: Tell Kong the plugin exists

`KONG_PLUGINS` **replaces** the default list rather than adding to it, so `bundled`
must stay or every built-in plugin is disabled at once.

```bash
KONG_PLUGINS=bundled,prisma-airs-intercept
```

Confirm Kong loaded it before going further — a running gateway is not evidence:

```bash
curl -s localhost:8001/ | grep -o 'prisma-airs-intercept'
curl -s localhost:8001/schemas/plugins/prisma-airs-intercept | head -c 200
```

### Step 3: Store the API key as a vault reference

The AIRS token travels in the `x-pan-token` header on every scan. Keep it out of
`deck dump`, the Admin API and the cloud console:

```bash
api_key = "{vault://env/prisma-airs-api-key}"
```

### Step 4: Enable it on a Route

Scope matters. Attaching to a Route scans only that entry point; attaching to a
Service scans every Route pointing at it. Untrusted traffic is usually the Route.

```yaml
plugins:
  - name: prisma-airs-intercept
    route: llm-public
    config:
      api_key: "{vault://env/prisma-airs-api-key}"
      profile_name: "my-security-profile"
      region: "us"                     # us | eu | apac — not a hostname
      app_name: "Kong-MyApplication"   # see Technical Requirements
      scan_responses: true
      on_api_error: "block"            # fail closed by default
      apply_dlp_masking: false         # true: masked text instead of a block, see "Masking"
      enforcement_mode: "enforce"      # "monitor" for an observe-only rollout
```

### Step 5: Verify enforcement

```bash
# should pass
curl -s localhost:8000/llm -H 'content-type: application/json' \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"hello"}]}'

# should be refused with 403 and a generic message
curl -s localhost:8000/llm -H 'content-type: application/json' \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"<a prompt your profile blocks>"}]}'
```

A policy block returns **403**. A scanner that could not be reached returns **503**,
so a support desk can tell a guardrail hit from an outage without reading gateway
logs.

---

## Validation

This plugin ships
**583 assertions** that run in one command, on LuaJIT with the real `lua-cjson` —
the same runtime Kong uses, so Lua 5.1 semantics are exercised rather than assumed.

```bash
./scripts/test.sh              # the whole suite
./scripts/test.sh i_packaging  # filter by spec file
```

**What the suite does and does not prove.** It runs against PDK mocks, by design —
fast, hermetic, and able to assert things a live gateway cannot. It cannot tell you
that Kong refused to load the schema, that a phase never ran, or that nginx spilled
a body to a temp file. `docs/DEPLOYMENT.md` records which claims are verified how.

---

## Upgrading from 0.4.0

The version after 0.4.0 is 3.0.0: the number now matches the name of the folder. The settings
keep their names. These things behave differently:

| What | In 3.0.0 |
|---|---|
| More is scanned | 0.4.0 read the newest message of the user and parts of the reply. Now it is every text, see [What is scanned](#what-is-scanned). A profile may find things it didn't see before. |
| `scan_message_roles` | The default is `user`, `developer`, `assistant`, `tool`. **Kong stores the default of the time when a plugin was configured:** a database or a file written with 0.4.0 can hold `["user"]`. Add the others there. |
| Older messages | Are scanned, too. `scan_history: false` switches that off. |
| Long texts | Go out in several scans instead of being refused at 20,000 characters. |
| A refused MCP call | Is answered with HTTP 200 and a JSON-RPC error. 0.4.0 used HTTP 403 or 503, and with these the official Python library ends the whole session. If you count refusals by the HTTP status, use `airs.scans` in the log instead. |
| A `GET` for a stream of an MCP server | Gets HTTP 405. It used to wait until Kong's timeout. In monitor mode it goes on unscanned. |
| The scan of a reply | Holds the reply only. 0.4.0 sent the question along, so it was judged and counted twice. `transaction_id` joins the two scans in the log. |
| `apply_dlp_masking` | Now masks what Prisma AIRS blocks only because of sensitive data. In 0.4.0 it only looked at replies with the verdict "allow", which never come with a masked copy, so such calls were blocked all the same. |
| "allow" with a timeout or an error | Is no clean verdict any more. It counts as a scanner that is unavailable (`on_api_error`). |
| Texts as token numbers | Are refused everywhere, also in `context` (Ollama) and in the `input` of embeddings. |
| `profile_claim` | Only counts if an auth plugin has recognized the caller. Without one, and for its `anonymous` consumer, `fallback_profile_name` counts. See [Choosing the profile by a claim](docs/DEPLOYMENT.md#4a-choosing-the-profile-by-a-claim). |
| All claims | Are read from the token that Kong's `jwt` plugin has checked, otherwise only from `Authorization: Bearer ...`. |
| `breaker_failures` | HTTP 429 doesn't count any more. |
| Replies with an error status, and replies to `GET` | Are scanned, if they are JSON or a stream. The status stays as it is. |
| A redirect of an MCP server | Is refused. |
| A packed request (`Content-Encoding`), and a form | Packed requests are refused with a 400. Forms are read now, as `multipart/form-data` or urlencoded. |
| A WebSocket connection | Is refused: no plugin can read what goes through it. |
| A reply without a body, on Kong before 3.12 | Passes. MCP servers answer notifications that way. |
| The companion | Is 0.3.1 now. It treats WebSocket connections in the same way. It reads all text parts of the newest user turn (every user message since the model's last answer) and the text of every answer, where 0.3.0 read only one of them, and asks the backend for a plain reply, because it can't read a packed one. |
| What Prisma AIRS refuses (HTTP 400, 413, 422, for example a profile that doesn't exist) | Follows `on_scan_error`, not `on_api_error`: a caller could cause it. |
| `sse_provider` | Has no effect any more: every format is read. |
| Several short scans instead of one | The record has one entry for each leg, `scans` says how many were sent for it. |

---

## Technical Requirements

**`app_name`.** The plugin sends `app_name` in the AIRS request so scans are
attributable to this integration in Strata Cloud Manager. It is operator-settable, so
a business-specific name can be appended — `Kong` becomes `Kong-HR-Chatbot`. It is
validated as a non-empty string: a config that would have silently sent a bare
prefix and mislabelled every scan in the tenant is now refused at config time.

**Fail-closed by default.** `on_api_error` defaults to `block`. A scanner that cannot
be reached stops traffic rather than passing it unscanned. Fail-open is available and
must be chosen explicitly, per route.

**Secrets.** `api_key` is `referenceable` and `encrypted`, so it accepts a vault
reference and does not appear in a declarative export or the Admin API.

---

## Architecture

```mermaid
graph LR
  CL["client"]
  subgraph KONG["Kong Gateway"]
    AC["access phase<br/>extract prompt<br/>classify MCP vs LLM"]
    RS["response phase<br/>buffered<br/>reassemble SSE"]
  end
  AIRS["Prisma AIRS<br/>/v1/scan/sync/request"]
  UP["model or MCP server"]
  CL --> AC
  AC -->|"contents[].prompt"| AIRS
  AIRS -->|"allow / block"| AC
  AC -->|"allowed"| UP
  UP --> RS
  RS -->|"contents[].response"| AIRS
  AIRS -->|"allow / block"| RS
  RS --> CL
  style AC fill:#E7F1F5,stroke:#0F6E8C
  style RS fill:#E7F1F5,stroke:#0F6E8C
```

A blocked request never reaches the model. A blocked response never reaches the
client. On an MCP route a denial is returned as a **JSON-RPC error carrying the
caller's own request id**, so the client's session survives instead of seeing a dead
transport.

---

## Documentation

| | |
|---|---|
| [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) | Installing, Konnect flags, composition with the AI Gateway plugin set, and the config mistakes that present as an AIRS outage |
| [`docs/CORRELATION.md`](docs/CORRELATION.md) | Tying a gateway request to a scan record in Strata Cloud Manager |

---

## Support

Community example and reference implementation, supported as best effort by Palo Alto
Networks. Review, adapt and validate for your own environment before production use.
