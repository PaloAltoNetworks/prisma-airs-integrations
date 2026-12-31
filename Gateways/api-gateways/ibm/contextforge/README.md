# Prisma AIRS for IBM ContextForge

This plugin checks MCP traffic with Prisma AIRS (AI Runtime Security) inside IBM ContextForge, IBM's open-source MCP
gateway, and enforces the verdict inline. It is a ContextForge plugin: a Python class the gateway calls before and after
each tool call, prompt fetch and resource read. It runs in the gateway's own process, needs nothing installed (it uses
the HTTP client already in IBM's image), and calls the documented Prisma AIRS scan API.

It fails closed by default: a call Prisma AIRS can't check is refused, not passed. Bytes that aren't text, such as
images, pass unscanned. Some of ContextForge's paths run no plugin at all; they are listed under
[What it does not cover](#what-it-does-not-cover).

## IMPORTANT

The contents of this repository are community examples and reference implementations, supported as best effort by Palo Alto Networks. They are intended as starting points to illustrate integration patterns — review, adapt, and validate them for your own environment before any production use.

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

ContextForge is an MCP gateway. Here, Prompt and Response mean what MCP clients fetch from MCP servers (prompts and
resources), not model traffic: no plugin hook sees ContextForge's own LLM proxy and LLM Chat. All five rows were tested
live on ContextForge 1.1.1 and 1.1.3 (see [Tested on](#tested-on)).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | Partial | What a client sends to fetch a prompt or a resource: the argument names and values of `prompts/get`, the address of `resources/read`. Scanned before the fetch. No model prompts. |
| Response | Partial | What `prompts/get` and `resources/read` return: a prompt's rendered messages and description, a resource's text, and the `_meta` beside them. Scanned before the client gets it. No model replies. |
| Streaming | Partial | An MCP result is one message, not a token stream. It is scanned whole before the client gets it, over Streamable HTTP and legacy SSE. Progress messages sent during a call are not scanned. |
| Pre-tool call | Yes | The tool's definition and the call's arguments, before the tool runs. A flagged `tools/call` never reaches the MCP server or REST API. |
| Post-tool call | Yes | The tool's result, with the arguments as context when both fit in one scan, before the client gets it. |

## How it works

```text
 MCP client ──► ContextForge ───────────────────────────────────────────► MCP server / REST API
 (agent)          │                                                         │
                  │ before a tool runs: its definition (kept for an hour),   │
                  │                     then its arguments ───► Prisma AIRS  │
                  │ after it runs:      arguments + result ───► Prisma AIRS  │
                  │ prompts:            arguments, rendered messages ─► AIRS │
                  │ resources:          address, content ─────► Prisma AIRS  │
                  ◄─ allow · masked copy · refusal ─────────────────────────┘
```

- **Tool calls** go to Prisma AIRS as MCP tool events: the arguments before the call (`tool_event.input`), the arguments
  and the result after it (`input` and `output`, the result as raw JSON).
- **Encoded data** (an image's or a sound's `data`, a resource's `blob`) is read the ways a client could read it: as UTF-8,
  UTF-16 and UTF-32, and under a text media type also in the charset it names, if that is a common one. Text found is
  scanned. Bytes that aren't text, a picture's for one, are left out, and the log says so. The data itself passes unchanged:
  a masked copy that would change it is a block.
- **`data:` URLs.** A value that is one is scanned as the text it holds. When it holds a picture or another common kind of
  file, its head is scanned and the file is left out. Where a file's base64 stands in a text, a model is shown its letters, so
  the words they spell are scanned inside their stretch of the base64; of 2,354 ordinary pictures scanned this way, 34 were
  blocked (1.4%). A picture in any other form (plain base64 in an argument, or inside a longer text) counts as text toward
  `maxScanChars`.
- **Escapes.** JSON's escapes are read before the scan, so a word or a number never runs into the letter of the escape before
  it, and `\uXXXX` and `\/` go as the characters they stand for: the scan gets a text as the model reads it. A text that has
  some of its own is scanned as it is, followed by the parts around them, read: level by level for JSON inside JSON, and with and
  without a terminal's colour codes. A mask that only such a part holds is a block. A text full of escapes goes to Prisma AIRS
  about twice, one with several levels or colour codes three or four times, and counts so in your Prisma AIRS usage.
- **Tool definitions.** No ContextForge hook sees `tools/list`. Instead, before a tool runs, its name, description,
  schemas and annotations are checked (as a one-tool `tools/list`). When Prisma AIRS blocks them, the tool can't be
  called; when one of them changes, the new version is checked before the next call. An allow is kept for one hour, in
  each worker's memory, so a stricter security profile reaches a known tool after at most an hour.
- **Prompts and resources** go as prompt text: a prompt's argument names and values; its rendered messages and
  description; a resource's address (as sent, and percent-decoded) and its text, or the text in its blob. Anything else
  that comes with them (other items, links, `_meta`, annotations) goes as JSON and is never rewritten: a masked copy that
  would change it is a block. Resource content the plugin can't read is refused.
- **It runs last** among the gateway's plugins (the highest priority number), so it judges what actually leaves the
  gateway in each direction, after any other plugin has rewritten it.

## Outcomes

| Outcome | When | What happens |
|---|---|---|
| Allow | Prisma AIRS allows it | The call goes on unchanged. |
| Mask | Prisma AIRS allows it with a masked copy (your profile masks), or blocks for sensitive data only and `applyDlpMasking` is on | The masked copy replaces the arguments, result, prompt or resource text. A masked copy that can't be written back exactly is a block. |
| Block | Prisma AIRS blocks it | Refused: `Request blocked by Prisma AIRS security policy.` (before the call) or `Response blocked by Prisma AIRS security policy.` (after it). |
| Refused | Prisma AIRS couldn't inspect it (too large, content it refused, resource content the plugin can't read) | Refused, unless `onScanError` is `allow`. |
| Failure | No answer from Prisma AIRS within 5 seconds (network, an HTTP error, rate limiting) | Refused, unless `failOpen` is `true`. If Prisma AIRS rejects the scan request's own fields (HTTP 400), refused whatever `failOpen` and `onScanError` say. |
| Config | A setting can't be read, a name is no setting, the key is missing or rejected, or Prisma AIRS can't find the profile | Every call refused, whatever `failOpen` and `onScanError` say; the message names the setting, or says Prisma AIRS rejected the key. |
| Monitor | `enforcementMode: monitor` | Every decision is logged by what it would have been; nothing is refused or changed. |

## What clients see

Measured on ContextForge 1.1.1 and 1.1.3 with the MCP Python SDK 2.3.0 and 1.30.0 (17 December 2026):

| Path | A refused tool call | A refused prompt or resource |
|---|---|---|
| Streamable HTTP, 2025-11-25 protocol | A normal result with `isError: true` and the text `tool_pre_invoke blocked by plugin PrismaAIRS: PRISMA_AIRS_BLOCK - Blocked by Prisma AIRS (Request blocked by Prisma AIRS security policy.)` | A JSON-RPC error (code 0) with the same text |
| Streamable HTTP, 2026-07-28 protocol | The same `isError` result | JSON-RPC error `-32603 Internal server error` (ContextForge drops the text) |
| Legacy SSE | An empty result (ContextForge's SSE relay drops the error; the client can't read it) | The same |
| JSON-RPC on `/rpc` | HTTP 403 (block, refused) or 500 (failure, config); `error.code` -32001 or -32003; `error.message` `Plugin Violation: <message>` | The same |

Refusals never use HTTP 503: ContextForge's SSE and WebSocket relays retry 503 and would run the tool again.

## Technical Requirements

1. **`app_name`** is `ContextForge-<appName>`: `ContextForge-Gateway` by default. `app_user` is the e-mail address
   ContextForge gives for the caller, or `contextforge` when it gives none or one over 100 UTF-8 bytes (Prisma AIRS's
   limit).
2. **`tr_id`** is the request ID ContextForge makes for the call, so the call's scans share it. It is the same on every path:
   a client's own `X-Correlation-ID` or `requestId` doesn't replace it.
3. **Fails closed by default.** See [Settings](#settings) for `failOpen` and `onScanError`. A missing or rejected key, or
   an unknown profile, is refused whatever they say.
4. **The API key** is read from the environment variable `PRISMA_AIRS_API_KEY` when the gateway starts, sent only to the
   Prisma AIRS host over TLS with its certificate checked, and never logged.
5. **Regional endpoints** (from [pan.dev](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/)). The US
   one is the default, and the one tested; set another with `prismaAirsEndpoint`:

| Region | `prismaAirsEndpoint` |
|---|---|
| US (default) | `service.api.aisecurity.paloaltonetworks.com` |
| EU (Germany) | `service-de.api.aisecurity.paloaltonetworks.com` |
| India | `service-in.api.aisecurity.paloaltonetworks.com` |
| Singapore | `service-sg.api.aisecurity.paloaltonetworks.com` |
| Netherlands | `service-nl.api.aisecurity.paloaltonetworks.com` |
| Japan | `service-jp.api.aisecurity.paloaltonetworks.com` |
| UK | `service-gb.api.aisecurity.paloaltonetworks.com` |
| Australia (Melbourne) | `service-au.api.aisecurity.paloaltonetworks.com` |
| FedRAMP Moderate | `service-frmod.api.aisecurity.paloaltonetworks.com` |

## What it does not cover

ContextForge 1.1.1 and 1.1.3 hand these to no plugin, so they are not scanned:

- **Connectivity tests,** until you close them. `POST /v1/mcp-servers/test` sends any request, a `tools/call` included, to
  a registered MCP server and returns the answer. `config/gateway.env.example` closes it, and its twin in the Admin API,
  `/admin/gateways/test` (see [Lock down](#lock-down)).
- **Tool, prompt and resource lists.** Names, titles and descriptions reach the agent unscanned. The definition check
  keeps a tool that Prisma AIRS blocks from being called, but it never gets a tool's title (or an MCP App's `_meta`):
  ContextForge doesn't hand them to plugins.
- **Completions** (`completion/complete`). What a user types goes to the MCP server, and its suggestions come back.
- **An MCP server's own instructions.** When everything on a virtual server comes from one MCP server, ContextForge passes
  that server's `instructions` on in its `initialize` answer. To stop that, set the virtual server's own `instructions`
  (an empty text sends none).
- **ContextForge's own LLM proxy and LLM Chat**, on by default. Set `LLMCHAT_ENABLED=false`, or send LLM traffic
  through an AI gateway that Prisma AIRS protects.
- **A2A agents.** Calls through ContextForge's A2A endpoints are not checked by this version (A2A agents registered as
  tools are). Set `MCPGATEWAY_A2A_ENABLED=false` unless you need them.
- **Paths that skip plugins:** direct-proxy gateways, the reverse proxy, gRPC tools (no check before the call), and
  resources whose address has no `://`. The first two are off by default; keep them off.
- **Errors on prompts and resources.** When an MCP server answers `prompts/get` or `resources/read` with a JSON-RPC error,
  ContextForge relays its message and data to the client. When ContextForge can't parse a prompt's answer, its own error
  message quotes part of it.
- **A client's request `_meta`** (up to 4 KB) is forwarded to the MCP server on `tools/call`, `prompts/get` and
  `resources/read`. So are its headers, if you switch on ContextForge's header passthrough (off by default).
- **Messages during a call.** ContextForge relays an MCP server's progress messages and, on the 2026-07-28 protocol, its
  requests for the client's input and the client's answers (in 1.1.1 on `tools/call` only).
- **Admins can switch plugins off at run time** (see [Lock down](#lock-down)).

## Install

1. **Put the plugin where ContextForge loads plugins:** mount the `prisma_airs` folder read-only at
   `/app/plugins/prisma_airs` (see `examples/docker-compose.yml`), or build it into your image
   (`examples/Dockerfile`).
2. **Add the config file** `config/prisma-airs.yaml` (mounted or copied to `/app/config/prisma-airs.yaml`). It lists only
   this plugin. If you run other plugins, add them to it with lower priority numbers and mode `sequential`:
   ContextForge runs `transform`-mode plugins after every sequential one, so Prisma AIRS would not see their changes.
3. **Set the gateway's environment** from `config/gateway.env.example`: plugins on, the config file, a plugin that
   fails to load stops the gateway, and `PRISMA_AIRS_API_KEY` and `PRISMA_AIRS_PROFILE` from your secret store. The Compose
   example reads them from `examples/gateway.env`: copy `config/gateway.env.example` there and fill in the two values.
4. **Restart the gateway and run the install check** inside its container:

   ```bash
   docker exec <gateway container> python -m plugins.prisma_airs.install_check
   ```

   It prints PASS, WARN or FAIL per check and exits 1 on any FAIL: plugins off, the config file missing (ContextForge
   then starts with no plugins at all), a plugin load failure tolerated, PrismaAIRS not last (by priority, or behind a
   `transform`-mode plugin), limited by `conditions` or not enforcing, a setting it can't read, no key. A WARN is a path
   from the list above that is still open, a switch an admin can use against it, a profile name Prisma AIRS won't find,
   monitor mode, or a log level that hides its decisions.

Prerequisites: ContextForge 1.1.3 or 1.1.1 (IBM's image); a Prisma AIRS API key and security profile (Strata Cloud
Manager, AI Runtime Security API applications); outbound HTTPS from the gateway to your region's Prisma AIRS API host.

## Settings

In `config/prisma-airs.yaml`, under `config:`. Unset or blank means the default. A value that can't be read, or a name that is
no setting, refuses every call, and the message names it. Team plugin bindings in ContextForge can override these per team (see Lock down).

| Setting | Default | Meaning |
|---|---|---|
| `currentProfile` | (required) | Your Prisma AIRS security profile, by name or ID. Use the ID when the name holds `&`, `<`, `>` or a quote: ContextForge's templating rewrites those in a value that comes from the environment. |
| `toolProfile` | `currentProfile` | The profile for tool calls and tool definitions. |
| `enforcementMode` | `enforce` | `monitor`: log every decision, refuse and change nothing. |
| `applyDlpMasking` | `false` | `true`: a block whose only findings are sensitive data becomes a masked copy. |
| `checkToolDefinitions` | `true` | Check each tool's definition before it runs (an allow is kept for one hour). |
| `failOpen` | `false` | `true`: pass calls when Prisma AIRS can't answer. |
| `onScanError` | `block` | `allow`: pass what Prisma AIRS can't inspect (never a configuration problem). |
| `maxScanChars` | `100000` | Characters per scan, up to 2,097,152, counted as they were sent: what the plugin adds to make a text legible doesn't count, nor do files that are left out. With those additions, text over 2,097,152 UTF-8 bytes (Prisma AIRS's own limit) is too large whatever this says. ContextForge itself refuses tool arguments and results over 1,000,000 characters. |
| `truncationFailClosed` | `true` | `false`: scan the start of larger content, as much as fits, and pass the rest unscanned (a mask then becomes a block). |
| `appName` | `Gateway` | Sent to Prisma AIRS as `ContextForge-<appName>`. |
| `agentId`, `agentVersion` | none | Sent as the scan's agent metadata. An ID over 100 UTF-8 bytes is left out; a version is cut to 100. |
| `prismaAirsEndpoint` | `service.api.aisecurity.paloaltonetworks.com` | Your region's Prisma AIRS API host (see [Technical Requirements](#technical-requirements)); any other host is refused, so the key can't be sent elsewhere. |

The key is **only** read from the environment variable `PRISMA_AIRS_API_KEY`, never from the config: ContextForge shows
plugin settings to its admins.

## Lock down

ContextForge lets these people get around this plugin, or change what it does while the gateway runs. Limit who holds them:

- **`gateways.read`** (held by every new user, through the default role `platform_viewer`): the connectivity test
  `POST /v1/mcp-servers/test` carries a whole call past every plugin. By default it reaches registered MCP servers on
  public addresses; with `SSRF_PROTECTION_ENABLED=false`, on private ones too. Set
  `GATEWAY_TEST_ALLOW_REGISTERED_ONLY=false` and leave `GATEWAY_TEST_ALLOWED_HOSTS` empty: ContextForge then refuses
  every test, those of its web UI included.
- **`admin.plugins`** (platform admins, Admin API): `PUT /admin/plugins` turns every plugin off; `PUT /admin/plugins/PrismaAIRS`
  changes its mode. Keep `MCPGATEWAY_ADMIN_API_ENABLED` off, or restrict it.
- **`tools.manage_plugins`** (held by team admins): a team plugin binding (`/v1/tools/plugin_bindings`) can set this
  plugin to `disabled` or `permissive` for a team's tools, or override its settings. A binding also sets the plugin's
  priority (50 when omitted, which runs PrismaAIRS before your other plugins), its mode and its `on_error`: give any
  PrismaAIRS binding priority 1000, mode `enforce` and `on_error` `fail`.

When a switch makes ContextForge stop enforcing blocks (`permissive`), the plugin logs that its blocks are not enforced.
When a switch turns it off (`disabled`, or all plugins off), ContextForge no longer calls it, so it can't log anything.

## Logs

One line per check on the logger `prisma_airs` (`prisma_airs {...}`): the hook, the part checked, the outcome, the
detections' names, the scan ID, Prisma AIRS's status, sizes and timing, the request ID. Never the content, the key,
tokens, users or the profile. Allows and masks are logged at INFO, blocks and refusals at WARNING; ContextForge's default
`LOG_LEVEL` is ERROR, so set it to WARNING (or INFO) to see them. At INFO, ContextForge itself also logs SSE response
content.

## Tested on

Live, on 17 December 2026: ContextForge 1.1.1 and 1.1.3 (`ghcr.io/ibm/mcp-context-forge`, cpex 0.1.4, Python 3.12), one
worker, SQLite, no Redis; clients: the MCP Python SDK 2.3.0 (2026-07-28 and 2025-11-25 protocols) and 1.30.0 (Streamable
HTTP and legacy SSE), and JSON-RPC on `/rpc`; MCP tools, a REST tool, prompts and resources; the US Prisma AIRS host.
[VERIFICATION.md](VERIFICATION.md) has the details.

Not tested: ContextForge 1.1.2 or any other version, Kubernetes or Helm, PostgreSQL or Redis, several workers or
replicas, API Connect federation, the other Prisma AIRS regions.

## Files

| Path | What |
|---|---|
| `prisma_airs/` | The plugin (mount or copy to `/app/plugins/prisma_airs`); `install_check.py` inside it |
| `config/prisma-airs.yaml` | The plugin config file |
| `config/gateway.env.example` | The gateway settings that keep it fail-closed |
| `examples/` | A Dockerfile and a Docker Compose fragment |
| `tests/` | Offline tests, against the real plugin framework: `python -m unittest discover -s tests -t .` (cpex 0.1.4, httpx) |
