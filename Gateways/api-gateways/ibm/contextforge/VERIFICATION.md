# Verification: Prisma AIRS for IBM ContextForge

What was measured, where, and what the plugin relies on. The live checks ran on 17 December 2026 on both versions below,
with the files in this folder.

| | ContextForge 1.1.1 | ContextForge 1.1.3 |
|---|---|---|
| Image (`ghcr.io/ibm/mcp-context-forge`) | `v1.1.1@sha256:16c7a8985c1a3528ba49fcab32951e06c9a41a171fc5c41d24b085283c4556a5` | `v1.1.3@sha256:527b7e267387f8631d45380fcfec4a25f88e4b5a1a160ec80a1f3a8784f59c0f` |
| In the image | Python 3.12.15, cpex 0.1.4, httpx 0.28.1, pydantic 2.14.2 | Python 3.12.16, cpex 0.1.4, httpx 0.29.0, pydantic 2.14.4 |

Both: one worker, SQLite, no Redis, `PLUGINS_FAIL_ON_PLUGIN_ERROR=true`. Upstreams: an MCP server (streamable HTTP; tools,
prompts and resources, some carrying the standard Visa test card number) and a REST tool. Clients, the five client paths:
the MCP Python SDK 2.3.0 on the 2026-07-28 protocol and the 2025-11-25 handshake, the MCP Python SDK 1.30.0 over
Streamable HTTP and legacy SSE, and JSON-RPC on `/rpc`. Prisma AIRS: the US host, and a security profile that blocks
sensitive data (and, for the masking rows, masks it). No other ContextForge version was tested.

## Platform checks (before the build relied on them)

C1 to C10 were measured on ContextForge 1.1.1, on 18 November 2026, with a probe plugin that recorded what the gateway
handed it and acted as told. They were not repeated on 1.1.3, whose source calls the same hooks with the same payloads.

| # | Check | Result |
|---|---|---|
| C1 | A plugin loads from a mounted folder with nothing installed; its hooks run on every path | Yes: tool pre and post, prompt pre and post, resource pre and post ran on all five client paths, for an MCP tool, a REST tool, a prompt and a resource. Priority 100 ran before priority 1000, before and after the call. |
| C2 | What clients see when a plugin blocks | Tool calls on Streamable HTTP: a result with `isError: true` and the text `<hook> blocked by plugin <name>: <code> - <reason> (<description>)`. Prompts and resources: on the 2025 handshake a JSON-RPC error (code 0) with that text; on the 2026 protocol `-32603 Internal server error`. Legacy SSE: an empty result. `/rpc`: the violation's HTTP status and JSON-RPC code, message `Plugin Violation: <description>`. With 503, ContextForge's SSE relay ran the tool's pre hook three times for one call; with 500, once. |
| C3 | A plugin that raises or times out | The exception's text reaches 2025-handshake clients and `/rpc` (HTTP 200); ContextForge logs a traceback. Hence the plugin never raises: every failure is a violation it builds. |
| C4 | Load failures and the config file | A plugin that can't be imported, with `PLUGINS_FAIL_ON_PLUGIN_ERROR=true`: the gateway does not start. `PLUGINS_CONFIG_FILE` naming a missing file: the gateway starts with no plugins and calls pass unchecked (the install check fails this). At `LOG_LEVEL=ERROR` (the default) a plugin's INFO and WARNING lines are not written. |
| C5 | Run-time switches | A team plugin binding or the admin API set to `permissive`: the plugin sees mode `transform`; blocks are not enforced, rewrites are applied. `disabled`, or all plugins off: the plugin is not called. A binding's `config` is merged into what the plugin sees. |
| C6 | A plugin's rewrites reach their destination | Yes, on all five paths: rewritten arguments at the MCP server and the REST API; rewritten results (text and `structuredContent`, next to an image item whose bytes are unchanged), prompts and resource text at the client. |
| C7 | Prisma AIRS on the scans the plugin sends | A tool result sent as raw JSON with the test card: blocked for sensitive data, with a masked copy that parses as JSON with the same shape and length. A tool definition (a one-tool `tools/list`) with the card in its description: blocked; a plain one: allowed. `tr_id` accepted. Wording matters: the bare card number also trips the profile's agent and injection detectors (blocked, never masked); a sentence around it is sensitive data only, with a masked copy. |
| C8 | State from before a call reaches the same call after it, under concurrency | Yes: six overlapping calls each saw their own. |
| C9 | ContextForge's 1 MB limit | Arguments over 1,000,000 characters are refused before any plugin runs; an upstream reply over 1 MB is refused by the gateway's SSE client; the after-call hook then sees the gateway's own error result (which the plugin scans like any result). |
| C10 | The tool's definition and server reach the plugin | Tool hooks get the gateway's tool record (name, description, schemas, annotations, version) and, for MCP tools, the gateway record (name); REST tools have no gateway record (the plugin names the server by the tool URL's host). |
| C11 | Prisma AIRS's limits on the scan request's own fields (16 December 2026, scans without ContextForge) | `tr_id`, `app_user` and `agent_version` over 100 UTF-8 bytes: HTTP 400 ("transactionID exceeds maximum length", "app user name too long", "agent version too long"). An `agent_id` of 101 bytes was accepted. |
| C12 | Pictures as `data:` URLs in a text (17 December 2026, scans without ContextForge) | Of 2,354 ordinary pictures, each scanned as its head, a placeholder and the stretches of its base64 that spell words, 34 were blocked (1.4%). An ordinary tool result that is nothing but a file's `data:` URL can trip the agent detector: 1 of 48 was blocked, and a picture that an echo tool returned was blocked each time. |

## Live checks

Each row passed only if the client got what the README's What clients see table says, and the card did not reach it
unless it was meant to pass. The rows ran on all five client paths, except N1-N3 (on two) and F1-F2 (on `/rpc`). The clients
reached the gateway through a port-forwarding tunnel; when it lost an answer, the call was repeated.

| Rows | Setup | What was checked | 1.1.1 | 1.1.3 |
|---|---|---|---|---|
| L1-L13 | The shipped config | Allowed: an MCP tool, a REST tool, a prompt, a resource, a tool returning an image with a caption. Blocked: the card in an MCP or a REST tool's arguments (before the call), in a tool's result (after it), in a tool's definition (before it), in a prompt's argument value and in an argument's name, in a rendered prompt, and in a resource | 65/65 | 65/65 |
| E1-E10 | The shipped config | Allowed: a Word file beside a text, a photo in a prompt, a binary resource, a resource template's address. Blocked, the card in: a UTF-8 file labelled UTF-16 (in a tool result, as a resource), an SVG image in a prompt, the `_meta` of a prompt message and of a binary resource, a resource template's address (percent-encoded, before the fetch) | 50/50 | 50/50 |
| E11-E18 | The shipped config | Blocked: the card as `\uXXXX` escapes in a JSON text (a tool's arguments and result, a prompt's argument and message, JSON inside JSON in a resource), in a UTF-16 file without a byte order mark, and in a resource's media type. Allowed, and delivered unchanged: a JSON text with harmless escapes | 40/40 | 40/40 |
| E19-E22 | The shipped config | Blocked: the card right after a line break, in a tool's arguments, in a result's JSON text (as `\n`) and in a tool's description. Allowed: an argument of two harmless lines | 20/20 | 20/20 |
| E23-E26 | The shipped config | Blocked, the card in: a `data:` URL that is a link's address, an image's base64 with a stray character in it, plain text behind UTF-16's byte order mark. Allowed: a JSON text of about 70,000 characters with line breaks all over | 20/20 | 20/20 |
| E27-E34 | The shipped config | Blocked, the card in: a `data:` URL that stands as an image's data or as a blob, the letters of a picture's base64, a text with `grep`'s colour codes; and right after an escape character written as `\u001b`, in a tool's arguments and in a prompt's message. Allowed, and delivered unchanged: a picture of 120 kB as a `data:` URL, in a tool's result and in its arguments | 40/40 | 40/40 |
| K1-K5 | `applyDlpMasking: true` | A sentence carrying the card, in an MCP tool's arguments and result, a REST tool's arguments, a prompt's argument and a resource: each reached its destination masked | 25/25 | 25/25 |
| K6-K12 | `applyDlpMasking: true` | Masked, with everything around it as it was: the card after a line break in an argument; in plain text in a JSON text, or beside one, that has escapes elsewhere; after a colour code; beside a picture of 160,000 characters. Blocked, not masked: the card as `\uXXXX` escapes, or after an escaped line break, in a JSON text | 35/35 | 35/35 |
| N1-N3 | `enforcementMode: monitor` | The card in a tool's result and definition, and in a resource: passed unchanged | 6/6 | 6/6 |
| S1 | `maxScanChars: 50` | Larger arguments refused with the size message, no scan | 5/5 | 5/5 |
| U1 | A regional host that does not exist | Refused as Prisma AIRS unavailable (500, -32003) | 5/5 | 5/5 |
| M1-M2 | A made-up key | Refused as configuration: Prisma AIRS rejected the key (500, -32003) | 10/10 | 10/10 |
| P1-P2 | A profile Prisma AIRS can't find, with `onScanError: allow` | Prisma AIRS answers 400 "AI Profile not found"; still refused as configuration, naming `currentProfile` | 10/10 | 10/10 |
| P3 | A misspelled setting (`toolprofile`), with `failOpen: true` and `onScanError: allow` | Refused as configuration, naming it | 5/5 | 5/5 |
| F1 | `failOpen: true`, `onScanError: allow`, a caller whose user ID is 148 bytes long | Scanned all the same: the card blocked, a clean call allowed | 2/2 | 2/2 |
| F2 | The same, the plugin's 100-byte limit raised in a test copy, so that Prisma AIRS answers HTTP 400 | Refused, with the card and without it, in spite of both settings | 2/2 | 2/2 |
| F3 | A client that sends its own `X-Correlation-ID` and `requestId` | The `tr_id` is the ID ContextForge makes, for tools, prompts and resources | 15/15 | 15/15 |
| Logs | The setups of rows L, E, K, N, S, U, M and P | The plugin's log lines held no card number, test marker, key, bearer token, profile name or user | 0 found in 644 lines | 0 found in 646 lines |

## Paths that ContextForge hands to no plugin

From the README's What it does not cover, those that the checks tried, with the card in each.

| Path | 1.1.1 | 1.1.3 |
|---|---|---|
| A progress message during a tool call | Reached the client | Reached the client |
| The server's request for the client's input on `tools/call`, and the client's answer | Both relayed | Both relayed |
| The same on `prompts/get` | Refused by ContextForge (`-32603`) | Both relayed |
| The server's `instructions` | Reached the client | Reached the client |
| `completion/complete`: the typed value and the suggestion | Both relayed | Both relayed |
| A tool's title in the tool list | Reached the client | Reached the client |
| A prompt ContextForge can't parse | Its error message quotes part of it | Its error message quotes part of it |
| A `tools/call` through `/v1/mcp-servers/test` and `/admin/gateways/test`, opened for the check | Reached the server, and the answer the client; no plugin line | Reached the server, and the answer the client; no plugin line |
| The same, closed as in `config/gateway.env.example` | Refused by ContextForge | Refused by ContextForge |

## ContextForge 1.1.3 next to 1.1.1

The source of both was compared on 16 December 2026, for what this plugin relies on. The same in both: the plugin
framework (cpex 0.1.4, the newest on PyPI that day); the calls to the tool, prompt and resource hooks, with their payloads
and context; team plugin bindings and the admin switches; how a refusal becomes an answer, and the statuses the relays
retry; the settings in `config/gateway.env.example` and their defaults. One difference matters here: since 1.1.2,
ContextForge relays an MCP server's requests for the client's input on `prompts/get` and `resources/read` too (in 1.1.1,
on `tools/call` only).

## Offline tests

`python -m unittest discover -s tests -t .` against the real cpex 0.1.4, 310 tests: settings, the scan request and its
limits, the scan call and verdict (including its 5-second deadline and requests that can't be sent), content and exact
write-back (including encoded data and escapes read the way clients read them), the decision rules, the plugin's hooks
end to end with a stand-in Prisma AIRS (httpx's MockTransport), the install check, and four tests through cpex's own
plugin manager (loaded from a config file, run after a lower-priority plugin before and after the call, a block raised as
a violation, a mask handed back). Each rule that keeps the key at Prisma AIRS or keeps a call from passing unchecked has
a test that fails when that rule is removed.

| Where | Tests | Date |
|---|---|---|
| Inside IBM's 1.1.1 image | 310 of 310 | 17 December 2026 |
| Inside IBM's 1.1.3 image | 310 of 310 | 17 December 2026 |
| macOS, Python 3.14 | 310 of 310 | 17 December 2026 |

Also measured offline: no reader takes more than 1000 ms for 1 MB of hostile input, and the time grows in proportion to the
size; 600 resource reads, started 2 ms apart while each scan takes one second, are all scanned and allowed.
