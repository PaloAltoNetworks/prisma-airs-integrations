# Prisma AIRS for the IBM DataPower Nano Gateway

Prisma AIRS (AI Runtime Security) checks the prompts sent to AI models, and their replies, on the DataPower Nano Gateway
of IBM API Connect v12: each protected API lists IBM API Studio policies around its call to the model, with two
LuaScript steps that ask Prisma AIRS. It fails closed by default, with the rules of the IBM DataPower integration
([../datapower](../datapower/)) ported to Lua; for API Connect's DataPower API Gateway, see
[../api-connect](../api-connect/).

**Tested offline only, not yet on a live Nano Gateway** ([VERIFICATION.md](VERIFICATION.md)). On 17 December 2026 IBM's
API Manager (an API Connect SaaS trial) accepted the built example project up to the point where a catalog needs a Nano
Gateway, which that trial didn't have, so nothing has run on Nano. What depends on Nano itself is marked with its
pending live check, (N1) to (N10). [ACCEPTANCE.md](ACCEPTANCE.md) is a checklist for your own Nano.

## IMPORTANT

The contents of this repository are community examples and reference implementations, supported as best effort by Palo Alto Networks. They are intended as starting points to illustrate integration patterns — review, adapt, and validate them for your own environment before any production use.

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | Yes | Before the model is called: user turns and tool results, plus system and assistant turns if `scanMessageRoles` lists them. A flagged prompt is refused before the model call (tested offline; N4). |
| Response | Yes | The model's reply, with the prompt as context, before it reaches the client. A flagged reply is replaced by a refusal (tested offline; N4). |
| Streaming | No | The prompt is scanned, but an event-stream reply is refused unread, after the model has run. With `onScanError: allow`, it passes unscanned (tested offline; N8). |
| Pre-tool call | Yes | Tool calls in the model's reply are scanned with it, before the client gets them to run (tested offline). |
| Post-tool call | Yes | Tool results the client sends back are scanned with the next prompt (tested offline). |

## How it works

```text
client ──► an API's policy sequence on the Nano Gateway
             1 prisma-airs-key            Set   the key, into a context variable
             2 prisma-airs-request-guard  Try   prisma-airs-request (Lua) ── scan ──► Prisma AIRS
                                                passes the request, masks it, or writes a refusal
             3 prisma-airs-stop           If    refused: Return the refusal to the client
             4 the API's own Invoke             the call to the model, unchanged ──► model
             5 prisma-airs-reply-guard    Try   prisma-airs-reply (Lua) ─── scan ──► Prisma AIRS
                                                passes the reply, masks it, or replaces it with a refusal
client ◄── the model's reply, a masked copy, or the refusal
```

- **The scan.** Nano's LuaScript has no HTTP client (as IBM documents it), so each Lua step runs the Invoke
  `prisma-airs-scan` through `context:run_action`, on messages of its own, with the key from `prismaAirsApiKey`
  (N1, N6).
- **A refusal** is written into the response and marked (`x-airs-blocked`); the stop step returns it before the model
  (N4), since a Lua step can't run Return, Throw, If or Try (as IBM documents it). The reply step refuses again any
  refused call that reached the model anyway (N4).
- **The request step drops `Accept-Encoding`,** so the model's reply comes back readable, and an offer of HTTP/2 over
  plain HTTP (`Upgrade: h2c`), which Java's own HTTP client makes (N1).
- **The guards** throw HTTP 503 when a Lua step itself fails, or in monitor mode let the call go on (N5).

## Outcomes

| Outcome | When | What happens |
|---|---|---|
| Allow | Prisma AIRS allows it | Passed on, its body unchanged. |
| Mask | Prisma AIRS allows it with a masked copy, or blocks it for sensitive data only with `applyDlpMasking` on | The masked text replaces the original, nothing else changed (N7); a copy it can't write back exactly is a block. |
| Block | Prisma AIRS blocks it | Refused, naming what was found, with the scan ID. One exception, on the reply: a block whose findings are all about the prompt, which is sent as context, lets the reply through when that prompt was allowed or masked before. The log line then says `only the prompt context was flagged`. |
| Refused | The step can't read the body, or Prisma AIRS refuses the content (HTTP 400 or 413) | Refused, unless `onScanError` is `allow` (but see [What it reads](#what-it-reads)). |
| Failure | No usable answer from Prisma AIRS: unreachable, another HTTP error, or none within 5 seconds | Refused, unless `failOpen` is `true`. |
| Failure | Prisma AIRS refuses a field of the scan request itself: an id, a name, the metadata (an HTTP 400 that names it) | Refused whatever `failOpen` and `onScanError` say (but see N3 below). |
| Config | A missing or rejected key (HTTP 401 or 403), or an unknown profile (an HTTP 400 about the profile) | Refused whatever `failOpen` and `onScanError` say (but see N3 below), naming `prismaAirsApiKey` or `currentProfile`, or saying Prisma AIRS rejected the key. |

This holds when Nano hands the step Prisma AIRS's HTTP status (N3). If the scan Invoke raises an error instead, a
rejected key, an unknown profile, a refused field or refused content counts as a failure, which `failOpen: true` passes;
if the error ends the step, the guard's 503 refuses the call. The defaults refuse in every case.

## What a client sees

A refusal comes in the client's format, so its SDK reads it as a normal reply: a `chat.completion` (HTTP 200, or
`blockStatus`), or a stream if the request asked for one (as far as the step can tell) or the reply came as one.
Another API's body gets HTTP 403 and an OpenAI-style JSON error. Refusals carry `x-airs-blocked: true` and
`x-airs-kind`, plus `x-airs-category` and `x-airs-scan-id` when known. What reaches the client is to be confirmed
(N4, N5).

## What it reads

OpenAI-compatible chat completions only.

- **Scanned:** user turns and tool results, the system (or developer) and assistant turns `scanMessageRoles` lists, and
  the model's reply, with the prompt as context. The request's `documents`, `chat_template` and `chat_template_kwargs`,
  which servers such as vLLM put into the prompt, are scanned as the user's text.
- **Scanned too, what the steps have no name for:** every other member of a scanned message or of the reply, as JSON
  that is never rewritten (a mask that touches it blocks). Left out are only:
  - one word or number where the API puts its own: ids, roles, kinds (`type`, `object`), `index`, `created`,
    `expires_at`, `model`, `usage`, `service_tier`, `system_fingerprint`, `cache_control`, and finish and stop reasons.
    A sentence or a card number there, or a role that is none of the API's, is scanned;
  - log probabilities and content filter results, a provider's own notes (`provider`, `routing`, `x_groq`), and the
    request's settings sent back (`tools`, `tool_choice`, `response_format`, `metadata`);
  - any other member that holds only numbers and flags under names of one plain word. A card number (13 to 19 digits
    that pass the card checksum; 13 digits that start with 1 are a time), or a name with nine digits or more, is
    scanned. A long encrypted value, such as a thought signature, goes as a note of its length.
- **JSON's escapes are read before the scan,** so a word or a number never runs into the letter of the escape before it,
  and `\uXXXX` and `\/` go as the characters they stand for: the scan gets a text as the model reads it. In a text that
  isn't JSON as a whole, the parts around such escapes follow it, read. So do, for any text, the parts around a
  terminal's codes (its colours, say), without those codes.
- **Images, audio and files are read as JSON.** Base64 in them that holds a text is decoded, also when it is written
  loosely (a `data:` URL with spaces, stray characters or `%XX` in it), and so is text in UTF-16 or UTF-32 with its
  mark, or in Latin letters. Other bytes are left out: in an `input_audio` part or a reply's `audio` all of them,
  elsewhere those that start with a known file signature; the rest, and most under 256 characters, stays in the scan.
  Where a file's base64 stands in a text (in `documents`, say), a model is shown its letters, so the words they spell
  are scanned inside their stretch of the base64. Nothing given by URL is fetched.
- **Not scanned, though the model reads it:** the request's other top-level members, such as tool and function
  definitions (`tools`, `functions`), `response_format` and `prediction`.
- **Refused unless `onScanError` is `allow`:** a body that reads as nothing, unless `Content-Length` is 0 (a Lua step
  can't see the method, as IBM documents it, so a GET, or an OPTIONS call that reaches the steps, is refused too); a
  body that is not JSON, not UTF-8, compressed, over 10,485,760 bytes, nested too deeply, or with over 100,000 JSON
  values (a reply with log probabilities for thousands of tokens can have them) or over 1,000 very large or very small
  numbers; a member name given twice, letter case ignored; a member the step reads, such as `content`, present only in
  another letter case (`Content`), which a backend that ignores case would read (tool schemas, `response_format` and
  `metadata` aside); more text than `maxScanChars` (see `truncationFailClosed`); a request with nothing to scan; an
  upgrade to another protocol, such as a WebSocket; an event-stream reply.
- **Refused whatever `onScanError` and `failOpen` say**, though monitor mode passes them, logged:
  - another API's body (no `messages`, or a top-level `system` or `anthropic_version`);
  - a document given by reference (a file id or URL, Mistral's `document_url` and `file` parts and Gemini's cached
    content included), which the model reads and the scan never gets, unless `allowDocumentReferences` is `true`;
  - a content part with no `type`, even with that setting: OpenAI's API requires one, and a backend may read such a part
    as a document. Monitor mode still scans a request that holds one, or a document given by reference.
- **Passed unscanned:** a request sent with `Content-Length: 0`; a reply that says it has no body (that header, or HTTP
  202 or 204); and a reply outside 2xx that isn't JSON, or holds only the provider's own words about the error (its
  message, type, code and details). Anything else in such a reply, such as Groq's `failed_generation`, is scanned, and
  on an allow the reply goes on with its own status.
- **Not seen:** content the provider stores and the model reads from there (Azure OpenAI data sources, for example)
  never passes through the gateway; the request around it and the reply are scanned.

**With `onScanError: allow`, a body the step can't read passes unscanned** (duplicate names, a name in the wrong case,
bytes that are not UTF-8 and the like); a reference or another API's body can get through that way too. Keep `block`
where refusals must hold.

A body Nano hands over already parsed has no raw text: exact duplicate names can't be seen, and a masked copy becomes a
block (N7). Nano's own size limits may act first (N9).

## Technical Requirements

1. **`app_name`** is `DataPowerNano-<appName>`: `DataPowerNano-Gateway` by default.
2. **`tr_id`** is not sent. The scan's `transaction_id` is the client's `X-Correlation-ID` or `X-Request-ID` header, so
   a prompt and its reply share it; with neither, none is sent.
3. **Other names from the client:** `app_user` is its `X-User-ID` header, else `datapower-nano`, and `session_id` its
   `X-Session-ID`. A user or agent id over 100 UTF-8 bytes, or with a control character in it, is left out, and the
   model's name is cut to 100 bytes.
4. **Fails closed by default.** See [Settings](#settings) for `failOpen` and `onScanError`. A missing or rejected key,
   or an unknown profile, is refused whatever they say (but see N3 under [Outcomes](#outcomes)).
5. **The API key** sits in the Set policy `prisma-airs-key`, in plain text ([below](#what-it-does-not-cover)). The steps
   send it only in the scan's `x-pan-token` header, over HTTPS, and never log it.
6. **Regional hosts**, as [pan.dev](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/) listed them
   on 16 December 2026. The US one is the default; set another with `prismaAirsEndpoint`:

| Region | `prismaAirsEndpoint` |
|---|---|
| US (default) | `service.api.aisecurity.paloaltonetworks.com` |
| Germany (EU) | `service-de.api.aisecurity.paloaltonetworks.com` |
| Netherlands (EU) | `service-nl.api.aisecurity.paloaltonetworks.com` |
| United Kingdom | `service-gb.api.aisecurity.paloaltonetworks.com` |
| India | `service-in.api.aisecurity.paloaltonetworks.com` |
| Japan | `service-jp.api.aisecurity.paloaltonetworks.com` |
| Singapore | `service-sg.api.aisecurity.paloaltonetworks.com` |
| Australia (Melbourne) | `service-au.api.aisecurity.paloaltonetworks.com` |
| US, FedRAMP Moderate | `service-frmod.api.aisecurity.paloaltonetworks.com` |

## What it does not cover

The limits of these steps, and of Nano (API Connect v12.1.1) as IBM documents it:

- **Every API must list the steps.** Nano has no global policies, and IBM lists user-defined policies for Nano as
  unsupported in API Studio. The project check finds an API without them, but can't stop its deployment.
- **The key sits in a Set policy in plain text,** readable by anyone who can read the API project. IBM documents Nano
  secrets only for specific fields; whether one can feed this policy is to be confirmed (N6).
- **Streaming.** A streaming request is scanned and forwarded, so the model runs before its event-stream reply is
  refused. What a Lua step sees of a stream is to be confirmed (N8); until then, don't stream.
- **MCP and Nano's own AI policies as the model step:** the project check fails an API whose model step is an
  MCPInvoke, and flags an AI policy there as untested.
- **Admins can edit or remove the steps.** The project check finds steps missing, out of order, edited or rewired, and
  warns about what it can't judge, but doesn't read the settings built into the Lua steps.

## Build, wire and check

You need a Nano Gateway, IBM API Studio, Python 3, a Prisma AIRS API key and AI security profile, and outbound HTTPS
from the gateway to your region's Prisma AIRS host (N2).

1. **Settings.** Copy `settings.example.json` to `settings.json` and set `currentProfile` (and `prismaAirsEndpoint`, for
   your region). It never holds the key.
2. **Build** into your API Studio project folder (settings are built in: to change one, rebuild and redeploy):

   ```bash
   python3 tools/build.py --settings settings.json --namespace <project namespace> --out <project folder>
   ```

   `--tls-client-profile <name:version>` names the TLS client profile IBM's validator requires (whether the default,
   `tls-client-profile-default:1.0.0`, works is to be confirmed (N2)); `--example` adds an example API, `chat-api`,
   calling `--model-url`, with a product and a plan, which publishing it needs (`chat-product`, `chat-plan`).
3. **Wire** every API that calls a model, in this order: `prisma-airs-key`, `prisma-airs-request-guard` and, right after
   it, `prisma-airs-stop`; the API's own Invoke to the model, from the message `request` to the message `response` (its
   defaults); then `prisma-airs-reply-guard`, last. Nothing that calls out of the gateway may run before
   `prisma-airs-stop`, no Return between it and the reply guard, and the error and finally lists may hold only Throw and
   Set steps.
4. **Set the key** in the copy of the project that you publish: in the project folder's `prisma-airs-key.yaml`, or in
   API Studio when you publish from there, replace `REPLACE_WITH_PRISMA_AIRS_KEY` with your Prisma AIRS API key. The
   steps send it only in the scan's `x-pan-token` header. Each build writes the placeholder back.
5. **Check** before each deploy: `python3 tools/check_project.py <project folder>` prints `protected`,
   `protected (WARN ...)` for what it can't judge, or `FAIL ...` per API, and exits 0 only when every API is protected.
   `CANNOT READ` (exit code 2) means a resource outside the block-style YAML that API Studio writes; an API's OpenAPI
   file may use any YAML.
6. **Publish** to a catalog with a Nano Gateway: zip the project folder with `apic build`, then publish the zip. Rows I2
   to I6 of [ACCEPTANCE.md](ACCEPTANCE.md) give every command, starting from an empty folder. The project needs at least
   one Product and one Plan: without them, IBM says, the publish succeeds but nothing appears in the catalog.

## Settings

In `settings.json`. Unset or blank takes the default; a value that can't be read, or a name that is no setting, stops
the build, naming it.

| Setting | Default | What it does |
|---|---|---|
| `currentProfile` | (required) | Your Prisma AIRS AI security profile, by name or ID. |
| `prismaAirsEndpoint` | `service.api.aisecurity.paloaltonetworks.com` | Your region's Prisma AIRS API host ([the list](#technical-requirements)); a name that isn't such a host's stops the build. |
| `enforcementMode` | `enforce` | `monitor`: log every decision and enforce none. |
| `failOpen` | `false` | `true`: pass a call Prisma AIRS can't answer. |
| `onScanError` | `block` | `allow`: pass what can't be inspected, unscanned (see [What it reads](#what-it-reads)). |
| `allowDocumentReferences` | `false` | `true`: pass a document given by reference; only the reference is scanned. |
| `scanMessageRoles` | `user` | Add `system` (or `developer`) and `assistant`, comma-separated, to scan those turns too. |
| `maxScanChars` | `100000` | Characters per scan, up to 2,097,152, counted as they were sent. A prompt or reply also stays within 2,097,152 UTF-8 bytes, Prisma AIRS's own limit. |
| `truncationFailClosed` | `true` | `false`: scan a prompt's newest `maxScanChars` characters, or a reply's first, and pass the rest. |
| `applyDlpMasking` | `false` | `true`: mask a block whose only findings are sensitive data. |
| `blockStatus` | `native` | The HTTP status of a refusal that isn't a stream or another API's body (403); `native` is 200. |
| `appName` | `Gateway` | Sent to Prisma AIRS as `DataPowerNano-<appName>`. |
| `agentId`, `agentVersion` | blank | The scan's agent ID and version; a blank `agentId` takes the `X-Agent-ID` header. |

## Logs

One JSON line per step and call (`console.info`, starting `{"v":"panw-airs-nano1"`) with the outcome, the detections
and the scan ID; never the text, the key, the profile, the session id or any header value but the transaction id.
Where Nano writes them is to be confirmed (N10).

## Files

`prisma_airs/` holds the Lua steps (`core.lua`, the rules; `steps.lua`, the glue to Nano's LuaScript API), `tools/` the
build and the project check. `examples/` is a folder of API Studio projects with one in it: what
`tools/build.py --example` writes (the steps, the API `chat-api` with its sequence and model call, its product and its
plan), and next to it the index file `.apistudio-projects`, which `apic build` needs.
