# Prisma AIRS for IBM DataPower Gateway

This integration scans AI traffic with Prisma AIRS (AI Runtime Security) inside IBM DataPower Gateway and enforces the
verdict inline. Two GatewayScript actions run in a Multi-Protocol Gateway:

- **The request** is scanned before DataPower forwards it to the model or the MCP server.
- **The reply** is scanned before it reaches the client, with the prompt as context.

It reads these APIs, streamed and not, tool calls included:

- **Amazon Bedrock:** Converse and ConverseStream; InvokeModel and InvokeModelWithResponseStream with an Anthropic
  Messages body; the Anthropic Messages API (`/anthropic/v1/messages`); Bedrock's OpenAI-compatible Chat Completions and
  Responses (`/openai/v1/...`);
- OpenAI Chat Completions and the Responses API, Anthropic Messages, and Gemini, at any backend that serves them;
- MCP over JSON-RPC (streamable HTTP).

It fails closed by default: content Prisma AIRS can't scan, or that the scripts can't inspect, is refused, not passed.
What still passes unscanned is listed under [What it doesn't read](#what-it-doesnt-read-refuses-or-passes).

## IMPORTANT

The contents of this repository are community examples and reference implementations, supported as best effort by Palo Alto Networks. They are intended as starting points to illustrate integration patterns — review, adapt, and validate them for your own environment before any production use.

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | Yes | Before DataPower forwards the request: user turns and tool results, plus system and assistant turns if `scanMessageRoles` lists them. A flagged prompt never reaches the model. |
| Response | Yes | The model's reply, with the prompt as context, before it reaches the client. A flagged reply is replaced by a refusal. |
| Streaming | Partial | Streamed replies are scanned whole: DataPower holds the stream until the model has finished, then passes it on byte for byte or sends a refusal stream. |
| Pre-tool call | Yes | On MCP, a tool call's arguments are scanned before they reach the MCP server. On LLM traffic, tool calls in the model's reply are scanned with it. |
| Post-tool call | Yes | On MCP, tool results and tool lists are scanned before they reach the client. On LLM traffic, tool results are scanned with the next prompt. |

## How it works

```text
client --TLS--> DataPower MPGW "airs-llm"                                     backend (Bedrock, or another LLM API)
                  request rule:  airs-request.js --scan--> Prisma AIRS
                                 forward, mask, or refuse in the client's format ------------------------------->
                  response rule: airs-response.js --scan--> Prisma AIRS   <---------------------------------------
                                 pass, mask, or refuse in the client's format
                  error rule:    airs-error.js (any failure: a refusal in the client's format, never a SOAP fault)
<---------------- the reply, or the refusal
```

- **The scripts:** `airs-request.js` and `airs-response.js` are the request and response rules' GatewayScript actions;
  `airs-error.js` is the error rule's. They load `airs-core.js` (the logic) and `airs-streams.js` (AWS event streams and
  Server-Sent Events) from `local:///airs/`.
- **One state object** goes from the request leg to the reply leg in a named context: what was scanned, the format and
  the ids. The reply leg never writes it.
- **The scan call** is `urlopen` to the Prisma AIRS sync scan API, through an SSL client profile that checks the
  server's certificate chain and its host name.
- **The key** never reaches the scripts: the gateway's user agent adds `x-pan-token` to calls to the Prisma AIRS host,
  and to no other URL. Anyone who can read the domain's configuration can read it (see [Security](#security)).
- **A second gateway, `airs-mcp`,** fronts an MCP server with the same scripts.

## Streaming

DataPower can't inspect a streamed reply without holding all of it: any script on the response rule makes DataPower
buffer the reply. So a streaming client gets its stream all at once, after the model has finished and both scans ran:

- **An allowed stream** is passed on byte for byte, as the model sent it: Server-Sent Events, or the AWS event stream
  with its checksums.
- **A blocked stream** is replaced by a refusal in the same stream format, with valid checksums for an event stream.
- **A masked stream** becomes a refusal: a stream is never rewritten.

Time-to-first-token therefore becomes the whole generation time. Clients with a read timeout shorter than generation plus
two scans give up and may retry: boto3's default read timeout is 60 seconds, with retries.

## What it reads

| Path | Format | Read on the request | Read on the reply |
|---|---|---|---|
| `/model/{id}/converse`, `/converse-stream` | Bedrock Converse | user turns, tool results, guard content, text documents, prompt variables; system text when `scanMessageRoles` says so | text, tool use, reasoning, citations, a guardrail's trace |
| `/model/{id}/invoke`, `/invoke-with-response-stream` | an Anthropic Messages body | as Anthropic Messages | as Anthropic Messages |
| `/model/{id}/count-tokens` | | passes, logged | |
| `/anthropic/v1/messages` | Anthropic Messages | user turns, tool results | text, tool use |
| `/openai/v1/chat/completions`, `/v1/chat/completions` | OpenAI Chat Completions | user turns, tool results | text, tool calls |
| `/openai/v1/responses`, `/v1/responses` | OpenAI Responses | input items, tool outputs | output items |
| `:generateContent`, `:streamGenerateContent` | Gemini | user parts, function responses | candidate parts |
| a body that is an MCP JSON-RPC message | MCP | per method, below | every message: tool results and tool lists as tool events, the rest as text |
| any other path, with a body | | refused (`onScanError`) | |
| any path, with no body (GET and HEAD; DELETE on the MCP gateway, whose handler takes it) | | passes, logged | read as its path's API; at a path the scripts don't read, passes, logged |

**What a reader has no name for is scanned too.** An LLM reply may carry more than its text: a Bedrock guardrail's trace
(the model's text as it was before the guardrail masked it), reasoning details, the error that ends a stream, a field the
API adds later. Everything in a reply, streamed or not, and every member of the request's messages is scanned, as JSON that
is never rewritten (a mask that touches it blocks), but for:

- counters: numbers and flags, unless a number or a member's name can be a payment card's;
- one word where the API puts a word of its own: an id, a kind, a role, a signature, a finish reason. A sentence there is
  text, and so is a role the APIs don't have;
- encrypted values (a note of their length goes in their place), log probabilities and content filter results;
- the request's own settings sent back in a reply, and a backend's routing notes (`provider`, `routing`, `x_groq`).

**The scan reads what the model or the client reads.** Base64 text is decoded, also when it is written loosely (a data URL
with a space in its head, a stray character), and UTF-16 too (with its mark, or in Latin letters). A whole number above
2^53, which JavaScript would round, is scanned with the digits that were sent. And JSON's escapes are read, which tool
arguments and tool answers are full of: JSON goes to the scan with a space after an escaped line break or tab, so that its
letter doesn't run into the next word or number, and with `\/` and `\uXXXX` as the characters they stand for. In a text that
isn't JSON as a whole, or that a mask may be written back into (a chat tool message, say), the places around its escapes
are scanned once more with them read, and so are the places around a terminal's codes (its colours, say), without them. A
text full of line breaks goes about twice, and counts so in your Prisma AIRS usage.

**The path decides.** On a path that names an LLM API, a body with JSON-RPC members beside its own is still read as that
API's. `apiFormat=mcp` reads every JSON-RPC message as MCP.

Model ids in Bedrock paths may be URL-encoded, ARNs included (`%3A`, `%2F`); the id is decoded once and checked, and a
double-encoded or ambiguous path is refused.

**MCP, per method:**

| Method | Request | Reply |
|---|---|---|
| `tools/call` | a tool event: the arguments (`_meta` is not scanned) | a tool event: the arguments and the result, error results included |
| `tools/list` | params not scanned | a tool event whose output is the tool list: a poisoned tool description is caught here |
| `initialize`, `resources/list`, `resources/templates/list`, `prompts/list`, `roots/list` | params not scanned | the answer, as text |
| `ping`, `logging/setLevel`, `notifications/*` | params not scanned | the answer, as text |
| every other method (`resources/read`, `prompts/get`, `completion/complete`, ...) | the params but `_meta`, as text | the answer, as text |

## What it doesn't read, refuses or passes

- **Not read:**
  - The text inside images, audio, video and documents whose bytes aren't text (a PDF's, an Office file's): Prisma
    AIRS scans text, so only the block's name, format and media type are scanned, and the leg's log note says how many
    payloads were left out. Bedrock reads a PDF's text for the model, so that text reaches it unscanned. In declared
    slots (Converse's `bytes`, an Anthropic base64 source, Gemini's `inlineData`, an `input_audio` part, an image the
    Responses API generated, an MCP image, audio or blob) bytes that aren't text are always left out, and so is an MCP
    icon given as a data URI. Elsewhere (a data URI, or long base64 under `data`, `file_data`, `b64_json` and similar
    keys, as in OpenAI's image and file parts) they are left out only when they start with a known file signature (PNG,
    JPEG, GIF, BMP, a PDF, a ZIP such as an Office file, RIFF, an MP3 with an ID3 tag, MP4, gzip). Where such a file
    stands in a text (a tool's JSON answer, say), a model is shown its letters, so the words they spell are scanned in
    their stretch of the base64: 26 letters in a row or more, 17 capitals or 13 digits, and longer rows in a large file.
    Chance makes such rows too, and a picture can be blocked for one (34 of 2,354 ordinary pictures were).
    Other base64 that holds no text (an MP3 that starts with an audio frame, for one) and a data URI inside a longer
    text are scanned as written and count toward `maxScanChars`, so a long one is refused by default.
  - Images passed by reference, not in the body (an Anthropic image whose source is a URL or a file id, OpenAI image
    URLs and `input_image` file ids, Gemini `fileData` with an `image/` type): only the reference is scanned, and the
    provider fetches the image for the model. The log note counts payloads in the body only. Documents and files
    passed by reference are refused instead (below).
  - What the model reads of an LLM request outside its messages and instructions: tool definitions (Converse `toolConfig`,
    `tools` and `functions` in the other APIs), output schemas (`response_format`, `text.format`, `output_config`,
    `responseSchema`, `outputConfig`), Chat Completions' `prediction`, and other settings. Nothing in the log says so.
    (`documents` and `chat_template`, which vLLM and others put into the prompt of a chat request, are scanned.) A
    poisoned tool description is caught where its MCP `tools/list` reply crosses the MCP gateway. In a Responses request,
    the tools' file ids are looked for (files by reference, below).
  - System, developer and assistant text, unless `scanMessageRoles` names those roles.
  - On MCP, the params of control and catalogue methods, and `_meta` (see the table above).
- **Refused by default** (`onScanError=block`): a body that isn't JSON or isn't the shape its path names, a key named
  twice in one JSON object (in a streamed reply too: in any of its events, and in a tool input its pieces add up to;
  names that are the same once ASCII letters are lower-cased and U+017F, U+212A, U+0130 and U+0131 are read as s, k,
  i and i count as one key),
  a member the scripts read (`role`, `content`, `text`, `messages`, `parts` and the like) present only under such
  another spelling (`Content` with no `content`, which a backend that ignores case reads; names in schemas, tool
  arguments and metadata are free),
  a document or file given by reference (a Converse document, video or audio in Amazon S3, a file id in a file, audio or
  video part, the file ids of a code interpreter or a shell tool, a file or document URL, Gemini `fileData` with a
  `fileUri`, Gemini cached content): the model would read what the scan never sees, and `allowDocumentReferences` opens
  it,
  a request with no text in the roles the request leg reads (only system or developer text, an empty tool result, a
  stored prompt or a Bedrock prompt ARN with no variables): there is nothing for Prisma AIRS to judge. For clients that
  send only system text, name `system` in `scanMessageRoles`,
  a Converse image in Amazon S3 (an image, so not counted as a reference, but one the scripts can't read:
  `allowDocumentReferences` doesn't open it),
  a Gemini field that stands there under both its names (`fileUri` and `file_uri`): which one the model reads isn't known,
  a compressed request body (GatewayScript can't decompress it), a body or a stream over 10,485,760 characters (the
  scripts' own limit, under the size cap below; bytes for an AWS event stream), an unknown endpoint, a Gemini
  reply whose function call arguments arrive in pieces (`partialArgs`, with Vertex AI's `streamFunctionCallArguments`
  on: the readers don't put them back together, so leave that option off), content Prisma AIRS itself refused (HTTP 400
  or 413; a 400 about the profile is a configuration refusal instead, naming `currentProfile`, or `toolProfile` for an
  MCP tool event when that is set, and a 400 about the scan request's own fields, such as an id or a name over its
  limit, is a failure). With `onScanError=allow` each of these passes unscanned, logged, except a document by reference
  and those two kinds of 400, which stay refused (`failOpen` doesn't open them either). A request that
  gives a document by reference and also holds another part the scripts can't read goes as that part does: refused,
  or with `onScanError=allow` passed unscanned. Monitor mode lets all of them through, logged; a request whose only gap
  is a document by reference still has the rest of it scanned, logged with the outcome `gap_unenforced`
  (`monitored_block` when the scan blocks).
- **Passed, logged:** a reply outside 2xx from an LLM backend that holds only the provider's own error: its message, kind and
  code (whatever else it carries is scanned: Groq's `failed_generation`, say, is what the model wrote; and an MCP server's
  error reply is scanned whole, as text when it isn't JSON); count-tokens calls, prompts included (Bedrock's
  `/count-tokens`, Anthropic's `/count_tokens`, Gemini's `:countTokens`, Claude on Vertex's `count-tokens:rawPredict`); a
  request with no body, and its reply when the path names no API the scripts read: a response's input items
  (`GET /v1/responses/{id}/input_items`) or a message batch's results reach the client unscanned.
- **Not seen:** content the provider stores and the model reads from there: OpenAI file search vector stores, stored
  prompts and earlier responses (`previous_response_id`), Anthropic container skills, Azure OpenAI data sources,
  Bedrock prompt ARNs, Gemini file search stores and Vertex AI RAG corpora. It never passes through the gateway, so it
  is not scanned, and nothing tells. The request around it is judged as usual (refused when it holds no text of its own,
  as above), and so is the model's reply.
- **MCP:** a GET that opens the server's event stream is answered with HTTP 405 (a buffered open stream would never end);
  sampling and elicitation requests in the middle of a tool call are not supported.
- **Upgrades:** no WebSocket opens through these gateways. DataPower takes the `Upgrade` header off a request, which goes on
  as an ordinary one; a script that does see an upgrade refuses it, but for an offer of HTTP/2 over plain HTTP
  (`Upgrade: h2c`, which Java's own HTTP client sends).

## Requirements

- IBM DataPower Gateway with the REST management interface enabled, and an application domain for the integration (the
  deploy script can create it). Tested on DataPower Gateway for Developers `IDG.11.0.0.2sr2` only.
- A Prisma AIRS API key and a security profile, from Strata Cloud Manager.
- The root CA certificates: DigiCert Global Root G2 for the Prisma AIRS host, and your backend's root (Amazon Root CA 1
  for Bedrock). The DataPower image tested ships no public CA certificates.
- A TLS key and certificate for the gateway's own listener: boto3 won't send a Bedrock API key to a plain-HTTP
  endpoint.
- For `deploy.sh`: bash, curl and jq.
- **Bedrock clients use Bedrock API keys** (`Authorization: Bearer`, or `x-api-key` on the Anthropic Messages path). A
  SigV4-signed client fails through any gateway that changes the host (`InvalidSignatureException`).

## Install

1. Copy `example.env` to `.env` and fill it in. `deploy.sh` refuses the placeholders. It reads the file as text, one
   `NAME=value` line per setting: nothing in it is run, so a password may hold `&`, `$`, `;` or spaces.
2. Run `./deploy.sh --env-file=.env` (`--dry-run` checks and renders without calling DataPower).

`deploy.sh` uploads the CA roots and the TLS key and certificate to `cert:///`, the scripts and the settings to
`local:///airs/`, applies `config/airs.cfg` with the `ExecConfig` action, writes the key into the user agent's header
policy, makes the log target, flushes the script cache, checks that every object it made is up, and only then saves the
configuration: in the
domain, and in `default` too when DataPower reports the domain's own definition there as not saved (a new domain, or
one an earlier run made and didn't save) or that state can't be read; saving `default` also saves any other unsaved
change in it. A run whose
objects aren't all up saves nothing: a restart brings back the saved objects, which then run the scripts, settings and
certificates that run uploaded.

On a later run, `deploy.sh` first removes the objects an earlier run made, one REST call each, newest first, then makes
them again; the gateways stop meanwhile, usually for seconds. Right after TLS traffic to a backend, DataPower holds the
removed TLS profile until its pooled back-side connections close, so the run can wait up to about three minutes, and
says so. An object that something else still uses (an object `deploy.sh` didn't make) stops the run at once, with
DataPower's line.

**What it makes,** in the domain (`DP_DOMAIN`, default `airs`):

| Object | Name |
|---|---|
| Certificates and keys | `airs-ca-airs`, `airs-ca-backend`, `airs-front-key`, `airs-front-cert` |
| Validation credential, TLS client and server profiles | `airs-valcred` (PKIX), `airs-tls`, `airs-front-tls` |
| XML manager and user agent | `airs-xmlmgr`, `airs-ua` (the key's header policy) |
| Per gateway | `airs-llm` (and `airs-mcp`): a front-side handler, a match, request, response and error actions and rules, a policy, the Multi-Protocol Gateway |
| Log target | `airs-log` (`LOG_TARGET=file`, the default) |

**A new key:** `./deploy.sh --env-file=.env --key-only` writes only the user agent's header value and saves the domain,
with no gateway restart.

**The size cap:** DataPower stops a request or a reply over `MAX_MESSAGE_KB` (default 25,600 KB) before the scripts
see it, and the error rule answers it. Below the cap, the scripts refuse a body or a stream over 10,485,760 characters.

## Settings

The scripts read `local:///airs/airs-config.json` (the domain's defaults, written by `deploy.sh`), then the action's own
parameters, which win: `LLM_SETTINGS` and `MCP_SETTINGS` in the env file become parameter lines on that gateway's
actions. An unset or blank value takes the default. **A value the scripts can't read, or a name that is no setting, refuses
every request** of that gateway, in the client's format, with a message that names the setting, never its value. (In the
file, a name that starts with `_` is a comment.)

| Setting | Default | Values | What it does |
|---|---|---|---|
| `currentProfile` | set by `deploy.sh` (`AIRS_PROFILE`) | a profile name, or its UUID | The security profile for every scan. Required |
| `toolProfile` | `currentProfile` | a profile name, or its UUID | The profile for MCP tool events. One whose input and output together pass `maxScanChars` goes as text, under the same profile; a text that alone passes it follows `truncationFailClosed` |
| `prismaAirsEndpoint` | set by `deploy.sh` (`AIRS_ENDPOINT`) | one of the hosts under [Technical requirements](#technical-requirements) | The Prisma AIRS host for your key's region. Any other host is refused, so the key can't be sent anywhere else |
| `enforcementMode` | `enforce` | `enforce`, `monitor` | **`monitor` lets everything through**: every leg the scripts can read is still scanned and logged as what would have happened; one they can't read passes unscanned, logged. A body DataPower could not hand to the scripts is still refused: there is nothing to pass on |
| `failOpen` | `false` | `true`, `false` | Prisma AIRS gave no verdict (no answer within the 5-second scan timeout, a refused connection or certificate, 429, 5xx, an unclear answer). `false` refuses; **`true` lets the content pass unscanned**, logged. It doesn't open a 400 about the scan request's own fields |
| `onScanError` | `block` | `block`, `allow` | Content the scripts can't inspect (see below), or that Prisma AIRS refused (HTTP 400 or 413). **`allow` lets it pass unscanned**, logged. It doesn't open a document by reference, or a 400 about the profile or the scan request's own fields, but a request that gives a document by reference and also holds another part the scripts can't read passes unscanned |
| `failClosedOnUnknown` | `true` | `true`, `false` | **`false` lets requests to endpoints the scripts don't read pass unscanned**, logged; a known path written with a trailing slash counts as one, except a Bedrock model path (`/model/{id}/...`), which is refused as ambiguous whatever this says. Bedrock itself answers `/anthropic/v1/messages/`, `/openai/v1/chat/completions/` and `/openai/v1/responses/` with `UnknownOperationException`, so those reach no model (measured). `onScanError` wins when both are set |
| `scanMessageRoles` | `user` | a comma-separated list of `user`, `tool`, `system`, `developer`, `assistant` | What the request leg reads besides user turns and tool results, which it always reads |
| `maxScanChars` | `100000` | 1 to 2097152 | The most characters one scan takes of a message, as they were sent (what reading JSON's escapes adds doesn't count). Prisma AIRS also takes at most 2,097,152 UTF-8 bytes in one field; a longer text counts as over the limit, whatever this says |
| `truncationFailClosed` | `true` | `true`, `false` | Over `maxScanChars`, `true` refuses without a scan; **`false` scans part and lets the rest pass unscanned**, logged. Consider `false` for Claude Code, whose requests grow long |
| `applyDlpMasking` | `false` | `true`, `false` | `true` turns a block whose detections are all sensitive data into a mask, when Prisma AIRS returned a masked copy. An allow that carries a masked copy goes on masked whatever this says. A mask that can't be written back exactly where the text came from (one inside a tool call's arguments, say) stays a block. LLM requests and replies that don't stream only: a stream and an MCP message are never rewritten, so there a mask stays a block (and an MCP allow that carries a masked copy is refused as one) |
| `allowDocumentReferences` | `false` | `true`, `false` | A document or file given by reference (a Converse document, video or audio in Amazon S3, a file id, the file ids of a code interpreter or a shell tool, a file or document URL, Gemini `fileData` with a `fileUri`, Gemini cached content). `false` refuses the request, whatever `onScanError` and `failOpen` say, unless it also holds another part the scripts can't read (then that part decides: `onScanError=allow` passes it unscanned); **`true` lets it go on with only the reference scanned**, and only in a turn the request leg reads: a reference in a system, developer or assistant turn is not scanned unless `scanMessageRoles` names that role. Images by reference are not counted: a Converse image in S3 can't be read, so it follows `onScanError` |
| `blockStatus` | `native` | `native`, or an HTTP status from 100 to 599 | `native`: HTTP 200 in the client's format. A status forces that code on refusals to clients that don't stream. LLM formats only: MCP and endpoints the scripts don't read keep their own |
| `mcpBatchLimit` | `8` | 1 to 8 | The most messages an MCP batch may hold |
| `appName` | `Gateway` | 1 to 64 letters, digits, spaces, `.`, `_`, `-` | Sent as `app_name`: `DataPower-<appName>` |
| `agentId` | the client's `X-Agent-ID` header, else `x-claude-code-agent-id` | text, up to 100 UTF-8 bytes; a longer one is left out | Sent as `agent_meta` |
| `agentVersion` | unset | text; cut to 100 UTF-8 bytes | Sent in `agent_meta`, with `agentId` |
| `airsDescriptions` | the built-in texts | a JSON object, detection name to text | The text that names a detection in a block message |
| `apiFormat` | unset | `openai-chat`, `openai-responses`, `anthropic`, `gemini`, `mcp`, `bedrock-converse`, `bedrock-invoke` | The API, when the path doesn't say. `deploy.sh` sets `mcp` on the MCP gateway |
| `type` | each script's own leg | `both`, on the response action only | `both` judges the prompt again with the reply, so a finding about the prompt alone blocks the reply too (see [What clients see](#what-clients-see)). `deploy.sh` doesn't set it: add it to the response action by hand. `user-prompt` and `response-prompt` name the leg the script has anyway |

`deploy.sh`'s own settings (`DP_*`, `AIRS_*`, the ports and backends, the TLS files, `BACK_TIMEOUT`, `FRONT_TIMEOUT`,
`MAX_MESSAGE_KB`, `LOG_TARGET`) are listed in `example.env`, each with a comment.

## What clients see

A refusal is HTTP 200 in the client's own format, so the client's SDK reads it as a normal reply. Every refusal carries:

| Header | Value |
|---|---|
| `x-airs-blocked` | `true` |
| `x-airs-kind` | `block` (Prisma AIRS blocked it), `refused` (content the scripts can't inspect), `failure` (no verdict with `failOpen=false`, or Prisma AIRS refused the scan request's own fields), `config` (a setting the scripts can't read, Prisma AIRS rejected the key, or it can't find the profile) |
| `x-airs-category`, `x-airs-scan-id` | Prisma AIRS's category and scan ID, when there was a verdict |

| Client | Not streaming | Streaming |
|---|---|---|
| Bedrock Converse | a Converse response whose text is the refusal, `stopReason: end_turn` | an AWS event stream: `messageStart`, `contentBlockDelta`, `contentBlockStop`, `messageStop`, `metadata`, with valid checksums |
| Bedrock InvokeModel (Anthropic body) | an Anthropic message whose text is the refusal | an AWS event stream of `chunk` frames carrying the Anthropic events |
| Anthropic Messages | a `message` whose text block is the refusal | Anthropic events, `message_start` to `message_stop` |
| Chat Completions | a `chat.completion` whose assistant message is the refusal | chunks, then `data: [DONE]` |
| Responses API | a `response`, `status: completed` | Responses API events |
| Gemini | `candidates` whose text is the refusal | one event-stream event, or a JSON array without `alt=sse` |
| An endpoint the scripts don't read | HTTP 403, `{"error":{"message":...,"type":"prisma_airs_refused",...}}` | the same |

**The messages:** "Request blocked by Prisma AIRS security policy." with what was found and the scan ID; "Prisma AIRS
could not inspect this request (<the reason>), so it was not forwarded."; "Prisma AIRS could not scan this request, so it
was not forwarded."; "Prisma AIRS is not configured correctly, so it refused this request." with the setting or "Prisma
AIRS rejected the key." On the reply leg they say "Response blocked" and "withheld".

**MCP:** refusals stay inside JSON-RPC: code `-32001` for a block or content the scripts can't inspect, `-32003` for a
failure or a configuration problem, with the caller's own id. A GET that opens the server's event stream gets HTTP 405
with `Allow: POST, DELETE`.

**A finding about the prompt only:** the prompt goes along with the reply as context, and Prisma AIRS may flag it again
there. When every finding is about the prompt, and the request leg had allowed or masked that prompt, the reply goes on,
logged "only the prompt context was flagged; the reply itself was clean". A prompt that only `failOpen` or `onScanError`
let through doesn't count as allowed: then the reply is blocked.

**When a script itself fails** (or a back-side timeout, or a message over the size cap), the error rule answers in the
client's format with `x-airs-kind: failure` ("Prisma AIRS could not complete its check, so this was not passed on."),
never with DataPower's SOAP fault: HTTP 200 in the client's shape (a Converse response, say), JSON-RPC with the request's
id on the MCP gateway, HTTP 503 JSON when the format is unknown. A request over the size cap never reached the request
rule, so on the MCP gateway its answer carries id `null`, with HTTP 503. A reply the response rule can't read gets the
response rule's own failure answer, in monitor mode too: it is never passed on as an empty reply. When the request rule
answered the client itself, that answer goes on.

**Statuses:** a backend's own status reaches the client unchanged, 4xx and 5xx included, with the standard reason
phrase for it: DataPower writes the phrase, so a backend's own wording is not passed on. The error rule sets the phrase
of its own status (DataPower's would read "200 Internal Server Error").

## Logging

Each leg writes one line through GatewayScript's console: `info` for a pass, an allow or a mask, `warn` for a refusal or
a monitor-mode would-be refusal. DataPower's default log keeps errors only, so `deploy.sh` makes a log target, `airs-log`,
subscribed to the category `gatewayscript-user` at `info`, writing `logtemp:///airs-scan.log` (three files of 10 MB).
With `LOG_TARGET=none`, subscribe your own target (syslog, for example) to that category; an `airs-log` that an earlier
run made stays until you remove it.

```text
{"v":"panw-airs-dp1","leg":"request","mode":"enforce","format":"bedrock-converse","route":"scan","stream":"none","outcome":"block","kind":"block","detections":"prompt.dlp","scan_id":"<scan id>","airs_status":"200","transaction_id":"<the id sent to Prisma AIRS>","dp_transaction_id":"<DataPower's global transaction id>","chars":"58","scans":"1","masked":false,"ms":412,"note":""}
```

**A line never holds** the scanned text, the key, the client's Bedrock key, the profile or the session id.
`transaction_id` is the id sent to Prisma AIRS, so a log line and its scan record match: the client's
`x-correlation-id`, else its `x-request-id`, else DataPower's global transaction id. Each line of a transaction
carries the same one, but for an error-rule line about a request the request rule never read (one over the size cap),
which carries DataPower's id. `dp_transaction_id` is always DataPower's own, for its transaction logs.

**Ids from the client:** `transaction_id`, `session_id` (`Mcp-Session-Id` on MCP, else `x-session-id`, else
`x-claude-code-session-id`), `app_user` (`x-user-id`, else `datapower`) and `agent_meta` (`X-Agent-ID`, unless
`agentId` is set) come from request headers the client chooses. They label the scan records; they prove nothing about
who sent the request. A user id or an agent id over 100 UTF-8 bytes, Prisma AIRS's limit, is left out, and the model's
name is cut to it.

## Security

- **The Prisma AIRS key** is in the domain's configuration in clear text: the user agent's header policy holds it, and
  anyone who can read the configuration (the WebGUI, REST management, an export, a backup) can read it. The scripts,
  their contexts and variables never hold it. If the key must stay out of exports, keep it encrypted in `local:///` and
  decrypt it in the script with `crypto.createDecipheriv` and a shared secret key object; the script then holds the key.
- **The probe:** IBM documents that DataPower's probe records the request headers of `urlopen` calls. Whether it shows
  a header the user agent adds was not measured. Turn the probe off on these gateways in production.
- **The client's Bedrock API key** crosses the gateway on every call, as it would through any proxy.
- **TLS:** every SSL client profile checks the server's chain and host name and fails on a mismatch. DataPower's own
  default does not check the host name.

## Technical requirements

1. **`app_name`** is `DataPower-<appName>`: `DataPower-Gateway` by default.
2. **`tr_id`** is not sent. The scan's `transaction_id` is the client's `x-correlation-id` or `x-request-id` header, else
   DataPower's global transaction id, so a prompt and its reply share it.
3. **Fails closed by default.** See [Settings](#settings) for `failOpen` and `onScanError`. A missing or rejected key, or
   an unknown profile, is refused whatever they say.
4. **The API key** comes from `AIRS_API_KEY` in `deploy.sh`'s settings file and then sits in the gateway's user agent
   ([Security](#security)). It is sent only to the Prisma AIRS host, over TLS with its certificate checked, and never
   logged.
5. **Regional hosts** (from [pan.dev](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/), 16 December
   2026). Set yours with `AIRS_ENDPOINT` in `deploy.sh`'s settings file:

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

## Limits

- **Streams are buffered** (see [Streaming](#streaming)); clients see the whole reply at once.
- **Timers:** `BACK_TIMEOUT` (default 300 s) is how long the back side may stay idle waiting for the backend; the front
  side gets `BACK_TIMEOUT` + 60 s. Each scan call has a 5-second `urlopen` timeout. IBM documents it as an idle limit;
  only a server that sends nothing was measured, so a slow trickle's effect is not known.
- **The size cap** (`MAX_MESSAGE_KB`, default 25,600 KB): a larger message gets the error rule's answer. A body or a
  stream under the cap but over 10,485,760 characters is refused by the scripts (`onScanError`).
- **The script cache** is off by default when DataPower runs in a container, so the scripts compile on every call;
  timings in VERIFICATION.md say where they were taken.
- **Not supported:** MCP sampling and elicitation in the middle of a tool call, the MCP server's own event stream (GET),
  compressed request bodies, SigV4-signed Bedrock clients.
- **Tested** on DataPower Gateway for Developers `IDG.11.0.0.2sr2` only.

## What was tested

- **Offline:** `node test/run.js` runs the scripts' own code with stand-ins for DataPower's modules, shaped by what was
  measured on DataPower (strict mode, frozen built-in prototypes, the Content-Type and status rules): 1,516 cases. Among
  them, a marker at a random place of 27,000 random replies, requests and streams, as a word, in a sentence, right after a line
  break, deep in a value of another type, as a name, or as a card number: each time it stands free in the scan, or the
  message is refused. The deploy script runs against a stand-in management interface: `bash test/deploy/run.sh`,
  35 scenarios.
- **Inside DataPower:** the two modules give the same results in GatewayScript as in Node, as they ship: on the recorded
  Bedrock streams, on streams that name a key twice (with the core's walker, as the reply glue passes it) and on the
  request rules' main cases.
- **Live, on DataPower with Bedrock** (17 and 19 November 2026, and again on the files as they ship on 17 December:
  [VERIFICATION.md](VERIFICATION.md#the-package-as-it-ships-17-december-2026) has all details): the Bedrock refusal shapes read
  by the client's own SDK (boto3's four operations, the Anthropic SDK on `/anthropic/v1/messages`, the OpenAI SDK on
  Chat Completions), and MCP's as raw JSON-RPC; real Bedrock replies passing intact through both scripts, streams included; refusals before
  any scan; on both gateways, the error rule, the size cap on each leg, and backend statuses; the key's header never
  reaching a backend; the log note for a PDF's bytes; one Claude Code session on Bedrock.
- **Prisma AIRS verdicts, live,** with a profile made for these tests: allows untouched; the test card blocked in requests
  (boto3, the Anthropic SDK and the OpenAI SDK, streams included) and in replies (boto3 and the Anthropic SDK, streams
  included); a tool result blocked; an MCP tool input and tool result blocked; with `applyDlpMasking`, a request and a
  reply masked, and a streamed reply refused; the Responses API with a GPT model on Bedrock, plain and streamed, allowed
  and blocked on both legs.
- **Messages that hide text,** with real verdicts: replies from a stand-in backend with the card in a guardrail's trace, an item
  the final response of a stream leaves out, reasoning details, pieces that split it, `\uXXXX` escapes, right after a line
  break in a tool call's arguments or an MCP tool's answer, or in the error that ends a stream; requests with it in escapes,
  right after a line break in a tool's answer or an MCP call's arguments, in a UTF-16 file, in a role or in a user turn's
  reasoning; and a malicious URL written as PHP's JSON writes it. Each was refused.

Not tested live: Gemini through DataPower (its shapes are tested offline only).

## Troubleshooting

| What you see | Why, and what to do |
|---|---|
| Every request refused, `x-airs-kind: config`, "Prisma AIRS rejected the key." | The key in `airs-ua` is wrong, expired or for another region's host. Run `deploy.sh --key-only` with the right key |
| "Check the setting: <name>." | That setting's value can't be read, or no setting has that name; fix it in `LLM_SETTINGS`/`MCP_SETTINGS` or the settings file |
| `x-airs-kind: failure` on every request | Prisma AIRS can't be reached: the DigiCert root in `cert:///`, outbound HTTPS from DataPower, `prismaAirsEndpoint` |
| boto3: "Bearer authorization requires an HTTPS endpoint" | The gateway's listener is plain HTTP: set `FRONT_TLS=true` |
| boto3: `InvalidSignatureException` | The client signs with SigV4; use a Bedrock API key (`AWS_BEARER_TOKEN_BEDROCK`) |
| No log lines | DataPower's default log keeps errors only; check `airs-log` (or your own target) takes `gatewayscript-user` at `info` |
| A rerun of `deploy.sh` fails removing an object | Another object outside this integration names it; the message says which |

## Layout

```text
README.md            this page
VERIFICATION.md      each claim and where it was measured
deploy.sh            the installer (REST management)
example.env          its settings
src/config/airs.cfg  the DataPower objects, applied with ExecConfig
src/gatewayscript/   airs-request.js, airs-response.js, airs-error.js (the actions), airs-core.js, airs-streams.js, airs-config.json
test/                the offline suites (README.md inside)
```
