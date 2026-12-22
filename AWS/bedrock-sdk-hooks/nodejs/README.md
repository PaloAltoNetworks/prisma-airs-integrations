# Amazon Bedrock SDK Hook for Node.js with Prisma AIRS

A middleware for the AWS SDK for JavaScript (v3) middleware stack that scans every `Converse`, `ConverseStream`, `InvokeModel`, `InvokeModelWithResponseStream` and `StartAsyncInvoke` call made through a protected client with Palo Alto Networks Prisma AI Runtime Security (AIRS) -- including calls a framework or an agent SDK makes on the application's behalf. A blocked prompt never leaves the process: the middleware chain is abandoned **before the request is serialized, signed, or sent**, so nothing reaches AWS and nothing is billed.

One file, no dependencies beyond the `@aws-sdk/client-bedrock-runtime` the application already has. JSON escapes are read before a scan, every tool call the model writes is also scanned as a tool event, and streamed replies are scanned when the stream ends.

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | ✅ | Every covered call is scanned pre-flight -- the system prompt, prompt variables, and every message except the model's own turns; a blocked prompt is never signed, sent, or billed |
| Response | ✅ | Replies are scanned before the application sees them, and can be withheld or masked; image-generation replies follow `onUnscannable`, embedding and rerank replies are skipped and logged |
| Streaming | ⚠️ | `ConverseStream` and `InvokeModelWithResponseStream` replies are assembled and scanned when the stream ends. By default events reach the application as they arrive and a block ends the stream with `PrismaAirsBlocked` before completion is reported; `streamMode: "hold"` keeps every event until the verdict |
| Pre-tool call | ✅ | Every tool call the model writes (Converse `toolUse`, messages-dialect `tool_use`, chat-completions `tool_calls` and `function_call`) is scanned as a `tool_event` before the application receives it -- in a streamed reply when the stream ends -- and again inside the reply scan |
| Post-tool call | ⚠️ | Tool results are scanned as prompt content on the next request's prompt leg, injection checks included, before the model sees them -- after the tool ran, and not as a `tool_event` |

## Architecture

**Where it stands**

```mermaid
flowchart LR
    APP["Application code"]
    FW["Framework / agent SDK<br/>calls made on your behalf"]
    subgraph client["BedrockRuntimeClient"]
        HOOK["middleware stack<br/>prompt leg &middot; reply leg &middot; tool events"]
    end
    AIRS["Prisma AIRS<br/>/v1/scan/sync/request"]
    BR["Amazon Bedrock"]
    APP --> HOOK
    FW --> HOOK
    HOOK <-. "scan prompt&nbsp;&middot;&nbsp;scan reply and tool calls" .-> AIRS
    HOOK --> BR
    classDef airs fill:#FA582D,stroke:#C93F1A,color:#fff
    classDef seat fill:#1a7f37,stroke:#116329,color:#fff
    class AIRS airs
    class HOOK seat
```

**The request lifecycle**

```mermaid
sequenceDiagram
    autonumber
    participant APP as Application
    participant S as SDK middleware stack
    participant A as Prisma AIRS
    participant AWS as Amazon Bedrock

    APP->>S: send(ConverseCommand / InvokeModelCommand)
    S->>A: prompt leg: scan what the cache has not seen (in chunks)
    alt action = block
        A-->>S: block verdict
        S-->>APP: throw PrismaAirsBlocked / shaped block response
        Note over AWS: request never serialized, never signed, never sent
    else action = allow
        A-->>S: allow
        S->>AWS: serialize + sign + send (the SDK's normal path, retries intact)
        AWS-->>S: response (a streamed reply is assembled as it passes)
        S->>A: reply leg: the reply beside the newest user turn, and each tool call as a tool_event
        alt action = block
            A-->>S: block verdict
            S-->>APP: throw / reply withheld (a stream ends before it reports completion)
        else action = allow
            A-->>S: allow
            S-->>APP: response (masked, when applyMaskedData is on and the profile masks DLP hits)
        end
    end
```

## Why this seat

Amazon Bedrock Guardrails can be enforced for a whole account or an AWS Organization (account- and organization-level enforcement), so an AWS-native check no longer depends on every call site passing a guardrail parameter. This hook composes with that enforcement and adds what it does not: Prisma AIRS detections and policy managed in Strata Cloud Manager, one policy across clouds and model providers, DLP masking, a scan of every tool call the model writes as a tool event, and a block **before the request is signed**, so a blocked prompt is never sent or billed. The middleware is registered **on the client object**: every command sent through it is scanned, whoever sends it.

The interception uses the SDK's own extension seam, not monkey-patching: `client.middlewareStack.add()` is the public API AWS documents for exactly this. The hook registers once, at step `initialize` with priority `high` -- the outermost position. On the way in it sees the unserialized command input, and throwing (or returning early) there abandons the chain before the `serialize`, `build`, and `finalizeRequest` steps, so nothing is serialized, SigV4 never runs, and no socket is opened. On the way out, its `await next(args)` resolves only after the `deserialize` step has parsed the operation output, so it can scan and replace that output before the caller's promise resolves. [seam-notes.md](./seam-notes.md) documents the step order, the signing seat, and the abort semantics with quoted SDK source.

## Setup

### Prerequisites

- Prisma AIRS API key and security profile ([Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com), AI Security > API Applications)
- Node.js 20+ with `@aws-sdk/client-bedrock-runtime` (v3; the SDK itself requires Node.js 20 or later)

### Installation

Copy [`prisma-airs-hook.mjs`](./prisma-airs-hook.mjs) next to your application code and protect the client:

```js
import { BedrockRuntimeClient, ConverseCommand } from "@aws-sdk/client-bedrock-runtime";
import { protectClient } from "./prisma-airs-hook.mjs";

const bedrock = protectClient(new BedrockRuntimeClient({}), { appName: "support-chat" });

await bedrock.send(new ConverseCommand({ /* ... */ }));   // scanned, both directions
```

The hook itself has no npm dependencies (the `package.json` here only declares the SDK as a peer); it uses the platform's global `fetch`, `node:crypto` and `node:async_hooks`.

### Configure environment

| Variable | Required | Description |
|----------|----------|-------------|
| `PRISMA_AIRS_API_KEY` | yes | API key from Strata Cloud Manager |
| `PRISMA_AIRS_PROFILE_NAME` | yes | AIRS security profile name (or pass `profileName` / `profileId`) |
| `PRISMA_AIRS_URL` | no | Scan endpoint of your deployment profile's region; defaults to the US (`https://service.api.aisecurity.paloaltonetworks.com`). EU (Germany): `https://service-de.api.aisecurity.paloaltonetworks.com`; the other regional hosts are listed on [pan.dev](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/). HTTPS enforced, redirects refused |

### Verify

```bash
npm install                                   # the SDK, for the tests and the validate script
npm test                                      # offline tests: no network, no keys
cp examples/env.example .env                  # fill in, then:  set -a; source .env; set +a
node scripts/validate.mjs
```

The live checks need **no AWS credentials**: a blocked call short-circuits before signing, so the whole block path is proven through a real client with placeholder credentials. See [Testing](#testing).

## Configuration

```js
protectClient(client, {
  appName: "support-chat",   // -> metadata.app_name = "AWS-Bedrock-support-chat"
  profileName: null,         // overrides PRISMA_AIRS_PROFILE_NAME
  profileId: null,           // AI profile UUID; name or id must resolve
  sessionId: null,           // session_id: a string, or ({ operation, input }) => string, called per call
  appUser: null,             // app_user: a string, or ({ operation, input }) => string, called per call
  onBlock: "raise",          // "raise" PrismaAirsBlocked | "respond" with a shaped block reply
  onVerdict: null,           // (leg, verdict) => {} observer for every scan: leg is "prompt", "response" or "tool_call"
  onError: "block",          // "block" | "allow" when AIRS is unreachable, times out, or answers 5xx / 429
  onUnscannable: "block",    // "block" | "allow" for images, audio, video, binary, or nothing to read
  strictVerdict: false,      // treat detection-service timeout/error as onError
  applyMaskedData: false,    // write masked text back into the reply's own text blocks
  scanPrompt: true,
  scanResponse: true,
  scanToolCalls: true,       // also scan each tool call the model writes as a tool_event
  toolServerName: "bedrock-tools", // server_name of those tool events
  streamMode: "observe",     // "observe" | "hold" for streamed replies
  chunkChars: 20000,         // longest text per scan request: an integer from 1,000 to 90,000
  timeoutMs: 10000,          // per scan request, in milliseconds: an integer from 1 to 120,000
});
```

**Per-call session and user.** A server shares one client across many users and conversations, so `session_id` and `app_user` are resolved per call. Wrap a call in `runWithScanContext`, or pass a function as `sessionId` / `appUser`; a value set by `runWithScanContext` wins, and with neither the options apply to every call of the client:

```js
import { runWithScanContext } from "./prisma-airs-hook.mjs";

const reply = await runWithScanContext(
  { sessionId: request.conversationId, appUser: request.userId },
  () => bedrock.send(new ConverseCommand({ /* ... */ })),
);
```

Values longer than AIRS accepts are shortened, with a hash suffix that keeps them distinct: `app_name`, `app_user`, `ai_model`, `session_id` and `transaction_id` go out as at most 100 UTF-8 bytes, the start of the value followed by `~` and 16 hex digits of its SHA-256.

**What gets scanned.** The prompt leg reads the system prompt, `promptVariables` (Prompt management; the template itself lives in AWS and is not visible here), and every message whose role is not `assistant` -- `user`, `system` (mid-conversation system messages included), `developer`, `tool`, `function`, and any role added later. In each message it reads `text`, `guardContent` text, `toolResult` text and JSON, documents with a text source (name, context, source text and content), `searchResult` title, source and passages, citations, reasoning text, the name and arguments of a `toolUse`, and the tool names of `toolAddition` and `toolRemoval`. `InvokeModel` and `InvokeModelWithResponseStream` bodies are read in their dialect: the messages dialect (typed blocks, documents and search results with text), chat-completions bodies (every role but `assistant`, message names, content parts), chat bodies with one newest message (preamble, history, grounding documents and tool results), text-completion prompts (`prompt` and every other string member whose name ends in `prompt`), embedding inputs (`inputText`, `texts`, `inputs`), and the text of image and video generation (`text`, `negativeText`, `maskPrompt`). `StartAsyncInvoke` has its `modelInput` read the same way; its output goes to S3, so it has no reply leg. A body of no known dialect is read as one JSON text. The reply leg reads the reply text, reasoning, citations and tool calls of each reply dialect, including every element of a list, not only the first; an audio transcript (Chat Completions style; streamed, its pieces joined in order); and the search queries of a text reply and the `additionalModelResponseFields` of a `Converse` reply (streamed ones included), as the strings they hold, an object's members in name order. Assistant turns, `toolConfig` and inference parameters are not walked.

The walkers are allowlists: a block type or union member they do not know (an API addition), and images, audio (a reply's audio data too; its transcript is scanned), video and binary, make the leg unreadable, and the `onUnscannable` posture governs (blocked by default); the members listed beside it are still read, so an added member hides nothing. A reply that holds such content follows the posture too. `metadata.ai_model` is stamped from the command's `modelId` on every scan, and `transaction_id` is generated per call and shared by all its scans.

**JSON escapes are read before a scan.** Prisma AIRS reads a text exactly as it is written, so the hook gives it the text a model reads: JSON escapes are read before a scan (an escaped line break no longer runs into the next word, `\uXXXX` and `\/` go as the characters they stand for), JSON is read in place and stays JSON, terminal colour codes are read the same way, and the JSON the hook writes itself (tool arguments, JSON tool results, grounding documents) keeps non-ASCII as written. Binary -- a run of 1,024 or more base64 characters, a data URI, NUL bytes -- is cut out and sent as `[binary]`, and the text around it is still scanned; the leg is unreadable, so the posture decides first. The five reading functions are exported for reuse: `decodeJsonText`, `jsonTextForAirs`, `textForAirs`, `readForAirs` and `chunks`.

**Tool calls as tool events.** With `scanToolCalls: true` (the default) each tool call in a reply is also sent as a `tool_event`: `ecosystem` `"mcp"`, `method` `"tools/call"`, `server_name` from `toolServerName`, `tool_invoked` the tool name, and `input` the arguments as JSON (chat-completions arguments are decoded first). The reply scan still covers the same arguments. A blocked tool call follows the reply leg's block behaviour. Turn it off only where a gateway or agent seat already scans the tools.

**Streamed replies.** The reply of `ConverseStream` and `InvokeModelWithResponseStream` is assembled from its events in its own dialect and scanned when the stream ends, with its tool calls as tool events. In `streamMode: "observe"` (the default) events pass through as they arrive; a block ends the stream with `PrismaAirsBlocked` after the last content event and before the event that reports completion. In `streamMode: "hold"` every event is held until the verdict, so nothing is shown before it. With `onBlock: "respond"` a blocked stream ends with a notice and `content_filtered` instead.

**History, size and the verdict cache.** Each piece of history is scanned once: every message is its own segment, and a per-client cache of clean allow verdicts (SHA-256 of the API key, endpoint, profile and text; 600 seconds; 4,096 entries, least recently used out first) answers the segments already scanned, so only new turns are sent. A block, an error, a degraded or a masked verdict is never cached, and a blocked text is scanned again on every call. Text longer than `chunkChars` (20,000 characters by default) is cut into chunks with a 256-character overlap, each its own scan, and any blocked chunk blocks the call; the scans of a leg run at most 4 at a time. The reply is scanned beside the newest user turn only (its first 2,000 characters and 10 URLs). AIRS accepts at most 2 MB and 100 URLs per synchronous request; a leg whose text, counted as it was sent, needs more than 21 windows of `chunkChars` (20,000 characters by default), or more than 29 scans, is blocked as `too_large` without being sent, whatever `onUnscannable` says.

**Masking.** On a profile that masks DLP hits, AIRS returns a masked copy with a `block` verdict. With `applyMaskedData: true` the masked text replaces the reply's own text blocks in place -- Converse text blocks, or an `InvokeModel` reply rewritten in its own dialect -- when DLP is the only detection, the verdict is not degraded, the reply was one scan, and every masked character maps back to a text block. Tool calls, reasoning and everything else are never written to. A masked copy the hook cannot apply never lets the reply through in clear: a `block` verdict whose copy cannot be applied (the reply took several scans or was streamed, or the verdict has other detections) keeps the verdict's own category, and a blocked tool call reports its own verdict; a copy that does not map back to the reply's text blocks (a masked character in tool arguments or reasoning, say) withholds the reply as `mask_unappliable`, and so does an `allow` verdict carrying a masked copy that cannot be applied. A reply that also carries its text where masking cannot rewrite it -- a choice's `logprobs` or a message's `audio` transcript (Chat Completions style), a generation's `token_likelihoods`, a completion's `tokens`, a text reply's `citations` or `chat_history`, a guardrail trace (`amazon-bedrock-trace` in an `InvokeModel` body, `trace` in `Converse`), or the `additionalModelResponseFields` of `Converse` -- is withheld as `mask_unappliable` too, whether or not that member holds the sensitive data (a null or empty member does not count), and the log line names the member. Every block follows `onBlock`. The log says `masked` only when the write-back happened. Streamed replies are never masked: they follow the verdict.

**Two blocking styles.** `onBlock: "raise"` (default) throws `PrismaAirsBlocked` carrying the leg, verdict, and transaction id. `onBlock: "respond"` delivers a well-formed response instead -- a `content_filtered` Converse reply on either leg (a withheld reply is re-stamped `content_filtered`, so an agent loop is never left branching on a `tool_use` whose block has been removed), a JSON body for `InvokeModel` that answers `transformToString()` like a real one, a minimal valid event stream for the two streaming operations, or, for `StartAsyncInvoke`, an output without an `invocationArn` -- with the verdict attached under `$prismaAirs`, for callers that cannot be taught a new exception. Protecting the same client twice is a no-op, never a double scan, and protection clears any cached resolved handlers so a client protected after its first send (with `cacheMiddleware` enabled) is still covered.

**Error responses pass through.** An AWS error (throttle, auth failure, validation error) carries no model output; the deserializer rejects before the reply leg runs, so the hook steps aside and the genuine SDK exception reaches the caller instead of being masked by a scan verdict. An AWS error inside a stream passes through the same way.

**Fail-closed by default.** Missing credentials, an unreachable AIRS API, a timeout, an HTTP 5xx or 429, an answer without a valid `action`, and unreadable content all block unless `onError: "allow"` / `onUnscannable: "allow"` is chosen explicitly. Any other refusal from AIRS -- an HTTP 4xx such as a rejected API key or a request AIRS will not parse, or a redirect -- blocks even under `onError: "allow"`, since content can provoke one, and so does a scan request that cannot be built. The API key is read without the white space around it (a file saved with CRLF line ends); a key that still holds a control character is refused without being sent, which blocks even under `onError: "allow"`, and the errors of a scan, logged or raised, show a placeholder wherever the key would appear.

## Logging

One line per scan, stdout for allows and neutral outcomes (masking applied, embedding and rerank replies skipped) and stderr for blocks, errors, and operations or streams left unscanned, carrying the leg (`prompt`, `response` or `tool_call`), the operation, `transaction_id`, detection flags and latency, plus `chunk`, `cache_hits` and `tool` where they apply. Actions: `allow`, `block`, `error`, `unscannable`, `too_large`, `masked`, `mask-unappliable`, `skipped-embedding`, `skipped-rerank`, `skipped-stream`, `skipped-operation`. Set `logger.level = "warn"` to keep only blocks, errors and skips, or `"silent"` to silence the hook entirely:

```text
prisma_airs {"leg":"prompt","action":"block","transaction_id":"b7dd...","ms":522.4,"operation":"Converse","category":"malicious","scan_id":"...","detected":{"prompt_detected":["injection"]}}
```

## Testing

```bash
# Offline tests (node --test): no network, no keys
npm test

# Checks against the live AIRS API -- no AWS account or credentials
node scripts/validate.mjs

# Also run real Bedrock round trips (AWS credentials, model access, BEDROCK_MODEL_ID)
node scripts/validate.mjs --bedrock
```

The offline suite runs every request through the SDK's real middleware stack with a stubbed request handler, answers each scan at the HTTP layer with recorded Prisma AIRS answers, and runs the family's shared reading vectors. The live run proves: injection blocked before signing (through a real client whose placeholder credentials would fail if the request were ever sent), the shaped-response block style, the request dialects and roles (system-role messages, chat-completions tool messages, message names, prompt variables, text documents, search-result titles), JSON escapes and terminal colour codes read before a scan, binary content failing closed without spending a scan, the size cap, the verdict cache, refusals that block under `onError: "allow"`, fail-closed behavior with an unreachable endpoint, `StartAsyncInvoke`, and session attribution per call. With `--bedrock` it also runs real replies: tool calls scanned as tool events, streamed replies in both modes, masking, and an embedding reply skipped.

## Limitations

- **Operations.** `Converse`, `ConverseStream`, `InvokeModel`, `InvokeModelWithResponseStream` and `StartAsyncInvoke` are covered. `InvokeModelWithBidirectionalStream` (two-way voice) is passed through unscanned with one `skipped-operation` log line. Calls to the Chat Completions and Responses endpoints of Bedrock made with other SDKs never pass through an AWS SDK client, so no SDK hook sees them; nor do other clients, other processes, other languages, or raw HTTPS calls to Bedrock. For fleet-wide enforcement, pair this hook with account- or organization-level guardrail enforcement for AWS's own checks, and with a gateway or network seat for Prisma AIRS.
- **Images, audio, video and binary** follow the `onUnscannable` posture, because AIRS reads text: blocked by default, including image-generation replies; set `"allow"` for multimodal apps and pair with deeper controls. A request body passed as a stream or a `Blob` cannot be read without consuming it and is unreadable too.
- **Streams in observe mode** show events before the verdict; a block ends the stream before it reports completion. A consumer that stops reading early ends the stream unscanned (logged as `skipped-stream`). The partial reply of a stream AWS ends with an error is not scanned. Use `streamMode: "hold"` where nothing may be shown before the verdict.
- **Tool results are scanned as prompt content**, on the next request's prompt leg, not as `tool_event` payloads -- the agent-loop integrations ([bedrock-agentcore](../../bedrock-agentcore/), [strands-agents](../../strands-agents/)) do that.
- **Assistant-role turns, `toolConfig` and inference parameters are not scanned.** Model output is scanned on the reply leg when it is produced; text an application writes into an assistant turn itself, and the tool names, descriptions and input schemas in `toolConfig`, reach the model unscanned. The Prompt management template is not visible to the hook; only its variables are.
- **Masking rewrites text blocks only**, in one scan, and never in a stream; everything else masked withholds the reply, and so does a reply that holds another copy of its text (token log probabilities, a transcript, cited spans, a guardrail trace).
- **Copies of the reply's text** -- token log probabilities and token lists, token likelihoods, the spans citations quote from the reply, a returned chat history and guardrail traces -- are not scanned separately, because the text they repeat is scanned.
- **History** is scanned turn by turn: a segment the cache already allowed is not sent again within 600 seconds, so an instruction split across two turns is judged turn by turn.
- **Latency.** The prompt leg's chunks are scanned in parallel, then the reply and its tool calls in parallel, at most 4 at a time: two rounds of scans per call, each request capped by `timeoutMs` (default 10 s), with timeouts following `onError`. A scan answer is read under the same deadline and refused past 10 MB, which follows that posture too.

## Resources

- [Prisma AIRS API Reference](https://pan.dev/airs/)
- [Prisma AIRS regional endpoints](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/)
- [Amazon Bedrock Runtime API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_Operations_Amazon_Bedrock_Runtime.html)
- [AWS SDK for JavaScript middleware stack](https://aws.amazon.com/blogs/developer/middleware-stack-modular-aws-sdk-js/)
- [Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com)
