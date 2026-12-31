# Amazon Bedrock Go SDK Middleware Integration with Prisma AIRS

A smithy middleware for the AWS SDK for Go v2 that scans the Amazon Bedrock model calls made through a protected client with Palo Alto Networks Prisma AI Runtime Security (AIRS): `Converse`, `ConverseStream`, `InvokeModel`, `InvokeModelWithResponseStream` and `StartAsyncInvoke` -- including the calls a framework or an agent SDK makes on the application's behalf through a client you protect. A blocked prompt never leaves the process: the request is intercepted at the **Initialize step**, before it is serialized, before SigV4 signing, and before any network I/O -- so nothing reaches AWS and nothing is billed.

One package, one file, depending only on the AWS SDK for Go v2 (which the application already has) and the standard library.

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | ✅ | Every covered call through the client is scanned pre-flight -- system prompt, prompt variables and every message but the assistant's, in every body dialect; a blocked prompt is never signed, sent, or billed |
| Response | ✅ | `Converse` and `InvokeModel` replies are scanned (and can be withheld or masked) before the application sees them |
| Streaming | ⚠️ | `ConverseStream` and `InvokeModelWithResponseStream` replies are assembled and scanned when the stream ends: events pass through as they arrive, and a block ends the stream with a `*BlockedError` before it reports completion. `StreamMode: prismaairs.StreamHold` holds every event until the verdict |
| Pre-tool call | ✅ | Each tool call the model writes is scanned as a `tool_event` (`tools/call`) before the application receives the reply, on top of the reply scan; a block withholds the whole reply (`ScanToolCalls`, on by default). In streams, see **Streamed replies** under [Configuration](#configuration) |
| Post-tool call | ⚠️ | A tool result is scanned as prompt content on the next request that carries it, before the model reads it (injection and DLP checks both apply); it gets a prompt verdict, not a `tool_event` verdict |

## Architecture

**Where it stands**

```mermaid
flowchart LR
    APP["Application code"]
    FW["Framework / agent SDK<br/>calls made on your behalf"]
    subgraph client["aws-sdk-go-v2 bedrockruntime client"]
        HOOK["smithy Initialize middleware<br/>prompt leg &middot; response leg &middot; tool calls"]
        TAP["innermost Deserialize middleware<br/>reads the reply as it arrives"]
    end
    AIRS["Prisma AIRS<br/>/v1/scan/sync/request"]
    BR["Amazon Bedrock"]
    APP --> HOOK
    FW --> HOOK
    HOOK <-. "scan prompt&nbsp;&middot;&nbsp;scan response&nbsp;&middot;&nbsp;tool events" .-> AIRS
    HOOK --> TAP
    TAP --> BR
    classDef airs fill:#FA582D,stroke:#C93F1A,color:#fff
    classDef seat fill:#1a7f37,stroke:#116329,color:#fff
    class AIRS airs
    class HOOK,TAP seat
```

**The request lifecycle**

```mermaid
sequenceDiagram
    autonumber
    participant APP as Application
    participant S as smithy stack
    participant A as Prisma AIRS
    participant AWS as Amazon Bedrock

    APP->>S: Converse / InvokeModel / StartAsyncInvoke
    S->>A: Initialize step: scan what is new in the prompt
    alt action = block
        A-->>S: block verdict
        S-->>APP: *BlockedError via errors.As / shaped block response
        Note over AWS: request never serialized, never signed, never sent, never billed
    else action = allow
        A-->>S: allow
        S->>AWS: Serialize, Build, Finalize (SigV4 sign) + send (the SDK's normal path, retries intact)
        AWS-->>S: response
        S->>A: after the stack unwinds: scan the reply (newest user turn as context), then each tool call as a tool event
        alt action = block
            A-->>S: block verdict
            S-->>APP: *BlockedError / response text replaced
        else action = allow
            A-->>S: allow
            S-->>APP: response (masked, if masking is on and applies)
        end
    end
```

## Why this seat

Bedrock Guardrails can be enforced for a whole AWS account or organization (account-level and organization-level enforcement), and then apply to every inference call with no request parameter. This middleware adds what a guardrail does not: Prisma AIRS detections with the security profile, policy and logs managed in Strata Cloud Manager -- one policy across clouds and model providers -- DLP masking, model-written tool calls scanned as tool events, and a block inside the process before the request is signed, so a blocked call is never billed. The two compose: run the middleware on top of an enforced guardrail.

The interception uses the SDK's own extension seams, not monkey-patching: `Options.APIOptions` is the SDK's public list of middleware-stack mutators, applied to every operation's stack. The middleware sits at the Initialize step -- before serialization, before the retry loop, and before the `"Signing"` Finalize middleware -- so a returned error aborts the call with nothing sent, and the code after `next` receives the fully deserialized typed output (once, outside the retry loop) and may rewrite it before the caller sees it. A second, innermost Deserialize middleware reads a reply's bytes before the SDK's own reader does, which is how streamed replies are scanned. Every claim in this paragraph is established from the SDK's actual source, with quoted evidence, in [seam-notes.md](./seam-notes.md).

## Setup

### Prerequisites

- Prisma AIRS API key and security profile ([Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com), **AI Security > API Applications**)
- Go 1.25+ with the AWS SDK for Go v2 (`service/bedrockruntime` v1.66.2 or later, as in [`go.mod`](./go.mod); the current SDK modules require Go 1.25)

### Installation

Copy the [`prismaairs/`](./prismaairs/) package (the one file `hook.go`; the `_test.go` files and `testdata/` are its offline tests) into your module and attach it at either level:

```go
import (
    "github.com/aws/aws-sdk-go-v2/config"
    "github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
    "github.com/aws/smithy-go/middleware"

    "yourmodule/prismaairs"
)

// One client:
client := bedrockruntime.NewFromConfig(awsCfg,
    prismaairs.WithProtection(prismaairs.Config{AppName: "support-chat"}))

// Or the whole config: every client later built from awsCfg is protected.
awsCfg, err := config.LoadDefaultConfig(ctx,
    config.WithAPIOptions([]func(*middleware.Stack) error{
        prismaairs.APIOption(prismaairs.Config{AppName: "support-chat"}),
    }))
```

Attaching twice -- per config **and** per client -- is a no-op: the first registration (the config's) scans, and every call is scanned once.

### Configure environment

| Variable | Required | Description |
|----------|----------|-------------|
| `PRISMA_AIRS_API_KEY` | yes | API key from Strata Cloud Manager |
| `PRISMA_AIRS_PROFILE_NAME` | yes | AIRS security profile name (or set `ProfileName` / `ProfileID`) |
| `PRISMA_AIRS_URL` | no | The scan host of your deployment profile's region, from the [pan.dev endpoint list](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/): US `https://service.api.aisecurity.paloaltonetworks.com` (the default), EU (Germany) `https://service-de.api.aisecurity.paloaltonetworks.com`, and the other regions listed there. A key used against another region's host fails every scan. HTTPS enforced, redirects refused |

### Verify

```bash
cp examples/env.example .env   # fill in, then:  set -a; source .env; set +a
./scripts/validate.sh
```

Live-API checks -- **no AWS credentials needed** for the core run: a blocked call short-circuits before signing, so the whole block path is proven through a real client with placeholder credentials, and the reply checks serve a fixed model reply locally while every verdict comes from the live API. See [Testing](#testing).

## Configuration

```go
prismaairs.WithProtection(prismaairs.Config{
    AppName:         "support-chat",           // -> metadata.app_name = "AWS-Bedrock-support-chat"
    ProfileName:     "",                       // overrides PRISMA_AIRS_PROFILE_NAME
    ProfileID:       "",                       // AI profile UUID; name or id must resolve
    SessionID:       "",                       // default session id; per call: prismaairs.WithSessionID(ctx, ...)
    AppUser:         "",                       // default end-user identity; per call: prismaairs.WithAppUser(ctx, ...)
    OnBlock:         prismaairs.BlockRaise,    // BlockRaise *BlockedError | BlockRespond shaped block reply
    OnVerdict:       nil,                      // func(leg string, verdict map[string]any) observer for every scan
    OnError:         prismaairs.Block,         // Block | Allow when AIRS is unreachable, slow, or answers 5xx / 429
    OnUnscannable:   prismaairs.Block,         // Block | Allow for content that cannot be read as text
    StrictVerdict:   false,                    // treat detection-service timeout/error as OnError
    ApplyMaskedData: false,                    // write DLP-masked text back into the reply where it maps exactly
    ScanPrompt:      prismaairs.On,            // prismaairs.Off disables a leg; the zero value is on
    ScanResponse:    prismaairs.On,
    ScanToolCalls:   prismaairs.On,            // also scan each tool call the model writes as a tool event
    ToolServerName:  "bedrock-tools",          // server_name of those tool events (the default)
    StreamMode:      prismaairs.StreamObserve, // StreamObserve | StreamHold for streamed replies
    ChunkChars:      20000,                    // longest text per scan request (1,000 to 90,000); zero = 20,000
    Timeout:         10 * time.Second,         // per scan request; zero = 10s
})
```

The zero-value `Config{}` is a working, fail-closed configuration (given the environment variables above).

**Per-call session and user.** A server usually shares one client across many users and conversations, so `session_id` (per conversation) and `app_user` (per end user) can be set per call on the context the call is made with; the client's `SessionID` and `AppUser` are the fallback:

```go
ctx := prismaairs.WithSessionID(ctx, conversationID)
ctx = prismaairs.WithAppUser(ctx, userEmail)
reply, err := client.Converse(ctx, &bedrockruntime.ConverseInput{...})
```

A streamed reply keeps the values of the call that opened it, even when it is read later.

Values longer than AIRS accepts are shortened, with a hash suffix that keeps them distinct: `app_name`, `app_user`, `ai_model`, `session_id` and `transaction_id` go out as at most 100 UTF-8 bytes, the start of the value followed by `~` and 16 hex digits of its SHA-256.

**What gets scanned.** The prompt leg covers the system prompt, `PromptVariables` (in name order) and **every message whose role is not `assistant`** -- `user`, `system`, `developer`, `tool`, and any role added later -- in `Converse` and in every `InvokeModel` dialect. Content blocks are read by kind: `text`; `guardContent` text; `toolResult` text and JSON (a text that holds JSON is read in place); `toolUse` name and arguments; documents with a text source (name, context and text); `searchResult` title, source and passages; citations (the generated text, title, source, cited passages, and web URL and domain); reasoning text; and the tool names of `toolAddition` and `toolRemoval`. A well-formed `cachePoint` carries no content and is neither read nor flagged; redacted reasoning is ciphertext only the model provider reads, and is skipped. Assistant-role turns, `ToolConfig`, `OutputConfig` and inference parameters are not scanned: they are the application's own configuration and earlier output, not new content. A block, union member or message shape this file does not know is unreadable and follows `OnUnscannable`, so content a newer API adds never vanishes from the scan while the leg reports a clean allow.

`InvokeModel` bodies are model-family dialects rather than one schema. The middleware reads the Messages-API dialect (typed blocks, including documents, search results and tool results); the chat-completions dialect (system, developer and tool messages and participant names; replies by `choices`, with content, reasoning, refusals, audio transcripts, tool and function calls with their arguments, and URL citations); bodies with a `message` and a chat history (preamble, documents, user and tool turns, tool results; replies by their text, tool calls and search queries); image and video generation (`taskType` text prompts); embedding inputs (`texts`, `inputs`); `inputText` bodies; and `prompt` bodies (with every other string member whose name ends in `prompt`). A body that matches several dialects has each of them read. A body that matches none is scanned as its text, read the same way. On the reply leg, a streamed audio transcript is read with its pieces joined in order, and the search queries of a text reply and the `AdditionalModelResponseFields` of a `Converse` reply (streamed ones included) are read as the strings they hold, an object's members in name order. `StartAsyncInvoke` has its `ModelInput` read like an `InvokeModel` body; it has no response leg, since its output goes to S3. `metadata.ai_model` is stamped from the request's model id on every scan, and `transaction_id` is generated per call (a crypto/rand UUID) and echoed in the verdict.

**JSON escapes are read before a scan.** Prisma AIRS reads a text exactly as it is written. The middleware gives it the text as a model reads it: JSON is read in place (`\uXXXX` and `\/` written as the characters they stand for, and a space after an escaped line break, so the next word stands free), and the places around escapes are read once more; terminal colour codes are read the same way. JSON the middleware writes itself -- tool arguments, JSON tool results -- is written the same way, with non-ASCII characters and `<`, `>`, `&` as they are, and so is the scan request.

**History is scanned once.** Each turn (the system prompt, a prompt variable, a message) is a segment. A verdict cache per registration remembers the segments that came back as a clean allow -- not degraded, nothing masked -- for 10 minutes, at most 4,096 of them, keyed by the API key, endpoint, profile and text; only the other segments are sent, so a long conversation does not grow the scans. Each piece of a conversation is scanned once; blocked text is never cached: it is scanned again on every call. The response leg sends the newest user turn alone as context, cut to 2,000 characters and 10 URLs.

**Size limits.** A scan request is at most 2 MB and 100 URLs, and AIRS scans only the last item of its contents. The middleware sends long text as several requests of at most `ChunkChars` characters (20,000 by default; each window overlaps the next by 256 characters) and 100 URLs (90 on the response leg, which carries the context), and any blocked chunk blocks the leg. A leg longer than 21 windows as written, or needing more than 29 requests once read, is `too_large`: it is blocked without being sent, whatever `OnUnscannable` says.

**Content that is not text.** Images, video, audio (a reply's audio data too; its transcript is scanned), documents with bytes or S3 sources, image-generation replies, and binary runs (1,024 or more base64 characters, a data URI, NUL bytes) cannot be read as text, because AIRS reads text. A binary run inside a text is cut and shown as `[binary]`, and the rest of that text is still scanned. Anything unreadable hands the leg to `OnUnscannable`: blocked by default; under `prismaairs.Allow`, the readable text is scanned and the rest passes. This applies to replies too, so **image generation is blocked by default** -- set `OnUnscannable: prismaairs.Allow` for image apps. Embedding and rerank replies hold no text: they are skipped and logged (`skipped-embedding`, `skipped-rerank`).

**Tool calls as tool events.** Each tool call the model writes -- `Converse` `toolUse`, Messages-API `tool_use`, chat-completions `tool_calls` and `function_call` (with their arguments decoded), and tool calls with `parameters` -- is also scanned as a `tool_event`: `ecosystem` `mcp`, `method` `tools/call`, `server_name` from `ToolServerName`, `tool_invoked` the tool name, and `input` the arguments as decoded JSON text; arguments too long for one scan go as several tool events, one per chunk, each with the same metadata. Tool events get the checks AIRS runs on tool input, prompt injection included, so the arguments a model writes are checked before a tool runs them; the reply scan still carries them for the leak checks. Every tool event is sent even when the reply scan blocks, so each tool call gets its own verdict; when a tool call is blocked, its verdict is the one the block reports. A block follows the response leg's block behaviour, with `BlockedError.ToolName` set. Turn `ScanToolCalls` off only where a gateway or agent seat already scans the tools. It works whether or not `ScanResponse` is on.

**Streamed replies.** With `StreamMode: prismaairs.StreamObserve` (the default), events reach your code as they arrive; the middleware assembles the reply (text and tool calls) and scans it when the stream ends. Events from the one that reports completion onwards (`messageStop` and `metadata`, or the final chunk of a response stream) are held until the verdict, so a block ends the stream after the last content event and before completion: the event channel closes, and the stream's `Err` returns an error that `errors.As` resolves to `*BlockedError`. An agent loop that waits for the stop reason never runs the tool calls of a blocked reply. With `StreamMode: prismaairs.StreamHold`, every event is held until the verdict, so nothing is shown before it, at the cost of the time to the first token. Under `OnBlock: prismaairs.BlockRespond`, a blocked stream ends with a notice and `stopReason: "content_filtered"` instead of an error (`ConverseStream`), or with a `{"prisma_airs_blocked": true, "message": ...}` chunk (`InvokeModelWithResponseStream`).

**Masking.** With `ApplyMaskedData: true`, a reply whose verdict carries a masked copy is written back when it was one scan, the verdict is not degraded, DLP is the only detection, and every masked character falls in top-level reply text: `Converse` text blocks, each in place, and the text members of `InvokeModel` replies, written back in their own dialect. A masked copy that cannot be applied never lets the reply through in clear: a `block` verdict whose copy cannot be applied -- a reply scanned in several chunks, a streamed reply, a verdict with other detections -- keeps the verdict's own category, and a blocked tool call reports its own verdict; a copy that does not map back to the reply text -- a masked character in tool arguments, reasoning or citations -- withholds the reply with category `mask_unappliable`, and so does an `allow` verdict carrying a copy that cannot be applied. A reply that also carries its text where masking cannot rewrite it -- a choice's `logprobs` or a message's `audio` transcript (Chat Completions style), a generation's `token_likelihoods`, a completion's `tokens`, a text reply's `citations` or `chat_history`, a guardrail trace (`amazon-bedrock-trace` in an `InvokeModel` body, `trace` in `Converse`), or the `additionalModelResponseFields` of `Converse` -- is withheld as `mask_unappliable` too, whether or not that member holds the sensitive data (a null or empty member does not count), and the log line names the member. The log says `masked` only when the write-back happened. Tool arguments are never rewritten, and `stopReason` is never touched. The prompt is never masked: a DLP hit there follows the verdict.

**Two blocking styles.** `OnBlock: prismaairs.BlockRaise` (default) returns a `*BlockedError` carrying the leg, category, scan id, transaction id, operation, tool name (for a tool call) and full verdict -- recover it with `errors.As`; it travels inside the SDK's standard `*smithy.OperationError` wrapper. `OnBlock: prismaairs.BlockRespond` delivers a well-formed response instead -- a `content_filtered` Converse reply (or a JSON body for `InvokeModel`) whose text states the block, with the verdict attached to the output's `ResultMetadata` (read it with `prismaairs.GetBlockInfo`) -- for callers that cannot be taught a new error type. Two exceptions, both from the SDK's types: a prompt-leg block on `ConverseStream`, `InvokeModelWithResponseStream` or `StartAsyncInvoke` always returns `*BlockedError` (a stream output's event stream field is unexported, so no well-formed substitute can be built, and an async invocation has no reply to shape), and a response-leg block of a stream ends the stream as described above.

**Error responses pass through.** An AWS error (throttle, auth failure, validation error) carries no model output; the middleware steps aside so the SDK returns the genuine error instead of masking it with a scan verdict.

**Fail-closed by default.** Missing credentials, an unreachable or slow AIRS API, HTTP 5xx and 429, an answer without an `allow` or `block` action, and unreadable content all block unless `OnError: prismaairs.Allow` / `OnUnscannable: prismaairs.Allow` is chosen explicitly. A request AIRS refuses -- any other HTTP status, such as 400, 413, a redirect, or 401 and 403 for a revoked key -- and a request that cannot be encoded **always block**, whatever `OnError` says, because content can provoke them. The API key is read without the white space around it (a key file saved with CRLF line ends); a key that still holds a control character cannot be sent in a header, so it is refused, which blocks whatever `OnError` says, and the errors of a scan, logged or returned, show a placeholder wherever the key would appear. A malformed body or reply the walker cannot read is unreadable and follows `OnUnscannable` -- extraction never panics out of your `Converse` or `InvokeModel` call.

## Logging

One line per scan leg through the standard `log` package, plus one per tool call scanned as a tool event (`"scan": "tool_event"`, with the tool name), carrying the operation name, `transaction_id`, detection flags, latency, and where it applies the number of chunks and of turns answered from the verdict cache:

```
2026/12/18 14:05:12 prisma_airs {"action":"block","category":"malicious","detected":{"prompt_detected":["injection"]},"leg":"prompt","ms":522.4,"operation":"Converse","scan_id":"...","transaction_id":"b7dd..."}
2026/12/18 14:05:40 prisma_airs {"action":"allow","cache_hits":3,"leg":"prompt","ms":0,"note":"every part was scanned before","operation":"Converse","transaction_id":"c41a..."}
```

Actions: `allow`, `block`, `error` (with `"refusal": true` when AIRS refused the request), `unscannable`, `too_large`, `masked`, `mask-unappliable`, `skipped-embedding`, `skipped-rerank`, `skipped-stream` (a stream closed before it ended), and `skipped-operation` (`InvokeModelWithBidirectionalStream`).

## Testing

```bash
# Offline suite: the SDK's real middleware stack with its HTTP client stubbed, no network, no credentials
go test ./...

# Core checks against the live AIRS API -- no AWS account or credentials
./scripts/validate.sh            # or: go run ./scripts/validate

# Also run real Bedrock round trips (needs AWS credentials, model access, and a model id)
BEDROCK_MODEL_ID=... ./scripts/validate.sh --bedrock
```

The offline suite drives a real `bedrockruntime` client: requests are serialized and signed with placeholder credentials by the SDK's own stack, and Bedrock replies (event streams included) are read by the SDK's own deserializers; Prisma AIRS answers are recorded answers of the live API. It also runs the language-neutral vectors shared by the AWS integrations (`prismaairs/testdata/vectors.json`).

The core live run proves: injection blocked before signing (through a real client whose placeholder credentials would fail if the request were ever sent, with `*BlockedError` recovered through `errors.As`), the shaped-response block style, the `InvokeModel` dialects (key-named, type-tagged with the attack nested in a `tool_result`, chat-completions tool and system messages, participant names, `*prompt` members), the unknown-dialect fallback read in place, system-role messages, prompt variables, search-result titles, text documents, a card number written after an escaped line break, `StartAsyncInvoke`, an image-generation body blocked without a scan, the verdict cache, per-call session ids, a refused key blocking under `OnError: prismaairs.Allow`, fail-closed behavior with an unreachable endpoint, and session-id echo. Its reply checks -- a model-written tool call scanned as a tool event, a masked reply written back in place, a masked secret in tool arguments withheld, a streamed reply blocked before completion and held under `StreamHold`, an embedding reply skipped -- serve a fixed model reply from a local HTTP stub, so they too need no AWS account. `--bedrock` adds real round trips, attached at the `aws.Config` level to prove the fleet-wide seam: a reply scan and a streamed reply, with the model id from `BEDROCK_MODEL_ID`.

## Limitations

- **Five operations.** `Converse`, `ConverseStream`, `InvokeModel`, `InvokeModelWithResponseStream` and `StartAsyncInvoke` are covered; other `bedrock-runtime` operations (token counting, guardrail calls, async-invocation lookups) carry no generation and are left untouched. `InvokeModelWithBidirectionalStream` (two-way voice streams) passes unscanned: its audio cannot be read as text, and each such call is logged as `skipped-operation`.
- **Paths no SDK hook sees.** The Chat Completions, Responses and Messages APIs of `bedrock-runtime` (and `bedrock-mantle`) called with their own HTTP clients rather than this SDK, any other HTTPS call to Bedrock, clients the middleware is not attached to, other processes, and other languages. For enforcement outside your own processes, combine an enforced Bedrock guardrail for AWS's own checks with a gateway seat that routes model traffic through Prisma AIRS.
- **Content that is not text.** Images, audio, video and binary content follow `OnUnscannable`, because AIRS reads text.
- **Streams in observe mode.** Text is shown before the verdict; a block ends the stream, but cannot take back what was shown. A consumer that stops reading before the end has seen events that are never scanned (logged as `skipped-stream`), and one that runs a tool as soon as its block ends (before the stream completes) runs it before the verdict. Use `StreamMode: prismaairs.StreamHold` where that matters.
- **Prompt Management templates.** For a `Converse` call on a prompt ARN, the template managed in Prompt Management lives in AWS and is not visible to the middleware; its `PromptVariables` and any appended messages are scanned.
- **Assistant-role turns and tool specifications are not scanned.** Assistant turns replayed from a datastore, constructed by the application, or appended after a streamed reply are delivered to the model unscanned, as is `ToolConfig`. Prior assistant turns are covered where they were produced through this same protected client.
- **Masking writes only into top-level reply text**, as described under Masking; everything else withholds the reply, and so does a reply that holds another copy of its text (token log probabilities, a transcript, cited spans, a guardrail trace).
- **Copies of the reply's text** -- token log probabilities and token lists, token likelihoods, the spans citations quote from the reply, a returned chat history and guardrail traces -- are not scanned separately, because the text they repeat is scanned.
- **Per-call values need the call's context.** `WithSessionID` and `WithAppUser` apply to calls made with the returned context (and the streams they open); a context that does not carry them falls back to the client's `SessionID` and `AppUser`.
- **The verdict cache** lets a profile edited in Strata Cloud Manager take up to 10 minutes to apply to text already allowed.
- **This client only.** The middleware protects clients it is registered on (or built from a protected `aws.Config`).
- **Latency.** Two legs per round trip, plus one scan per tool call the model writes and one per chunk of long text, in sequence; each scan is capped by `Timeout` (default 10 s), with timeouts following the `OnError` posture. Turns answered by the verdict cache cost no scan. A scan answer is read up to 10 MB; a longer one is an unreadable answer and follows `OnError`.

## Resources

- [Prisma AIRS API Reference](https://pan.dev/airs/)
- [Prisma AIRS scan API endpoints by region](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/)
- [Amazon Bedrock Runtime API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_Operations_Amazon_Bedrock_Runtime.html)
- [Customizing the AWS SDK for Go v2 client requests with middleware](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/middleware.html)
- [Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com)
