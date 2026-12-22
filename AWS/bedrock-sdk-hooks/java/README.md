# Amazon Bedrock Java SDK Interceptor Integration with Prisma AIRS

An `ExecutionInterceptor` for the AWS SDK for Java v2 that scans the Amazon Bedrock model calls made through a protected client with Palo Alto Networks Prisma AI Runtime Security (AIRS): `Converse`, `ConverseStream`, `InvokeModel`, `InvokeModelWithResponseStream` and `StartAsyncInvoke` -- including calls a framework (LangChain4j, Spring AI, an agent SDK) makes on the application's behalf through a client you protect. A blocked prompt never leaves the process: the request is intercepted **before it is marshalled, signed, or sent**, so nothing reaches AWS and nothing is billed.

One interceptor class plus one exception type, depending only on `software.amazon.awssdk:bedrockruntime`: the interceptor reads and writes JSON with its own strict reader and writer (Java standard library), so the integration adds **zero third-party dependencies**.

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | ✅ | Every covered call through the client is scanned pre-flight -- system prompt, prompt variables and every message but the assistant's, in every body dialect; a blocked prompt is never marshalled, signed, sent, or billed |
| Response | ✅ | `Converse` and `InvokeModel` replies are scanned (and can be withheld, replaced or DLP-masked) before the application sees them |
| Streaming | ⚠️ | On the async client, `ConverseStream` and `InvokeModelWithResponseStream` replies are assembled and scanned when the stream ends: events pass through as they arrive, the event that reports completion is held until the verdict, and a block ends the stream with an error in its place. `StreamMode.HOLD` holds every event until the verdict |
| Pre-tool call | ✅ | Each tool call the model writes is scanned as a `tool_event` (`tools/call`) before the application receives the reply, on top of the reply scan; a block withholds the whole reply (`scanToolCalls`, on by default). In streams, see **Streamed replies** under [Configuration](#configuration) |
| Post-tool call | ⚠️ | A tool result is scanned as prompt content on the next request that carries it, before the model reads it (injection and DLP checks both apply); it gets a prompt verdict, not a `tool_event` verdict |

## Architecture

**Where it stands**

```mermaid
flowchart LR
    APP["Application code"]
    FW["Framework / agent SDK<br/>calls made on your behalf"]
    subgraph client["BedrockRuntimeClient / BedrockRuntimeAsyncClient"]
        HOOK["PrismaAirsInterceptor<br/>beforeExecution &middot; modifyResponse<br/>modifyAsyncHttpResponseContent"]
    end
    AIRS["Prisma AIRS<br/>/v1/scan/sync/request"]
    BR["Amazon Bedrock"]
    APP --> HOOK
    FW --> HOOK
    HOOK <-. "scan prompt&nbsp;&middot;&nbsp;scan reply&nbsp;&middot;&nbsp;scan tool calls" .-> AIRS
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
    participant SDK as AWS SDK for Java
    participant A as Prisma AIRS
    participant AWS as Amazon Bedrock

    APP->>SDK: converse / invokeModel
    SDK->>A: beforeExecution: scan the prompt (turns not seen before, in chunks)
    alt action = block
        A-->>SDK: block verdict
        SDK-->>APP: throw PrismaAirsBlockedException
        Note over AWS: request never marshalled, never signed, never sent, never billed
    else action = allow
        A-->>SDK: allow
        SDK->>AWS: marshal + sign + send (the SDK's normal pipeline, retries intact)
        AWS-->>SDK: reply
        SDK->>A: modifyResponse: scan the reply (newest user turn as context)<br/>and each tool call the model wrote, as a tool event
        alt any scan blocks
            A-->>SDK: block verdict
            SDK-->>APP: throw from afterExecution / CONTENT_FILTERED substitute
        else allow
            A-->>SDK: allow
            SDK-->>APP: reply (masked in place, if the profile masks DLP hits and masking is on)
        end
    end
```

## Why this seat

Bedrock Guardrails can be enforced for a whole AWS account or organization, and then apply to every inference call with no request parameter. This interceptor adds what a guardrail does not: Prisma AIRS detections with the security profile, policy and logs managed in Strata Cloud Manager -- one policy across clouds and model providers -- DLP masking, model-written tool calls scanned as tool events, and a block inside the process before the request is signed, so a blocked call is never billed. The two compose: run the interceptor on top of an enforced guardrail.

Java goes further than the other three SDKs in this family in one respect: registration with no code at all. Besides per-client registration, the SDK checks every jar on the classpath for a resource file named

```
software/amazon/awssdk/global/handlers/execution.interceptors
```

and registers every interceptor listed in it on **every AWS SDK client in the JVM** -- every service, every team, every framework, every future code path. Put the interceptor on the classpath and nobody has to remember anything at any client-construction site.

The interception uses the SDK's own extension seams, not bytecode tricks or wrappers -- verified against the SDK sources in [`seam-notes.md`](./seam-notes.md):

- `beforeExecution` runs before the request pipeline exists -- before marshalling, before auth-scheme and endpoint resolution, before `SigningStage`, outside the retry loop. An exception thrown there reaches the caller **unchanged** and aborts the call before any credential is touched or any byte leaves the JVM.
- `modifyResponse` may **replace** the unmarshalled response object; whatever it returns is what the caller receives. It runs only for successful HTTP responses, so AWS's own errors surface untouched.
- `modifyAsyncHttpResponseContent` may wrap the async client's response body. For the two streaming operations the interceptor wraps the event stream: it reads each event as it passes and scans the assembled reply when the stream ends.

## Setup

### Prerequisites

- Prisma AIRS API key and security profile ([Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com), **AI Security > API Applications**)
- Java 17+ and Maven, with `software.amazon.awssdk:bedrockruntime` on the classpath (tested with 2.53.2)

### Installation

Copy [`PrismaAirsInterceptor.java`](./src/main/java/com/paloaltonetworks/prismaairs/PrismaAirsInterceptor.java) and [`PrismaAirsBlockedException.java`](./src/main/java/com/paloaltonetworks/prismaairs/PrismaAirsBlockedException.java) into your project (or `mvn install` this module and depend on `com.paloaltonetworks.prismaairs:prisma-airs-bedrock-interceptor`), then register the interceptor -- per client:

```java
BedrockRuntimeClient bedrock = BedrockRuntimeClient.builder()
    .overrideConfiguration(o -> o.addExecutionInterceptor(
        PrismaAirsInterceptor.builder().appName("support-chat").build()))
    .build();

bedrock.converse(...);   // scanned, both directions
```

or globally, so that **every client in the JVM is protected without touching any construction site**: add a resource file `src/main/resources/software/amazon/awssdk/global/handlers/execution.interceptors` containing one line:

```
com.paloaltonetworks.prismaairs.PrismaAirsInterceptor
```

The SDK instantiates it via the default constructor; configuration then comes entirely from the environment variables below. (Use one path or the other -- registering both would scan every call twice.)

### Configure environment

| Variable | Required | Description |
|----------|----------|-------------|
| `PRISMA_AIRS_API_KEY` | yes | API key from Strata Cloud Manager. White space around it is ignored (a `.env` saved with CRLF, a secret file that ends in a newline); a key that still holds a control character is refused and the call blocks whatever `onError` says (a missing key follows `onError`); the key never appears in a log line or an error |
| `PRISMA_AIRS_PROFILE_NAME` | yes | AIRS security profile name (or set `profileName`/`profileId` on the builder) |
| `PRISMA_AIRS_URL` | no | The scan host of your deployment profile's region, from the [pan.dev endpoint list](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/): US `https://service.api.aisecurity.paloaltonetworks.com` (the default), EU (Germany) `https://service-de.api.aisecurity.paloaltonetworks.com`, and the other regions listed there. A key used against another region's host fails every scan. HTTPS enforced, redirects refused |

### Verify

```bash
cp examples/env.example .env   # fill in, then:  set -a; source .env; set +a
scripts/validate.sh
```

Live-API checks that need **no AWS credentials**: a blocked call aborts inside the SDK before signing, so the whole block path is proven through a real client with placeholder credentials. See [Testing](#testing).

## Configuration

```java
PrismaAirsInterceptor.builder()
    .appName("support-chat")          // -> metadata.app_name = "AWS-Bedrock-support-chat"
    .profileName(null)                // overrides PRISMA_AIRS_PROFILE_NAME
    .profileId(null)                  // AI profile UUID; name or id must resolve
    .sessionId(null)                  // default session id; per call: the SESSION_ID execution attribute
    .appUser(null)                    // default end-user identity; per call: the APP_USER execution attribute
    .onBlock(OnBlock.RAISE)           // RAISE PrismaAirsBlockedException | RESPOND with a shaped block reply
    .onVerdict(null)                  // BiConsumer<String, JsonNode> observer for every scan
    .onError(Posture.BLOCK)           // BLOCK | ALLOW when AIRS is unreachable, slow, or answers 5xx / 429
    .onUnscannable(Posture.BLOCK)     // BLOCK | ALLOW for content that cannot be read as text
    .strictVerdict(false)             // treat detection-service timeout/error as onError
    .applyMaskedData(false)           // write DLP-masked text back into the reply where it maps exactly
    .scanPrompt(true)
    .scanResponse(true)               // replies, streamed ones included
    .scanToolCalls(true)              // also scan each tool call the model writes as a tool event
    .toolServerName("bedrock-tools")  // server_name of those tool events
    .streamMode(StreamMode.OBSERVE)   // OBSERVE | HOLD for streamed replies
    .chunkChars(20000)                // longest text per scan request (1,000 to 90,000)
    .timeout(Duration.ofSeconds(10))  // per scan request, headers and body together
    .endpoint(null)                   // overrides PRISMA_AIRS_URL; HTTPS enforced
    .build()
```

**Per-call session and user.** A server usually shares one client across many users and conversations, so `session_id` and `app_user` can be set per call as execution attributes on the request. They win over the builder's values, which are the per-client defaults, and they work with classpath auto-discovery too:

```java
bedrock.converse(r -> r.modelId(modelId).messages(messages)
    .overrideConfiguration(o -> o
        .putExecutionAttribute(PrismaAirsInterceptor.SESSION_ID, conversationId)
        .putExecutionAttribute(PrismaAirsInterceptor.APP_USER, userEmail)));
```

**Long values are shortened.** AIRS refuses a scan whose `app_name`, `app_user`, `ai_model`, `session_id` or `transaction_id` is longer than 100 UTF-8 bytes, and a refusal blocks, so a longer value (an IAM role ARN with a path, a long user id or model ARN) is sent as its first 83 bytes, cut between characters, then `~` and the first 16 hex digits of its SHA-256: still readable, and the hash suffix keeps distinct values distinct.

**What gets scanned.** The prompt leg covers the system prompt, `promptVariables` (in name order) and **every message whose role is not `assistant`** -- `user`, `system`, `developer`, `tool`, and any role added later -- in `Converse` and in every `InvokeModel` dialect. Content blocks are read by kind: `text`; `guardContent` text; `toolResult` text and JSON (a text that holds JSON is read in place); `toolUse` name and arguments; documents with a text source (name, context and text); `searchResult` title, source and passages; citations (the generated text, title, source, cited passages, and web URL and domain); reasoning text; and the tool names of `toolAddition` and `toolRemoval`. A well-formed `cachePoint` carries no content and is neither read nor flagged; redacted reasoning is ciphertext only the model provider reads, and is skipped. Content blocks and their members are an allowlist: a block or member this release does not know is unreadable and follows `onUnscannable`, while the members it knows beside it are still read. Assistant-role turns, `toolConfig`, `outputConfig` and inference parameters are not scanned: they are the application's own configuration and earlier output, not new content.

`InvokeModel` bodies are model-family dialects rather than one schema. The interceptor reads the Messages-API dialect (typed blocks, including documents, search results and tool results); the chat-completions dialect (system, developer and tool messages and participant names; replies by `choices`, with content, reasoning, refusals, audio transcripts, tool and function calls with their arguments, and URL citations); bodies with a `message` and a chat history (preamble, documents, user and tool turns, tool results; replies by their text, tool calls and search queries); image and video generation (`taskType` text prompts); embedding inputs (`texts`, `inputs`); `inputText` bodies; and `prompt` bodies (with every other string member whose name ends in `prompt`). A body that matches several dialects has each of them read. A body that matches none is scanned as its text, read the same way. On the reply leg, a streamed audio transcript is read with its pieces joined in order, and the search queries of a text reply and the `additionalModelResponseFields` of a `Converse` reply (streamed ones included) are read as the strings they hold, an object's members in name order. `StartAsyncInvoke` has its `modelInput` read like an `InvokeModel` body; it has no response leg, since its output goes to S3. `metadata.ai_model` is stamped from the request's model id on every scan, and `transaction_id` is generated per call, shared by all of its scans, and echoed in the verdict.

**JSON escapes are read before a scan.** Prisma AIRS reads a text exactly as it is written. The interceptor gives it the text as a model reads it: JSON is read in place (`\uXXXX` and `\/` written as the characters they stand for, and a space after an escaped line break, so the next word stands free), and the places around escapes are read once more; terminal colour codes are read out of the text the same way. JSON the interceptor writes itself -- tool arguments, JSON tool results -- is written the same way, with non-ASCII characters as they are, and so is the scan request. The reading is public as `PrismaAirsInterceptor.AirsText` (`decodeJsonText`, `jsonTextForAirs`, `textForAirs`, `readForAirs`, `chunks`), the same reading the other integrations of this family use.

**History is scanned once.** Each turn (the system prompt, a prompt variable, a message) is a segment. A verdict cache per interceptor instance remembers the segments that came back as a clean allow -- not degraded, nothing masked -- for 10 minutes, at most 4,096 of them, keyed by the API key, endpoint, profile and text; only the other segments are sent, so a long conversation does not grow the scans. Blocked text is never cached: it is scanned again on every call. The response leg sends the newest user turn alone as context, cut to 2,000 characters and 10 URLs.

**Size limits.** A scan request is at most 2 MB and 100 URLs, and AIRS scans only the last item of its contents. The interceptor sends long text as several requests of at most `chunkChars` characters (20,000 by default; each window overlaps the next by 256 characters) and 100 URLs (90 on the response leg, which carries the context), and any blocked chunk blocks the leg. A leg longer than 21 windows as written, or needing more than 29 requests once read, is `too_large`: it is blocked without being sent, whatever `onUnscannable` says.

**Content that is not text.** Images, video, audio (a reply's audio data too; its transcript is scanned), documents with bytes or S3 sources, image-generation replies, and binary runs (1,024 or more base64 characters, a data URI, NUL bytes) cannot be read as text, because AIRS reads text. A binary run inside a text is cut and shown as `[binary]`, and the rest of that text is still scanned. Anything unreadable hands the leg to `onUnscannable`: blocked by default; under `ALLOW`, the readable text is scanned and the rest passes. This applies to replies too, so **image generation is blocked by default** -- set `onUnscannable(Posture.ALLOW)` for image apps. Embedding and rerank replies hold no text: they are skipped and logged (`skipped-embedding`, `skipped-rerank`). Two-way voice streams (`InvokeModelWithBidirectionalStream`) carry audio both ways: they are not scanned, and each call logs one `skipped-operation` line.

**Tool calls as tool events.** Each tool call the model writes -- `Converse` `toolUse`, Messages-API `tool_use`, chat-completions `tool_calls` and `function_call` (with their arguments decoded), and tool calls with `parameters` -- is also scanned as a `tool_event`: `ecosystem` `mcp`, `method` `tools/call`, `server_name` from `toolServerName`, `tool_invoked` the tool name, and `input` the arguments as decoded JSON text. Tool events get the checks AIRS runs on tool input, prompt injection included, so the arguments a model writes are checked before a tool runs them; the reply scan still carries them for the leak checks. Every tool event is sent even when the reply scan blocks, so each tool call gets its own verdict; when a tool call is blocked, its verdict is the one the block reports. A block follows the response leg's block behaviour. Tool calls keep these rules with `scanResponse(false)`: a call whose arguments cannot all be read as text, or a reply that cannot be read at all, follows `onUnscannable`, and a call over the size limits is `too_large`. Turn `scanToolCalls` off only where a gateway or agent seat already scans the tools.

**Streamed replies.** The two streaming operations exist only on the async client. With `StreamMode.OBSERVE` (the default), events reach your handler as they arrive; the interceptor assembles the reply (text and tool calls) and scans it when the stream ends. The event that reports completion (`messageStop`, or the chunk that carries the stop reason) and everything after it are held until the verdict, so a block ends the stream with `PrismaAirsBlockedException` after the last content event and before completion; an agent loop that waits for the stop reason never runs the tool calls of a blocked reply. With `StreamMode.HOLD`, every event is held until the verdict, so nothing is shown before it, at the cost of the time to the first token. Under `OnBlock.RESPOND`, a blocked stream ends with a notice and `stopReason` `content_filtered` instead of an error (`ConverseStream`), or with a `{"prisma_airs_blocked": true, "message": ...}` chunk (`InvokeModelWithResponseStream`).

**Masking.** With `applyMaskedData(true)`, a reply whose verdict carries a masked copy is written back when it was one scan, the verdict is not degraded, DLP is the only detection, and every masked character falls in top-level reply text: `Converse` text blocks, each in place, and the text members of `InvokeModel` replies, written back in their own dialect. Anything else -- a masked character in tool arguments, reasoning or citations, a reply scanned in several chunks, a streamed reply -- withholds the reply with category `mask_unappliable`, and the log says `masked` only when the write-back happened. A reply that also carries its text where masking cannot rewrite it -- a choice's `logprobs` or a message's `audio` transcript (Chat Completions style), a generation's `token_likelihoods`, a completion's `tokens`, a text reply's `citations` or `chat_history`, a guardrail trace (`amazon-bedrock-trace` in an `InvokeModel` body, `trace` in `Converse`), or the `additionalModelResponseFields` of `Converse` -- is withheld as `mask_unappliable` too, whether or not that member holds the sensitive data (a null or empty member does not count), and the log line names the member. Tool arguments are never rewritten, and `stopReason` is never touched. The prompt is never masked: a DLP hit there follows the verdict.

**Two blocking styles.** `OnBlock.RAISE` (default) throws `PrismaAirsBlockedException` carrying the leg, category, scan id, and transaction id -- on the prompt leg it is thrown from `beforeExecution` (nothing signed, nothing sent), and on the response leg from `afterExecution`, which sits outside the SDK's retry loop and response handler so it is never retried on either client. On the sync client it arrives unwrapped. `PrismaAirsBlockedException` extends `SdkClientException` so that the **async** client delivers the same type: the async pipeline funnels every failure through `ThrowableUtils.asSdkException`, which returns an `SdkException` unchanged, and when the SDK rebuilds a failure to add its attempt count the exception keeps its type -- so `CompletableFuture` callers unwrap one `CompletionException` and get the typed exception, not a generic transport error. `retryable()` is `false`: a policy block is a decision, not a transport fault. One consequence for caller code: because the exception is an `SdkException` subtype, `catch (PrismaAirsBlockedException e)` must come **before** any `catch (SdkException e)` / `catch (SdkClientException e)` -- the reverse order does not compile -- and async callers should unwrap one `CompletionException` and test `getCause() instanceof PrismaAirsBlockedException`. `OnBlock.RESPOND` replaces a blocked **response** with a well-formed reply instead -- a `CONTENT_FILTERED` `ConverseResponse` (or a JSON body for `InvokeModel`, or the stream endings above) whose text states the block -- for callers that cannot be taught a new exception. `ExecutionInterceptor` has no seam that can short-circuit the HTTP call with a synthetic response, so a blocked **prompt** still raises even in RESPOND mode -- throwing is the only abort that prevents signing and transmission (verified in [`seam-notes.md`](./seam-notes.md)). Besides a verdict's category, a block can carry one of the interceptor's own: `unscannable`, `too_large`, `mask_unappliable`, or `airs_error` (no usable verdict, or a request AIRS refused).

**Error responses pass through.** An AWS error (throttle, auth failure, validation error) carries no model output; the SDK routes it through its error handler without ever invoking the response-scanning hooks, so the genuine AWS exception surfaces instead of being masked by a scan verdict -- structurally, with zero code in this integration.

**Fail-closed by default.** Missing credentials, an unreachable or slow AIRS API, HTTP 5xx and 429, an answer larger than 10 MB, an answer without an `allow` or `block` action, and unreadable content all block unless `onError(ALLOW)` / `onUnscannable(ALLOW)` is chosen explicitly. A request AIRS refuses -- any other HTTP error, such as 400, 413, or 401 and 403 for a revoked key -- **always blocks**, whatever `onError` says, because content can provoke it. A malformed body or reply the walker cannot read is unreadable and follows `onUnscannable` -- extraction never raises out of your `converse()` or `invokeModel()` call.

## Logging

One line per scan leg (and one per tool event) on the `java.util.logging` logger named `prisma_airs`, `INFO` for allows and neutral outcomes (masking applied, skipped embeddings, rerank results and two-way streams, unscannable content under the `ALLOW` posture) and `WARNING` for blocks and errors, carrying the operation name, `transaction_id`, detection flags, the number of scans and cache hits, and latency:

```
WARNING: prisma_airs {"leg":"prompt","action":"block","transaction_id":"b7dd...","ms":522.4,"operation":"Converse","category":"malicious","scan_id":"...","detected":{"prompt_detected":["injection"]},"cache_hits":2,"scans":1}
```

## Testing

```bash
# Offline suite: the SDK's real interceptor chain with stubbed HTTP clients, no network, no credentials
mvn test

# Core checks against the live AIRS API -- no AWS account or credentials
scripts/validate.sh

# Also run real Bedrock round trips (needs AWS credentials, model access, and the model ids below)
BEDROCK_MODEL_ID=... scripts/validate.sh --bedrock
```

The offline suite drives real SDK clients, sync and async: requests are marshalled and signed with placeholder credentials, Bedrock replies (event streams included) are unmarshalled by the SDK's own code, and Prisma AIRS is a local HTTPS stub that answers with recorded answers of the live API. It also runs the language-neutral vectors shared by the AWS integrations (`src/test/resources/vectors.json`).

The core live run proves: injection blocked before signing (through a real client whose placeholder credentials would fail if the request were ever sent), the documented RESPOND-mode prompt-leg behavior, the `InvokeModel` dialects, the unknown-dialect fallback, injections in the `system` field, an earlier user turn, a system-role message, a chat-completions tool message, a participant name, prompt variables, a search-result title and a text document, card numbers after an escaped line break and inside a terminal colour code, `StartAsyncInvoke`, binary content failing closed without a scan (and the text beside it still scanned under `ALLOW`), the size cap, the verdict cache, per-call session ids, fail-closed behavior with an unreachable endpoint, and session-id echo. A response-leg section feeds the real client canned model replies through its HTTP client (no AWS call), so the reply scan meets live verdicts: a model-written tool call scanned as a tool event, a secret in tool arguments never delivered under masking, masking in place, an image-generation reply following `onUnscannable`, and a streamed reply scanned when it ends. `--bedrock` adds real round trips: a reply scan, a streamed reply, and (with `BEDROCK_EMBED_MODEL_ID`) an embedding reply skipped. Run it once per security profile: a profile that masks data and one that blocks it answer the masking checks differently, and each check says which it saw. The blocked-injection checks pass only on a real verdict category -- a fail-closed `airs_error` block (dead key, unreachable endpoint) reports failure with a hint instead of a hollow PASS.

## Limitations

- **Five operations.** `Converse`, `ConverseStream`, `InvokeModel`, `InvokeModelWithResponseStream` and `StartAsyncInvoke` are covered; other `bedrock-runtime` operations (token counting, guardrail calls) carry no generation and are left untouched.
- **Two-way voice streams are not scanned.** `InvokeModelWithBidirectionalStream` carries audio both ways; each call is logged as `skipped-operation` and passes.
- **Paths no SDK hook sees.** The Chat Completions, Responses and Messages APIs of `bedrock-runtime` called with their own HTTP clients rather than the AWS SDK, any other HTTPS call to Bedrock, frameworks that build clients this interceptor is not registered on, other processes and other languages. For enforcement outside your own processes, combine an enforced Bedrock guardrail for AWS's own checks with a gateway seat that routes model traffic through Prisma AIRS.
- **Content that is not text.** Images, audio, video and binary content follow `onUnscannable`, because AIRS reads text.
- **Streams in observe mode.** Text is shown before the verdict; a block ends the stream, but cannot take back what was shown. A consumer that stops reading before the end has seen events that are never scanned, and one that runs a tool as soon as its block ends (before the stream completes) runs it before the verdict. Use `StreamMode.HOLD` where that matters.
- **Prompt Management templates.** For a `Converse` call on a prompt ARN, the template managed in Prompt Management lives in AWS and is not visible to the interceptor; its `promptVariables` and any appended messages are scanned.
- **Assistant-role turns and tool specifications are not scanned.** Assistant turns replayed from a datastore, constructed by the application, or appended after a streamed reply reach the model unscanned, as do the tool specifications in `toolConfig` (names, descriptions, input schemas). Prior assistant turns are covered where they were produced through this same protected client. Where that history is attacker-influenced, scan it before you hand it to the client.
- **Masking writes only into top-level reply text**, as described under Masking; everything else withholds the reply, and so does a reply that holds another copy of its text (token log probabilities, a transcript, cited spans, a guardrail trace).
- **Copies of the reply's text** -- token log probabilities and token lists, token likelihoods, the spans citations quote from the reply, a returned chat history and guardrail traces -- are not scanned separately, because the text they repeat is scanned.
- **The response leg runs on the async client's event loop.** `ExecutionInterceptor.modifyResponse` has a synchronous return type and no async variant, so the scan HTTP calls run to completion inside it; the end-of-stream scan of a streamed reply runs where the stream completes. On `BedrockRuntimeAsyncClient` both run on the Netty channel's event loop, which is shared (`2 x cores` threads by default) with every other in-flight request on that client -- so a slow AIRS round trip head-of-line-blocks unrelated calls, and the Netty timers that would catch it are scheduled on the very loop that is parked. Async deployments should give the client a dedicated, generously sized `SdkEventLoopGroup` (`NettyNioAsyncHttpClient.builder().eventLoopGroup(...)`), keep `timeout(...)` short, or set `scanResponse(false)` and accept losing response-leg coverage. The sync client is unaffected: the scan runs on the caller's own thread.
- **This JVM only.** Per-client registration protects the clients it is added to; classpath auto-discovery protects every client in the JVM.
- **The verdict cache** lets a profile edited in Strata Cloud Manager take up to 10 minutes to apply to text already allowed.
- **Latency.** Two legs per round trip, plus one scan per tool call the model writes and one per chunk of long text, in sequence; each scan is bounded by `timeout(...)` (default 10 s) over the whole exchange, headers and body, with timeouts following the `onError` posture. Turns answered by the verdict cache cost no scan. Scan responses larger than 10 MB are not read and follow `onError`.

## Resources

- [Prisma AIRS API Reference](https://pan.dev/airs/)
- [Prisma AIRS scan API endpoints by region](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/)
- [Amazon Bedrock Runtime API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_Operations_Amazon_Bedrock_Runtime.html)
- [AWS SDK for Java v2 ExecutionInterceptor](https://sdk.amazonaws.com/java/api/latest/software/amazon/awssdk/core/interceptor/ExecutionInterceptor.html)
- [Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com)
