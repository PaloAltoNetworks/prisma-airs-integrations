# Amazon Bedrock boto3 Hook Integration with Prisma AIRS

A handler for the botocore event system that scans the Amazon Bedrock model calls made through a protected client with Palo Alto Networks Prisma AI Runtime Security (AIRS): `Converse`, `ConverseStream`, `InvokeModel`, `InvokeModelWithResponseStream` and `StartAsyncInvoke` -- including the calls a framework makes on the application's behalf through a boto3 client you protect (for example the Strands Agents `BedrockModel`). A blocked prompt never leaves the process: the request is intercepted **before it is signed or sent**, so nothing reaches AWS and nothing is billed.

One file, standard library + botocore (which boto3 always brings).

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | ✅ | Every covered call through the client is scanned pre-flight -- system prompt, prompt variables and every message but the assistant's, in every body dialect; a blocked prompt is never signed, sent, or billed |
| Response | ✅ | `Converse` and `InvokeModel` replies are scanned (and can be withheld or masked) before the application sees them |
| Streaming | ⚠️ | `ConverseStream` and `InvokeModelWithResponseStream` replies are assembled and scanned when the stream ends: events pass through as they arrive, and a block ends the stream with an error before it reports completion. `stream_mode="hold"` holds every event until the verdict |
| Pre-tool call | ✅ | Each tool call the model writes is scanned as a `tool_event` (`tools/call`) before the application receives the reply, on top of the reply scan; a block withholds the whole reply (`scan_tool_calls`, on by default). In streams, see **Streamed replies** under [Configuration](#configuration) |
| Post-tool call | ⚠️ | A tool result is scanned as prompt content on the next request that carries it, before the model reads it (injection and DLP checks both apply); it gets a prompt verdict, not a `tool_event` verdict |

## Architecture

**Where it stands**

```mermaid
flowchart LR
    APP["Application code"]
    FW["Framework / agent SDK<br/>calls made on your behalf"]
    subgraph client["boto3 bedrock-runtime client"]
        HOOK["botocore event handlers<br/>before-call &middot; after-call"]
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
    participant B as botocore
    participant A as Prisma AIRS
    participant AWS as Amazon Bedrock

    APP->>B: converse / invoke_model / start_async_invoke
    B->>A: before-call: scan the prompt (turns not already allowed)
    alt action = block
        A-->>B: block verdict
        B-->>APP: raise PrismaAirsBlocked / shaped block response
        Note over AWS: request never signed, never sent, never billed
    else action = allow
        A-->>B: allow
        B->>AWS: sign + send (botocore's normal path, retries intact)
        AWS-->>B: reply (a stream is scanned when it ends)
        B->>A: after-call: scan the reply (newest user turn as context)
        B->>A: each tool call the model wrote, as a tool_event
        alt any block
            A-->>B: block verdict
            B-->>APP: raise / reply withheld
        else allow
            A-->>B: allow
            B-->>APP: reply (masked, if the profile masks DLP hits and masking is on)
        end
    end
```

## Why this seat

Bedrock Guardrails can be enforced for a whole AWS account or organization, and then apply to every inference call with no request parameter. This hook adds what a guardrail does not: Prisma AIRS detections with the security profile, policy and logs managed in Strata Cloud Manager -- one policy across clouds and model providers -- DLP masking, model-written tool calls scanned as tool events, and a block inside the process before the request is signed, so a blocked call is never billed. The two compose: run the hook on top of an enforced guardrail.

The interception uses botocore's own extension seams, not monkey-patching: `before-call` handlers may return a response, which short-circuits the request machinery entirely (no signing, no network, no retry loop), and `after-call` handlers may rewrite the parsed response in place -- the same mechanism botocore itself uses for response post-processing.

## Setup

### Prerequisites

- Prisma AIRS API key and security profile ([Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com), **AI Security > API Applications**)
- Python 3.10+ with boto3 (current boto3 requires 3.10; on AWS Lambda, python3.11 or later)

### Installation

Copy [`prisma_airs_boto3_hook.py`](./prisma_airs_boto3_hook.py) next to your application code and protect the client (or a whole session):

```python
import boto3
from prisma_airs_boto3_hook import protect_client, protect_session

bedrock = protect_client(boto3.client("bedrock-runtime"), app_name="support-chat")

# or: every bedrock-runtime client later created from this session is protected
session = protect_session(boto3.Session(), app_name="support-chat")
```

### Configure environment

| Variable | Required | Description |
|----------|----------|-------------|
| `PRISMA_AIRS_API_KEY` | yes | API key from Strata Cloud Manager |
| `PRISMA_AIRS_PROFILE_NAME` | yes | AIRS security profile name (or pass `profile_name=` / `profile_id=`) |
| `PRISMA_AIRS_URL` | no | The scan host of your deployment profile's region, from the [pan.dev endpoint list](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/): US `https://service.api.aisecurity.paloaltonetworks.com` (the default), EU (Germany) `https://service-de.api.aisecurity.paloaltonetworks.com`, and the other regions listed there. A key used against another region's host fails every scan. HTTPS enforced, redirects refused |

### Verify

```bash
cp examples/env.example .env   # fill in, then:  set -a; source .env; set +a
python3 scripts/validate.py
```

Live-API checks -- **no AWS credentials needed** for the core run: a blocked call short-circuits before signing, so the whole block path is proven through a real client with placeholder credentials. See [Testing](#testing).

## Configuration

```python
protect_client(client,
    app_name="support-chat",      # -> metadata.app_name = "AWS-Bedrock-support-chat"
    profile_name=None,            # overrides PRISMA_AIRS_PROFILE_NAME
    profile_id=None,              # AI profile UUID; name or id must resolve
    session_id=None,              # default session id; per call: scan_context()
    app_user=None,                # default end-user identity; per call: scan_context()
    on_block="raise",             # "raise" PrismaAirsBlocked | "respond" with a shaped block reply
    on_verdict=None,              # callable(leg, verdict) observer for every scan
    on_error="block",             # "block" | "allow" when AIRS is unreachable, slow, or answers 5xx / 429
    on_unscannable="block",       # "block" | "allow" for content that cannot be read as text
    strict_verdict=False,         # treat a degraded verdict (timeout/error, or populated per-service errors) as on_error
    apply_masked_data=False,      # write DLP-masked text back into the reply where it maps exactly
    scan_prompt=True,
    scan_response=True,
    scan_tool_calls=True,         # also scan each tool call the model writes as a tool event
    tool_server="bedrock-tools",  # server_name of those tool events
    stream_mode="observe",        # "observe" | "hold" for streamed replies
    chunk_chars=20000,            # longest text per scan request (1,000 to 90,000)
    timeout=10.0,                 # seconds per scan request
)
```

**Per-call session and user.** A server usually shares one client across many users and conversations, so `session_id` and `app_user` can be set per call. Calls made inside `scan_context()`, through any protected client, send its values instead of the client's:

```python
from prisma_airs_boto3_hook import scan_context

with scan_context(session_id=conversation_id, app_user=user_email):
    reply = bedrock.converse(modelId=model_id, messages=messages)
```

A context variable carries the values, so each thread and each asyncio task keeps its own. A value left out is inherited from an enclosing `scan_context()`, or from the client. A streamed reply keeps the values of the call that opened it, even when it is read later.

**Long values.** Prisma AIRS refuses a scan request whose `app_name`, `app_user`, `ai_model`, `session_id` or `transaction_id` is longer than 100 bytes of UTF-8, and a refusal blocks, so a longer value is shortened before it is sent: its first 83 bytes, cut at a character boundary, then `~` and the first 16 hex digits of its SHA-256, a hash suffix that keeps shortened values distinct.

**What gets scanned.** The prompt leg covers the system prompt, `promptVariables` (in name order) and **every message whose role is not `assistant`** -- `user`, `system`, `developer`, `tool`, and any role added later -- in `Converse` and in every `InvokeModel` dialect. Content blocks are read by kind: `text`; `guardContent` text; `toolResult` text and JSON (a text that holds JSON is read in place); `toolUse` name and arguments; documents with a text source (name, context and text); `searchResult` title, source and passages; citations (the generated text, title, source, cited passages, and web URL and domain); reasoning text; and the tool names of `toolAddition` and `toolRemoval`. A well-formed `cachePoint` carries no content and is neither read nor flagged; redacted reasoning is ciphertext only the model provider reads, and is skipped. Assistant-role turns, `toolConfig`, `outputConfig` and inference parameters are not scanned: they are the application's own configuration and earlier output, not new content.

`InvokeModel` bodies are model-family dialects rather than one schema. The hook reads the Messages-API dialect (typed blocks, including documents, search results and tool results); the chat-completions dialect (system, developer and tool messages and participant names; replies by `choices`, with content, reasoning, refusals, audio transcripts, tool and function calls with their arguments, and URL citations); bodies with a `message` and a chat history (preamble, documents, user and tool turns, tool results; replies by their text, tool calls and search queries); image and video generation (`taskType` text prompts); embedding inputs (`texts`, `inputs`); `inputText` bodies; and `prompt` bodies (with every other string member whose name ends in `prompt`). A body that matches several dialects has each of them read. A body that matches none is scanned as its text, read the same way. On the reply leg, a streamed audio transcript is read with its pieces joined in order, and the search queries of a text reply and the `additionalModelResponseFields` of a `Converse` reply (streamed ones included) are read as the strings they hold, an object's members in name order. `StartAsyncInvoke` has its `modelInput` read like an `InvokeModel` body; it has no response leg, since its output goes to S3. `metadata.ai_model` is stamped from the request's model id on every scan, and `transaction_id` is generated per call and echoed in the verdict.

**JSON escapes are read before a scan.** Prisma AIRS reads a text exactly as it is written. The hook gives it the text as a model reads it: JSON is read in place (`\uXXXX` and `\/` written as the characters they stand for, and a space after an escaped line break, so the next word stands free), and the places around escapes are read once more. JSON the hook writes itself -- tool arguments, JSON tool results -- is written the same way, with non-ASCII characters as they are, and so is the scan request.

**History is scanned once.** Each turn (the system prompt, a prompt variable, a message) is a segment. A verdict cache per protected client remembers the segments that came back as a clean allow -- not degraded, nothing masked -- for 10 minutes, at most 4,096 of them, keyed by the API key, endpoint, profile and text; only the other segments are sent, so a long conversation does not grow the scans. Blocked text is never cached: it is scanned again on every call. The response leg sends the newest user turn alone as context, cut to 2,000 characters and 10 URLs.

**Size limits.** A scan request is at most 2 MB and 100 URLs, and AIRS scans only the last item of its contents. The hook sends long text as several requests of at most `chunk_chars` characters (20,000 by default; each window overlaps the next by 256 characters) and 100 URLs (90 on the response leg, which carries the context), and any blocked chunk blocks the leg. A leg longer than 21 windows as written, or needing more than 29 requests once read, is `too_large`: it is blocked without being sent, whatever `on_unscannable` says.

**Content that is not text.** Images, video, audio (a reply's audio data too; its transcript is scanned), documents with bytes or S3 sources, image-generation replies, and binary runs (1,024 or more base64 characters, a data URI, NUL bytes) cannot be read as text, because AIRS reads text. A binary run inside a text is cut and shown as `[binary]`, and the rest of that text is still scanned. Anything unreadable hands the leg to `on_unscannable`: blocked by default; under `"allow"`, the readable text is scanned and the rest passes. This applies to replies too, so **image generation is blocked by default** -- set `on_unscannable="allow"` for image apps. Embedding and rerank replies hold no text: they are skipped and logged (`skipped-embedding`, `skipped-rerank`).

**Tool calls as tool events.** Each tool call the model writes -- `Converse` `toolUse`, Messages-API `tool_use`, chat-completions `tool_calls` and `function_call` (with their arguments decoded), and tool calls with `parameters` -- is also scanned as a `tool_event`: `ecosystem` `mcp`, `method` `tools/call`, `server_name` from `tool_server`, `tool_invoked` the tool name, and `input` the arguments as decoded JSON text. Tool events get the checks AIRS runs on tool input, prompt injection included, so the arguments a model writes are checked before a tool runs them; the reply scan still carries them for the leak checks. Every tool event is sent even when the reply scan blocks, so each tool call gets its own verdict; when a tool call is blocked, its verdict is the one the block reports. A block follows the response leg's block behaviour. Turn `scan_tool_calls` off only where a gateway or agent seat already scans the tools. It works whether or not `scan_response` is on.

**Streamed replies.** With `stream_mode="observe"` (the default), events reach your code as they arrive; the hook assembles the reply (text and tool calls) and scans it when the stream ends. Events from the one that reports completion onwards (`messageStop` and what follows, or the final chunk) are held until the verdict, so a block ends the stream with `PrismaAirsBlocked` after the last content event and before completion; an agent loop that waits for the stop reason never runs the tool calls of a blocked reply. With `stream_mode="hold"`, every event is held until the verdict, so nothing is shown before it, at the cost of the time to the first token. Under `on_block="respond"`, a blocked stream ends with a notice and `stopReason: "content_filtered"` instead of an error (`ConverseStream`), or with a `{"prisma_airs_blocked": true, "message": ...}` chunk (`InvokeModelWithResponseStream`).

**Masking.** With `apply_masked_data=True`, a reply whose verdict carries a masked copy is written back when it was one scan, the verdict is not degraded, DLP is the only detection, and every masked character falls in top-level reply text: `Converse` text blocks, each in place, and the text members of `InvokeModel` replies, written back in their own dialect. Anything else -- a masked character in tool arguments, reasoning or citations, a reply scanned in several chunks, a streamed reply -- withholds the reply with category `mask_unappliable`, and the log says `masked` only when the write-back happened. A reply that also carries its text where masking cannot rewrite it -- a choice's `logprobs` or a message's `audio` transcript (Chat Completions style), a generation's `token_likelihoods`, a completion's `tokens`, a text reply's `citations` or `chat_history`, a guardrail trace (`amazon-bedrock-trace` in an `InvokeModel` body, `trace` in `Converse`), or the `additionalModelResponseFields` of `Converse` -- is withheld as `mask_unappliable` too, whether or not that member holds the sensitive data (a null or empty member does not count), and the log line names the member. Tool arguments are never rewritten, and `stopReason` is never touched. The prompt is never masked: a DLP hit there follows the verdict.

**Two blocking styles.** `on_block="raise"` (default) raises `PrismaAirsBlocked` carrying the leg, verdict, and transaction id. `on_block="respond"` delivers a well-formed response instead -- a `content_filtered` Converse reply on either leg, a JSON body for `InvokeModel`, a minimal valid event stream for the two streaming operations, or an empty `invocationArn` for `StartAsyncInvoke` -- whose text states the block, with the verdict attached under `ResponseMetadata.PrismaAirs`, for callers that cannot be taught a new exception. A blocked Converse reply carries `stopReason: "content_filtered"`, so an agent loop that branches on `stopReason` is not left hunting for a tool call that was withheld.

**A blocked turn and an agent's history.** An agent framework that adds the user's message to its history before it calls the model (Strands, for example) still holds that message after a blocked call, in either style, and sends it again with the next question, which is then blocked too, however harmless it is. Cut the history back to where it was before the refused turn, or use the [strands-agents](../../strands-agents/) integration, which keeps blocked input out of the conversation.

**Registering twice is a no-op.** Protecting the same client or session twice registers one set of handlers, never a double scan -- and so does protecting a client that was created from an already protected session, which keeps the session's configuration rather than adding a second, differently configured scan to every call.

**Error responses pass through.** An AWS error (throttle, auth failure, validation error) carries no model output; the hook steps aside so botocore raises the genuine exception instead of masking it with a scan verdict.

**Fail-closed by default.** Missing credentials, an unreachable or slow AIRS API, HTTP 5xx and 429, an answer without an `allow` or `block` action, and unreadable content all block unless `on_error="allow"` / `on_unscannable="allow"` is chosen explicitly. A request AIRS refuses -- any other HTTP error, such as 400, 413, or 401 and 403 for a revoked key -- and a request that cannot be built or encoded **always block**, whatever `on_error` says, because content can provoke them. The API key is read with the white space around it stripped (a `.env` saved with CRLF line ends leaves a carriage return behind); a key that still holds a control character always blocks too, and the key never appears in a log line or an error. A malformed body or reply the walker cannot read is unreadable and follows `on_unscannable` -- extraction never raises out of your `converse()` or `invoke_model()` call.

## Logging

One line per scan leg, plus one per tool call scanned as a tool event (`"scan": "tool_event"`, with the tool name). `INFO` for allows and neutral outcomes, `WARNING` for blocks and errors, carrying the operation name, `transaction_id`, detection flags, latency, and where it applies the number of chunks and of turns answered from the verdict cache:

```
[WARNING] prisma_airs {"leg": "prompt", "action": "block", "transaction_id": "b7dd...", "ms": 522.4, "operation": "Converse", "category": "malicious", "scan_id": "...", "detected": {"prompt_detected": ["injection"]}}
[INFO] prisma_airs {"leg": "prompt", "action": "allow", "transaction_id": "c41a...", "ms": 0.0, "operation": "Converse", "cache_hits": 3}
```

Actions: `allow`, `block`, `error` (with `"refusal": true` when AIRS refused the request), `unscannable`, `too_large`, `masked`, `mask-unappliable`, `skipped-embedding`, `skipped-rerank`, `block-unappliable`.

## Testing

```bash
# Offline suite: botocore's own event system with the HTTP layer stubbed, no network, no credentials
python3 -m pytest tests

# Core checks against the live AIRS API -- no AWS account or credentials
python3 scripts/validate.py

# Also run real Bedrock round trips (needs AWS credentials, model access, and the model ids below)
BEDROCK_MODEL_ID=... python3 scripts/validate.py --bedrock
```

The offline suite drives a real botocore client: requests are serialized and signed with placeholder credentials, and Bedrock replies (event streams included) are parsed by botocore's own parsers; Prisma AIRS answers are recorded answers of the live API. It also runs the language-neutral vectors shared by the AWS integrations.

The core live run proves: injection blocked before signing (through a real client whose placeholder credentials would fail if the request were ever sent), the shaped-response block style, the `InvokeModel` dialects, the unknown-dialect fallback, system-role messages, prompt variables, search-result titles, text documents, decoded tool results, `StartAsyncInvoke`, a refused key blocking under `on_error="allow"`, the size cap, the verdict cache, per-call session ids, fail-closed behavior with an unreachable endpoint, and session-id echo. `--bedrock` adds real round trips: a reply scan, a streamed reply, a model-written tool call scanned as a tool event, and an embedding reply skipped. Its model ids come from `BEDROCK_MODEL_ID`, `BEDROCK_TOOL_MODEL_ID` and `BEDROCK_EMBED_MODEL_ID`.

## Limitations

- **Five operations.** `Converse`, `ConverseStream`, `InvokeModel`, `InvokeModelWithResponseStream` and `StartAsyncInvoke` are covered; other `bedrock-runtime` operations (token counting, guardrail calls) carry no generation and are left untouched. boto3 cannot call bidirectional streams at all (botocore removes `InvokeModelWithBidirectionalStream` from its clients), so two-way voice streams never pass through this hook.
- **Paths no SDK hook sees.** The Chat Completions, Responses and Messages APIs of `bedrock-runtime` called with their own HTTP clients rather than boto3, any other HTTPS call to Bedrock, frameworks that build their own clients (LlamaIndex's async path creates its own aioboto3 clients), other processes and other languages. For enforcement outside your own processes, combine an enforced Bedrock guardrail for AWS's own checks with a gateway seat that routes model traffic through Prisma AIRS.
- **Content that is not text.** Images, audio, video and binary content follow `on_unscannable`, because AIRS reads text.
- **Streams in observe mode.** Text is shown before the verdict; a block ends the stream, but cannot take back what was shown. A consumer that stops reading before the end has seen events that are never scanned, and one that runs a tool as soon as its block ends (before the stream completes) runs it before the verdict. Use `stream_mode="hold"` where that matters.
- **Prompt Management templates.** For a `Converse` call on a prompt ARN, the template managed in Prompt Management lives in AWS and is not visible to the hook; its `promptVariables` and any appended messages are scanned.
- **Assistant-role turns and tool specifications are not scanned.** Assistant turns replayed from a datastore, constructed by the application, or appended after a streamed reply are delivered to the model unscanned, as is `toolConfig.tools[].toolSpec`. Prior assistant turns are covered where they were produced through this same protected client.
- **Masking writes only into top-level reply text**, as described under Masking; everything else withholds the reply, and so does a reply that holds another copy of its text (token log probabilities, a transcript, cited spans, a guardrail trace).
- **Copies of the reply's text** -- token log probabilities and token lists, token likelihoods, the spans citations quote from the reply, a returned chat history and guardrail traces -- are not scanned separately, because the text they repeat is scanned.
- **Per-call values need the call's context.** `scan_context()` applies to calls made in the same thread or task. Work handed to a thread pool does not inherit context variables unless it runs under `contextvars.copy_context()`.
- **The verdict cache** lets a profile edited in Strata Cloud Manager take up to 10 minutes to apply to text already allowed.
- **This client only.** The hook protects clients it is registered on (or created from a protected session).
- **Latency.** Two legs per round trip, plus one scan per tool call the model writes and one per chunk of long text, in sequence; each scan is bounded by `timeout=` (default 10 s) as a socket timeout on connect and as a wall-clock deadline over the response body read, with timeouts following the `on_error` posture. Turns answered by the verdict cache cost no scan. Scan responses larger than 10 MB are refused.

## Resources

- [Prisma AIRS API Reference](https://pan.dev/airs/)
- [Prisma AIRS scan API endpoints by region](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/)
- [Amazon Bedrock Runtime API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_Operations_Amazon_Bedrock_Runtime.html)
- [botocore event system](https://boto3.amazonaws.com/v1/documentation/api/latest/guide/events.html)
- [Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com)
