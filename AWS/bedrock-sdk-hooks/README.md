# Amazon Bedrock SDK Hooks with Prisma AIRS

One integration pattern, four languages. Each member of this family registers on the **native interceptor mechanism of its AWS SDK** -- the AWS SDKs for Python, JavaScript, Java and Go -- so that the Amazon Bedrock model calls made through a protected client (`Converse`, `ConverseStream`, `InvokeModel` and `InvokeModelWithResponseStream`, and `StartAsyncInvoke`) are scanned by Palo Alto Networks Prisma AI Runtime Security (AIRS) -- including calls a framework makes on the application's behalf through a client you protect. A blocked prompt is stopped **before the request is signed or sent**: nothing reaches AWS, nothing is billed.

## Why this seat

Bedrock Guardrails can be enforced for a whole AWS account or organization, and then apply to every inference call with no request parameter. An SDK hook adds what a guardrail does not: Prisma AIRS detections with the security profile, policy and logs managed in Strata Cloud Manager -- one policy across clouds and model providers -- DLP masking, model-written tool calls scanned as tool events, and a block inside the process before the request is signed, so a blocked call is never billed. The two compose: run the hook on top of an enforced guardrail.

## The family

| Language | Directory | SDK | Interception mechanism | Registration |
|----------|-----------|-----|------------------------|--------------|
| Python | [python](./python/) | boto3 / botocore | botocore event system (`before-call` / `after-call`) | per client or per session |
| Node.js | [nodejs](./nodejs/) | AWS SDK for JavaScript v3 | middleware stack | per client |
| Java | [java](./java/) | AWS SDK for Java v2 | `ExecutionInterceptor` | per client, or **classpath auto-discovery** (every client in the JVM) |
| Go | [go](./go/) | AWS SDK for Go v2 | smithy middleware | per client, or per `aws.Config` (every client built from it) |

All four enforce the same contract:

- **Prompt leg pre-flight**: the system prompt, prompt variables and every message whose role is not `assistant` (user, system, developer, tool, and any role added later) are scanned before signing, in `Converse` and in every `InvokeModel` body dialect; a block means the request never leaves the process
- **Response leg**: the reply is scanned before the application sees it -- its text, an audio transcript, the search queries a model wrote and a `Converse` reply's `additionalModelResponseFields` included -- and blocked replies are withheld or replaced; members that only repeat its text (token log probabilities, cited spans, a returned chat history, guardrail traces) are not scanned again
- **Tool calls the model writes**: each one is also scanned as a `tool_event` (`tools/call`), so its arguments get the checks AIRS runs on tool input, injection included; on by default (`scan_tool_calls` / `scanToolCalls` / `ScanToolCalls`), to turn off only where a gateway or agent seat already scans the tools
- **Streamed replies**: assembled and scanned when the stream ends, with events passing through as they arrive and a block ending the stream before it reports completion; a hold option shows nothing before the verdict
- **Decoded text**: JSON escapes are read before a scan, and the hooks' own JSON (tool arguments, JSON tool results) is written with characters as they are
- **History scanned once**: a verdict cache per protected client remembers turns that came back as a clean allow, so a long conversation does not grow the scans; the response leg sends the newest user turn alone as context; long text is sent in chunks below the scan API's limits (2 MB and 100 URLs per request), and a leg too large to scan is blocked without being sent
- **Content that is not text** (images, audio, video, binary runs, image-generation replies) follows the `on_unscannable` posture, because AIRS reads text; a binary run inside a text is cut and the rest is still scanned; embedding and rerank replies are skipped and logged. Two-way voice streams are skipped and logged where the SDK exposes them
- **Masking** writes masked text back only where every masked character maps to top-level reply text, and only when the reply holds no other copy of that text (token log probabilities, a transcript, cited spans, a guardrail trace); anything else is withheld, and the log says `masked` only when the write-back happened
- **Fail-closed defaults**: missing credentials, unreachable AIRS, a verdict without an action, and unreadable content all block unless explicitly relaxed; a request AIRS refuses (an HTTP error other than 5xx and 429, a revoked key included) always blocks
- **Two blocking styles**: an exception/error carrying the verdict, or a well-formed `content_filtered` response for callers that cannot be taught a new error type
- **AWS error passthrough**: throttles and auth failures are never masked by a scan verdict
- **Standard env vars** (`PRISMA_AIRS_API_KEY`, `PRISMA_AIRS_PROFILE_NAME`, `PRISMA_AIRS_URL` -- the scan host of your deployment profile's region, from the [pan.dev endpoint list](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/), US by default, EU at `https://service-de.api.aisecurity.paloaltonetworks.com`) and the same scan metadata: `transaction_id` per call, `ai_model` stamped from the request's model id, and session and user attribution per client or per call (each language's own per-call scope; see its README)

Where an SDK cannot express one of these cases, that language's README says so under Limitations. No SDK hook sees Bedrock traffic that does not pass through a protected AWS SDK client, such as the Chat Completions, Responses and Messages APIs of `bedrock-runtime` called with their own HTTP clients.

```mermaid
flowchart LR
    subgraph apps["Application processes"]
        PY["Python app<br/>boto3 events"]
        JS["Node.js app<br/>middleware stack"]
        JV["Java app<br/>ExecutionInterceptor"]
        GO["Go app<br/>smithy middleware"]
    end
    AIRS["Prisma AIRS<br/>/v1/scan/sync/request"]
    BR["Amazon Bedrock"]
    PY <-.-> AIRS
    JS <-.-> AIRS
    JV <-.-> AIRS
    GO <-.-> AIRS
    PY --> BR
    JS --> BR
    JV --> BR
    GO --> BR
    classDef airs fill:#FA582D,stroke:#C93F1A,color:#fff
    class AIRS airs
```

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | ✅ | Every covered call through a protected client is scanned pre-flight; a blocked prompt is never signed, sent, or billed |
| Response | ✅ | `Converse` and `InvokeModel` replies are scanned before the application sees them |
| Streaming | ⚠️ | Streamed replies are assembled and scanned when the stream ends; events pass through as they arrive, and a block ends the stream before it reports completion. A hold option holds every event until the verdict |
| Pre-tool call | ✅ | Each tool call the model writes is scanned as a `tool_event` before the application receives the reply; a block withholds the whole reply |
| Post-tool call | ⚠️ | A tool result is scanned as prompt content on the next request that carries it, before the model reads it (injection and DLP checks both apply), not as a `tool_event`; the agent-loop integrations ([bedrock-agentcore](../bedrock-agentcore/), [strands-agents](../strands-agents/)) scan tool results as `tool_event` payloads |

## Getting started

1. Pick your language directory above
2. Copy the single integration file (plus, for Java, the interceptor class) into your project
3. Set the three standard environment variables and run the directory's `scripts/validate` against the live API

## Resources

- [Prisma AIRS API Reference](https://pan.dev/airs/)
- [Amazon Bedrock Runtime API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_Operations_Amazon_Bedrock_Runtime.html)
- [Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com)
