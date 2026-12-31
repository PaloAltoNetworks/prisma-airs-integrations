# AWS Lambda Handler Decorator with Prisma AIRS

A Python decorator that scans the prompt entering, and the response leaving, a Python Lambda handler with Palo Alto Networks Prisma AI Runtime Security (AIRS). It stands at the **function boundary**: it works with any model provider the handler calls (Amazon Bedrock, another provider's API, a self-hosted model) and any framework, because it never looks inside the handler -- it guards the door. When the function is a Bedrock Agents **action group**, the door is a tool call: the call the agent sends and the result the function returns are both scanned as a `tool_event`.

One file, standard library only, Python 3.10 or later. No Lambda layer, no `requirements.txt`; it runs on every supported Lambda Python runtime (`python3.11` and later).

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | ✅ | Scans the extracted prompt before the handler body runs; a blocked prompt never reaches the handler or the model behind it |
| Response | ✅ | Scans the handler's returned text before Lambda returns it; a blocked response is withheld, and DLP-masked output can replace the original (`apply_masked_data=True`) |
| Streaming | ❌ | Python Lambda handlers return complete payloads (response streaming is a Node.js runtime feature), so there is no stream to intercept -- and nothing is buffered that was not already buffered |
| Pre-tool call | ⚠️ | Bedrock Agents action groups: the call the agent sends is scanned as a `tool_event` before the handler runs. Tool calls made inside a handler stay below the boundary; use the agent integrations for those |
| Post-tool call | ⚠️ | Bedrock Agents action groups: the result is scanned as a `tool_event` before it returns to the agent's model. Same limit for tools inside a handler |

## Architecture

**Where it stands**

```mermaid
flowchart LR
    subgraph callers["Callers"]
        direction TB
        GW["API Gateway / ALB"]
        AG["Bedrock agent<br/>(action group)"]
        EV["SQS / SNS / EventBridge"]
        DI["Direct invoke"]
    end
    subgraph fn["AWS Lambda function"]
        direction TB
        DEC["@airs_protect<br/>function boundary"]
        H["handler&nbsp;&mdash;&nbsp;your code<br/>any model, any SDK"]
        DEC --> H
    end
    AIRS["Prisma AIRS<br/>/v1/scan/sync/request"]
    M["Model provider<br/>Amazon Bedrock or any other"]
    GW --> DEC
    AG --> DEC
    EV --> DEC
    DI --> DEC
    DEC <-. "scan prompt&nbsp;&middot;&nbsp;scan response" .-> AIRS
    H --> M
    classDef airs fill:#FA582D,stroke:#C93F1A,color:#fff
    classDef seat fill:#1a7f37,stroke:#116329,color:#fff
    class AIRS airs
    class DEC seat
```

**The request lifecycle**

```mermaid
sequenceDiagram
    autonumber
    participant C as Caller
    participant D as @airs_protect
    participant H as handler
    participant A as Prisma AIRS

    C->>D: event
    D->>A: scan prompt (transaction_id = request id)
    alt action = block
        A-->>D: block verdict
        D-->>C: HTTP 403 / action-group refusal / raise PrismaAirsBlocked
        Note over H: the handler never runs -- the model behind it is never invoked
    else action = allow
        A-->>D: allow
        D->>H: event, context
        H-->>D: result
        D->>A: scan response (prompt + response together)
        alt action = block
            A-->>D: block verdict
            D-->>C: reply withheld -- HTTP 403 / action-group refusal / raise
        else action = allow
            A-->>D: allow
            D-->>C: result (masked, if the profile masks DLP hits)
        end
    end
```

The trade this seat makes: **maximum reach, minimum depth.** Every Python Lambda handler can wear this decorator unchanged, but the decorator sees only what crosses the boundary -- one prompt in, one response out. An agent loop running inside the handler (model calls, tool calls) is invisible to it. If you need those legs, pair or replace it with the deeper integrations in this directory.

Blocking has three shapes because Lambda has three kinds of caller:

- **HTTP proxy events** (API Gateway, ALB, function URLs) get an HTTP **403** with the scan verdict in the body -- recognised from the proxy envelope itself (`httpMethod`, `routeKey`, `requestContext.http`, `requestContext.elb`, `version: "2.0"`), so a bodyless HTTP API request such as a `GET` route or a CORS preflight is still answered with the 403 rather than an error the gateway renders as a 5xx.
- **Bedrock Agents action-group events** get a refusal in the **action-group response format**: `httpStatusCode: 403` and a JSON body naming the leg, category and scan id for an API-schema action group; `responseState: "REPROMPT"` and the same body for a function-details action group. The agent passes the neutral refusal to its model instead of a result, and the session attributes travel back unchanged.
- **Everything else** -- direct invoke, SQS, SNS, EventBridge, S3 -- gets a **raised `PrismaAirsBlocked`**, because an async event source treats any returned value as success and would silently delete the blocked message; an error engages Lambda's retry, DLQ, and failure-destination semantics instead.

**Batch and stream sources.** An event source mapping (SQS, Kinesis, DynamoDB Streams) hands one invocation a batch of records. A block raised for the invocation fails the whole batch: SQS returns every record of it to the queue (the clean ones are processed again), and a stream shard stops until the record expires or the retry limit is reached. To fail only the blocked records, decorate a per-record function and report failures with `ReportBatchItemFailures` enabled on the mapping:

```python
from prisma_airs_decorator import PrismaAirsBlocked, airs_protect

@airs_protect(app_name="queue-worker", prompt_from=lambda record: record["body"], scan_response=False)
def process(record, context=None):
    ...

def handler(event, context):
    failures = []
    for record in event["Records"]:
        try:
            process(record, context)
        except PrismaAirsBlocked:
            failures.append({"itemIdentifier": record["messageId"]})   # Kinesis: record["kinesis"]["sequenceNumber"]
    return {"batchItemFailures": failures}
```

A blocked record then follows the queue's redrive policy (to its dead-letter queue after `maxReceiveCount`) while the rest of the batch completes. All records of one invocation share its request id as `transaction_id`.

Two conventions this integration follows:

- `transaction_id` is set to the Lambda **request id** (`context.aws_request_id`), so a scan in Strata Cloud Manager matches a request in CloudWatch one-to-one. `session_id` is a separate field that you set per conversation (see [Sessions & users](#configuration)); the legacy `tr_id` field is never sent.
- `app_name` is `AWS-Lambda-<your-app>` -- the integration identifies itself and you append your application via `app_name=`.

## Setup

### Prerequisites

- Prisma AIRS API key and security profile ([Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com), **AI Security > API Applications**)
- A Python 3.10+ Lambda function -- any supported Lambda Python runtime (`python3.11` and later); the decorator uses only the standard library

### Installation

Copy [`prisma_airs_decorator.py`](./prisma_airs_decorator.py) into your deployment package next to your handler and decorate it:

```python
from prisma_airs_decorator import airs_protect

@airs_protect(app_name="support-chat")
def handler(event, context):
    ...
```

### Configure environment

Set on the Lambda function (Configuration > Environment variables):

| Variable | Required | Description |
|----------|----------|-------------|
| `PRISMA_AIRS_API_KEY` | yes | API key from Strata Cloud Manager |
| `PRISMA_AIRS_PROFILE_NAME` | yes | AIRS security profile name (or pass `profile_name=` / `profile_id=` in code) |
| `PRISMA_AIRS_URL` | no | The scan endpoint for your deployment profile's region. Defaults to US (`https://service.api.aisecurity.paloaltonetworks.com`); EU (Germany) is `https://service-de.api.aisecurity.paloaltonetworks.com`; the other regions are listed on [pan.dev](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/). A key only works against its own region's host. HTTPS is enforced, and redirects are refused so the API key can never travel to another host |

Plain environment variables are readable by anyone with `lambda:GetFunctionConfiguration`. For production, store the key in AWS Secrets Manager and export it into the environment at cold start -- the decorator only requires that `PRISMA_AIRS_API_KEY` is present in `os.environ` by the time a request arrives.

The key is read without surrounding white space, so the line break that a `.env` saved with CRLF line endings, or a secret file, adds does no harm. A key that still holds a control character is refused before anything is sent, and the call blocks, as with a key AIRS rejects. No log line, error or block verdict ever carries the key.

### Verify

```bash
cp examples/env.example .env   # fill in, then:  set -a; source .env; set +a
python3 scripts/validate.py
```

Live-API checks across the scenarios listed in [Testing](#testing): benign traffic passes, an injection prompt is blocked **before** the handler runs (and the handler provably never runs), a leaking response is withheld, an unreadable event fails closed without spending a scan, an unreachable AIRS endpoint blocks by default with `on_error="allow"` as the explicit opt-out, `transaction_id`/`session_id` round-trip into the verdict, and the reading, chunking, action-group and masking behaviour described below.

## Configuration

Every parameter maps to a field of the scan API's request or verdict; the decorator sends everything the platform can know and reads everything the verdict can say.

```python
@airs_protect(
    # identity & profile
    app_name="support-chat",        # -> metadata.app_name = "AWS-Lambda-support-chat"
    profile_name=None,              # overrides PRISMA_AIRS_PROFILE_NAME
    profile_id=None,                # AI profile UUID; name or id must resolve

    # extractors: point each at what your handler actually reads/writes
    prompt_from=None,               # callable(event)  -> str | SKIP | None
    response_from=None,             # callable(result) -> str | SKIP | None
    session_id_from=None,           # callable(event, context) -> str   (session_id; defaults to a
                                    #   Bedrock agent's sessionId on action-group events)
    app_user_from=None,             # callable(event, context) -> str   (metadata.app_user)
    user_ip_from=None,              # callable(event, context) -> str   (metadata.user_ip; default reads
                                    #   the request-context source IP, or the address an ALB added)
    context_from=None,              # callable(event)  -> str  (contents.context, grounding)
    code_prompt_from=None,          # callable(event)  -> str  (contents.code_prompt)
    code_response_from=None,        # callable(result) -> str  (contents.code_response)

    # static metadata
    ai_model=os.environ.get("BEDROCK_MODEL_ID"),   # metadata.ai_model (string or callable(event, context))
    agent_meta=None,                # metadata.agent_meta dict (agent_id/version/arn) -- for agent
                                    #   workloads; action-group events fill it from the event

    # verdict handling
    on_block=None,                  # callable(leg, verdict, event, context) -> return value
    on_verdict=None,                # callable(leg, verdict) observer for EVERY scan verdict
    on_error="block",               # "block" | "allow" when AIRS is unreachable / errors
    on_unscannable="block",         # "block" | "allow" when no text can be extracted, or part is binary
    strict_verdict=False,           # True: a verdict with detection-service timeout/error
                                    #   follows on_error even if action says allow
    apply_masked_data=False,        # True: a DLP masked copy REPLACES the response text
    response_write=None,            # callable(result, masked_text) -> result, for custom shapes;
                                    #   required with a custom response_from when masking

    # toggles
    scan_prompt=True,
    scan_response=True,
    timeout=10.0,                   # seconds per scan call
    chunk_chars=20000,              # characters per scan, 1,000 to 90,000
)
```

**Extractors.** The default extractors understand API Gateway (REST and HTTP APIs), ALB proxy events, function URLs, Bedrock Agents action-group events, and plain direct-invoke payloads. On a JSON object (the event, or the JSON body -- base64-decoded when the envelope flags it, on **both** legs) they read **every candidate key** that is present: `prompt`, `message`, `input`, `query`, `question`, `text` (responses: `response`, `completion`, `output`, `answer`, `reply`, `message`, `text`). The prompt leg reads every shape an event matches: the body of anything that looks like an HTTP envelope, and the event's own candidate keys beside it or beside an action group's call. A direct invoke, an API Gateway REST passthrough or a Step Functions state hands the handler whatever keys the caller sent, so keys that make an event look like an envelope or an action group cannot hide the field the handler reads. Each value is its own piece of the scan text: a string as text, an object or a list as its JSON text, a number as written. A flagged body that does not decode to UTF-8 text -- gzip, images, any binary media type -- is reported unscannable and follows `on_unscannable` instead of being scanned as its base64 wrapper. For your own event shapes, pass `prompt_from=` / `response_from=` pointed at **the same field your handler reads** -- then the scanner sees exactly what the application sees and a renamed field cannot slip past one but not the other. Return the module's `SKIP` sentinel to declare "nothing to scan here on purpose" (health checks, error routes) without tripping the fail-closed posture; handler results with `statusCode >= 400` are treated that way automatically.

**What reaches AIRS.** Every value goes as the characters it stands for: JSON escapes are read before a scan (JSON text inside a field is read in place and stays JSON), the scan request keeps non-ASCII characters as they are, and binary content -- a run of 1,024 or more base64 characters, NUL bytes, a `data:` URI -- is cut out and sent as `[binary]`. When anything was cut, the leg follows `on_unscannable`: blocked by default before anything is sent; under `"allow"` the text around it is still scanned. Text longer than `chunk_chars` (20,000 characters by default) is scanned in several requests that overlap by 256 characters, in parallel, with one `transaction_id`; any blocked chunk blocks the leg. A leg that would need more than 21 windows of `chunk_chars` (about 400,000 characters at the default), or more than 29 scans, is not sent: it is blocked with category `too_large`, whatever `on_unscannable` says. Beside each chunk, the response leg carries the first 2,000 characters of the prompt and the grounding context (`context_from`) cut to its first 20,000 characters, each cut before its 11th URL; the response chunks hold no more URLs than the rest of the 100 a request may carry.

**Bedrock Agents action groups.** An action group's Lambda function is a tool: the agent's model chose to call it, and its return value goes back to that model. The decorator recognises the event (`messageVersion` with an `actionGroup`) and scans both legs as a `tool_event` (`ecosystem: "mcp"`, `method: "tools/call"`, `server_name` = the action group, `tool_invoked` = the function, or the method and API path): the prompt leg sends the call (`inputText`, `parameters`, `requestBody`) as `input`, and the response leg sends the `response` object the function returns, with the `promptSessionAttributes` it returns (Bedrock Agents can place them in the agent's prompt), as `output`, with the call beside it when both fit in one scan. `sessionAttributes` are application data and are not read. Candidate keys at the top level of the event, which a real action-group event never carries, are scanned as `prompt` beside the call. `session_id` defaults to the agent's `sessionId`, and `metadata.agent_meta` to the agent's id and version. A custom `prompt_from` / `response_from` still decides the text; it goes in the same `tool_event` fields.

**Fail-closed by default.** Missing credentials, an unreachable AIRS API, a timeout, an HTTP 5xx or 429, a non-HTTPS endpoint, a 200 response that carries no `action` verdict, and an event the extractor cannot read all *block* unless you explicitly choose `on_error="allow"` / `on_unscannable="allow"`. An answer AIRS refuses -- an HTTP 3xx, or a 4xx other than 429, such as a rejected API key or a request over AIRS's limits -- always blocks, even under `on_error="allow"`, because content can provoke it. A security control that quietly waves traffic through when misconfigured is worse than one that fails loudly on the first test. `strict_verdict=True` extends this to degraded scans -- a verdict whose detection services report trouble (the `timeout`/`error` flags, an `error`/`timeout` category, or a populated per-service `errors` array) is then not accepted as proof of clean content, and the log line names the detector that degraded.

**Masking.** A masking profile answers a DLP hit with a `block` verdict that carries `response_masked_data`: a copy of the text sent with each sensitive character replaced by `X`. With `apply_masked_data=True` the decorator applies that copy instead of blocking, when the response leg was one scan, the verdict is not degraded, and DLP is its only detection. Each masked character is written back into the field it came from, so a response with several candidate fields keeps every other field as it was. When a masked character cannot be mapped back to its source -- it falls in text that was read in place (a `\uXXXX` escape inside JSON text, for example), in a value that is not a string, or between two fields -- the response is withheld (`mask_unappliable`) rather than leaked. The default writer handles the same shapes as the default extractors and re-wraps an `isBase64Encoded` body the way it arrived, and every substitution is then **verified through the extractor**: unless the fields it reads now hold exactly the masked text, the response is withheld. For the same reason a custom `response_from=` must be paired with `response_write=` -- the decorator will not guess which field a custom reader chose, because a wrong guess would leave the sensitive original exactly where the application reads it. The prompt leg and action-group results are never masked; they follow the verdict.

**Sessions & users.** Wire `session_id_from` to your conversation or job id and every scan of that session correlates in Strata Cloud Manager; `app_user_from` (e.g. a JWT claim from the API Gateway authorizer) attributes traffic to the end user. `user_ip` is read from the request context (`requestContext.http.sourceIp` or `requestContext.identity.sourceIp`); on an ALB event, which has none, it is the last `X-Forwarded-For` entry -- the address the load balancer itself saw. Earlier entries are whatever the client sent and are never used.

**Long values.** Prisma AIRS refuses a scan request whose metadata value is longer than it accepts in bytes of UTF-8 -- 100 for `app_name`, `app_user`, `ai_model`, `session_id` and `transaction_id`, 256 for `agent_id`, 50 for `agent_version` and 2,048 for `agent_arn` -- and a refusal blocks, so a longer value is shortened before it is sent: its first bytes, 17 fewer than the limit and cut at a character boundary, then `~` and the first 16 hex digits of its SHA-256, a hash suffix that keeps shortened values distinct.

## Logging

One line per scan leg to CloudWatch -- `INFO` for allows and the other neutral outcomes (an intentional `SKIP`, an applied mask, unscannable content under `on_unscannable="allow"`) and `WARNING` for blocks and errors -- always carrying the `transaction_id` (= Lambda request id) and, when present, `session_id`, detection flags, the tool verdict and threats of a `tool_event`, per-service `timeout`/`error` status, and blocked-topic / toxic-category details. A leg scanned in several requests adds `chunks` and `scan_ids`; a leg with a binary part cut out adds `"unreadable": true`; an error AIRS refused adds `"refused": true`:

```
[WARNING] prisma_airs {"leg": "prompt", "action": "block", "transaction_id": "9f61...", "ms": 412.7, "category": "malicious", "scan_id": "...", "report_id": "R...", "detected": {"prompt_detected": ["agent", "injection"]}}
```

The DLP mask path writes one line: `masked` when the masked text was written back, or `mask-unappliable` at `WARNING` when it could not be and the response was withheld. A verdict that carries a masked copy shows `"masked_copy": true`; only the `masked` action says the copy was applied. A leg too large to scan logs `too-large`. A custom `prompt_from`/`response_from` that raises writes two lines: the `extract-error` line, then the `unscannable` outcome that extraction failure degrades to.

CloudWatch Logs Insights:

```
fields @timestamp, @message | filter @message like /prisma_airs/ | sort @timestamp desc
```

## Testing

```bash
# Offline unit tests (no network): AIRS is stubbed with recorded answers of the real service
python3 -m pytest tests

# Local, in-process, against the live AIRS API -- no AWS account needed
python3 scripts/validate.py

# Also drive the examples/handler_bedrock_apigw.py example through real Bedrock (set BEDROCK_MODEL_ID)
python3 scripts/validate.py --bedrock

# Deploy a real Lambda (prisma-airs-decorator-demo; NAME_PREFIX changes the prefix), invoke clean + attack, then clean up
scripts/deploy_demo.sh
scripts/teardown_demo.sh
```

The live checks cover the scenarios of [Verify](#verify) plus: an injection in a second candidate key is blocked; JSON text inside a field and an object value are read before the scan; a leak in a second response field is withheld; text beside a binary run is still scanned; a long prompt is scanned in chunks; a rejected key blocks even under `on_error="allow"`; an action-group call and result are scanned as tool events and a block answers in the action-group format; and a masked response is applied on a masking profile or withheld on a blocking one.

The demo scripts create two resources whose names start with `NAME_PREFIX` (default `prisma-airs`), plus the log group Lambda creates implicitly on first invoke; the teardown removes exactly those three names and nothing else. `deploy_demo.sh` needs `BEDROCK_MODEL_ID` set to the model the example calls.

## Limitations

- **Python handlers only.** The decorator wraps Python Event Function handlers. Functions written for the Node.js, Java, Go or .NET runtimes, and functions that serve HTTP from their own web server (Lambda Web Functions), have no Python handler to decorate.
- **Blind below the boundary.** Model calls, tool calls, and agent loops inside the handler are invisible; only the final prompt/response crossing the function boundary is scanned (for an action group, the call and its result). For per-model-call or per-tool-call scanning, see the [bedrock-sdk-hooks](../bedrock-sdk-hooks/), [bedrock-agentcore](../bedrock-agentcore/), and [strands-agents](../strands-agents/) integrations; tools reached through AgentCore Gateway can be scanned by an interceptor on the gateway.
- **The extractor must mirror the handler.** The default extractors read every candidate key, on every shape an event matches, so an extra benign key cannot stand in for the one the handler uses. A handler that reads a field outside the candidate keys needs `prompt_from=`/`response_from=` set to that field: the defaults fail closed only when they find no candidate at all, and an event that carries both a candidate key and the field the handler really reads is scanned on the candidate key alone.
- **Response text is scanned as text for a user.** Outside action groups the response leg goes to AIRS as `response`. A function whose result is read by a model (a tool behind a gateway, a step in an agent pipeline) is best covered by the seat that sees that model, where the result is scanned as a tool result.
- **Latency.** Each leg adds at least one scan call, one more per 20,000 characters of text (sent in parallel, at most 4 at a time). Size the Lambda timeout for handler time plus two scans; each scan is additionally capped by `timeout=` (default 10 s), which bounds the response-body read with a real wall-clock deadline instead of a per-read timeout a trickling peer can keep restarting; the connect and header phases remain bounded per socket read. A verdict body larger than 10 MB is refused. A timeout follows the `on_error` posture.
- **Size limits.** AIRS accepts at most 2 MB and 100 URLs per scan request. The decorator keeps each request inside them: text goes in chunks of `chunk_chars` characters; beside a response chunk, the prompt is cut to 2,000 characters and a grounding context to 20,000, with at most 10 URLs each, and the chunk holds no more URLs than the rest of the 100. It blocks a leg as `too_large` when it would need more than 21 windows or 29 scans. A grounding context longer than its share is scanned in part: the response is judged against its first 20,000 characters.
- **Images, audio and binary content cannot be read as text.** Base64 runs, NUL bytes and `data:` URIs in a field the extractor reads, and proxy bodies flagged `isBase64Encoded` that do not decode to UTF-8 text (a gzip-compressed reply, a binary media type, a Lambda Web Adapter response), follow `on_unscannable` -- blocked by default. Decompress or decode such a payload in a custom `prompt_from=` / `response_from=` if it really is text, and pair that with `response_write=` when `apply_masked_data=True`. Two-way voice streams never pass through a Lambda handler, so this seat cannot see them.
- **Masking needs a masking profile.** `apply_masked_data=True` only takes effect when the AI profile masks DLP hits and returns a masked copy. A response scanned in several chunks, a verdict with any detection besides DLP, the prompt leg and action-group results follow the verdict instead.
- **Credentials in environment variables** are demo-grade; use Secrets Manager in production (see [Configure environment](#configure-environment)).

## Resources

- [Prisma AIRS API Reference](https://pan.dev/airs/)
- [Prisma AIRS Documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/)
- [Prisma AIRS regional endpoints](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/)
- [AWS Lambda handler (Python)](https://docs.aws.amazon.com/lambda/latest/dg/python-handler.html)
- [Bedrock Agents action-group Lambda functions](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-lambda.html)
- [Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com)
