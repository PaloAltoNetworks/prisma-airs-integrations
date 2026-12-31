# Amazon Bedrock AgentCore Gateway Integration with Prisma AIRS

A Prisma AIRS interceptor for Amazon Bedrock AgentCore Gateway. One Lambda function on the gateway's **REQUEST and RESPONSE interception points** scans what passes the gateway with Palo Alto Networks Prisma AI Runtime Security (AIRS), for every agent that uses the gateway, whatever its framework, without changing the agents or the targets:

- **Model traffic** on the gateway's inference routes (the Chat Completions, Responses and Messages APIs, Bedrock InvokeModel, and Converse through a passthrough target): everything the model will read, before it reads it; the reply, each tool call the model wrote and streamed replies, before the client receives them.
- **Agent traffic** on the gateway's HTTP routes: requests to and replies from AgentCore Runtime agents, A2A agents and other HTTP targets, and MCP servers reached over HTTP.
- **MCP traffic**: tool arguments before the target runs; tool results, tool lists, semantic search results, prompt templates and resources before they reach the agent; the requests a server sends to the client. Every MCP target type is covered (Lambda, OpenAPI, Smithy, API Gateway, MCP servers, connectors).

One file, standard library only. boto3, which the Lambda runtime provides, is used only to read the API key from AWS Secrets Manager.

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | ✅ | Everything a model reads, before it reads it: system and user text, documents, the history the client sends and tool results on the inference routes, requests to agents on HTTP routes, and model-bound MCP content (prompt templates, resource text, sampling requests), scanned as prompts (checked for prompt injection) |
| Response | ✅ | Model replies on the inference routes and agent replies on HTTP routes, scanned as responses before the client receives them; MCP elicitation messages |
| Streaming | ✅ | Streamed replies are scanned whole before the client receives them, in BUFFERED mode; live token streaming is not available while the RESPONSE interceptor is attached |
| Pre-tool call | ✅ | MCP `tools/call` arguments as a `tool_event` before the target runs, and each tool call a model writes as a `tool_event` before the agent receives it |
| Post-tool call | ✅ | MCP tool results as a `tool_event` before they reach the agent, tool lists and semantic search results as `tools/list` events (a blocked tool is left out of its list); tool results an agent sends back to a model are scanned as prompts before the model reads them |

## What is scanned

Prisma AIRS checks a prompt and a tool event for prompt injection, and does not check a response for it. So everything bound for a model goes as a prompt or a `tool_event`, also text a model wrote earlier (the assistant turns of a history). Text bound for a client goes as a response: a model's reply, an agent's reply, an elicitation. An A2A reply, which another agent's model usually reads, goes as both.

### Model traffic: the inference routes

The interceptor sees inference paths without the gateway's `/inference` prefix. On these routes the path names the API style, and each body is read by the reader of that style; a body without that style's shape is read string by string:

| The client calls | Read as |
|---|---|
| `POST /inference/v1/chat/completions` | Chat Completions |
| `POST /inference/v1/responses` | Responses |
| `POST /inference/v1/messages` | Messages |
| `POST /inference/model/{model}/invoke` and `/invoke-with-response-stream` | InvokeModel, in every body format a model takes |
| `POST /{target}/model/{model}/converse`, `/converse-stream` or `/invoke`, on a passthrough inference target | Converse, InvokeModel, when the body has that shape (see [Agent traffic](#agent-traffic-the-http-routes)) |
| `POST /{target}/v1/chat/completions`, `/v1/responses` or `/v1/messages`, on a passthrough inference target | as the routes above, when the body has that shape |
| Any other path of a target (a provider's own base path, a deployment path) | a Responses body or a messages body (Chat Completions, Messages, Converse-shaped) by its API's reader; InvokeModel's other body formats (`prompt`, `inputText`, `texts`, `inputs`, `message`, `taskType`) only on a path that ends with `/invoke` |
| `GET /inference/v1/models` | the gateway's own model list: passes unscanned (gateway configuration that no model reads), told by its envelope (no request path or `/v1/models`, no header but its content type) and by ids that hold no free text; a model list from a target is read |

Every member of a request or reply is read unless its reader consumes it, at the top of the body and inside its messages, content blocks, Responses items, prompt templates and stream events: nothing is skipped for being unknown, and what is left of an object goes as our JSON text, member names included (what a stream event holds beside what is assembled, by its strings and numbers). The exceptions are members that carry no text a model or a client reads, and they are left out only when they hold no free text (free text: a string of more than 256 characters, or one that holds white space or a URL):

- control parameters: the model, `stream` and its options, `temperature`, `top_p`, `top_k`, the maximum tokens in every spelling, `n`, `seed`, the penalties, `logit_bias`, the logprobs switches, `store`, the service tier, members whose names end in `_version`, `_beta` or `Version`, and the like;
- inside messages, blocks, items and events: ids, types, roles, statuses, cache switches, media types, positions and padding;
- in replies: the members that report (ids, the model, stop and finish reasons, usage, metrics, the service tier, the fingerprint), token log probabilities (`logprobs`: they repeat the reply's text token by token), and what a Responses reply only echoes of the client's request.

An id or report member that holds free text is read like any other member: a role, an index, a block or output position, a stop reason, a content part's type or an MCP server label written as a sentence reaches Prisma AIRS, while `user`, `0` or `end_turn` does not.

A body that is not empty passes unscanned only when nothing in it is free text (`pass: nothing in the body holds text to read (ids, numbers, switches and signatures only)` in the log).

| Content | Point | Sent to Prisma AIRS as |
|---|---|---|
| System and developer text, `instructions`, prompt variables, user turns, documents, and every other request member that is not a control parameter | REQUEST | prompt |
| Structured-output schemas and prediction content (`response_format.json_schema`, the Responses `text.format`, the Messages output format, Converse `outputConfig` and `additionalModelRequestFields`, `prediction`) | REQUEST | prompt: our JSON text of them, with the request's other unread members, ahead of the messages (the model reads them; they are not tools) |
| Tool results the client sends back (tool messages, `tool_result`, `function_call_output`, `toolResult`) | REQUEST | prompt, before the model reads them |
| The assistant turns of the history the client sends (text, reasoning, tool calls) | REQUEST | prompt: at a gateway the client writes the whole history, and the model reads it again |
| Tool definitions (`tools`, `functions`, `toolConfig.tools`) | REQUEST | `tools/list` events, each definition written the way MCP lists a tool, whatever API it is for: its name, description and schemas in MCP's members and everything else under `_meta`, because Prisma AIRS reads a listed tool only there; the members that carry credentials for a tool's server (`headers`, `authorization`, `authorization_token`) are removed first, and every URL in a definition loses its user information and its query members named like keys, tokens, secrets or signatures. What `toolConfig` holds beside its tools goes with the request's other unread members (its `toolChoice` only when it holds free text) |
| The reply: text, reasoning, refusals, audio transcripts, each tool call's name and arguments, and every other member that is not a reporting member | RESPONSE | response, with the request's last message that the model did not write (usually the newest user turn, cut to 2,000 characters and 10 URLs) beside it as the prompt |
| Each tool call the model wrote | RESPONSE | `tools/call` event: the arguments as input; `server_name` the passthrough target, else the target that prefixes the model id, else the gateway; `tool_invoked` the tool, or `web_search` / `web_fetch` for web tools the provider ran |
| Citations (cited text, titles, URLs) and the results of tools the provider ran (web search and fetch, code execution, MCP servers the provider calls) | RESPONSE | prompt, or the output of the provider-run call's `tool_event`: the model read them. A search result's page age and a fetched page's retrieval time go with them when they hold free text (`April 30, 2026`, not `1d`); what a citation's location holds beside its URL and domain, or beside its position, as any member |
| A streamed reply (SSE or AWS event stream) | RESPONSE | assembled from its events, then as above. A streamed choice is read from its delta and also from its message when it carries both (text may be scanned twice; the tool calls of either are scanned), and from any other member it carries; a delta or message that is not an object follows `PRISMA_AIRS_ON_UNSCANNABLE` (and is still read). What an event holds beside what is assembled is read by its strings and numbers, but ids, positions and reports that hold no free text. What an event repeats (a final stream-end event's reply, a citation event's spans) is read for the free text the reply and the request do not hold; so are the earlier states of a Responses stream (never the request they echo) and the items it added before the end, and a streamed annotation for what was not read already (its file name, its other members) |
| An audio reply (`message.audio`, streamed `delta.audio`) | RESPONSE | the transcript as reply text (never masked); the audio data follows `PRISMA_AIRS_ON_UNSCANNABLE`, whatever its length; its other members (the id, the expiry, any other) as any member |
| Signatures, redacted or encrypted reasoning, `encrypted_content`, `encrypted_index`, compaction items, token log probabilities | both | never read or sent |
| Images, audio data, video, PDF and other binary documents | both | `PRISMA_AIRS_ON_UNSCANNABLE` (blocked by default); under `allow`, the text beside them is still scanned |
| A block, item or event type the readers do not know | both | `PRISMA_AIRS_ON_UNSCANNABLE` (blocked by default); under `allow`, it is still read (a block or item as our JSON text, a stream event by its strings and numbers) |
| A member that holds a value of another type than its API gives it (a list member holding text or a number, a text holding an object or a list, an object member holding text) | both | the body is unreadable: `PRISMA_AIRS_ON_UNSCANNABLE` (blocked by default); under `allow`, the text beside the member is still scanned, and in a streamed reply the value too. A reader never fails on such a value, and never reads it as nothing |
| Embedding, rerank and image replies | RESPONSE | an embeddings or rerank reply passes, and an images reply follows `PRISMA_AIRS_ON_UNSCANNABLE`, only when it holds nothing but that shape's members (vectors, scores and other numbers, base64 images, usage, ids, the model, an index); any other member is read, never masked. Number arrays (a vector: two or more numbers, one of them with a fraction or an exponent) are never sent as text, except inside tool arguments, tool results and MCP traffic, which keep their JSON text |

Clients reach these routes at the gateway's `/inference` base. On a gateway with IAM inbound authorization they sign with SigV4 for the service `bedrock-agentcore`, and the stock boto3 `bedrock-runtime` client with `endpoint_url` set to that base works for InvokeModel and its stream.

### Agent traffic: the HTTP routes

Every other path starts with the name of an HTTP target (`/{target}/...`). There the body decides how it is read, whatever the rest of the path says: JSON-RPC (MCP or A2A) first, then the reader of an inference API when the body has that API's shape, else every string and number:

| Body | Point | Sent to Prisma AIRS as |
|---|---|---|
| JSON for an AgentCore Runtime agent or another HTTP target | REQUEST | prompt: every string and number, as the agent reads them (member names, `true`, `false` and `null` are not read); members named like credentials (`api_key`, `token`, `password`, `headers`, `authorization` and the like) are never sent, and URLs lose their user information and key-like query members |
| Its reply: JSON, or SSE events (runs of text events joined as a client shows them), read the same way (credentials never sent) | RESPONSE | response, with the request's text (cut to 2,000 characters) beside it |
| A2A JSON-RPC (0.3 and 1.0): message text (`parts` and `content` both, whether present, absent or null), data parts with their member names (as JSON text), metadata, push-notification URLs (never their credentials: no token or credential member, no user information or key-like query member of the URL; nor any member named like a credential in metadata or the configuration) | REQUEST | prompt |
| An A2A reply: tasks, messages, status updates and artifacts (chunks joined; the names and descriptions of every artifact and artifact update, also under one id), and an error beside a result, as one answer or a stream | RESPONSE | response and prompt |
| An A2A agent card (`GET /{target}/.well-known/agent-card.json`) | RESPONSE | response and prompt: the calling agent's model reads its skills |
| MCP JSON-RPC, answered as JSON or SSE | both | as the MCP traffic below, with the target as `server_name` (tool names carry no target prefix there) |
| A body that is not JSON (plain text, XML, form data) | both | `PRISMA_AIRS_ON_UNSCANNABLE` (blocked by default); under `allow` its text is scanned |
| A request without a body (a ping, a card fetch) | REQUEST | passes |

A body counts as MCP or A2A only when it holds nothing but JSON-RPC members (`jsonrpc`, `id`, `method`, `params`, or `result`, `error`). The interceptor cannot check that an HTTP target really is an MCP or A2A server, so nothing in a JSON-RPC body goes unread there: a method that no rule passes is read whole, and what a method that passes unscanned on the MCP route carries beyond its defined members (the `instructions` of an `initialize` answer, for example) is scanned as a prompt. Tokens alone (ids, versions, cursors, names without white space) still pass unscanned, so a handshake costs no scan. A path suffix chooses nothing: a body sent to `/{target}/v1/responses` that has no Responses shape is read string by string, like any other JSON.

A reply cannot choose its way out of these rules. MCP clients accept an answer with a member of its own beside the JSON-RPC ones, and skip an event they cannot read, so an MCP server's answer goes through the MCP rules below whatever stands beside it, and what stands there is scanned as a prompt, as is an event that is no JSON-RPC message. The same goes for JSON-RPC answers on a stream that was opened or resumed without a request body, and for those to a method of neither protocol (an A2A task or message goes by the A2A rules). A reply to an MCP or A2A client that holds no JSON-RPC message at all is scanned as a response and also as a prompt: the calling agent's model usually reads it, and Prisma AIRS looks for injections in prompts and tool events, not in responses.

### MCP traffic

| MCP traffic | Point | Sent to Prisma AIRS as |
|---|---|---|
| `tools/call` arguments | REQUEST | `tool_event` input; `server_name` is the target, `tool_invoked` the tool (the gateway's `<target>___<tool>` name split at the first `___`) |
| `tools/call` result or JSON-RPC error | RESPONSE | `tool_event` output (the text of each text block and embedded resource, then the rest of the result as JSON), with the arguments as input when both fit one scan |
| `tools/list` result, semantic search (`x_amz_bedrock_agentcore_search`) result | RESPONSE | `tools/list` events: every tool as a member of a bare JSON array, in batches per target, with any member MCP does not have under `_meta`, where Prisma AIRS reads it. A tool that is blocked is left out of the list (see [How it decides](#how-it-decides)). What else the answer holds goes as a prompt when it is free text, the rest of a search result as a tool result |
| `prompts/get` request and result, `resources/read` text, results of other methods (task results included) | both | prompt |
| `sampling/createMessage` from a server | RESPONSE | prompt |
| `elicitation/create` from a server | RESPONSE | response (it is shown to a person) |
| A client's answer to a server (elicitation and sampling results, MCP 2026-07-28 `inputResponses`) | REQUEST | prompt |
| Any other method, including methods added later | both | prompt, or passed when it carries nothing |
| `initialize`, `server/discover`, `ping`, notifications, `logging/setLevel`, `completion/complete`, subscriptions; list and read requests (they carry a cursor or a URI) | both / REQUEST | not scanned |

Text reaches Prisma AIRS as the characters it stands for, on every route: JSON escapes are read before a scan, so a word written after an escaped line break or a character written as a `\u` escape is scanned as such, and JSON inside a text is read in place. JSON bodies in UTF-8, UTF-16 or UTF-32 (told by the byte order mark or by the pattern of null bytes) are read alike, and a member name that appears twice in one object is read in every copy, since a target may take either (with masking on, a body sent on masked keeps the last value of such a member, and a UTF-16 or UTF-32 body goes on as UTF-8). In MCP traffic, the text a model reads (a text block, an embedded resource, a prompt message, resource text, a sampling message) goes as that text, followed by the rest of the message as JSON; it is never written into JSON again, where every quote would be an escape. `_meta` and the opaque `requestState` of MCP 2026-07-28 are protocol data that no model sees and are left out.

## Architecture

**Where it stands**

```mermaid
flowchart LR
    A["Agents and apps<br/>model, A2A and MCP clients"]
    subgraph gw["Amazon Bedrock AgentCore Gateway"]
        direction LR
        RQ["REQUEST<br/>interceptor"]
        RS["RESPONSE<br/>interceptor<br/>(BUFFERED)"]
    end
    subgraph tg["Targets"]
        direction TB
        I["Inference<br/>model connectors,<br/>passthrough targets"]
        H["HTTP<br/>AgentCore Runtime, A2A,<br/>MCP over HTTP"]
        M["MCP<br/>Lambda, OpenAPI, Smithy,<br/>API Gateway, MCP servers"]
    end
    AIRS["Prisma AIRS<br/>/v1/scan/sync/request"]
    A --> RQ --> tg --> RS --> A
    RQ <-. "prompt, tool_event, tools/list" .-> AIRS
    RS <-. "response, prompt, tool_event, tools/list" .-> AIRS
    classDef airs fill:#FA582D,stroke:#C93F1A,color:#fff
    classDef seat fill:#1a7f37,stroke:#116329,color:#fff
    class AIRS airs
    class RQ,RS seat
```

**A model call with a streamed reply**

```mermaid
sequenceDiagram
    autonumber
    participant C as Agent (model client)
    participant G as Gateway
    participant I as Interceptor
    participant A as Prisma AIRS
    participant M as Model

    C->>G: POST /inference/v1/chat/completions {history, tool results, stream}
    G->>I: REQUEST event
    I->>A: prompt (the scans this container has not allowed before), tools/list
    A-->>I: allow
    I-->>G: pass
    G->>M: the request
    M-->>G: streamed reply
    Note over G: BUFFERED: the gateway holds the whole stream
    G->>I: RESPONSE event (the request and the whole stream)
    I->>A: response (beside the newest user turn), a tool_event per tool call
    alt the reply leaks data or carries a poisoned tool call
        A-->>I: block (scan ID)
        I-->>G: 403 in the client's error format
        G-->>C: the client's SDK raises its permission error; no partial text
    else clean
        A-->>I: allow
        I-->>G: pass
        G-->>C: the stream, all at once
    end
```

**A tool call with a poisoned result**

```mermaid
sequenceDiagram
    autonumber
    participant C as Agent (MCP client)
    participant G as Gateway
    participant I as Interceptor
    participant A as Prisma AIRS
    participant T as Target

    C->>G: tools/call crm___lookup {ticket}
    G->>I: REQUEST event
    I->>A: tool_event {input}
    A-->>I: allow
    I-->>G: transformedGatewayRequest (unchanged)
    G->>T: lookup {ticket}
    T-->>G: result (may carry text an attacker planted)
    G->>I: RESPONSE event (request and result)
    I->>A: tool_event {input, output}
    alt the result is poisoned or leaks data
        A-->>I: block (scan ID)
        I-->>G: isError result, same id, scan ID
        G-->>C: the agent's model reads a refusal, not the poisoned text
    else clean
        A-->>I: allow
        I-->>G: the result, unchanged
        G-->>C: result
    end
```

The gateway calls the interceptor on both points for every MCP method and every inference and HTTP request it accepts, with a request id that is the same on both points of one call. MCP events also carry, on a gateway with IAM inbound authorization, the caller's IAM principal; inference and HTTP events carry none. The interceptor answers with the request to forward, or with a response that goes straight back to the client: on the REQUEST point that response means the target is never called. One interceptor entry receives both kinds of events, so a gateway that holds MCP, inference and HTTP targets together needs one function.

## Setup

### Prerequisites

- Prisma AIRS API key and AI security profile ([Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com))
- An AgentCore Gateway with the targets to protect (MCP, inference or HTTP targets), and permission to deploy a CloudFormation stack and update the gateway
- AWS CLI v2 and Python 3.10+ for `deploy/attach.py`, with a boto3 recent enough to know every setting your gateway holds (`attach.py` refuses to write otherwise; tested with boto3 1.45.3); the function itself runs on the Lambda Python 3.13 runtime

### 1. Store the API key

Put the key in a Secrets Manager secret, as the secret string or as JSON `{"api_key": "..."}` (console, or `aws secretsmanager create-secret --name prisma-airs-api-key --secret-string file://key.txt`). The function reads it once per container, without the white space around it (a trailing line break from a file does no harm), and never logs it. A plain `PRISMA_AIRS_API_KEY` variable also works, but anyone with `lambda:GetFunctionConfiguration` can read it.

### 2. Deploy the function

```bash
python3 deploy/make_zip.py          # writes deploy/dist/prisma_airs_gateway.zip (Lambda takes a zip)

aws cloudformation package --template-file deploy/template.yaml \
    --s3-bucket <artifact-bucket> --output-template-file packaged.yaml

aws cloudformation deploy --template-file packaged.yaml --stack-name prisma-airs-gateway-interceptor \
    --capabilities CAPABILITY_IAM \
    --parameter-overrides ApiKeySecretArn=<secret-arn> ProfileName=<profile> \
        GatewayRoleArn=<the gateway's execution role ARN>
```

The template creates the function (`python3.13`, `arm64`, code from the zip of `prisma_airs_gateway.py`), a role that can write only its own log group and read only the given secret (plus `kms:Decrypt` through Secrets Manager when `SecretKmsKeyArn` is set), a log group with retention, and a resource-based permission that lets the gateway's execution role invoke the function. That permission adds a caller and takes none away: principals of the account whose own IAM policies allow `lambda:InvokeFunction` can still invoke it. Its output `FunctionArn` is what the next step attaches. Every setting below except `PRISMA_AIRS_API_KEY` is a template parameter (`ApiKeySecretArn`, `ProfileName` or `ProfileId`, `AirsUrl`, `OnError`, `OnUnscannable`, `ApplyMaskedData`, `AppName`, `ScanTimeoutSeconds`, `ChunkChars`, `Identity`, `StrictVerdict`, `ProviderWebTools`, `OnBlockedTool`); `MemorySize` defaults to 1024 MB for bodies of several MB, `FunctionTimeoutSeconds` to 30.

### 3. Attach it to the gateway

```bash
python3 deploy/attach.py --gateway <gateway-id> --function-arn <FunctionArn>            # shows the change
python3 deploy/attach.py --gateway <gateway-id> --function-arn <FunctionArn> --apply    # writes and verifies it
```

`UpdateGateway` replaces the whole gateway configuration, and a field it is not sent is reset. `attach.py` reads the gateway, copies every field the `UpdateGateway` API accepts (taken from the service model of the installed AWS SDK), adds the interceptor on both points (the RESPONSE point in `BUFFERED` mode; request headers not passed unless `--identity jwt-sub`), and prints the change. With `--apply` it waits until the gateway is `READY` again and checks that every other field is unchanged, that the RESPONSE point is `BUFFERED`, and that no payload filter leaves the response body out of what the interceptor receives. An SDK older than a field cannot copy it: its parser drops the field, and the check after the write would not see it reset. So `attach.py` also reads the gateway's raw answer, and when the gateway holds a setting the SDK does not know it names the setting and writes nothing (exit code 2) until boto3 is upgraded; `--force` writes anyway, without those settings, and says whether the gateway still holds them afterwards. `--request-only` attaches the REQUEST point alone, for clients that need live streaming: model replies, agent replies, MCP tool results and the tool calls a model writes are then not scanned at the gateway (see [Replies and streams](#how-it-decides)). `--detach` removes only this interceptor. If a slot already holds another function, it changes nothing and explains how to use `wrap()` instead: such interceptors often do authorization or token exchange, and replacing them would remove that.

### 4. Verify

Copy [`examples/env.example`](./examples/env.example) to `.env`, fill in `GATEWAY_URL`, `AWS_PROFILE` and `AWS_REGION` (for `--http`, also the settings of the routes to check) and uncomment what you filled in. Then load it and run the checks of the MCP route, and of the inference and HTTP routes:

```bash
cp examples/env.example .env
```

```bash
set -a; source .env; set +a
python3 scripts/validate.py
python3 scripts/validate.py --http
```

Live checks through real MCP clients (the MCP Python SDK over SigV4, and the Strands Agents `MCPClient` for MCP 2026-07-28) against the example targets in [`examples/`](./examples/): a harmless call passes; an injection in the arguments is blocked before the tool runs; a poisoned result, a poisoned prompt, a poisoned resource and a poisoned embedded resource are blocked; a test card number in a result or in the arguments is masked (masking profile) or blocked; a card written after an escaped line break is read; a large result is scanned in parts and passes; images and blobs follow the unscannable setting; the block shapes, ids and error code are what clients receive.

With `--http` the script checks the inference and HTTP routes, through raw HTTP clients signed with SigV4 (the Chat Completions, Responses and Messages APIs, AgentCore Runtime, A2A, MCP over HTTP) and the AWS SDK `bedrock-runtime` client (InvokeModel, Converse and their streams): a harmless call on each route; an injection in the user turn, the system text, a fetched page in the history, and the description and the parameters of a tool, blocked before the model, beside the same history with a harmless page that passes; the agent card, A2A messages and streams, and MCP over HTTP; the replies of the example mock model service ([`examples/mock_model.py`](./examples/mock_model.py), behind a passthrough inference target named by `MOCK_TARGET`) in five API styles, streamed and not: a harmless reply and a harmless tool call pass, a test card number is masked or blocked (always blocked when streamed), an injection in a tool call the model wrote is blocked; masking of requests before the model (the mock says whether the card number reached it, so a reply masked at the response point cannot pass for it); gzip requests and replies; and, with `INTERCEPTOR_LOG_GROUP` and `MOCK_LOG_GROUP`, one `transaction_id` on both points, no client address or header in the logs, and no request blocked or masked at the REQUEST point reaching the mock as it was sent. Each target is a setting in `examples/env.example`; a check whose setting is empty is skipped, and a run in which every check was skipped exits with 1.

A check that expects a detection passes only on a block that Prisma AIRS decided, which carries its scan ID, from the point the check names: an outage, a refusal, content that cannot be scanned or a block at the other point fails it. Each check prints PASS, FAIL or SKIP with the scan ID; `--only poisoned-list`, `--only outage`, `--only wrap`, `--only provider-web-tools`, `--only stream-mode` and `--only request-only` run the checks that need the gateway or the function set up differently.

A gateway created without a protocol type accepts MCP protocol 2025-03-26 only, until `protocolConfiguration.mcp.supportedVersions` lists the versions your clients use.

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `PRISMA_AIRS_API_KEY_SECRET_ARN` | | Secrets Manager secret that holds the API key (recommended) |
| `PRISMA_AIRS_API_KEY` | | The API key itself; used instead of the secret when both are set |
| `PRISMA_AIRS_PROFILE_NAME` / `PRISMA_AIRS_PROFILE_ID` | | AI security profile, by name or id |
| `PRISMA_AIRS_URL` | US: `https://service.api.aisecurity.paloaltonetworks.com` | EU (Germany): `https://service-de.api.aisecurity.paloaltonetworks.com`; other regions are listed on [pan.dev](https://pan.dev/airs/). HTTPS only; redirects are refused so the key never goes to another host |
| `PRISMA_AIRS_ON_ERROR` | `block` | `allow` lets calls through when Prisma AIRS is unreachable, times out, answers 5xx or 429, sends an answer without a verdict, or no key or profile is set |
| `PRISMA_AIRS_ON_UNSCANNABLE` | `block` | `allow` lets content through that cannot be read as text: images, audio data, blobs, long base64 runs (cut out of the text, whose rest is still scanned), a block, item or event type the readers do not know (still read), a member that holds a value of another type than its API gives it (a number or an object where text belongs, text where a list belongs: such a value labels the body unreadable; the text beside it is still scanned, and in a streamed reply the value too), a compressed body that cannot be decompressed within 6 MiB (decision label `gzip` or `deflate`), an event stream that cannot be decoded, a body that is not JSON (its text is then scanned), and the batches of the gateway's STREAM response mode (passed unscanned). Content nested more than 512 levels deep is blocked whatever this says: its sender chose the nesting |
| `PRISMA_AIRS_APPLY_MASKED_DATA` | `false` | `true` writes the masked copy from Prisma AIRS into the content instead of blocking (needs a profile that masks sensitive data): MCP tool arguments and results, the user, system and tool-result text of inference and HTTP requests, and the text of replies that are not streamed, when every other scan of the point passed cleanly and no copy of the text is left where a masked copy cannot go; see Masking below |
| `PRISMA_AIRS_APP_NAME` | | `metadata.app_name` becomes `AWS-AgentCore-Gateway-<value>` (`AWS-AgentCore-Gateway` when unset) |
| `PRISMA_AIRS_TIMEOUT_S` | `10` | Seconds for each scan request |
| `PRISMA_AIRS_CHUNK_CHARS` | `20000` | Characters per scan, from 1000 to 90000 |
| `PRISMA_AIRS_IDENTITY` | `iam` | `iam`: `metadata.app_user` is the caller's IAM principal ARN (without its path) on MCP traffic; inference and HTTP events carry no principal, so those routes send no `app_user`. `jwt-sub`: the `sub` claim of the bearer token, read only when the gateway passes request headers to the interceptor (`attach.py --identity jwt-sub`); headers carry tokens, which is why they are off by default |
| `PRISMA_AIRS_STRICT_VERDICT` | `false` | `true` treats an allow whose detection services timed out or failed as an error (then `PRISMA_AIRS_ON_ERROR` decides) |
| `PRISMA_AIRS_PROVIDER_WEB_TOOLS` | `allow` | `block` refuses requests that declare web search or fetch tools, or MCP servers, that the model provider runs, whose content reaches the model before any interceptor sees it: on the inference routes, and wherever a body sent to a target has a model API's shape, whatever its path (see [Web search and fetch](#web-search-and-fetch)) |
| `PRISMA_AIRS_ON_BLOCKED_TOOL` | `remove` | What happens to a tool list when Prisma AIRS blocks one of its tools. `remove` leaves that tool out and passes the others, once they were allowed on their own; `block` keeps the whole list back, so a client that lists the tools before anything else gets none |

An invalid value (an unknown posture, a URL that is not HTTPS, a chunk size out of range) blocks every call until it is fixed, whatever the postures say, so a misconfiguration shows on the first call. An API key that still holds a control character is refused the same way (a key from the secret on the first call that needs it); the message names the setting, never the key.

Prisma AIRS accepts at most 100 bytes for `app_name`, `app_user`, `ai_model`, `session_id` and `transaction_id`. A longer value is shortened to its first 83 bytes plus `~` and 16 hex digits of its SHA-256, so it stays readable and distinct; an IAM role or user ARN loses its path first, so the role name stays.

## How it decides

**Fail closed.** Every content item is its own scan request, and the call is blocked when any of them is blocked. Outages (unreachable, timeout, HTTP 5xx or 429, an answer without a verdict) follow `PRISMA_AIRS_ON_ERROR`. Refusals (any other HTTP error, such as a rejected key or an over-size request, and a request that could not be encoded) always block: content can provoke them, so they must not depend on the posture. The function keeps two seconds of its Lambda time for its answer and blocks when its time budget runs out before every scan has finished. It never raises: a raised error, or an output the gateway cannot use, would reach the client as a gateway error (an HTTP 400 on the inference and HTTP routes).

**A blocked tool in a list.** A client asks for the tool list before anything else, so blocking the list for one tool would leave an agent with none. Prisma AIRS answers a tool list with a finding per tool. With `PRISMA_AIRS_ON_BLOCKED_TOOL=remove` (the default) the interceptor leaves the blocked tools out, sends the rest to Prisma AIRS again, and passes it only when that scan allows it; the log line names what was left out. A finding is not always a block, because a detection can be set to alert: when several tools of one scan have findings, each is also scanned alone (up to 10; beyond that all of them count as blocked), and those that Prisma AIRS allows stay.

The whole list is blocked when it is not certain which tool was meant, when something beside the tools is blocked, when any other scan of the list did not end in an allow with every detection run (an outage included, whatever `PRISMA_AIRS_ON_ERROR` says), or when no tool is left; the log line says which. A page of a longer list goes on empty instead, so that the other pages still arrive. This applies to `tools/list` and to the gateway's semantic search (whose result must hold nothing but its list), on the MCP route and on MCP servers over HTTP, whether they answer in JSON or with an event stream. A tool that is left out is hidden, not forbidden: an agent that knows its name can still call it, and the call and its result are scanned like any other.

**Routes.** An inference path starts with `v1` or `model` (the gateway drops its `/inference` prefix, URL-decodes model ids and drops a trailing slash), and there the path names the API style. Every other path starts with an HTTP target's name, and there the body decides: a passthrough inference target carries the same inference paths after its name, but a body is read by an API's reader only when it has that API's shape. Unknown paths, the gateway's own 400 and 404 answers and provider errors reach both points too: they are read like any body (an error by its strings and numbers), and a body that holds no free text passes. The query string never reaches the interceptor (the gateway leaves it out of the event), so a target that reads query parameters gets them unscanned: send search and fetch input in the body, or through an MCP tool.

**Replies and streams.** `attach.py` attaches the RESPONSE point in `BUFFERED` mode: the gateway holds each reply until the interceptor answers. A streamed reply arrives once, whole, after the target finished. The interceptor decodes it (SSE, in each framing the inference connectors use, and AWS event-stream frames, their checksums checked), assembles it like the same reply not streamed, scans it, and passes it unchanged or replaces it with a block: a stream client then gets the 403 error and no partial data. The trade-off: the client receives the stream all at once after the scan, not token by token.

- **STREAM response mode** (set on the gateway, not by `attach.py`): the gateway calls the RESPONSE point once per batch of events. A block can then no longer land before the client reads (only the first batch sets the status, and text already sent stays sent), so batches are not scanned and follow `PRISMA_AIRS_ON_UNSCANNABLE`. `allow` passes every batch unscanned. `block` (the default) answers the first batch with status 403 and every event blanked, and blanks the events of later batches. What clients then get (measured):
  - clients of the inference connectors: the gateway's own 403, "The response was rejected by the response interceptor", without the scan ID (the AWS SDK raises `AccessDeniedException`);
  - clients of passthrough inference targets and HTTP targets: a 403 with `application/json`, followed by the target's events, blanked (SSE `data: {}` lines, or event-stream frames holding `{}`). The AWS SDK cannot decode that body and raises a decoding error (in Python, `UnicodeDecodeError`), not `AccessDeniedException`; no text of the reply reaches the caller.

  Replies that are not streamed are still scanned in this mode. After `--apply`, `attach.py` reports a RESPONSE point that is not `BUFFERED`.
- **Live streaming with `--request-only`**: only the REQUEST point is attached, and streams reach clients live. What models and targets receive through the gateway is still scanned before they read it; nothing on the reply side is scanned at the gateway: model replies, the tool calls a model writes, agent replies and MCP tool results reach the client unscanned. An MCP tool result is then scanned only if the agent sends it on to a model through the gateway's inference routes.

**Block shapes.** A block answers the client in the format it reads, with a neutral message that carries the scan ID (or a reference when no scan ran):

| Route | Status | Body | What clients show (measured) |
|---|:---:|---|---|
| Chat Completions, Responses | 403 | `{"error": {"message": "...", "type": "permission_error", "code": "403"}}` | their Python SDK raises `PermissionDeniedError` once, with the message |
| Messages | 403 | `{"type": "error", "error": {"type": "permission_error", "message": "..."}}` | its Python SDK raises `PermissionDeniedError` once, with the message |
| InvokeModel, Converse | 403 | `{"message": "...", "__type": "AccessDeniedException"}` | boto3 raises `AccessDeniedException` (measured on InvokeModel and its stream) |
| AgentCore Runtime, other JSON targets, and any reply to a request without a body (an A2A agent card, for example) | 403 | `{"error": {"message": "..."}}` | the status and the body |
| A2A JSON-RPC calls, MCP servers over HTTP | 200 | a JSON-RPC answer with the request's id, as on the MCP route below | the answer, as sent |
| MCP route, `tools/call` (the semantic search tool included) | 200 | `{"result": {"content": [{"type": "text", "text": "Blocked by Prisma AIRS: ..."}], "isError": true}}`, plus `"resultType": "complete"` when the request's protocol version is 2026-07-28 or later (clients of that version reject a tool result without it) | the agent's model reads the refusal as the tool's answer |
| MCP route, every other method | 200 | a JSON-RPC error with code **-30403**, the message, and `data.scan_id` | the error |

On the inference and HTTP routes a block always sets `contentType` to `application/json` (a stream request would otherwise keep its stream type on the JSON body), carries no headers (none would reach the client), and is never a 5xx or 429 (the SDKs would retry it twice, each time with a new scan). At RESPONSE it replaces the whole reply. The code -30403 sits outside JSON-RPC's reserved range (-32768 to -32000), where the JSON-RPC and MCP codes live, and differs from the gateway's own codes (-32002, -20001, -32602).

**Masking.** Off by default: sensitive data follows the verdict and blocks. With `PRISMA_AIRS_APPLY_MASKED_DATA=true` and a masking profile, the masked copy from Prisma AIRS is written back instead:

- MCP traffic, on the MCP route and on MCP servers over HTTP (one JSON answer, not an SSE stream): the tool arguments the target receives (REQUEST) and, in a tool result (RESPONSE), the text of each text block and embedded resource and the strings of the rest of the result, such as `structuredContent`.
- Inference and HTTP requests: user, system and developer text, `instructions`, prompt variables, documents and tool results, A2A message text, and the strings of any other JSON body. The body goes on re-serialized (compressed again the way it came: gzip, zlib or raw deflate; a UTF-16 or UTF-32 body as UTF-8), and the gateway sets its new length.
- Replies that are not streamed: the reply text (message content, output text) and the strings of an HTTP target's JSON reply; the status and headers stay the target's.

It applies only when sensitive data is the only detection, the content went in one scan, every other scan of the point allowed with a verdict whose detections all ran (never after an outage, whatever `PRISMA_AIRS_ON_ERROR` says, a refusal, a detection that timed out or failed, or a time budget that ran out), the masked copy's own verdict says every detection ran, every masked character maps back exactly onto the original strings, and every copy of the masked text can be rewritten; otherwise the call is blocked. So a reply that also carries the same text in its logprobs (top logprobs and output-text logprobs included), in a token list (a completion's tokens, a Converse reply's `additionalModelResponseFields`) or in audio (a transcript, or the sound itself) is blocked, not masked, and so is a body that holds the masked text again in a member that was not scanned (a member named like a credential, an id). Never masked, so a finding there blocks: the assistant turns of a history, reasoning text, the tool calls a model writes, citations and the results of tools the provider ran, streamed replies, A2A replies and A2A data parts, tool lists and tool definitions, text read from members no reader knows (at the top of a body or inside its messages), a string whose URL lost a credential, and a reply that had to be copied to leave its vectors or images out. With masking on, the RESPONSE point scans the reply (or the tool result) without the request beside it, because the RESPONSE event carries the client's original request, not the masked one.

**Verdict cache.** At the REQUEST point of the inference and HTTP routes, a scan that this container already sent and Prisma AIRS allowed cleanly is not sent again when exactly the same scan comes again. The key is a SHA-256 of the API key, the endpoint, the profile, the kind of scan and the exact content of that scan, so the cache never changes what is scanned together: a history is scanned as it is sent, and text allowed in pieces is scanned again when it arrives joined. A chat request repeats the whole conversation, so the cache saves the scans whose content did not change, such as a request sent again or the first chunks of a long history. Blocks, errors, degraded and masked verdicts are never kept. Entries last 10 minutes (at most 4,096 per container), so a profile edited in Strata Cloud Manager applies to text already allowed within 10 minutes. Another container scans again, so nothing reaches a model without a scan by the container that passes it. The cache is never used at RESPONSE or for MCP traffic.

**Compressed bodies.** A compressed body reaches the interceptor still compressed, and passthrough targets accept it, so it is never passed unread: the interceptor recognises gzip and deflate (zlib or raw) by their bytes (it does not see the Content-Encoding header by default), decompresses the body whole, up to 6 MiB of decoded bytes (no body the gateway passes uncompressed can be larger), and reads the result like any body, on both points. A body that cannot be decompressed whole within that size, holds bytes after its end, or is compressed twice follows `PRISMA_AIRS_ON_UNSCANNABLE`. So does a body that a client would read differently: a reply whose Content-Encoding header (which the RESPONSE event does carry) names another coding than the one the body was read in (`content_encoding`), and a body without that header whose compressed bytes hold text of their own, in a gzip header's file name for example (`hidden_text`). A reply whose content type names a character set in which a client would read it differently follows the same setting (`charset`): UTF-8, ASCII, ISO-8859-1 and Windows-1252 are read, and UTF-16 and UTF-32 in JSON. The gateway forwards the target's Content-Encoding header after a rewrite, so a block that replaces a reply the target compressed is compressed too: with gzip under `gzip` or `x-gzip`, in the zlib format (HTTP's deflate) under `deflate`. A block that replaces a reply in br or zstd (which the standard library cannot write, nor read) stays plain JSON under that header, and the client cannot decode it; the reply itself still never reaches the client. A masked copy goes back compressed the way its body came.

**Correlation and identity.**

- `transaction_id` is the gateway's request id, the same on both points of one call and on every batch of a streamed reply; the gateway does not retry an interceptor, and a client's retry is a new request with a new id. Without it, a hash of the call. Every scan of one call (chunks and batches) shares it.
- `ai_model`, on the inference routes only: the model the reply names, else the requested one (the body's `model`, else the model id of the path); an ARN loses its partition, service, region and account. MCP traffic carries no model id, and an HTTP target's body is the agent's own schema, so neither sends one.
- `session_id`: the AgentCore Runtime session header, which the RESPONSE point finds in the target's reply headers (the REQUEST point only when request headers are passed); else, on MCP traffic, the MCP session id (`Mcp-Session-Id`): on MCP servers over HTTP the RESPONSE point finds it in the server's reply headers, and the REQUEST point and the MCP route see it when request headers are passed; else the A2A `contextId`.
- Agent metadata (`agent_meta`), on an AgentCore Runtime target called by its long-form path (`/{target}/runtimes/{runtime ARN}/invocations`, the ARN decoded or still escaped), at both points: `agent_id` is the runtime's id and `agent_arn` its ARN with the account left out (partition, service, region and runtime kept), each fitted to the field limits (256 and 2,048 bytes). The account id is never sent or logged.
- `app_user` comes from `PRISMA_AIRS_IDENTITY`. Inference and HTTP events carry no caller principal, even with request headers passed, so those routes send `app_user` only under `jwt-sub`, from a bearer token.
- Passing request headers (`attach.py --identity jwt-sub`) hands the interceptor every client header on both points: the caller's authorization header (a SigV4 signature or a bearer token), the session token header and the client's IP address (`X-Forwarded-For`). Headers are never logged; of their values, only the token's `sub` and the session ids are sent to Prisma AIRS. The client's IP address is never logged or sent.

**Sizes and time.** Long content is split into chunks of `PRISMA_AIRS_CHUNK_CHARS` (20,000 characters by default) with an overlap, so each scan stays far below Prisma AIRS's 2 MB request limit and its 100-URL limit. Tool lists and tool definitions go in batches of whole tools within the same limits. Up to four scans of one point run at the same time, and the first block ends the wait (a point whose content could be masked waits for every verdict). There is no cap on the number of scans: the function's time budget bounds a call, and running out blocks.

The gateway enforces the Lambda payload limit of 6 MB itself, before it invokes the interceptor, and fails closed with its own HTTP 400:

- REQUEST: `Request payload too large for Lambda function ...`; neither the interceptor nor the target runs.
- RESPONSE: `Combined interceptor payload (request + response) exceeds Lambda synchronous invocation limit of 6 MB ...`; the target has run, and the client gets the 400 instead of the reply. One RESPONSE event carries the request and the reply, both base64-encoded, so a 1.7 MB request whose reply echoes it twice already fails.

The interceptor never receives a cut or dropped body. `--request-only` leaves out the RESPONSE event, and the reply scan with it; a payload filter that leaves the response body out removes what the interceptor scans, and `attach.py` reports one. In `BUFFERED` mode the gateway waited at least 40 seconds at REQUEST and 35 seconds at RESPONSE (measured; longer waits were not measured), and in STREAM mode 30 seconds for each batch. With the template's 30-second function timeout the interceptor's own time budget decides, and a call whose scans do not finish in time is blocked with the neutral message. Keep the function timeout at 35 seconds or less: where the gateway stops waiting first, the client gets the gateway's own HTTP 400 instead of the block (it still fails closed; the gateway never retries an interceptor).

**The response point never turns a block into an allow.** Whatever Prisma AIRS blocks stays blocked. A block returned on the REQUEST point still reaches the RESPONSE point as the response body. It carries an HMAC tag keyed from the API key and bound to the gateway's request id (a top-level member `com.paloaltonetworks/prisma-airs-block` of an inference or HTTP block; `result._meta` or `error.data` of a JSON-RPC block), and passes there without a second scan; any other body, including text that looks like a block, is scanned.

**Other MCP shapes.** A JSON-RPC batch is blocked on both points, from an MCP server over HTTP too (MCP 2025-06-18 removed batches). A message that carries both `result` and `error` is scanned through both, and an `error` that is null or empty never hides the result. Requests without a body (a stream opened with GET, a session closed with DELETE) pass the REQUEST point; what such a stream carries back is still scanned.

**Constants in the file** that can be tuned where the module is vendored: `BLOCK_ERROR_CODE` (-30403), `TAG_OWN_BLOCKS` (`True`; with `False` a block carries no tag and is scanned again on the RESPONSE point), `CHUNKED_TOOL_CONTENT` (`"tool_event"`; `"prompt"` sends the parts of a tool argument or result too long for one scan as prompts), `MAX_PARALLEL_SCANS` (4), `TIME_MARGIN_S` (2 seconds), `GZIP_MAX_BYTES` (6 MiB), `CACHE_ENTRIES` (4096) and `CACHE_SECONDS` (600), `STREAM_SEEN` (1024 request ids a container remembers to tell the first batch of a STREAM reply), `CONTEXT_CHARS` (2000) and `CONTEXT_URLS` (10), `LONE_SCANS` (10 tools with findings scanned alone) and `NAMED_TOOLS` (10 left-out tools named in the log).

## Web search and fetch

Web content reaches a model on four paths. The interceptor scans what passes the gateway on each:

| Path | Who fetches | What is scanned |
|---|---|---|
| A gateway tool: the Web Search connector, or any MCP tool that fetches | the target, behind the gateway | the query or URL (tool arguments) before the tool runs; the results before the agent's model reads them |
| A tool the agent runs itself, with its model calls on the inference routes | the agent | the call, in the model's reply (`tool_event`, RESPONSE); the result, in the next request (prompt, REQUEST), before the model reads it |
| A web tool, or an MCP server, that the model provider runs | the provider, inside its service | what the reply shows, before the client: queries and URLs (`tool_event` input), results and cited text (`tool_event` output and prompt), the answer (response). The pages themselves reach the model before any interceptor sees them |
| A fetch inside an AgentCore Runtime or A2A agent, an AgentCore Browser session, a web search API call made directly to AWS | outside the gateway | not seen; what the agent then sends to a model through the gateway is scanned like any request |

Measured on a live gateway: the Web Search connector returns its snippets as JSON text in one text block (scanned as the tool's result, like any MCP tool result); Bedrock's web search on the Responses route shows the queries, the URLs it opened, their sources (with `include`) and citations, never snippets or page text, and its reasoning is encrypted.

**Provider-run web tools.** A request declares them as tools: a Responses `web_search` tool, a Messages `web_search_*` or `web_fetch_*` tool, a Converse system tool for web grounding, or Chat Completions `web_search_options`. A request can also hand the provider MCP servers to call (a tool of the Responses API's `mcp` type, the Messages API's `mcp_servers` and its `mcp_` tool types), whose results reach the model the same way. With a fetch tool declared, every URL in the request is also scanned at REQUEST (without user information, query and fragment, and never from members that carry credentials), since the provider may fetch it. The credentials in a provider-run MCP server's `server_url` (user information, and query members named like keys, tokens, secrets or signatures) are removed before any scan, as `headers` and `authorization` members are, on every path. `PRISMA_AIRS_PROVIDER_WEB_TOOLS=block` refuses requests that declare provider-run web tools or MCP servers, on the inference routes and wherever a body sent to a target has a model API's shape (a provider's own base path behind a passthrough target included), with a 403 in the client's format ("Blocked by Prisma AIRS: the request declares a provider-run web tool, which this gateway does not allow"), so web content reaches models only through gateway or agent-run tools, which are scanned before the model reads them. A body that is not a model API's (an agent's own JSON) is not refused for a member that looks like a tool. Other tools a provider runs (code execution, file search) bring no web content and are not refused; what they return in the reply is scanned.

## Agents behind the gateway

Measured with a Strands agent, on a developer's machine and on AgentCore Runtime, whose model calls, tools and own endpoint were all behind one gateway:

- **Model calls:** give the Bedrock model class of Strands `endpoint_url="<gateway URL>/<passthrough inference target>"`. It calls Converse, which is not served under `/inference`.
- **Tools:** an MCP client on `<gateway URL>/mcp`, each request signed as in [`examples/client.py`](./examples/client.py).
- **No way around the gateway:** give the agent's role `bedrock-agentcore:InvokeGateway` on this gateway, and neither `bedrock:InvokeModel` nor access to the tools behind it.
- **A blocked model call stays in the agent's history.** It reaches the agent as an exception, but Strands has already added the user's message to its messages and sends it again with the next question, which is then blocked too, however harmless it is. Cut the history back to where it was before the turn. The same goes for any framework that keeps the message:

```python
from botocore.exceptions import ClientError

def ask(agent, prompt):
    before = len(agent.messages)
    try:
        return str(agent(prompt))
    except ClientError as error:
        message = error.response["Error"]["Message"]
        if "Blocked by Prisma AIRS" not in message:
            raise
        del agent.messages[before:]          # or the refused turn blocks every later one
        return message
```

- **Handle the block inside the agent.** On AgentCore Runtime an exception that nobody handles reaches the caller as HTTP 424 `Received error (500) from runtime`, without the message and the scan ID.
- **Scans:** a question that needs one tool took 5 to 8 scans, about 1 to 1.5 of its 3 to 4 seconds, and no more in the fourth turn of a conversation than in the third, because a container does not send text again that Prisma AIRS allowed.
- **A blocked tool result needs nothing:** the agent's model reads the refusal as the tool's answer, and the conversation goes on. A user's question that is blocked on the agent's own route never reaches the agent, so it leaves nothing behind either.

## wrap(): next to your own interceptor

A gateway holds one REQUEST and one RESPONSE interceptor. If yours already holds them, keep it and run the scan around it in the same function:

```python
from prisma_airs_gateway import wrap

def my_interceptor(event, context):
    ...   # your authorization, token exchange or header rewriting

handler = wrap(my_interceptor)
```

- **REQUEST:** the client's request is scanned before your code runs, so a credential your code adds is never sent to Prisma AIRS. A blocked request never reaches your code. A masked request reaches your code masked.
- **RESPONSE:** the target's answer is scanned before your code sees or changes it. A tool list reaches your code without the tools that were left out, and an answer of yours that changes nothing does not bring them back.
- Your own block stays a block. An exception in your code, `None`, or an output the gateway would not accept (on inference and HTTP routes, a body that is not base64 among them) blocks the call. An empty `{"mcp": {}}` answer on the RESPONSE point (which would give the client an empty body) is replaced by the response itself. On inference and HTTP routes a masked body stays in when your code returns an empty answer or changes only the headers or the status.

Deploy `prisma_airs_gateway.py` next to your interceptor and give the function the same settings. See [`examples/wrapped_interceptor.py`](./examples/wrapped_interceptor.py). `wrap()` runs in the same Lambda function as your code; an interceptor in another language, or chaining to another function by ARN, is not supported.

## Examples

| File | What it is |
|---|---|
| [`examples/lambda_tools.py`](./examples/lambda_tools.py), [`tool_schema.json`](./examples/tool_schema.json) | A Lambda target with three tools: `echo`, a `lookup` that returns stored ticket notes (some carry the test records the live checks use), and `data_rows` |
| [`examples/mcp_server.py`](./examples/mcp_server.py) | A minimal MCP server for a Lambda function URL with IAM auth: prompts, resources (text and a PNG blob), `structuredContent`, an image block, an embedded resource |
| [`examples/client.py`](./examples/client.py) | An MCP client (MCP Python SDK) signed with SigV4: lists the tools, makes a call that passes and one that is blocked |
| [`examples/wrapped_interceptor.py`](./examples/wrapped_interceptor.py) | `wrap()` around a customer interceptor that denies one tool |
| [`examples/mock_model.py`](./examples/mock_model.py) | A mock model service for `scripts/validate.py --http`: a Lambda function behind a function URL with IAM auth that answers the Chat Completions, Responses and Messages APIs, InvokeModel and Converse, streamed and not, with the test records of `lambda_tools.py` chosen by a marker word in the request; no model, no outbound calls |
| [`examples/env.example`](./examples/env.example) | Every setting, for the function and for the client scripts; it loads with `set -a; source .env; set +a` |

To put the example targets behind a gateway: deploy `lambda_tools.py` as a Python 3.13 function and add it as a Lambda target named `example-tools`, with `tool_schema.json` as its inline tool schema. Deploy `mcp_server.py` as a function with a function URL (auth type `AWS_IAM`) and add it as an MCP server target named `example-mcp`, whose outbound credential is the gateway's IAM role for the service `lambda`. The gateway's execution role needs `lambda:InvokeFunction` on the tools function and `lambda:InvokeFunctionUrl` on the server function. For the `--http` checks, deploy `mock_model.py` and `lambda_tools.py` together in one zip (handler `mock_model.handler`) as a function with a function URL (auth type `AWS_IAM`), and add the URL as a passthrough inference target, whose outbound credential is the gateway's IAM role for the service `lambda` (the role needs `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction` on it); set `MOCK_TARGET` to the target's name and `MOCK_LOG_GROUP` to the function's log group.

## Logging

One line per decision, `INFO` for allows, masks and pass-throughs, `WARNING` for blocks, for tool lists that went on without a blocked tool (`"action": "remove"`, naming the first ten, or giving the place in the list of a tool whose name is more than letters, digits, `_`, `.` and `-`), and for outages that `PRISMA_AIRS_ON_ERROR=allow` let through. It carries the point, the method (the JSON-RPC method on MCP traffic and on MCP and A2A targets), the action, the scan IDs, the reason, the transaction id and the time, plus the tool name on the MCP route and, on inference and HTTP routes, the route, the target the path names and the model of an inference route. It never carries content, keys, tokens or headers (should any text ever carry the API key, it is written as `[api key]`):

```
[WARNING] prisma_airs {"point": "RESPONSE", "method": "tools/call", "action": "block", "scan_ids": ["..."], "reason": "verdict: blocked by Prisma AIRS (category malicious)", "transaction_id": "...", "ms": 412.0, "tool": "crm___lookup"}
[WARNING] prisma_airs {"point": "REQUEST", "method": null, "action": "block", "scan_ids": ["..."], "reason": "verdict: blocked by Prisma AIRS (category malicious)", "transaction_id": "...", "ms": 380.0, "route": "chat_completions", "model": "..."}
```

`route` is `chat_completions`, `responses`, `messages`, `invoke`, `converse`, `models`, or `http` for an HTTP target.

## Testing

The offline suite needs Python 3.10+ and pytest (plus boto3 and PyYAML for the deploy tests); the live checks run against a deployed gateway (see [Verify](#4-verify)):

```bash
python3 -m pytest tests
python3 scripts/validate.py --http
```

The offline suite replays real gateway events and real Prisma AIRS answers (recorded and scrubbed, in `tests/fixtures/`), with Prisma AIRS stood in for at the HTTP layer: MCP events, and the events of every inference and HTTP route, recorded on a gateway that held inference connectors, an AgentCore Runtime agent, an A2A agent, an MCP server over HTTP, a Lambda target and the Web Search connector (requests and replies, streamed replies in `BUFFERED` and STREAM mode, compressed bodies, blocks, the gateway's own errors). `attach.py` is tested at the HTTP layer of the AWS SDK, so its parser reads the gateway's answers as it would live. The readers of model requests and replies also run the shared request and reply vectors of the Prisma AIRS SDK hooks (all but the seven for operations the gateway does not route), so on the bodies those vectors hold they give what the hooks give. The gateway reads more than the hooks: the assistant turns of a history, which the hooks leave out; every member the readers do not read, at the top of a body and inside its messages, blocks, items and stream events; A2A, MCP over HTTP and agents' own JSON. It also joins the text blocks of a streamed Converse reply without a separator, and never sends members named like credentials.

Live, in us-east-1, on 22 December 2026, at the final code, on three gateways and two security profiles (one that blocks every detection, one that masks DLP matches):

- A gateway with only MCP targets (the example Lambda target and the example MCP server): `scripts/validate.py` passed 31 of 31 checks on each profile, through the MCP Python SDK over SigV4 and the Strands Agents `MCPClient`; the `--only` outage, poisoned tool list and `wrap()` checks passed.
- A gateway with MCP, inference and HTTP targets together (the Bedrock Runtime and Bedrock Mantle connectors, a passthrough target to Bedrock Runtime for Converse, the example mock model service behind a passthrough target, an AgentCore Runtime agent, an A2A agent, an MCP server over HTTP, a Lambda target and the Web Search connector): `scripts/validate.py --http` passed 109 of 109 checks on each profile, through raw HTTP clients signed with SigV4 (the Chat Completions, Responses and Messages APIs, AgentCore Runtime, A2A, MCP over HTTP) and the AWS SDK `bedrock-runtime` client (InvokeModel, Converse and their streams), streamed replies, gzip requests and replies, and masking write-back included; `--only provider-web-tools`, `--only stream-mode` and `--only request-only` passed on the blocking profile.
- Both of these again on the blocking profile with the example MCP server answering as an event stream (`EXAMPLE_ANSWER_SSE=1`): 31 of 31 and 109 of 109.
- The MCP Python SDK client over SigV4 against an MCP server over HTTP that answers in ordinary and in odd forms (JSON, an event stream, an event stream that starts with an event without data, an answer with a member of its own, a batch, a compressed body and a character set that read differently at the client): a poisoned tool and an injected result arrived in none of them, the other tools and a harmless result in each of the first four; the last three are refused whole.
- A Strands agent, on a developer's machine and on AgentCore Runtime, whose model calls, tools and own endpoint were behind one gateway (see [Agents behind the gateway](#agents-behind-the-gateway)).

What was not tested live is listed under [Limitations](#limitations).

## Limitations

- **Lists of prompts and resources are blocked whole** when one of their entries is: Prisma AIRS names the entry it blocked only for tools.
- **The reply of a plain HTTP target is scanned as a response**, which Prisma AIRS does not check for prompt injection: the interceptor cannot tell an agent's answer to a person from a tool's result that an agent hands to its model. For a tool, use an MCP target, or send the agent's model calls through the gateway too, where the result is scanned as a prompt before the model reads it.
- **Traffic that does not pass the gateway is not seen.** Tools that run inside the agent's own process are covered by the in-loop integrations ([bedrock-agentcore](../bedrock-agentcore/), [strands-agents](../strands-agents/)), and model calls made directly to Bedrock by the [Bedrock SDK hooks](../bedrock-sdk-hooks/). Fetches made inside AgentCore Runtime or A2A agents, AgentCore Browser sessions and web search API calls made directly to AWS (`InvokeWebSearch`) do not pass the gateway either; what such an agent sends to a model through the gateway is scanned.
- **The A2A agent card names the target's direct URL**, a path around the gateway: an A2A client that follows it talks to the agent without this interceptor. Let only the gateway's execution role invoke the agent's endpoint (an IAM-authorized function URL, for example), and have the agent advertise the gateway's address in its card.
- **Converse is not served under `/inference`**: the gateway answers HTTP 400 `Unsupported inference path` there (after both interceptor points ran). Converse and ConverseStream reach Bedrock through a passthrough inference target, where they are read, web grounding citations included.
- **Web tools and MCP servers the model provider runs** read their content inside the provider, before any interceptor: only what the reply shows is scanned. `PRISMA_AIRS_PROVIDER_WEB_TOOLS=block` refuses requests that declare them.
- **Query strings never reach the interceptor**: the gateway leaves them out of the event, so a target that reads query parameters gets them unscanned. Send search and fetch input in the body, or through an MCP tool.
- **Only what a request carries is scanned.** Earlier turns that the provider keeps (the Responses API's `previous_response_id` and `conversation`) are not in the request, and were scanned, if at all, when they passed the gateway.
- **Not tested live** (tested offline, where they are code): the gateway's connectors to third-party model providers, with the web search, web fetch and code execution tools and the MCP servers their providers run (they need the providers' API keys; their readers follow the documented formats); a provider-run web search reply that passes (both test profiles block every URL category, so each such reply was blocked at the response point); the HTTP connector for AgentCore Memory; A2A 1.0 agents (0.3 was recorded), an A2A SDK client (raw HTTP only), an injection in an A2A stream and a streaming A2A client receiving a JSON-RPC block; a block on a later batch of a STREAM reply that reaches a fresh function instance; compressed replies other than gzip; `passRequestHeaders` and the `jwt-sub` identity; whether passthrough targets receive the client's query string; replies of more than a few kilobytes on the inference and HTTP routes; the masking profile for the `--only` checks; and the reading rules added after the live runs: every member read by default, structured-output schemas, the body deciding on target paths, embedding and image replies that hold other members, logprobs and audio transcripts, A2A data parts and errors beside results, provider-run MCP servers and the credentials in their URLs, the cache keyed by scan, UTF-16 and UTF-32 bodies, deflate, repeated member names, stream choices with both a delta and a message, Runtime agent metadata and the MCP session id on MCP over HTTP, members read inside messages, content blocks, items and stream events, credentials left out of agents' own JSON, masking withheld after a degraded verdict or with a copy of the text left, members that hold a value of another type than their API gives them, free text in ids, roles, positions, reports and labels, what other models' stream chunks hold beside their text, and what a Responses stream's events, earlier states, added items and annotations hold beside what is assembled.
- **Out of scope**: AG-UI traffic and WebSocket connections (`/ws`) to Runtime targets.
- **Do not name an HTTP target `v1` or `model`**: its paths would read as inference routes.
- **The reply is held.** In `BUFFERED` mode a streamed reply reaches the client at once, after the scan, not token by token. The batches of the STREAM response mode are not scanned (they follow `PRISMA_AIRS_ON_UNSCANNABLE`); `--request-only` keeps streams live and leaves replies unscanned.
- **Streamed replies and the results of tools the provider ran are never masked or edited**: sensitive data there blocks, as it does in a reply whose logprobs or audio transcript repeat the text.
- **A block that replaces a reply compressed with br or zstd** stays plain JSON under the target's Content-Encoding header, which the gateway forwards after a rewrite, so the client cannot decode it (the standard library cannot write br or zstd, nor read them: such a body follows `PRISMA_AIRS_ON_UNSCANNABLE`); the reply itself still never reaches the client. A block that replaces a gzip reply is gzip-compressed, and one that replaces a deflate reply is in the zlib format.
- **The gateway's 6 MB limit** fails a call with the gateway's own HTTP 400 before the interceptor runs, on the REQUEST point for a large request and on the RESPONSE point for a large request and reply together.
- **Images, audio and binary content** cannot be read as text. They follow `PRISMA_AIRS_ON_UNSCANNABLE` (blocked by default) and are never sent as text. So does a body that is not JSON: the XML 404 that an AgentCore Runtime target gives to a ping through the gateway, for example, reaches the client as a 403 by default.
- **`app_user` on inference and HTTP routes** is sent only under `PRISMA_AIRS_IDENTITY=jwt-sub` with request headers passed: those events carry no IAM principal.
- **Progress and log notifications** are passed to the client by the gateway without calling interceptors. AWS documents that a streaming gateway calls the RESPONSE interceptor once for each MCP event with a JSON-RPC id: each such event is scanned, a later event can change only the body, and a block there replaces that event, so the client may still receive later events of the same call.
- **`exceptionLevel` DEBUG** on the gateway shows interceptor errors to clients (a Lambda timeout or crash, with its details). The interceptor itself never raises; leave DEBUG off outside testing.
- **One function, two points.** Each call costs two Lambda invocations and at least one scan per point that carries content. Size the function's memory for your largest bodies, tool lists and results, and its timeout too, up to 35 seconds: the gateway was measured waiting at least 40 seconds at REQUEST and 35 at RESPONSE (longer waits were not measured), and past its wait the client gets the gateway's own HTTP 400 instead of the block.

## AgentCore Policy

AgentCore Policy (Cedar authorization of which principal may call which tool, and its own guardrail checks) runs next to this interceptor: Policy decides who may call what, Prisma AIRS reads what is in the call. AWS documents the REQUEST interceptor as running before Policy, so a request this interceptor blocks is never evaluated or sent on. The interceptor never asks for an `Authorization` header, so it does not stand in the way of the gateway's own signed requests.

## Resources

- [Prisma AIRS API Reference](https://pan.dev/airs/)
- [Amazon Bedrock AgentCore Gateway](https://docs.aws.amazon.com/bedrock-agentcore/)
- [Model Context Protocol](https://modelcontextprotocol.io)
- [Strata Cloud Manager](https://stratacloudmanager.paloaltonetworks.com)
