# Prisma AIRS for IBM API Connect

Palo Alto Networks Prisma AIRS (AI Runtime Security) checks what goes to an AI model and what comes back. This package
adds it to IBM API Connect as one user-defined policy, `prisma-airs`, for the **DataPower API Gateway**: the gateway of
API Connect v10 and of v12 Premium and software installs. It runs as GatewayScript, so it needs a gateway that runs
GatewayScript: not the DataPower Nano Gateway, and not API Connect SaaS Standard or its trial. Tested on DataPower
Gateway 11.0.0.2sr2 only.

## IMPORTANT

The contents of this repository are community examples and reference implementations, supported as best effort by Palo Alto Networks. They are intended as starting points to illustrate integration patterns — review, adapt, and validate them for your own environment before any production use.

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | Yes | The request step scans user turns and tool results before the invoke, plus system and assistant turns if `scanMessageRoles` lists them. A flagged prompt never reaches the model. |
| Response | Yes | The response step scans the model's reply, with the prompt as context, before it reaches the client. A flagged reply is replaced by a refusal. |
| Streaming | Partial | Streamed replies are scanned whole: the client gets the stream when it has ended, or a refusal stream. |
| Pre-tool call | Yes | In front of an MCP server, a tool call's arguments are scanned before they reach it. On LLM traffic, tool calls in the model's reply are scanned with it. |
| Post-tool call | Yes | In front of an MCP server, tool results and tool lists are scanned before they reach the client. On LLM traffic, tool results are scanned with the next prompt. |

These rows were tested live on DataPower's API Gateway, not inside an API Connect (see
[Where each part was proven](#where-each-part-was-proven)).

## How it works

```
client -> [prisma-airs, leg: request] -> invoke -> model or MCP server
              |  scans the prompt                       |
              v                                         v
          Prisma AIRS  <- scans the reply -  [prisma-airs, leg: response] -> client
```

- **The request step** reads the request whole, finds what to scan (the user's text, tool results, MCP tool calls), and
  asks Prisma AIRS. Then it lets the request go on, sends a masked copy on, or answers the client itself in the client's own
  format, so the model never sees the request. A request that goes on is unchanged but for `Accept-Encoding`, which the step
  takes off: the gateway undoes gzip only, and a reply in another encoding couldn't be read.
- **The response step** does the same for the model's reply, streamed replies included.
- **What it reads:** Amazon Bedrock (Converse, ConverseStream, InvokeModel and its stream, and Bedrock's Anthropic
  Messages and OpenAI-compatible APIs), OpenAI chat completions and responses, Anthropic Messages, Google Gemini, and MCP
  (JSON-RPC over Streamable HTTP, JSON or SSE replies). Everything in a reply is scanned but for ids, counters and the
  like: a Bedrock guardrail's trace, the error that ends a stream and fields an API adds later too, as JSON that is never
  rewritten. [`../datapower/README.md`](../datapower/README.md#what-it-reads) says what exactly, per API.
- **What it refuses by default,** because it can't inspect it: a member it reads that is present only in another letter case
  (`Content` with no `content`; U+017F, U+212A, U+0130 and U+0131 count as s, k, i and i), a document or file given by reference (a Converse document, video or audio in Amazon
  S3, a file id, a file or document URL, Gemini cached content), which `allowDocumentReferences` opens, and a request
  with no text in the roles it reads (only system text, or a stored prompt with no variables). A Converse
  image in S3 is not counted as a reference: the step can't read it, so it follows `onScanError`.
- **What passes unscanned:** tool definitions, output schemas and the other settings of an LLM request; system, developer
  and assistant text unless `scanMessageRoles` names them; the bytes of images, sounds and PDFs; an LLM provider's own
  error (a reply outside 2xx that holds no more than its message, kind and code); and content the provider stores and the model reads from there (OpenAI file search vector stores,
  stored prompts and earlier responses, Anthropic container skills, Azure OpenAI data sources, Bedrock prompt ARNs, Gemini
  file search stores, Vertex AI RAG corpora), which never passes through the gateway.
  [`../datapower/README.md`](../datapower/README.md#what-it-doesnt-read-refuses-or-passes) has the full list.
- **Which API a request is:** the policy reads `request.path` whole when that names an API it reads, as an invoke to
  `$(request.path)` sends it, and otherwise without the API's base path.
- **The scanning core** is the IBM DataPower integration's (`../datapower`), unchanged: the same readers, rules and
  answers. Only the glue that talks to the API Gateway is new (`src/apic/airs-apic.js`).

## Three ways to use it

**1. Steps in an API's assembly (recommended).** One step before the invoke, one after it, and a catch. Every step
names its `leg`. The invoke keeps the reply in the message (no output variable), where the response step reads it:

```yaml
assembly:
  execute:
    - prisma-airs: {version: 1.0.0, title: Prisma AIRS (request), leg: request, apiKey: $(prisma-airs-api-key)}
    - invoke: {version: 2.0.0, target-url: $(target-url)$(request.path)$(request.search)}
    - prisma-airs: {version: 1.0.0, title: Prisma AIRS (response), leg: response, apiKey: $(prisma-airs-api-key)}
  catch:
    - errors: [PrismaAIRSBlock]
      execute:
        - set-variable: {version: 2.0.0, actions: [{set: prisma_airs_blocked, value: 'true', type: string}]}
```

A blocked request is answered with `context.reject('PrismaAIRSBlock')`, which skips the invoke. The catch, with any
handler that leaves the message alone, gives the client exactly the answer the policy wrote, in the client's own format.
A handler that calls another model instead needs the two steps around that call too: the reply of an invoke in a catch
is scanned only by a response step that runs after it. Without the catch the request is still blocked, but the client gets the gateway's error JSON, with the refusal's own status (200 for most AI
clients) unless `blockAnswer: error` is set. Full APIs: `examples/bedrock-api.yaml` and `examples/mcp-api.yaml`.

**2. Global policies, for every API of one catalog on one gateway service.** Only for catalogs whose APIs are all AI or
MCP APIs: the request step refuses a request body it can't read, so a non-AI API that takes one is refused, and the
response step refuses an event stream it can't read and holds every reply until it has ended.
`global-policies/prisma-airs-pre-request.yaml` checks every request and `prisma-airs-post-response.yaml` every reply.
Upload them with `apic global-policies:create`, then designate them in each catalog: `apic global-policies:get
<name>:<version> ... --fields url` writes `GlobalPolicy.yaml`; change its key `url` to `global_policy_url`, and give that
file to `apic global-policy-prehooks:create` and `apic global-policy-posthooks:create` (IBM, "Working with global
policies"). IBM allows one of each per gateway service of a catalog: where one exists, add the step to it. For MCP APIs
prefer the first form: behind global policies MCP was tested offline only, a GET for a server stream is answered 405
only on paths that end in `/mcp`, and a blocked call ends as a 403 in the gateway's error JSON, not in JSON-RPC. Two
rules:

- **No catch in the pre-request policy may take `PrismaAIRSBlock`, a default catch included.** On DataPower, a pre-flow
  that catches its own block lets the API run. Without one, a blocked request ends there with 403 (503 when Prisma AIRS
  couldn't check), in the gateway's error JSON with the reason. Its `blockAnswer: error` sets those statuses.
- **The key can't come from a catalog property**, since global policies don't substitute them. The step reads the
  called API's property named in `keyProperty`, or the `apiKey` default of the installed assembly function.

A blocked reply is replaced by the refusal in the client's own format, in both forms.

**3. AI APIs.** In an OpenAI-format AI API that API Connect's AI Gateway made, put the two steps around `openai-invoke`
(or `azure-openai-invoke`, on paths that end in `/chat/completions` or `/responses`), as in
`examples/ai-api-assembly.yaml`: around every invoke, where the API has one per path. Other paths, such as
`/embeddings`, are refused. The policy doesn't read watsonx.ai's text generation API, so it refuses
`watsonx-ai-invoke` APIs, and it reads Gemini on `:generateContent` paths only. Keep masking off on AI APIs: whether
`openai-invoke` reads the message the request step rewrote is not documented. IBM has deprecated the AI Gateway feature
in API Connect 12.1.1 in favour of DataPower Interact Gateway, and supports it for existing users
([IBM's notice](https://www.ibm.com/docs/en/SSMNED_12.1.x_cd/com.ibm.apic.cmc.doc/config_gateway.html)).

## Install the policy

1. **Set your AI security profile:** `currentProfile` in `src/apic/airs-settings.js` (by name or id), or the property on
   every step. Until one is set, every request is refused as a configuration error. The file holds the other defaults
   too, the Prisma AIRS endpoint for your region among them.
2. **Build the policy** (Python 3, standard library):

   ```
   python3 policy/build_udp.py out
   python3 policy/build_udp.py out --org <org> --catalog <catalog>
   ```

3. **Upload it**, by IBM's procedures (API Connect 10.0.8, "Defining, packaging, and publishing a global-scoped /
   catalog-scoped policy for the API Gateway"):

| Scope | What to upload | Where |
|---|---|---|
| Global, every catalog | `gateway-extension.zip` | A gateway service takes one extension. If yours has one, add to it what is in `out/extension-parts/` (the zip there, and the entry in its `manifest.json`) and replace it with `apic gateway-extensions:update`; otherwise `apic gateway-extensions:create`, or Cloud Manager > Topology > Configure gateway extensions. The zip in `extension-parts/` is not the one of the same name in `out/` |
| Global, kept in DataPower | `prisma-airs_1.0.0.zip` | Import it into the API Connect gateway's domain on every node, and add the assembly function to the API Connect Gateway Service's user-defined policies |
| One catalog | `<org>_<catalog>_prisma-airs_1.0.0.zip` and `prisma-airs-policy.zip` | The import zip on every gateway node (or in the gateway extension, as an entry of type `dp-import`), and the policy description in API Manager: Catalog > Gateway services > View policies > Upload |

Each build puts its files in a folder of its own, named after its objects: `local:///prisma-airs_1.0.0/`, or
`local:///<org>_<catalog>_udp-prisma-airs_1.0.0/`. A gateway extension needs the XML manager enabled in the default
domain of every gateway it goes to.

## The key and TLS

- **The key**, typically as a catalog property (for example `prisma-airs-api-key`), passed as
  `apiKey: $(prisma-airs-api-key)`: API Connect fills it in when the API is published. Otherwise the policy reads the
  API property named in `keyProperty`. An `apiKey` default on the installed assembly function (set it there in DataPower,
  or in `policy/export.xml` before the build) fills in for a step that passes none, so it wins over `keyProperty`. With
  no key it makes no call and refuses,
  as for a key Prisma AIRS rejects. Who can read it: a catalog property, whoever can see the catalog's properties; an
  API property, whoever can read the API (an encoded property is base64, not encrypted); the default, whoever can read
  the gateway's configuration or the built files. In every case, whoever can read the gateway's API configuration.
- **TLS:** the policy calls Prisma AIRS through a TLS client profile, named in `tlsClientProfile` (default `airs-tls`).
  It must trust DigiCert Global Root G2 and check the host name. Create it in the gateway's domain on every node. No
  build holds it.
- **Keep what you made by hand:** the TLS profile, and a policy imported into the domain, must still be there after a node
  restarts or is replaced. Save the domain's configuration, or deliver both through the gateway extension, as entries of
  type `dp-import`. Without the profile every scan fails, and all AI traffic is refused until it is back.

## Properties

| Property | Default | What it does |
|---|---|---|
| `leg` | required | `request` or `response`; a step without it is refused (in monitor mode it lets the message go on unscanned, logged) |
| `apiKey` | blank | The Prisma AIRS key, typically `$(a catalog property)` |
| `keyProperty` | `prisma-airs-api-key` | The API property holding the key when `apiKey` is blank |
| `tlsClientProfile` | `airs-tls` | The TLS client profile for Prisma AIRS |
| `currentProfile` | the settings file | The AI security profile, by name or id |
| `enforcementMode` | `enforce` | `monitor` logs every decision and lets the message go on: what the policy can read is scanned and logged as what would have happened, and what it can't inspect passes unscanned, logged. A message whose read fails is still refused, and an MCP GET for a server stream still gets 405 |
| `apiFormat` | from the path | `mcp` for an API in front of an MCP server |
| `applyDlpMasking` | `false` | `'true'` (a string, in quotes): mask instead of block, when Prisma AIRS returns a masked copy |
| `allowDocumentReferences` | `false` | `'true'` (a string, in quotes) lets a request that gives a document or file by reference go on, with only the reference scanned, and only in a turn the step reads (a reference in a system, developer or assistant turn is not scanned unless `scanMessageRoles` names that role). `onScanError` and `failOpen` don't open it, but a request that also holds another part the step can't read goes as that part does (`onScanError=allow` passes it unscanned). In monitor mode a request whose only gap is a reference goes on, the rest of it scanned, logged with the outcome `gap_unenforced` (`monitored_block` when the scan blocks) |
| `blockAnswer` | `client` | `error` for a global pre-request policy; anything else is refused |

`src/apic/airs-settings.js` holds the defaults and the other settings, with the same names and meanings as in
`../datapower/README.md`. A property set on a step wins over the settings file; a blank one leaves the file's value. A name
in the file that is no setting refuses every request, naming it, so a typo can't leave a default in force unnoticed.

## What a client sees

| Event | Answer |
|---|---|
| Allowed | The model's own reply, untouched |
| Request blocked, assembly with the catch | The refusal in the client's format, with `x-airs-blocked`, `x-airs-kind`, `x-airs-category`, `x-airs-scan-id` |
| Request blocked, global pre-request | 403 (503 for a failure) with the `x-airs-*` headers, in the gateway's error JSON |
| Reply blocked, any form | The refusal in the client's format; a stream gets a refusal stream of its own kind |
| Masked | The request or reply with the sensitive text masked (not for streams or MCP: those are blocked) |
| MCP GET for a server stream (`Accept: text/event-stream`), on a path that ends in `/mcp` or with `apiFormat: mcp` | 405, `Allow: POST, DELETE` |
| A step's own setup is wrong (`leg`, `blockAnswer`, no reply in the message, a policy file missing) | A configuration refusal (`x-airs-kind: config`), and the assembly ends there |
| Prisma AIRS can't find the AI security profile (HTTP 400 about the profile) | A configuration refusal (`x-airs-kind: config`): "Check the setting: currentProfile." (`toolProfile` for an MCP tool event when that is set) |
| Prisma AIRS refuses the scan request's own fields, such as an id or a name over its limit (HTTP 400) | A failure (`x-airs-kind: failure`) that neither `failOpen` nor `onScanError` opens |

A block answer never echoes the client's own headers. The policy removes them first: before the invoke, the message
holds the client's request, `Authorization` included.

## Logs

One line per step, written with `console.info` (with `console.warn` for refusals and failures): the outcome, the
format, the transaction id and the scan id. It never holds prompt or reply text, keys, the profile or a session id. Add a
log target for the category `gatewayscript-user` to keep the lines.

API Connect's own analytics are another place: by default an API's `activity-log` keeps the payload of calls that end in
an error (`error-content: payload`). With global policies a block ends as an error, so a blocked prompt can land there.
Set `error-content` to `activity` where that matters.

## Where each part was proven

| Part | Where | How |
|---|---|---|
| The policy at run time: requests, replies, streams, MCP, masking, refusals, logs | DataPower Gateway 11.0.0.2sr2's API Gateway, configured directly, no API Connect | Live rows with real clients (boto3, the Anthropic and OpenAI SDKs, raw MCP) and Prisma AIRS verdicts |
| Two of the three forms at run time: assembly steps, and a pre-flow and post-flow (LLM traffic; MCP behind them offline only) | The same | Live rows per form |
| The third form: an OpenAI-style API, with a plain invoke standing in for `openai-invoke` | The same | Live rows |
| The import zip | DataPower import into a new domain | The four objects up, the four files byte for byte |
| API Connect's own steps: uploading the policy, global policies, catalog properties, `openai-invoke` | Not run: no API Connect | Written from IBM's API Connect 10.0.8 documentation |

`VERIFICATION.md` has every measurement. To test the policy on your own API Connect, including the steps above that
were not run, follow [ACCEPTANCE.md](ACCEPTANCE.md).

## Technical requirements

1. **`app_name`** is `DataPower-<appName>`: `DataPower-Gateway` by default. `appName` is in `src/apic/airs-settings.js`.
2. **`tr_id`** is not sent. The scan's `transaction_id` is the client's `x-correlation-id` or `x-request-id` header, else
   the gateway's own transaction id, so a prompt and its reply share it.
3. **Fails closed by default.** A missing or rejected key, or an unknown profile, is refused whatever `failOpen` and
   `onScanError` say.
4. **The API key** is sent only to the Prisma AIRS host, over TLS with its certificate checked, and never logged.
   [The key and TLS](#the-key-and-tls) says where it can sit and who can read it there.
5. **Regional hosts:** set `prismaAirsEndpoint` in `src/apic/airs-settings.js` to the host of your key's region. The list
   is in [`../datapower/README.md`](../datapower/README.md#technical-requirements).

## Limits

- GatewayScript-capable gateways only: the DataPower API Gateway. Not the Nano Gateway (LuaScript), not API Connect SaaS
  Standard or its trial. Tested on DataPower 11.0.0.2sr2; importing the zip into older firmware was not tried.
- A step after the invoke sees the whole reply: a streamed reply reaches the client when the stream has ended.
- A compressed request is refused: GatewayScript can't inflate it. A gzip reply arrives decompressed. A body or a stream over
  10,485,760 characters is refused too.
- An LLM provider's own error (a reply outside 2xx) reaches the client unscanned; what else such a reply carries, and an MCP
  server's error reply, is scanned.
- Bedrock clients need a Bedrock API key: one that signs with SigV4 (boto3 with ordinary AWS credentials) fails through
  any gateway that changes the host (`InvalidSignatureException`).
- Paths an API doesn't declare never reach the policy: the gateway answers 404.
- Global policies only for catalogs whose APIs are all AI or MCP APIs (see above).

## Tests

`node test/run.js` runs the offline suites: the core and the stream codec, and the API Gateway glue against a stand-in
of the measured API Gateway. Plain Node, no packages, no network.
