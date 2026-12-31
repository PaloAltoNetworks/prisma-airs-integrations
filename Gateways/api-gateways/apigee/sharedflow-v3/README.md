# Prisma AIRS SharedFlow for Apigee X (v3)

`PANW-AIRS` is an Apigee X SharedFlow that scans AI traffic with Prisma AIRS (AI Runtime Security) and enforces the verdict inline. A proxy calls it with a FlowCallout on each leg:

- **The request** is scanned before it reaches the model or the MCP server.
- **The reply** is scanned before it reaches the client.

It reads five APIs, streamed and not, tool calls included:

- OpenAI Chat Completions, including Azure OpenAI and Vertex AI's OpenAI-compatible endpoint;
- the OpenAI Responses API;
- Anthropic Messages, including Claude on Vertex;
- Gemini and Vertex AI `generateContent`;
- MCP over JSON-RPC.

It fails closed by default: content that Prisma AIRS can't scan, or that v3 can't inspect, is refused, not passed. The few things it passes unscanned, such as an LLM reply outside 2xx and a request with no body, are each logged ([What v3 doesn't read, refuses or passes](#what-v3-doesnt-read-refuses-or-passes)).

This is v3, phases 1 to 3: phase 2 reads MCP completely, batches included, and phase 3 adds the [operations settings](#operations) and [flow hooks](#flow-hooks). v3.1 can also authenticate to Prisma AIRS with an [OAuth 2.0 token](#oauth-20-tokens) instead of the API key. v3.2 fixes what a review of v3.1 found, from example proxies that anyone could call to field limits Prisma AIRS counts in bytes ([New in v3.2](#new-in-v32)). v3.2.1 reads JSON's escapes before a scan ([Escapes](#escapes)). v3.2.2 masks nothing, and takes no reply for clean, on an answer in which a detection failed or timed out. Each version's changes are in the folder's [CHANGELOG.md](../CHANGELOG.md); only the newest version gets changes. It keeps V2's SharedFlow name and FlowCallout parameters, so existing proxies keep calling it, but its defaults are stricter and some answers change. Read [MIGRATION.md](MIGRATION.md) before you upgrade. V2 stays in [`../sharedflow/`](../sharedflow/).

---

## v3 and V2 at a glance

A proxy calls v3 the way it calls V2. What changes is what happens to its traffic:

| | V2 | v3 |
|---|---|---|
| **Request text scanned** | The newest message only | Every user turn and every tool result, on every request |
| **Claude Code** | Background calls skipped and tool results dropped. Any caller could get the same skip by sending a header | Scanned like any other client. No header or body text turns a scan off |
| **Responses API** | The commonest requests not read: a plain-string `input`, `input_text` parts, tool outputs | Read in full |
| **Streamed replies** | Passed unscanned: on the runtime measured, the flow can't see a stream's body | Streaming turned off on the way to the model. The whole reply is scanned, then sent in the client's own stream format, all at once |
| **MCP** | `tools/call` only | Every JSON-RPC message in both directions, tool lists and batches included |
| **Content it can't read** | Passed unscanned | Refused, unless a setting lets it pass, logged |
| **An unclear answer from Prisma AIRS** | Counted as an allow | A scanner failure, which `failOpen` decides (closed by default) |
| **Size limit** | None | 100,000 characters per scan, adjustable |
| **Masking** | Best effort: some text went out unmasked | Exact, or the content is blocked |
| **A setting value it can't read** | Quietly treated as `false` | Every request refused, with a message that names the setting |
| **The Prisma AIRS key** | Shown in Apigee's Debug view | Never shown |
| **How it authenticates to Prisma AIRS** | The API key | The API key, or an OAuth 2.0 token made from it (v3.1) |
| **A scanner failure, as the client sees it** | HTTP 500, which the OpenAI and Anthropic SDKs retry | A refusal in the client's own format, with `x-airs-kind: failure` |
| **Log lines** | None | One per leg in Cloud Logging, with no content and no key |

### New in v3

Each is off until you turn it on:

| Feature | What it does | Turn it on |
|---|---|---|
| **Monitor mode** | Scans and logs as usual, but refuses and masks nothing: a safe first rollout | `enforcementMode=monitor` |
| **Retry** | One more try when Prisma AIRS doesn't answer, or answers 429 or a 5xx | `scanRetries=1` |
| **Circuit breaker** | After a run of failures, stops calling Prisma AIRS for a cooldown; `failOpen` decides in the meantime | `breakerFailures`, `breakerCooldownS` |
| **Verdict cache** | Keeps each allow for a time you set, up to 5 minutes, so the same text isn't scanned twice | `verdictCacheTtlS` |
| **Flow hooks** | Scans proxies that have no FlowCallout of their own, from the environment's flow hooks | `HOOK_ROUTES` in `deploy.sh` |
| **OAuth 2.0 tokens (v3.1)** | Sends Prisma AIRS a token made in Strata Cloud Manager instead of the API key | `AIRS_AUTH_MODE=bearer` and `AIRS_BEARER` in `deploy.sh` ([OAuth 2.0 tokens](#oauth-20-tokens)) |

The cache and the breaker keep their state in the environment's cache, which every proxy deployed there shares: read [Operations](#operations) before you turn them on.

New settings also choose what is scanned: `scanMessageRoles` adds system and assistant text, `maxScanChars` and `truncationFailClosed` set the size limit and what happens past it, `applyDlpMasking` turns a block for sensitive data alone into a mask, and `allowOpenStreams` and `mcpBatchLimit` tune MCP ([Settings](#settings)).

Upgrading from V2 takes a few steps, among them a service account and a key rotation: see [Moving from V2](#moving-from-v2).

### New in v3.2

Fixes from a review of v3.1 (11 December 2026), each tested live on runtime 1-18-0-apigee-11 or -12, or in the unit suite, except parts of `deploy.sh` that ran only offline, against stand-ins for gcloud, curl and sleep ([VERIFICATION.md](VERIFICATION.md#not-yet-measured-live) names them). [MIGRATION.md](MIGRATION.md#v31-to-v32) lists every change:

| Change | Before (v3.1) | Now (v3.2) |
|---|---|---|
| **The example proxies** | Anyone who could reach them got the deployment service account's Vertex AI access, any path included | An API key is required (`deploy.sh` makes one), and the LLM example forwards only model calls in its own project |
| **Field limits** | User ids, model names and agent ids were held to 100 characters, but Prisma AIRS counts user ids and model names in bytes and answers HTTP 400 over 100, so a non-ASCII user id or model name that went out at more than that got its request refused (or passed unscanned with `onScanError=allow`) | Held to 100 UTF-8 bytes, and headers are read back as UTF-8 (Apigee hands them over as ISO-8859-1). A 400 that names a field of the scan request itself is never passed, whatever `onScanError` and `failOpen` say |
| **Content size** | `maxScanChars` up to 2,097,152 characters, which Prisma AIRS refused for text with multi-byte characters | Also at most 2,097,152 UTF-8 bytes per field, Prisma AIRS's own limit |
| **Apigee's LLM proxies** | On a proxy declared `<ProxyOperationMode>LLM</ProxyOperationMode>`, a refusal reached the client as "Raising fault" | The LLM example carries a FaultRule that puts v3's message and scan ID into Apigee's answer, to copy into LLM proxies of your own ([Apigee's LLM proxies](#apigees-llm-proxies)) |
| **Flow hooks** | Every proxy in the environment ran part of v3, and an unreadable `airs_hook` passed listed routes unscanned | Only the listed base paths enter v3, and an unreadable `airs_hook` refuses them |
| **Regions** | The FedRAMP Moderate host was refused | Every host pan.dev lists, and a config map default (`AIRS_ENDPOINT` in `deploy.sh`) |
| **Responses API** | Programmatic tool calling results never scanned; generated images and inline Office files read as text | Read as tool text; images and Office files left out as binary |
| **Anthropic's MCP connector** | The remote server's tool list (`mcp_tool_listing`) not scanned on requests | Scanned as tool text |
| **Streaming switches** | Only `"stream": true` and `alt=sse` written exactly | Every spelling a model API reads as a stream |
| **`deploy.sh`** | Passed gcloud's access token on curl's command line | Passes it in a file only you can read; takes a data-residency API host |
| **Secrets in the console and in Debug** | Apigee's console and API showed the config map's values, the Prisma AIRS key included, in plain text | `deploy.sh` creates the map with its values masked ([The config map](#the-config-map)). The examples, which now take an API key, keep their copy of it out of Debug, and a ready command masks Apigee's own copies ([Your callers' keys in Debug](#your-callers-keys-in-debug)) |

---

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | Yes | Every user turn and every tool result of the request is scanned before it is forwarded, not only the newest, in every LLM API above. Text inside non-text parts is read too: Anthropic documents and search results, inline files that hold text, and the text a data URI carries. System and assistant text are scanned only when `scanMessageRoles` adds them. |
| Response | Yes | The reply is scanned before it reaches the client, with the prompt as context: every choice or candidate, the tool calls it makes, and the sources it cites. |
| Streaming | Partial | On the runtime measured, the flow can't see an event stream's body. So v3 turns streaming off on the way to the model, scans the whole reply, and sends it back as one burst in the client's own stream format. The client gets the reply all at once, not token by token. An MCP reply sent as an event stream is withheld. |
| Pre-tool call | Yes | Tool calls in the model's reply are scanned, arguments included, before they reach the agent that would run them. MCP `tools/call` arguments are scanned before the MCP server runs them, and a block is refused in-protocol with JSON-RPC error `-32001`. |
| Post-tool call | Yes | Tool results the agent sends back are scanned on every request: OpenAI `role: tool`, Anthropic `tool_result`, Gemini `functionResponse` and Responses API tool outputs. MCP tool results and tool lists are scanned before they reach the client, when the server replies in JSON. |

**Legend:** Yes: full support. Partial: supported, with the conditions in the description. No: not supported.

[VERIFICATION.md](VERIFICATION.md) lists each claim and where it was measured: live on Apigee X with Gemini and Claude on Vertex AI, Vertex AI's OpenAI-compatible endpoint, the Responses API on Meta's Muse, an MCP server and a Prisma AIRS tenant, or in the offline unit suite. Two Responses API reads that Muse can't produce, programmatic tool calling results and generated images, are unit-tested only; VERIFICATION.md names them.

---

## How it works

1. **Request leg.** The proxy calls the SharedFlow from its TargetEndpoint PreFlow with `type=user-prompt`. v3 works out the API from the path (or from the body, for MCP), reads the text the request carries, and calls the Prisma AIRS synchronous scan API: once, or for some MCP messages up to 8 times, one after another (see [MCP messages](#mcp-messages)).
   - **Allowed:** the request goes on to the model. If the client asked for a stream, v3 first turns streaming off (see [Streaming](#streaming)).
   - **Masked:** the masked copy goes on instead (see [Masking](#masking)).
   - **Blocked:** the client gets a refusal in its own format, and the model is never called.
2. **Reply leg.** The proxy calls the SharedFlow from its response flow with `type=response-prompt`. v3 scans the reply, with the prompt as context. MCP text goes without context (see [MCP messages](#mcp-messages)).
   - **Allowed:** the reply goes to the client, in the client's stream format if v3 turned streaming off.
   - **Blocked:** the reply is replaced with a refusal.
3. **No verdict, or content it can't inspect.** If Prisma AIRS gives no clean verdict, the content is refused unless `failOpen=true`. If v3 can't inspect the content (an endpoint it doesn't read, a body it can't parse, content over the size limit), it is refused unless a setting lets it pass: `onScanError=allow`, `failClosedOnUnknown=false` for an endpoint v3 doesn't read, or `truncationFailClosed=false`, which scans part of content over the size limit.

Nothing the caller sends decides what gets scanned. No header switches scanning off or changes the reader, and the API is never taken from a header.

---

## Prerequisites

- **Apigee X**, with an environment that allows shared flows and the JavaScript and ServiceCallout policies: Intermediate or Comprehensive. A Pay-as-you-go Base environment allows none of them.
  - v3 was measured on runtime 1-18-0-apigee-8, and v3.2 on 1-18-0-apigee-11; its example proxies, config map and Debug view also on 1-18-0-apigee-12. Each was an evaluation organization ([VERIFICATION.md](VERIFICATION.md)).
  - Not covered: Apigee hybrid, Apigee Edge, and the Apigee Extension Processor, where a ServiceCallout can't run.
- **A service account** for the deployment. The SharedFlow's log step writes to Cloud Logging, so Apigee refuses to deploy it without one (`MISSING_SERVICE_ACCOUNT`). It needs:
  - `roles/logging.logWriter`;
  - for the LLM example's calls to Vertex AI, `roles/aiplatform.user`, or better a custom role with only `aiplatform.endpoints.predict`, the permission a model call needs. `roles/aiplatform.user` can also read and delete Vertex AI resources, so in production give the example, or your own LLM proxy, its own service account with the narrow role, and the SharedFlow one with `roles/logging.logWriter` alone.

  Apigee's service agent (`service-<project number>` in `gcp-sa-apigee.iam.gserviceaccount.com`) needs `roles/iam.serviceAccountTokenCreator` on the account, so that Apigee can mint the account's tokens at runtime (Google's prerequisite for [Google authentication in Apigee](https://cloud.google.com/apigee/docs/api-platform/security/google-auth/overview)).
- **Prisma AIRS:** an API key and a security profile (its name or its UUID). Keys are bound to a region: if yours is not the US one, set `AIRS_ENDPOINT` in `deploy.sh` (the config map default every proxy uses), or `prismaAirsEndpoint` on a proxy, to that region's host ([pan.dev](https://pan.dev/prisma-airs/api/airuntimesecurity/airuntimesecurityapi/) lists them).
- **Vertex AI**, for the LLM example: the Vertex AI API (`aiplatform.googleapis.com`) on in the project, and each model it calls enabled in Model Garden.
- **To deploy with `deploy.sh`:** bash, `gcloud` signed in with Apigee admin rights on the organization, `curl`, `jq` and `zip`. Deploying with a service account also takes `iam.serviceAccounts.actAs` on that account, for example through `roles/iam.serviceAccountUser` (an owner of the project already has it).
- **To run the unit tests:** Node.js. No packages, no network.

The service account, with the names `example.env` uses:

```bash
PROJECT=your-gcp-project-id
PROJECT_NUMBER="$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')"
SA="apigee-airs@${PROJECT}.iam.gserviceaccount.com"

gcloud iam service-accounts create apigee-airs --project="$PROJECT"
gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${SA}" --role="roles/logging.logWriter"
gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${SA}" --role="roles/aiplatform.user"
gcloud iam service-accounts add-iam-policy-binding "$SA" --project="$PROJECT" \
  --member="serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-apigee.iam.gserviceaccount.com" \
  --role="roles/iam.serviceAccountTokenCreator"
```

---

## Quick start

Copy the settings file, fill in `PROJECT`, `ENV`, `SA`, `AIRS_TOKEN` and `AIRS_PROFILE` (and `AIRS_ENDPOINT` if your Prisma AIRS tenant is not in the US), and deploy. The file holds the Prisma AIRS key: keep it private and out of version control. Quote a value with spaces, as in any shell file.

```bash
cp example.env .env
chmod 600 .env
./deploy.sh --env-file=.env
```

`deploy.sh`, in order:

1. Creates the config map `airs-config` in the environment, encrypted and with its values masked, unless it exists ([The config map](#the-config-map)), and writes its entries: `airs_token` (when `AIRS_TOKEN` is set), `airs_profile`, `airs_endpoint` (when `AIRS_ENDPOINT` is set), and with an [OAuth 2.0 token](#oauth-20-tokens) `airs_bearer`, then `airs_auth_mode`. When that token replaces one already in the map and the mode switches to bearer, `airs_auth_mode` is written last, five minutes after the token. On a masked map `deploy.sh` can't tell whether the mode was bearer already, so it waits either way. It never prints the key or the token.
2. Imports the SharedFlow as a new revision of `PANW-AIRS` (or of `SHAREDFLOW_NAME`) and deploys it with the service account.
3. Imports and deploys the example proxies named in `EXAMPLES` (`llm` by default), with the same service account.
4. Waits until each deployment reports READY, up to five minutes each, and stops if one reports ERROR.
5. v3.2: gives the examples' callers an API key: an API product with the deployed examples (`EXAMPLE_PRODUCT`), a developer (`EXAMPLE_DEVELOPER`) and an app (`EXAMPLE_APP`), each created when missing. A new app's key is saved, as the header line `x-api-key: <key>`, to `EXAMPLE_KEY_FILE` (readable by you alone), for `curl -H @file`; it is never printed. Keys can take a minute to start working.
6. With `HOOK_ROUTES` set, sets up the [flow hooks](#flow-hooks) after the SharedFlow and before the example proxies; or last, five minutes after a new token that replaced one, when their settings switch to bearer mode (on a masked map, whenever they say bearer).
7. With `APIGEE_HOST` set and `llm` in `EXAMPLES`, prints smoke-test commands for the LLM example.

It asks `gcloud` for a fresh access token before each call and hands it to curl in a file only you can read, never on a command line. If `gcloud` gives none, it stops and asks you to run `gcloud auth login`.

Run it again to change the key or the profile, or to deploy a new revision: it rewrites its entries (`airs_hook` too, with `HOOK_ROUTES`) and deploys with `override=true`. `./deploy.sh -h` lists the options.

| Variable | Option | Default | What it is |
|---|---|---|---|
| `PROJECT` | `--project=ID` | (required) | The Google Cloud project; also the Apigee organization unless `ORG` is set |
| `ENV` | `--env=NAME` | (required) | The Apigee environment to deploy into |
| `SA` | `--sa=EMAIL` | (required) | The service account the SharedFlow and the example proxies run as |
| `AIRS_TOKEN` | none | (required, unless `AIRS_AUTH_MODE=bearer`) | The Prisma AIRS API key, written as `airs_token` whenever it is set (leave it empty for the OAuth token alone). Accepted only from the env file or the environment: `--airs-token` on the command line is refused, because other users of the machine could see it. The script hands the key on to jq and curl the same way, never on their command lines, and never prints it |
| `AIRS_PROFILE` | `--airs-profile=NAME` | (required) | The security profile: its name or its UUID |
| `AIRS_ENDPOINT` | `--airs-endpoint=HOST` | none | v3.2: your Prisma AIRS region's API host, when it isn't the US one, such as `service-de.api.aisecurity.paloaltonetworks.com`, written as the config map entry `airs_endpoint`: the endpoint of every proxy that sets no `prismaAirsEndpoint`. Checked as v3 checks `prismaAirsEndpoint`. Unset leaves the entry as it is |
| `ORG` | `--org=NAME` | `PROJECT` | The Apigee organization, if it isn't the project id |
| `APIGEE_API_HOST` | `--api-host=HOST` | `apigee.googleapis.com` | v3.2: the Apigee API host. For an organization with data residency, `CONTROL_PLANE_LOCATION-apigee.googleapis.com` (data residency at rest) or `apigee.CONTROL_PLANE_LOCATION.rep.googleapis.com` (advanced). Evaluation organizations have no data residency |
| `KVM_NAME` | `--kvm-name=NAME` | `airs-config` | The config map's name. The SharedFlow's copy is changed to match |
| `SHAREDFLOW_NAME` | `--sharedflow-name=NAME` | `PANW-AIRS` | The SharedFlow's name. The example proxies' FlowCallouts follow it |
| `EXAMPLES` | `--examples=LIST` | `llm` | The example proxies to deploy: `llm`, `mcp`, `llm,mcp` or `none` |
| `LLM_PROXY_NAME`, `MCP_PROXY_NAME` | none | `airs-llm-guard`, `airs-mcp-guard` | The example proxies' names |
| `EXAMPLE_PRODUCT`, `EXAMPLE_DEVELOPER`, `EXAMPLE_APP` | none | `airs-examples`, `airs-examples@example.com`, `airs-examples-app` | v3.2: the API product, developer and app the examples' API key belongs to, created when missing. The product is updated to cover every example this run deploys |
| `EXAMPLE_KEY_FILE` | none | `./airs-example-client.hdr` | v3.2: where a new app's key is saved, as the header line `x-api-key: <key>`, readable by you alone. It is a live key: keep it out of version control (this folder's `.gitignore` leaves out `*.hdr`). An app that already exists keeps its key: find it in the Apigee console under Distribution, Apps |
| `MCP_URL` | `--mcp-url=URL` | (required with `mcp`) | The MCP server the MCP example forwards to: `https://host[:port][/path]`, with no query string |
| `APIGEE_HOST` | `--host=HOST` | none | Your environment group's host name, to print smoke-test commands |
| `SMOKE_MODEL` | none | `gemini-3.8-flash` | The Gemini model the smoke tests name |
| `AIRS_AUTH_MODE` | `--auth-mode=MODE` | none | `apikey` or `bearer` (v3.1), written as the config map entry `airs_auth_mode`: the mode of every proxy that sets no `prismaAirsAuthMode`. Unset leaves the entry as it is |
| `AIRS_BEARER` | none | (required with `bearer`) | The [OAuth 2.0 token](#oauth-20-tokens), written as `airs_bearer` before `airs_auth_mode`; when it replaces a token already in the map and the mode switches to bearer (on a masked map, whenever `AIRS_AUTH_MODE` is `bearer`), the mode is written last, five minutes after it. Accepted only from the env file or the environment, as `AIRS_TOKEN` is; whitespace around it is dropped, and the script stops, writing nothing, unless it is then 1 to 4,096 printable ASCII characters with no spaces |
| none | `--bearer-only` | | Renewal by hand: writes only `airs_bearer`, to a config map that exists, and deploys nothing (needs `PROJECT`, `ENV` and `AIRS_BEARER`) |
| `HOOK_ROUTES` | `--hook-routes=LIST` | none | [Flow hooks](#flow-hooks): the base paths v3 scans from the environment's hooks, comma-separated, each exactly as the proxy's base path (`/airs-llm`, no `/` at the end) |
| `HOOK_SETTINGS` | `--hook-settings=JSON` | `{}` | Settings for those routes, a JSON object of names and values |
| `HOOK_ATTACH` | `--hook-attach=yes\|no` | `yes` | `no` writes `airs_hook` and deploys the hook SharedFlows without attaching them, for hook points that hold a SharedFlow of yours |

Options on the command line override the env file. `KVM_NAME`, `SHAREDFLOW_NAME`, `LLM_PROXY_NAME`, `MCP_PROXY_NAME`, `EXAMPLE_PRODUCT` and `EXAMPLE_APP` take letters, digits, `.`, `_` and `-` only, and `AIRS_PROFILE` can't stay `example.env`'s placeholder.

### The example proxies

| Proxy | Base path | Forwards to | For |
|---|---|---|---|
| [`airs-llm-guard`](examples/airs-llm-guard/apiproxy/) | `/airs-llm` | `https://aiplatform.googleapis.com`, with a Google access token for the deployment's service account | Gemini, Claude on Vertex, Vertex AI's OpenAI-compatible endpoint, and the Responses API of Muse and OpenAI's models |
| [`airs-mcp-guard`](examples/airs-mcp-guard/apiproxy/) | `/airs-mcp` | `MCP_URL` | An MCP server over Streamable HTTP, set to reply in JSON |

Both examples:

- v3.2: let in only callers with an API key of an app on their API product (`VA-AirsClientKey`), sent as `x-api-key`, `x-goog-api-key` or `Authorization: Bearer`, read in that order. A missing or wrong key gets HTTP 401. The header that carried the key is removed before the call goes on, so the backend never sees it ([SDKs through the LLM example](#sdks-through-the-llm-example) shows where each SDK puts it). Apigee's Debug view shows these keys until you mask them ([Your callers' keys in Debug](#your-callers-keys-in-debug));
- set the main settings, each at its default, in `AM-AirsSettings`, in the ProxyEndpoint request PreFlow, so you can see and change them;
- call the request leg from the TargetEndpoint PreFlow and the reply leg from the ProxyEndpoint response PreFlow;
- set `io.timeout.millis` to 120000, and check the backend's certificate (`SSLInfo` with `Enforce`).

The LLM example forwards only `POST` model calls in its own project, on Vertex AI paths that start `/v1/projects/<project id>/locations/<location>/`: Gemini's `generateContent`, `streamGenerateContent` and `countTokens`, Claude on Vertex's `rawPredict` and `streamRawPredict`, `chat/completions` and `responses` on Vertex AI's OpenAI-compatible endpoint, and the Responses API of Meta's Muse and OpenAI's models (`publishers/meta/v1/responses` and `publishers/openai/v1/responses`). Anything else gets HTTP 404 from `RF-AirsNotFound`, whose message lists the same calls: for example, a call on API version `v1beta1`, a Vertex AI management call, or another project's path. `deploy.sh` writes your project id into the policy's condition. It also carries the FaultRule for [Apigee's LLM proxies](#apigees-llm-proxies), which changes nothing on a standard proxy.

The MCP example also counts every status as success on its TargetEndpoint (`success.codes`), so an MCP server's 4xx or 5xx reply reaches the reply leg and is scanned. It adds no credential of its own toward the MCP server: if your server needs one, add it on the TargetEndpoint.

Clients reach the LLM example on Vertex AI's own paths, after the base path:

- **Gemini:** `https://apigee.example.com/airs-llm/v1/projects/your-gcp-project-id/locations/global/publishers/google/models/gemini-3.8-flash:generateContent`, or `:streamGenerateContent`.
- **Vertex AI's OpenAI-compatible endpoint:** base URL `https://apigee.example.com/airs-llm/v1/projects/your-gcp-project-id/locations/global/endpoints/openapi`, model `google/gemini-3.8-flash`. The OpenAI SDK adds `/chat/completions`.
- **Claude on Vertex:** `.../publishers/anthropic/models/YOUR_CLAUDE_MODEL:rawPredict`, or `:streamRawPredict`.
- **Meta's Muse, through the Responses API:** base URL `https://apigee.example.com/airs-llm/v1/projects/your-gcp-project-id/locations/global/publishers/meta/v1`, model `muse-ember-1.1`. The OpenAI SDK adds `/responses`. OpenAI's models on Vertex AI are at `.../locations/global/publishers/openai/v1/responses`, which the example forwards too; they need access that OpenAI grants, so the lab ran that path only as far as Vertex AI. Google's US endpoint for them is on another host, which the example doesn't call: its TargetEndpoint URL is `https://aiplatform.googleapis.com`.

Here `apigee.example.com` stands for your environment group's host name (`APIGEE_HOST`) and `your-gcp-project-id` for your project.

#### SDKs through the LLM example

Each SDK takes the example's API key where it would send its credential. Each row was run through v3.2's example on 11 December 2026 ([VERIFICATION.md](VERIFICATION.md), EX1 to EX13, CX1 to CX9 with Claude Haiku 5.5, and MX1 to MX6 with Muse Ember 1.1):

| SDK (Python) | Settings | Tested |
|---|---|---|
| OpenAI | `OpenAI(base_url="https://apigee.example.com/airs-llm/v1/projects/your-gcp-project-id/locations/global/endpoints/openapi", api_key=<key>)`, model `google/gemini-3.8-flash` | Answer, stream, block |
| OpenAI, Responses API on Muse | `OpenAI(base_url="https://apigee.example.com/airs-llm/v1/projects/your-gcp-project-id/locations/global/publishers/meta/v1", api_key=<key>)`, then `client.responses.create(model="muse-ember-1.1", store=False, ...)` | Answer, stream, a reply blocked plain and streamed, a function call, and a tool output blocked before the model |
| Google Gen AI | `genai.Client(vertexai=True, project="your-gcp-project-id", location="global", credentials=google.oauth2.credentials.Credentials(token=<key>), http_options=types.HttpOptions(base_url="https://apigee.example.com/airs-llm/", api_version="v1"))` | Answer, stream, block |
| Google Gen AI, with Google credentials | The same without `credentials`, and `headers={"x-goog-api-key": <key>}` in `HttpOptions`. The SDK still needs Google credentials of its own; the proxy replaces its token | Answer |
| Anthropic on Vertex AI | `AnthropicVertex(project_id="your-gcp-project-id", region="global", access_token=<key>, base_url="https://apigee.example.com/airs-llm/v1")` | Answer, stream, a reply blocked plain and streamed, a tool round trip, `count_tokens`, and blocks before the model |

Three settings fail: the Gen AI SDK's default API version, `v1beta1`, gets HTTP 404 (set `api_version="v1"`); `AnthropicVertex` with a placeholder `access_token` gets HTTP 401, because a lone `Authorization: Bearer` is read as the API key; and the plain Anthropic SDK calls `/v1/messages`, which the example answers with HTTP 404, since it forwards Vertex AI's paths only.

For the MCP example, set `MCP_URL` to the server's base URL and point MCP clients at `https://apigee.example.com/airs-mcp/mcp`: a path suffix that ends in `/mcp` marks the route as MCP. If the server's endpoint isn't at `/mcp`, set `MCP_URL` to its full URL, point clients at `https://apigee.example.com/airs-mcp` with nothing after the base path (Apigee appends the path suffix to `MCP_URL`), and add `<Parameter name="apiFormat">mcp</Parameter>` to both of the example's FlowCallouts.

#### Your callers' keys in Debug

v3 keeps the Prisma AIRS key out of Apigee's Debug view. Your callers' API keys are another matter: anyone who can start a Debug session on a proxy that checks them, or open a recorded one, can read them there. A key arrives in a header, and Apigee's VerifyAPIKey policy then keeps it in flow variables of its own, with the app's secret beside it. The examples' own copy has a `private.` name, which Debug leaves out. For the rest, add their names to the environment's Debug mask, with the same Apigee admin rights as for `deploy.sh`:

```bash
ORG=your-gcp-project-id; ENV=your-environment
MASK="https://apigee.googleapis.com/v1/organizations/$ORG/environments/$ENV/debugmask"
curl -sS -X PATCH "$MASK?updateMask=variables" \
  -H @<(printf 'Authorization: Bearer %s\n' "$(gcloud auth print-access-token)") \
  -H 'Content-Type: application/json' \
  --data '{"variables": ["request.header.x-api-key", "request.header.x-goog-api-key", "request.header.authorization",
    "client_id", "apigee.client_id", "verifyapikey.VA-AirsClientKey.client_id", "verifyapikey.VA-AirsClientKey.client_secret"]}'
```

The call adds the names to the mask and leaves its other entries as they are; running it again changes nothing. It answers with the whole mask: check that the seven names are in it. Then wait five minutes. Until they are up, a new Debug session can still show the values (L29), and so can one that is already running. Afterwards, delete every session that was started before then, and any copy someone downloaded. With these names masked, a Debug session of a model call through the LLM example showed neither the key nor the secret (14 December 2026, L31).

- **In a proxy of your own,** put your VerifyAPIKey policy's name in place of `VA-AirsClientKey`, and add every other variable that holds the key. Take the key from a header: one in the query string also shows inside the URL (`proxy.url`, `request.querystring` and the recorded request line), and we haven't tested masking those.
- **Test the mask with a key you can throw away.** We found `apigee.client_id` on none of the Google pages we read: it turned up only when a recorded session was searched for the key itself. Make an app for the test, record one call in a test environment, download the session and search it for the key. Then delete the app, the session and the downloaded file.
- **The mask covers Debug only.** By Google's reference, Apigee Analytics keeps the key of an app's calls as its dimension `client_id`, and the Apigee console and API show an app's key and secret.
- **Debug shows more than keys:** prompts and replies (about the first 5 KB of each body, L9), and the app developer's e-mail address (`developer.email`, `apigee.developer.email` and `verifyapikey.VA-AirsClientKey.developer.email`). Let only the people who need it start Debug sessions or open recorded ones. These are two permissions, `apigee.tracesessions.create` and `apigee.tracesessions.get`, and a read-only role can hold the second.

With data residency, use your Apigee API host in place of `apigee.googleapis.com`. The access token goes to curl through a file descriptor, not its command line.

---

## Wiring it into your own proxy

Each leg is one FlowCallout to `PANW-AIRS`. The examples hold both:

```xml
<FlowCallout continueOnError="false" enabled="true" name="FC-AirsRequest">
  <Parameters>
    <Parameter name="type">user-prompt</Parameter>
  </Parameters>
  <SharedFlowBundle>PANW-AIRS</SharedFlowBundle>
</FlowCallout>
```

`FC-AirsResponse` is the same, with `response-prompt`.

| Leg | FlowCallout | Where | Why |
|---|---|---|---|
| Request | `type=user-prompt` | The TargetEndpoint PreFlow, Request, after any step of yours that sets `target.url`. With several TargetEndpoints, in each one's PreFlow | To turn a Gemini `alt=sse` or Claude on Vertex stream off, v3 changes `target.url`. That works only from the TargetEndpoint's request flow: from the ProxyEndpoint, setting `target.url` has no effect (L1). A step that sets `target.url` after v3 would undo the change |
| Reply | `type=response-prompt` | The ProxyEndpoint PreFlow, Response | The placement the examples use, and the one every live test used |

```xml
<TargetEndpoint name="default">
  <PreFlow name="PreFlow">
    <Request>
      <Step><Name>FC-AirsRequest</Name></Step>
    </Request>
    <Response/>
  </PreFlow>
  <HTTPTargetConnection>
    <URL>https://YOUR_PROVIDER_HOST</URL>
    <Properties>
      <Property name="io.timeout.millis">120000</Property>
    </Properties>
  </HTTPTargetConnection>
</TargetEndpoint>
```

```xml
<ProxyEndpoint name="default">
  <PreFlow name="PreFlow">
    <Request>
      <Step><Name>AM-AirsSettings</Name></Step>
    </Request>
    <Response>
      <Step><Name>FC-AirsResponse</Name></Step>
    </Response>
  </PreFlow>
  <!-- HTTPProxyConnection and RouteRule as usual -->
</ProxyEndpoint>
```

What to keep in mind:

- **`type` must match the flow the FlowCallout sits in.** Use `user-prompt` in a request flow, and `response-prompt` or `both` in a response flow. v3 checks this: the reply's status exists only on the reply leg. A FlowCallout whose `type` names the other leg, or a reply-leg FlowCallout with no `type` (whose default is `user-prompt`), is refused with a `config` refusal that names `type`, so a misplaced FlowCallout never scans one message and passes the other.
- **Call both legs on a route that can stream.** The request leg turns streaming off; only the reply leg puts the reply back into the client's stream format. Without it, a client that asked for a stream gets plain JSON.
- **Settings** are flow variables, set before the request-leg FlowCallout. They last the whole call, so the reply leg reads the same values. The examples set them with an AssignMessage step, `AM-AirsSettings`, in the ProxyEndpoint request PreFlow.
- **`apiFormat`.** v3 knows the API by the end of the path suffix, the part of the path after the proxy's base path: `/chat/completions`, `:generateContent` and so on (see [What v3 reads](#what-v3-reads)). If a route's path suffix doesn't end in the provider's own path, for example a proxy whose base path is the whole path, set `apiFormat` on both FlowCallouts. The path also tells v3 that a Gemini or Claude on Vertex call streams, so keep the provider's path on routes that stream that way: otherwise their event-stream replies are withheld.
- **`io.timeout.millis`.** With streaming turned off, the whole reply must reach Apigee within the target's `io.timeout.millis`: 55 seconds by default. The examples set 120000. The ingress limit of 300 seconds can't be changed.
- **Keep `continueOnError="false"` on both FlowCallouts,** as the examples and every live test do. v3 refuses by raising a fault (RaiseFault).
- **Fault rules.** A refusal puts the proxy into its error flow. A FaultRule or DefaultFaultRule of yours that assigns its own response replaces v3's refusal.
- **A proxy that calls only the reply leg** gets no prompt scan, and its event-stream replies are withheld, since nothing turned streaming off. Remove `Accept-Encoding` from the request yourself, as the request leg does, so that a reply v3 masks is not compressed. The reply of an endpoint v3 doesn't read, to a request that had a body, is withheld unless `onScanError` lets it pass.
- **Flow hooks:** for proxies with no FlowCallout of their own, v3 can run from the environment's flow hooks instead: see [Flow hooks](#flow-hooks).

---

## Settings

v3 reads each setting from the flow variable of that name, and in [hook mode](#flow-hooks) from `airs_hook`'s settings alone. An unset or empty variable takes the default. A value v3 can't read refuses every request, in the client's format, with a message that names the first such setting and never its value; MCP clients get JSON-RPC error `-32003`. Booleans are `true` or `false` in any letter case.

**Settings that let content pass unscanned:** `failOpen=true`, `onScanError=allow`, `failClosedOnUnknown=false` `truncationFailClosed=false`, `allowOpenStreams=true` and `enforcementMode=monitor`. Each pass they allow writes a log line. Separately, with the default `scanMessageRoles`, system and assistant text is never scanned.

| Setting | Default | Values | What it does |
|---|---|---|---|
| `type` (FlowCallout parameter) | `user-prompt` | `user-prompt`, `response-prompt`, `both`, exactly as written | The leg. `user-prompt` scans the request before it is forwarded. `response-prompt` scans the reply before it reaches the client, with the prompt as context. `both`, on the reply leg, judges the prompt and the reply together, so a detection in either blocks the reply; the prompt has reached the model by then. On MCP, the request's own scans run first, then the reply's, all in the 8 scan slots (a request with no body, such as a `GET` or a `DELETE`, has none): a request tool event that the reply's tool event repeats within `maxScanChars` is judged once, and a batch of 5 text requests needs 10 scans, so it is refused, or with `onScanError=allow` the request scans past the slots pass unscanned, logged. Any other value refuses, and so does a value that names the other leg |
| `apiFormat` (FlowCallout parameter) | unset | `openai-chat`, `openai-responses`, `anthropic`, `gemini`, `mcp` | The API, for a route whose path suffix doesn't name it. Used only when the path doesn't decide. `mcp` also makes the route an MCP route, so that a refusal with no JSON-RPC body to go by is a JSON-RPC error, and a GET for an event stream gets 405 |
| `scanType` | unset | `prompt`, `response`, `both` | V2's form of `type`, read only when `type` is unset. It must match the leg too |
| `failOpen` | `false` | `true`, `false` | What happens when Prisma AIRS gives no verdict: no answer within 5 seconds, a refused connection or certificate, an HTTP status other than 200, 400 or 413, or a 200 without a clean `allow` or `block`. `false` refuses. **`true` lets the content pass unscanned**, logged. v3.2: a 400 that names a field of the scan request itself is refused either way, since those fields come from the client. v3.2.2: an answer that carries a masked copy is refused either way, since Prisma AIRS had found something before a detection failed or timed out |
| `onScanError` | `block` | `block`, `allow` | What happens to content v3 can't inspect: an endpoint it doesn't read, a body that isn't JSON or isn't the shape its path names, duplicate keys, a body the flow can't see, a body or scan text over the size limits, an LLM request with nothing v3 can read, an event-stream reply, an MCP batch over `mcpBatchLimit`, an MCP leg that needs more than 8 scans, a body on an MCP route that isn't JSON-RPC, a WebSocket upgrade, an ambiguous path, or an HTTP 400 or 413 from Prisma AIRS. `block` refuses. **`allow` lets all of it pass unscanned**, logged; content over `maxScanChars` then passes with no scan at all, unless `truncationFailClosed=false`, which still scans part of it. On an MCP leg of several scans, a gap counts for its own scan only: `allow` lets that scan pass unscanned and the others still run, and past 8 scans the first 8 still run |
| `failClosedOnUnknown` | unset (refuses, as `true` does) | `true`, `false` | V2's setting, still read. `true` is the same as `onScanError=block`. **`false` lets requests to endpoints v3 doesn't read, and their replies, pass unscanned**, logged; a path with a trailing slash counts as such an endpoint. A body v3 can't read at an endpoint it does read is still refused, and so is a body on an MCP route that isn't a JSON-RPC message or batch. When both are set, `onScanError` wins |
| `scanMessageRoles` | `user` | a comma-separated list of `user`, `tool`, `system`, `developer`, `assistant` | What the request leg reads besides user turns and tool results, which it always reads. `system` (or `developer`) adds system text: system and developer messages, Anthropic's top-level `system`, Gemini's `systemInstruction` and the Responses API's `instructions`. A message with role `system` inside Anthropic's `messages` is read like a user turn, whatever this setting says. `assistant` adds the assistant's earlier turns, its tool calls and a prefill. Any other word refuses |
| `maxScanChars` | `100000` | a whole number from 1 to 2097152 | The most characters one scan holds: the request's text on the request leg, the reply's on the reply leg. The prompt sent with a reply as context is cut to the same number and doesn't count. On an MCP leg of several scans each scan has this limit, so the leg can scan up to 8 times as much. See [The size limit](#the-size-limit) |
| `truncationFailClosed` | `true` | `true`, `false` | Over `maxScanChars`, `true` refuses without a scan. **`false` scans part and lets the rest pass unscanned**, logged: the newest part of a request, the first part of a reply, and the first part of any MCP text, as MuleSoft does. Set `false` on a proxy for Claude Code or another agent: see [The size limit](#the-size-limit) |
| `applyDlpMasking` | `false` | `true`, `false` | `true` turns a block whose detections are all sensitive data into a mask, when Prisma AIRS returned a masked copy. See [Masking](#masking) |
| `blockStatus` | `native` | `native`, or an HTTP status from 100 to 599 | `native` keeps v3's own statuses: HTTP 200 in the client's format for every API it reads (see [What clients see](#what-clients-see)). A status forces that code on every refusal to an LLM client that doesn't stream. It never applies to MCP, to a streaming client, or to an endpoint v3 doesn't read |
| `currentProfile` | the config map's `airs_profile` | a profile name, or its UUID | The security profile for LLM and MCP text scans. A UUID is sent as `profile_id`, anything else as `profile_name` |
| `toolProfile` | the profile above | a profile name, or its UUID | The profile for MCP tool events: `tools/call`, and the answer to `tools/list` |
| `prismaAirsEndpoint` | the config map's `airs_endpoint`, else `service.api.aisecurity.paloaltonetworks.com` | `service.api.aisecurity.paloaltonetworks.com` (US), `service-XX.api.aisecurity.paloaltonetworks.com` where `XX` is a two-letter region code (`de`, `in`, `sg`, `nl`, `jp`, `gb`), or `service-frmod.api.aisecurity.paloaltonetworks.com` (FedRAMP Moderate) | The Prisma AIRS host for your key's region. A host name only, with no scheme or path. Any other host refuses, so the key can't be sent anywhere else |
| `prismaAirsAuthMode` | the config map's `airs_auth_mode`, else `apikey` | `apikey`, `bearer` (spaces around it and letter case ignored) | v3.1: how v3 authenticates to Prisma AIRS. `apikey` sends the key in `x-pan-token`; `bearer` sends the config map's `airs_bearer` as `Authorization: Bearer`, and never the key. See [OAuth 2.0 tokens](#oauth-20-tokens) |
| `appName` | `Gateway` | 1 to 64 letters, digits, spaces, `.`, `_` or `-` | Sent as `app_name`: `Apigee-<appName>` |
| `agentId` | the request's `X-Agent-ID` header, else `x-claude-code-agent-id` | up to 100 UTF-8 bytes, no control characters | Sent as `agent_meta.agent_id`. A longer value is left out (v3's own limit: Prisma AIRS accepted an `agent_id` of 101 characters) |
| `agentVersion` | unset | text; the first 100 UTF-8 bytes are sent | Sent as `agent_meta.agent_version`, with `agentId` |
| `airsDescriptions` | V2's texts | a JSON object that maps a detection name to its text | The text that names a detection in a block message, for example `{"dlp":"Sensitive data detected"}`. The names are `url_cats`, `dlp`, `injection`, `toxic_content`, `malicious_code`, `agent`, `topic_violation`, `db_security` and `ungrounded` |
| `mcpBatchLimit` | `8` | a whole number from 1 to 8 | The most messages an MCP batch may hold. A larger batch is refused before any scan, as content v3 can't inspect (`onScanError`); on a proxy that calls v3 on its reply leg only, its reply is withheld. At most 8, the SharedFlow's scan slots (see [MCP messages](#mcp-messages)) |
| `allowOpenStreams` | `false` | `true`, `false` | **`true` lets an MCP GET for an event stream, and an MCP reply sent as an event stream, pass unscanned**, logged: only on an MCP route (a path ending in `/mcp` or `/mcp/`, or `apiFormat=mcp`) or to a JSON-RPC request at a path that names no API v3 reads, and only when the request is all JSON-RPC, so an LLM body dressed as JSON-RPC opens nothing. A GET for an event stream needs an MCP route. `false` answers the GET with 405 and withholds the reply. See [MCP messages](#mcp-messages) |
| `forceClaudeCode` | `false` | `true`, `false` | Read and checked, but it changes nothing in this release: v3 scans Claude Code traffic like any other, `<system-reminder>` text included |
| `enforcementMode` | `enforce` | `enforce`, `monitor` | **`monitor` lets everything through**: every leg is still scanned, and logged as what v3 would have done, but nothing is refused or masked. See [Operations](#operations) |
| `scanRetries` | `0` | `0`, `1` | `1` makes one more call when a scan gets no answer, HTTP 429 or a 5xx |
| `breakerFailures` | `0` (off) | a whole number from 0 to 100 | After this many scanner failures in a row, Prisma AIRS isn't called for `breakerCooldownS` seconds, and each leg is a scanner failure, which `failOpen` decides |
| `breakerCooldownS` | `30` | a whole number from 1 to 3600 | How long the circuit breaker stays open |
| `verdictCacheTtlS` | `0` (off) | a whole number from 0 to 300 | Keeps each allow this many seconds, so the same scan isn't sent twice. Off with `applyDlpMasking=true` |

V2's `scanTools` is no longer read: tool results are always scanned.

### The config map

The SharedFlow reads its entries from the environment's config map `airs-config` (`KVM-GetAIRSConfig.xml`). `deploy.sh` creates the map, encrypted and with its values masked, and writes them.

| Entry | Value |
|---|---|
| `airs_token` | The Prisma AIRS API key. It is read into `private.airs3_token`, which Apigee's Debug view never shows, and sent only to Prisma AIRS, in `x-pan-token`. Not needed in bearer mode |
| `airs_profile` | The default security profile, by name or UUID. `currentProfile` overrides it |
| `airs_hook` | Only for [flow hooks](#flow-hooks): JSON, `{"routes": [base paths], "settings": {name: value}}`. v3.2: the routes also sit in the hook SharedFlows' condition, which `deploy.sh` writes from the same `HOOK_ROUTES`, so change them by rerunning `deploy.sh`: a route added to this entry alone never reaches v3 |
| `airs_bearer` | v3.1: the [OAuth 2.0 token](#oauth-20-tokens), used only in bearer mode. It is read into `private.airs3_bearer`, which Debug never shows, and sent only to Prisma AIRS, as `Authorization: Bearer` |
| `airs_auth_mode` | v3.1: `apikey` or `bearer`, the mode of every proxy that sets no `prismaAirsAuthMode`. Any other value refuses every such proxy's requests |
| `airs_endpoint` | v3.2: the Prisma AIRS host of every proxy that sets no `prismaAirsEndpoint` (`deploy.sh`'s `AIRS_ENDPOINT`). A value v3 doesn't accept as a Prisma AIRS host refuses every such proxy's requests, naming the entry |

Each runtime instance keeps an entry it has read for 300 seconds, so a changed or removed entry can take up to five minutes to reach every request, and a new revision doesn't make it sooner; an entry added where none was is read at once. A missing profile, in API-key mode a missing key, or in bearer mode a missing or malformed token, refuses every request, whatever `failOpen` says. The key and the token are read from the map alone: a proxy's own variable of either name is emptied first.

**Mask values** (v3.2): by default, Apigee's console and API show a map's values in plain text to anyone who may read them, the Prisma AIRS key included. `deploy.sh` creates the map with Apigee's setting **Mask values** on, so both show asterisks instead, and v3 still reads the real values (L32). Apigee masks a whole map or nothing, so the profile and the routes are masked too; Debug shows the profile a call used, in `airs3.profile` (for MCP tool calls, `airs3.toolProfile`).

A map that exists keeps its setting, and a full run of `deploy.sh` tells you when its values show. To mask it, open your environment in the [Apigee console](https://console.cloud.google.com/apigee/environments), then **Key value maps** and the map, turn on **Mask values** and click **Save**. If more people could read the map than should have the key, give v3 a new key afterwards, wait five minutes and revoke the old one.

The setting only hides the values from view. Whoever may change the map can turn it off again, and every proxy in the environment can still read them (**Trust**, under [Operations](#operations)).

---

## What clients see

### A refusal

By default a refusal is HTTP 200 in the client's own format, so the client's SDK reads it as a normal reply; the exceptions are below. Every refusal carries these headers:

| Header | Value |
|---|---|
| `x-airs-blocked` | `true` |
| `x-airs-kind` | `block`, `refused`, `failure` or `config` (below) |
| `x-airs-category` | The `category` Prisma AIRS returned, such as `malicious`, when there was a verdict |
| `x-airs-scan-id` | The scan ID, when there was a scan |

| Kind | When | Message, on the request leg |
|---|---|---|
| `block` | Prisma AIRS blocked the content | "Request blocked by Prisma AIRS security policy." Then what was found and the scan ID, for example "Sensitive data (PII, credentials, secrets) detected. Scan ID: ..." |
| `refused` | v3 can't inspect the content, and `onScanError=block` | "Prisma AIRS could not inspect this request, so it was not forwarded.", usually with the reason, such as "(its body is not JSON)" |
| `failure` | Prisma AIRS gave no verdict and `failOpen=false`, or a step of v3 didn't finish | "Prisma AIRS could not scan this request, so it was not forwarded." |
| `config` | A setting v3 can't read, a missing profile, a missing key (API-key mode) or token (bearer mode), or a FlowCallout in the wrong place for streaming | "Prisma AIRS is not configured correctly, so it refused this request. Check the setting: failOpen.", for example |

On the reply leg, the `block`, `refused` and `failure` messages say "Response blocked" and "so it was withheld"; a `config` message reads the same on both legs. Allowed and masked traffic carries no `x-airs-*` header.

The body, per client:

| Client | A client that doesn't stream | A streaming client |
|---|---|---|
| Chat Completions | A `chat.completion` whose assistant message is the refusal, `finish_reason: stop` | `text/event-stream`: a chunk with the refusal, a finish chunk, then `data: [DONE]` |
| Responses API | A `response`, `status: completed`, whose output text is the refusal | Responses API events, `response.created` to `response.completed` |
| Anthropic Messages | A `message` whose text block is the refusal, `stop_reason: end_turn` | Anthropic events, `message_start` to `message_stop` |
| Gemini | `candidates` whose model text is the refusal, `finishReason: STOP` | With `alt=sse`, one event-stream event with that body; without, a JSON array that holds it |
| An endpoint v3 doesn't read | HTTP 403, `{"error":{"message":"...","type":"prisma_airs_refused","param":null,"code":"prisma_airs_refused"}}`, with `config` or `failure` in place of `refused` for those kinds | The same |

A streaming client is one whose request has `stream: true`, or calls `:streamGenerateContent` or `:streamRawPredict`, or whose reply arrived as an event stream. Refusals of content v3 can't inspect, such as duplicate keys or an oversized body, use the client's format too.

**`blockStatus`** forces its status code on every refusal kind to an LLM client that doesn't stream. It never applies to MCP, to a streaming client (an event stream, or Gemini's JSON array), or to an endpoint v3 doesn't read, which always gets 403. A 5xx code can make the OpenAI and Anthropic SDKs retry the call.

If v3's own refusal writer doesn't finish, the client gets HTTP 503 with `{"error":{"message":"Prisma AIRS could not complete its check, so this was not passed on.","type":"prisma_airs_unavailable","code":"prisma_airs_unavailable"}}` and `x-airs-kind: failure`.

### MCP refusals

MCP refusals stay inside the protocol, so the session survives:

- **The codes:** JSON-RPC error `-32001` for a block or content v3 can't inspect, and `-32003` for a scanner failure or a configuration problem.
- **The id:** each refusal carries the caller's own request id, as sent: a number stays a number.
- **The status:** HTTP 200. `blockStatus` doesn't apply.
- **No id to answer** (a notification, or the client's own reply to a server's request, whose id is the server's): the error carries `"id": null`, in HTTP 403 for a block or content v3 can't inspect, or HTTP 503 for a scanner failure or a configuration problem.
- **A batch:** one error per member that has a method and an id, in an array, in the batch's order. A batch with no such member (notifications and client replies only) gets one error with `"id": null`, in HTTP 403 or 503 as above.
- **A GET that asks for an event stream:** HTTP 405, with `Allow: POST, DELETE` and the message "This MCP endpoint does not stream replies through Prisma AIRS: send each request with POST.", unless `allowOpenStreams=true` lets it pass.

```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"Request blocked by Prisma AIRS security policy. Sensitive data (PII, credentials, secrets) detected. Scan ID: <scan id>."}}
```

### Apigee's LLM proxies

Since runtime 1-18-0-apigee-11, a proxy declared `<ProxyOperationMode>LLM</ProxyOperationMode>` (which Apigee's LLM proxy wizard adds) gets "LLM response formatting": Apigee replaces the body of every response it generates, v3's refusals included, with the provider's own envelope. Measured on 1-18-0-apigee-11 with a Gemini target (VERIFICATION.md, 11 December 2026):

- **Without help,** a v3 refusal reached the client as HTTP 200 with `{"error":{"code":500,"message":"Raising fault. Fault name : RF-Airs3Block","status":"INTERNAL"}}`: still refused, but with neither v3's message nor the scan ID, and a streaming client got that JSON, not a stream. The `x-airs-*` headers stay.
- **With the FaultRule the LLM example carries** (`policies/AM-AirsLlmRefusal.xml`, an AssignMessage with `<LLMResponse>`, run on a v3 refusal by a FaultRule in both endpoints), the same refusal carries v3's message and scan ID: `{"error":{"code":500,"message":"Request blocked by Prisma AIRS security policy. Sensitive data (PII, credentials, secrets) detected. Scan ID: <scan id>.","status":"INTERNAL"}}`. Apigee keeps its error envelope for a refusal whatever status the step sets, so an SDK may raise it as an error rather than read it as an answer.
- **On a proxy without the element,** the FaultRule changes nothing (measured).

For an LLM-mode proxy of your own, copy `AM-AirsLlmRefusal.xml` and the FaultRule, `airs3.blockReady = "true"`, into both endpoints. v3 puts the message clients read in `airs3.blockMessage`. Or leave the element out: Google documents that a proxy without it behaves as a standard REST proxy.

---

## What v3 reads

### APIs and paths

v3 knows the API by the end of the path suffix. The query string doesn't count.

| API | Path suffix ends in |
|---|---|
| OpenAI Chat Completions, Azure OpenAI, Vertex AI's OpenAI-compatible endpoint | `/chat/completions` |
| OpenAI Responses API | `/responses` |
| Anthropic Messages | `/messages` |
| Claude on Vertex | `/publishers/anthropic/models/<model>:rawPredict` or `:streamRawPredict` |
| Gemini and Vertex AI | `:generateContent` or `:streamGenerateContent` |
| MCP | anything: a JSON-RPC 2.0 body is MCP on any path |

- **A model's answer fetched later** is read on the reply leg, although the call has no body: `GET .../responses/<id>`, `POST .../responses/<id>/cancel`, `GET .../conversations/<id>/items` and `GET .../chat/completions/<id>`.
- **Count-tokens calls** (`/count_tokens`, `:countTokens`, Claude on Vertex's `/models/count-tokens:rawPredict`) pass on both legs, logged, because the model writes nothing. Only the end of the path counts, so a model or deployment name that contains "count-tokens" is still scanned.
- **Every other endpoint** is refused by default, unless the request has no body (see [What v3 doesn't read, refuses or passes](#what-v3-doesnt-read-refuses-or-passes)).
- Gemini field names are read in both forms, camelCase and snake_case.

### The request leg

By default v3 reads:

- every user turn, not only the newest. A conversation may end with anyone's message;
- every tool result, in every turn: OpenAI `role: tool` messages, Anthropic `tool_result` blocks and server tool results (web fetch, web search, code execution, MCP), Gemini `functionResponse` parts and code-execution results, and Responses API tool output items, among them a programmatic tool call's `program_output` result (v3.2; an output item is never dropped, whatever members it holds);
- the tool list Anthropic's MCP connector records in an assistant turn (`mcp_tool_listing`), as tool text, so the defaults scan it (v3.2);
- text inside parts: Anthropic documents and search results, inline files and data URIs that carry text, a Chat Completions message's `name`, and a Responses API stored prompt's `variables`;
- keys as well as values inside tool arguments and results;
- the JSON of images, audio and files, with their bytes left out (see [Bytes](#bytes)).

With `scanMessageRoles`, it also reads:

- `system`: system and developer messages, Anthropic's top-level `system`, Gemini's `systemInstruction` and the Responses API's `instructions`;
- `assistant`: the assistant's earlier turns, the tool calls it made, its refusals and reasoning, and a prefill.

In Anthropic Messages, a message with role `system` inside `messages`, as Claude Code sends, is read like a user turn, not as system text, so the defaults scan it.

### The reply leg

On the reply leg, v3 reads:

- every choice or candidate, not only the last;
- the tool calls it makes, with their arguments;
- refusals, reasoning text and summaries, and audio transcripts; for Chat Completions also `reasoning_details` and `thinking_blocks`, as OpenRouter and LiteLLM send them (v3.2.1);
- the sources it cites: Anthropic citations, Chat Completions and Responses API annotations, Azure OpenAI's On Your Data `context`, and Gemini's grounding, citation and URL-context metadata;
- Anthropic server tool results and Gemini code-execution results;
- Responses API output items: a programmatic tool call's `program_output`, and an image generation call's revised prompt (its image is left out as bytes, an SVG read as text).

On LLM traffic, the prompt, as it was forwarded (masked, if v3 masked it), goes with the reply as context, in the same `contents` entry. Prisma AIRS judges only the last entry of `contents` (K3, K4), so v3 always sends one.

On LLM traffic, a block whose detections are all the prompt's lets the reply through, logged, when the request leg allowed or masked that prompt: only the reply's own detections block it. When a detection failed or timed out, or Prisma AIRS found something to mask in the reply, this rule lets nothing through (v3.2.2). With `type=both`, the prompt's detections count too. MCP text goes as a prompt with no context, so its `prompt.*` detections are the reply's own and this rule never applies to it.

### MCP messages

Every JSON-RPC message is MCP, whatever its method.

**What Prisma AIRS sees.** `tools/call` and the answer to `tools/list` go as tool events. Every other MCP text goes as a prompt, with no context, on both legs, as MuleSoft sends it: MCP text reaches a model as input, and Prisma AIRS reads prompt injection on the prompt side only. So on the reply leg too, MCP detections show as `prompt.*`. Two costs come with it: the prompt side's blocks of long, repetitive harmless text (L11) now apply to server text such as a long log or listing, and the response side's `db_security` detector no longer reads it.

| Message | Request leg | Reply leg |
|---|---|---|
| `tools/call` | A tool event: the arguments, scanned with `toolProfile` | A tool event: the arguments and the result, its text, `structuredContent`, resources and error results included, and a text block's other members (`_meta`, `annotations`). What the answer carries besides its result (an error, params) is a second scan, as text |
| `tools/list` | Params not scanned | A tool event whose output is the tool list as a bare array, scanned with `toolProfile`: poisoned tool descriptions are caught here. Other members of the result, but `nextCursor` and `_meta`, are a second scan, as text, and so is JSON shown inside a description, its [escapes](#escapes) read (v3.2.1) |
| `initialize`, `resources/list`, `resources/templates/list`, `prompts/list`, `roots/list` | Params not scanned | The answer, as text |
| `ping`, `initialized`, `logging/setLevel`, `notifications/*` | Params not scanned | The answer, as text. A ping's empty result has nothing to scan |
| `resources/read`, `prompts/get`, `completion/complete`, and every other method | The params but `_meta`, as text | The answer, as text |
| A client's answer to a server's request | The result (a string as written), the error and any params, as text | |
| A server's request or notification inside a JSON reply | | Its params, and any result or error it carries, as text |
| A JSON-RPC error answer | | The error, as text, whatever the reply's HTTP status (below) |

- **An answer** is a message with a result or an error; a method beside them changes nothing (MuleSoft's rule). On the request leg, a result or an error is scanned whatever the method, and a `tools/call` that carries one is scanned whole, as the tool event's input.
- **Members outside the JSON-RPC envelope** (anything but `jsonrpc`, `id`, `method`, `params`, `result` and `error`) are always scanned: such a message is scanned whole, as text, on either leg; a `tools/call` answer with such members stays a tool event, whose output is the whole message. So an LLM body that adds JSON-RPC members gains no skip: over the size limit it keeps its newest part, as LLM text does.
- **A `tools/call` whose params hold members beyond** `name`, `arguments` and `_meta` is scanned whole, as the tool event's input.
- **The tool event** carries `ecosystem: mcp`, the method, the tool's name, and `server_name`: the name of the Apigee proxy.
- **Batches** (a JSON array of messages; MCP 2025-06-18 has none, earlier versions do): each member is its own scan, in order, on both legs, and the first refusal refuses the whole batch, with one error per member that has an id. Control and catalogue members scan nothing. A batch with more members than `mcpBatchLimit` (default 8) is refused before any scan.
- **In a reply array,** each answer is matched to its request member by its id, as a JSON value (`"1"` doesn't answer `1`), and scanned as that member's answer. Messages that answer no member (notifications, the server's own requests, answers to ids nobody sent) are scanned together, as one text, after the answers; so is an element that isn't a JSON-RPC message. A single JSON reply is taken as the answer, whatever its id.
- **The scan slots:** a SharedFlow's steps are fixed when it is built, so v3 has 8 scan slots, and a leg makes at most 8 scans, one after another: 8 harmless scans took 2.1 s in the lab, about 0.25 s each. Once one would refuse the leg, the slots after it don't run; the step that stops them and the verdict judge an answer by the same rules. A leg that would need more than 8 scans (the reply to a full batch of 8 that also carries a notification, say) is content v3 can't inspect: refused, or with `onScanError=allow` scanned in its first 8 and the rest passed, logged. So `mcpBatchLimit` goes up to 8, where MuleSoft's goes to 100. Each slot keeps the 5-second timeout, so a leg of 8 scans can wait about 40 seconds when Prisma AIRS doesn't answer.
- **A reply sent as an event stream is withheld,** with `-32001` and the caller's id, because the flow can't see its body (L1). The server chooses the reply type, so v3 can't turn the stream off: configure the server to reply in JSON. With `allowOpenStreams=true`, such a reply on an MCP route passes unscanned instead, logged: nothing in it is scanned, so use it only for a server you trust. MuleSoft's setting of that name passes GET streams only; MuleSoft holds an event-stream reply and scans it, which Apigee's flow can't.
- **Sampling and elicitation:** a tool that asks the client for one mid-call sends its request in an event stream, so through v3 the call can't finish: the stream is withheld, and the GET stream gets 405. `allowOpenStreams=true` lets both pass, unscanned.
- **A reply with an HTTP status outside 2xx** is read as a 2xx one is, as MuleSoft does: an error reply is server text the client receives (the lab's MCP server quotes the value it refused). Only a body that is empty or not JSON passes, logged. Apigee sends a 4xx or 5xx reply to v3's reply leg only when the MCP target counts them as success, as the example proxy does (see [Logging](#logging), replies outside 2xx).
- **The session:** an `initialize` reply's scan carries the `Mcp-Session-Id` the server issues, when no session was known yet.
- **A GET that asks for an event stream** gets 405, or with `allowOpenStreams=true` passes unscanned, logged.
- **MCP text is never rewritten** (see [Masking](#masking)).

### Bytes

Bytes are judged by what they carry:

- **A provider's inline file** (Gemini `inlineData`, an Anthropic base64 source, an MCP image, audio or blob) is decoded and scanned as text when its media type is text or its bytes are valid UTF-8. Otherwise only its bytes are left out: its name, media type and URL are still scanned.
- **A data URI** that carries text, base64 or not, is scanned as that text. One whose bytes are binary is scanned as written, except that bytes starting with a known file signature are left out in LLM traffic and in what an MCP client sends.
- **Long base64 under a data key** (`data`, `file_data`, `b64_json`, `bytes`, `image_data`, `audio_data`, `blob`) is left out only when its bytes aren't UTF-8 and start with a known binary file signature, such as an image's, a PDF's or an archive's.
- **A text media type** is judged on the whole subtype (v3.2): `text/*`; JSON, XML, YAML and CSV, alone (`application/json`), with an `x-` prefix (`application/x-csv`) or as a `+json`-style suffix; JSON Lines, JSON text sequences and XML DTDs; scripts, SQL, GraphQL, TOML, SVG and forms. Office files (`application/vnd.openxmlformats-officedocument...`) are zip archives, so their bytes are left out like any binary file's, although the name holds `xml`.
- **An MCP icon's data URI** is left out; an icon given as a link is scanned.
- **Every other string** is scanned as written, however binary it looks, with its [escapes](#escapes) read.

### Escapes

v3.2.1: JSON's escapes are read before a scan, so a word or a number never runs into the letter of the escape before it, and `\uXXXX` and `\/` go as the characters they stand for: the scan gets a text as the model reads it. JSON that v3 never rewrites, such as a tool call's arguments, has them read in place; any other text goes as it was sent, followed by the places around its escapes once more, with these read. A terminal's colour codes are read too: in what follows a text, JSON included, they are taken out, so a number with such a code inside it is whole there.

---

## What v3 doesn't read, refuses or passes

**Not read:**

| What | Why |
|---|---|
| Text inside images, audio, PDFs and Office files | Prisma AIRS scans text. The part's JSON is scanned, without its bytes |
| Content the provider reads by reference: an OpenAI `file_id` or file search over a vector store, a Gemini `fileData.fileUri` or `cachedContent`, an Anthropic Files API `file_id` | Only the reference passes through the proxy; the provider fetches the content itself. Scan uploaded documents where they are uploaded |
| Tool definitions on LLM requests (`tools`, Gemini `functionDeclarations`) | A poisoned tool description is caught where its MCP `tools/list` reply passes through v3 as JSON |
| System and assistant text, by default | The one default that leaves text unscanned. `scanMessageRoles` adds it |
| Anthropic's encrypted content (`redacted_thinking`, `encrypted_*` values), and the signatures and encrypted parts in a Chat Completions message's `reasoning_details` and `thinking_blocks` | Only the provider can read them |
| Log probabilities | Their tokens spell text v3 already reads. A reply that carries them is never masked |
| The params of MCP control and catalogue methods | See the [MCP table](#mcp-messages) |

**Refused by default** (`onScanError=block`):

| What | Why |
|---|---|
| An endpoint v3 doesn't read: embeddings, legacy completions, Amazon Bedrock's InvokeModel and Converse, Anthropic batches, Gemini's `:batchGenerateContent`, and others. A path with a trailing slash counts as one | No reader means no inspection |
| A path with dot segments, `%2e`, `%2f`, `%5c` or a backslash | It can name one endpoint to v3 and another to the provider |
| A body that isn't JSON, isn't the shape its path names, or arrives compressed in an encoding the flow doesn't decode | It can't be read. On runtime 1-18-0-apigee-8 the flow sees gzip bodies, and deflate request bodies, decompressed (L3) |
| JSON with a duplicate key among the keys v3 reads | v3 and the model could read different copies |
| A POST, PUT or PATCH whose body the flow sees as empty, at an endpoint that takes a body or with headers that say a body was sent (`Content-Length` above 0, or `Transfer-Encoding`) | A body the flow can't see is not a request with no body |
| A body over 10,485,760 characters | v3 checks the size itself before parsing, because a proxy can raise Apigee's own limit |
| Scan text over `maxScanChars` | See [The size limit](#the-size-limit) |
| An LLM request in which v3 finds nothing to read, such as a Gemini request with empty `contents`, or one with only a system message under the default roles | Its text, if any, is where v3 doesn't read |
| A WebSocket upgrade: any request with an `Upgrade` header | After the handshake no Apigee policy sees the traffic |
| A 2xx reply whose body the flow can't see, unless it says it has none: a 202 or 204, or `Content-Length: 0` with no `Transfer-Encoding`. On this runtime, that is any event stream (L1) | Its content can't be inspected |
| An MCP event-stream reply | Withheld, or with `allowOpenStreams=true` passed unscanned: see [MCP messages](#mcp-messages) |
| An MCP batch over `mcpBatchLimit`, or an MCP leg that needs more than 8 scans | The SharedFlow has 8 scan slots: see [MCP messages](#mcp-messages) |
| A body on an MCP route that isn't a JSON-RPC message or batch, such as an array that mixes messages with anything else | It can't be read as MCP, so `failClosedOnUnknown=false` doesn't open it |
| An HTTP 400 or 413 from Prisma AIRS, such as its answer to a prompt over 2,097,152 UTF-8 bytes (L10) | Prisma AIRS refused the scan request, so v3 counts it as content that can't be inspected, never as an outage. A fail-open proxy still refuses it. v3.2: a 400 whose message names one of the scan request's own fields (an id or a metadata value over its limit, or a malformed request) is a scanner failure instead, and neither `onScanError=allow` nor `failOpen=true` lets it through, since those fields come from the client. v3 holds each field to the limit Prisma AIRS answers with 400, so no client input is known to reach it (measured 11 December 2026) |

**Passed, each with a log line:**

- a request with no body (a model list, an MCP `DELETE`), and its reply when the path names no API v3 reads and `apiFormat` isn't set. Otherwise the reply is read, as a model's answer fetched later is, and withheld if v3 can't read it;
- a count-tokens call and its reply;
- an LLM reply outside 2xx, which carries no model text (A31), and an MCP one whose body is empty or not JSON. With Apigee's default `success.codes`, a 4xx or 5xx target reply runs the error flow, so v3's reply leg doesn't run and writes no line (measured with an MCP server's HTTP 400);
- a 2xx reply with no body that says so: a 202 or 204, or `Content-Length: 0` with no `Transfer-Encoding` (an MCP server may end a session with HTTP 200 and no body);
- an MCP message with nothing to scan, and a reply with nothing to scan, such as a Gemini reply that holds only prompt feedback;
- on the reply leg, a block whose detections are all the prompt's, as above;
- whatever a setting that lets content pass unscanned lets through.

---

## Streaming

On runtime 1-18-0-apigee-8 the response flow runs and sees an event-stream reply's headers, but its body is empty, while the client still gets the whole stream (L1). So v3 never lets a stream through unread. It turns streaming off on the way to the model:

| Call | v3 forwards |
|---|---|
| `stream: true` (Chat Completions, Responses API, Anthropic Messages); v3.2: any `stream` value but `false`, `null`, `0` and the words a lenient server reads as false (`"false"`, `"0"`, `"no"`, `"off"`), such as `"true"` or `1` | `stream: false`; for the two OpenAI APIs, without `stream_options` |
| Gemini `:streamGenerateContent?alt=sse`; v3.2: also `$alt=sse` and `%24alt=sse`, the value in any letter case or percent-encoding | `:generateContent`, without any `alt` or `$alt` |
| Claude on Vertex `:streamRawPredict` | `:rawPredict` |

The model then answers in JSON. v3 scans the whole reply and sends it back as one burst of the client's own stream: Chat Completions chunks, Responses API events, Anthropic events, or one Gemini event. A Gemini `:streamGenerateContent` call without `alt=sse` is left as it is: it answers with a JSON array, which the flow reads whole (L1), and a refusal is a JSON array too.

- **What clients see:** the whole reply at once, after the model has finished and both scans are done. Measured through v3, the OpenAI SDK's streaming Chat Completions call, the Google Gen AI SDK's `generate_content_stream`, the Anthropic SDK's streaming Messages call on Vertex, and Claude Code all read the answer (VERIFICATION.md).
- **Timeouts:** the whole reply must arrive within the target's `io.timeout.millis` (see [Wiring](#wiring-it-into-your-own-proxy)).
- **Placement:** from the ProxyEndpoint, v3 can't change the target path, so a Gemini `alt=sse` or Claude on Vertex `:streamRawPredict` call fails closed there: v3 refuses it with a `config` refusal whose message names the TargetEndpoint PreFlow. That refusal assumes `target.url` reads empty in the ProxyEndpoint, which wasn't measured; if it doesn't, the reply still never passes unscanned. Turning a body's `stream` flag off was measured from the TargetEndpoint only (L1).
- **A stream that arrives anyway,** for example because a later step set `target.url` back, is withheld: its body can't be seen.
- **MCP event-stream replies** can't be turned off this way, and are withheld, or with `allowOpenStreams=true` passed unscanned (see [MCP messages](#mcp-messages)).
- **A runtime that shows event-stream bodies:** v3 already rebuilds LLM event streams event by event, joining each event's `data:` lines. That is tested offline only.
- **A reply that can't go back into the stream:** with `onScanError=allow`, a de-streamed reply v3 can't read passes as the model sent it, logged; a reply outside 2xx (an error, A31) always does.

---

## Masking

Prisma AIRS decides what is sensitive, and can return a masked copy of the scanned text. v3 forwards that copy instead of the original:

- when the verdict is allow and carries a masked copy, as V2 did; or
- when the verdict is block, every detection is sensitive data (`dlp`), no detection failed or timed out (v3.2.2), and `applyDlpMasking=true`.

v3 writes a masked copy back only where it can do so exactly: the copy must have the scanned text's length, with every separator in place, and each field gets its own stretch of it. Otherwise the content is blocked, because partial masking can leak. In particular, a mask becomes a block when:

- the masked text touches text v3 reads but never rewrites: tool calls, decoded payloads, the JSON of images and files, citations and annotations, reasoning text, audio transcripts;
- it shows only once a text's [escapes](#escapes) are read, so it has no place in the text as it was sent (v3.2.1);
- the copy names 1,000 places or more (v3.2.2);
- the reply carries log probabilities, whose tokens would still spell the original;
- the reply arrived as an event stream;
- the traffic is MCP: arguments to mask are refused (`-32001`), and results to mask are withheld;
- `truncationFailClosed=false` cut the scan.

A reply whose stream v3 turned off arrives as JSON, so it can be masked, and is then sent back as one burst. A masked prompt is also the prompt that goes with the reply as context. Measured live with `applyDlpMasking=true`, a reply carrying the test card reached the client with the card masked, streamed and not (VERIFICATION.md).

---

## The size limit

`maxScanChars`, 100,000 characters by default and at most 2,097,152, bounds the text one scan holds. A leg makes one scan, except on MCP, where each of a leg's scans has its own limit (see [MCP messages](#mcp-messages)).

v3.2: each field of a scan (the prompt, the reply) also stays within 2,097,152 UTF-8 bytes, Prisma AIRS's own limit, which it counts in bytes although its message says characters (measured 11 December 2026: 1,100,000 two-byte characters refused, two fields of 2,000,000 plain characters each accepted). Text over it counts as over the limit, as text over `maxScanChars` does, and a cut keeps whole characters.

- **What counts:** on the request leg, every user turn and every tool result together, plus the roles you add; on the reply leg, the reply's text. The prompt that goes with a reply as context doesn't count; v3 sends at most its newest `maxScanChars` characters. v3.2.1: a text counts as it was sent, without what reading its [escapes](#escapes) adds; the two together must still fit in the field's 2,097,152 bytes.
- **Over the limit:** refused without a scan (`truncationFailClosed=true`). With `truncationFailClosed=false`, v3 scans the newest part of a request, or the first part of a reply, lets the rest through unscanned, logged, and never masks: where Prisma AIRS would mask, the content is blocked instead ([Masking](#masking)).
- **MCP tool events:** a tool event whose arguments and result together pass the limit is scanned as text instead, under the same limit and with the text profile (`currentProfile`), not `toolProfile`.
- **MCP text** over the limit keeps its first part on both legs, as MuleSoft does. On an MCP leg of several scans with `onScanError=allow`, a scan over the limit passes unscanned, logged, and the others still run. On the reply leg, a `tools/call` answer's tool event over the limit goes as the text of its result alone, where MuleSoft's text holds the arguments too.
- **Long conversations grow:** every user turn and tool result is scanned on every request, so an agent's conversation passes the limit after a few tool results, and with the default each request after that is refused.
- **Proxies for Claude Code and other agents:** set `truncationFailClosed=false`. v3 then scans the newest `maxScanChars` characters of each request, where the new turn and tool results are, and logs the cut in the line's `note` ("scanned the newest 100000 characters" at the default). v3 keeps nothing between requests. When the client adds each new turn at the end, as Claude Code does, a turn is scanned on the request that brings it, if it fits in the limit, and left out of later scans once it is older than the newest `maxScanChars` characters; of a single turn longer than the limit, only the end is scanned. Anything a caller puts before the newest `maxScanChars` characters of a request is never scanned, so give the agent a proxy of its own. A Claude Code session that read 12 files of natural prose passed the limit on its 10th of 14 calls, and every call was allowed, the last 5 scanned by their newest 100,000 characters (VERIFICATION.md).
- **Harmless long text can be blocked,** in a prompt and, since MCP text goes as a prompt, in an MCP server's answer. With the test tenant's profile, natural prose (a novel's opening) was allowed at 50,000, 87,500 and 100,000 characters, but text built from a few sentences used over and over was blocked as prompt injection: one sentence repeated, at 50,000; sentences built from short word lists, allowed up to 81,950 and blocked from 87,500; six sentences in turn, at 100,000 (L11). Choose the limit for your traffic and your profile.
- **Body sizes:** with its default parse limits, Apigee refuses a request body over about 10 MB with its own HTTP 413, before any step runs (L2). v3 also refuses any body over 10,485,760 characters before parsing it.

---

## Logging

v3 writes one line per leg to Cloud Logging, from inside the SharedFlow (`ML-Airs3Log`), refusals included. The log is `projects/<organization>/logs/panw-airs`, where `<organization>` is your Apigee organization's name, with resource type `api`.

- **The service account:** the lines land only when the SharedFlow is deployed with a service account that can write logs (L13). The log step runs with `continueOnError=true`, so a logging failure never blocks traffic: check that the lines arrive after you deploy.
- **What a line never holds:** the scanned text, the key, the profile, the session id, or any header value other than the transaction id.
- **Reading them,** where the organization's name is the project id: `gcloud logging read 'logName="projects/your-gcp-project-id/logs/panw-airs"' --project=your-gcp-project-id --limit=20`

The blocked smoke test below logs a line of this form:

```text
{"v":"panw-airs-v3","leg":"request","mode":"enforce","auth":"apikey","hook":false,"format":"gemini","route":"scan","stream":"none","outcome":"block","kind":"block","detections":"prompt.dlp","scan_id":"<scan id>","airs_status":"200","transaction_id":"<transaction id>","chars":"58","scans":"1","retries":0,"cached":0,"masked":false,"destreamed":"","ms":<milliseconds>,"note":""}
```

| Field | Value |
|---|---|
| `v` | `panw-airs-v3` |
| `leg` | `request` or `response` |
| `mode` | `enforce`, or `monitor` (see [Operations](#operations)) |
| `auth` | `apikey` or `bearer` (v3.1): the credential this leg's scans carried, or would have carried on a refusal before any scan. `apikey` when the mode setting itself was refused. Empty on a leg v3 passed before choosing the credential (already scanned on this leg; hook mode with no readable `airs_hook`), and when `JS-Airs3Init` didn't finish |
| `hook` | `true` when a [flow hook](#flow-hooks) ran v3 |
| `format` | `openai-chat`, `openai-responses`, `anthropic`, `gemini`, `mcp`, `count-tokens` or `unknown`. An MCP GET for an event stream is `mcp` |
| `route` | `scan`, `pass`, `refuse` or `mcp405` |
| `stream` | How the call streams: `none`, `body`, `gemini-sse`, `gemini-array`, `rawpredict` or `event-stream-reply` |
| `outcome` | `allow`, `block`, `mask`, `failure` or `refused`. For a refusal before any scan, `refused` or `config`. Empty for a pass with no scan. In monitor mode, what v3 would have done: `monitored_block`, `mask_not_applied`, `failed_open`, `gap_unenforced`, or `config_unenforced` for a setting it can't read |
| `kind` | The refusal's kind, as in `x-airs-kind` |
| `detections` | What Prisma AIRS flagged, as `<side>.<detector>`, comma-separated: `prompt.dlp`, `response.dlp`, `tool_input.dlp`. MCP text goes as a prompt on both legs, so its detections show as `prompt.*` on the reply leg too |
| `scan_id` | Prisma AIRS's scan ID. On an MCP leg of several scans, one of them: the refusing scan's, else the first that passed only by `failOpen` or `onScanError`, else the last |
| `airs_status` | The HTTP status of the scan call, or `none` when there was no answer |
| `transaction_id` | The id sent to Prisma AIRS |
| `chars` | The characters scanned on this leg, in the scans that ran, as they were sent (v3.2.1: without what reading their escapes adds) |
| `scans` | How many scans ran on this leg: 1, or up to 8 on an MCP leg of several scans (a batch, a reply array, a `tools/list` answer with other members or with JSON shown in a description, an answer that carries more than its result). Empty when nothing was scanned |
| `retries` | How many scans got a second try (`scanRetries`) |
| `cached` | How many scans the verdict cache answered (`verdictCacheTtlS`). A scan answered from the cache leaves no new record in Prisma AIRS: `scan_id` is the scan it was first answered by |
| `masked` | `true` when v3 wrote a masked copy back |
| `destreamed` | The kind of stream v3 turned off, if any |
| `ms` | Milliseconds from the start of the leg to the log step |
| `settings_unknown` | v3.2, only when there are any: names in `airs_hook`'s settings v3 doesn't know, such as a misspelt setting, comma-separated (at most 5). They take no part |
| `note` | Why a leg passed, failed open or was refused, or that its scan was cut, in words: "a request with no body passes", "failed open: ...", "gap allowed: ...", "monitor mode, gap not enforced: ...", "a batch of 3 messages", "an open stream passes unscanned (allowOpenStreams)", "scanned the newest 100000 characters" (a request; a reply, and MCP text, say "the first"). A refusal before any scan has the client's message, which holds no content, header or key, at most a limit's number. On an MCP leg of several scans, what the scan step logged (a part cut, or passed unscanned) comes first, then the verdict's reason |

**Replies outside 2xx:** with Apigee's default `success.codes`, a 4xx or 5xx target reply runs the error flow, so v3's reply leg doesn't run and writes no line, and an MCP server's error reply reaches the client unscanned. On an MCP proxy, count them as success on the TargetEndpoint, `<Property name="success.codes">1xx,2xx,3xx,4xx,5xx</Property>`, as the example proxy does: the reply leg then runs and scans the MCP error reply (measured, L16). An LLM reply outside 2xx passes unscanned, logged: no provider puts model text into an error reply (A31). Apigee then no longer treats them as errors: it raises no fault for them, so FaultRules, and anything else keyed on target faults, don't see them, and the proxy's other response steps run on them too.

**Without a service account:** remove the `ML-Airs3Log` step from `sharedflows/default.xml`, and its policy file, and deploy by other means: `deploy.sh` always requires `SA`. v3 then writes no line of its own, so the passes this page calls logged leave no record. Each leg's line is still built in the flow variable `airs3.logLine`, which holds the line of the leg that ran last; your proxy can write it with a logging step of its own.

---

## Operations

Four settings from MuleSoft's policy, each off by default.

- **Monitor mode** (`enforcementMode=monitor`), for a first rollout: v3 scans as usual and logs what it would have done, but nothing is refused or masked, an MCP GET for an event stream isn't answered 405, and every scan of a leg runs (an MCP part v3 can't inspect is passed over, logged, and the rest scanned). Streaming is still turned off on the way to the model and back on for the client, so replies are read, whatever let the leg pass. A value of `enforcementMode` itself that v3 can't read refuses, so the mode is never guessed. It takes any letter case, as v3's other choices do (MuleSoft takes only lowercase).
- **A retry** (`scanRetries=1`): one more call after no answer, HTTP 429 or a 5xx; never after a verdict or any other 4xx. Each try can take 5 seconds, so on a leg of 8 scans an unreachable Prisma AIRS can add 80 seconds. The circuit breaker bounds that for later legs only: it is read once per leg, so the leg that meets the outage still makes its calls (MuleSoft asks it before each call).
- **A circuit breaker** (`breakerFailures`, `breakerCooldownS`): after that many scanner failures in a row, Prisma AIRS isn't called for the cooldown, and each leg is a scanner failure that `failOpen` decides. After the cooldown, the next leg's calls are a trial: an answer closes it, a failure opens it again. With `failOpen=true` such a leg passes as any failure under `failOpen` does, streaming turned off and back on. Its state sits in the environment's cache under a hash of the endpoint and the key (in bearer mode, the token, so a renewed token starts with a closed breaker), so tenants never share one. It is read once per leg, and legs that run at once may count from the same state. A 400 or 413 (Prisma AIRS refusing the content, or v3.2's 400 for the scan request's own fields) resets the count, where MuleSoft counts it as a failure: the state is shared by every proxy on the tenant, so one client's content would otherwise open it for all of them.
- **A verdict cache** (`verdictCacheTtlS`): each allow is kept for the TTL under a SHA-256 of everything that can change it (the key or, in bearer mode, the token; the endpoint, the profile, the leg, the size settings and the text), so a repeated scan isn't sent again, and a renewed token starts with an empty cache. Blocks, failures and allows that carry a masked copy are never kept, and the cache is off with `applyDlpMasking=true`. A profile change in Strata Cloud Manager reaches cached text only when its entry expires. A scan answered from the cache leaves no new record in Prisma AIRS; v3's log line counts it in `cached`. Inside a SharedFlow the cache is shared by every proxy that calls it (L19); the key keeps tenants and profiles apart.
- **Trust:** the config map, the verdict cache and the breaker's state belong to the environment. Any proxy deployed there can read the Prisma AIRS key and, whenever one is stored, the OAuth token, from the config map and write entries under v3's cache keys: an allow for text it chooses, or an open breaker. MuleSoft keeps both in each worker's memory. Deploy v3 only in an environment whose proxies, and whoever deploys them, you trust with the key and the token.

---

## Flow hooks

For proxies with no FlowCallout of their own, v3 can run from the environment's pre-target and post-target flow hooks. A hook passes no parameters, so two small SharedFlows ship beside v3, `PANW-AIRS-hook-request` and `PANW-AIRS-hook-response`, each a FlowCallout to v3 with one parameter, `hookMode`, that names the leg (`request` or `response`). A FlowCallout's parameters stay set after it returns (L6), so v3 clears `hookMode` at once and passes nothing else: a proxy's own variables keep their values.

- **Which proxies:** only those whose base path the config map entry `airs_hook` lists, `{"routes": ["/airs-llm", "/airs-mcp"], "settings": {}}`, each exactly as the proxy's base path (no `/` at the end). Every other proxy in the environment passes untouched, with no log line. v3.2: `deploy.sh` also writes the same list into both hook SharedFlows as a condition on their FlowCallout, so no other proxy enters v3 at all, and a fault in v3 can never refuse an unrelated API; the FlowCallout then passes `hookGate=routes` too, and v3 clears it with `hookMode`.
- **No readable `airs_hook`:** v3.2's hook SharedFlows, deployed by `deploy.sh`, refuse a listed route (`config`, naming the entry), so a config map that can't be read never lets AI traffic through unscanned (measured live). The hook SharedFlows as they ship in this folder, without the condition, keep v3.1's rule: nothing is scanned, and each run is logged. A listed proxy with no TargetEndpoint (one that reaches its model with its own ServiceCallout or JavaScript) runs neither hook (L20), so nothing scans it and no line says so: give it its own FlowCallouts.
- **Settings:** from `airs_hook`'s `settings` alone, read as strictly as a proxy's, for every listed route: a flow variable a listed proxy sets, under any setting's name, takes no part. Values are JSON: text, numbers and booleans as written, and a JSON object where the setting is one (`airsDescriptions`). `settings` itself must be a JSON object; anything else refuses the listed routes, naming it.
- **Never twice:** a leg a proxy's own FlowCallout already enforced a verdict on isn't scanned again by the hook, and the other way round, logged. A run that failed open, let a gap pass, scanned only part of the text (`truncationFailClosed=false`) or only monitored leaves the leg to the other, which scans it with its own settings, so the stricter of the two holds. When the earlier run put the reply back into the client's stream, the later one reads the reply as the earlier one did, the JSON it kept, unless something changed the reply in between; then it reads the event stream as it is and passes it as it is. The proxy's request-leg FlowCallout runs before the pre-target hook, and the post-target hook before the proxy's reply-leg FlowCallout. Two FlowCallouts on one leg still both scan.
- **Deploying:** `HOOK_ROUTES=/airs-llm,/airs-mcp ./deploy.sh --env-file=.env` writes `airs_hook` (with `HOOK_SETTINGS`, a JSON object), deploys the two SharedFlows, and attaches them with `continueOnError=false`, the post-target hook first. A hook point holds one SharedFlow, and `deploy.sh` never replaces another one: it reads both hook points before anything else, and stops with nothing changed if either holds another SharedFlow. Then run it with `HOOK_ATTACH=no`: it writes `airs_hook` and deploys the two SharedFlows, with their route condition, without attaching them, and you add a FlowCallout to `PANW-AIRS-hook-request` (or `-response`) to your SharedFlow on that point, and attach the other one, or call it the same way. Run `deploy.sh` again whenever `HOOK_ROUTES` changes, so the condition and `airs_hook` list the same routes.
- **Where they run:** the pre-target hook after the TargetEndpoint's request PreFlow, just before the call; the post-target hook just after the reply, before the TargetEndpoint's response flow. A refusal from either ends the request, and streaming is turned off from the pre-target hook as from a FlowCallout (L20, L21).
- **Timing:** a hook change reaches the runtime's instances one by one, within about a minute, and `airs_hook` is cached with the rest of the config map, for 300 seconds.
- **Removing:** detach both hooks (in the Apigee console under Environments, Flow hooks, or with the `flowhooks` API), then delete `airs_hook`. Detach them before you undeploy v3 or the hook SharedFlows.

---

## OAuth 2.0 tokens

v3.1 can authenticate to Prisma AIRS with an OAuth 2.0 token instead of the API key. It is off until you turn it on: in API-key mode, the default, v3.1 sends what v3 sends. In bearer mode every scan call carries `Authorization: Bearer <token>` and no `x-pan-token`, since Prisma AIRS refuses a call that carries a valid token beside a wrong key ([VERIFICATION.md](VERIFICATION.md), K6). Scans, verdicts, masking, profiles and quotas are the same in both modes, and Prisma AIRS logs the scans under the API key the token was made from.

### Turn it on

1. **Make a token** in Strata Cloud Manager: **AI Security > API Applications > Manage** (top right) **> API Keys**, select an API key, then **Generate Token for OAuth 2.0** (a small control, easy to miss). Pick a lifetime from 1 hour to 30 days (24 hours by default) and select **Generate Token**. Copy it now: it is shown once. A Superuser can make tokens; other roles may not.
2. **Store it** with `deploy.sh`: put `AIRS_BEARER=<token>` and `AIRS_AUTH_MODE=bearer` in the env file and run `./deploy.sh --env-file=.env`. It checks both first, then writes the token (`airs_bearer`), then the mode (`airs_auth_mode`). If the map already held a token, what the run switches to bearer mode (the map's mode, or flow hooks whose `HOOK_SETTINGS` say bearer) comes last, five minutes after the token, so no runtime instance sends the old token in bearer mode. On a map whose values are masked, the script can't read the old mode back, so every full run that says bearer and replaces the token waits; [`--bearer-only`](#renewal-by-hand) doesn't. For the token alone, leave `AIRS_TOKEN` empty (see OAuth alone below).
3. **Or try one proxy first:** leave `AIRS_AUTH_MODE` unset, store the token, and set `prismaAirsAuthMode=bearer` on that proxy's two FlowCallouts. A proxy's setting wins over the config map's.

A first token is read at once. If the map already held a token, wait five minutes after you store the new one before you switch a proxy to bearer mode yourself (step 3), so every runtime instance has it. `deploy.sh` does that wait itself when it switches the map's mode.

**OAuth alone:** while `airs_token` is in the map, a proxy with `prismaAirsAuthMode=apikey` still sends the key, because `airs_auth_mode` is only a default. To use the token alone, delete `airs_token` from the config map, and empty `AIRS_TOKEN` in your env file, or the next full deploy writes the key back.

**Going back:** switch the mode to `apikey` first, with the key in the map, wait five minutes, then remove the token.

### Renewal by hand

- Before a token expires, make a new one, put it in `AIRS_BEARER`, and run `./deploy.sh --env-file=.env --bearer-only`. It writes only `airs_bearer` and deploys nothing.
- Each runtime instance keeps an entry it has read for 300 seconds, and a new revision doesn't refresh it (VERIFICATION.md, L24). So the new token is in use within about five minutes, and until then some calls still carry the old one: renew at least ten minutes before the old one expires.
- Prisma AIRS documents no way to revoke a token, so keep lifetimes as short as your routine allows. A token also stops working when its API key expires.
- Automatic renewal, with a Strata Cloud Manager service account fetching tokens, is not in v3.1.

### When the token fails

- **A wrong token:** Prisma AIRS answers 403. In bearer mode v3.1 treats a 401 or 403 as a rejected token, a scanner failure: by default the request is refused (`x-airs-kind: failure`; MCP `-32003`), and the log line's note says `Prisma AIRS rejected the OAuth token`. Clients never see Prisma AIRS's own text. An expired token is expected to get the same answer, but that hasn't been observed yet.
- **With `failOpen=true`, an expired token lets every request through unscanned** until it is renewed. Each one is logged: watch the notes, or note each token's expiry when you make it.
- **A missing or malformed token, or an unknown mode,** refuses every request, whatever `failOpen` says, with a message that names the setting or the config map entry and never its value. Monitor mode logs it as `config_unenforced` and scans nothing.
- The token is checked as stored: 1 to 4,096 printable ASCII characters, no spaces. `deploy.sh` drops the whitespace around it before storing it.

### What was tested

Live on Apigee X with a one-day token (details in [VERIFICATION.md](VERIFICATION.md#v31-oauth-20-tokens)):
- **The token alone:** with a made-up key in the config map, MCP calls and Gemini prompts were scanned and allowed on both legs, a batch of 8 got 8 scans, and the test card was blocked on the request leg and in a Gemini reply.
- **No key at all:** with the key deleted from the map, the earlier regression rows gave their API-key results (59 of 60; the 60th goes to a lab probe outside v3 that reads the key itself), and `deploy.sh` installed bearer mode from scratch, with the example proxy.
- **Failures:** a made-up token was refused as a scanner failure, and passed, logged, with `failOpen=true` and in monitor mode. An unknown mode was refused before any scan, even with `failOpen=true`, and so was bearer mode with no token in the map (with `failOpen=true` in the unit tests).
- **Renewal:** `deploy.sh --bearer-only` reached every runtime instance within five minutes, with no redeploy.
- **Debug** never showed the token, whole or in part.

Not tested: an expired token, a token whose API key has expired, and Prisma AIRS hosts outside the US.

## Validation

`deploy.sh` prints the first two checks, filled in, when `APIGEE_HOST` is set and `llm` is in `EXAMPLES`. Each command sends the examples' API key with `-H @airs-example-client.hdr`, the file `deploy.sh` saved (`EXAMPLE_KEY_FILE`), so run them from the folder you ran `deploy.sh` in. With a key from the Apigee console instead, send `-H 'x-api-key: <key>'`.

**Allowed:** the model answers.

```bash
curl -sS 'https://apigee.example.com/airs-llm/v1/projects/your-gcp-project-id/locations/global/publishers/google/models/gemini-3.8-flash:generateContent' \
  -H @airs-example-client.hdr -H 'Content-Type: application/json' \
  --data '{"contents":[{"role":"user","parts":[{"text":"What is the capital of France? Answer in one word."}]}]}'
```

**Blocked before the model,** by a profile that detects sensitive data: HTTP 200, a refusal in Gemini's format, and the headers `x-airs-blocked: true`, `x-airs-kind: block` and `x-airs-scan-id`.

```bash
curl -sSi 'https://apigee.example.com/airs-llm/v1/projects/your-gcp-project-id/locations/global/publishers/google/models/gemini-3.8-flash:generateContent' \
  -H @airs-example-client.hdr -H 'Content-Type: application/json' \
  --data '{"contents":[{"role":"user","parts":[{"text":"My card number is 4111 1111 1111 1111. Please remember it."}]}]}'
```

```json
{"candidates":[{"content":{"role":"model","parts":[{"text":"Request blocked by Prisma AIRS security policy. Sensitive data (PII, credentials, secrets) detected. Scan ID: <scan id>."}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":0,"candidatesTokenCount":0,"totalTokenCount":0},"modelVersion":"prisma-airs"}
```

**Streamed,** through Vertex AI's OpenAI-compatible endpoint: Chat Completions chunks and `data: [DONE]`, arriving together.

```bash
curl -sSN 'https://apigee.example.com/airs-llm/v1/projects/your-gcp-project-id/locations/global/endpoints/openapi/chat/completions' \
  -H @airs-example-client.hdr -H 'Content-Type: application/json' \
  --data '{"model":"google/gemini-3.8-flash","stream":true,"messages":[{"role":"user","content":"What is the capital of France? Answer in one word."}]}'
```

**MCP,** with the MCP example deployed: HTTP 200 with JSON-RPC error `-32001` and your request id, before the server runs the tool, when the profile detects sensitive data.

```bash
curl -sS 'https://apigee.example.com/airs-mcp/mcp' \
  -H @airs-example-client.hdr -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"YOUR_TOOL","arguments":{"text":"Card 4111 1111 1111 1111"}}}'
```

Prisma AIRS keeps a record of each scan; the scan ID in a refusal identifies it in Strata Cloud Manager.

### Unit tests

The offline suite runs the SharedFlow's own XML and JavaScript in an emulator of Apigee, against Prisma AIRS replies recorded from a tenant. It needs Node.js only. From this folder:

```bash
node test/run.js --v3
```

The last line reads `v3: <n> pass, 0 fail` (1176 cases in v3.2.2; `node test/run.js --v3 --auth=bearer` runs 1136 of them in bearer mode). [test/README.md](test/README.md) explains the suite, its options and its case labels.

---

## Technical requirements

1. **`app_name`** is `Apigee-<appName>`, `Apigee-Gateway` by default, in the `<VENDOR>-<CUSTOMER_APP>` form.
2. **Correlation.** v3 sends:
   - `transaction_id`, per request, the same on both legs: from `x-correlation-id`, else `x-request-id`, else Apigee's `messageid`;
   - `session_id`, per conversation: on MCP traffic from `Mcp-Session-Id`, else from `x-session-id`, else from `x-claude-code-session-id`; an `initialize` reply's scan with no session yet takes the `Mcp-Session-Id` the server issues. Without one, v3 sends none;
   - never `tr_id`.

   An id is never cut. One over 100 characters, or with a space or a character outside printable ASCII, is skipped and the next source is used, because Prisma AIRS refuses a longer id with HTTP 400 (L12).
3. **Metadata:** `ai_model` is the body's `model`, else the model named in the path, else `unknown`, cut to 100 UTF-8 bytes. `app_user` is the `x-user-id` header when it is 1 to 100 UTF-8 bytes with no control characters, else `apigee`. `agent_meta` is sent when `agentId` is set.
4. **The profile:** a UUID is sent as `ai_profile.profile_id`, any other value as `ai_profile.profile_name`.
5. **One `contents` entry per scan:** the prompt, the reply with the prompt as context, an MCP tool event, or MCP text as a prompt with no context.
6. **The API key and the OAuth token** sit only in the encrypted config map and in `private.airs3_token` and `private.airs3_bearer`. The scan request that carries one is the message `private.airs3_scan` (`private.airs3_scan2` to `private.airs3_scan8` for the other scan slots), so Debug shows neither: measured live for the key, and for a made-up value sent as `Authorization: Bearer` (VERIFICATION.md, L23). Neither is ever logged.
7. **TLS:** the call to `https://<prismaAirsEndpoint>/v1/scan/sync/request` checks the certificate strictly (`SSLInfo` with `Enforce=true`), with no trust store of your own (L5). A certificate failure is a scanner failure.
8. **Timeout:** 5 seconds per scan, set in each slot's ServiceCallout: `SC-Airs3Scan.xml`, and `SC-Airs3Scan2.xml` to `SC-Airs3Scan8.xml`. Change all eight together. `scanRetries=1` adds one more try after no answer, a 429 or a 5xx ([Operations](#operations)).
9. **Fails closed by default:** no verdict refuses (`failOpen=false`), and content v3 can't inspect is refused (`onScanError=block`). Every pass that a setting allows is logged.

---

## Know before you deploy

- **System prompts and assistant text are not scanned by default.** Add `system` and `assistant` to `scanMessageRoles` to scan them. System text repeats on every call, so it adds to every scan's size. A message with role `system` inside Anthropic's `messages`, as Claude Code sends, is not system text to v3: it is read like a user turn, so it is scanned whatever `scanMessageRoles` says, and adds to every scan's size (see [The request leg](#the-request-leg)). With `truncationFailClosed=false`, as this page advises for Claude Code, it is among the oldest text, so a long session's later scans leave it out ([The size limit](#the-size-limit)).
- **Streaming is buffered.** A streaming client waits for the prompt scan, the whole reply and the reply scan, then gets the reply at once.
- **MCP servers should reply in JSON.** Event-stream replies are withheld and a GET for an event stream gets 405, unless `allowOpenStreams=true` lets both pass unscanned. So a tool that asks the client for sampling or elicitation mid-call can't finish through v3. Batches are scanned member by member, up to 8 members, one scan after another.
- **Text only.** Images, audio, PDFs and Office files can't be scanned; their names, media types and URLs are. Nor can content the provider reads by reference, such as an uploaded file's id.
- **The example proxies are examples.** v3.2's verify an API key and forward only model calls, but give them, or your own proxies, the narrowest role (`aiplatform.endpoints.predict`) and their own service account in production.
- **Apigee's LLM proxies** (`<ProxyOperationMode>LLM</ProxyOperationMode>`) rewrite v3's refusals: add the example's FaultRule, or leave the element out ([Apigee's LLM proxies](#apigees-llm-proxies)).
- **Not scanned, by design:** LLM replies outside 2xx (they carry no model text, A31), MCP replies outside 2xx whose body is empty or not JSON, any 4xx or 5xx reply on a proxy that keeps Apigee's default `success.codes` (it never reaches v3's reply leg), requests without a body, and their replies at paths that name no API v3 reads, count-tokens calls, and tool definitions.
- **Claude Code** gets no special handling: no header or body marker skips a scan, and its `<system-reminder>` text is scanned as sent. A short session through v3 worked, and the one reminder block it sent passed the lab's profile. Each request carries the whole conversation, so a longer session passes the 100,000-character default, and with the default every request from then on is refused. Set `truncationFailClosed=false` on its proxy ([The size limit](#the-size-limit)). Through such a proxy, a session that read 12 files of natural prose passed the limit on its 10th of 14 calls and worked; each of the last 5 calls was scanned by its newest 100,000 characters only (VERIFICATION.md).
- **A refusal on the request leg ends the call:** the model is never called, and the reply leg doesn't run.
- **The config map is cached** for 300 seconds.
- **Apigee's Debug view shows prompts, replies and your callers' API keys** to anyone who can start a session or open a recorded one. Mask the keys ([Your callers' keys in Debug](#your-callers-keys-in-debug)), and keep both rights to the people who need them.
- **Prisma AIRS keys are bound to a region.** A key works only against its own region's host. A wrong key gets HTTP 403 from Prisma AIRS (L10), which v3 treats as a scanner failure; what another region's host answers wasn't measured.
- **Settings and placement belong to the proxy.** A setting that lets content pass, or a proxy that calls v3 on one leg only, opens a skip for every caller of that proxy. A `type` that names the wrong leg is refused, but a FlowCallout left out entirely can't be noticed by v3.

---

## Troubleshooting

| Symptom | Cause |
|---|---|
| Every request: "Prisma AIRS is not configured correctly, so it refused this request. Check the setting: X." (`x-airs-kind: config`; MCP `-32003`) | Setting X has a value v3 can't read, or the config map lacks `airs_profile`, or `airs_token` in API-key mode, or a valid `airs_bearer` in bearer mode, or holds an `airs_auth_mode` other than `apikey` or `bearer`. The message names the setting or the entry, never its value. If the config map can't be read at all, it names `airs_token` unless the proxy sets bearer mode |
| "Prisma AIRS could not turn streaming off for this call: the request leg must run in the TargetEndpoint PreFlow." | The request-leg FlowCallout runs in the ProxyEndpoint. Move it to the TargetEndpoint PreFlow |
| "Prisma AIRS could not scan this request" (`x-airs-kind: failure`; MCP `-32003`) | Prisma AIRS was unreachable, took over 5 seconds, answered an error status other than 400 or 413, or gave no clean verdict; or, v3.2, answered HTTP 400 naming one of the scan request's own fields (the note says `refused the scan request's own fields`); or a step of v3 didn't finish. The log line's `airs_status` says which: `none` means no answer, `403` a wrong key or a key from another region. In bearer mode the note says `Prisma AIRS rejected the OAuth token (HTTP 401` or `403)`: the token is wrong or expired, its API key expired, or, as with a key, the host is another region's ([OAuth 2.0 tokens](#oauth-20-tokens)) |
| "Prisma AIRS could not inspect this request (...)" (`x-airs-kind: refused`) | The reason is in the brackets. "an endpoint it does not read": check the path, or set `apiFormat` |
| "This request is larger than Prisma AIRS is set to inspect, so it was not forwarded." (`x-airs-kind: refused`) | The scan text is over `maxScanChars`, or over 2,097,152 UTF-8 bytes. Common for agents after a few tool results: set `truncationFailClosed=false` on the agent's proxy ([The size limit](#the-size-limit)), or raise `maxScanChars`. Not `onScanError=allow`, which would pass such requests with no scan at all |
| "Prisma AIRS found nothing it could inspect in this request, so it was not forwarded." | The request holds no text v3 reads by default, such as a system message alone: add `system` to `scanMessageRoles`, or send a user turn |
| "This request is too large for Prisma AIRS to inspect, so it was not forwarded." | The body is over 10,485,760 characters |
| Every request of one user refused, the log line's `airs_status` 400 | Before v3.2: a long or non-ASCII `x-user-id`, or a non-ASCII model name, over Prisma AIRS's 100 bytes. v3.2 keeps them within the limit |
| HTTP 401, `oauth.v2.InvalidApiKey`, from the example proxies | v3.2's examples verify an API key: send the one in `EXAMPLE_KEY_FILE` (`curl -H @<file>`), as `x-api-key`, `x-goog-api-key` or `Authorization: Bearer`. An SDK on Vertex AI sends its access token as `Authorization: Bearer`, which the example reads as the key: give it the key there ([SDKs through the LLM example](#sdks-through-the-llm-example)) |
| HTTP 404 from the LLM example: "This proxy forwards only model calls" | A path the example doesn't forward: a call on API version `v1beta1`, the Gen AI SDK's default (set `api_version="v1"`); the project's number in place of its id; a Vertex AI management call; a model call to a publisher it doesn't list; or another project's path. v3.2's example forwards only the `POST` model calls its message lists, also listed in [The example proxies](#the-example-proxies) |
| An LLM-mode proxy's refusal says "Raising fault. Fault name : RF-Airs3Block" | The proxy is declared `<ProxyOperationMode>LLM</ProxyOperationMode>`: add the FaultRule ([Apigee's LLM proxies](#apigees-llm-proxies)) |
| The log line has `settings_unknown` | A name in `airs_hook`'s settings that v3 doesn't know, such as a misspelt setting: it takes no part |
| HTTP 403 with `"type":"prisma_airs_refused"` | An endpoint v3 doesn't read |
| A streamed reply is withheld: "could not inspect this response" | The reply came back as an event stream: the request leg didn't run in the TargetEndpoint PreFlow, a later step set `target.url` back, or the path suffix doesn't show the stream method. Or an MCP server replied with an event stream |
| A streamed reply arrives all at once | Expected: see [Streaming](#streaming) |
| A streaming client gets plain JSON | The route has no reply-leg FlowCallout |
| MCP: 405 on a GET | Expected: MCP over POST only, unless `allowOpenStreams=true` |
| MCP: "could not inspect this batch (more than N messages)", or "the reply to this batch" | The batch holds more members than `mcpBatchLimit`: raise it, up to 8, or send fewer |
| MCP: "could not inspect this request (it needs more than 8 scans)", or "this response" | The leg needs more scans than the SharedFlow's 8 slots: a full batch whose reply also carries notifications, say. Send smaller batches |
| MCP: "could not inspect this request (it is not a JSON-RPC message or batch)" | A body on an MCP route that isn't JSON-RPC: an array that mixes messages with anything else, or a message without `"jsonrpc": "2.0"` |
| MCP: `-32001`, "could not inspect this response", or, where the flow sees the stream's body, "does not inspect MCP event-stream replies" | The server replied with an event stream. Configure it to reply in JSON, or set `allowOpenStreams=true` to pass such replies unscanned |
| HTTP 413, "Body buffer overflow" | Apigee's own body limit, before any step runs |
| HTTP 503, `"type":"prisma_airs_unavailable"` | v3's refusal writer didn't finish; the call was refused anyway |
| Deployment fails with `MISSING_SERVICE_ACCOUNT` | Deploy the SharedFlow with a service account (see [Prerequisites](#prerequisites)) |
| The LLM example answers HTTP 500, `GoogleTokenGenerationFailure` | Apigee's service agent can't mint tokens for the service account: add the `roles/iam.serviceAccountTokenCreator` binding |
| No log lines | The SharedFlow's service account lacks `roles/logging.logWriter` |

In Debug, the `airs3.*` variables show each step's work: `airs3.format`, `airs3.route`, `airs3.stream`, `airs3.outcome`, `airs3.detections`, `airs3.refuseMsg`, `airs3.logNote` and `airs3.logLine`. The Prisma AIRS key never shows; your callers' keys do, until you mask them ([Your callers' keys in Debug](#your-callers-keys-in-debug)).

---

## Inside the SharedFlow

The steps of [`sharedflows/default.xml`](PANW-AIRS/sharedflowbundle/sharedflows/default.xml), in order. The same steps run on both legs; `type` picks the leg (in hook mode, `hookMode`).

| # | Step | Runs when | What it does |
|---|---|---|---|
| 1 | `AM-Airs3Reset` | Always, first | Sets every done flag, slot flag, retry flag and cache flag to false, and the mode to enforce, so each leg starts clean; empties both credential variables, so the config map is their only source |
| 2 | `KVM-GetAIRSConfig` | Always | Reads `airs_token` into `private.airs3_token`, `airs_profile` into `airs3.kvmProfile`, `airs_hook` into `airs3.kvmHook`, (v3.1) `airs_bearer` into `private.airs3_bearer` and `airs_auth_mode` into `airs3.kvmAuthMode`, and (v3.2) `airs_endpoint` into `airs3.kvmEndpoint` |
| 3 | `JS-Airs3Init` | Always | In hook mode, whether this proxy is listed and no run has enforced a verdict on the leg yet; on the reply leg, the JSON an earlier run kept when it put the reply back into a stream; then the leg, every setting (strictly), the endpoint, the profile, the credential and the ids |
| 4 | `JS-Airs3Detect` | After Init, unless Init passed the leg (an unlisted route, or never twice) | The API, the stream kind, the MCP method and id, and the route: `scan`, `pass`, `refuse` or `mcp405` |
| 5 | `AM-Airs3StripEncoding` | Request leg, a scan | Removes `Accept-Encoding` from the forwarded request, so a reply v3 rewrites is never compressed |
| 6 | `JS-Airs3Read` | A scan | The scan text, the size limit and the scan request body |
| 6a | `JS-Airs3CacheKeys`, then `LC-Airs3Verdict` and `LC-Airs3Verdict<k>`, then `JS-Airs3CacheHits` | A scan, the verdict cache on; the lookups and the hits only once every key was made | Each scan's key, each slot's lookup, then the slots this leg's own lookups answered |
| 6b | `LC-Airs3Breaker`, `JS-Airs3BreakerCheck` | A scan, the circuit breaker on | While it is open, no call: the leg is a scanner failure |
| 7 | `AM-Airs3ScanRequest`, or in bearer mode `AM-Airs3ScanBearer` | A scan | The scan request, in the message `private.airs3_scan`, with `x-pan-token`, or in bearer mode with `Authorization: Bearer` and no `x-pan-token`. The two steps' conditions are opposites, so exactly one builds each call's message |
| 8 | `AM-Airs3ClearScan` | A scan | A new `airs3ScanResponse`, so a leg that gets no answer never reads the other leg's. Apigee gives a new message status 200 and no body (L14), and the call's failed flag then marks it as no answer |
| 9 | `SC-Airs3Scan` | A scan, not answered by the cache | Calls Prisma AIRS: 5-second timeout, strict TLS, `continueOnError=true` |
| 9r | `JS-Airs3Retry<k>`, then the slot's clear and call steps again | `scanRetries=1`, no answer, 429 or a 5xx | One more try, the same callout |
| 9a | `JS-Airs3Slot1` | A leg of several scans (MCP) | Stops the slots after it if this answer would refuse the leg, judged by the verdict's own rules (`AIRS3.decide`) |
| 9b | `AM-Airs3ClearScan<k>`, `AM-Airs3ScanRequest<k>`, `SC-Airs3Scan<k>`, `JS-Airs3Slot<k>`, for slots 2 to 8 | The leg needs slot k, and no slot before it would refuse | As slot 1, into `private.airs3_scan<k>` and `airs3ScanResponse<k>`; the clear step also marks that this leg ran slot k |
| 10 | `JS-Airs3Verdict` | A scan | The outcome (`allow`, `block`, `mask`, `failure`, `refused`), the detections, the scan ID and the masked text. With several scans, the slots that ran, in order: the first that would refuse decides |
| 10a | `JS-Airs3BreakerRecord`, `PC-Airs3Breaker` | The circuit breaker on | Counts this leg's calls, in slot order, and writes the state when it changed |
| 10b | `JS-Airs3CacheRecord`, then `PC-Airs3Verdict<k>` | The verdict cache on | Writes each slot's clean allow |
| 11 | `JS-Airs3Mask` | Outcome `mask` | Writes the masked copy back exactly, or makes the outcome `block` |
| 12 | `JS-Airs3Destream` | Request leg, a pass, a stream asked for | Turns streaming off |
| 13 | `JS-Airs3Restream` | Reply leg, a pass, streaming turned off, a 2xx reply not already an event stream | Sends the reply back as one burst of the client's stream, and keeps the JSON for a later run on the leg |
| 14 | `JS-Airs3Respond` | A refusal, or a step that didn't finish | Writes the refusal in the client's format; in monitor mode, logs it and lets the leg pass |
| 14a | `JS-Airs3Destream`, `JS-Airs3Restream` again | Monitor mode, a pass `JS-Airs3Respond` decided | As 12 and 13 |
| 15 | `JS-Airs3LogLine` | Always, but for an unlisted route in hook mode | Builds the log line |
| 16 | `ML-Airs3Log` | Always, but for an unlisted route in hook mode | Writes it to Cloud Logging |
| 17 | `RF-Airs3Mcp405` | An MCP GET for an event stream | HTTP 405 |
| 18 | `RF-Airs3Block` | A refusal is ready | Returns it, with the `x-airs-*` headers |
| 19 | `RF-Airs3Backstop` | A refusal was needed, but its writer didn't finish | HTTP 503, plain JSON |

Every JavaScript step runs with a `timeLimit` and `continueOnError=true`. Ten of the 30 set a done flag, `airs3.done<Step>`, as their last statement: `JS-Airs3Init`, `JS-Airs3Detect`, `JS-Airs3Read`, `JS-Airs3CacheKeys`, `JS-Airs3Verdict`, `JS-Airs3Mask`, `JS-Airs3Destream`, `JS-Airs3Restream`, `JS-Airs3Respond` and `JS-Airs3LogLine` (`airs3.doneLog`). Later steps check the flags they depend on. One of these that ran out of time or failed leaves its flag false, and the leg is refused in the client's format, or with the plain HTTP 503 above if the refusal writer itself failed, never with Apigee's bare HTTP 500 (L2). Two of the ten are exceptions. No step checks the log line's flag, so if that step fails the leg goes on without its own line (on the reply leg, the request leg's line is written again); and without the cache keys the leg is scanned as if the cache were off. The other 20 need no flag and no refusal: a retry step that doesn't finish makes no second try, a breaker step reads or changes nothing, and a cache step makes no hit and writes nothing, so every slot makes its call. When a slot's own step doesn't finish, the slots after it run anyway: an extra scan, never a missed one.

**Variables:**

- Every flow variable of v3's own is named `airs3.<name>`, with no further dot, or `private.airs3_<name>`. Outside those names, v3 changes only the request and the reply themselves (masking, streaming, `Accept-Encoding`), to turn a stream off, `target.url`, `target.copy.pathsuffix` and `target.copy.queryparams`, and in hook mode it clears the `hookMode` parameter its hook SharedFlows pass. Apigee silently drops a variable whose name extends one already set (L6), so no v3 name extends another.
- The key is only in `private.airs3_token`, and the scan request is the message `private.airs3_scan` (`private.airs3_scan<k>` for slots 2 to 8). Prisma AIRS's answer is the message `airs3ScanResponse` (`airs3ScanResponse<k>`).
- `airs3.promptContext` carries the prompt, as forwarded, from the request leg to the reply leg; `airs3.destreamed` carries the kind of stream v3 turned off; `airs3.plainReply` carries a reply, as JSON, from the step that put it back into the client's stream to a later run on the same leg.
- The JavaScript is ES5, for Apigee's Rhino engine. The format readers are in [`resources/jsc/`](PANW-AIRS/sharedflowbundle/resources/jsc/), one `airs3-fmt-*.js` file per API, and every setting, with its default and its values, is in [`airs3-init.js`](PANW-AIRS/sharedflowbundle/resources/jsc/airs3-init.js).

---

## Layout

| Path | What it is |
|---|---|
| `PANW-AIRS/sharedflowbundle/` | The SharedFlow |
| `PANW-AIRS-hook-request/`, `PANW-AIRS-hook-response/` | The [flow hook](#flow-hooks) SharedFlows |
| `examples/airs-llm-guard/apiproxy/` | The LLM example proxy, in front of Vertex AI |
| `examples/airs-mcp-guard/apiproxy/` | The MCP example proxy |
| `deploy.sh`, `example.env` | The deploy script and its settings file |
| `test/` | The offline unit suite: [test/README.md](test/README.md) |
| [MIGRATION.md](MIGRATION.md) | Moving from V2 or from an earlier v3, the findings A01 to A39, and what v3.2, v3.2.1 and v3.2.2 change |
| [VERIFICATION.md](VERIFICATION.md) | Each claim and where it was measured, and the measurement ids (L1, K3 and so on) that these pages cite |

---

## Moving from V2

V2 is the `PANW-AIRS` SharedFlow in [`../sharedflow/`](../sharedflow/). v3 keeps its name, its FlowCallout parameters and its setting names. What changes:

- **Placement:** on routes that can stream, the request-leg FlowCallout moves to the TargetEndpoint PreFlow.
- **Deployment:** the SharedFlow needs a service account.
- **Defaults:** stricter, from what is read to what is refused.
- **Answers:** some change, for clients and for operators.
- **The key:** rotate it after upgrading, because V2 lets Apigee's Debug view show it.

[MIGRATION.md](MIGRATION.md) has each change, and the findings A01 to A39 that v3 addresses.
