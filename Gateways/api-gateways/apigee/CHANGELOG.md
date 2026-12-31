# Changelog: Prisma AIRS for Apigee X

Each version of this integration, newest first.

- **Only the newest version gets changes, including security fixes.** When a new version is released, the one before it gets no more changes. A new major version goes in a folder of its own beside the old one, as v3 did beside V2; a new minor version replaces the folder's contents, and the one before stays in this repository's history.
- **A new version can change behaviour,** and nothing changes in your deployment until you deploy it yourself. Before you upgrade, read the version's **Changes you'll notice** and **Security** below, and [MIGRATION.md](sharedflow-v3/MIGRATION.md), which lists every change.
- **To hear about a new version,** subscribe to this file's feed, which is meant to change only when a version is released: https://github.com/PaloAltoNetworks/prisma-airs-integrations/commits/main/Gateways/api-gateways/apigee/CHANGELOG.md.atom

## 3.2.2 (2026-12-31)

A fix release of the SharedFlow in [`sharedflow-v3/`](sharedflow-v3/). We recommend updating, which means deploying the SharedFlow again and nothing else: no setting changes ([MIGRATION.md, v3.2.1 to v3.2.2](sharedflow-v3/MIGRATION.md#v321-to-v322)).

**Fixed**
- When Prisma AIRS blocks and also reports that a detection failed or timed out, the content stays blocked. Before, a block for sensitive data alone still became a mask (with `applyDlpMasking=true`), and a block that named only the prompt still let the reply through.
- An allow with an entry in `errors` is a failed scan, like one with `error` or `timeout`.
- With `failOpen=true`, a failed scan doesn't let content through in which Prisma AIRS had already found something to mask.
- A block that names only the prompt no longer lets a reply through in which Prisma AIRS found something to mask.
- A masked copy that names 1,000 places or more isn't applied: the content is blocked.

**Changes you'll notice**
- In these cases content that went on before is refused. The log's `note` says why.

## 3.2.1 (2026-12-17)

A fix release of the SharedFlow in [`sharedflow-v3/`](sharedflow-v3/). We recommend updating, which means deploying the SharedFlow again and nothing else: no setting changes ([MIGRATION.md, v3.2 to v3.2.1](sharedflow-v3/MIGRATION.md#v32-to-v321)).

**Fixed**
- JSON's escapes are read before a scan, so a word or a number never runs into the letter of the escape before it, and `\uXXXX` and `\/` go as the characters they stand for: the scan gets a text as the model reads it ([README](sharedflow-v3/README.md#escapes)).
- Chat Completions: `reasoning_details` and `thinking_blocks`, which OpenRouter and LiteLLM add to a message, and a reasoning that isn't a string are scanned, in a reply and, with `scanMessageRoles` set to `assistant`, in a request. A client that asked for a stream gets the two lists too.
- Gemini's `streamGenerateContent` without `alt=sse`, and any other stream put back together: a thought, the answer, a refusal, a tool call and a citation are each scanned as a text of their own, so none runs into the next.
- A data URI with a long run of base64 padding, and a header, path or `stream` value with a long run of spaces or slashes, are read in time that grows in step with their length.

**Changes you'll notice**
- A text with many escapes makes a longer scan. `maxScanChars` and the log's `chars` still count the text as it was sent.
- Reasoning that is now scanned counts toward `maxScanChars`, so a reply with very long reasoning can be refused as too large.
- A mask that shows only once a text's escapes are read has no place in the text as it was sent, so that content is blocked.
- A `tools/list` answer that shows JSON inside a tool's description takes a second scan, as text.

## 3.2.0 (2026-12-11)

Fixes from a review of 3.1, in [`sharedflow-v3/`](sharedflow-v3/). Every change, by finding: [MIGRATION.md, v3.1 to v3.2](sharedflow-v3/MIGRATION.md#v31-to-v32).

**Changes you'll notice**
- The example proxies require an API key. `deploy.sh` creates an API product, a developer and an app, and saves the app's key to `airs-example-client.hdr`. The LLM example forwards only model calls in its own project: anything else gets HTTP 404.
- Flow hooks deployed with this version's `deploy.sh` refuse a listed route when the config map entry `airs_hook` can't be read, and unlisted proxies no longer run any part of v3. Run `deploy.sh` again with your `HOOK_ROUTES`.
- A non-ASCII `x-user-id` or model name no longer gets a request refused for being over 100 bytes, Prisma AIRS's limit. If it is still over the limit, the user id is left out and the model name is cut.
- A body that repeats a key, with one copy written using a `\u` escape, is now treated like any other repeated key: refused, unless `onScanError` is `allow`.
- `deploy.sh` refuses the placeholder profile `your-airs-profile`.
- `deploy.sh` creates the config map with Apigee's setting **Mask values** on, so the Apigee console and API show asterisks for all its entries, the profile included. A map that exists keeps its setting, and a full run of `deploy.sh` tells you when its values show. On a masked map the script can't read the authentication mode back, so a run in bearer mode that replaces the token always waits five minutes.

**Added**
- `deploy.sh` takes `APIGEE_API_HOST`, for Apigee organizations with data residency.

**Security**
- The example proxies verify an API key and check the backend's certificate. Before, anyone who could reach the LLM example could call Vertex AI with the deployment's service account, on any path. **If you deployed the LLM example from 3.0 or 3.1, which their `deploy.sh` does by default, redeploy it with this version's `deploy.sh`, or undeploy `airs-llm-guard`.** Upgrading with `EXAMPLES=none` leaves it open.
- `deploy.sh` hands gcloud's access token to curl in a file only you can read, not on the command line.
- **If the `deploy.sh` of V2, 3.0 or 3.1 made your config map, turn on Mask values for it:** until you do, the Apigee console and API show the Prisma AIRS key to anyone who may read the map's entries ([README](sharedflow-v3/README.md#the-config-map)).
- Apigee's Debug view shows your callers' API keys, which the example proxies now check, until you mask them. The examples keep their own copy out of it, and the README has the mask for the rest ([README](sharedflow-v3/README.md#your-callers-keys-in-debug)).
- A Prisma AIRS HTTP 400 that names a field of the scan request itself is never passed, whatever `onScanError` and `failOpen` say.

**Fixed**
- Headers are read back as UTF-8, and agent ids are held to 100 UTF-8 bytes too.
- Each scanned field stays within 2,097,152 UTF-8 bytes.
- On Apigee's LLM proxies, a refusal shows v3's message, with the LLM example's FaultRule. Copy it into LLM proxies of your own.
- The FedRAMP Moderate host and every host pan.dev lists are accepted, and the config map entry `airs_endpoint` sets the default.
- Responses API: programmatic tool calling results are scanned; generated images and inline Office files are left out as binary.
- Anthropic's MCP connector tool list (`mcp_tool_listing`) is scanned.
- Every spelling of a stream switch turns streaming off.
- A misspelt name in `airs_hook`'s settings is logged as `settings_unknown`, not ignored without a word.

## 3.1.0 (2026-11-16)

**Added**
- OAuth 2.0 tokens toward Prisma AIRS, instead of the API key, renewed by hand ([MIGRATION.md, v3 to v3.1](sharedflow-v3/MIGRATION.md#v3-to-v31)).

**Changes you'll notice**
- In API-key mode, the default, one: each log line gains `auth`.

## 3.0.0 (2026-11-16, released together with 3.1.0)

**Added**
- The `PANW-AIRS` SharedFlow v3, in [`sharedflow-v3/`](sharedflow-v3/): LLM APIs and MCP, on the request and the reply; monitor mode, retries, a circuit breaker, a verdict cache and flow hooks; `deploy.sh`, two example proxies and an offline unit suite.

**Fixed**
- The defects of V2 and V1, A01 to A39 ([MIGRATION.md](sharedflow-v3/MIGRATION.md#the-findings-a01-to-a39)): fixed in v3, corrected in V2's pages where they claimed what its code doesn't do, or retired with V1 and V2's experimental stream proxy.

**Security**
- The Prisma AIRS key no longer shows in Apigee's Debug view (A25). Rotate the key after you move from V2.

**Removed**
- From `Gateways/api-gateways/apigee/`: V1, the single-bundle proxy, and V2's experimental stream proxy. They stay in `Google/apigee/` and in this repository's history.

## V2 and V1

V2, the SharedFlow in [`sharedflow/`](sharedflow/) (also in this repository's `Google/apigee/sharedflow/`), and V1, the single-bundle proxy in `Google/apigee/`, came before this changelog. The Cloud Run pipelines in `Google/cloudrun/` deploy the SharedFlow as it was before V2 (`flow/`) and a copy of V1 (`proxy/`). All of this code is frozen since 3.0.0: it gets no more changes, not even security fixes. Its pages get only notices like the two below.

**Security:**
- V2 and V1 show the Prisma AIRS key in Apigee's Debug view (A25). [What to do](README.md#v2-and-v1-the-prisma-airs-key-in-apigee-debug-a25).
- Their proxies don't check who is calling, and moving to v3 leaves them deployed. [What to do](README.md#v2-and-v1-their-proxies-dont-check-who-is-calling).
