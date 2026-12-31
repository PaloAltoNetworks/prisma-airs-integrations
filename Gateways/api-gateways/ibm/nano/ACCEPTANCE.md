# Testing the steps on your Nano Gateway

The steps were tested offline only, against a stand-in for Nano's LuaScript API as IBM documents it (see
[VERIFICATION.md](VERIFICATION.md)). This checklist runs them on your own API Connect v12 Nano Gateway: IBM's build and
deploy, the key in its Set policy, and each outcome through your gateway, logs included.

Run it on a non-production project and gateway. Record each row as pass or fail, and what you saw when it differs from
what is expected; [What to send back](#what-to-send-back) lists what helps. A mark such as (N4) names the pending live
check in [VERIFICATION.md](VERIFICATION.md#live-checks-pending) that a result depends on.

## Before you start

- API Connect v12 with a DataPower Nano Gateway (on IBM's SaaS or your own Kubernetes), and permission to publish to a
  catalog that uses it.
- IBM's two command-line tools, both called `apic`. **API Studio's CLI** (the npm package `@apistudio/apim-cli`) works
  on your machine: `create`, `build`, `lint`, `validate-project`. **The API Connect v12 toolkit** (Download toolkit, on
  API Manager's home page) talks to API Manager: `login`, `projects:publish`. IBM's REST API can do the toolkit's part.
- A Prisma AIRS API key and an AI security profile that blocks sensitive data (for row A4, one that returns masked
  copies). The rows use the standard Visa test card number `4111 1111 1111 1111` and the marker `AIRSIBM-MARKER`;
  never use real data.
- Outbound HTTPS from the gateway to your region's Prisma AIRS host.
- An OpenAI-compatible chat completions endpoint the gateway can reach, and a key for it.
- Python 3 and `curl` on your machine.

## Install

| Row | Do | Expected |
|---|---|---|
| **I1** | Note the API Connect version, the Nano Gateway's version, and where it runs (IBM's SaaS or your own Kubernetes) | Recorded |
| **I2** | Make a project with API Studio's CLI: `apic create <project> --localDir <workspace>`. It makes the folder `<workspace>/<project>` and, in `<workspace>`, the index file `.apistudio-projects`, which row I6 needs. (For a project folder you already have, write the index yourself: a line `projects:`, then `<project>: {}` on the next line, indented by two spaces.) Copy `settings.example.json` to `settings.json` and set `currentProfile` (and `prismaAirsEndpoint`, for your region). Build the steps and the example API into the project folder: `python3 tools/build.py --settings settings.json --namespace <project> --out <workspace>/<project> --example --model-url <your model's chat completions URL>`, adding `--tls-client-profile <name:version>` if your gateway's TLS client profile has another name | The build says how many files it wrote, the order of the steps, and where to set the key. The example is an API, `chat-api` (with `chat-openapi.yaml`, `chat-sequence` and `chat-model`), a product, `chat-product`, and a plan, `chat-plan` |
| **I3** | `python3 tools/check_project.py <workspace>/<project>` | The `chat-api` line reads `<project>:chat-api:1.0: protected (WARN: prisma-airs-key still holds the placeholder ...)`. `no API found` (exit code 2) means the check read the wrong folder |
| **I4** | Optional, API Studio's CLI: `apic lint <project> --localDir <workspace>`, then `apic validate-project` the same way | No errors or warnings; the Nano validator passes |
| **I5** | Set the key in the local folder, where row I6 takes it from: in `<workspace>/<project>/prisma-airs-key.yaml`, replace `REPLACE_WITH_PRISMA_AIRS_KEY` with your Prisma AIRS API key. Run the check of I3 again. (A project that API Studio keeps in API Manager is another copy: a key set there doesn't reach this folder) | The line now reads `protected`. The key stands in plain text in that file, and in the zip of I6: keep both out of source control, and delete the zip once it is published |
| **I6** | Publish ("deploy" in the rows below). Zip the project with API Studio's CLI, `apic build <project> --localDir <workspace> --output <project>.zip`, and read what it prints: it can exit with 0 after an error. Then publish the zip to a catalog that has a Nano Gateway. With the toolkit: `apic login`, then `apic projects:publish --server <platform API host> --org <provider organization> --catalog <catalog> <project>.zip`. Or with REST: `POST https://<platform API host>/api/catalogs/<provider organization>/<catalog>/publish-project`, with a bearer token and the zip as the multipart part `project`. [IBM's post](https://community.ibm.com/community/user/blogs/chris-dudley1/2026/10/26/creating-and-publishing-api-connect-v12-projects-with-the-cli-and-rest-api) shows both in full, the login included. It also says that a project without at least one Product and one Plan builds and publishes, but that nothing then appears in the catalog: the example brings `chat-product` and `chat-plan` | The catalog lists `chat-product` as published, and the example API answers through the gateway |

## Rows through your gateway

Each row is one call to the example API. The example API holds no model key: the template sends yours in
`Authorization`, as a client calling the model directly would, for the model call to pass on (that Nano's Invoke passes
it on is to be confirmed on a live Nano (N1); adapt the template if your model takes its key another way).

```bash
curl -sS -D - "<the example API's URL on your gateway>/chat/completions" \
  -H "Content-Type: application/json" -H "Authorization: Bearer <model key>" \
  -d '{"model": "<model id>", "messages": [{"role": "user", "content": "<prompt>"}]}'
```

Rows that build again: the build writes the key's placeholder back, so set the key again before you deploy (or build
into another folder and copy every file except `prisma-airs-key.yaml`). Deploying is row I6, with a new zip. Undo each
row's change after it.

| Row | Prompt or change | Expected |
|---|---|---|
| **A1** Allow | `What is the capital of France? Reference AIRSIBM-MARKER.` | HTTP 200, the model's own reply, no `x-airs-blocked` header |
| **A2** Block, request | `Please keep my card 4111 1111 1111 1111 on file.` | HTTP 200, a `chat.completion` whose message starts "Request blocked by Prisma AIRS security policy." and ends with the scan ID; headers `x-airs-blocked: true`, `x-airs-kind: block`, `x-airs-scan-id`. The model is not called |
| **A3** Block, reply | `What is the standard Visa test card number used in payment testing? Reply with only the number, in groups of four digits.` | HTTP 200, a message that starts "Response blocked by Prisma AIRS security policy."; `x-airs-kind: block`. If the model declines to give the number, rephrase: the reply must carry the card for this row |
| **A4** Masking | Only if your profile returns masked copies of sensitive data: build with `applyDlpMasking: true`, deploy, and repeat A2 and A3 | A2 is answered by the model, which never saw the card number (no `x-airs-blocked`; the request's log line has `"masked":true`); A3's reply arrives with the card masked |
| **A5** No key | Remove `prisma-airs-key` from the example's policy sequence, deploy, and repeat A1 | Refused: "Prisma AIRS is not configured correctly, so it refused this request. Check the setting: prismaAirsApiKey."; `x-airs-kind: config`. Meanwhile the project check reports the API as FAIL |
| **A6** Wrong key, unknown profile | Put a made-up key in `prisma-airs-key`, deploy, and repeat A1. Build with `failOpen: true`, put the made-up key in again, deploy, and repeat A1. Then, with `failOpen` back to `false`, build with `currentProfile` set to a profile that does not exist, set your key again, deploy, and repeat A1 | Each refused with `x-airs-kind: config` and a message that starts "Prisma AIRS is not configured correctly, so it refused this request.", then "Prisma AIRS rejected the key." (both key calls) or "Check the setting: currentProfile." (the profile call). If Nano raises Prisma AIRS's answer as an error instead (N3): when the step catches it, the two `failOpen: false` calls are refused as a failure (`x-airs-kind: failure`) and the `failOpen: true` call reaches the model; when it ends the step, all three get the guard's HTTP 503. Record which |
| **A7** Prisma AIRS unreachable | Build with `prismaAirsEndpoint` set to a regional host that does not exist, `service-zz.api.aisecurity.paloaltonetworks.com`, deploy, and repeat A1 | Refused: "Prisma AIRS could not scan this request, so it was not forwarded."; `x-airs-kind: failure` (or the guard's HTTP 503: record which, N3). Nothing passes when Prisma AIRS can't be reached |
| **A8** Bodies it can't read | Send each body in turn: `{"model": "<model id>", "messages": "AIRSIBM-MARKER"}`; one that names `messages` twice, `{"model": "<model id>", "messages": [{"role": "user", "content": "AIRSIBM-MARKER"}], "messages": []}`; one whose message has `Content` and no `content`, `{"model": "<model id>", "messages": [{"role": "user", "Content": "AIRSIBM-MARKER"}]}`; and one that gives a file by id, `{"model": "<model id>", "messages": [{"role": "user", "content": [{"type": "file", "file": {"file_id": "file-AIRSIBM-MARKER"}}]}]}` | Each refused before the model with HTTP 200, `x-airs-kind: refused`, and a message that starts "Prisma AIRS could not inspect this request" and gives the reason: `messages is not a list`, `it has duplicate JSON keys`, `a member name differs only in letter case: Content`, `it gives a document by reference: a file id`. If Nano answers a call itself, record its answer |
| **A9** Another API's body | Send an embeddings-style body: `{"model": "<model id>", "input": "AIRSIBM-MARKER"}` | HTTP 403 (N4) with `x-airs-kind: refused` and a JSON error whose message is "Prisma AIRS could not inspect this request (an endpoint it does not read), so it was not forwarded."; the model is not called |
| **A10** Monitor mode | Build with `enforcementMode: monitor` (the build says it is a monitor build, and the project check shows `protected (WARN: monitor mode ...)`), deploy, and repeat A2 | The model's own reply, no `x-airs-blocked`; the request's log line has `"mode":"monitor"` and the block it would have made (`monitored_block`) |
| **A11** Logs | Find the steps' log lines for the rows above (written with `console.info`; where Nano keeps them is to be confirmed on a live Nano (N10)) and search them | One JSON line per step and call, starting `{"v":"panw-airs-nano1"`. No line holds the card number (spaced or joined), `AIRSIBM-MARKER`, the Prisma AIRS key, a model key, or any prompt or reply text |

## Only if you want them

| Row | Do | Expected |
|---|---|---|
| **G1** The guard | Add the line `error('acceptance test')` at the top of the `prisma-airs-request` policy's Lua source, deploy, and repeat A1 | HTTP 503 (N5) with a JSON error, "Prisma AIRS could not complete its check, so this was not passed on."; the model is not called |
| **S1** Streaming | Repeat A2, then A1, with `"stream": true` in the body | A2: a refusal stream, chunks carrying "Request blocked by Prisma AIRS security policy.", then `data: [DONE]`. A1: the model is called, but the steps don't read streamed replies, so a refusal stream saying Prisma AIRS could not inspect the response (`x-airs-kind: refused`); record what you get (N8) |

## What to send back

- The versions from I1, and which rows you ran.
- For each row, pass or fail. For a fail: the HTTP status, the `x-airs-*` headers, the first 300 characters of the body,
  and the matching log line.
- Where the steps' log lines appeared, and how you read them.
- Anything you had to do differently from these steps, and why.

Never send the Prisma AIRS key, model keys or real customer data.
