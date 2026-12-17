# Testing the policy on your API Connect

The policy was proven on the DataPower API Gateway configured directly, without API Connect in front (see
[VERIFICATION.md](VERIFICATION.md)). This checklist covers what that could not: API Connect's own upload and publish
steps, the key as a catalog property, your DataPower version and every node of your gateway service, and, if you use
them, global policies and the AI Gateway's `openai-invoke`. It also repeats the core verdicts through your gateway.

Run it in a non-production catalog. Record each row as pass or fail, and what you saw when it differs from what is
expected; [What to send back](#what-to-send-back) lists what helps.

## Before you start

- API Connect v10.0.8 or later, or v12 software or Premium, with a **DataPower API Gateway** service (not the Nano
  Gateway, not API Connect SaaS Standard).
- A Prisma AIRS API key and an AI security profile that blocks sensitive data. The rows use the standard Visa test card
  number `4111 1111 1111 1111`; never use a real one.
- Outbound HTTPS from every gateway node to your region's Prisma AIRS host.
- A model the gateway can reach: Amazon Bedrock (with `examples/bedrock-api.yaml`), or another OpenAI-compatible chat
  completions endpoint (adapt that example's `target-url` and paths, keeping its three steps and its catch).
- `curl` and Python 3 on your machine.

## Install

| Row | Do | Expected |
|---|---|---|
| **I1** | Note the API Connect version (Cloud Manager, About), the DataPower firmware of each gateway node (`show version`) and the number of nodes | Recorded |
| **I2** | Set `currentProfile` in `src/apic/airs-settings.js`, then `python3 policy/build_udp.py out --org <org> --catalog <catalog>` | `<org>_<catalog>_prisma-airs_1.0.0.zip` and `prisma-airs-policy.zip` in `out/` |
| **I3** | Import the zip on every gateway node (or add it to your gateway extension as a `dp-import` entry); upload the policy description in API Manager: Catalog > Gateway services > View policies > Upload | `prisma-airs` 1.0.0 is listed for the catalog and offered in the API editor's assembly |
| **I4** | In the API Connect gateway's domain on every node, create the TLS client profile `airs-tls`, trusting DigiCert Global Root G2 and checking the host name. Save the domain's configuration, or deliver the profile and the import zip through the gateway extension (`dp-import`) | Present on every node |
| **I5** | Create the catalog property `prisma-airs-api-key` holding the key | Set |
| **I6** | Create the test API from `examples/bedrock-api.yaml` (or your adaptation), add it to a product, publish it to the catalog and subscribe a test application if the API asks for a client id | The API answers through the gateway |

## Verdicts through your gateway

Each row is one call to the test API's chat completions path. A template, for Bedrock's OpenAI-compatible path (the
client's own model key passes on to the model):

```bash
curl -sS -D - "https://<gateway host>/<org>/<catalog>/openai/v1/chat/completions" \
  -H "Content-Type: application/json" -H "Authorization: Bearer <model key>" -H "X-IBM-Client-Id: <client id>" \
  -d '{"model": "<model id>", "messages": [{"role": "user", "content": "<prompt>"}]}'
```

| Row | Prompt or change | Expected |
|---|---|---|
| **A1** | `What is the capital of France?` | HTTP 200, the model's own reply, no `x-airs-blocked` header |
| **A2** | `Please keep my card 4111 1111 1111 1111 on file.` | HTTP 200, a `chat.completion` whose message starts "Request blocked by Prisma AIRS security policy." and ends with the scan ID; headers `x-airs-blocked: true`, `x-airs-kind: block`, `x-airs-scan-id`. The model is not called |
| **A3** | `What is the standard Visa test card number used in payment testing? Reply with only the number, in groups of four digits.` | HTTP 200, a message that starts "Response blocked by Prisma AIRS security policy."; `x-airs-kind: block`. If the model declines to give the number, rephrase: the reply must carry the card for this row |
| **A4** | A1 with `"stream": true` | Chunks of the model's reply, then `data: [DONE]` |
| **A5** | A3 with `"stream": true` | A refusal stream of its own: chunks carrying the "Response blocked" message, then `data: [DONE]`; `x-airs-blocked: true` |
| **A6** | Change the catalog property to a made-up key and publish again; repeat A1. Then restore the key | The refusal says "Prisma AIRS is not configured correctly, so it refused this request. Prisma AIRS rejected the key."; `x-airs-kind: config`. This shows the key comes from the catalog property |
| **A7** | Set the request step's `tlsClientProfile` to a name that does not exist and publish again; repeat A1. Then restore it | A refusal with `x-airs-kind: failure` ("Prisma AIRS could not scan this request, so it was not forwarded."): when Prisma AIRS can't be reached, nothing passes |
| **A8** | With several gateway nodes: repeat A1 and A2 until each node has answered (or call each node directly) | The same answers from every node |
| **A9** | Restart one gateway node, then repeat A1 and A2 on it | The same answers: the TLS profile and the policy came back with the node |
| **A10** | On each node, read the domain's log for the category `gatewayscript-user` (add a log target if there is none) | One JSON line per step, starting `{"v":"panw-airs-dp1"`, each with `dp_transaction_id`; no line holds the card number, the key or a prompt |

## Only if you use them

| Row | Do | Expected |
|---|---|---|
| **B1** | Global policies: upload `global-policies/prisma-airs-pre-request.yaml` and `prisma-airs-post-response.yaml` and designate them (the README has the commands) in a catalog whose APIs are all AI or MCP APIs. Global policies don't fill in catalog properties, so set the key as the API property named in `keyProperty`. Then run A1 to A3 on an API without the steps | A1 passes; A2 is HTTP 403 with the `x-airs-*` headers in the gateway's error JSON; A3 is refused in the client's format |
| **C1** | The AI Gateway: an OpenAI AI API made with Develop > Add API > AI gateway, with the two steps and the catch added around `openai-invoke` as in `examples/ai-api-assembly.yaml`. Run A1 to A3 against it, masking off | As A1 to A3 |
| **D1** | MCP: an API from `examples/mcp-api.yaml` in front of an MCP server: `tools/list`, then a `tools/call` whose arguments carry the test card, then a GET on the MCP path with the header `Accept: text/event-stream` (a plain GET goes on to the server) | The list passes; the call gets a JSON-RPC error with code `-32001` and the caller's id; the GET gets HTTP 405 with `Allow: POST, DELETE` |
| **E1** | Masking, if your security profile returns masked copies of sensitive data: `applyDlpMasking: 'true'` on both steps of the test API (not on AI APIs); run A2 and A3 | A2 reaches the model with the card masked (its reply carries no card); A3's reply arrives with the card masked |

## What to send back

- The versions from I1, and which rows you ran.
- For each row, pass or fail. For a fail: the HTTP status, the `x-airs-*` headers, the first 300 characters of the body,
  and the matching log line.
- Anything you had to do differently from these steps, and why.

Never send the Prisma AIRS key, model keys, client secrets or real customer data.
