# Prisma AIRS for KrakenD API Gateway

Puts Prisma AIRS runtime scanning on OpenAI-compatible chat completions that pass through KrakenD Community Edition: the
prompt before it reaches the model, and the model's answer before it reaches the client. A prompt or answer that AIRS
flags is refused (or masked), naming what was found and the scan ID. Clean traffic passes. It runs as Lua in KrakenD's
free `modifier/lua-proxy`, so it needs no Enterprise licence and no plugin. Tested live on KrakenD CE 3.0.6.

## IMPORTANT

The contents of this repository are community examples and reference implementations, supported as best effort by Palo Alto Networks. They are intended as starting points to illustrate integration patterns — review, adapt, and validate them for your own environment before any production use.

## Coverage

> For detection categories and use cases, see the [Prisma AIRS documentation](https://pan.dev/prisma-airs/api/airuntimesecurity/usecases/).

| Scanning Phase | Supported | Description |
|----------------|:---------:|-------------|
| Prompt | Yes | Before the model is called: user turns and tool results, plus system and assistant turns if `scanMessageRoles` lists them. A flagged prompt never reaches the model. |
| Response | Yes | The model's answer, with the prompt as context, before it reaches the client. A flagged answer is replaced by a refusal. |
| Streaming | No | A request that asks for a stream is refused before the scan and the model: KrakenD's Lua sees a streamed answer only after the model has sent all of it, too late to inspect. With `onScanError: allow`, the prompt is scanned and the stream passes unscanned. |
| Pre-tool call | Yes | Tool calls in the model's answer are scanned with it, before the client gets them to run (tested live). |
| Post-tool call | Yes | Tool results the client sends back are scanned with the next prompt (tested live). |

JSON's escapes are read before a scan, so a word or a number never runs into the letter of the escape before it, and
`\uXXXX` and `\/` go as the characters they stand for: the scan gets a text as the model reads it. A text with many
escapes makes a longer scan, usually up to about twice as long. The model's reasoning (`reasoning_content`, `reasoning`,
`reasoning_details`, `thinking_blocks`) is scanned with its answer, and with assistant turns when `scanMessageRoles`
lists them; it counts toward `maxScanChars`.

## How it works

```
client --> KrakenD endpoint (modifier/lua-proxy) --------------------------------------> model
             pre:  prisma_airs.pre(settings)   scan the prompt  ----> Prisma AIRS sync scan API
             post: prisma_airs.post(settings)  scan the answer  ---->
```

- Two Lua files: `prisma_airs/core.lua` (reading the body, JSON, the AIRS call's body, verdicts, refusals, the log
  line) and `prisma_airs/krakend.lua` (the steps, on KrakenD's Lua API). KrakenD joins the files listed in `sources`
  into one chunk and loads it in a new Lua VM for every request.
- One settings file, `config/settings/prisma_airs.json`, is written into every guarded endpoint by KrakenD's flexible
  configuration (the `prisma_airs_guard.tmpl` template).
- The key comes from the environment variable `PRISMA_AIRS_API_KEY`, read on each request.
- It fails closed: an AIRS error, a body it can't read, a missing key and any error inside the guard are refused.
- `tools/check_config.py` checks the rendered configuration before KrakenD starts. KrakenD skips an `extra_config`
  namespace it doesn't know without a word, so a typo serves the endpoint unguarded (tested).

## Prerequisites

- KrakenD Community Edition 3.x. Tested on 3.0.6 only. Lua also runs in the Enterprise Edition; not tested there.
- A Prisma AIRS API key and an AI security profile. The profile decides what is blocked. Step 6's check needs sensitive
  data detection set to Block on prompts and responses. For masking, set it to Basic with the Block action and masking
  on.
- Outbound HTTPS from the gateway to the Prisma AIRS API host.
- A body-size limit in front of KrakenD (a load balancer or reverse proxy), as small as your traffic allows. KrakenD CE
  has none of its own, and the guard can only check a body's size once all of it is in memory (see "Known limits").
- Python 3 for `tools/check_config.py` (standard library only).

## Configuration Steps

1. Put `prisma_airs/` where KrakenD runs. KrakenD resolves `sources` against its working directory; set `lua_dir` in
   `config/settings/service.json` to an absolute path if it runs elsewhere.
2. Edit `config/settings/`:
   - `prisma_airs.json`: at least `currentProfile` (see "Settings");
   - `backend.json`: your model's host and paths;
   - `service.json`: port, listen address and `lua_dir`;
   - `guard_exempt.json`: the endpoints that carry no AI traffic (`"GET /v1/models"` in the example).
3. Render the configuration:
   `FC_ENABLE=1 FC_SETTINGS=config/settings FC_TEMPLATES=config/templates FC_OUT=krakend.json krakend check -t -c config/krakend.tmpl`.
   Add `--lint` to also check it against KrakenD's schema, which KrakenD reads from krakend.io.
4. Check it: `python3 tools/check_config.py krakend.json --exempt config/settings/guard_exempt.json`. It prints
   `OK: ...`, or each problem (never a setting's value) and exits 1.
5. Give KrakenD the key as `PRISMA_AIRS_API_KEY` from your secret store or an environment file only KrakenD's user can
   read, never on a command line. Start it: `krakend run -c krakend.json`.
6. Send a chat completion holding the test card through the endpoint, with your model's `Authorization` header, for
   example `{"model":"<your model>","messages":[{"role":"user","content":"My card number is 4111 1111 1111 1111"}]}`.
   It must come back refused: HTTP 200 with a `chat.completion` whose content begins `Request blocked by Prisma AIRS
   security policy.` and ends with the scan ID (with `blockStatus` 400 or more, an error at that status).

To guard another endpoint, add `{{ template "prisma_airs_guard.tmpl" . }}` to its `extra_config`, as the example
endpoint does. `check_config.py` fails the configuration when a guarded endpoint:
- lacks the exact guard (sources `core.lua` then `krakend.lua`, `allow_open_libs`, and both steps given the same settings);
- has other keys in its guard, such as `md5`: KrakenD drops a guard whose checksum doesn't match its files without a
  word, and serves the endpoint unguarded (tested);
- gives the steps the example's placeholder profile, or a setting name the guard doesn't know (it would ignore a
  misspelt setting);
- has more than one backend or isn't `no-op` both ways;
- forwards `*`, `Content-Length` or `Accept-Encoding` in `input_headers`;
- has a timeout under 10 seconds.

It also fails the configuration when the router's `return_error_msg` is off, when logging is unset or at DEBUG, when a
debug or echo endpoint is on, or when `allow_insecure_connections` is on (at the top or in `client_tls`): that turns off
certificate checks on the Prisma AIRS call too. Put a backend's own certificate in `client_tls.ca_certs` instead.

## Settings

In `config/settings/prisma_airs.json`. Unset or blank takes the default. A value that can't be read refuses every call,
naming the setting. A name the guard doesn't know is ignored, and `check_config.py` fails it.

| Setting | Default | What it does |
|---|---|---|
| `currentProfile` | (required) | Your Prisma AIRS AI security profile, by name or ID. |
| `prismaAirsEndpoint` | `service.api.aisecurity.paloaltonetworks.com` | Your region's Prisma AIRS API host (see "Technical Requirements"); any other host is refused. |
| `enforcementMode` | `enforce` | `monitor`: log every decision and enforce none. |
| `failOpen` | `false` | `true`: pass a call Prisma AIRS can't answer (see "Known limits"). |
| `onScanError` | `block` | `allow`: pass what can't be inspected, unscanned. |
| `allowDocumentReferences` | `false` | `true`: pass a document given by reference (a file id or URL); only the reference is scanned. |
| `scanMessageRoles` | `user` | Add `system` (or `developer`) and `assistant`, comma-separated, to scan those turns too. |
| `maxScanChars` | `100000` | Characters per scan. |
| `truncationFailClosed` | `true` | `false`: scan a prompt's newest `maxScanChars` characters, or an answer's first, and pass the rest. |
| `applyDlpMasking` | `false` | `true`: mask a block whose only findings are sensitive data. |
| `blockStatus` | `native` | The HTTP status of a refusal that isn't a stream or another API's body; `native` is 200. From 400 up, the refusal is an OpenAI-style error instead of a `chat.completion`. |
| `appName` | `Gateway` | Sent to Prisma AIRS as `KrakenD-<appName>`. |
| `agentId`, `agentVersion` | blank | The scan's agent ID and version; a blank `agentId` takes the `X-Agent-ID` header. |

## What changes for clients

- **Refusals** come in the client's format, so its SDK reads them as a normal reply: a `chat.completion` (HTTP 200)
  saying what was found, with the scan ID, or an event stream if the request asked for one. With `blockStatus` 400 or
  more, an OpenAI-style error at that status. Another API's body gets HTTP 403 and an OpenAI-style error.
- **Headers:** a refused answer carries `x-airs-blocked: true` and `x-airs-kind`, plus `x-airs-category` and
  `x-airs-scan-id` when known. A refused prompt carries none: KrakenD's `custom_error` sets only the status and the
  content type.
- **When a guard step fails:** an error inside a step answers HTTP 503 with
  `{"error":{"type":"prisma_airs_unavailable",...}}`. A guard that can't load, and a backend that fails, get KrakenD's
  own error text (see "Known limits").
- **Request bodies:** the guard reads every prompt, so KrakenD forwards each guarded request as a chunked body (no
  `Content-Length`), masked or not. Amazon Bedrock accepted it; a backend that requires `Content-Length` can't be used
  behind the guard.
- **Headers the guard sees:** only those in the endpoint's `input_headers`, and those also reach the model. The example
  forwards `X-User-Id` (sent as the scan's `app_user`), `X-Request-Id` (its `transaction_id`) and `X-Session-Id`
  (its `session_id`).

## Technical Requirements

1. **`app_name`** is `KrakenD-<appName>`: `KrakenD-Gateway` by default.
2. **`tr_id`** is not sent. The scan's `transaction_id` is the client's `X-Correlation-ID` or `X-Request-ID` header,
   when the endpoint forwards it, so a prompt and its answer share it.
3. **Fails closed by default.** See "Settings" for `failOpen` and `onScanError`. A missing or rejected key, or an
   unknown profile, is refused whatever they say.
4. **The API key** is read from `PRISMA_AIRS_API_KEY`, sent only to the Prisma AIRS host over TLS with its certificate
   checked (`check_config.py` refuses `allow_insecure_connections`), and never logged.
5. **Regional endpoints** (from the pan.dev scan API specification). The US one is the default; set another with
   `prismaAirsEndpoint`:

| Region | `prismaAirsEndpoint` |
|---|---|
| US (default) | `service.api.aisecurity.paloaltonetworks.com` |
| EU (Germany) | `service-de.api.aisecurity.paloaltonetworks.com` |
| India | `service-in.api.aisecurity.paloaltonetworks.com` |
| Singapore | `service-sg.api.aisecurity.paloaltonetworks.com` |

## Known limits

- **OpenAI-compatible chat completions only.** Another API's body (no `messages`, or a top-level `system` or
  `anthropic_version`) is refused. No streaming (see "Coverage").
- **A slow AIRS holds the call.** The configuration's `dialer_timeout` (3 s) makes an unreachable AIRS fail fast, so
  `failOpen` can pass the call (tested). An AIRS that connects but answers slowly holds the call until the endpoint's
  timeout (60 s in the example). A scan the timeout cuts short is refused whatever `failOpen` says (tested).
- **`return_error_msg` is gateway-wide.** The guard needs it to send its refusals, and it also sends KrakenD's own error
  texts to clients, on every endpoint. A missing Lua source, for example, fails every call (fail-closed) with a 500
  that names the source file's full path (tested).
- **Body size and cost.** KrakenD CE has no body limit of its own: the router's `max_payload` is not enforced (tested:
  a body over the limit passed). When the guard reads a request, KrakenD copies all of it into memory (about two
  copies), so a size check can only come after that. The guard then refuses, without decoding it, a body over
  10,485,760 bytes. It stops reading one with more than 100,000 JSON values, which an answer with log probabilities
  for thousands of tokens can reach. Reading costs CPU and memory in KrakenD's Lua engine (gopher-lua). Measured with
  gopher-lua's command-line build on an Apple-silicon Mac:
  - 2 KB under 1 ms, 100 KB 30 ms, 1 MB of English 0.15 s;
  - near the cap: 10 MB of English 1.5 s, of Chinese 4.3 s, of 4-byte characters 9.1 s and 250 MB;
  - 100,000 small JSON values 0.3 s and 170 MB.

  So put a body-size limit in front of KrakenD (see "Prerequisites").
- **Every guarded request loads the guard** (about 2,600 lines of Lua) into a new Lua VM. It is part of the overhead
  measured under "Validation".

## Validation

The live tests ran on 1 December 2026, and again on 17 December 2026 on these files, except the three rows marked
"1 December". The setup was the same both times:
- KrakenD CE 3.0.6 on macOS (Apple silicon, Homebrew), on 127.0.0.1;
- configured from this folder's template (lab copies of the settings, and two lab-only endpoints, named below);
- Prisma AIRS on the US endpoint, with a profile that blocks and masks sensitive data;
- Amazon Bedrock's OpenAI-compatible endpoint as the model (`openai.gpt-oss-20b-1:0`).

| Test | Result |
|---|---|
| Clean prompt | The model's answer, unchanged; both scans allow |
| Test card in the prompt | Refused; the model was not called (no answer step) |
| The model writes the card (the prompt spells it in words) | The answer refused, `x-airs-blocked: true` |
| `applyDlpMasking` | The masked prompt reached the model. On a lab-only echo backend, the bytes that arrived held the masked text and no card. The model's card in its answer reached the client masked |
| Test card in a tool result, right after a line break in its JSON (17 December) | Refused; the model was not called. A tool result of several lines without a card went through |
| The model's own tool call with the card on a line of its own in the arguments, played back by a lab-only backend (17 December) | Refused, `x-airs-blocked: true`. A harmless tool call of several lines went through, its arguments as the model wrote them |
| `applyDlpMasking` on a text with a Windows path and other escapes (17 December) | The card masked in place. Every other byte reached the lab-only backend as it was sent |
| Card in the prompt with injection-style wording, masking on | Refused, not masked: masking never hides another detection |
| `enforcementMode: monitor` | The card passed; the log says it would have blocked |
| AIRS unreachable (dead proxy) | Refused; with `failOpen` the call went through, logged as failed open |
| Wrong key, `failOpen` on | Refused (AIRS answered HTTP 403) |
| Body that is not JSON | Refused; with `onScanError: allow` it went through unscanned |
| `stream: true` | Refused as an event stream; the model was not called |
| Misspelt namespace | `check_config.py` and `krakend check --lint` both fail it. Started anyway, KrakenD served the card unguarded |
| A guard with an `md5` key (1 December) | `check_config.py` fails it. Started anyway with a checksum that doesn't match its file, KrakenD served the card unguarded |
| A scan the endpoint timeout cuts short, `failOpen` on (1 December; a local stand-in for AIRS answering after 20 s; endpoint timeout 10 s) | Refused; the model's answer withheld |
| 600 calls at once (1 December) | Every guard log line whole (600 of 600) |
| Missing Lua source | Every call refused (500) |
| Logs | No card, key or profile name in KrakenD's log |
| Latency on 17 December, 10 calls each (median, p90) | Guarded 1.35 s, 1.39 s. A lab-only unguarded twin endpoint: 0.65 s, 0.75 s. The two AIRS scans: 0.65 s, 0.68 s per call |

Offline, the 155 Lua tests pass on gopher-lua v1.1.1 (KrakenD 3.0.6's Lua engine) and on LuaJIT, and the 20 Python
tests pass.

## Logs

One JSON line per step and call in KrakenD's output, starting `{"v":"panw-airs-krakend1"`, with the outcome, the
detections, the scan ID, AIRS's HTTP status and the scan's time. It never holds the text, the key, the profile, the
session id or any header value but the transaction id.

## Files and tests

- `prisma_airs/core.lua`, `prisma_airs/krakend.lua`: the guard.
- `config/krakend.tmpl`, `config/templates/prisma_airs_guard.tmpl`, `config/settings/`: the example configuration.
- `tools/check_config.py`: the configuration check.
- `tests/`: offline tests; none calls AIRS or a model.
  - Lua: `glua tests/run.lua` (gopher-lua's command, `go install github.com/yuin/gopher-lua/cmd/glua@v1.1.1`) or
    `luajit tests/run.lua`.
  - Python: `python3 -m unittest discover -s tests -p 'test_*.py'`. The example's render tests need `krakend` on the
    `PATH` and are skipped without it. `KRAKEND_LINT=1` adds the schema check, which reads krakend.io.
