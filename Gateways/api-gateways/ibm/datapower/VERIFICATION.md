# What was measured, and where

Each claim the README makes about DataPower, Amazon Bedrock and Prisma AIRS, with the place it was measured. A claim
that was not measured says so. The raw outputs of the rows (each call and its answer, the log searches) are kept with
our test records; they name internal hosts and ids, so they are not part of this package.

## Environments

- **DataPower:** IBM DataPower Gateway for Developers, `IDG.11.0.0.2sr2` (build `390122sr2`, LTS), the container image
  `icr.io/cpopen/datapower/datapower-limited:11.0.0.2sr2`, 4 GB memory, on an AWS EC2 instance in `us-west-2`, in a
  domain of its own. Other DataPower versions were not tested.
- **Amazon Bedrock:** `bedrock-runtime.us-west-2.amazonaws.com`, Claude Haiku 4.5
  (`us.anthropic.claude-haiku-4-5-20251001-v1:0`) and `openai.gpt-oss-20b-1:0`, called with short-term Bedrock API keys.
- **Prisma AIRS:** the US host `service.api.aisecurity.paloaltonetworks.com`. The verdict rows used a key and a profile
  made for these tests; the earlier live rows held a made-up key (see below). The verdicts the offline suites use are
  Prisma AIRS answers recorded from a live tenant on 10 November 2026, and on 11 December 2026 for two of its error
  answers (a profile that blocks prompt injection and sensitive data and returns masked copies), ids replaced.
- **MCP:** a test server built with the official MCP Python SDK 1.30.0 (streamable HTTP, stateless).

## The platform (16 November 2026)

| Claim | How it was measured |
|---|---|
| **L1** Management starts disabled; an authored `auto-startup.cfg` that begins with `top; co` turns REST management on | First boot of a new container: without `top; co` every line is "Unknown command or macro" and REST never answers |
| **L1** A domain made over REST needs `NeighborDomain default`, and survives a restart only after `SaveConfig` in the domain and in `default` | Created, saved twice, restarted, read back |
| **L1** A file applied with the `ExecConfig` action must not start with `top; co`; its errors come back in the 400 body | Both forms applied; the error text read |
| **L3** The image has no public CA certificates in `pubcert:` | Listed over REST in both domains: empty |
| **L2** GatewayScript runs modern JavaScript: `let`/`const`, arrow functions, template strings, classes, destructuring, spread, Promise, `async`/`await`, `?.`, `??`; `Buffer` exists | A script required one probe file per feature |
| **L11** GatewayScript has no `zlib` module | The image's module list |
| **L3** `urlopen` over HTTPS needs an SSL client profile (without one the call throws and the client gets a SOAP fault) and a validation credential in `cert-validation-mode pkix` (with the root only and the default mode: "certificate not trusted") | Calls to the Prisma AIRS host with each configuration |
| **L17** The SSL client profile's defaults don't check the server's host name (`ValidateHostname` and `HostnameValidationFailOnError` off): a CA-valid certificate for another name is accepted; with `validate-hostname` and `hostname-validation-fail` it is refused | A call to a Bedrock address by IP (its certificate names the Bedrock host), with each setting; the real Prisma AIRS and Bedrock hosts still connect with the check on |
| **L4** `urlopen`'s `timeout` ends a slow answer at the limit: 2 seconds stopped a 4-second answer at 2.002 s | A stand-in server that waits |
| **L5** A request-rule script can answer the client itself: `skipBackside`, its own status (`response.statusCode`), headers (`response.set`; headers set on `current` don't reach the client) and body; DataPower adds `X-Backside-Transport: FAIL FAIL` | Answers read by the client |
| **L5** `session.reject` answers with HTTP 500 and a SOAP XML fault | Read by the client |
| **L5** Writing a body resets `Content-Type` to `binary/octet-stream`, on both legs, unless the script sets it | The backend's and the client's view of the same request |
| **L14** A backend's 4xx or 5xx runs the response rule, and the client gets 200 unless the script sets the status back | 404, 429 and 500 from a stand-in backend |
| **L8** JSON, Server-Sent Events and AWS event stream replies reach the response script whole, as bytes; written back, they arrive unchanged (event stream checksums still valid) | Stand-in replies, then real Bedrock replies |
| **L11** A gzip request body reaches the script compressed; a gzip reply reaches it decompressed, without its `Content-Encoding` | Both directions through a stand-in |
| **L12** Bodies of 1, 4 and 12 MB pass on both legs | Generated bodies |
| **L7** A script reads `local:///` files with `fs`, but not `cert:///` ("Invalid or non-existent location access attempted") | Both reads |
| **L6** A user agent's `add-header-policy` adds its header to a script's own `urlopen` calls, so the script never holds the value; the value is in clear text to anyone who can read the domain's configuration (REST shows it as `AddValue`), and it did not appear in the log | A stand-in server recorded the header's length; REST and the log searched for the value |
| **L18** A state object of 100,014 characters set in a context on the request leg is read intact on the response leg; the next transaction sees none | Both legs, then a second transaction |
| **L7** An action's `parameter` lines reach the script as `session.parameters` | Read back |
| **L15** An MCP GET that opens an event stream hangs behind a response rule until the stream ends | A GET to the test server |
| **L13** The probe capture service is not available in this image (`CreateProbeCapture`: "Probe service is not available.") | The REST action; **what the WebGUI's probe shows was not measured** |
| **L17** DNS settings can't be changed in the container ("Configuration is locked.") | REST and CLI attempts |

## Amazon Bedrock (16 November 2026)

| Claim | How it was measured |
|---|---|
| Converse, ConverseStream, InvokeModel and InvokeModelWithResponseStream work through the gateway with scripts on both legs | Each call, with a short-term Bedrock API key passed through |
| `Authorization` reaches Bedrock unchanged; DataPower adds `Via`, `X-Client-IP` and `X-Global-Transaction-ID` | A stand-in backend's view |
| Haiku 4.5 also answers on `/anthropic/v1/messages`, with the key as `x-api-key` or `Authorization: Bearer`, plus `anthropic-version` | Direct calls |
| `/openai/v1/chat/completions` serves `openai.gpt-oss-20b-1:0` and not Haiku 4.5 (404 `model_not_found`) | Direct calls |
| boto3 refuses to send a Bedrock API key to a plain-HTTP endpoint ("Bearer authorization requires an HTTPS endpoint") | boto3 1.44.4 against the gateway's HTTP port; again on 17 November (`InvalidEndpointConfigurationError`, raised before sending) |
| A SigV4-signed client fails through the gateway (`InvalidSignatureException`), because the host changes | boto3 with IAM credentials; again on 17 November through the HTTPS gateway in monitor mode (HTTP 403 from Bedrock) |
| Claude 3 Haiku is end of life in the region (`ResourceNotFoundException`) | A Converse call |
| The Anthropic Messages and OpenAI-compatible paths written with a trailing slash reach no model: for `/anthropic/v1/messages/`, `/openai/v1/chat/completions/` and `/openai/v1/responses/` Bedrock answers `UnknownOperationException` (in an HTTP 200 body). Without the slash the first two answered with the model's reply, and the third with the 404 of the next row | Direct calls, each path with and without the slash, 17 November |
| `/openai/v1/responses` doesn't serve `openai.gpt-oss-20b-1:0` in the region (HTTP 404, "The model doesn't exist or doesn't support this API") | A direct call, 17 November |

## The new modules inside GatewayScript (16 November 2026)

| Claim | How it was measured |
|---|---|
| **L19** `airs-streams.js` gives the same results inside GatewayScript as in Node: CRC32, base64, `JSON.parse` with `__proto__` and duplicate keys, `for...of`, `Array.from`, `Number.isInteger`, and decoding, reassembling and refusing the four recorded Bedrock streams | The module loaded in a throwaway gateway on the same inputs, results compared field by field |
| **L19** `airs-core.js`'s request leg gives the same results inside GatewayScript (strict mode, frozen built-in prototypes) as in Node, for eight cases (Converse allow, tool use and block, ConverseStream block, InvokeModel allow, Anthropic Messages block, a 401 from Prisma AIRS as `config`, an unknown operation as `refused`) | The same way |
| **L19** Run again on the modules as they shipped on 17 November (06:27 and 06:33 UTC): the two comparisons above gave the same results (a refusal's `created` timestamp, the clock's second, set aside), and so did the reader with the core's duplicate-key walker passed in, as the reply glue calls it: on the four recorded Bedrock streams, read as before, and on eight made-up ones in 15 runs. A clean SSE chat stream was read; seven streams that name a key twice (in an SSE event, a ConverseStream frame payload, an InvokeModel chunk, a Gemini array, and in a tool input whose pieces add up to it in Anthropic SSE, InvokeModel and ConverseStream streams) were each refused with the same reason with the walker, and read as before without it | The same way |
| **L19** Run again on the modules of 19 November (07:34 to 07:37 UTC): every case above gave the same results, and so did 13 more, for what the core reads since: a key named twice in another letter case (`Messages` beside `messages`; a name spelled with the long s and one with the Kelvin sign), a lone `Content` in a chat and in a Converse request (refused, naming `Content`), a chat file part's `file_id` (refused; read with `allowDocumentReferences`), a Converse document and video in Amazon S3 (refused as references) and image in S3 (refused as an image), a Prisma AIRS 400 about the profile (a `config` refusal naming `currentProfile`, and `toolProfile` for an MCP tool event when it is set), and a stream event that names both `content` and `Content` (refused by the walker, read as before without it) | The same way: 50 comparisons, none different |

## Live rows on DataPower with Bedrock (17 November 2026)

The gateways as `deploy.sh` makes them, HTTPS on the front side with a lab certificate authority, clients on another
host through a port forward. **These rows held a made-up key,** so every scan got HTTP 403, which the scripts turn into
a `config` refusal, or, in monitor mode, let through. The verdicts are in the next section. Timings
were taken with DataPower's GatewayScript cache in its container default (off). Every row was run again after the last
change to the scripts and `deploy.sh`, on the package as it shipped that day (the five scripts read back from DataPower
byte for byte the same as the package's), between 06:25 and 06:33 UTC, the log search after the last call through the
gateways. R16's probe of a throwaway domain ran earlier, at 03:39 UTC: it measures DataPower, not the package. The rows
were run again on 19 November (N6 below), and on 17 December on the package as it ships (N13).

| Claim | How it was measured |
|---|---|
| **R1** Every Bedrock refusal shape is read by the client's own SDK: boto3 `converse`, `converse_stream` (an AWS event stream with valid checksums), `invoke_model`, `invoke_model_with_response_stream`; the Anthropic SDK on `/anthropic/v1/messages`, plain and streamed; the OpenAI SDK on Bedrock's `/openai/v1` Chat Completions (`openai.gpt-oss-20b-1:0`), plain and streamed. Each carried `x-airs-blocked: true` and `x-airs-kind: config` (read from each SDK's raw response, streams included) and the configuration message | One call each, through the LLM gateway |
| **R2** Refused before any scan, in the client's format: a key named twice in one object, a compressed request body, an unknown Bedrock operation (HTTP 403 JSON), a double-encoded model id. Bedrock's count-tokens passed to Bedrock, unscanned | One call each |
| **R3** MCP: a scan that fails becomes JSON-RPC `-32003` with the caller's id (7), HTTP 200; a GET for the server's event stream gets 405 with `Allow: POST, DELETE`; a notification gets the server's 202 | Raw JSON-RPC through the MCP gateway |
| **R4** Real Bedrock replies pass intact through both scripts: Converse; ConverseStream with all five event kinds; InvokeModel (the model's own message id); InvokeModelWithResponseStream; the Anthropic Messages stream; an OpenAI chat stream. The reply leg read each stream and scanned it: none was unreadable | Monitor mode, so the made-up key's refusals were logged and not applied; the log lines read (each streamed reply's scan, refused with 403, logged) |
| **R5** boto3's `invoke_model` and `invoke_model_with_response_stream` send no `Content-Type`; a body the scripts read as JSON is forwarded as `application/json` (without that, Bedrock answered 400 "The provided Content Type is invalid") | boto3 against a local listener, then through the gateway before and after the change |
| **R6** One log line per leg reaches the `airs-log` target (category `gatewayscript-user`, info). Of the 113 lines the last run wrote, none lacked `dp_transaction_id`, and none held the test marker, the test card number, a Bedrock key, `x-pan-token` or `Authorization`. Nor did any of the 552 lines in the files (01:08 to 06:32 UTC); the 89 of them without `dp_transaction_id` are all from 01:08 to 01:48, before that field was added | The log files searched after all the rows: the run's lines, then every line |
| **R7** The backend never receives `x-pan-token` | The MCP gateway in front of a stand-in that returns the headers it got |
| **R8** A backend's status reaches the client unchanged: 400, 403, 408, 424, 429, 500 and 503 through the MCP gateway; 400, 403, 429, 500 and 503 on a Converse path through the LLM gateway. The reason phrase is DataPower's standard one on both gateways: for 400, 403, 429, 500 and 503 the stand-in sent its own ("429 Lab Phrase 429", read inside its container in the same run), and the client got the standard one ("429 Too Many Requests") | The same stand-in, on both gateways |
| **R9** A message over `MAX_MESSAGE_KB` gets the error rule's answer, not a SOAP fault, on both gateways and both legs: an LLM request or reply, a Converse response (HTTP 200, `x-airs-kind: failure`); an MCP reply, JSON-RPC with the request's id (HTTP 200); an MCP request, JSON-RPC with id `null` and HTTP 503, since the request rule never ran | 1.5 MB against a 1,024 KB cap, each way |
| **R10** A back-side timeout gets the error rule's answer in the client's format: a Converse response on the LLM gateway, JSON-RPC with the request's id on the MCP gateway | A backend slower than `BACK_TIMEOUT=5` |
| **R11** Claude Code 2.1.325 on Bedrock works through the gateway: its InvokeModelWithResponseStream call (10,818 characters scanned) and the reply's event stream (163), then the answer ("AIRSIBM-MARKER ready", exit 0); its five short InvokeModel probes passed as well (Bedrock answered four with an error status, which the reply leg doesn't scan, and one with a 2xx reply that had no text to scan, logged "an empty reply passes") | One `-p` session at 06:28 UTC, Claude Haiku 4.5, a Bedrock API key, monitor mode; DataPower's log lines for it read |
| **R12** `deploy.sh` reruns cleanly: the earlier objects are removed one REST call each, newest first (`no` lines in the same ExecConfig file fail on DataPower). Right after Bedrock traffic, DataPower refused to remove the validation credential for about three minutes ("In use by: ssl-client(airs-tls)", though that profile was already removed): the back side's pooled connections hold it. `deploy.sh` now waits up to 240 seconds, and says so, but only while every object the 409 names as its user is gone from the configuration; a user that is still there (an object `deploy.sh` didn't make) stops the run at once | Several reruns in a row; the refusal seen twice, then gone. A rerun right after Bedrock traffic waited about three minutes, naming the holder, and completed, on each of the last three versions of the package (on this one from 06:28 to 06:31 UTC). The user that stays, and a holder DataPower names `xmlmgr(...)` (its word for an XML manager): offline only |
| **R13** `deploy.sh --key-only` replaces only the key's header value and saves the domain: both gateways stay up, and the next calls use the new value (the refusal rows again, right after) | A second made-up key, live |
| **R14** The error rule's answers carry the reason phrase of their own status ("200 OK") once the script sets `var://service/error-protocol-reason-phrase`; left alone, DataPower sends its own ("200 Internal Server Error", "200 Error") | The size-cap and timeout rows before and after the change |
| **R15** A Converse request carrying a PDF document is read without the PDF's bytes, and its log line says "left out of the scan: 1 binary payload" | One call through the LLM gateway; the log line read |
| **R16** A full run checks that every object is up before it saves. It saves `default` too when DataPower reports the domain's definition there as not saved, or when that state can't be read: a domain just made reads `ConfigState` "new" in `default`'s status (measured at 03:39 UTC with a throwaway domain, then removed; this measures DataPower, not the package), a saved one "saved". With only http backends it does not use `CA_BACKEND_PEM`, and says so | The deploys of these rows found "saved" and saved only the domain; a rerun after a first install that stopped, and a status that can't be read, offline only |

## Live verdicts with a real Prisma AIRS key and profile (17 November 2026)

The same gateways and clients, enforce mode, with a key and a profile made for these tests, on the package as it shipped
that day, between 07:42 and 07:50 UTC (run again on 19 November: N6 below). The only test content: the marker and the
standard Visa test card number.

| Claim | How it was measured |
|---|---|
| **V1** Allowed calls pass untouched, with no `x-airs` header: boto3 `converse`, `converse_stream` and `invoke_model`; the Anthropic SDK, plain and streamed; the OpenAI SDK's chat; MCP `tools/list` and `tools/call` | One call each |
| **V2** The card in a request is blocked before Bedrock, in the client's format (`prompt.dlp`): boto3 `converse`, `converse_stream` and `invoke_model`; the Anthropic SDK; the OpenAI SDK, plain and streamed; a Converse tool result carrying it | One call each, the block message read by each SDK |
| **V3** The card in a reply is blocked (`response.dlp`): boto3 `converse`, `converse_stream` (an AWS event stream) and `invoke_model_with_response_stream`; the Anthropic SDK's stream | The model asked to write the test card number |
| **V4** MCP: a `tools/call` whose input carries the card is refused with JSON-RPC `-32001` and the caller's id (the profile reported sensitive data, prompt injection and agent manipulation); a tool result carrying it is refused the same way (`tool_output.dlp`) | Raw JSON-RPC through the MCP gateway |
| **V5** With `applyDlpMasking=true`: a request carrying the card is forwarded masked (the model never saw it, and answered); a reply carrying it reaches the client as `XXXXXXXXXXXXXXXXXXX`; a streamed reply carrying it is refused, since a stream is never rewritten; an MCP tool result carrying it stays a block, since MCP text is never rewritten | Each row twice, on a deploy with masking on for both gateways; the log lines say `mask`, `masked: true` |
| **V6** The malformed-input refusals of R2 hold with the real key too: a key named twice, a compressed body, an unknown operation, a double-encoded model id; an ARN model id reaches Bedrock; a Bedrock 4xx passes with its status; a SigV4-signed client fails | One call each |
| **V7** The 63 log lines of these rows all carry `dp_transaction_id`, name each scan's detections, and hold neither the marker nor the card, a Bedrock key, `x-pan-token` or `Authorization` | The log searched after the rows |

## Live re-check (19 November 2026)

The package as it shipped that day, deployed with `deploy.sh` to the same DataPower (the five scripts read back from DataPower byte
for byte the same as the package's), the same clients, between 07:31 and 08:13 UTC. Since 17 November the core reads
names that differ only in letter case, documents given by reference, a Prisma AIRS 400 about the profile and a reply that
can't be read; and the reply rule's handling of a reply with no body changed after the first rows of this run (N1). Rows
that need verdicts used the same key and profile, the others a made-up key, as before. The only test content: the
marker and the standard Visa test card number.

| Claim | How it was measured |
|---|---|
| **L20** The response rule sees no `Content-Length` and no `Transfer-Encoding` on any reply, in its current headers or in its original ones, whether the reply has a body or not; `readAsBuffer` gives a reply with no body (204, 202, a 200 with `Content-Length: 0`) as zero bytes, with no error | A throwaway gateway whose response script reported what it saw, against a stand-in's 204, 202 and 200 with no body and a 76-byte JSON reply; the gateways' log lines for N1 (no read failed, a HEAD's reply included) |
| **N1** A reply with no body reaches the client as the backend sent it: the same status, no body, no `x-airs` header. A 204 and a 202 from a stand-in, the MCP test server's own 202 to `notifications/initialized` (on its JSON and its event-stream endpoint), a 200 with `Content-Length: 0` (with a JSON type and without), and the reply to a HEAD (a 200 whose headers give 76 bytes); through the MCP gateway (a notification, a HEAD) and the LLM gateway (a GET, a Converse call), in enforce and in monitor mode; each logged "a reply with no body passes", none as a gap. DataPower sends a 202 or 200 with no body on chunked. Before the change, at 07:14 to 07:23 UTC, the 200 with `Content-Length: 0` and the MCP gateway's HEAD were refused in enforce mode and logged as a gap in monitor mode (only the reply to a GET at a path the scripts don't read passed, unread): the scripts looked for `Content-Length: 0`, which L20 shows they never see. The reply rule now tells the core a reply read whole with no bytes has no body; a reply whose read fails is still refused | 13 calls on a stand-in and 2 to the MCP test server, in each mode, before and after the change; the log lines read |
| **N2** A member the readers read, present only in another letter case, makes a message one the scripts can't inspect: a chat request whose message holds `Content` and no `content` is refused before any scan, the reason naming it ("a member name differs only in letter case: Content"), and so is a Converse request; a chat reply holding only `Content` (from a stand-in) is withheld for the same reason | One call each, enforce mode; the log lines read (no scan for the two requests) |
| **N3** Documents and files given by reference are refused before any scan, and still with `onScanError=allow` and `failOpen=true`: a chat file part's `file_id`, Mistral's flat `{type: file, file_id}` and the typeless `{file_id}` (Bedrock's OpenAI-compatible endpoint), and a Converse document, video and audio in Amazon S3 (boto3). With `allowDocumentReferences=true` they go on, the reference scanned with the text (Bedrock then answered with its own errors: it can't read the made-up files); in monitor mode they go on with the rest of the request scanned, logged `gap_unenforced`. A Converse image in S3 follows `onScanError` instead: refused by default, passed unscanned with `onScanError=allow`, still refused with `allowDocumentReferences=true`, passed unscanned in monitor mode (`gap_unenforced`) | The seven calls on each of four deploys (the defaults, `onScanError` and `failOpen`, `allowDocumentReferences`, monitor mode), the same profile; each call's log line read by its request id |
| **N4** A Prisma AIRS 400 about the profile is a configuration problem: with a `currentProfile` the tenant doesn't know, a Converse call gets the configuration refusal ("... Check the setting: currentProfile.", `x-airs-kind: config`). On the MCP gateway, with the domain's own `currentProfile` and an unknown `toolProfile`, a `tools/call` gets JSON-RPC `-32003` with the caller's id, naming `toolProfile`; with an unknown `currentProfile`, naming that. In monitor mode each call goes on (Bedrock's answer, the tool's result), both legs logged `config_unenforced` | A profile name made up for the row, set per gateway; one call each, in each mode |
| **N5** A request the request rule refused keeps its answer: the card in a boto3 `converse` call (V2) gets the block with its scan ID, in the text and in `x-airs-scan-id`. The response rule's script did not run on that answer: no reply-leg log line for it, nor for any other request the request rule answered, on 17 or 19 November | One call; the log lines read |
| **N6** The rows of 17 November, again on this package: R7 to R10 (24 calls, with a stand-in), R4 (6) and the client rows (3: boto3 over HTTP, SigV4, Claude Code 2.1.327) in monitor mode, R1 to R3 (16) with a made-up key, V1 to V4 and V6 (30) and V5 (4, masking on, then off again) with the same profile: every one as before | The deploys of 17 November, run in turn; a deploy right after Bedrock traffic waited about three minutes for the held validation credential (R12), eight times in this run |
| **N7** One log line per leg again: of the 342 lines these rows wrote (07:14 to 08:09 UTC), none lacked `dp_transaction_id`, and none held the marker, the test card number, a Bedrock key, `x-pan-token`, `Authorization`, `Bearer`, the Prisma AIRS key or a profile name; nor did any of the 957 lines in the files | The log files searched on the host after the last call; the Prisma AIRS key compared there, never printed |

## The package as it ships (17 December 2026)

Reviews before publication changed the scripts and `deploy.sh`. Every row above was then run again on the files in this
folder (N13), deployed with this `deploy.sh` to the same DataPower, with the same clients, key and profile as on
19 November, between 15:52 and 16:33 UTC, and the rows below were added. Prisma AIRS's limits were measured with
real scans on 11 December 2026.

| Claim | How it was measured |
|---|---|
| **L21** GatewayScript shows a request header's bytes as ISO-8859-1: a UTF-8 value arrives with each byte as one character. The scripts read it back as UTF-8 | A user id of 34 accented letters (68 bytes): the scan takes it, since it is under Prisma AIRS's limit of 100 bytes |
| **N8** Prisma AIRS's limits: a user id of 34 accented letters goes on; one of 60 (120 bytes), and such an agent id, are left out and the call goes on; a model name of 60 accented letters is scanned, and Bedrock's own error comes back. An inline Office file of 150,000 bytes isn't refused for its size. 300,000 padding characters in base64 are answered in under a second | One call each, through the LLM gateway to Bedrock |
| **N9** Replies whose text is where a reader could miss it: in a guardrail's trace (Converse, ConverseStream, InvokeModel and its stream), in an item that `response.completed` leaves out, in a `program_output` item, in `reasoning_details` and in a `connector_text` block, both also in pieces that split the card; in a tool call's arguments that write its digits as escapes, or that have it right after a line break; in an MCP tool's JSON answer, right after a line break; in the error that ends a chat stream or a ConverseStream. Each is withheld when that text holds the card, in the client's format and stream kind, and passes when it doesn't. A generated image of 200,000 bytes passes whole | 36 calls to a stand-in backend with real Prisma AIRS verdicts |
| **N10** Refused before any scan, also with the changed readers: a Responses request with a shell tool's file ids, with a code interpreter's file ids in an `additional_tools` item, and with a sound given by file id; a Converse document in Amazon S3, with JSON-RPC members beside the body too. The card inside a text document of such a body is found and blocked | 6 calls |
| **N15** Requests whose card stands where a reader could miss it: written in escapes in a tool message, in a role, in `documents` beside the messages, in a csv document in UTF-16, in a user turn's reasoning; right after a line break in a tool's JSON answer, in an MCP call's argument, and in JSON inside that argument. Each is blocked before the backend; without the card the request goes on. A tool's answer with a malicious URL written as PHP's JSON writes it (`https:\/\/`) is blocked too, and so is a text file with the card given as a data URL with a space before `base64`, and a tool's answer with the card right after `grep`'s colour codes, with its first group alone in such a colour, or, in an MCP call's argument, with each group in one. A picture of 120 kB as a data URL in an MCP call's argument goes on, and with an instruction written into the middle of its base64 it is blocked | 16 calls |
| **N17** Ordinary pictures as data URLs in a tool's JSON answer: of the 2,354 PNG, JPEG and GIF files of a Mac's system folders (6 kB to 3 MB), 2,320 went on and 34 (1.4%) were blocked, each for a row of letters that chance put into its base64 | The scans the scripts make for them, sent to the scan API directly |
| **N16** A mask changes the masked text and nothing else: a body with a whole number above 2^53 and spaces of its own reaches the backend as it was sent, but for the card; so do a text with two cards and an escaped line break after them, and one with a terminal's colour code right behind the card. An offer of HTTP/2 (`Upgrade: h2c`), `Accept-Encoding` and an upgrade to a WebSocket don't reach it: DataPower itself takes the `Upgrade` header off, and the request goes on as an ordinary one | 5 calls; the stand-in backend shows the last request it got |
| **N11** A stream of 20,000 annotations (3 MB) gets its answer in 1.5 seconds (a refusal: its text is over `maxScanChars`); one of 11,000,000 characters is refused as too large in under a second. A sound of 150,000 bytes with no known file signature goes on, its bytes left out | One call each, the stand-in backend |
| **N12** The Responses API with a real model (`global.openai.gpt-5.6-luna`): its reply, plain and streamed, goes to the client with its text and its own events and no `x-airs` header; the card in a request is blocked; in a reply and in a streamed reply it is withheld, in the API's own format | 5 calls to Bedrock's Responses endpoint, through the LLM gateway |
| **N13** The earlier rows again, on these files: V1 to V4 and V6 (30 calls), V5 (4), R1 to R3 (16), R4 (6), the client rows (3), R7 to R10 (24), N1 (13 on a stand-in and 2 to the MCP server, in each mode), N2 (3), N3 (7 calls on each of four deploys) and N4 (6): every one as before | The same deploys as on 19 November, run in turn |
| **N14** One log line per leg again: of the 432 lines these rows wrote (15:52 to 16:33 UTC), none lacked `dp_transaction_id`, and none held the marker, the test card number (spaced or joined), a Bedrock key, `x-pan-token`, `Authorization`, `Bearer` or the Prisma AIRS key | The log files searched on the host after the last call; the Prisma AIRS key compared there, never printed |
| **L19** The two modules of this package give the same results inside GatewayScript as in Node: `airs-streams.js` on the inputs of 16 November and on 21 streams with and without a key named twice, and `airs-core.js` on 24 decisions (allows, blocks, documents by reference, other letter cases, a Prisma AIRS 400 about the profile) | The same way as on 19 November |

The files these rows ran on, by the first eight characters of their SHA-256: `airs-core.js` `f60f2ce4`, `airs-streams.js` `bad82134`,
`airs-request.js` `3cd3c290`, `airs-response.js` `bef02841`, `airs-error.js` `bcdf2528`, `airs.cfg` `cca3a589`, `deploy.sh` `2060fc67`.

## Not yet measured live

- A reply read that fails after the request rule answered the client: the response rule's script did not run on such
  an answer (N5), so that rule is tested offline only.
- What the WebGUI probe shows for the header the user agent adds.
- Whether the scan call's 5-second timeout is an idle limit or a total one (only a server that sends nothing was
  measured, not a slow trickle).
- Gemini through DataPower: its reader and refusal shapes are tested offline only.
- A guardrail's trace from Bedrock itself: the rows used a stand-in that sends the trace in the shape AWS documents.
- DataPower versions other than `IDG.11.0.0.2sr2`, and the developer edition's limits against production editions.
