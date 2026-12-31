# What was measured, and where

Each claim the README makes about the DataPower API Gateway, API Connect and Prisma AIRS, with the place it was
measured. API Connect itself was not available: its steps are written from IBM's documentation, and the last section
says so claim by claim. The raw outputs of the rows (each call and its answer, the log searches) are kept with our
test records; they name internal hosts and ids, so they are not part of this package.

## Environments

- **DataPower:** IBM DataPower Gateway for Developers, `IDG.11.0.0.2sr2` (LTS), the container image
  `icr.io/cpopen/datapower/datapower-limited:11.0.0.2sr2`, on an AWS EC2 instance in `us-west-2`. Its **API Gateway**
  service was configured directly over the REST management interface, in a domain of its own: an API gateway, API
  collections, plans, the APIs with their assemblies, and the policy as an assembly function (DataPower's form of a
  user-defined policy). No API Connect management, catalog or subscriptions. The front side took HTTP/1.0 and 1.1.
  Other DataPower versions were not tested.
- **Amazon Bedrock:** `bedrock-runtime.us-west-2.amazonaws.com`, Claude Haiku 4.5
  (`us.anthropic.claude-haiku-4-5-20251001-v1:0`) and `openai.gpt-oss-20b-1:0`, called with short-term Bedrock API keys.
- **Prisma AIRS:** the US host `service.api.aisecurity.paloaltonetworks.com`, with a key and an AI security profile made
  for these tests (among other detections it blocks sensitive data such as a card number, and returns masked copies).
- **MCP:** a test server built with the official MCP Python SDK 1.30.0 (streamable HTTP, stateless).
- **API Connect:** not run. IBM API Connect 10.0.8 documentation, read on 17 November 2026.

## The API Gateway (17 November 2026)

| Claim | How it was measured |
|---|---|
| **G1** An API Gateway configured directly answers clients: an API gateway, an API collection (routing prefix, plan), an API definition (base path, paths, operations), its assembly and its rules. Without API Connect there are no subscriptions: unless the collection has a default rate limit, a call without a client id gets 401 "Cannot find valid subscription for the incoming API request" | Built over REST, called with and without the rate limit |
| **G2** A GatewayScript step in an assembly reads the method, path, query, headers and body, and sets the status with its reason, the headers and the body. Writing a body keeps the message's `Content-Type`. `request.path` holds the API's base path but not the collection's routing prefix, and stays as the client sent it (`%3A` kept); `api.root` is the base path without its first slash | A step that reported what it saw, and wrote answers a client read |
| **G3** Until the invoke replaces it, the message is the client's request, headers included: a step that answers without removing them sends the client's own headers back, `Authorization` included | A client read its own headers in the answer |
| **G4** `urlopen` from a step reaches the Prisma AIRS host only through a TLS client profile named `client:<name>`; the plain name fails ("Cannot establish TLS credentials (credential is NULL)", status code 7) | Both names, against the real host |
| **G5** A domain's user agent does not reach `urlopen` from an API Gateway step (a stand-in server saw none of its headers), and the API gateway object has no user agent of its own. So the key comes from a property: the policy's own `apiKey`, or an API property (`api.properties`), which a step in a collection's pre-flow reads too | A stand-in server recorded the headers it got; the objects' schemas read over REST; the pre-flow rows (R2) scanned with the API property's key |
| **G6** Through an `invoke` to Bedrock with `$(request.path)$(request.search)`: boto3 `converse`, `converse_stream`, `invoke_model` and `invoke_model_with_response_stream`, the Anthropic SDK plain and streamed, the OpenAI SDK on `openai.gpt-oss-20b-1:0` plain and streamed, each once passed through untouched and once with the body written back by a step: 16 of 16. The client's `Authorization` reaches Bedrock unchanged | One call each |
| **G7** A step after the invoke sees the whole reply, streams included (AWS event streams and SSE): it runs when the stream has ended. A stream written back unchanged reaches the client intact | The same calls |
| **G8** `context.reject(name, message)` skips the invoke. With a catch for that name, even one whose handler does nothing, the client gets exactly the status, headers and body the step wrote before the reject. With no catch, the client gets the step's status, reason and headers with IBM's error JSON as the body (`httpCode`, `httpMessage`, `moreInformation` holding the reject's message) | Both, read by a client |
| **G9** An exception that leaves a step before the invoke gives the client 500 "Internal Error" with the client's own request headers echoed back, `Authorization` included, unless the step removed them first | A step that threw |
| **G10** A step that writes an answer and doesn't reject sends that answer to the backend as the request | A stand-in backend recorded what it got |
| **G11** A backend's 4xx or 5xx reaches the step after the invoke, then the client, with the backend's own status and reason phrase (the stand-in's "429 Lab Phrase 429" reached the client as sent) | A stand-in backend |
| **G12** An assembly function runs as a step of an API's assembly and reads its properties as `local.parameter.<name>`. A call that leaves a property out, or passes it blank, gets the function's default; a value passed in the call wins; a property the function doesn't define reads as undefined. A reject inside the function is caught by the calling API's catch | One function, called with each kind of value |
| **G13** An API collection's pre-flow and post-flow run around every API in the collection; the post-flow sees the whole reply and can replace it, and it runs after the API's catch answered too. A pre-flow whose own catch catches its reject lets the API run, and the step's answer goes to the backend as the request (it fails open). With no catch in the pre-flow, the transaction ends with the step's status, reason and headers, in IBM's error JSON; the API's own catch for the same name doesn't run. The collection's error rule runs on errors, but its answer is still IBM's error JSON | Each layout, read by a client and a stand-in backend |
| **G14** Requests and replies of 1 MB and 12 MB pass whole on both sides of a step. A gzip reply reaches the step and the client decompressed, without `Content-Encoding`; a gzip request reaches the step compressed | Generated bodies, each way |
| **G15** `console.info` from a step reaches the domain's log target as category `gatewayscript-user`, level info, with the gateway's name and the global transaction id | The log file read |
| **G16** The DataPower integration's scanning core and stream codec load and run in an assembly step. A relative `require('./x.js')` loads a file beside the script, with or without `.js`; `__dirname`, `__filename` and `module` are undefined; `fs` reads only absolute URLs | A step that loaded each and reported the result |
| **G17** MCP through an API with an invoke to the test server: `initialize` and `tools/list` (JSON replies), `tools/call` (an SSE reply), a progress notification then the result (two events), a notification (202, empty), `DELETE` (the server's 405). A GET for the server's event stream hangs behind a step that reads the reply (20 s, then the client's timeout), so the policy answers a GET itself: 405 with `Allow: POST, DELETE` | Raw JSON-RPC |
| **G18** A GET's message has no body object: reading or writing `context.message.body` throws a `TypeError`, and `context.set('message.body', ...)` writes one. Read through the context, a GET's absent body is the text `null` | An MCP GET through the policy |
| **G19** A request's headers don't tell whether it has a body. A chunked request reaches a step with neither `Content-Length` nor `Transfer-Encoding` in the message's headers, its body readable whole; a body an earlier step wrote comes with no length on a GET, and with the client's old `Content-Length` on a POST. So the policy reads a body as it is: only a request whose headers declare no body and that reads as the text `null` has none | A step that reported the headers and body after a chunked POST, and after an earlier step wrote a body on a GET and on a POST (`context.set` and `body.write`) |
| **G20** On the response leg, a step that throws (in its own code or in a callback) gives the client 500 "Internal Error" in IBM's error JSON with the message's headers as they were (the reply's own, unless the step removed them); a reject no catch takes gives the message's status (the reply's, unless the step set one), reason and headers with IBM's error JSON. Either way nothing of the reply's body reaches the client, and the post-flow doesn't run. A reject a catch takes gives the client the message as the step wrote it, and the post-flow runs | A step after an invoke to a stand-in backend, in each way; the client checked for the backend's reply |
| **G21** An invoke whose output is a variable leaves the message as the client's request: its headers (`Authorization` included), its body read empty, and no `message.status.code`; the reply's status, headers and body are in the variable. With nothing moving the reply into the message, the client gets its own request headers back. So a response step that finds no status in the message refuses (as configuration) and rejects | A step after such an invoke reported the message and the variable |

## The policy's files (17 November 2026)

| Claim | How it was measured |
|---|---|
| **P1** DataPower's own export of the assembly function, with its referenced objects and files, holds four objects (the assembly function, its assembly, rule and GatewayScript action) and only the script the configuration names. `policy/build_udp.py` adds the three modules the script loads with a relative `require`, each listed with DataPower's hash (base64 of SHA-1), and puts all four in a folder named after the objects (`local:///prisma-airs_1.0.0/`, or a catalog-scoped build's own name). An import of the built zip into a new domain put the four objects up and the four files in that folder, each the same as its source (SHA-256) | DataPower's Export over REST; the zip built from the files as they shipped that day, imported into a new domain at 12:36 UTC |
| **P2** The final live rows of that day ran exactly the files as they shipped then: the built zip was imported over the test domain's policy objects, and on DataPower the GatewayScript action named `local:///prisma-airs_1.0.0/airs-apic.js`, with `airs-apic.js` (SHA-256 `f226c13e…`), `airs-core.js` (`f18ea243…`), `airs-streams.js` (`0fbb9a04…`) and `airs-settings.js` (`a3b71464…`) the same as the sources. The files of 19 November: P3 | Read over REST before the rows |

## Live rows on the API Gateway with Bedrock (17 November 2026, 12:31 to 12:36 UTC)

The policy in enforce mode, with a real Prisma AIRS key and profile, as an assembly function called three ways, on
the files as they shipped that day (P2). An earlier version of the policy gave the same results at 10:25 to 10:28 UTC.
The rows were run again on 19 November (N5 below), and on 17 December on the policy as it ships (N10).

| Claim | How it was measured |
|---|---|
| **R1** **Steps in an API's assembly, with a catch.** The DataPower integration's 30 live rows: boto3 `converse`, `converse_stream`, `invoke_model` and `invoke_model_with_response_stream` (allowed, request blocked, reply blocked, a tool result with the card blocked); the Anthropic SDK (allowed, request blocked, a streamed reply blocked, a stream allowed); the OpenAI SDK on `openai.gpt-oss-20b-1:0` (allowed, request blocked, a streamed request blocked); refused before any scan (duplicate JSON keys, a gzip request, a double-encoded model id); an ARN model id and a Bedrock 4xx passed with Bedrock's own answers; a SigV4-signed client failed (`InvalidSignatureException`: the gateway changes the host it signed); MCP (`tools/list` and `tools/call` allowed, a tool call with the card blocked as JSON-RPC `-32001`, a tool result with the card blocked in an SSE reply, a GET answered 405 with `Allow`, a notification's 202). Every block was in the client's own format; the blocks the rows read headers for carried `x-airs-blocked`, `x-airs-kind`, `x-airs-category` and `x-airs-scan-id`, and the refusals before any scan `x-airs-blocked` and `x-airs-kind`: **29 of 30**. The 30th, an unknown Bedrock operation, gets the gateway's own 404, because the API doesn't declare that path: it never reaches the policy or Bedrock | The integration's live check script against the API |
| **R2** **Global pre-flow and post-flow** (`blockAnswer: error` in the pre-flow, no catch) around an API without the steps: the same 24 rows, without MCP. Allowed calls and blocked replies as in R1, in the client's format; refusals before any scan as 403 with `x-airs-blocked` and `x-airs-kind`. Blocked requests (boto3, the Anthropic and OpenAI SDKs) as 403 in IBM's error JSON holding the policy's message: each SDK raised its permission error. With no catch in the pre-flow the API doesn't run (G13), so these requests never reached Bedrock | The same script |
| **R3** **An OpenAI-style API:** an OpenAI chat completions API at base path `/v1`, the two steps around a plain invoke to Bedrock's OpenAI-compatible endpoint (standing in for `openai-invoke`): allowed, request blocked, a streamed request blocked, a stream allowed, and a reply the model was asked to fill with the card, blocked: **5 of 5** | The OpenAI SDK |
| **R4** **Masking** (`applyDlpMasking: true` on both steps): the card in a request was forwarded masked (the log recorded the mask decision, and the model's reply carries no card); the card in a reply reached the client masked; a streamed reply with the card was blocked, never rewritten; an MCP tool result with the card was blocked, never masked: **4 of 4** | boto3 and raw MCP |
| **R5** **A chunked request** (no `Content-Length`; G19): an allowed prompt reached Bedrock and got the model's answer, and a prompt with the card was scanned and blocked: **2 of 2** | Raw HTTPS with chunked encoding, on a Converse path |
| **R6** **Logs:** all 101 lines the policy wrote in these runs held `dp_transaction_id`; none held the test marker, the card number (spaced or joined), `x-pan-token`, a Bedrock key, `Bearer`, `Authorization` or the Prisma AIRS key | The domain's log file searched after the runs |

## Live re-check (19 November 2026)

The policy as it shipped that day, built with `policy/build_udp.py` and imported over the test domain's policy objects on the
same DataPower (P3), the same clients and models, between 08:36 and 09:02 UTC, the log search after the last call. Since 17
November the scanning core reads names that differ only in letter case, documents given by reference, a Prisma AIRS 400
about the profile and a reply that can't be read; and the response step's handling of a reply with no body changed after
the first rows of this run (N1). The policy's rows used the same key and profile, in enforce mode unless a row says
otherwise; rows that needed a particular reply called a stand-in backend that answers as the row asks. The only test
content: the marker and the standard Visa test card number.

| Claim | How it was measured |
|---|---|
| **G22** A step after the invoke sees no `Content-Length` and no `Transfer-Encoding` in the message's headers on the reply to a GET or a POST, whether the reply has a body (216 bytes of JSON) or not (a 204, a 202, a 200 with `Content-Length: 0`, with a JSON type or without); only the reply to a HEAD keeps its `Content-Length`, as the backend sent it (0 or 76). Every reply has a body object: `readAsBuffer` gives the reply's bytes, an empty buffer with no error for a reply with no body, and nothing at all (`null`, no error) for the reply to a HEAD. The client gets the backend's status and no body: a 200 or 202 on chunked, a 204 and the reply to a HEAD with neither header | A step after an invoke to a stand-in backend reported the headers it saw and what it read, for ten replies; a client read what reached it |
| **P3** These rows ran exactly the files of that day: the zip built from the sources was imported over the test domain's policy objects at 08:35 UTC, and again after the change of N1 at 08:53 UTC, the script cache flushed each time. On DataPower the GatewayScript action named `local:///prisma-airs_1.0.0/airs-apic.js`, and the four files were the same as the sources (SHA-256): `airs-apic.js` `8de66768…` after the change (`537fcd8c…` before it), `airs-core.js` `1719ad6c…`, `airs-streams.js` `87fe8eb3…` and `airs-settings.js` `1822fb48…` (changed for one run of N3, then put back and read back). The assembly function declares ten properties: `allowDocumentReferences` is new | Read over REST after each import, and again after the last row |
| **N1** A reply with no body reaches the client as the backend sent it: the same status, no body, no `x-airs` header. A 204, a 202 and a 200 with `Content-Length: 0` (with a JSON type and without) from a stand-in, the MCP test server's own 202 to `notifications/initialized` (on its JSON and its event-stream endpoint), and the reply to a HEAD (a 200 whose headers give 76 bytes); behind the MCP steps (a notification, a HEAD) and the LLM steps (a GET, a Converse call, a HEAD), in enforce and in monitor mode: 15 of 15 in each, each logged "a reply with no body passes" ("the reply to a request with no body passes" after a request with none), none as a gap. Before the change, at 08:46 to 08:48 UTC, a 200 with no body was refused in enforce mode behind the MCP steps (403, JSON-RPC `-32001`) and after a Converse call (the Converse refusal), and so was the reply to an MCP HEAD (403); in monitor mode these went on, logged `gap_unenforced`. The policy looked for `Content-Length: 0`, which G22 shows a step never sees. The response step now tells the core that a reply read whole with no bytes, or the reply to a HEAD read as nothing, has no body; a reply whose read fails is still refused | 15 calls in each mode, before and after the change: 13 to a stand-in, 2 to the MCP test server; each call's log lines read by its request id |
| **N2** A member the readers read, present only in another letter case, makes a message one the policy can't inspect: a chat request whose message holds `Content` and no `content` is refused before any scan, the reason naming it ("a member name differs only in letter case: Content"), and so is a Converse request; a chat reply holding only `Content` (from a stand-in) is withheld for the same reason, after its request was scanned and allowed | One call each; the log lines read (no scan for the two requests) |
| **N3** Documents and files given by reference are refused before any scan, and still with `onScanError: 'allow'` and `failOpen: true` in the settings file (the policy has no property for either): a chat file part's `file_id`, Mistral's flat `{type: file, file_id}` and the typeless `{file_id}` (Bedrock's OpenAI-compatible endpoint), and a Converse document, video and audio in Amazon S3 (boto3). With the property `allowDocumentReferences: true` on the request step they go on, the request scanned with the reference; Bedrock then answered each with its own 400, which the response step let through unscanned, as any non-2xx reply. A Converse image in S3 follows `onScanError` instead: refused by default, passed unscanned with `onScanError: 'allow'` and `failOpen: true`, still refused with `allowDocumentReferences: true` | The seven calls three times: the files as shipped, the settings file with those two values (then put back), and the property on a request step; each call's log lines read by its request id |
| **N4** A request the request step answered keeps its answer when a response step runs after it. With the request step in an API's assembly (and its catch) and the response step in the collection's post-flow, which runs after the catch answered (G13): the card in a boto3 `converse` call got the block with its scan ID, in the text and in `x-airs-blocked`, `x-airs-kind`, `x-airs-category` and `x-airs-scan-id`; the response step ran on that answer and let it go on as written, logged "the request leg answered", as it did for N3's refused image in S3 there. An allowed call's reply was scanned in the post-flow | Two calls, the log lines read; N3's third run |
| **N5** The rows of 17 November, again on this policy: R1 (29 of 30; the 30th the gateway's own 404, as before) and R2 (the same 24 rows, each as before), both on the files before and after the change of N1; R3 (5 of 5), R4 (4 of 4, masking on, then off again) and R5 (2 of 2) after it. Every row as on 17 November; replies with a body still scanned (the reply blocks as before) | The same scripts; R1 and R2 compared row by row with 17 November's (none differs) |
| **N6** One log line per step again: of the 340 lines the policy wrote in these runs, none lacked `dp_transaction_id`, and none held the test marker, the card number (spaced or joined), `x-pan-token`, a Bedrock key, `Bearer`, `Authorization` or the Prisma AIRS key | The domain's log file searched after the runs; the Prisma AIRS key compared on the host, never printed |

## The policy as it ships (17 December 2026)

Reviews before publication changed the policy's files. `airs-core.js` and `airs-streams.js` are the DataPower
integration's, unchanged ([its own rows](../datapower/VERIFICATION.md#the-package-as-it-ships-17-december-2026)). The files
in this folder were imported into the same DataPower (as the zip `policy/build_udp.py` writes, read back byte for byte the
same), and the rows above run again on them (N10), between 15:54 and 16:34 UTC, with the same clients, key
and profile as on 19 November. These rows were added:

| Claim | How it was measured |
|---|---|
| **N7** After a block, with a catch that calls another backend, the response step in the collection's post-flow finds that backend's reply in the message and scans it: a reply carrying the card is withheld, a clean one passes | Two calls; the other backend a stand-in |
| **N8** Replies whose text is where a reader could miss it: in a guardrail's trace (Converse, ConverseStream, InvokeModel and its stream), in an item that a Responses stream's final event leaves out, in a `program_output` item, in `reasoning_details` and in a `connector_text` block, both also in pieces that split the card; in a tool call's arguments that write its digits as `\uXXXX` escapes, or that have it right after a line break; in an MCP tool's JSON answer, right after a line break; in the error that ends a chat stream or a ConverseStream. Each is withheld when that text holds the card, and passes when it doesn't. A stream of 20,000 annotations gets its answer in under two seconds (a refusal: its text is over `maxScanChars`), and one of 11,000,000 characters is refused as too large | 39 calls to a stand-in backend, with real Prisma AIRS verdicts |
| **N9** Refused before any scan: a Responses request with a shell tool's file ids, with a code interpreter's in an `additional_tools` item, and with a sound given by file id; a Converse document in Amazon S3, with JSON-RPC members beside the body too. The card inside a text document of such a body is found and blocked | 6 calls |
| **N12** Requests whose card stands where a reader could miss it: written in escapes in a tool message, in a role, in `documents` beside the messages, in a csv document in UTF-16, in a user turn's reasoning; right after a line break in a tool's JSON answer, in an MCP call's argument, and in JSON inside that argument. Each is blocked before the backend; without the card the request goes on. A tool's answer with a malicious URL written as PHP's JSON writes it (`https:\/\/`) is blocked too, and so is a text file with the card given as a data URL with a space before `base64`, and a tool's answer with the card right after `grep`'s colour codes, with its first group alone in such a colour, or, in an MCP call's argument, with each group in one. A picture of 120 kB as a data URL in an MCP call's argument goes on, and with an instruction written into the middle of its base64 it is blocked | 16 calls |
| **N13** A mask changes the masked text and nothing else: a body with a whole number above 2^53 and spaces of its own reaches the backend as it was sent, but for the card; so do a text with two cards and an escaped line break after them, and one with a terminal's colour code right behind the card. An offer of HTTP/2, `Accept-Encoding` and an upgrade to a WebSocket don't reach it: the gateway itself takes the `Upgrade` header off, and the request goes on as an ordinary one | 5 calls, masking on; the stand-in backend shows the last request it got |
| **N10** The earlier rows again: R1 (29 of 30, the same one by design: a path the API doesn't declare gets the gateway's own 404), R2 (the same 24), R3 (5), masking (4, then off again), a chunked request (2), N1 (15 calls in each mode), N2 (3), N3 (7 calls on each of three setups) and N4 (2): every one as before. | The same setups as on 19 November |
| **N11** One log line per step again: of the 343 lines the policy wrote in these runs, none lacked `dp_transaction_id`, and none held the test marker, the card number (spaced or joined), `x-pan-token`, a Bedrock key, `Bearer`, `Authorization` or the Prisma AIRS key | The log searched on the host after the last call |

The files these rows ran on, by the first eight characters of their SHA-256: `airs-apic.js` `52e0e687`, `airs-core.js` `f60f2ce4`,
`airs-streams.js` `bad82134`, `airs-settings.js` `d1816a13`.

## The offline suites

`node test/run.js` runs three suites in plain Node, with no packages and no network: the scanning core (865 cases), the
stream codec (341) and the API Gateway glue (152). The glue runs in a stand-in of the API Gateway that does what G2 to
G5, G7 to G10, G13, G14, G16 and G18 to G22 describe; 28 of its cases each break one of the glue's rules in a copy of
the glue and check that the suite catches it (for example: the client's headers not removed before an answer, a
reject on the reply step, the `client:` prefix dropped, a chunked request's body dropped, the leg read from the
message's status, a reply read with no bytes taken for one with a body). Offline cases, not run live on the API
Gateway: names that are the same once ASCII letters are lower-cased and U+017F, U+212A, U+0130 and U+0131 are read as
s, k, i and i count as duplicate keys (N2 ran a member present only in another letter case); a request that gives a
document by reference and also holds another part the step can't read goes as that part does; a Prisma AIRS 400 about
the profile is a configuration refusal naming `currentProfile` (`toolProfile` for an MCP tool event when that is set),
which the DataPower integration ran live with the same core (`../datapower/VERIFICATION.md`, N4); a reply whose read
fails is refused, unless the request step answered the client, whose answer then goes on (no read failed in N4, or in
any other row of 19 November).

## What was not measured

- **API Connect itself.** Uploading the policy (as a gateway extension, a DataPower import or a catalog upload), creating
  and designating global policies, catalog properties and their `$(...)` substitution when an API is published, and the
  AI policies (`openai-invoke` and the others). The policy's YAML, the global policies and the examples are written from
  IBM's API Connect 10.0.8 documentation. The rows above ran the policy as DataPower objects configured directly: an
  assembly function called from an API's assembly, and from a collection's pre-flow and post-flow. That API Connect
  configures a user-defined policy and a global policy the same way is from IBM's documentation and DataPower's
  configuration reference.
- **Whether `openai-invoke` reads a request body a step before it rewrote.** Not documented, so the README says to keep
  masking off on AI APIs.
- **A default catch in a global pre-flow.** Only a catch for the name was run (G13); that a default catch takes the
  block too is from IBM's catch reference, which leaves out only three named errors.
- **MCP behind the global policies**, and **HTTP/2 clients** (the front side took HTTP/1.0 and 1.1).
- **A reply read that fails** on the API Gateway: no read failed in the rows of 19 November (G22), so the policy's
  answer to one is tested offline only.
- **The DataPower Nano Gateway and API Connect SaaS Standard**, which don't run GatewayScript, and other DataPower
  versions.
