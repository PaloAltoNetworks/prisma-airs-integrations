# Unit tests for the PANW-AIRS SharedFlow

This suite runs the SharedFlow's own XML and JavaScript in an offline emulator of Apigee, with no network. Each case checks one of two things:

- which text of a request or a reply reaches the Prisma AIRS scan;
- what the flow does with a Prisma AIRS reply recorded from a real tenant.

---

## Running

From the `sharedflow-v3` folder:

```bash
node test/run.js --v3
```

| Command | What it runs |
|---|---|
| `node test/run.js --v3` | Every case's v3 expectation, against this folder's bundle, `PANW-AIRS/sharedflowbundle/` |
| `node test/run.js` | Every case's V2 expectation, against V2's bundle in `../sharedflow/PANW-AIRS/sharedflowbundle/` |
| `node test/run.js --v3 --only A01` | Only the cases whose label is exactly `A01` (any label works, such as `MS-batch`) |
| `node test/run.js --v3 --file 30-verdict-and-config.js` | Only the cases in one file of `cases/` |
| `node test/run.js --v3 --auth=bearer` | Every case again in bearer mode (v3.1): the config map holds an OAuth token and `airs_auth_mode=bearer`, no key. Cases about the key itself (`apikeyOnly`) or about the mode (82's) are left out and counted |
| `node test/debug.js "<part of a title>" v3` | One case, by part of its title, with what each leg scanned, its route, its refusal message and any script error (`v2` for V2's bundle) |

The suite needs Node.js only: no packages, no cloud account and no Prisma AIRS key.

It prints one line per case, `PASS` or `FAIL`, with the case's label and title, and under a `FAIL` what went wrong. The last line counts the passes, the failures, and the cases with no expectation for that bundle:

```text
v3: <n> pass, 0 fail
```

The exit code is 0 when every case passes, 1 when a case fails, and 2 when the bundle isn't found.

**On V2,** a case passes when V2 shows the defect the case describes. A clean run on V2 therefore shows that the suite can see each defect it tests, and the same cases passing on v3 show the defects fixed.

**On v3,** three more rules apply:

- **Variable names:** the harness throws on any flow variable whose name extends another, in either order. Apigee silently drops such a variable (L6), so v3 must never set one. V2 runs under Apigee's own rule instead, where the variable is dropped.
- **One credential, never outside `private.`:** every call to Prisma AIRS carries exactly the run's credential: `x-pan-token` with the key, or with `--auth=bearer` `Authorization: Bearer` with the token, never both. Neither shows in any variable outside `private.`, any header or body of a message not named `private.*`, or any log line, searched by substring (`secretLeaks` in the harness). 82's cases check their own.
- **No silent leg:** each leg, and each run of `setup.runs`, must end with a scan, a refusal, or a pass on an explicit route. One that ends with none of them fails its case, unless the verdict cache answered every scan it made (phase 3), judged by its own counts, read when it ends.

---

## The harness

`harness/apigee.js` is an offline Apigee for SharedFlow bundles. It runs:

- the steps of `sharedflows/default.xml`, in order, with their conditions;
- each policy from its own XML: JavaScript (`IncludeURL`, `ResourceURL`, `Properties`, `timeLimit`, `continueOnError`), KeyValueMapOperations, AssignMessage, ServiceCallout, ExtractVariables, RaiseFault, MessageLogging, LookupCache and PopulateCache;
- one cache store per case, which `setup.cache` can fill first, shared by every leg and run of the case, as the environment's cache is shared by every proxy (L19);
- flow variables, with the rules measured on Apigee;
- messages, with headers, content, status, verb and path;
- a ServiceCallout that records each request it is sent and answers from the case's responder, never from the network.

`harness/xml.js` reads the bundle's XML. Anything it doesn't understand stops the run, so a bundle never runs half-read. `harness/replies.js` loads the recorded replies.

Each case runs the legs it names on one flow: the request leg with `type=user-prompt`, then, unless the request leg stopped, the reply leg with `type=response-prompt`. A case with `setup.runs` runs the SharedFlow once per entry instead, in order, each with its own leg and parameters, as a flow hook's run and a proxy's FlowCallout share one exchange. The config map holds a test key and the profile name `PROFILE_NAME` (with `--auth=bearer`, a test token and `airs_auth_mode=bearer` instead of the key). An absent entry empties the variable it is read into, as Apigee does (L26), and `setup.kvmFails` stands in for a config-map step that fails as a whole.

The harness runs the JavaScript in Node.js, not in Apigee's Rhino engine, and doesn't model everything a runtime does. [VERIFICATION.md](../VERIFICATION.md) records what a live Apigee did.

---

## Recorded replies

`fixtures/airs/` holds Prisma AIRS replies recorded from a tenant, one per file. Each file has:

- `what` the scan was, and `recorded_utc`, when it ran;
- the HTTP `status`, the time in `ms`, and the shape of the `contents` sent (`request_contents_shape`);
- the `body` as Prisma AIRS sent it, with the profile id and name, the scan id, the report id, and the transaction, session and `tr_id` values replaced by placeholders.

The recordings cover:

- allows for a harmless prompt, a harmless prompt and reply, and a harmless MCP tool call;
- blocks for the standard Visa test card number, 4111 1111 1111 1111, in a prompt, a reply, an MCP tool's input and its output, and in the second of two prompt entries (K3);
- a block of 100,000 characters of harmless text (L11);
- blocks that carry a masked copy, recorded for the exact scan text each masking case sends, V2's and v3's;
- error answers: HTTP 400 for a prompt over 2,097,152 characters (L10), for a 101-character `transaction_id` (L12), and, v3.2, for an `app_user` of 101 UTF-8 bytes and an `ai_model` of 101 characters (K10); and HTTP 403 for a wrong key.

Every prompt is harmless: plain questions, filler text and the test card number.

**Each case names the reply its scan gets:**

- `R.answers('allow-prompt', 'block-dlp-response-masked')` answers the first scan with the first recording and the next scan with the second; the last one repeats.
- `R.noAnswer()` gives no answer at all, as a time-out or a refused connection does (L10).
- `R.status(code, body)` gives a bare status and body, such as an HTTP 500 or an HTML page.
- `R.asAllow(name)` gives a recorded block with its action set to allow, standing in for a profile whose sensitive-data action is allow. It is marked synthetic.
- A few cases build an answer that no tenant gives on demand, such as an allow that reports a detector error, often by changing one field of a recorded reply, or by covering the test card in the text the scan was sent (87). The cases call such answers synthetic.

The harness never decides a verdict. The SharedFlow's own verdict step reads whatever reply the case names.

---

## Case labels

Each case has a label (`finding`) and a title. The label says where the case comes from.

| Label | Meaning |
|---|---|
| `A01` to `A39` | A finding about V2, defined in [MIGRATION.md](../MIGRATION.md#the-findings-a01-to-a39). The case's V2 expectation shows the defect on V2's bundle; its v3 expectation shows it fixed. |
| `MS-*` | A behaviour ported from the tests of this repository's MuleSoft policy. Many titles name the MuleSoft test or source line they port. Where v3 differs from MuleSoft on purpose, the case holds v3's rule and its title says so |
| `GATE-*`, `FIX-*` | Written by reviews of v3, each for a finding of the review. The case failed until the fix and passes now |
| `GUARD-*`, and labels with a `G` number such as `GATE-COV-G01` or `FIX-C-G01` | Guards from the same reviews: they passed when written, and pin behaviour that must not change |
| `GATE-OWN-*` | Guards for the parts of the reviews' fixes that no other case pinned |
| `LEG-*`, `EMPTY-*` | `type` checked against the leg the step runs on, and a 2xx reply that says it has no body. `LEG-1` to `LEG-3` show the V2 defect on V2's bundle; the `G` cases are guards |
| `SIZE-*` | The size limit's default, 100,000 characters, and the newest-part scan a proxy for Claude Code uses |
| `P2-*` | Phase 2, MCP completely: batches member by member, the scan slots, reply arrays, `mcpBatchLimit`, `allowOpenStreams`, and a `tools/list` tool event past the size limit. Cases ending in `g` are guards |
| `P2GATE-*` | Written by the review of phase 2, each for a finding of the review. The case failed until the fix and passes now. Titles that start with "Guard" passed when written and pin behaviour that must not change. `P2GATE-NON2XX` was first deferred with A31; A31's MCP half then moved into phase 2, and its cases now hold MuleSoft's rule |
| `P2FIX-*` | Written while fixing the phase 2 review's findings: defects found on the way, and guards for parts of the fixes that a mutation check showed no other case pinned |
| `P2FR-*` | Written by a review of those fixes, for closure and new holes (`P2FR-C-*`) and for Apigee's behaviour and regressions (`P2FR-R-*`). The case failed until its fix and passes now; titles that start with "Guard" pin the fixes |
| `P2NON2XX` | MCP replies outside 2xx, moved into phase 2: a body that can be read is scanned whatever its status, and one that is empty or not JSON passes, logged. Each case failed until the fix; titles that start with "Guard" pin what must not change, such as an LLM reply outside 2xx still passing (A31, phase 3) |
| `P2NR-*` | Written by a review of that change, each for a finding of the review. The case failed until its fix and passes now; titles that start with "Guard" were written with the fixes and pin their other side |
| `P3-MON`, `P3-RETRY`, `P3-BRK`, `P3-VC`, `P3-HOOK` | Phase 3: monitor mode, the retry, the circuit breaker, the verdict cache and flow hooks, each from MuleSoft's rule and tests where it has them. Each case failed until its code; titles that start with "Guard" pin what must not change |
| `P3GATE-COV-*`, `P3GATE-APIGEE-*`, `P3GATE-CONF-*`, `P3GATE-CRIT-*`, `P3GATE-FIX-*` | Written by the review of phase 3, each for a finding of the review, and by its fixes. A case failed until its fix and passes now; titles that start with "Guard" pin behaviour that must not change |
| `V32-*` | v3.2: the review of v3.1 (11 December 2026). The letter and number after `V32-` name the finding, as [MIGRATION.md](../MIGRATION.md#v31-to-v32) lists them (`V32-C1`, `V32-D1` and so on), and `SIZE` the per-field byte limit. Each case failed on v3.1 and passes on v3.2; cases whose label ends in `g` are guards that pin what v3.2 keeps |
| `V32G-*` | v3.2: a second review of v3.2 itself, the same day. `V32G-G1`: a 400 for the scan request's own fields is never passed and never counts toward the circuit breaker; `G3`: the `x-` and suffixed text media types; `G4`: the SharedFlow's JavaScript is ASCII only; `G5`: the log note after a byte cut. Each case failed on v3.2 before that review's fixes; cases whose label ends in `g` are guards |
| `V32E-*` | v3.2: the LLM example's path rule, the same day, after a live run on Meta's Muse. `V32E-E1`: the Responses API of Muse and of OpenAI's models on Vertex AI (`publishers/meta/v1/responses` and `publishers/openai/v1/responses`) is forwarded. The cases read the rule, `RF-AirsNotFound`'s condition, from the example's XML and evaluate it for each request, and check that the policy is enabled and answers 404. `V32E-E2` (12 December): the 404's message says `POST` and `/v1/` and names every publisher, method and path the rule forwards, each list in the message equal to the rule's. The case rebuilds the whole rule from its lists, so any change to the rule fails it until the case and the message are updated with it. Each case failed before its fix; cases whose label ends in `g` are guards that pin what the rule forwarded or refused before |
| `V32S-*` | v3.2: the callers' API keys in the two example proxies (14 December 2026). `V32S-S1`: the script writes the key to one `private.` name, which Apigee's Debug view leaves out, and nothing else, and VerifyAPIKey reads that name. `V32S-S2`: the README's Debug mask lists every header the examples read the key from and every name VerifyAPIKey writes the key or the app's secret to (L31). Each failed until its fix; `V32S-S1g` are guards for the order of the headers, the header removed and a call without a key |
| `V321-*` | v3.2.1 (17 December 2026): JSON's escapes are read before a scan. `V321-READ`: in every place v3 makes scan text from, a card right after an escape, or written in `\uXXXX`, stands free: no letter, digit or underscore right beside it. `V321-TEXT`: what exactly is sent. `V321-JOIN`: streams put back together, where texts of different kinds are each a text of their own. `V321-SIZE`: `maxScanChars` counts a text as it was sent. `V321-MASK`: what is written back, and what is blocked. `V321-REASON`: the reasoning members of a Chat Completions message. `V321-CACHE`: the verdict cache's key. `V321-TIME`: time that grows with a text's length. Each case failed on v3.2, those of `V321-TIME` by the time they took; cases whose label ends in `g` are guards |
| `V322-*` | v3.2.2 (31 December 2026): an answer in which a detection failed or timed out. `V322-MASK`: sensitive data alone isn't masked then. `V322-CONTEXT`: a block that names only the prompt doesn't let the reply through then, nor when there is something to mask in the reply. `V322-ALLOW`: an allow with an entry in `errors` is a failure, and with a masked copy it doesn't fail open. `V322-MANY`: a masked copy that names 1,000 places isn't applied. Each case failed on v3.2.1 and passes on v3.2.2; cases whose label ends in `g` are guards and hold on both |

A title that cites a measurement id, such as L1 or K3, refers to a measurement on a live Apigee or Prisma AIRS tenant, defined in [VERIFICATION.md](../VERIFICATION.md).

---

## Case files

| File | Cases |
|---|---|
| `10-request-text.js` | Which text of a request reaches the scan (A01 to A05) |
| `20-reply-and-mcp.js` | Which text of a reply or an MCP message reaches the scan, and the MCP refusal's id (A06, A07, A10, A17, A19, A29) |
| `30-verdict-and-config.js` | What the flow does with a recorded reply or a setting (A13 to A15, A25 to A27, A39) |
| `31-size-default.js` | The size limit's default, 100,000 characters, and a long conversation scanned by its newest 100,000 when `truncationFailClosed=false` (SIZE-1 to SIZE-3) |
| `40-masking-streams-misc.js` | Masking (A22 to A24), event streams (A08, A09, A18, A21, A30), and A11, A12, A16, A28 and A31 |
| `51-ms-request.js` to `58-ms-fixture-cases.js` | The MuleSoft ports: requests, replies, MCP requests and replies, verdicts, settings, integration cases, and cases that needed a reply recorded for v3's exact scan text |
| `91-*.js` to `98-*.js` | The reviews of v3: coverage, failing closed, Apigee's behaviour, conformance, completeness, two reviews of the fixes, and guards for the fixes |
| `60-p2-mcp.js` | Phase 2: batches, the scan slots, reply arrays, the two MCP settings, and a `tools/list` tool event past the size limit (P2-*) |
| `61-*.js` to `67-*.js` | The review of phase 2: coverage and failing closed, Apigee's behaviour, conformance to MuleSoft's rules, completeness (P2GATE-*), the cases written while fixing it (P2FIX-*), and the review of the fixes (P2FR-*) |
| `68-p2-non2xx.js` | MCP replies outside 2xx (P2NON2XX) |
| `69-non2xx-review.js` | The review of that change: `type=both` with a request with no body, an event stream to such a request, and the id of a refused client reply (P2NR-*) |
| `75-p3gate-coverage.js` to `79-p3gate-fixes.js` | The review of phase 3: four reviewers' cases (coverage, Apigee realism, MuleSoft conformance, completeness), and the cases for what their fixes changed (P3GATE-*) |
| `70-p3-monitor.js` to `74-p3-hooks.js` | Phase 3: monitor mode, the retry, the circuit breaker, the verdict cache and flow hooks. The cache and breaker cases fill the cache first and read it back; the hook cases run v3 several times on one flow |
| `80-p3fix-correctness.js`, `81-p3fix-completeness.js` | The review of phase 3's fixes (P3FIX-*) |
| `83-v32-review.js` | v3.2: field limits in UTF-8 bytes and headers read back as UTF-8, an AIRS 400 for the request's own fields, the per-field byte limit, every spelling of a stream switch, escaped duplicate keys, the Responses API's `program_output` and generated images, Office files, Anthropic's `mcp_tool_listing`, the endpoint hosts and the config map default, gated flow hooks, unknown hook settings, and `airs3.blockMessage` (V32-*) |
| `84-v32-gate.js` | v3.2's second review: Prisma AIRS's recorded 400s for an `app_user` and a model name over 100 bytes under `failOpen`, `onScanError` and the circuit breaker, Latin-1 text under `x-` text media types, ASCII-only JavaScript, and the log note after a byte cut (V32G-*) |
| `85-v32-example-paths.js` | v3.2: the LLM example's path rule, read from its XML: the Responses API paths of Muse and OpenAI's models forwarded, and the model calls, methods, projects and other paths the rule forwarded or refused before; and the 404's message, which names every publisher, method and path the rule forwards (V32E-*) |
| `86-v32-callers-key.js` | v3.2: the caller's API key in both example proxies, read from their files: where the script puts its copy, which headers it takes the key from, and the README's Debug mask (V32S-*) |
| `87-v321-escapes.js` | v3.2.1: JSON's escapes read before a scan, on both legs, in MCP and in streams put back together; what is sent, the size limit, masks, the cache key and time; and a Chat Completions message's `reasoning_details` and `thinking_blocks` (V321-*) |
| `88-v322-masking.js` | v3.2.2: a block or an allow that reports a failed or timed-out detection, on both legs, in monitor mode and with `failOpen=true`, and a masked copy with 1,000 places (V322-*) |
| `82-v31-oauth.js` | v3.1, OAuth 2.0 tokens: the mode and where it comes from, the token's rule, one credential on every slot and retry, a rejected token, the cache and breaker keys, the log's `auth`, and leaks (V31-*) |
| `99-leg-and-empty-reply.js` | A `type` that doesn't match the leg, and a reply with no body that says so |
| `_shapes.js` | Request and reply builders the cases share; `CRED`, the credential the cache and breaker keys hash in the run; `credKvm`, which puts a stand-in in the config map entry of the run's credential, so a cut case reaches its cut in either mode; `cutIn`, which checks that a case's stand-in cut the step it is about; and `sameStream`, which compares two re-streamed bodies but for each chunk's `created` time. Files that start with `_` are not case files |

---

## Writing a case

A case is an object in a file under `cases/`:

- `finding` and `title`: its label and what it checks;
- `setup`: the path suffix (`path`), the `request`, the `legs` to run, the settings (`vars`, or `varsFor` per bundle), the reply its scan gets (`airs`, or `airsFor` per bundle) and, for the reply leg, the model's `response`. `params` changes a leg's FlowCallout parameters, as in `params: { response: { type: 'both' } }`; `null` leaves a parameter unset. By default the request leg runs with `type=user-prompt` and the reply leg with `type=response-prompt`. Phase 3 adds `runs` (a list of `{ leg, params }`, run in order on one flow, each optionally with `before`, a function run on the flow just before it; the result is `r.runs`, each with its own log `lines`), `kvm` (more config map entries, such as `airs_hook`), `cache` (the cache store's entries before the case) and `beforeResponse` (a function run on the flow between the legs);
- `v2` and `v3`: functions that take the result and return `true`, or a sentence that says what went wrong. A case without one of them is skipped on that bundle.

Use harmless content only: plain sentences, the marker `AIRSV3-MARKER`, and the test card number.
