# What was measured, and where

The steps have been tested offline only: the rules and the two steps under LuaJIT, against a stand-in for Nano's
LuaScript API as IBM documents it; the build and the project check under Python; and the built resources through IBM's
own API Studio CLI and into its API Manager, up to the point where a catalog needs a Nano Gateway. Nothing has run on a
live Nano Gateway yet. The checks that will measure how Nano behaves are listed under
[Live checks](#live-checks-pending); until they have run, the README marks what depends on them with the check's number,
such as (N4).

## Environments

- **Lua:** LuaJIT 2.1 on macOS. Nano's LuaScript is Lua with the 5.1 library and LuaJIT's extensions (IBM doesn't
  publish its version), so the steps keep to Lua 5.1.
- **Python:** Python 3, standard library only.
- **IBM API Studio CLI:** `@apistudio/apim-cli` 12.1.23.
- **IBM API Manager:** an API Connect SaaS trial, on 17 December 2026, with no gateway.
- **Nano:** its LuaScript API as IBM documents it for API Connect 12.1.1. No live gateway.

## The offline suites

Run them from this folder, with no network and no packages:

```bash
luajit tests/run.lua
python3 -m unittest discover -s tests -p 'test_*.py'
```

The Lua runner exits non-zero on any failure. The Python tests that run Lua need `luajit` on the PATH, and are skipped
without it. Results on these files:

- Lua: `177 passed, 0 failed`, with the JIT on and with it off (`luajit -joff tests/run.lua`)
- Python: `Ran 70 tests`, `OK`

| Suite | What it covers |
|---|---|
| `test_json.lua` | The steps' own JSON reader and writer: duplicate names after letter case is folded, Unicode, depth, numbers as JavaScript writes them, byte ranges for exact masking, bounded cost (a body may hold at most 100,000 values, and at most 1,000 very large or very small numbers) |
| `test_settings.lua` | Settings read strictly: defaults, letter case, limits; a bad value refused, naming only the setting; no host but Prisma AIRS's |
| `test_read.lua` | What each leg reads, members it has no name for included, and what it leaves out (ids, a provider's notes, counters, encrypted values); the bodies it refuses: unreadable, reading as nothing, too large (a part's JSON written only as far as the scan reads), another API's, a name only in another letter case (escaped in the reason when not ASCII), a document given by reference in each form, Mistral's file part and Gemini's cached content among them (a URL read as a URL parser reads it, a data: URL too), a content part with no type; monitor mode scanning a request that holds one of these; Prisma AIRS's limits in UTF-8 bytes, for names and for each prompt or reply; text and binary media types, Office files among the binary ones, and an audio part's bytes; the time and memory that costly bodies take |
| `test_as_received.lua` | The scan reads what the model or the client reads: a sentence where a word belongs, members of another type, escapes in JSON (line breaks, slashes, `\uXXXX`, JSON inside JSON), a terminal's codes (inside a number too), UTF-16 and UTF-32, text files in base64 however loosely their `data:` URL is written, the words a file's base64 spells where a model is shown them, long numbers, documents and chat templates; masks in such texts, beside a code or an escape too; replies outside 2xx that carry text of the model's; a WebSocket refused and an offer of HTTP/2 let through; time that grows with the size of a body and not with its square |
| `test_every_member.lua` | 36,000 random messages, replies and error replies with a marker somewhere in them, as a word, in a sentence, right after a line break or a colour code, as a member's name or as a card number: the marker is in the scan as the model reads it, or the body is refused. The only exceptions are what the README lists as left out. No refusal or log line repeats it |
| `test_decide.lua` | Prisma AIRS's answers (a profile it can't find, and a refused field of the scan request itself, included), the decision, exact masking, refusals and the log line |
| `test_steps.lua` | The two steps against the stand-ins: every outcome, the key only in the scan's header, a scan Invoke that fails, monitor mode with a document given by reference, and what the request step takes off the request (`Accept-Encoding`, an offer of HTTP/2) |
| `test_stub.lua` | The stand-ins themselves |
| `test_build.py` | The build: every resource, the example's product and plan, monitor builds, options, bad settings and names that are no setting, the key never taken, the built Lua run as a step |
| `test_check_project.py` | The project check: the example passes; steps missing, out of order, edited or rewired fail, and so do a step that can end the call before the reply is scanned, a model call that takes another message, and two resources with one name; what it can't judge is a warning; files it can't read, and a folder with no API, are never a pass |

**The stand-ins.** `tests/nano_stub.lua` follows IBM's documentation of Nano's LuaScript API: `context` (`get`, `set`,
`get_message`, `create_message`, `run_action`), messages (status, case-insensitive headers, body) and `console`. Where
IBM leaves Nano's behaviour open, it can play each possibility, and the tests try each: `body:read()` handing over
text, a parsed table, a buffer, nothing, or an error; a scan Invoke that fails, writes no answer, or answers with no
status; `console` formatting at its strictest. `tests/fake_airs.lua` records the scan message a step built and answers
as Prisma AIRS's sync scan API does. The suites pin down what the steps do in each case; which case is Nano's is what
the live checks measure.

## IBM's API Studio CLI

Run on a project holding the built resources and the example API, once from an enforce build and once from a monitor
build:

| Command | What it checks | Enforce build | Monitor build |
|---|---|---|---|
| `apic build <project> --localDir <folder> --output <zip>` | The project builds into an archive | `Build completed successfully!` | `Build completed successfully!` |
| `apic lint <project> --localDir <folder>` | IBM's lint rules for API Studio resources | `No errors or warnings found` | `No errors or warnings found` |
| `apic validate-project <project> --localDir <folder>` | IBM's validator for the resources' gateway type, `nano` | `PASSED` (`Successful: 1`, `Failed: 0`) | `PASSED` (`Successful: 1`, `Failed: 0`) |
| `python3 tools/check_project.py <project folder>` | The steps, in order, in every API | `protected`, with a warning: the key is still the placeholder | `protected`, with that warning and one per guard: in monitor mode a failing step lets the call go on |

`validate-project` also printed a `Failed to filter assets: The "path" argument must be of type string ...` line on
every run, from the CLI itself; the validation result is the one in the table.

`<folder>` is the folder that holds the project folder. IBM's validator requires a TLS client profile on every Invoke to
an HTTPS URL ("When using HTTPS URL, tlsClientProfile is mandatory"), so the build names one on the Prisma AIRS Invoke
and on the example's model Invoke: `tls-client-profile-default:1.0.0`, or another with `--tls-client-profile`. Which
profile a Nano needs to reach Prisma AIRS is check N2. These commands show the resources are well formed for Nano, not
that they run.

## IBM's API Manager

On 17 December 2026 the example project (with the placeholder in place of the key) was built with `apic build` and sent
to a catalog of an API Connect SaaS trial, to be staged. API Manager's only objection was that the trial has no Nano
Gateway:

```text
HTTP 400
The product 'chat-product:1.0 (chat-product)' cannot be 'staged to' the 'sandbox' 'catalog' because the product requires
a 'DataPower Nano Gateway', and no gateway service of this type is configured in the catalog settings.
```

So the project is accepted up to the point where a catalog needs a Nano Gateway. Nothing was published, and nothing ran.

## The size limits of Prisma AIRS

Measured with direct calls to its US scan API on 8 and 11 December 2026, with no gateway between: an `app_user`,
`app_name` or `ai_model` over 100 UTF-8 bytes gets HTTP 400 (`app user name too long`, `model name too long`), and so
does a prompt over 2,097,152 UTF-8 bytes. The steps keep within these limits, and hold the agent id and version to 100
bytes too. The tests use those answers.

## The same rules as the DataPower package

On 17 December 2026, 500,000 random chat completions bodies (requests, replies and error replies) were run through the
core of these steps and through the DataPower package's. Each held a marker somewhere: a word, a sentence, a card
number, a member's name, a text right after a line break or a colour code or in escapes, a text file in base64, or words
that the base64 of a picture spells. Whatever the DataPower package scans, these steps scan too, or refuse.

Another 96,000 random texts held a terminal's codes, escapes and card numbers, most of them with something to mask. Both
cores wrote the same scan text, except that in 77 of them the DataPower package puts a space before a backslash where
these steps don't. They wrote the same masked bodies, and refused the same texts.

Where they differ, these steps are the stricter side. They refuse a content part with no `type`, a number where a
content belongs, an error reply that names a member twice, and a GET for stored completions, which has no body and whose
method a Lua step can't see. They also scan a few things the DataPower package leaves out, such as a single word in
`chat_template_kwargs`.

## Live checks: pending

Not run yet: each needs a live Nano, with a small test API whose Lua step reports what it saw. Until then, what these
checks cover is to be confirmed on a live Nano.

| # | Check | What depends on it |
|---|---|---|
| **N1** | A Lua step can run an Invoke through `context:run_action`, with a message it built (headers and body) as the input and a separate output message it then reads; what `run_action` returns; a message the request step created, read again by the reply step. And what the API's own Invoke sends the model: the client's `Authorization` header passed on, and no `Accept-Encoding` or `Upgrade` of its own | Every scan; the prompt the reply step scans with; the model's key; replies the reply step can read |
| **N2** | The Nano Gateway reaches the Prisma AIRS host over HTTPS, with or without the catalog's TLS client profile, and how long a scan takes | Every scan; the TLS client profile the build names |
| **N3** | What a Lua step sees when Prisma AIRS answers 400, 401, 403 or 5xx, or is unreachable or slow: an error the step catches, an error the guard catches, or a status in the output message, with and without the Invoke's `statusException` | The failure, refused and configuration outcomes, and what `failOpen` can pass |
| **N4** | How a call is stopped with a chosen answer: the request step writes the response, and the stop step's If (on the `x-airs-blocked` header, or the `prismaAirsStop` variable) runs Return, with level -1; what the client receives, HTTP 403 included; the Throw alternative. And the reply step's answer written over the model's reply | Every refusal |
| **N5** | What the client sees when a Lua step fails uncaught, and when its guard catches the failure | The guards' 503 |
| **N6** | The key reaching the Lua step from the Set policy, and whether a Nano secret can feed it | The key |
| **N7** | What `body:read()` hands a Lua step, for a body Nano has not loaded too; that `body:write()` replaces the body Nano sends on, with a `Content-Length` that fits it; Nano's json library on arrays, empty objects, null and Unicode (the steps use their own JSON reader and writer either way) | Masking, duplicate names, empty lists |
| **N8** | A streamed reply from the model: what the reply step sees | Streaming |
| **N9** | Body size limits on requests and replies | Large prompts and replies |
| **N10** | Where the steps' log lines appear, and that they can be read | The logs |

## What was not measured

- Any live Nano Gateway: IBM's SaaS, a Nano you run on Kubernetes, other Nano versions.
- The outcomes through a gateway, with a real model and Prisma AIRS: allow, block on the request and on the reply,
  masking, refusals, monitor mode, and the logs. [ACCEPTANCE.md](ACCEPTANCE.md) lists them as a checklist for your own
  Nano.
- IBM DataPower Interact Gateway, and Nano's own AI policies as the model step.
