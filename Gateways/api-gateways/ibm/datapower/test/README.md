# The offline tests

Node 18 or later, bash and jq; no npm packages, no network, no DataPower. Run them from the folder that holds `test/`:

```bash
node test/run.js          # every suite: core, streams and the glue cases, one line each, then the total
bash test/deploy/run.sh   # deploy.sh against a stand-in management interface (it finds deploy.sh beside src/)
```

## What each suite runs

| Suite | Files | What it checks |
|---|---|---|
| core | `test/core/*.test.js` | `airs-core.js` on its own: what each API's reader takes from a request and a reply, the scan bodies, the verdict rules, the refusals per client, masking, the settings and their checks, Bedrock paths and model ids, the log line. Recorded Prisma AIRS answers in `test/core/fixtures/airs/` decide each scan |
| streams | `test/streams/*.test.js` | `airs-streams.js`: CRC32, the AWS event stream decoder and encoder (every header type, broken frames), Server-Sent Events, putting each API's stream back into its JSON shape, refusal streams. Recorded Bedrock streams in `test/fixtures/bedrock/` |
| glue | `test/cases/*.js` | the three GatewayScript actions as DataPower runs them, through `test/harness/datapower.js` |

Both module suites also run with the built-in prototypes frozen and in strict mode, as GatewayScript runs them.

`test/core/98-marker-anywhere.test.js` asks the question the other cases can't: is there a place nobody thought of? It
puts a marker at a random place of random replies, requests and streams in every API's format: as a word, in a sentence,
right after a line break or a tab, deep in a value of another type, as a member's name, or as a card number written as a JSON
number. It fails unless the marker stands free in the scan (no letter or digit sticks to it) or the message is refused. The file lists the two exceptions: what the API itself leaves no text in
(log probabilities, the request's tools sent back), and a single word where the API puts a word of its own (an id, a kind).
It is seeded, so every run is the same; `MARKER_ROUNDS=20000 MARKER_SEED=1` makes it longer and other.
`test/core/99-read-as-received.test.js` holds what that search and the reviews before publication found.

## The harness

`test/harness/datapower.js` stands in for GatewayScript's `session`, `header-metadata`, `service-metadata`, `urlopen`,
`fs` and `console`. It copies what was measured on DataPower, so a script that skips a rule fails here too: a write
resets `Content-Type` to `binary/octet-stream`; a reply leg that sets no status turns a backend 4xx into 200; a
request-leg answer needs `skipBackside` and headers on `response`; `urlopen` to HTTPS without an SSL client profile
throws; a context is the only way state crosses from the request leg to the reply leg; one write per leg. A case names
the recorded Prisma AIRS answer each scan gets: the harness decides nothing itself.

## Fixtures

- `test/fixtures/airs/`, `test/core/fixtures/airs/`: Prisma AIRS answers recorded from a live tenant, with ids replaced.
- `test/fixtures/bedrock/`: Bedrock requests and replies recorded through DataPower (Converse, ConverseStream, InvokeModel
  and its stream, with text and with a tool call).
- `test/fixtures/streams/`: generated AWS event streams, good and deliberately broken, and recorded provider streams.

Every text in them is harmless: a marker and the standard Visa test card number.
