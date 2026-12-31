// Runs the family's shared reading vectors (tests/vectors.json, copied
// unchanged from the family's language-neutral set) against this port.
//
// Helper vectors run against the five reading functions the hook exports and
// against the fitting of metadata values to the limits AIRS accepts. Seat
// vectors run through small adapters against the hook's walkers, its scan
// plan, its verdict rules and its masking. Vectors for the AgentCore Gateway
// seat (MCP message map) do not apply to an SDK hook and are skipped.
//
// A few dialect names in the shared set name a model provider. This file
// never spells them: a dialect name the hook itself uses must match exactly,
// and any other name must pair one to one with a single hook name across the
// whole set, so the classification is still checked in full.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { hook } from "./support.mjs";

const VECTORS = JSON.parse(readFileSync(new URL("vectors.json", import.meta.url), "utf8"));
const GATEWAY_ONLY = new Set(["mask_json", "airs_contents", "tool_decision"]);

const internal = () => hook._internal ?? {};

function valueOf(input) {
  if (input && typeof input === "object" && !Array.isArray(input) &&
      Object.keys(input).length === 1 && typeof input.$bytes === "string") {
    return new Uint8Array(Buffer.from(input.$bytes, "base64"));
  }
  return input;
}

const pairs = { prompt: new Map(), response: new Map() };
const reverse = { prompt: new Map(), response: new Map() };

function checkDialect(side, expected, actual) {
  const names = new Set(internal().DIALECTS ?? []);
  const want = expected.split("+");
  const got = String(actual).split("+");
  assert.equal(got.length, want.length, `dialect ${actual} for ${expected}`);
  want.forEach((name, i) => {
    assert.ok(names.has(got[i]), `${got[i]} is not one of the hook's dialect names`);
    if (names.has(name)) assert.equal(got[i], name);
    const seen = pairs[side].get(name);
    assert.ok(seen === undefined || seen === got[i], `${name} read as both ${seen} and ${got[i]}`);
    const back = reverse[side].get(got[i]);
    assert.ok(back === undefined || back === name, `${got[i]} stands for both ${back} and ${name}`);
    pairs[side].set(name, got[i]);
    reverse[side].set(got[i], name);
  });
}

const RUN = {
  decode_json_text: (input) => hook.decodeJsonText(input),
  json_text_for_airs(input) {
    try {
      return hook.jsonTextForAirs(input);
    } catch (err) {
      if (typeof hook.jsonTextForAirs !== "function") throw err;
      return { error: "unreadable" };
    }
  },
  text_for_airs: (input) => hook.textForAirs(valueOf(input)),
  read_for_airs(input) {
    const { text, unreadable } = hook.readForAirs(valueOf(input.value), input.as_json ?? false);
    return { text, unreadable };
  },
  chunks(input) {
    try {
      return hook.chunks(input.text, input.limit, input.max_urls);
    } catch (err) {
      if (typeof hook.chunks !== "function") throw err;
      return { error: "invalid" };
    }
  },
  fit_field: (input) => internal().fitField(input.value, input.limit),
  prompt_segments(input, expected) {
    const op = input.operation;
    const raw = op === "InvokeModel" || op === "InvokeModelWithResponseStream";
    const r = internal().promptSegments(op, raw ? { modelId: "m", body: input.raw } : (input.body ?? {}));
    if (r.skip) return { skip: r.skip };
    if (expected.dialect) checkDialect("prompt", expected.dialect, r.dialect);
    return { dialect: expected.dialect, segments: r.segments.map((s) => s.text), unreadable: r.unreadable };
  },
  response_pieces(input, expected) {
    const op = input.operation;
    const r = internal().responsePieces(op, op === "InvokeModel"
      ? { body: new TextEncoder().encode(input.raw) }
      : (input.body ?? {}));
    if (r.skip) return { skip: r.skip };
    if (expected.dialect) checkDialect("response", expected.dialect, r.dialect);
    return {
      dialect: expected.dialect,
      pieces: r.pieces.map((p) => ({ text: p.text, maskable: p.maskable })),
      unreadable: r.unreadable,
    };
  },
  scan_plan(input) {
    const segments = input.segments.map((text, i) => ({ text, sent: input.sent ? input.sent[i] : undefined }));
    const r = internal().scanPlan(segments, input.cached, { limit: input.limit });
    return { chunks: r.chunks, too_large: r.tooLarge, context: r.context, unscannable: r.unscannable };
  },
  combine(input) {
    const answers = input.answers.map((a) => ("error" in a ? { errorClass: a.error } : { verdict: a }));
    return { decision: internal().combine(answers, input.on_error) };
  },
  cache_key: (input) => internal().cacheKey({
    apiKey: input.api_key, endpoint: input.endpoint, profileName: input.profile_name,
    profileId: input.profile_id, kind: input.kind, text: input.text,
  }),
  cacheable: (input) => internal().cacheable(input),
  dlp_only: (input) => internal().dlpOnly(input.verdict, input.scope),
  mask_text: (input) => internal().maskText(input.pieces, input.masked),
};

for (const vector of VECTORS) {
  if (GATEWAY_ONLY.has(vector.function)) {
    test(`vector ${vector.id}`, { skip: "a vector for the AgentCore Gateway seat" }, () => {});
    continue;
  }
  test(`vector ${vector.id}`, () => {
    assert.ok(RUN[vector.function], `no adapter for ${vector.function}`);
    assert.deepStrictEqual(RUN[vector.function](vector.input, vector.expected), vector.expected);
  });
}

test("every vector function has an adapter or belongs to the gateway seat", () => {
  for (const vector of VECTORS) {
    assert.ok(RUN[vector.function] || GATEWAY_ONLY.has(vector.function), vector.function);
  }
});

test("dialect names the vectors spell differently pair one to one with the hook's names", () => {
  let renamed = 0;
  for (const side of ["prompt", "response"]) {
    assert.ok(pairs[side].size > 0, `no ${side} dialect was checked`);
    assert.equal(pairs[side].size, reverse[side].size);
    for (const [name, ours] of pairs[side]) if (name !== ours) renamed += 1;
  }
  assert.ok(renamed <= 6, "only a few names may be spelled differently");
});
