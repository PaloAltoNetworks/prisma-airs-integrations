// Shared helpers for the offline tests. Nothing here touches the network:
// Prisma AIRS is stubbed at the HTTP layer (the global fetch the hook calls),
// answering with real, scrubbed AIRS answers from tests/fixtures/airs, and
// Amazon Bedrock is a real BedrockRuntimeClient whose request handler is a
// stub, so every request still runs through the SDK's own middleware stack.
// Like the service, the AIRS stub refuses a request with HTTP 400 when a
// metadata value is longer than AIRS accepts.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { Readable } from "node:stream";

export const hook = await import(new URL("../prisma-airs-hook.mjs", import.meta.url).href);
export const sdk = await import("@aws-sdk/client-bedrock-runtime");

export const PACKAGE_DIR = new URL("../", import.meta.url);
export const readPackageFile = (name) => readFileSync(new URL(name, PACKAGE_DIR), "utf8");

process.env.PRISMA_AIRS_API_KEY = "test-api-key";
process.env.PRISMA_AIRS_PROFILE_NAME = "example-profile";
delete process.env.PRISMA_AIRS_URL;

/** A recorded AIRS answer: {http_status, request_content, answer}. */
export function fixture(name) {
  return JSON.parse(readFileSync(new URL(`fixtures/airs/${name}.json`, import.meta.url), "utf8"));
}

export const CLEAN = () => structuredClone(fixture("prompt_response_allow").answer);
export const INJECTION = () => structuredClone(fixture("prompt_block_injection").answer);

/** The content item of a recorded AIRS request body. */
export const contentOf = (request) => request.body.contents[0];

/**
 * The longest metadata values AIRS accepts, in UTF-8 bytes, as measured on the
 * live service. It refuses a request with a longer one with HTTP 400.
 */
export const AIRS_LIMITS = Object.freeze({
  app_user: 100, app_name: 100, ai_model: 100, session_id: 100, transaction_id: 100,
  agent_id: 256, agent_version: 50, agent_arn: 2048,
});

/** The metadata field of a request body whose value is longer than AIRS accepts, or null. */
export function overLimit(body) {
  const metadata = body?.metadata ?? {};
  const agent = metadata.agent_meta ?? {};
  const values = {
    session_id: body?.session_id, transaction_id: body?.transaction_id,
    app_user: metadata.app_user, app_name: metadata.app_name, ai_model: metadata.ai_model,
    agent_id: agent.agent_id, agent_version: agent.agent_version, agent_arn: agent.agent_arn,
  };
  for (const [field, value] of Object.entries(values)) {
    if (typeof value === "string" && Buffer.byteLength(value, "utf8") > AIRS_LIMITS[field]) return field;
  }
  return null;
}

/**
 * How a well-formed value longer than `limit` UTF-8 bytes is sent, stated on
 * its own: its longest run of first characters that fits in limit - 17 bytes,
 * "~", and the first 16 hex digits of the SHA-256 of the whole value.
 */
export function fitted(value, limit) {
  let head = "";
  let bytes = 0;
  for (const character of value) {
    bytes += Buffer.byteLength(character, "utf8");
    if (bytes > limit - 17) break;
    head += character;
  }
  return `${head}~${createHash("sha256").update(value, "utf8").digest("hex").slice(0, 16)}`;
}

/**
 * Replace the global fetch with a stub Prisma AIRS. `respond(body, index)`
 * returns {status, json} | {status, text} | an answer object (HTTP 200), or
 * throws to simulate a network failure. Every request is recorded. A request
 * with a metadata value longer than AIRS accepts is refused with HTTP 400 and
 * the recorded refusal body, before `respond` is asked.
 */
export function stubAirs(respond = () => CLEAN()) {
  const requests = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    // Like the real fetch, refuse a header value a request cannot carry (its
    // error names the value) before anything is sent.
    new Headers(init.headers);
    const body = JSON.parse(init.body);
    const request = { url: String(url), headers: init.headers, body, init };
    requests.push(request);
    const out = overLimit(body)
      ? { status: 400, text: fixture("tool_unsupported_method_400").answer._error }
      : await respond(body, requests.length - 1, request);
    let status = 200;
    let text;
    if (out && typeof out === "object" && "status" in out && ("json" in out || "text" in out)) {
      status = out.status;
      text = "json" in out ? JSON.stringify(out.json) : out.text;
    } else {
      text = JSON.stringify(out);
    }
    return new Response(text, { status, headers: { "content-type": "application/json" } });
  };
  return {
    requests,
    restore() { globalThis.fetch = original; },
    /** The text AIRS was asked to read, per request: prompt, response, tool input or output. */
    texts() { return requests.map((r) => textOfContent(contentOf(r))); },
  };
}

export function textOfContent(content) {
  if (content.tool_event) return content.tool_event.input ?? content.tool_event.output;
  return content.response ?? content.prompt;
}

/** Collect the hook's log lines for the duration of a test. */
export function captureLogs() {
  const { logger } = hook;
  const saved = { info: logger.info, warn: logger.warn, level: logger.level };
  const lines = [];
  logger.level = "info";
  logger.info = (line) => lines.push({ level: "info", record: parseLine(line) });
  logger.warn = (line) => lines.push({ level: "warn", record: parseLine(line) });
  return {
    lines,
    actions: () => lines.map((l) => l.record.action),
    restore() { Object.assign(logger, saved); },
  };
}

function parseLine(line) {
  const at = line.indexOf("{");
  return at >= 0 ? JSON.parse(line.slice(at)) : { raw: line };
}

// ---------------------------------------------------------------- a real Bedrock client, stubbed below the SDK

const JSON_HEADERS = { "content-type": "application/json" };

/**
 * A real BedrockRuntimeClient whose request handler answers with `reply`
 * (an object or string for a JSON body, or {frames} for an event stream, or
 * {status, body}). `sent` records each request that reached the handler, so a
 * test can prove a blocked call never did.
 */
export function bedrock(reply = defaultReply, protect = {}) {
  const sent = [];
  const handler = {
    async handle(request) {
      sent.push(request);
      const r = typeof reply === "function" ? await reply(request, sent.length - 1) : reply;
      return { response: toResponse(r) };
    },
  };
  const client = new sdk.BedrockRuntimeClient({
    region: "us-east-1",
    credentials: { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "example-secret" },
    requestHandler: handler,
    maxAttempts: 1,
  });
  if (protect) hook.protectClient(client, protect);
  return { client, sent };
}

function defaultReply() {
  return converseReply([{ text: "All good." }]);
}

function toResponse(r) {
  if (r && r.frames) {
    return {
      statusCode: 200,
      headers: { "content-type": "application/vnd.amazon.eventstream" },
      body: Readable.from(r.frames),
    };
  }
  if (r && typeof r === "object" && "status" in r && "body" in r) {
    const text = typeof r.body === "string" ? r.body : JSON.stringify(r.body);
    return { statusCode: r.status, headers: r.headers ?? JSON_HEADERS, body: Readable.from([Buffer.from(text)]) };
  }
  const text = typeof r === "string" ? r : JSON.stringify(r);
  return { statusCode: 200, headers: JSON_HEADERS, body: Readable.from([Buffer.from(text)]) };
}

export function converseReply(content, stopReason = "end_turn") {
  return {
    output: { message: { role: "assistant", content } },
    stopReason,
    usage: { inputTokens: 1, outputTokens: 1, totalTokens: 2 },
    metrics: { latencyMs: 1 },
  };
}

export const converse = (client, input) => client.send(new sdk.ConverseCommand({ modelId: "example-model", ...input }));
export const invoke = (client, body) => client.send(new sdk.InvokeModelCommand({
  modelId: "example-model",
  contentType: "application/json",
  body: typeof body === "string" ? body : JSON.stringify(body),
}));
export const user = (text) => ({ role: "user", content: [{ text }] });

export async function rejection(promise) {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  return null;
}

// ---------------------------------------------------------------- event-stream frames, as AWS sends them

const CRC = new Int32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c;
});

function crc32(bytes) {
  let c = -1;
  for (const b of bytes) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
}

function header(name, value) {
  const n = Buffer.from(name);
  const v = Buffer.from(value);
  const out = Buffer.alloc(4 + n.length + v.length);
  out[0] = n.length;
  n.copy(out, 1);
  out[1 + n.length] = 7;                      // string
  out.writeUInt16BE(v.length, 2 + n.length);
  v.copy(out, 4 + n.length);
  return out;
}

function frame(headers, payload) {
  const h = Buffer.concat(Object.entries(headers).map(([k, v]) => header(k, v)));
  const p = Buffer.from(payload);
  const total = 16 + h.length + p.length;
  const out = Buffer.alloc(total);
  out.writeUInt32BE(total, 0);
  out.writeUInt32BE(h.length, 4);
  out.writeUInt32BE(crc32(out.subarray(0, 8)), 8);
  h.copy(out, 12);
  p.copy(out, 12 + h.length);
  out.writeUInt32BE(crc32(out.subarray(0, total - 4)), total - 4);
  return out;
}

/** ConverseStream frames from events such as {messageStart: {...}}. */
export function converseFrames(events) {
  return {
    frames: events.map((event) => {
      const [type, payload] = Object.entries(event)[0];
      return frame({ ":event-type": type, ":content-type": "application/json", ":message-type": "event" },
        JSON.stringify(payload));
    }),
  };
}

/** InvokeModelWithResponseStream frames: one chunk per JSON document. */
export function chunkFrames(documents, tail = []) {
  return {
    frames: [
      ...documents.map((doc) => frame(
        { ":event-type": "chunk", ":content-type": "application/json", ":message-type": "event" },
        JSON.stringify({ bytes: Buffer.from(typeof doc === "string" ? doc : JSON.stringify(doc)).toString("base64") }),
      )),
      ...tail,
    ],
  };
}

export function exceptionFrame(type, message) {
  return frame({ ":exception-type": type, ":content-type": "application/json", ":message-type": "exception" },
    JSON.stringify({ message }));
}

export function textStream(text, stopReason = "end_turn") {
  return converseFrames([
    { messageStart: { role: "assistant" } },
    { contentBlockDelta: { contentBlockIndex: 0, delta: { text: text.slice(0, Math.ceil(text.length / 2)) } } },
    { contentBlockDelta: { contentBlockIndex: 0, delta: { text: text.slice(Math.ceil(text.length / 2)) } } },
    { contentBlockStop: { contentBlockIndex: 0 } },
    { messageStop: { stopReason } },
    { metadata: { usage: { inputTokens: 1, outputTokens: 2, totalTokens: 3 }, metrics: { latencyMs: 1 } } },
  ]);
}

export async function drain(iterable) {
  const events = [];
  let error = null;
  try {
    for await (const event of iterable) events.push(event);
  } catch (err) {
    error = err;
  }
  return { events, error };
}

/** An AIRS answer that blocks with only a DLP detection and carries a masked copy of `sent`. */
export function maskedAnswer(sent, masked) {
  const answer = structuredClone(fixture("response_mask_dlp").answer);
  answer.response_masked_data.data = masked;
  answer.response_masked_data.pattern_detections[0].locations = [[masked.indexOf("X"), masked.lastIndexOf("X")]];
  assert.equal(masked.length, sent.length);
  return answer;
}
