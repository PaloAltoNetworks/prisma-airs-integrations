/**
 * Prisma AIRS scan hook for the Amazon Bedrock JavaScript SDK (v3).
 *
 * Registers on the SDK's middleware stack so that every Bedrock model
 * invocation sent through a protected client -- including calls a framework
 * makes on the application's behalf -- is scanned by Prisma AIRS:
 *
 *   on the way in    the outbound prompt is scanned; a blocked prompt never
 *                    leaves the process (the middleware chain is abandoned
 *                    before serialization, SigV4 signing, and any network
 *                    I/O -- nothing is sent, nothing is billed)
 *   on the way out   the model's reply is scanned after deserialization,
 *                    before the caller's promise resolves; a blocked reply is
 *                    withheld. Every tool call the model writes is also
 *                    scanned as a tool event, and a streamed reply is scanned
 *                    when the stream ends (or held until the verdict).
 *
 * Covered operations: Converse, ConverseStream, InvokeModel,
 * InvokeModelWithResponseStream, and StartAsyncInvoke (its input; the output
 * goes to S3). InvokeModelWithBidirectionalStream passes through with one
 * skipped-operation log line.
 *
 * Bedrock guardrails can be enforced for a whole account or organization.
 * This hook composes with account- and organization-level enforcement and
 * adds what those do not: Prisma AIRS detections and policy managed in
 * Strata Cloud Manager, one policy across clouds and model providers, DLP
 * masking, and a block before the request is signed. Protecting the same
 * client twice is a no-op, not a double scan.
 *
 * JSON escapes are read before a scan: Prisma AIRS reads a text exactly as it
 * is written, so tool arguments, JSON tool results and raw bodies go to AIRS
 * as the characters they stand for, and binary content (a long base64 run, NUL
 * bytes) is cut out and sent as [binary].
 *
 * Single file, no dependencies beyond the AWS SDK the application already has
 * (this module itself imports only node:crypto and node:async_hooks).
 *
 * Environment variables (standard Prisma AIRS names):
 *
 *     PRISMA_AIRS_API_KEY        required   API key from Strata Cloud Manager
 *     PRISMA_AIRS_PROFILE_NAME   required   security profile name (or pass profileName / profileId)
 *     PRISMA_AIRS_URL            optional   regional endpoint of your deployment profile; defaults to the US
 *
 * Usage:
 *
 *     import { BedrockRuntimeClient } from "@aws-sdk/client-bedrock-runtime";
 *     import { protectClient, runWithScanContext } from "./prisma-airs-hook.mjs";
 *
 *     const bedrock = protectClient(new BedrockRuntimeClient({}), { appName: "support-chat" });
 *
 *     await bedrock.send(new ConverseCommand({ ... }));   // scanned, both directions
 *     await runWithScanContext({ sessionId, appUser }, () => bedrock.send(command));   // per-call attribution
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, randomUUID } from "node:crypto";

export const DEFAULT_ENDPOINT = "https://service.api.aisecurity.paloaltonetworks.com";
const SCAN_PATH = "/v1/scan/sync/request";
// A verdict is a few kilobytes; the cap is the same one the sibling ports use.
const MAX_SCAN_BODY_BYTES = 10 * 1024 * 1024;

// Repo convention: app_name identifies the integration, and users append their
// own application name after it ("AWS-Bedrock-support-chat").
const APP_NAME_PREFIX = "AWS-Bedrock";

const HOOK_OPERATIONS = new Set([
  "Converse", "ConverseStream", "InvokeModel", "InvokeModelWithResponseStream", "StartAsyncInvoke",
]);
const STREAM_OPERATIONS = new Set(["ConverseStream", "InvokeModelWithResponseStream"]);
// Model invocations this hook cannot read: a two-way voice stream.
const SKIPPED_OPERATIONS = new Set(["InvokeModelWithBidirectionalStream"]);

/**
 * One line per scan: allows and neutral outcomes (masking applied, embedding
 * and rerank replies skipped) go to stdout; blocks, errors, and operations or
 * streams left unscanned go to stderr. Set `logger.level = "silent"` to
 * silence everything, or "warn" to keep only blocks, errors and skips.
 */
export const logger = {
  level: "info", // "info" | "warn" | "silent"
  info(line) { if (this.level === "info") console.log(line); },
  warn(line) { if (this.level !== "silent") console.error(line); },
};

/** Thrown to the caller when a scan verdict blocks a model call. */
export class PrismaAirsBlocked extends Error {
  constructor(leg, verdict, transactionId, operation = null) {
    super(
      `blocked by Prisma AIRS on the ${leg} leg of ${operation || "a Bedrock call"} ` +
      `(category=${verdict?.category} scan_id=${verdict?.scan_id} transaction_id=${transactionId})`,
    );
    this.name = "PrismaAirsBlocked";
    this.leg = leg;
    this.verdict = verdict;
    this.transactionId = transactionId;
    this.operation = operation;
  }
}

// --------------------------------------------------------------------------
// decoded text: what Prisma AIRS is given to read
// --------------------------------------------------------------------------
//
// Prisma AIRS reads a text exactly as it is written and decodes no JSON
// escape: a word written right after an escaped line break runs into the
// letter n, and characters written as backslash-u escapes are not read as
// those characters. The five exported functions below give AIRS a text as a
// model reads it: JSON is read in place, the places around escapes and
// terminal colour codes are read once more, and binary content is cut out and
// shown as [binary]. Every member of this family reads text by the same rules.
// Lengths, windows, limits and positions count code points, never UTF-16 units.

const AROUND = 256;        // characters on each side of an escape that are read once more
const PASSES = 4;          // an escape can itself be written in escapes
const MAX_DEPTH = 512;     // deeper JSON is not read as JSON
const BINARY_RUN = 1024;   // a run of base64 characters this long is binary
const BINARY = "[binary]"; // what a binary run, or a run of NUL bytes, becomes in the text sent
const CHUNK_CHARS = 20000;
const OVERLAP = 256;
const MAX_URLS = 100;
const REPLY_MAX_URLS = 90; // the reply's context (the newest user turn) holds at most 10 URLs
const CONTEXT_CHARS = 2000;
const CONTEXT_URLS = 10;
const MAX_WINDOWS = 21;    // a leg larger than this many windows of text is not sent
const MAX_SCANS = 29;      // nor a leg needing more scans than this once read: readings may add at most 8
const MAX_PARALLEL = 4;    // scans of one leg in flight at once

// White space: exactly the characters Python's str.isspace() accepts.
// JavaScript's \s differs (it holds U+FEFF and lacks U+001C-U+001F and U+0085),
// so the set is spelled out.
const WHITE = "\\t\\n\\x0b\\x0c\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const RUNS_INTO = `(?=[^${WHITE}"\\\\])`;   // a character that would run into an escape's letter

// In JSON: each escape, left to right; then a space after an escaped control
// character (or a terminal colour code) that the next character would run into.
const PAIR = /\\(?:u([0-9a-fA-F]{4})|[\s\S])/g;
const SPACE = new RegExp(
  String.raw`(?<!\\)((?:\\\\)*\\(?:(?:[bfnrt]|u00[01][0-9a-fA-F](?!\[))` + RUNS_INTO +
  String.raw`|u001[bB]\[(?:[0-?]+[A-Za-z]` + RUNS_INTO + String.raw`|[A-Za-z](?=[0-9]))))`, "g");
// In any text: an escape, with the backslashes its depth of JSON in JSON gives
// it, and a terminal's control sequence.
const ESCAPE_SOURCE = String.raw`(?<!\\)(\\+)(?:u([0-9a-fA-F]{4})|([bfnrt])(?:` + RUNS_INTO + String.raw`|(?=\\+u))|/)`;
const SEQUENCE_SOURCE = String.raw`(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b[!-/]*[0-~]`;
const ESCAPE = new RegExp(ESCAPE_SOURCE, "g");
const TO_READ = new RegExp(`${ESCAPE_SOURCE}|${SEQUENCE_SOURCE}`, "g");
const SEQUENCE = new RegExp(SEQUENCE_SOURCE, "g");
const A_SEQUENCE = new RegExp(SEQUENCE_SOURCE);
// A word and a number with only terminal sequences between them keep a space.
// Letters and digits are ASCII on purpose, so every language gives the same text.
const WORD_AND_NUMBER = /(?<=[A-Za-z_])\x9b+(?=[0-9])|(?<=[0-9])\x9b+(?=[A-Za-z_])/g;
const MARKS = /[\\\x1b\x9b]/;
const TERMINAL = /[\x1b\x9b]/;
const SURROGATE = /[\ud800-\udfff]/;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;
// Binary: a run of base64 characters (a backslash right before a slash counts
// too, so an escaped slash inside base64 does not break the run), or a data URI.
const BASE64_RUN = new RegExp(
  String.raw`(?<![A-Za-z0-9+/=_-])(?<!\\(?=/))(?:[A-Za-z0-9+/=_-]|\\(?=/)){${BINARY_RUN},}`, "g");
const ALNUM = /[A-Za-z0-9]/;   // a run must hold a letter or digit to count as binary
const DATA_URI = new RegExp(`^[${WHITE}]*[Dd][Aa][Tt][Aa]:[^,]{0,200};[Bb][Aa][Ss][Ee]64,`);
const NULS = /\0+/g;
const URL_START = /[Hh][Tt][Tt][Pp][Ss]?:\/\//g;
const BREAKS = { b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function isWhite(c) {
  return (c >= 0x09 && c <= 0x0d) || (c >= 0x1c && c <= 0x20) || c === 0x85 || c === 0xa0 || c === 0x1680 ||
    (c >= 0x2000 && c <= 0x200a) || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000;
}

function stripWhite(text) {
  let a = 0;
  let b = text.length;
  while (a < b && isWhite(text.charCodeAt(a))) a += 1;
  while (b > a && isWhite(text.charCodeAt(b - 1))) b -= 1;
  return text.slice(a, b);
}

/** Empty, white space only, or nothing but [binary] and white space. */
function blank(text) {
  return !stripWhite(text.split(BINARY).join(""));
}

/** A surrogate pair is its character already; a lone surrogate becomes U+FFFD. */
function whole(text) {
  if (!SURROGATE.test(text)) return text;
  return typeof text.toWellFormed === "function" ? text.toWellFormed() : text.replace(LONE_SURROGATE, "\ufffd");
}

function cpLength(text) {
  if (!SURROGATE.test(text)) return text.length;
  let n = 0;
  for (let i = 0; i < text.length; i += 1, n += 1) {
    const c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
      const d = text.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) i += 1;
    }
  }
  return n;
}

/** Code-point positions of a text: cp(i) for a UTF-16 index, slice(a, b) by code points. */
function codePoints(text) {
  if (!SURROGATE.test(text)) {
    return { length: text.length, cp: (i) => i, slice: (a, b) => text.slice(a, b) };
  }
  const n = text.length;
  const cpOf = new Int32Array(n + 1);
  const cuOf = new Int32Array(n + 1);
  let k = 0;
  for (let i = 0; i < n; i += 1, k += 1) {
    cpOf[i] = k;
    cuOf[k] = i;
    const c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < n) {
      const d = text.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) {
        i += 1;
        cpOf[i] = k;
      }
    }
  }
  cpOf[n] = k;
  cuOf[k] = n;
  const at = (p) => cuOf[Math.min(Math.max(p, 0), k)];
  return { length: k, cp: (i) => cpOf[i], slice: (a, b) => text.slice(at(a), at(b)) };
}

/** Orders strings by code point, as the canonical JSON writer needs (not by UTF-16 unit). */
function byCodePoint(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i += 1) {
    let x = a.charCodeAt(i);
    let y = b.charCodeAt(i);
    if (x === y) continue;
    if (x >= 0xd800) x = x >= 0xe000 ? x - 0x800 : x + 0x2000;
    if (y >= 0xd800) y = y >= 0xe000 ? y - 0x800 : y + 0x2000;
    return x - y;
  }
  return a.length - b.length;
}

/** JSON with its escapes read in place. It stays JSON: a quote, a backslash and a control character stay escapes. */
function legible(text) {
  const read = text.replace(PAIR, (m, hex) => {
    if (hex === undefined) return m === "\\/" ? "/" : m;
    const c = String.fromCharCode(parseInt(hex, 16));
    return c < " " ? m : c === '"' || c === "\\" ? `\\${c}` : c;
  });
  return whole(read).replace(SPACE, "$1 ");
}

/** What one escape stands for: 1, 2, 4, 8 ... backslashes are one escape at some depth; of any other number one is the text's own. */
function readEscape(m, run, hex, letter) {
  const c = hex !== undefined ? String.fromCharCode(parseInt(hex, 16)) : letter !== undefined ? BREAKS[letter] : "/";
  return (run.length & (run.length - 1)) === 0 ? c : `\\${c}`;
}

/**
 * The places around the escapes and terminal sequences of a text (256
 * characters on each side; places that meet are one), read pass after pass,
 * every pass kept, then once more without the terminal sequences; "" when
 * there is nothing to read.
 */
function readings(text) {
  const index = codePoints(text);
  const places = [];
  for (const m of text.matchAll(TO_READ)) {
    const start = Math.max(0, index.cp(m.index) - AROUND);
    const stop = index.cp(m.index + m[0].length) + AROUND;
    const last = places[places.length - 1];
    if (last && start <= last[1]) last[1] = stop;
    else places.push([start, stop]);
  }
  if (!places.length) return "";
  let near = places.map(([a, b]) => index.slice(a, b)).join("\n");
  const out = [];
  for (let pass = 0; pass < PASSES; pass += 1) {
    let found = 0;
    near = near.replace(ESCAPE, (...args) => {
      found += 1;
      return readEscape(...args);
    });
    if (!found) break;
    out.push(near);
  }
  if (A_SEQUENCE.test(near)) {
    out.push(near.replace(SEQUENCE, "\x9b").replace(WORD_AND_NUMBER, " ").replace(/\x9b/g, ""));
  }
  return whole(out.join("\n"));
}

/**
 * The strings of a JSON text whose value is an object, an array or a string
 * (member names and values, decoded, in document order, duplicates included),
 * or null for any other text. JSON.parse checks the text, but it drops
 * duplicate members, so the strings are collected by a scan of the text.
 */
function jsonStrings(text) {
  let i = 0;
  while (i < text.length && " \t\n\r".includes(text[i])) i += 1;
  if (text[i] !== "{" && text[i] !== "[" && text[i] !== '"') return null;
  try {
    JSON.parse(text);
  } catch {
    return null;
  }
  const strings = [];
  let depth = 0;
  for (let j = i; j < text.length; j += 1) {
    const c = text.charCodeAt(j);
    if (c === 34) {
      let end = j + 1;
      let escaped = false;
      for (;;) {
        const d = text.charCodeAt(end);
        if (d === 92) {
          escaped = true;
          end += 2;
        } else if (d === 34) {
          break;
        } else {
          end += 1;
        }
      }
      strings.push(escaped ? JSON.parse(text.slice(j, end + 1)) : text.slice(j + 1, end));
      j = end;
    } else if (c === 91 || c === 123) {
      depth += 1;
      if (depth > MAX_DEPTH) return null;
    } else if (c === 93 || c === 125) {
      depth -= 1;
    }
  }
  return strings;
}

/**
 * The text AIRS reads for a text that may hold JSON: JSON text is read in
 * place and stays JSON, followed by the readings of its strings that still
 * hold escapes or terminal sequences; any other text goes as written,
 * followed by the places around its escapes, read.
 */
export function decodeJsonText(text) {
  if (typeof text !== "string") throw new TypeError("decodeJsonText takes a string");
  let head;
  let more;
  if (!text.includes("\\")) {
    if (!TERMINAL.test(text)) return whole(text);
    head = whole(text);
    more = readings(text);
  } else {
    const strings = jsonStrings(text);
    if (strings === null) {
      head = whole(text);
      more = readings(text);
    } else {
      head = legible(text);
      more = readings(strings.filter((s) => MARKS.test(s)).join("\n"));
    }
  }
  return more ? `${head}\n${more}` : head;
}

function isBytes(value) {
  return value instanceof ArrayBuffer || ArrayBuffer.isView(value);
}

function asUint8(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
}

/** Bytes as text when they are valid UTF-8 (strict; a byte order mark is kept), else null. */
function utf8OrNull(value) {
  try {
    return UTF8.decode(asUint8(value));
  } catch {
    return null;
  }
}

/** Bytes as text; each run of NUL bytes is binary and becomes [binary]. Null for bytes that are not UTF-8. */
function bytesText(value, cut) {
  let text = utf8OrNull(value);
  if (text !== null && text.includes("\0")) {
    cut.push("nul");
    text = text.replace(NULS, BINARY);
  }
  return text;
}

/** Each binary run becomes [binary]; a data URI marks the text unreadable. Punctuation-only runs are text. */
function cutBinary(text, cut) {
  if (DATA_URI.test(text)) cut.push("data-uri");
  let found = 0;
  const out = text.replace(BASE64_RUN, (run) => {
    if (!ALNUM.test(run)) return run;
    found += 1;
    return BINARY;
  });
  if (found) cut.push("run");
  return out;
}

function literal(text, cut) {
  return JSON.stringify(cutBinary(decodeJsonText(text), cut));
}

/** The text of any value: a string read as decodeJsonText reads it, anything else as our own JSON. */
function textOf(value, cut) {
  if (value === null || value === undefined || typeof value === "function" || typeof value === "symbol") return "";
  if (isBytes(value)) {
    const text = bytesText(value, cut);
    return text === null ? null : cutBinary(decodeJsonText(text), cut);
  }
  if (typeof value === "string") return cutBinary(decodeJsonText(value), cut);
  return jsonTextOf(value, cut);
}

function jsonTextOf(value, cut) {
  const out = [];
  writeValue(value, out, 0, cut, false);
  return legible(out.join(""));
}

/**
 * Canonical JSON of a value, each string replaced by its reading: members
 * sorted by code point, no spaces, non-ASCII as itself, values JSON.stringify
 * would leave out left out. JSON.stringify writes each string literal; it is
 * never used for a whole value, since it does not sort members.
 */
function writeValue(value, out, depth, cut, viaToJson) {
  if (value === null || value === undefined || typeof value === "function" || typeof value === "symbol") {
    out.push("null");
    return;
  }
  switch (typeof value) {
    case "boolean":
      out.push(value ? "true" : "false");
      return;
    case "number":
      out.push(Number.isFinite(value) ? JSON.stringify(value) : "null");
      return;
    case "bigint":
      out.push(value.toString());
      return;
    case "string":
      out.push(literal(value, cut));
      return;
    default:
      break;
  }
  if (isBytes(value)) {
    let text = bytesText(value, cut);
    if (text === null) {         // bytes that are not UTF-8 inside a value: one binary run
      cut.push("bytes");
      text = BINARY;
    }
    out.push(literal(text, cut));
    return;
  }
  if (depth >= MAX_DEPTH) throw new RangeError("a value nested too deeply to read");
  if (!viaToJson && typeof value.toJSON === "function") {
    writeValue(value.toJSON(), out, depth, cut, true);
    return;
  }
  if (Array.isArray(value)) {
    out.push("[");
    for (let i = 0; i < value.length; i += 1) {
      if (i) out.push(",");
      writeValue(value[i], out, depth + 1, cut, false);
    }
    out.push("]");
    return;
  }
  const members = [];
  for (const key of Object.keys(value)) {
    const v = value[key];
    if (v === undefined || typeof v === "function" || typeof v === "symbol") continue;
    members.push([whole(key), v]);
  }
  members.sort((a, b) => byCodePoint(a[0], b[0]));
  out.push("{");
  members.forEach(([name, v], i) => {
    out.push(`${i ? "," : ""}${literal(name, cut)}:`);
    writeValue(v, out, depth + 1, cut, false);
  });
  out.push("}");
}

/**
 * {text, unreadable} for any value: text is what textForAirs gives, or with
 * asJson what jsonTextForAirs gives; null when nothing of the value can be
 * read as text. unreadable is true when any part of the value cannot be read:
 * a binary run or a run of NUL bytes (shown as [binary]), a data URI, or the
 * whole value. Never throws.
 */
export function readForAirs(value, asJson = false) {
  const cut = [];
  let text;
  try {
    text = asJson ? jsonTextOf(value, cut) : textOf(value, cut);
  } catch {
    return { text: null, unreadable: true };
  }
  return { text, unreadable: text === null || cut.length > 0 };
}

/** The text AIRS reads for any value, binary runs shown as [binary]; null when nothing can be read. Never throws. */
export function textForAirs(value) {
  return readForAirs(value).text;
}

/** Our own JSON text of a value, for tool_event input and output. Throws an Error when nothing of it can be read. */
export function jsonTextForAirs(value) {
  const { text } = readForAirs(value, true);
  if (text === null) throw new Error("a value that cannot be read as text");
  return text;
}

/**
 * Windows of at most `limit` characters and `maxUrls` URL starts. A window
 * cut by size overlaps the next by min(256, limit / 2) characters; a window
 * cut by URLs ends right before the URL that would be one too many. Blank
 * windows are dropped.
 */
export function chunks(text, limit = CHUNK_CHARS, maxUrls = MAX_URLS) {
  for (const n of [limit, maxUrls]) {
    if (!Number.isInteger(n) || n < 1) throw new RangeError("limit and maxUrls must be positive integers");
  }
  if (typeof text !== "string") throw new TypeError("chunks takes a string");
  if (!text) return [];
  const index = codePoints(text);
  const urls = [];
  for (const m of text.matchAll(URL_START)) urls.push(index.cp(m.index));
  const overlap = Math.min(OVERLAP, Math.floor(limit / 2));
  const out = [];
  let start = 0;
  let u = 0;
  for (;;) {
    let end = Math.min(start + limit, index.length);
    while (u < urls.length && urls[u] < start) u += 1;
    const byUrl = u + maxUrls < urls.length && urls[u + maxUrls] < end;
    if (byUrl) end = urls[u + maxUrls];
    const piece = index.slice(start, end);
    if (stripWhite(piece)) out.push(piece);
    if (end >= index.length) return out;
    start = byUrl ? end : end - overlap;
  }
}

// The longest value Prisma AIRS accepts for each metadata field, in UTF-8
// bytes. AIRS refuses a request with a longer one (HTTP 400), and a refusal
// blocks.
const FIELD_LIMITS = Object.freeze({
  app_user: 100, app_name: 100, ai_model: 100, session_id: 100, transaction_id: 100,
  agent_id: 256, agent_version: 50, agent_arn: 2048,
});

/**
 * A metadata value as AIRS accepts it, at most `limit` UTF-8 bytes. A value
 * within the limit is unchanged (a lone surrogate becomes U+FFFD); a longer
 * one becomes its first limit - 17 bytes, cut at a character boundary, then
 * "~" and the first 16 hex digits of the SHA-256 of its bytes, so it stays
 * readable and distinct. Throws a RangeError for a limit under 18.
 */
function fitField(value, limit = 100) {
  if (!Number.isInteger(limit) || limit < 18) throw new RangeError("limit must be an integer of at least 18");
  const text = whole(typeof value === "string" ? value : String(value));
  const data = new TextEncoder().encode(text);
  if (data.length <= limit) return text;
  let end = limit - 17;
  while ((data[end] & 0xc0) === 0x80) end -= 1;   // back to the first byte of the character the cut falls in
  return `${UTF8.decode(data.subarray(0, end))}~${createHash("sha256").update(data).digest("hex").slice(0, 16)}`;
}

// --------------------------------------------------------------------------
// walkers: the text of a request or a reply
// --------------------------------------------------------------------------
//
// A walker turns a request or a reply into pieces of text, grouped in
// segments (one per message), plus one unreadable flag. It is an allowlist:
// each thing it meets is read, unreadable (the leg's posture decides), skipped
// by name (redacted reasoning, signatures, ids), or a label. A union member or
// a typed block a newer API adds makes the leg unreadable, and the members
// listed beside it are still read, so an added member hides nothing. Every
// value is read through readForAirs. Assistant turns, toolConfig and inference
// parameters are not walked.

function isPlain(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value) && !isBytes(value);
}

function hasKey(object, key) {
  return isPlain(object) && Object.hasOwn(object, key) && object[key] !== undefined;
}

function given(object, key) {
  return hasKey(object, key) && object[key] !== null;
}

function presentKeys(object) {
  return Object.keys(object).filter((k) => object[k] !== undefined);
}

/** The items of a member that must be a list: absent or null holds nothing; any other value calls bad() and holds nothing. */
function listed(value, bad) {
  if (value === undefined || value === null) return [];
  if (Array.isArray(value)) return value;
  bad();
  return [];
}

class Walk {
  constructor(calls = null) {
    this.pieces = [];
    this.unreadable = false;
    this.calls = calls;   // tool calls the model wrote (replies only)
  }

  /** A member that must be a string. `place` marks a reply text that masking may write back to. */
  string(value, place = null) {
    if (typeof value !== "string") {
      this.unreadable = true;
      return;
    }
    this.value(value, place);
  }

  value(value, place = null, asJson = false) {
    const { text, unreadable } = readForAirs(value, asJson);
    if (unreadable) this.unreadable = true;
    if (text === null || blank(text)) return;
    const fromString = typeof value === "string";
    const maskable = place !== null && !unreadable;
    this.pieces.push({
      text,
      maskable,
      source: fromString ? value : null,
      place: maskable ? place : null,
      // the size cap counts a text as it was sent: readings add nothing
      sent: fromString ? Math.min(cpLength(value), cpLength(text)) : cpLength(text),
    });
  }

  json(value) {
    this.value(value, null, true);
  }

  bad() {
    this.unreadable = true;
  }

  call(name, args) {
    if (this.calls) this.calls.push({ name, args });
  }

  list(value) {
    return listed(value, () => this.bad());
  }
}

class Segments {
  constructor() {
    this.list = [];
    this.unreadable = false;
  }

  add(w) {
    if (w.unreadable) this.unreadable = true;
    if (!w.pieces.length) return;
    this.list.push({
      text: w.pieces.map((p) => p.text).join("\n"),
      sent: w.pieces.reduce((n, p) => n + p.sent, 0) + w.pieces.length - 1,
    });
  }

  one(fill) {
    const w = new Walk();
    fill(w);
    this.add(w);
  }

  listOf(value) {
    return listed(value, () => { this.unreadable = true; });
  }
}

// The members of each Converse union. A member the table does not list makes
// the leg unreadable; the members it lists are still read.
const CONTENT_BLOCK = new Set(["text", "toolUse", "toolResult", "document", "searchResult", "citationsContent",
  "reasoningContent", "guardContent", "toolAddition", "toolRemoval", "cachePoint", "image", "video", "audio"]);
const SYSTEM_BLOCK = new Set(["text", "guardContent", "cachePoint"]);
const TOOL_RESULT_BLOCK = new Set(["text", "json", "document", "searchResult", "image", "video"]);
const LOCATION = new Set(["web", "documentChar", "documentPage", "documentChunk", "searchResultLocation"]);
const TOOL_CALL_TYPES = new Set(["tool_use", "server_tool_use", "mcp_tool_use"]);

/** An item that must be {text: string} (citations, search results, document content). */
function textItem(w, item) {
  if (isPlain(item) && presentKeys(item).length === 1 && hasKey(item, "text")) w.string(item.text);
  else w.bad();
}

/** A Converse document: name, context, then a text source; bytes and S3 sources are unreadable. */
function converseDocument(w, d) {
  if (!isPlain(d)) return w.bad();
  for (const k of ["name", "context"]) if (given(d, k)) w.string(d[k]);
  const src = d.source;
  if (!isPlain(src)) return w.bad();
  if (presentKeys(src).some((k) => k !== "text" && k !== "content")) w.bad();
  if (given(src, "text")) w.string(src.text);
  else if (Array.isArray(src.content)) for (const item of src.content) textItem(w, item);
  else w.bad();
}

/** A search result (Converse, or the messages dialect's search_result): title, source, then its content. */
function searchResult(w, sr, typed = false) {
  if (!isPlain(sr)) return w.bad();
  for (const k of ["title", "source"]) if (given(sr, k)) w.string(sr[k]);
  if (!Array.isArray(sr.content)) return w.bad();
  for (const item of sr.content) {
    if (typed) anyBlock(w, item);
    else textItem(w, item);
  }
}

function toolResultItem(w, item) {
  if (!isPlain(item) || !presentKeys(item).length) return w.bad();
  if (presentKeys(item).some((k) => !TOOL_RESULT_BLOCK.has(k))) w.bad();
  if (hasKey(item, "text")) w.string(item.text);
  else if (hasKey(item, "json")) w.json(item.json);
  else if (hasKey(item, "document")) converseDocument(w, item.document);
  else if (hasKey(item, "searchResult")) searchResult(w, item.searchResult);
  else w.bad();   // image, video
}

/** A citation: title, source, the cited passages, and a web location's url and domain. */
function citation(w, c) {
  if (!isPlain(c)) return w.bad();
  for (const k of ["title", "source"]) if (given(c, k)) w.string(c[k]);
  for (const item of w.list(c.sourceContent)) textItem(w, item);
  const loc = c.location;
  if (loc === undefined || loc === null) return;
  if (!isPlain(loc)) return w.bad();
  if (presentKeys(loc).some((k) => !LOCATION.has(k))) w.bad();
  if (hasKey(loc, "web")) {
    const web = loc.web;
    if (!isPlain(web)) return w.bad();
    for (const k of ["url", "domain"]) if (given(web, k)) w.string(web[k]);
  }
}

/** A Converse content block, discriminated by member name; the first member of the table decides. */
function converseBlock(w, b, top) {
  if (!isPlain(b) || !presentKeys(b).length) return w.bad();
  if (presentKeys(b).some((k) => !CONTENT_BLOCK.has(k))) w.bad();
  if (hasKey(b, "text")) return w.string(b.text, top ? { target: b, key: "text" } : null);
  if (hasKey(b, "toolUse")) {
    const tu = b.toolUse;
    if (!isPlain(tu) || !(given(tu, "name") || hasKey(tu, "input"))) return w.bad();
    if (given(tu, "name")) w.string(tu.name);
    if (hasKey(tu, "input")) w.json(tu.input);
    w.call(tu.name, hasKey(tu, "input") ? tu.input : {});
    return undefined;
  }
  if (hasKey(b, "toolResult")) {
    const tr = b.toolResult;
    if (!isPlain(tr) || !Array.isArray(tr.content)) return w.bad();
    for (const item of tr.content) toolResultItem(w, item);
    return undefined;
  }
  if (hasKey(b, "document")) return converseDocument(w, b.document);
  if (hasKey(b, "searchResult")) return searchResult(w, b.searchResult);
  if (hasKey(b, "citationsContent")) {
    const cc = b.citationsContent;
    if (!isPlain(cc)) return w.bad();
    for (const item of w.list(cc.content)) textItem(w, item);
    for (const c of w.list(cc.citations)) citation(w, c);
    return undefined;
  }
  if (hasKey(b, "reasoningContent")) {
    const rc = b.reasoningContent;
    if (!isPlain(rc) || presentKeys(rc).some((k) => k !== "reasoningText" && k !== "redactedContent")) return w.bad();
    if (hasKey(rc, "reasoningText")) {
      const rt = rc.reasoningText;
      if (isPlain(rt)) w.string(rt.text);
      else w.bad();
    }
    return undefined;   // redactedContent is ciphertext for the provider: skipped
  }
  if (hasKey(b, "guardContent")) {
    const gc = b.guardContent;
    if (!isPlain(gc) || presentKeys(gc).length !== 1 || !isPlain(gc.text)) return w.bad();
    return w.string(gc.text.text);
  }
  for (const k of ["toolAddition", "toolRemoval"]) {
    if (hasKey(b, k)) {
      const ref = isPlain(b[k]) ? b[k].tool : undefined;
      if (!isPlain(ref)) return w.bad();
      for (const m of ["name", "serverName"]) if (given(ref, m)) w.string(ref[m]);
      return undefined;
    }
  }
  if (hasKey(b, "cachePoint")) {
    const cp = b.cachePoint;
    if (!isPlain(cp) || presentKeys(cp).some((k) => k !== "type" && k !== "ttl")) w.bad();
    return undefined;
  }
  return w.bad();   // image, video, audio
}

/** A typed block (the messages dialect, and the content parts of chat-completions bodies). */
function typedBlock(w, b, top) {
  const kind = b.type;
  if (kind === "text") {
    w.string(b.text, top ? { target: b, key: "text" } : null);
    for (const c of w.list(b.citations)) {
      if (!isPlain(c)) w.bad();
      else if (given(c, "cited_text")) w.string(c.cited_text);
    }
  } else if (kind === "thinking") {
    w.string(b.thinking);
  } else if (kind === "redacted_thinking") {
    // ciphertext for the provider: skipped
  } else if (TOOL_CALL_TYPES.has(kind)) {
    if (!(given(b, "name") || hasKey(b, "input"))) return w.bad();
    if (given(b, "name")) w.string(b.name);
    if (kind === "mcp_tool_use" && given(b, "server_name")) w.string(b.server_name);
    if (hasKey(b, "input")) w.json(b.input);
    w.call(b.name, hasKey(b, "input") ? b.input : {});
  } else if (kind === "tool_result" || kind === "mcp_tool_result") {
    const c = b.content;
    if (typeof c === "string") w.string(c);
    else if (Array.isArray(c)) for (const item of c) anyBlock(w, item);
    else if (c !== undefined && c !== null) w.bad();
  } else if (kind === "document") {
    for (const k of ["title", "context"]) if (given(b, k)) w.string(b[k]);
    const src = b.source;
    if (!isPlain(src)) return w.bad();
    if (src.type === "text") {
      w.string(src.data);
    } else if (src.type === "content") {
      const c = src.content;
      if (typeof c === "string") w.string(c);
      else if (Array.isArray(c)) for (const item of c) anyBlock(w, item);
      else w.bad();
    } else {
      w.bad();   // base64, url, file
    }
  } else if (kind === "search_result") {
    searchResult(w, b, true);
  } else {
    w.bad();     // image, image_url, input_audio, audio, video, file, and any type added later
  }
  return undefined;
}

function anyBlock(w, b, top = false) {
  if (isPlain(b) && typeof b.type === "string") typedBlock(w, b, top);
  else converseBlock(w, b, top);
}

/** Every message but assistant ones, one segment each (system, developer, tool and any role added later). */
function walkMessages(s, messages) {
  if (!Array.isArray(messages)) {
    s.unreadable = true;
    return;
  }
  for (const m of messages) {
    if (!isPlain(m)) {
      s.unreadable = true;
      continue;
    }
    if (m.role === "assistant") continue;
    const w = new Walk();
    if (given(m, "name")) w.string(m.name);   // a chat-completions message name reaches the model
    const content = m.content;
    if (typeof content === "string") w.string(content);
    else if (Array.isArray(content)) for (const b of content) anyBlock(w, b);
    else w.bad();
    s.add(w);
  }
}

/** A system field: a string, or blocks (an untyped one is a SystemContentBlock union). */
function walkSystem(s, system) {
  if (system === undefined || system === null) return;
  const w = new Walk();
  if (typeof system === "string") {
    w.string(system);
  } else if (Array.isArray(system)) {
    for (const b of system) {
      if (isPlain(b) && typeof b.type !== "string" && presentKeys(b).some((k) => !SYSTEM_BLOCK.has(k))) w.bad();
      anyBlock(w, b);
    }
  } else {
    w.bad();
  }
  s.add(w);
}

/** Converse and ConverseStream: system, prompt variables (in name order), then messages. */
function converseRequest(body) {
  const s = new Segments();
  if (!isPlain(body)) return { dialect: "converse", segments: [], unreadable: true };
  walkSystem(s, body.system);
  const pv = body.promptVariables;
  if (pv !== undefined && pv !== null) {
    if (!isPlain(pv)) {
      s.unreadable = true;
    } else {
      for (const name of presentKeys(pv).sort(byCodePoint)) {
        const v = pv[name];
        s.one((w) => (isPlain(v) && presentKeys(v).length === 1 && hasKey(v, "text") ? w.string(v.text) : w.bad()));
      }
    }
  }
  if (hasKey(body, "messages")) walkMessages(s, body.messages);
  return { dialect: "converse", segments: s.list, unreadable: s.unreadable };
}

// The binary sweep leaves out what walkers skip on purpose: the members named
// in the skip lists, redacted reasoning, and (in requests) turns not walked.
const SKIP_LISTED = new Set(["redactedContent", "toolUseId", "type", "status", "signature", "qualifiers", "format",
  "citations", "cache_control", "id", "tool_use_id", "is_error"]);

/** True when a string the sweep looks at is binary or a data URI, in any member of a body. */
function swept(value, request, depth = 0) {
  if (typeof value === "string") return readForAirs(value).unreadable;
  if (depth > MAX_DEPTH) return true;
  if (Array.isArray(value)) return value.some((v) => swept(v, request, depth + 1));
  if (isPlain(value)) {
    if (value.type === "redacted_thinking") return false;
    if (request && (value.role === "assistant" || value.role === "CHATBOT")) return false;
    return Object.keys(value).some((k) => !SKIP_LISTED.has(k) && swept(value[k], request, depth + 1));
  }
  return false;
}

const IMAGE_MEMBERS = new Set(["image", "images", "inputImage", "conditionImage", "maskImage", "referenceImage",
  "sourceImage", "video"]);

function present(v) {
  if (v === undefined || v === null || v === "") return false;
  if (Array.isArray(v)) return v.length > 0;
  if (isPlain(v)) return Object.keys(v).length > 0;
  return true;
}

/** Image and video generation bodies: members in name order, list items in order. */
function taskWalk(s, node, depth = 0) {
  if (depth > MAX_DEPTH) {
    s.unreadable = true;
    return;
  }
  if (isPlain(node)) {
    for (const k of Object.keys(node).sort(byCodePoint)) {
      const v = node[k];
      if ((k === "text" || k === "negativeText" || k === "maskPrompt") && typeof v === "string") s.one((w) => w.string(v));
      else if (IMAGE_MEMBERS.has(k)) { if (present(v)) s.unreadable = true; } else taskWalk(s, v, depth + 1);
    }
  } else if (Array.isArray(node)) {
    for (const item of node) taskWalk(s, item, depth + 1);
  }
}

function messagesWalk(s, body) {
  walkSystem(s, body.system);
  walkMessages(s, body.messages);
}

/** A chat body with one newest message: preamble, documents, history (not the model's turns), tool results, message. */
function messageWalk(s, body) {
  if (hasKey(body, "preamble")) s.one((w) => w.string(body.preamble));
  const documents = s.listOf(body.documents);
  const history = s.listOf(body.chat_history);
  const results = s.listOf(body.tool_results);
  for (const item of documents) s.one((w) => w.json(item));
  for (const turn of history) {
    if (!isPlain(turn)) {
      s.unreadable = true;
      continue;
    }
    if (turn.role === "CHATBOT") continue;
    const w = new Walk();
    if (given(turn, "message")) w.string(turn.message);
    if (hasKey(turn, "tool_results")) w.json(turn.tool_results);
    s.add(w);
  }
  for (const item of results) s.one((w) => w.json(item));
  s.one((w) => w.string(body.message));
}

/** Embedding bodies with a texts or inputs list: each string is a segment; an object item's content parts are read. */
function textsWalk(s, body) {
  for (const t of s.listOf(body.texts)) s.one((w) => w.string(t));
  for (const item of s.listOf(body.inputs)) {
    if (typeof item === "string") {
      s.one((w) => w.string(item));
      continue;
    }
    const w = new Walk();
    const content = isPlain(item) ? item.content : undefined;
    if (!Array.isArray(content)) w.bad();
    for (const part of Array.isArray(content) ? content : []) anyBlock(w, part);
    s.add(w);
  }
  if (present(body.images)) s.unreadable = true;
}

function inputTextWalk(s, body) {
  s.one((w) => w.string(body.inputText));
  if (present(body.inputImage)) s.unreadable = true;
}

/** Text-completion bodies: prompt, then every other string member whose name ends in "prompt". */
function promptWalk(s, body) {
  s.one((w) => w.string(body.prompt));
  for (const k of Object.keys(body).sort(byCodePoint)) {
    if (k !== "prompt" && /prompt$/i.test(k) && typeof body[k] === "string") s.one((w) => w.string(body[k]));
  }
  if (["images", "image", "init_image", "mask"].some((k) => present(body[k]))) s.unreadable = true;
}

// Request dialects of InvokeModel bodies. Every dialect whose test holds is
// walked, so a second discriminator in one body hides nothing.
const REQUEST_DIALECTS = [
  ["task", (b) => typeof b.taskType === "string", taskWalk],
  ["messages", (b) => Array.isArray(b.messages), messagesWalk],
  ["message", (b) => typeof b.message === "string", messageWalk],
  ["texts", (b) => Array.isArray(b.texts) || Array.isArray(b.inputs), textsWalk],
  ["input-text", (b) => typeof b.inputText === "string", inputTextWalk],
  ["prompt", (b) => typeof b.prompt === "string", promptWalk],
];

function invokeRequest(body, fallback) {
  const s = new Segments();
  const names = [];
  for (const [name, test, walk] of REQUEST_DIALECTS) {
    if (!test(body)) continue;
    const part = new Segments();
    walk(part, body);
    if (part.list.length || part.unreadable) {
      names.push(name);
      s.list.push(...part.list);
      if (part.unreadable) s.unreadable = true;
    }
  }
  if (!names.length) return fallback();
  return { dialect: names.join("+"), segments: s.list, unreadable: s.unreadable || swept(body, true) };
}

function parseJson(text) {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false };
  }
}

/** A body as text: a string, or bytes that are valid UTF-8; null for anything that cannot be read without consuming it. */
function bodyText(body) {
  if (typeof body === "string") return body;
  if (isBytes(body)) return utf8OrNull(body);
  return null;
}

/** The raw-body fallback: one segment, the body read as one text (JSON read in place, binary cut). */
function rawRead(body, text, parsed, request) {
  const read = readForAirs(isBytes(body) ? body : text);
  const unreadable = read.unreadable || (parsed.ok && swept(parsed.value, request));
  if (read.text === null || blank(read.text)) return { text: null, unreadable };
  return { text: read.text, sent: Math.min(cpLength(text), cpLength(read.text)), unreadable };
}

function invokeBody(body) {
  const text = bodyText(body);
  if (text === null) return { dialect: "raw", segments: [], unreadable: true };
  const parsed = parseJson(text);
  const fallback = () => {
    const raw = rawRead(body, text, parsed, true);
    return { dialect: "raw", segments: raw.text === null ? [] : [{ text: raw.text, sent: raw.sent }], unreadable: raw.unreadable };
  };
  if (!parsed.ok || !isPlain(parsed.value)) return fallback();
  return invokeRequest(parsed.value, fallback);
}

/**
 * {dialect, segments: [{text, sent}], unreadable} for the input of an
 * operation, or {skip}. Never throws: anything that fails while reading makes
 * the leg unreadable.
 */
function promptSegments(operation, input) {
  try {
    if (operation === "Converse" || operation === "ConverseStream") return converseRequest(input);
    if (operation === "InvokeModel" || operation === "InvokeModelWithResponseStream") return invokeBody(input?.body);
    if (operation === "StartAsyncInvoke") {
      const modelInput = isPlain(input) ? input.modelInput : undefined;
      const fallback = () => {
        const { text, unreadable } = readForAirs(modelInput, true);
        const segments = text !== null && !blank(text) ? [{ text, sent: cpLength(text) }] : [];
        return { dialect: "raw", segments, unreadable };
      };
      return isPlain(modelInput) ? invokeRequest(modelInput, fallback) : fallback();
    }
    if (SKIPPED_OPERATIONS.has(operation)) return { skip: "operation" };
    return { skip: "untouched" };
  } catch {
    return { dialect: "raw", segments: [], unreadable: true };
  }
}

/** A reply walk: its pieces, unreadable flag and tool calls, and the members of `body` that copy its text. */
function piecesOf(dialect, w, extra = false, body = null) {
  return { dialect, pieces: w.pieces, unreadable: w.unreadable || extra, calls: w.calls ?? [], copies: copiesOf(dialect, body) };
}

/**
 * The members of a reply that hold another copy of its text, by name: token
 * lists with each token's probability (a choice's logprobs, a generation's
 * token likelihoods, a completion's tokens), an audio transcript (a message's
 * audio), the spans a text reply cites and the conversation it repeats
 * (citations, chat_history), a guardrail's trace of what it matched and of
 * the model's output, and the model's own members a Converse caller asked
 * for. Masking cannot rewrite them, so a reply that holds one is withheld
 * rather than masked, whether or not the copy holds the sensitive text. A
 * member that is null or empty holds nothing.
 */
function copiesOf(dialect, body) {
  const found = [];
  if (!isPlain(body)) return found;
  const check = (containers, member, name) => {
    if (!found.includes(name) && containers.some((c) => hasKey(c, member) && present(c[member]))) found.push(name);
  };
  const items = (key) => (Array.isArray(body[key]) ? body[key].filter(isPlain) : []);
  if (dialect === "converse") {
    check([body], "additionalModelResponseFields", "additionalModelResponseFields");
    check([body.trace], "guardrail", "trace.guardrail");
    return found;
  }
  check([body["amazon-bedrock-trace"]], "guardrail", "amazon-bedrock-trace.guardrail");
  if (dialect === "choices") {
    check(items("choices"), "logprobs", "choices[].logprobs");
    check(items("choices").map((c) => c.message), "audio", "choices[].message.audio");
  } else if (dialect === "generations") {
    check(items("generations"), "token_likelihoods", "generations[].token_likelihoods");
  } else if (dialect === "completions") {
    check(items("completions").map((c) => c.data), "tokens", "completions[].data.tokens");
  } else if (dialect === "text") {
    check([body], "citations", "citations");
    check([body], "chat_history", "chat_history");
  }
  return found;
}

function allHold(items, names) {
  return items.length > 0 && items.every((i) => isPlain(i) && names.some((n) => Object.hasOwn(i, n)));
}

/** Tool-call arguments as the model wrote them: a JSON string is decoded, anything else kept. */
function callArguments(args) {
  if (args === undefined || args === null) return {};
  if (typeof args !== "string") return args;
  const parsed = parseJson(args);
  return parsed.ok ? parsed.value : args;
}

function functionCall(w, fn) {
  if (given(fn, "name")) w.string(fn.name);
  if (given(fn, "arguments")) w.value(fn.arguments);
  w.call(fn.name, callArguments(fn.arguments));
}

/**
 * Every string a value holds, each read as reply text: an object's members in name order, a list's items in order.
 * Member names, numbers, true, false and null hold no text. A value nested more than MAX_DEPTH levels deep is
 * unreadable. The walk keeps its own stack, so no nesting can exhaust the call stack.
 */
function stringsHeld(w, value) {
  const stack = [[value][Symbol.iterator]()];
  while (stack.length) {
    const next = stack.at(-1).next();
    if (next.done) {
      stack.pop();
      continue;
    }
    if (stack.length - 1 > MAX_DEPTH) {
      w.bad();
      return;
    }
    const node = next.value;
    if (typeof node === "string") w.value(node);
    else if (Array.isArray(node)) stack.push(node[Symbol.iterator]());
    else if (isPlain(node)) stack.push(Object.keys(node).sort().map((k) => node[k])[Symbol.iterator]());
  }
}

/**
 * A message's audio (Chat Completions style): its transcript is reply text; its data, the audio itself, cannot be
 * read as text, like other binary content.
 */
function audioOf(w, audio) {
  if (audio === undefined || audio === null) return;
  if (!isPlain(audio)) {
    w.bad();
    return;
  }
  if (given(audio, "transcript")) w.string(audio.transcript);
  if (present(audio.data)) w.bad();
}

/** The pieces of a parsed InvokeModel reply; the provider fixes a reply's shape, so the first matching dialect decides. */
function invokeReply(body, fallback) {
  const w = new Walk([]);
  const sweep = swept(body, false);
  if (Array.isArray(body.images) && body.images.length) return { dialect: "image", pieces: [], unreadable: true, calls: [] };
  if (["embedding", "embeddings", "embeddingsByType"].some((k) => Object.hasOwn(body, k))) return { skip: "embedding" };
  if (Array.isArray(body.choices)) {
    for (const ch of body.choices) {
      if (!isPlain(ch)) {
        w.bad();
        continue;
      }
      const msg = ch.message;
      if (isPlain(msg)) {
        const c = msg.content;
        if (typeof c === "string") w.string(c, { target: msg, key: "content" });
        else if (Array.isArray(c)) for (const part of c) anyBlock(w, part);
        else if (c !== undefined && c !== null) w.bad();
        for (const k of ["reasoning_content", "reasoning", "refusal"]) if (given(msg, k)) w.value(msg[k]);
        audioOf(w, msg.audio);
        for (const tc of w.list(msg.tool_calls)) {
          const fn = isPlain(tc) ? tc.function : undefined;
          if (isPlain(fn)) functionCall(w, fn);
          else w.bad();
        }
        if (given(msg, "function_call")) {
          if (isPlain(msg.function_call)) functionCall(w, msg.function_call);
          else w.bad();
        }
        for (const a of w.list(msg.annotations)) {
          if (!isPlain(a)) {
            w.bad();
          } else if (given(a, "url_citation")) {
            const uc = a.url_citation;
            if (!isPlain(uc)) w.bad();
            else for (const k of ["title", "url"]) if (given(uc, k)) w.string(uc[k]);
          }
        }
      } else if (msg !== undefined && msg !== null) {
        w.bad();
      }
      if (given(ch, "text")) w.string(ch.text, { target: ch, key: "text" });
    }
    return piecesOf("choices", w, sweep, body);
  }
  if (Array.isArray(body.content)) {
    for (const b of body.content) anyBlock(w, b, true);
    return piecesOf("content", w, sweep, body);
  }
  const out = body.output;
  if (isPlain(out) && isPlain(out.message) && Array.isArray(out.message.content)) {
    for (const b of out.message.content) anyBlock(w, b, true);
    return piecesOf("output-message", w, sweep, body);
  }
  const each = (key, member) => {
    for (const item of body[key]) {
      if (isPlain(item)) w.string(item[member], { target: item, key: member });
      else w.bad();
    }
  };
  if (Array.isArray(body.results) && allHold(body.results, ["relevance_score", "relevanceScore"])) return { skip: "rerank" };
  if (Array.isArray(body.results) && allHold(body.results, ["outputText"])) {
    each("results", "outputText");
    return piecesOf("results", w, sweep, body);
  }
  if (typeof body.generation === "string") {
    w.string(body.generation, { target: body, key: "generation" });
    return piecesOf("generation", w, sweep, body);
  }
  if (Array.isArray(body.outputs)) {
    each("outputs", "text");
    return piecesOf("outputs", w, sweep, body);
  }
  if (Array.isArray(body.generations)) {
    each("generations", "text");
    return piecesOf("generations", w, sweep, body);
  }
  if (typeof body.text === "string" || Array.isArray(body.tool_calls)) {
    if (typeof body.text === "string") w.string(body.text, { target: body, key: "text" });
    for (const tc of w.list(body.tool_calls)) {
      if (!isPlain(tc)) {
        w.bad();
        continue;
      }
      if (given(tc, "name")) w.string(tc.name);
      if (hasKey(tc, "parameters")) w.json(tc.parameters);
      w.call(tc.name, hasKey(tc, "parameters") ? tc.parameters : {});
    }
    if (given(body, "search_queries")) stringsHeld(w, body.search_queries);   // the queries the model wrote
    return piecesOf("text", w, sweep, body);
  }
  if (Array.isArray(body.completions)) {
    for (const item of body.completions) {
      const data = isPlain(item) ? item.data : undefined;
      if (isPlain(data)) w.string(data.text, { target: data, key: "text" });
      else w.bad();
    }
    return piecesOf("completions", w, sweep, body);
  }
  if (typeof body.completion === "string") {
    w.string(body.completion, { target: body, key: "completion" });
    return piecesOf("completion", w, sweep, body);
  }
  return fallback();
}

function invokeReplyBody(body) {
  const text = bodyText(body);
  if (text === null) return { dialect: "raw", pieces: [], unreadable: true, calls: [] };
  const parsed = parseJson(text);
  const fallback = () => {
    const raw = rawRead(body, text, parsed, false);
    const pieces = raw.text === null ? [] : [{ text: raw.text, maskable: false, source: null, place: null, sent: raw.sent }];
    return { dialect: "raw", pieces, unreadable: raw.unreadable, calls: [] };
  };
  if (!parsed.ok || !isPlain(parsed.value)) return fallback();
  const walked = invokeReply(parsed.value, fallback);
  if (!walked.skip) walked.document = parsed.value;
  return walked;
}

/** A Converse reply: its message's content blocks, then the strings of additionalModelResponseFields (the model's own members the caller asked for). */
function converseReply(output) {
  const w = new Walk([]);
  const message = isPlain(output) && isPlain(output.output) ? output.output.message : undefined;
  const content = isPlain(message) ? message.content : undefined;
  for (const b of Array.isArray(content) ? content : []) anyBlock(w, b, true);
  if (given(output, "additionalModelResponseFields")) stringsHeld(w, output.additionalModelResponseFields);
  return piecesOf("converse", w, false, output);
}

/**
 * {dialect, pieces: [{text, maskable, source, place, sent}], unreadable,
 * calls} for a non-streamed reply, or {skip}. Streamed replies are assembled
 * from their events first (see the stream guard). Never throws.
 */
function responsePieces(operation, output) {
  try {
    if (STREAM_OPERATIONS.has(operation)) return { skip: "stream" };
    if (operation === "StartAsyncInvoke") return { skip: "no-response" };
    if (SKIPPED_OPERATIONS.has(operation)) return { skip: "operation" };
    if (operation === "Converse") return converseReply(output);
    if (operation === "InvokeModel") return invokeReplyBody(output?.body);
    return { skip: "untouched" };
  } catch {
    return { dialect: "raw", pieces: [], unreadable: true, calls: [] };
  }
}

const DIALECTS = Object.freeze(["converse", "task", "messages", "message", "texts", "input-text", "prompt", "raw",
  "image", "choices", "content", "output-message", "results", "generation", "outputs", "generations", "text",
  "completions", "completion"]);

// --------------------------------------------------------------------------
// streamed replies: assembled from their events, then walked like a reply
// --------------------------------------------------------------------------

const CONVERSE_EVENTS = new Set(["messageStart", "contentBlockStart", "contentBlockDelta", "contentBlockStop",
  "messageStop", "metadata"]);
const STREAM_LABELS = new Set(["amazon-bedrock-invocationMetrics"]);
const MESSAGE_EVENT_TYPES = new Set(["message_start", "content_block_start", "content_block_delta",
  "content_block_stop", "message_delta", "message_stop", "ping", "error"]);

/** The content blocks of a Converse-shaped event stream (ConverseStream, or stream chunks carrying those events). */
class ConverseEvents {
  constructor() {
    this.blocks = new Map();
    this.unreadable = false;
    this.done = false;
    this.last = -1;
    this.fields = [];   // the additionalModelResponseFields a messageStop event carries
  }

  block(index) {
    const key = Number.isInteger(index) ? index : -1;
    if (key > this.last) this.last = key;
    let b = this.blocks.get(key);
    if (!b) {
      b = { text: "", tool: null, input: "", reasoning: "", citations: [], results: null, image: false };
      this.blocks.set(key, b);
    }
    return b;
  }

  add(event) {
    if (!isPlain(event)) {
      this.unreadable = true;
      return;
    }
    for (const k of presentKeys(event)) {
      const v = event[k];
      if (k === "contentBlockStart") this.start(v);
      else if (k === "contentBlockDelta") this.delta(v);
      else if (k === "messageStop" || k === "metadata") {
        this.done = true;
        if (k === "messageStop" && given(v, "additionalModelResponseFields")) this.fields.push(v.additionalModelResponseFields);
      } else if (k !== "messageStart" && k !== "contentBlockStop" && !STREAM_LABELS.has(k) && !k.endsWith("Exception")) {
        this.unreadable = true;   // an event an SDK or model adds later
      }
    }
  }

  start(e) {
    if (!isPlain(e) || !isPlain(e.start)) {
      this.unreadable = true;
      return;
    }
    const b = this.block(e.contentBlockIndex);
    for (const k of presentKeys(e.start)) {
      const v = e.start[k];
      if (k === "toolUse" && isPlain(v)) b.tool = v;
      else if (k === "toolResult" && isPlain(v)) b.results = b.results ?? [];
      else if (k === "image") b.image = true;
      else this.unreadable = true;
    }
  }

  delta(e) {
    if (!isPlain(e) || !isPlain(e.delta)) {
      this.unreadable = true;
      return;
    }
    const b = this.block(e.contentBlockIndex);
    for (const k of presentKeys(e.delta)) {
      const v = e.delta[k];
      if (k === "text" && typeof v === "string") {
        b.text += v;
      } else if (k === "toolUse" && isPlain(v) && typeof v.input === "string") {
        b.input += v.input;
        b.tool = b.tool ?? {};
      } else if (k === "reasoningContent" && isPlain(v)) {
        if (typeof v.text === "string") b.reasoning += v.text;
        else if (v.text !== undefined && v.text !== null) this.unreadable = true;   // a reasoning text that is not a string
        if (presentKeys(v).some((m) => m !== "text" && m !== "redactedContent" && m !== "signature")) this.unreadable = true;
      } else if (k === "citation") {
        b.citations.push(v);
      } else if (k === "toolResult" && Array.isArray(v)) {
        b.results = [...(b.results ?? []), ...v];
      } else if (k === "image") {
        b.image = true;
      } else {
        this.unreadable = true;
      }
    }
  }

  content() {
    const content = [];
    for (const key of [...this.blocks.keys()].sort((a, b) => a - b)) {
      const b = this.blocks.get(key);
      if (b.text) content.push({ text: b.text });
      if (b.reasoning) content.push({ reasoningContent: { reasoningText: { text: b.reasoning } } });
      if (b.tool) content.push({ toolUse: { ...b.tool, input: b.input ? callArguments(b.input) : (b.tool.input ?? {}) } });
      if (b.citations.length) content.push({ citationsContent: { content: [], citations: b.citations } });
      if (b.results) content.push({ toolResult: { content: b.results } });
      if (b.image) content.push({ image: {} });
    }
    return content;
  }

  walked() {
    const reply = { output: { message: { role: "assistant", content: this.content() } } };
    // read like the same member of a Converse reply
    if (this.fields.length) reply.additionalModelResponseFields = this.fields.length === 1 ? this.fields[0] : this.fields;
    const walked = converseReply(reply);
    if (this.unreadable) walked.unreadable = true;
    return walked;
  }
}

/** True when a stream chunk reports that the reply is complete. */
function completes(doc) {
  if (!isPlain(doc)) return false;
  if (Object.hasOwn(doc, "amazon-bedrock-invocationMetrics")) return true;
  if (doc.type === "message_delta" || doc.type === "message_stop") return true;
  if (Object.hasOwn(doc, "messageStop") || Object.hasOwn(doc, "metadata")) return true;
  if (Array.isArray(doc.choices) && doc.choices.some((c) => isPlain(c) && c.finish_reason != null)) return true;
  if (["stop_reason", "completionReason", "finish_reason"].some((k) => doc[k] != null)) return true;
  if (doc.is_finished === true || doc.event_type === "stream-end") return true;
  return Array.isArray(doc.outputs) && doc.outputs.some((o) => isPlain(o) && o.stop_reason != null);
}

function assembleMessageEvents(docs) {
  const blocks = new Map();
  let unreadable = false;
  const piece = (v) => {
    if (typeof v === "string") return v;
    unreadable = true;
    return "";
  };
  // A text or thinking the block started with, joined with a piece a delta streamed: a start that is not a string
  // (null aside) is unreadable, and the pieces are still read.
  const joinedTo = (start, more) => {
    if (start !== undefined && start !== null && typeof start !== "string") unreadable = true;
    return (typeof start === "string" ? start : "") + more;
  };
  for (const d of docs) {
    if ((d.type === "content_block_start" || d.type === "content_block_delta") && !Number.isInteger(d.index)) {
      unreadable = true;   // a block index that is not a number: that event cannot be placed
    } else if (d.type === "content_block_start") {
      if (isPlain(d.content_block)) blocks.set(d.index, { block: { ...d.content_block }, partial: "" });
      else unreadable = true;
    } else if (d.type === "content_block_delta") {
      if (!blocks.has(d.index)) blocks.set(d.index, { block: { type: "text", text: "" }, partial: "" });
      const entry = blocks.get(d.index);
      const delta = d.delta;
      if (!isPlain(delta)) {
        unreadable = true;
      } else if (delta.type === "text_delta") {
        entry.block.text = joinedTo(entry.block.text, piece(delta.text));
      } else if (delta.type === "input_json_delta") {
        entry.partial += piece(delta.partial_json);
      } else if (delta.type === "thinking_delta") {
        entry.block.thinking = joinedTo(entry.block.thinking, piece(delta.thinking));
      } else if (delta.type === "citations_delta") {
        entry.block.citations = [...listed(entry.block.citations, () => { unreadable = true; }), delta.citation];
      } else if (delta.type !== "signature_delta") {
        unreadable = true;
      }
    } else if (d.type === "error" || !MESSAGE_EVENT_TYPES.has(d.type)) {
      unreadable = true;   // an error inside the stream, or an event added later
    }
  }
  const content = [...blocks.keys()].sort((a, b) => a - b).map((k) => {
    const { block, partial } = blocks.get(k);
    if (partial) block.input = callArguments(partial);
    return block;
  });
  return { body: { content }, unreadable };
}

/** The members of a streamed choice that are read as such, or that carry no text of their own. */
const CHOICE_MEMBERS = new Set(["index", "delta", "message", "text", "finish_reason", "stop_reason", "logprobs"]);

/**
 * A choice's obfuscation member: random letters and digits some model services add to every chunk to even out chunk
 * sizes. It carries no text, and its pieces joined can make one run long enough to read as binary, so a piece that
 * holds no free text (a string of at most 256 characters without white space or "://") is not read. Any other value
 * is read like any other member of the choice.
 */
function isPadding(name, value) {
  if (name !== "obfuscation" || typeof value !== "string" || value.includes("://") || cpLength(value) > 256) return false;
  for (let i = 0; i < value.length; i += 1) if (isWhite(value.charCodeAt(i))) return false;
  return true;
}

/**
 * The members of a streamed choice outside its delta and message, one per line: the pieces of a member streamed as
 * strings joined in order (like a delta), any other value as JSON text.
 */
function otherText(other) {
  const lines = [];
  for (const values of other.values()) {
    if (values.every((v) => typeof v === "string")) lines.push(values.join(""));
    else for (const v of values) lines.push(typeof v === "string" ? v : JSON.stringify(v));
  }
  return lines.join("\n");
}

/**
 * A member a stream sends in pieces, as the reply not streamed holds it: its strings joined; a piece of another type
 * is kept as it came (alone, it is the value; beside text, the joined text comes first, then each such piece), so the
 * walker reads it, or finds it unreadable, as it does in that reply. Nothing a delta carries is dropped.
 */
class Streamed {
  constructor() {
    this.text = "";
    this.values = [];
  }

  add(v) {
    if (v === undefined || v === null) return;
    if (typeof v === "string") this.text += v;
    else this.values.push(v);
  }

  get empty() {
    return this.text === "" && !this.values.length;
  }

  value() {
    if (!this.values.length) return this.text;
    if (this.values.length === 1 && this.text === "") return this.values[0];
    return [...(this.text ? [this.text] : []), ...this.values];
  }
}

const STREAMED_MEMBERS = ["reasoning_content", "reasoning", "refusal"];

function assembleChoices(docs) {
  const choices = new Map();
  let unreadable = false;
  const bad = () => { unreadable = true; };
  for (const d of docs) {
    for (const ch of Array.isArray(d.choices) ? d.choices : []) {
      if (!isPlain(ch)) {
        unreadable = true;
        continue;
      }
      const key = Number.isInteger(ch.index) ? ch.index : 0;
      if (!choices.has(key)) {
        choices.set(key, { message: { role: "assistant" }, text: undefined, beside: [], other: new Map(),
          content: { text: "", parts: [], seen: false }, members: new Map(STREAMED_MEMBERS.map((k) => [k, new Streamed()])),
          tools: new Map(), fn: null, annotations: [] });
      }
      const acc = choices.get(key);
      const keep = (name, value) => {
        if (!acc.other.has(name)) acc.other.set(name, []);
        acc.other.get(name).push(value);
      };
      // Some models stream each piece as a whole message: it is read as the delta. A message beside a delta is read
      // too, whole, after the pieces (its text may be read twice, and its tool calls are scanned). A delta or
      // message that is not an object makes the reply unreadable, and its text is still read.
      const parts = [];
      for (const name of ["delta", "message"]) {
        const value = ch[name];
        if (isPlain(value)) parts.push(value);
        else if (value !== undefined && value !== null) {
          unreadable = true;
          keep(name, value);
        }
      }
      if (parts.length === 2) acc.beside.push(parts[1]);
      // A member the assembler does not know is read as well; padding is not (isPadding).
      for (const [name, value] of Object.entries(ch)) {
        if (!CHOICE_MEMBERS.has(name) && value !== undefined && value !== null && !isPadding(name, value)) keep(name, value);
      }
      const delta = parts[0];
      if (isPlain(delta)) {
        // Content streamed as text, as lists of parts, or both: all of it is kept; any other value is unreadable.
        const content = delta.content;
        if (typeof content === "string") acc.content.text += content;
        else if (Array.isArray(content)) acc.content.parts.push(...content);
        else if (content !== undefined && content !== null) unreadable = true;
        if (content !== undefined && content !== null) acc.content.seen = true;
        for (const k of STREAMED_MEMBERS) acc.members.get(k).add(delta[k]);
        for (const tc of listed(delta.tool_calls, bad)) {
          if (!isPlain(tc)) {
            unreadable = true;
            continue;
          }
          const index = Number.isInteger(tc.index) ? tc.index : acc.tools.size;
          if (!acc.tools.has(index)) acc.tools.set(index, { id: tc.id, type: tc.type ?? "function", name: new Streamed(), arguments: new Streamed() });
          const call = acc.tools.get(index);
          if (isPlain(tc.function)) {
            call.name.add(tc.function.name);   // a name that is not a string is kept: the walker finds it unreadable
            call.arguments.add(tc.function.arguments);
          } else if (tc.function !== undefined && tc.function !== null) {
            unreadable = true;   // a function that is not an object
          }
        }
        if (isPlain(delta.function_call)) {
          acc.fn = acc.fn ?? { name: new Streamed(), arguments: new Streamed() };
          acc.fn.name.add(delta.function_call.name);
          acc.fn.arguments.add(delta.function_call.arguments);
        } else if (delta.function_call !== undefined && delta.function_call !== null) {
          unreadable = true;   // a function call that is not an object
        }
        acc.annotations.push(...listed(delta.annotations, bad));
        // An audio reply streams its transcript in pieces, joined in order.
        const audio = delta.audio;
        if (isPlain(audio)) {
          if (typeof audio.transcript === "string") acc.transcript = (acc.transcript ?? "") + audio.transcript;
          else if (audio.transcript !== undefined && audio.transcript !== null) unreadable = true;
          if (present(audio.data)) unreadable = true;   // the audio itself, like other binary content
        } else if (audio !== undefined && audio !== null) {
          unreadable = true;
        }
      }
      if (typeof ch.text === "string") acc.text = (acc.text ?? "") + ch.text;
      else if (ch.text !== undefined && ch.text !== null) {
        unreadable = true; // a text that is not a string, like a delta that is not an object
        keep("text", ch.text);
      }
    }
  }
  const out = [...choices.keys()].sort((a, b) => a - b).flatMap((k) => {
    const acc = choices.get(k);
    const message = { ...acc.message };
    // Text streamed beside lists of parts goes first, as one more text part.
    const { text, parts, seen } = acc.content;
    if (parts.length) message.content = text ? [{ type: "text", text }, ...parts] : parts;
    else if (seen) message.content = text;
    for (const [name, member] of acc.members) if (!member.empty) message[name] = member.value();
    const toolCalls = [...acc.tools.keys()].sort((a, b) => a - b).map((i) => {
      const call = acc.tools.get(i);
      return { id: call.id, type: call.type, function: { name: call.name.value(), arguments: call.arguments.value() } };
    });
    if (toolCalls.length) message.tool_calls = toolCalls;
    if (acc.fn) message.function_call = { name: acc.fn.name.value(), arguments: acc.fn.arguments.value() };
    if (acc.annotations.length) message.annotations = acc.annotations;
    if (acc.transcript !== undefined) message.audio = { transcript: acc.transcript };
    const choice = { message };
    if (acc.text !== undefined) choice.text = acc.text;
    const more = acc.beside.map((m) => ({ message: m }));
    if (acc.other.size) more.push({ text: otherText(acc.other) });
    return [choice, ...more];
  });
  return { body: { choices: out }, unreadable };
}

/** The pieces of a member a text stream sends in each chunk, joined; a piece that is not a string (null aside) calls bad(). */
const joined = (docs, key, bad) => docs.map((d) => {
  const v = d[key];
  if (typeof v === "string") return v;
  if (v !== undefined && v !== null) bad();
  return "";
}).join("");

/** The items of a list each chunk carries (outputs, generations), their texts joined by index; an item that is not an object, or a text that is not a string, calls bad(). */
function joinedItems(docs, key, member, bad) {
  const byIndex = new Map();
  for (const d of docs) {
    listed(d[key], bad).forEach((item, i) => {
      if (!isPlain(item)) {
        bad();
        return;
      }
      const index = Number.isInteger(item.index) ? item.index : i;
      byIndex.set(index, (byIndex.get(index) ?? "") + joined([item], member, bad));
    });
  }
  return [...byIndex.keys()].sort((a, b) => a - b).map((k) => ({ [member]: byIndex.get(k) }));
}

/**
 * The reply text of a chat stream with one newest message. The text of its
 * tool-call chunks repeats in the tool-calls event that follows them, so it
 * is read only when no such event came; their tool-call deltas, citations,
 * search results and documents repeat the final tool calls, the reply text
 * or the request's documents, and are labels. Its search queries are read
 * with the reply (chatStreamBody), as in the reply not streamed.
 */
function chatStreamText(docs, bad) {
  const generated = docs.some((d) => d.event_type === "tool-calls-generation");
  return joined(docs.filter((d) => d.event_type !== "tool-calls-chunk" || !generated), "text", bad);
}

/** The reply a chat stream with one newest message assembles to: its text, tool calls and search queries. */
function chatStreamBody(docs, bad) {
  const body = { text: chatStreamText(docs, bad), tool_calls: docs.flatMap((d) => listed(d.tool_calls, bad)) };
  const queries = docs.filter((d) => given(d, "search_queries"))
    .flatMap((d) => (Array.isArray(d.search_queries) ? d.search_queries : [d.search_queries]));
  if (queries.length) body.search_queries = queries;
  return body;
}

// Text-completion streams: each chunk carries a part of the reply under one member. Each builder takes the chunks
// and bad(), which a piece of another type than its member takes calls.
const TEXT_STREAMS = [
  [(d) => Object.hasOwn(d, "outputText"), (docs, bad) => ({ results: [{ outputText: joined(docs, "outputText", bad) }] })],
  [(d) => Object.hasOwn(d, "generation"), (docs, bad) => ({ generation: joined(docs, "generation", bad) })],
  [(d) => Object.hasOwn(d, "outputs"), (docs, bad) => ({ outputs: joinedItems(docs, "outputs", "text", bad) })],
  [(d) => Object.hasOwn(d, "generations"), (docs, bad) => ({ generations: joinedItems(docs, "generations", "text", bad) })],
  [(d) => Object.hasOwn(d, "completion"), (docs, bad) => ({ completion: joined(docs, "completion", bad) })],
  [(d) => Object.hasOwn(d, "text") || Array.isArray(d.tool_calls) || given(d, "search_queries"), chatStreamBody],
];

/** A stream chunk without the members Amazon Bedrock adds itself (metrics, guardrail action): they are labels. */
function withoutBedrockMembers(doc) {
  if (!Object.keys(doc).some((k) => k.startsWith("amazon-bedrock-"))) return doc;
  return Object.fromEntries(Object.entries(doc).filter(([k]) => !k.startsWith("amazon-bedrock-")));
}

/** The reply a chunk stream carries, in its own non-streamed shape; null when the chunks are of no known shape. */
function assembleChunks(docs) {
  if (docs.some((d) => typeof d.type === "string" && MESSAGE_EVENT_TYPES.has(d.type))) return assembleMessageEvents(docs);
  if (docs.some((d) => Object.keys(d).some((k) => CONVERSE_EVENTS.has(k)))) {
    const events = new ConverseEvents();
    for (const d of docs) events.add(d);
    return { body: { output: { message: { role: "assistant", content: events.content() } } }, unreadable: events.unreadable };
  }
  if (docs.some((d) => Array.isArray(d.choices))) return assembleChoices(docs);
  for (const [test, build] of TEXT_STREAMS) {
    if (!docs.some(test)) continue;
    let unreadable = false;
    const body = build(docs, () => { unreadable = true; });
    return { body, unreadable };
  }
  return null;
}

/** The chunks of an InvokeModelWithResponseStream reply. */
class ChunkEvents {
  constructor() {
    this.docs = [];
    this.bytes = [];
    this.unreadable = false;
    this.done = false;
    this.last = -1;
  }

  add(event) {
    if (!isPlain(event)) {
      this.unreadable = true;
      return;
    }
    if (!hasKey(event, "chunk")) {
      if (presentKeys(event).some((k) => !k.endsWith("Exception"))) this.unreadable = true;
      return;
    }
    const bytes = isPlain(event.chunk) ? event.chunk.bytes : undefined;
    if (!isBytes(bytes)) {
      this.unreadable = true;
      return;
    }
    this.bytes.push(bytes);
    const text = utf8OrNull(bytes);
    const parsed = text === null ? { ok: false } : parseJson(text);
    if (parsed.ok && completes(parsed.value)) this.done = true;
    this.docs.push(!parsed.ok ? undefined : isPlain(parsed.value) ? withoutBedrockMembers(parsed.value) : parsed.value);
  }

  raw() {
    const texts = [];
    let unreadable = false;
    for (const bytes of this.bytes) {
      const read = readForAirs(bytes);
      if (read.unreadable) unreadable = true;
      if (read.text !== null && !blank(read.text)) texts.push(read.text);
    }
    const text = texts.join("\n");
    const pieces = text ? [{ text, maskable: false, source: null, place: null, sent: cpLength(text) }] : [];
    return { dialect: "raw", pieces, unreadable, calls: [] };
  }

  walked() {
    let walked = null;
    if (this.docs.length && this.docs.every(isPlain)) {
      const assembled = assembleChunks(this.docs);
      if (assembled) {
        walked = invokeReply(assembled.body, () => null);
        if (walked && walked.skip) walked = null;
        if (walked && assembled.unreadable) walked.unreadable = true;
      }
    }
    if (!walked) walked = this.raw();
    if (this.unreadable || this.docs.some((d) => isPlain(d) && swept(d, false))) walked.unreadable = true;
    return walked;
  }
}

// --------------------------------------------------------------------------
// history, chunks and verdicts
// --------------------------------------------------------------------------

/** How many size windows of `limit` characters a text of n characters needs. */
function windows(n, limit) {
  const step = limit - Math.min(OVERLAP, Math.floor(limit / 2));
  return n <= limit ? 1 : 1 + Math.ceil((n - limit) / step);
}

/** The reply's context: the newest user turn, cut to 2,000 characters and then before its 11th URL. */
function contextOf(segments) {
  if (!segments.length) return "";
  const context = codePoints(segments[segments.length - 1].text).slice(0, CONTEXT_CHARS);
  const starts = [...context.matchAll(URL_START)].map((m) => m.index);
  return starts.length > CONTEXT_URLS ? context.slice(0, starts[CONTEXT_URLS]) : context;
}

/**
 * The prompt leg's plan: the segments the cache has not answered, joined and
 * cut into chunks, each its own scan. A leg whose text, counted as it was
 * sent, needs more than 21 windows, or whose scan text needs more than 29
 * chunks, is too large and never sent.
 */
function scanPlan(segments, cached, { limit = CHUNK_CHARS, maxUrls = MAX_URLS } = {}) {
  const todo = segments.map((_, i) => i).filter((i) => !cached[i]);
  const text = todo.map((i) => segments[i].text).join("\n");
  const parts = text ? chunks(text, limit, maxUrls) : [];
  const asSent = todo.reduce((n, i) => n + (segments[i].sent ?? cpLength(segments[i].text)), 0) + Math.max(0, todo.length - 1);
  const tooLarge = todo.length > 0 && (windows(asSent, limit) > MAX_WINDOWS || parts.length > MAX_SCANS);
  return { chunks: tooLarge ? [] : parts, tooLarge, context: contextOf(segments), unscannable: segments.length === 0 };
}

// AIRS answers that follow onError. Any other failure is a refusal (a 4xx
// other than 429, a redirect, a request that could not be encoded): content
// can provoke one, so it blocks whatever onError says.
const OUTAGES = new Set(["timeout", "connect", "http_5xx", "http_429", "bad_answer", "degraded"]);

/**
 * The outcome of a leg's answers ([{verdict, action} | {errorClass, error}]):
 * a block verdict, then a refusal, then an outage (onError decides), then allow.
 */
function decide(answers, onError) {
  const blocked = answers.find((a) => a.verdict && (a.action ?? a.verdict.action) === "block");
  if (blocked) return { block: blocked.verdict };
  const refused = answers.find((a) => a.errorClass && !OUTAGES.has(a.errorClass));
  if (refused) return { block: { action: "block", category: "airs_error", error: refused.error } };
  const outage = answers.find((a) => a.errorClass);
  if (outage && onError === "block") return { block: { action: "block", category: "airs_error", error: outage.error } };
  return { block: null, outage: Boolean(outage) };
}

function combine(answers, onError) {
  return decide(answers, onError).block ? "block" : "allow";
}

/** The verdict-cache key: everything that changes a verdict, nothing that does not. */
function cacheKey({ apiKey, endpoint, profileName, profileId, kind, text }) {
  const fields = [apiKey, String(endpoint).replace(/\/+$/, ""), profileName ?? "", profileId ?? "", kind, text];
  return createHash("sha256").update(fields.join("\0"), "utf8").digest("hex");
}

function nonEmpty(value) {
  if (Array.isArray(value) || typeof value === "string") return value.length > 0;
  if (isPlain(value)) return Object.keys(value).length > 0;
  return Boolean(value);
}

/** Only a clean allow is ever cached: no block, error, timeout, degraded or masked verdict. */
function cacheable(v) {
  return isPlain(v) && v.action === "allow" && v.timeout !== true && v.error !== true && !nonEmpty(v.errors) &&
    v.category !== "error" && v.category !== "timeout" && v.masked !== true &&
    !Object.hasOwn(v, "prompt_masked_data") && !Object.hasOwn(v, "response_masked_data");
}

/** Clean allows per protected client: least recently used out first, each entry good for 600 seconds. */
class VerdictCache {
  constructor(max = 4096, ttlMs = 600_000) {
    this.max = max;
    this.ttlMs = ttlMs;
    this.entries = new Map();
  }

  hit(key) {
    const stored = this.entries.get(key);
    if (stored === undefined) return false;
    this.entries.delete(key);
    if (Date.now() - stored >= this.ttlMs) return false;
    this.entries.set(key, stored);
    return true;
  }

  store(key) {
    this.entries.delete(key);
    this.entries.set(key, Date.now());
    while (this.entries.size > this.max) this.entries.delete(this.entries.keys().next().value);
  }
}

// --------------------------------------------------------------------------
// masking: masked text goes back only where it maps to its source
// --------------------------------------------------------------------------

function trueNames(node, found, depth = 0) {
  if (depth > MAX_DEPTH) return found;
  if (Array.isArray(node)) {
    for (const item of node) trueNames(item, found, depth + 1);
  } else if (isPlain(node)) {
    for (const [k, v] of Object.entries(node)) {
      if (v === true) found.add(k);
      else if (v !== null && typeof v === "object") trueNames(v, found, depth + 1);
    }
  }
  return found;
}

/** True when DLP is the only detection of a verdict. */
function dlpOnly(verdict, scope = "all") {
  if (!isPlain(verdict)) return false;
  const found = new Set();
  if (scope === "output") {
    const td = verdict.tool_detected;
    trueNames(isPlain(td) ? td.output_detected : undefined, found);
  } else {
    for (const k of ["prompt_detected", "response_detected", "tool_detected"]) trueNames(verdict[k], found);
  }
  return found.size === 1 && found.has("dlp");
}

function degraded(v) {
  return v.timeout === true || v.error === true || nonEmpty(v.errors);
}

/** Where each character of src stands in text, when text is src with spaces only inserted; else null. */
function align(src, text) {
  const pos = [];
  let j = 0;
  for (const ch of src) {
    while (j < text.length && text[j] !== ch) {
      if (text[j] !== " ") return null;
      j += 1;
    }
    if (j === text.length) return null;
    pos.push(j);
    j += 1;
  }
  for (; j < text.length; j += 1) if (text[j] !== " ") return null;
  return pos;
}

function isJsonText(text) {
  if (typeof text !== "string") return false;
  const parsed = parseJson(text);
  return parsed.ok && parsed.value !== null && (typeof parsed.value === "object" || typeof parsed.value === "string");
}

const WITHHOLD = Object.freeze({ outcome: "withhold" });

/**
 * Map a masked copy of the text sent back to the pieces' sources. Every
 * masked position must fall in a maskable piece whose text is its source
 * with spaces only inserted; a copy of another length, a change that is not
 * an X, an X on a separator or in a piece that is not maskable, or JSON that
 * stops being JSON withholds the reply. Positions count code points.
 */
function maskText(pieces, masked) {
  if (typeof masked !== "string") return WITHHOLD;
  const sent = Array.from(pieces.map((p) => p.text).join("\n"));
  const copy = Array.from(masked);
  if (copy.length !== sent.length) return WITHHOLD;
  const marks = [];
  for (let i = 0; i < sent.length; i += 1) {
    if (sent[i] === copy[i]) continue;
    if (copy[i] !== "X") return WITHHOLD;
    marks.push(i);
  }
  if (!marks.length) return WITHHOLD;
  const sources = [];
  let covered = 0;
  let start = 0;
  for (const p of pieces) {
    const text = Array.from(p.text);
    const end = start + text.length;
    const inside = marks.filter((i) => i >= start && i < end);
    covered += inside.length;
    const src = p.source ?? null;
    if (inside.length) {
      const pos = src === null ? null : align(Array.from(src), text);
      if (!pos) return WITHHOLD;
      const next = pos.map((j) => copy[start + j]).join("");
      if (isJsonText(src) && !isJsonText(next)) return WITHHOLD;
      sources.push(next);
    } else {
      sources.push(src);
    }
    start = end + 1;
  }
  if (covered !== marks.length || sources.every((s, i) => s === (pieces[i].source ?? null))) return WITHHOLD;
  return { outcome: "masked", sources };
}

// --------------------------------------------------------------------------
// the scan call (same hardened client as the other AWS integrations)
// --------------------------------------------------------------------------

const KEY_PLACEHOLDER = "[api key]";

/** Text with the API key replaced by a placeholder: a backstop, so the key never reaches a log line or a verdict. */
function withoutKey(text, apiKey) {
  if (typeof text !== "string" || typeof apiKey !== "string" || !apiKey) return text;
  return text.split(apiKey).join(KEY_PLACEHOLDER);
}

/** One scan request: {verdict, action} or {errorClass, error}. No error text ever holds the API key. */
async function scanOnce(endpoint, apiKey, payload, timeoutMs, strictVerdict) {
  const answer = await sendScan(endpoint, apiKey, payload, timeoutMs, strictVerdict);
  if (answer.error !== undefined) answer.error = withoutKey(answer.error, apiKey);
  return answer;
}

async function sendScan(endpoint, apiKey, payload, timeoutMs, strictVerdict) {
  const url = endpoint.replace(/\/+$/, "") + SCAN_PATH;
  let request;
  try {
    // Everything that can fail before the request is sent: the body, the
    // headers (a key a header cannot carry) and the deadline. Such a failure
    // is a refusal, and its own text (which may quote the key) is never kept.
    const headers = { "Content-Type": "application/json", "x-pan-token": apiKey };
    new Headers(headers);
    request = {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      // A redirect would re-send x-pan-token to whatever host the 3xx names: it is never followed.
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    };
  } catch {
    return { errorClass: "encode", error: "the scan request could not be built" };
  }
  let response;
  try {
    response = await fetch(url, request);
  } catch (err) {
    if (err?.name === "TimeoutError" || err?.name === "AbortError") {
      return { errorClass: "timeout", error: `scan timed out after ${timeoutMs} ms` };
    }
    const reason = err?.cause?.code || err?.cause?.message || err?.message || String(err);
    return { errorClass: "connect", error: `network error reaching AIRS: ${reason}` };
  }
  let raw = null;
  let readError = null;
  let readTimedOut = false;
  try {
    raw = await readCapped(response, MAX_SCAN_BODY_BYTES);
    if (raw == null) readError = `scan response exceeds ${MAX_SCAN_BODY_BYTES} bytes`;
  } catch (err) {
    readTimedOut = err?.name === "TimeoutError" || err?.name === "AbortError";
    readError = readTimedOut ? `scan timed out after ${timeoutMs} ms` : `error reading scan response: ${err?.message ?? String(err)}`;
  }
  const status = response.status;
  const said = (raw ?? "").slice(0, 500);
  if (response.type === "opaqueredirect" || (status >= 300 && status < 400)) {
    return { errorClass: "http_3xx", error: `HTTP ${status} from AIRS: redirects are refused` };
  }
  if (status === 429) return { errorClass: "http_429", error: `HTTP 429 from AIRS: ${said}` };
  if (status >= 500) return { errorClass: "http_5xx", error: `HTTP ${status} from AIRS: ${said}` };
  if (status >= 400) return { errorClass: "http_4xx", error: `HTTP ${status} from AIRS: ${said}` };
  if (!response.ok) return { errorClass: "bad_answer", error: `HTTP ${status} from AIRS` };
  if (readError != null) return { errorClass: readTimedOut ? "timeout" : "bad_answer", error: readError };
  let verdict;
  try {
    verdict = JSON.parse(raw);
  } catch {
    return { errorClass: "bad_answer", error: "scan response is not JSON" };
  }
  if (!isPlain(verdict)) {
    return { errorClass: "bad_answer", error: `unexpected scan response shape: ${Array.isArray(verdict) ? "array" : typeof verdict}` };
  }
  if (!("action" in verdict)) return { errorClass: "bad_answer", error: "scan response carries no action verdict" };
  const action = String(verdict.action).toLowerCase();
  if (action !== "allow" && action !== "block") {
    return { errorClass: "bad_answer", error: `unknown scan action ${JSON.stringify(verdict.action)}` };
  }
  if (strictVerdict && action === "allow" && (verdict.timeout || verdict.error ||
      ["error", "timeout"].includes(String(verdict.category ?? "").toLowerCase()))) {
    return { errorClass: "degraded", error: `degraded scan under strictVerdict (timeout=${verdict.timeout} error=${verdict.error})` };
  }
  return { verdict, action };
}

/**
 * The response body as text, or null when it runs past `limit` bytes. The
 * deadline is enforced by the AbortSignal above; this is the other half of
 * the same guarantee -- a verdict is a small JSON document, and buffering an
 * unbounded body from a broken or hostile peer would be the failure mode
 * rather than the scan. Over the cap the read is cancelled and the caller
 * follows the onError posture.
 */
async function readCapped(response, limit) {
  const reader = response.body?.getReader?.();
  if (!reader) return response.text();   // no stream to meter (empty body)
  const parts = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        await reader.cancel();
        return null;
      }
      parts.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const body = new Uint8Array(size);
  let at = 0;
  for (const part of parts) {
    body.set(part, at);
    at += part.byteLength;
  }
  return new TextDecoder().decode(body);
}

// --------------------------------------------------------------------------
// configuration and per-call attribution
// --------------------------------------------------------------------------

const VALID_OPTIONS = new Set([
  "appName", "profileName", "profileId", "sessionId", "appUser",
  "onBlock", "onVerdict", "onError", "onUnscannable",
  "strictVerdict", "applyMaskedData", "scanPrompt", "scanResponse", "scanToolCalls",
  "toolServerName", "streamMode", "chunkChars", "timeoutMs",
]);
const DEFAULT_TOOL_SERVER = "bedrock-tools";
const CHUNK_RANGE = [1000, 90000];   // chunkChars: the longest text sent in one scan request
const TIMEOUT_RANGE = [1, 120000];   // timeoutMs: the deadline of one scan request

function inRange(value, [low, high]) {
  return Number.isInteger(value) && value >= low && value <= high;
}

function normalizeConfig(options) {
  if (options === null || typeof options !== "object") throw new TypeError("options must be an object");
  const unknown = Object.keys(options).filter((key) => !VALID_OPTIONS.has(key));
  if (unknown.length) throw new TypeError(`unknown options: ${unknown.sort().join(", ")}`);
  const cfg = {
    appName: options.appName ?? null,
    profileName: options.profileName ?? null,
    profileId: options.profileId ?? null,
    sessionId: options.sessionId ?? null,
    appUser: options.appUser ?? null,
    onBlock: options.onBlock ?? "raise",
    onVerdict: options.onVerdict ?? null,
    onError: options.onError ?? "block",
    onUnscannable: options.onUnscannable ?? "block",
    strictVerdict: options.strictVerdict ?? false,
    applyMaskedData: options.applyMaskedData ?? false,
    scanPrompt: options.scanPrompt ?? true,
    scanResponse: options.scanResponse ?? true,
    scanToolCalls: options.scanToolCalls ?? true,
    toolServerName: options.toolServerName ?? DEFAULT_TOOL_SERVER,
    streamMode: options.streamMode ?? "observe",
    chunkChars: options.chunkChars ?? CHUNK_CHARS,
    timeoutMs: options.timeoutMs ?? 10_000,
  };
  if (!["raise", "respond"].includes(cfg.onBlock)) throw new RangeError('onBlock must be "raise" or "respond"');
  if (!["block", "allow"].includes(cfg.onError)) throw new RangeError('onError must be "block" or "allow"');
  if (!["block", "allow"].includes(cfg.onUnscannable)) throw new RangeError('onUnscannable must be "block" or "allow"');
  if (!["observe", "hold"].includes(cfg.streamMode)) throw new RangeError('streamMode must be "observe" or "hold"');
  if (typeof cfg.toolServerName !== "string" || !stripWhite(cfg.toolServerName)) {
    throw new TypeError("toolServerName must be a non-empty string");
  }
  if (!inRange(cfg.chunkChars, CHUNK_RANGE)) throw new RangeError("chunkChars must be an integer from 1,000 to 90,000");
  if (!inRange(cfg.timeoutMs, TIMEOUT_RANGE)) {
    throw new RangeError("timeoutMs must be an integer from 1 to 120,000 (milliseconds)");
  }
  return cfg;
}

const SCAN_CONTEXT = new AsyncLocalStorage();

/**
 * Run `fn` with per-call attribution: every scan of a Bedrock call made while
 * it runs (directly or in anything it awaits) carries this session_id and
 * app_user, ahead of the client's sessionId and appUser options. Returns what
 * `fn` returns.
 */
export function runWithScanContext(values, fn) {
  if (typeof fn !== "function") throw new TypeError("runWithScanContext takes a function to run");
  const v = isPlain(values) ? values : {};
  return SCAN_CONTEXT.run({ sessionId: v.sessionId, appUser: v.appUser }, fn);
}

function attribution(cfg, call) {
  const store = SCAN_CONTEXT.getStore();
  const pick = (name) => {
    if (store && store[name] !== undefined && store[name] !== null) return store[name];
    const option = cfg[name];
    if (typeof option !== "function") return option;
    try {
      return option({ operation: call.operation, input: call.input });
    } catch (err) {
      logger.warn(`prisma_airs ${JSON.stringify({ warning: `${name} callback failed`, error: String(err?.message ?? err) })}`);
      return null;
    }
  };
  const text = (v) => (v === undefined || v === null || v === "" ? null : whole(String(v)));
  return { sessionId: text(pick("sessionId")), appUser: text(pick("appUser")) };
}

const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

/**
 * The scan settings of a call, or {error}. The API key is read without the
 * white space around it (a file saved with CRLF line ends, or ending in a
 * line break); a key that still holds a control character cannot be sent in
 * a header, so it is refused (a refusal blocks whatever onError says), with a
 * message that never quotes it.
 */
function credentials(cfg) {
  const apiKey = stripWhite(String(process.env.PRISMA_AIRS_API_KEY ?? ""));
  const profileName = cfg.profileName || process.env.PRISMA_AIRS_PROFILE_NAME;
  const endpoint = process.env.PRISMA_AIRS_URL || DEFAULT_ENDPOINT;
  const profile = {};
  if (cfg.profileId) profile.profile_id = cfg.profileId;
  if (profileName) profile.profile_name = profileName;
  if (!apiKey || !Object.keys(profile).length) return { error: "PRISMA_AIRS_API_KEY / PRISMA_AIRS_PROFILE_NAME not set" };
  if (CONTROL.test(apiKey)) return { error: "PRISMA_AIRS_API_KEY holds a control character", refusal: true };
  if (!/^https:\/\//i.test(endpoint)) return { error: `refusing non-HTTPS endpoint: ${endpoint}` };
  return { apiKey, endpoint, profile, profileName: profileName ?? "", profileId: cfg.profileId ?? "" };
}

/** A metadata string as AIRS takes it: lone surrogates replaced, at most 128 characters. */
function metadataText(value) {
  return codePoints(whole(String(value))).slice(0, 128);
}

function toolName(name) {
  return typeof name === "string" && stripWhite(name) ? metadataText(name) : "unknown";
}

// --------------------------------------------------------------------------
// the hook
// --------------------------------------------------------------------------

const PROTECTED_CLIENTS = new WeakSet();

/**
 * Register AIRS scanning on one BedrockRuntimeClient. Returns the client.
 * Protecting the same client twice is a no-op, not a double scan.
 *
 * The middleware is added on the client's middleware stack, so every command
 * later sent through this client is covered -- the model-invocation
 * operations are scanned, everything else passes through untouched.
 */
export function protectClient(client, options = {}) {
  if (PROTECTED_CLIENTS.has(client)) return client;
  const cfg = normalizeConfig(options);
  const state = { cfg, cache: new VerdictCache() };
  client.middlewareStack.add(makeScanMiddleware(state), {
    step: "initialize",
    priority: "high",
    name: "prismaAirsScanMiddleware",
    tags: ["PRISMA_AIRS"],
    override: true,
  });
  // With cacheMiddleware enabled, Client.send caches the fully-resolved
  // handler per command constructor; a handler resolved BEFORE protection
  // would keep bypassing the scan. Drop any cache so the next send
  // re-resolves through the middleware just added.
  if ("handlers" in client) client.handlers = undefined;
  PROTECTED_CLIENTS.add(client);
  return client;
}

function makeScanMiddleware(state) {
  const { cfg } = state;
  return (next, context) => async (args) => {
    const operation = String(context?.commandName || "").replace(/Command$/, "");
    if (SKIPPED_OPERATIONS.has(operation)) {
      log("prompt", "skipped-operation", { transactionId: randomUUID(), operation }, 0,
        { note: "a two-way stream is passed through unscanned" });
      return next(args);
    }
    if (!HOOK_OPERATIONS.has(operation)) return next(args);

    const input = args?.input;
    const call = {
      operation,
      input,
      transactionId: randomUUID(),
      modelId: typeof input?.modelId === "string" ? input.modelId : null,
    };
    Object.assign(call, attribution(cfg, call));

    // -- leg 1: before the request is serialized, signed, or sent ----------
    let replyContext = "";
    if (cfg.scanPrompt) {
      const leg = await promptLeg(state, call);
      if (leg.block) return blockPrompt(cfg, leg.block, call);
      replyContext = leg.context;
    }
    // The output of an asynchronous invocation goes to S3: there is no reply here.
    if (operation === "StartAsyncInvoke") return next(args);

    // AWS errors (HTTP >= 300, SDK exceptions) reject here and propagate
    // untouched: an error response carries no model output, and scanning or
    // blocking it would only mask the real exception.
    const result = await next(args);

    // -- leg 2: after the response is deserialized, before the caller ------
    if (!cfg.scanResponse && !cfg.scanToolCalls) return result;
    if ((result?.response?.statusCode ?? 200) >= 300) return result;
    const output = result?.output;
    if (STREAM_OPERATIONS.has(operation)) {
      guardStream(state, call, output, replyContext);
      return result;
    }
    const walked = responsePieces(operation, output);
    const decision = await replyLeg(state, call, walked, replyContext,
      (sources) => writeBack(operation, output, walked, sources));
    if (decision.block) blockResponse(cfg, output, decision.block, call);
    return result;
  };
}

/** A leg that cannot scan: missing settings follow onError; a refusal (a key no request can carry) always blocks. */
function failedSetup(cfg, leg, call, { error, refusal }, otherwise) {
  log(leg, "error", call, 0, { error, errorClass: refusal ? "encode" : undefined });
  return refusal || cfg.onError === "block" ? { block: { action: "block", category: "airs_error", error } } : otherwise;
}

/**
 * The prompt leg: every segment the verdict cache has not answered, joined,
 * cut into chunks and scanned, each chunk its own request. Returns {block} or
 * {context}, the newest user turn the reply is scanned beside.
 */
async function promptLeg(state, call) {
  const { cfg } = state;
  const walked = promptSegments(call.operation, call.input);
  if (walked.skip) return { context: "" };
  if (walked.unreadable && cfg.onUnscannable === "block") {
    // Images, audio, video, binary, or a shape this hook does not recognize
    // ride in this request; they cannot be read as text, so the posture
    // governs and no scan is spent.
    log("prompt", "unscannable", call, 0, { note: "content that cannot be read as text" });
    return { block: { action: "block", category: "unscannable" } };
  }
  const segments = walked.segments;
  if (!segments.length) {
    log("prompt", "unscannable", call, 0,
      { note: walked.unreadable ? "only content that cannot be read as text" : "no text to scan" });
    return cfg.onUnscannable === "block" ? { block: { action: "block", category: "unscannable" } } : { context: "" };
  }
  const context = contextOf(segments);
  const creds = credentials(cfg);
  if (creds.error) return failedSetup(cfg, "prompt", call, creds, { context });
  const keys = segments.map((s) => cacheKey({ ...creds, kind: "prompt", text: s.text }));
  const cached = keys.map((key) => state.cache.hit(key));
  const hits = cached.filter(Boolean).length;
  const plan = scanPlan(segments, cached, { limit: cfg.chunkChars });
  if (plan.tooLarge) {
    log("prompt", "too_large", call, 0, { note: "larger than the size cap; nothing was sent", cacheHits: hits });
    return { block: { action: "block", category: "too_large" } };
  }
  if (!plan.chunks.length) {
    log("prompt", "allow", call, 0, { note: "every segment was answered by the verdict cache", cacheHits: hits });
    return { context };
  }
  const n = plan.chunks.length;
  const answers = await pooled(plan.chunks.map((chunk, i) => () => scanAndLog(cfg, creds, call, "prompt",
    { prompt: chunk }, { chunk: n > 1 ? `${i + 1}/${n}` : null, cacheHits: hits, unreadable: walked.unreadable })));
  const decision = decide(answers, cfg.onError);
  if (decision.block) return { block: decision.block };
  if (!decision.outage && answers.every((a) => a.verdict && cacheable(a.verdict))) {
    keys.forEach((key, i) => { if (!cached[i]) state.cache.store(key); });
  }
  return { context };
}

/**
 * The reply leg: the reply's text (beside the newest user turn) and, as tool
 * events, every tool call the model wrote. Returns {block} with a verdict, or
 * {block: null}. `write` writes a masked reply back; streams have none.
 */
async function replyLeg(state, call, walked, context, write) {
  const { cfg } = state;
  if (walked.skip) {
    if (walked.skip === "embedding" || walked.skip === "rerank") log("response", `skipped-${walked.skip}`, call, 0, {});
    return { block: null };
  }
  const stop = (leg, category, note, extra = {}) => {
    log(leg, category === "too_large" ? "too_large" : "unscannable", call, 0, { note, ...extra });
    return { block: { action: "block", category } };
  };
  let replyText = null;
  if (cfg.scanResponse) {
    if (walked.unreadable && cfg.onUnscannable === "block") {
      return stop("response", "unscannable", "content that cannot be read as text");
    }
    if (walked.pieces.length) {
      replyText = walked.pieces.map((p) => p.text).join("\n");
    } else {
      log("response", "unscannable", call, 0,
        { note: walked.unreadable ? "only content that cannot be read as text" : "no text to scan" });
      if (cfg.onUnscannable === "block") return { block: { action: "block", category: "unscannable" } };
    }
  }
  const tools = [];
  if (cfg.scanToolCalls) {
    for (const c of walked.calls ?? []) {
      const name = toolName(c.name);
      const { text, unreadable } = readForAirs(c.args, true);
      if (unreadable && cfg.onUnscannable === "block") {
        return stop("tool_call", "unscannable", "tool-call arguments that cannot be read as text", { tool: name });
      }
      if (text !== null) tools.push({ name, text, parts: chunks(text, cfg.chunkChars, MAX_URLS) });
    }
  }
  const replyParts = replyText === null ? [] : chunks(replyText, cfg.chunkChars, REPLY_MAX_URLS);
  if (replyText !== null) {
    const sent = walked.pieces.reduce((n, p) => n + p.sent, 0) + walked.pieces.length - 1;
    if (windows(sent, cfg.chunkChars) > MAX_WINDOWS || replyParts.length > MAX_SCANS) {
      return stop("response", "too_large", "larger than the size cap; nothing was sent");
    }
  }
  for (const t of tools) {
    if (windows(cpLength(t.text), cfg.chunkChars) > MAX_WINDOWS || t.parts.length > MAX_SCANS) {
      return stop("tool_call", "too_large", "larger than the size cap; nothing was sent", { tool: t.name });
    }
  }
  if (!replyParts.length && !tools.some((t) => t.parts.length)) return { block: null };
  const creds = credentials(cfg);
  if (creds.error) return failedSetup(cfg, "response", call, creds, { block: null });
  const server = metadataText(cfg.toolServerName);
  // Every scan of the leg is sent, whatever the others answer, at most 4 at a time.
  const replyScans = replyParts.map((part, i) => () => scanAndLog(cfg, creds, call, "response",
    context ? { prompt: context, response: part } : { response: part },
    { chunk: replyParts.length > 1 ? `${i + 1}/${replyParts.length}` : null, unreadable: walked.unreadable }));
  const toolScans = tools.flatMap((t) => t.parts.map((part, i) => () => scanAndLog(cfg, creds, call, "tool_call",
    { tool_event: { metadata: { ecosystem: "mcp", method: "tools/call", server_name: server, tool_invoked: t.name }, input: part } },
    { tool: t.name, chunk: t.parts.length > 1 ? `${i + 1}/${t.parts.length}` : null })));
  const answers = await pooled([...replyScans, ...toolScans]);
  return replyDecision(cfg, call, walked, answers.slice(0, replyScans.length), answers.slice(replyScans.length), write);
}

/** Runs every task, at most `limit` at a time, and gives their results in task order. */
async function pooled(tasks, limit = MAX_PARALLEL) {
  const results = new Array(tasks.length);
  let next = 0;
  const worker = async () => {
    while (next < tasks.length) {
      const i = next;
      next += 1;
      results[i] = await tasks[i]();
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, worker));
  return results;
}

/**
 * A blocked tool call blocks the reply with its own verdict. A reply text is
 * written back masked only when masking is on, the reply was one scan, the
 * verdict is not degraded, it carries a masked copy, DLP is its only
 * detection, and every masked character maps back to a text block. A block
 * verdict whose masked copy cannot be applied keeps its own category; a copy
 * that does not map back, and an allow verdict carrying a copy that cannot
 * be applied, withhold the reply as mask_unappliable: with masking on, a
 * reply is never delivered unmasked.
 */
function replyDecision(cfg, call, walked, replies, toolAnswers, write) {
  const toolBlock = toolAnswers.find((a) => a.verdict && a.action === "block");
  if (toolBlock) return { block: toolBlock.verdict };
  const reply = replies.length === 1 ? replies[0].verdict : null;
  const masked = reply && isPlain(reply.response_masked_data) ? reply.response_masked_data.data : undefined;
  const maskable = Boolean(write) && cfg.applyMaskedData && Boolean(reply) && !degraded(reply) &&
    typeof masked === "string" && dlpOnly(reply, "all");
  const replyBlock = replies.find((a) => a.verdict && a.action === "block");
  if (replyBlock && !maskable) return { block: replyBlock.verdict };
  const failures = decide([...replies.filter((a) => !a.verdict), ...toolAnswers], cfg.onError);
  if (failures.block) return failures;
  const copy = replies.find((a) => a.verdict && maskedCopyOf(a.verdict) !== null);
  if (!maskable) {
    if (!cfg.applyMaskedData || !copy) return { block: null };
    log("response", "mask-unappliable", call, 0, { verdict: copy.verdict,
      note: "a masked copy that cannot be applied: several scans, a streamed reply, a degraded verdict or other detections" });
    return { block: { action: "block", category: "mask_unappliable", scan_id: copy.verdict.scan_id } };
  }
  if (walked.copies?.length) {
    // Another copy of the text stays in the reply whatever is written back: the reply is withheld.
    log("response", "mask-unappliable", call, 0,
      { verdict: reply, note: `the reply holds another copy of its text that masking cannot rewrite: ${walked.copies.join(", ")}` });
    return { block: { action: "block", category: "mask_unappliable", scan_id: reply.scan_id } };
  }
  const outcome = maskText(walked.pieces.map((p) => ({ text: p.text, source: p.maskable ? p.source : null })), masked);
  if (outcome.outcome === "masked" && write(outcome.sources)) {
    log("response", "masked", call, 0, { verdict: reply });
    return { block: null };
  }
  log("response", "mask-unappliable", call, 0,
    { verdict: reply, note: "the masked copy does not map back to the reply's text blocks" });
  return { block: { action: "block", category: "mask_unappliable", scan_id: reply.scan_id } };
}

/** The masked copy of a reply that a verdict carries, or null. */
function maskedCopyOf(verdict) {
  const data = isPlain(verdict.response_masked_data) ? verdict.response_masked_data.data : undefined;
  return typeof data === "string" && data !== "" ? data : null;
}

/** Write masked text back into the reply's own blocks (an InvokeModel reply in its own dialect). */
function writeBack(operation, output, walked, sources) {
  try {
    walked.pieces.forEach((p, i) => {
      if (p.place && sources[i] !== null && sources[i] !== p.source) p.place.target[p.place.key] = sources[i];
    });
    if (operation === "InvokeModel") {
      if (!walked.document) return false;
      replaceBody(output, new TextEncoder().encode(JSON.stringify(walked.document)));
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Streamed replies are scanned too. In "observe" mode (the default) events
 * pass through as they arrive, the reply is assembled, and it is scanned when
 * the stream ends: a block ends the stream with PrismaAirsBlocked after the
 * last content event and before the stream reports completion. In "hold"
 * mode every event is held until the verdict, so nothing is shown before it.
 */
function guardStream(state, call, output, context) {
  const { cfg } = state;
  const member = call.operation === "ConverseStream" ? "stream" : "body";
  const source = isPlain(output) ? output[member] : undefined;
  if (!source || typeof source[Symbol.asyncIterator] !== "function") {
    log("response", "skipped-stream", call, 0, { note: "the reply carries no event stream to read" });
    return;
  }
  const events = call.operation === "ConverseStream" ? new ConverseEvents() : new ChunkEvents();
  const hold = cfg.streamMode === "hold";
  output[member] = (async function* guarded() {
    const held = [];
    let completeAt = null;
    let ended = false;
    let failed = false;
    try {
      for await (const event of source) {
        try {
          events.add(event);
        } catch {
          events.unreadable = true;   // an event the assembler cannot take: the reply is unreadable, the rest is read
        }
        held.push(event);
        if (events.done && completeAt === null) completeAt = held.length - 1;
        if (!hold && completeAt === null) while (held.length > 1) yield held.shift();
      }
      ended = true;
    } catch (err) {
      // An AWS error inside the stream passes through unchanged. The reply is
      // not scanned, so the event that reports completion, and everything
      // held after it, is dropped: only what came before it is released.
      failed = true;
      if (!hold) for (const event of held.slice(0, completeAt ?? held.length)) yield event;
      throw err;
    } finally {
      if (!ended && !failed) {
        log("response", "skipped-stream", call, 0,
          { note: "the consumer stopped reading before the stream ended; the reply was not scanned" });
      }
    }
    let walked;
    try {
      walked = events.walked();
    } catch {
      // A walker that fails makes the reply unreadable, as in a reply that is not streamed (responsePieces): the
      // unscannable posture decides, and the failure never reaches the caller as the stream's error.
      walked = { dialect: "stream", pieces: [], unreadable: true, calls: [] };
    }
    const decision = await replyLeg(state, call, walked, context, null);
    if (!decision.block) {
      for (const event of held) yield event;
      return;
    }
    if (!hold) for (const event of held.slice(0, completeAt ?? 0)) yield event;
    yield* blockedStream(cfg, call, output, decision.block, events, hold);
  })();
}

function* blockedStream(cfg, call, output, verdict, events, hold) {
  if (cfg.onBlock === "raise") throw new PrismaAirsBlocked("response", verdict, call.transactionId, call.operation);
  const message = withheldMessage(verdict);
  output.$prismaAirs = {
    blocked: true,
    leg: "response",
    category: verdict?.category,
    scan_id: verdict?.scan_id,
    transaction_id: call.transactionId,
  };
  if (call.operation === "ConverseStream") {
    const index = hold ? 0 : events.last + 1;
    if (hold) yield { messageStart: { role: "assistant" } };
    yield { contentBlockDelta: { delta: { text: message }, contentBlockIndex: index } };
    yield { contentBlockStop: { contentBlockIndex: index } };
    yield { messageStop: { stopReason: "content_filtered" } };
  } else {
    yield { chunk: { bytes: new TextEncoder().encode(JSON.stringify({ prisma_airs_blocked: true, message })) } };
  }
}

async function scanAndLog(cfg, creds, call, leg, content, extra = {}) {
  // AIRS refuses a value longer than its field's limit, and a refusal blocks:
  // each limited value is fitted to its limit.
  const appName = cfg.appName ? `${APP_NAME_PREFIX}-${cfg.appName}` : APP_NAME_PREFIX;
  const metadata = { app_name: fitField(appName, FIELD_LIMITS.app_name) };
  if (call.appUser) metadata.app_user = fitField(call.appUser, FIELD_LIMITS.app_user);
  if (call.modelId) metadata.ai_model = fitField(call.modelId, FIELD_LIMITS.ai_model);
  const payload = {
    transaction_id: fitField(call.transactionId, FIELD_LIMITS.transaction_id),
    ai_profile: creds.profile,
    metadata,
    contents: [content],
  };
  if (call.sessionId) payload.session_id = fitField(call.sessionId, FIELD_LIMITS.session_id);
  const started = performance.now();
  const answer = await scanOnce(creds.endpoint, creds.apiKey, payload, cfg.timeoutMs, cfg.strictVerdict);
  const elapsed = performance.now() - started;
  if (answer.errorClass) {
    log(leg, "error", call, elapsed, { error: answer.error, errorClass: answer.errorClass, ...extra });
    return answer;
  }
  log(leg, answer.action, call, elapsed, { verdict: answer.verdict, ...extra });
  if (cfg.onVerdict) {
    try {
      cfg.onVerdict(leg, answer.verdict);
    } catch (err) {
      logger.warn(`prisma_airs ${JSON.stringify({ warning: "onVerdict callback failed", error: String(err?.message ?? err) })}`);
    }
  }
  return answer;
}

function withheldMessage(verdict) {
  return `The model response was withheld by Prisma AIRS (category=${verdict?.category}, scan_id=${verdict?.scan_id}).`;
}

/** Prompt-leg block: throw, or short-circuit with a shaped response (next is never called). */
function blockPrompt(cfg, verdict, call) {
  const { operation, transactionId } = call;
  if (cfg.onBlock === "raise") throw new PrismaAirsBlocked("prompt", verdict, transactionId, operation);
  const message = `This request was blocked by Prisma AIRS (prompt scan, ` +
    `category=${verdict?.category}, scan_id=${verdict?.scan_id}).`;
  const prismaAirs = {
    blocked: true,
    leg: "prompt",
    category: verdict?.category,
    scan_id: verdict?.scan_id,
    transaction_id: transactionId,
  };
  let output;
  if (operation === "ConverseStream") {
    // A minimal, valid event stream (the SDK types `stream` as an
    // AsyncIterable of ConverseStreamOutput events): the standard consumer
    // loop plays it back exactly like a real streamed reply.
    output = {
      $metadata: { httpStatusCode: 200 },
      $prismaAirs: prismaAirs,
      stream: (async function* () {
        yield { messageStart: { role: "assistant" } };
        yield { contentBlockDelta: { delta: { text: message }, contentBlockIndex: 0 } };
        yield { contentBlockStop: { contentBlockIndex: 0 } };
        yield { messageStop: { stopReason: "content_filtered" } };
      })(),
    };
  } else if (operation === "InvokeModelWithResponseStream") {
    // The SDK types `body` as an AsyncIterable of ResponseStream events
    // ({chunk: {bytes}}); one chunk carries the whole block notice.
    const chunk = new TextEncoder().encode(JSON.stringify({ prisma_airs_blocked: true, message }));
    output = {
      $metadata: { httpStatusCode: 200 },
      $prismaAirs: prismaAirs,
      contentType: "application/json",
      body: (async function* () {
        yield { chunk: { bytes: chunk } };
      })(),
    };
  } else if (operation === "InvokeModel") {
    output = {
      $metadata: { httpStatusCode: 200 },
      $prismaAirs: prismaAirs,
      contentType: "application/json",
      body: blobBody(JSON.stringify({ prisma_airs_blocked: true, message })),
    };
  } else if (operation === "StartAsyncInvoke") {
    // No invocation was started, so there is no invocationArn to return.
    output = { $metadata: { httpStatusCode: 200 }, $prismaAirs: prismaAirs };
  } else {
    output = {
      $metadata: { httpStatusCode: 200 },
      $prismaAirs: prismaAirs,
      output: { message: { role: "assistant", content: [{ text: message }] } },
      stopReason: "content_filtered",
      usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 },
    };
  }
  return { response: { statusCode: 200, headers: {}, body: "" }, output };
}

/** Response-leg block: throw, or rewrite the deserialized output in place. */
function blockResponse(cfg, output, verdict, call) {
  if (cfg.onBlock === "raise") throw new PrismaAirsBlocked("response", verdict, call.transactionId, call.operation);
  const replaced = replaceResponseText(output, withheldMessage(verdict), call.operation);
  // The withheld reply carries no tool call any more, so the stopReason that
  // announced one must not survive: an agent loop branching on "tool_use"
  // would hunt for a block that is gone.
  if (replaced && call.operation === "Converse") output.stopReason = "content_filtered";
  output.$prismaAirs = {
    blocked: true,
    leg: "response",
    category: verdict?.category,
    scan_id: verdict?.scan_id,
    transaction_id: call.transactionId,
  };
}

/** Withhold the whole reply: the model text is replaced by the block notice. */
function replaceResponseText(output, text, operation) {
  if (operation === "Converse") {
    const message = output?.output?.message;
    if (message && Array.isArray(message.content)) {
      message.content = [{ text }];
      return true;
    }
    return false;
  }
  if (output && "body" in output) {
    replaceBody(output, blobBody(JSON.stringify({ prisma_airs: "response replaced", text })));
    output.contentType = "application/json";
    return true;
  }
  return false;
}

/** Replace an InvokeModel reply body, keeping the SDK's Uint8ArrayBlobAdapter methods (transformToString etc.). */
function replaceBody(output, bytes) {
  const original = output.body;
  if (original instanceof Uint8Array && Object.getPrototypeOf(original) !== Uint8Array.prototype) {
    Object.setPrototypeOf(bytes, Object.getPrototypeOf(original));
  }
  output.body = bytes;
}

/**
 * Bytes shaped like the SDK's Uint8ArrayBlobAdapter, which is how
 * InvokeModelCommandOutput types `body`. A prompt-leg block short-circuits
 * the chain before the deserializer runs, so there is no original body whose
 * prototype could be borrowed; attaching the reader methods keeps
 * `body.transformToString()` working for callers that read the documented
 * way, on the one path where they least expect a surprise.
 */
function blobBody(text) {
  const bytes = new TextEncoder().encode(text);
  return Object.defineProperties(bytes, {
    transformToString: {
      value: function transformToString(encoding = "utf-8") {
        return encoding === "base64"
          ? Buffer.from(this).toString("base64")
          : new TextDecoder(encoding).decode(this);
      },
    },
    transformToByteArray: {
      value: function transformToByteArray() { return new Uint8Array(this); },
    },
  });
}

const INFO_ACTIONS = new Set(["allow", "masked", "skipped-embedding", "skipped-rerank"]);

function hitsOf(detections) {
  return Object.entries(isPlain(detections) ? detections : {}).filter(([, value]) => value).map(([key]) => key);
}

function log(leg, action, call, elapsedMs, { verdict, error, errorClass, note, chunk, tool, cacheHits, unreadable } = {}) {
  const record = {
    leg,
    action,
    transaction_id: call.transactionId,
    ms: Math.round(elapsedMs * 10) / 10,
  };
  if (note) record.note = note;
  if (call.operation) record.operation = call.operation;
  if (tool) record.tool = tool;
  if (chunk) record.chunk = chunk;
  if (cacheHits) record.cache_hits = cacheHits;
  if (unreadable) record.unreadable = true;
  if (isPlain(verdict)) {
    record.category = verdict.category;
    record.scan_id = verdict.scan_id;
    record.report_id = verdict.report_id;
    const detected = {};
    for (const side of ["prompt_detected", "response_detected"]) {
      const hits = hitsOf(verdict[side]);
      if (hits.length) detected[side] = hits;
    }
    const toolHits = isPlain(verdict.tool_detected) && isPlain(verdict.tool_detected.summary)
      ? hitsOf(verdict.tool_detected.summary.detections) : [];
    if (toolHits.length) detected.tool_detected = toolHits;
    if (Object.keys(detected).length) record.detected = detected;
    if (verdict.timeout) record.timeout = true;
    if (verdict.error) record.error_flag = true;
  }
  if (errorClass) record.error_class = errorClass;
  if (error != null) record.error = error;
  const line = `prisma_airs ${JSON.stringify(record)}`;
  if (INFO_ACTIONS.has(action)) logger.info(line);
  else logger.warn(line);
}

/**
 * The walkers, the scan plan, the verdict rules, the masking map and the
 * fitting of metadata values to their limits, exposed for this package's own
 * tests (they run the family's shared vectors). Not a supported API: it may
 * change in any release.
 */
export const _internal = Object.freeze({
  DIALECTS, promptSegments, responsePieces, scanPlan, combine, cacheKey, cacheable, dlpOnly, maskText,
  fitField, FIELD_LIMITS,
});
