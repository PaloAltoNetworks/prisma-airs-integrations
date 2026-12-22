'use strict';
/*
 * airs-core.js: the Prisma AIRS logic for IBM DataPower Gateway, with no DataPower call in it.
 * It requires no module, so the same file runs in GatewayScript (L2: modern JavaScript, up to ES2020) and in Node (the
 * unit tests). A streamed reply (SSE, AWS event stream) is assembled into its JSON shape by airs-streams.js before the
 * reply readers here see it, and airs-streams.js writes streamed refusals.
 *
 * Exported API, in the order the glue calls it on each leg:
 *   settings(domain, params, leg)      the domain settings object, the action's parameters on top, every value checked
 *   detect(req, cfg)                   the request's API, stream kind, MCP method and id, and the route before any reading
 *   requestLeg(req, cfg)               the request leg's plan: its scans (each with its scan body), or a route decided before any scan
 *   responseLeg(reply, carry, cfg)     the reply leg's plan: the reply's scans, or a route decided before any scan
 *   scanBody(entry, plan, cfg, tool)   the JSON text of one Prisma AIRS sync scan request (requestLeg and responseLeg use it)
 *   judge(answer)                      one Prisma AIRS answer, judged: allow, block, failure, refused content, or config (a rejected key)
 *   passes(plan, judgement, cfg)       whether the next scan of a leg of several scans may run (the early stop)
 *   decide(plan, judgements, cfg)      the leg's decision: pass, mask (the masked body) or refuse (the refusal), and the carry
 *   writeBack(plan, maskedText)        the body with Prisma AIRS's masked copy written back exactly, or null (decide uses it)
 *   refusal(plan, decision, cfg)       the refusal: status, headers and body for a JSON client; for a stream, streaming with the
 *                                      message and model that airs-streams.js's refusalStream(format, message, {model}) writes
 *   logLine(plan, decision, ms)        the leg's log line fields: no content, no key, no profile, no session id
 *   BACKSTOP                           the fixed answer (HTTP 503, kind failure) when a step of the glue itself throws
 *
 * The shapes the glue passes in:
 *   req   = { method, uri (path and query string, as serviceMetadata.URI), headers, body (Buffer or string, as received),
 *             transactionId (DataPower's), serverName (the MCP server's name for tool events) }
 *   reply = { status, headers, body (Buffer or string, as received: duplicate keys are checked on it) }; for a stream, also
 *             json (airs-streams.js's assembled JSON shape; an MCP stream: the array of its messages) and streamed ('sse' or
 *             'eventstream'), or unreadable (a reason in plain words, when the stream could not be assembled), or
 *             exception (assembleReply's {type, message, before, said}: the stream ended in an exception or error frame; what
 *             came before it, and the error itself, are read, and a pass sends the original bytes, so the client gets the model's own error);
 *             json with no body and no streamed is read as a JSON reply parsed already. The Content-Type alone says
 *             whether a reply is a stream: a streamed value that names another kind makes the reply unreadable
 *   carry = decide(...).carry on the request leg, stored as JSON in the 'airs' context and given back on the reply leg;
 *           when the request leg answered the client itself, the reply leg's decision says answered, with answerStatus
 *           and answerType to set again
 *   answer (for judge) = { status, body } from urlopen, or { error } when there was no answer
 *
 * Settings (domain file and action parameters): type, apiFormat, enforcementMode, failOpen, failClosedOnUnknown,
 * onScanError, scanMessageRoles, maxScanChars, truncationFailClosed, applyDlpMasking, mcpBatchLimit, blockStatus,
 * appName, agentId, agentVersion, airsDescriptions, prismaAirsEndpoint, currentProfile, toolProfile,
 * allowDocumentReferences.
 *
 * Bedrock paths: /model/<one segment>/<operation>, the model id segment decoded exactly once and checked against AWS's
 * model id pattern (ai_model is that decoded id); converse and converse-stream read as bedrock-converse, invoke and
 * invoke-with-response-stream as bedrock-invoke, count-tokens passes unscanned. Any other shape of a Bedrock
 * operation path is an ambiguous path. /anthropic/v1/messages and /openai/v1/... are read as the same APIs elsewhere.
 *
 * Strict mode, and safe with frozen built-in prototypes (GatewayScript): a member taken from a body is always
 * defined, never assigned, so a name like constructor or toString can't throw; no eval, no new Function, no globalThis.
 */

const VERSION = 'panw-airs-dp1';
const SCAN_PATH = '/v1/scan/sync/request';
const SCAN_TIMEOUT_S = 5;                       // seconds per scan
const MAX_BODY = 10485760;                      // characters: a larger body is refused before it is parsed
const MAX_FIELD_BYTES = 2097152;                // UTF-8 bytes: Prisma AIRS's limit for each content field
const META_BYTES = 100;                         // UTF-8 bytes: its limit for a name in the metadata
const SLOTS = 8;                                // the most scans one leg makes
const DEFAULT_ENDPOINT = 'service.api.aisecurity.paloaltonetworks.com';
// Prisma AIRS's API hosts: service (US), service-<two-letter region>, and service-frmod (FedRAMP Moderate).
const AIRS_HOST = /^service(-[a-z]{2}|-frmod)?\.api\.aisecurity\.paloaltonetworks\.com$/;
// Prisma AIRS's HTTP 400 for the scan request's own fields: an id or a name over its limit, or a malformed request.
const META_400 = /transaction|session|app[ _]?user|app[ _]?name|model[ _]?name|ai_model|user[ _]?ip|agent|metadata|request format/i;
const APP_PREFIX = 'DataPower-';                // app_name is DataPower-<appName>, the <VENDOR>-<CUSTOMER_APP> form
const DEFAULT_USER = 'datapower';               // app_user without a usable x-user-id
const FORMATS = ['openai-chat', 'openai-responses', 'anthropic', 'gemini', 'mcp', 'bedrock-converse', 'bedrock-invoke'];
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const EVENTSTREAM_TYPE = 'application/vnd.amazon.eventstream';

/* ---- small helpers -------------------------------------------------------------------------------------------- */
const isArray = Array.isArray;
function isObject(x) { return x !== null && typeof x === 'object' && !Array.isArray(x); }
function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
function parse(s) {
    if (s === null || s === undefined) { return undefined; }
    try { return JSON.parse(String(s)); } catch (e) { return undefined; }
}
function keys(o) { const out = []; for (const k in o) { if (own(o, k)) { out.push(k); } } return out; }
function str(v) { return v === null || v === undefined ? '' : String(v); }
/* Sets member k of a new object. It is always defined, never assigned: assigning __proto__ would set the prototype
 * instead (the member would drop out of the scan text), and with frozen built-in prototypes, as GatewayScript has them,
 * assigning a name the prototype holds (constructor, toString) throws in strict mode. */
function put(o, k, v) {
    Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true });
}
/* Whether a parsed body holds an object or array whose prototype is not the plain one (a runtime whose JSON.parse turned
 * a __proto__ member into a prototype hides that member from every reader). Such a body can't be inspected. */
function oddProto(v) {
    if (isArray(v)) {
        if (Object.getPrototypeOf(v) !== Array.prototype) { return true; }
        for (let i = 0; i < v.length; i++) { if (oddProto(v[i])) { return true; } }
        return false;
    }
    if (v === null || typeof v !== 'object') { return false; }
    if (Object.getPrototypeOf(v) !== Object.prototype) { return true; }
    for (const k in v) { if (own(v, k) && oddProto(v[k])) { return true; } }
    return false;
}
/* Whether a parsed body holds a member named __proto__ anywhere. Such a body can't be inspected, whatever this
 * runtime makes of it: another reader of the same bytes (the glue, a backend, a client) may take it for a prototype. */
function protoMember(v) {
    if (isArray(v)) {
        for (let i = 0; i < v.length; i++) { if (protoMember(v[i])) { return true; } }
        return false;
    }
    if (v === null || typeof v !== 'object') { return false; }
    if (own(v, '__proto__')) { return true; }
    for (const k in v) { if (own(v, k) && protoMember(v[k])) { return true; } }
    return false;
}
// The reason a parsed body can't be inspected for its members, or null.
function memberProblem(v) {
    if (protoMember(v)) { return 'it has a member named __proto__'; }
    if (oddProto(v)) { return 'a member the runtime does not read as one'; }
    return null;
}
function isBytes(x) { return (typeof Buffer !== 'undefined' && Buffer.isBuffer(x)) || (typeof Uint8Array !== 'undefined' && x instanceof Uint8Array); }
/* A body as text: a Buffer is read as UTF-8. */
function textOf(x) {
    if (x === undefined || x === null) { return ''; }
    if (typeof x === 'string') { return x; }
    if (typeof Buffer !== 'undefined' && Buffer.isBuffer(x)) { return x.toString('utf8'); }
    if (typeof Uint8Array !== 'undefined' && x instanceof Uint8Array && typeof Buffer !== 'undefined') { return Buffer.from(x).toString('utf8'); }
    if (typeof x === 'object') { return JSON.stringify(x); }
    return String(x);
}
/* A header's value, its name in any letter case; '' when absent. */
function hdr(headers, name) {
    if (!isObject(headers)) { return ''; }
    const want = String(name).toLowerCase();
    for (const k in headers) {
        if (own(headers, k) && k.toLowerCase() === want) {
            const v = headers[k];
            if (v === null || v === undefined) { return ''; }
            return (isArray(v) ? v.join(', ') : String(v)).trim();
        }
    }
    return '';
}
function nowSeconds() { return Math.floor(Date.now() / 1000); }
/* s without the run of ch at its end. Not a /=+$/ pattern: that one starts again at every character of a run that isn't at
 * the end, so its time grows with the square of the run, and a client could keep the gateway busy with one request. */
function trimEnd(s, ch) {
    let n = s.length;
    while (n > 0 && s.charAt(n - 1) === ch) { n--; }
    return n === s.length ? s : s.slice(0, n);
}

/* ---- the bytes rule: is a string text to scan, or bytes to leave out? ------------------------------------ */
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_INDEX = (function () { const t = Object.create(null); for (let i = 0; i < 64; i++) { t[B64.charAt(i)] = i; } return t; })();
/* Base64 (standard or URL-safe, padding optional) to bytes; null when a character is not base64. */
function b64Bytes(s, maxBytes) {
    let t = String(s).replace(/[\r\n\s]/g, '');
    t = trimEnd(t, '=').replace(/-/g, '+').replace(/_/g, '/');
    const out = [];
    let buf = 0, bits = 0;
    for (let i = 0; i < t.length; i++) {
        const v = B64_INDEX[t.charAt(i)];
        if (v === undefined) { return null; }
        buf = ((buf << 6) | v) & 0xFFFFFF; bits += 6;
        if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); if (maxBytes && out.length >= maxBytes) { break; } }
    }
    return out;
}
function fromCodes(codes) {
    let s = '';
    for (let i = 0; i < codes.length; i += 8192) { s += String.fromCharCode.apply(null, codes.slice(i, i + 8192)); }
    return s;
}
/* Strict UTF-8 to text; null when the bytes are not UTF-8. */
function utf8(bytes) {
    const n = bytes.length, out = [];
    let i = 0;
    while (i < n) {
        const b = bytes[i];
        if (b < 0x80) { out.push(b); i++; continue; }
        let need, cp;
        if ((b >> 5) === 6) { need = 1; cp = b & 31; } else if ((b >> 4) === 14) { need = 2; cp = b & 15; } else if ((b >> 3) === 30) { need = 3; cp = b & 7; } else { return null; }
        for (let k = 1; k <= need; k++) { if (i + k >= n || (bytes[i + k] >> 6) !== 2) { return null; } cp = (cp << 6) | (bytes[i + k] & 63); }
        if (cp > 0xFFFF) { cp -= 0x10000; out.push(0xD800 + (cp >> 10), 0xDC00 + (cp & 1023)); } else { out.push(cp); }
        i += need + 1;
    }
    return fromCodes(out);
}
const SIGNATURES = [
    [0x89, 0x50, 0x4E, 0x47], [0xFF, 0xD8, 0xFF], [0x47, 0x49, 0x46, 0x38], [0x25, 0x50, 0x44, 0x46], [0x50, 0x4B, 0x03, 0x04],
    [0x52, 0x49, 0x46, 0x46], [0x49, 0x44, 0x33], [0x1F, 0x8B], [0x42, 0x4D], [0x00, 0x00, 0x00]
];
function hasSignature(bytes) {
    for (let s = 0; s < SIGNATURES.length; s++) {
        const sig = SIGNATURES[s];
        let ok = bytes.length >= sig.length;
        for (let i = 0; ok && i < sig.length; i++) { if (bytes[i] !== sig[i]) { ok = false; } }
        if (ok) { return true; }
    }
    return false;
}
/* A text media type, judged on the whole subtype: text/*; a +json, +xml, +yaml or +csv suffix; a JSON, XML, YAML, CSV,
 * script or form subtype. Office files (application/vnd.openxmlformats-officedocument...) are zip archives, not text. */
function isTextType(mt) {
    mt = String(mt || '').toLowerCase().split(';')[0].replace(/\s+/g, '');
    if (mt.indexOf('text/') === 0) { return true; }
    const sub = mt.indexOf('/') >= 0 ? mt.slice(mt.indexOf('/') + 1) : mt;
    return /(^|\+)(json|xml|yaml|csv)$/.test(sub) || /^xml-(dtd|external-parsed-entity)$/.test(sub) || sub === 'svg' ||
           /^(x-)?(json|xml|yaml|csv|jsonl|jsonlines|ndjson|json-seq|javascript|ecmascript|sh|python|www-form-urlencoded|sql|graphql|toml)$/.test(sub);
}
function latin1(bytes) { return fromCodes(bytes); }
/* Text in UTF-16, as some Windows programs save it: bytes that start with its mark, or whose first eight have a zero in every
 * other place. Their characters as UTF-16, or null for anything else. Asked for only where the type says text, or the bytes
 * would pass for UTF-8: sound can hold a zero in every other place too. */
function utf16(b) {
    const n = b.length - b.length % 2, le = b[0] === 0xFF && b[1] === 0xFE, be = b[0] === 0xFE && b[1] === 0xFF;
    function zeros(from) { for (let i = from; i < 8; i += 2) { if (b[i] !== 0 || b[i ^ 1] === 0) { return false; } } return true; }
    const low = le || (!be && n >= 8 && zeros(1));                       // the low byte first
    if (!low && !be && !(n >= 8 && zeros(0))) { return null; }
    const codes = [];
    for (let i = le || be ? 2 : 0; i < n; i += 2) { codes.push(low ? b[i] | (b[i + 1] << 8) : (b[i] << 8) | b[i + 1]); }
    return fromCodes(codes);
}
/* A mark, or a zero in every other place at the start, doesn't make the rest UTF-16: what a reader that takes the same bytes as
 * UTF-8 or Latin-1 sees goes along. When more than a tenth of it are control characters, as in any real UTF-16, only its runs of
 * three characters and more do: of any script in UTF-8, of ASCII in Latin-1, where any byte is a letter. */
function bothWays(wide, u, bytes) {
    let t = u !== null ? u : utf8(bytes.slice(2));
    const runs = t === null ? /[\t\n\r\x20-\x7E]{3,}/g : /[^\u0000-\u0008\u000e-\u001f\u007f-\u009f]{3,}/g;
    if (t === null) { t = latin1(bytes); }
    if (garbled(t)) {
        const first = u === null ? null : /^\u0000?(?:[^\u0000]\u0000)+/.exec(t);       // wide holds this stretch already; another can follow
        t = ((first === null ? t : noZeros(t.slice(first[0].length))).match(runs) || []).join(' ');
    }
    return t === '' || t === wide ? wide : wide + '\n' + t;
}
// Whether more than a tenth of a text are control characters: no text that was meant to be read.
function garbled(t) { return (t.match(/[\u0000-\u0008\u000e-\u001f\u007f-\u009f]/g) || []).length * 10 > t.length; }
// A text without the zeros that stand after every character of a stretch (UTF-16 or UTF-32 read as bytes), each stretch on a line
// of its own, and once more with the character after it, which is its last one when the zero comes first. Other zeros part two
// texts, and stay.
function noZeros(t) {
    return t.replace(/(?:[^\u0000]\u0000{1,3}){4,}(?:[^\u0000]$)?/g, function (s, at) {
        const x = s.replace(/\u0000/g, ''), next = t.charAt(at + s.length);
        return x + '\n' + (next === '' ? '' : x.slice(-64) + next + '\n');
    });
}
// The text that bytes hold: UTF-16 or UTF-32, UTF-8 (whatever it starts with), or Latin-1 when their type says text; null for
// anything else. A byte mark under another type counts when what follows reads as text: a sound can start like one.
function bytesText(bytes, textual) {
    const u = utf8(bytes), big = bytes[0] === 0 && bytes[1] === 0 && bytes[2] === 0xFE && bytes[3] === 0xFF;       // UTF-32, its high byte first
    const mark = big || (bytes[0] === 0xFF && bytes[1] === 0xFE) || (bytes[0] === 0xFE && bytes[1] === 0xFF);
    const wide = u !== null || textual || mark ? (big ? latin1(bytes.slice(7)) : utf16(bytes)) : null;
    if (wide !== null) {
        const t = noZeros(wide);
        return u !== null || textual || (t.length >= 4 && !garbled(t) && !/[\ud800-\udfff]/u.test(t)) ? bothWays(t, u, bytes) : null;
    }
    return u !== null || textual ? noZeros(u !== null ? u : latin1(bytes)) : null;
}
/* Base64 that isn't written quite right, read as lenient decoders read it (Node's Buffer, Python's b64decode): a character that is
 * not base64 is skipped, and padding ends it. Its text, or null when that is none. */
function looseText(s, textual) {
    const bytes = b64Bytes(s.replace(/[^A-Za-z0-9+\/_=\-]/g, '').split('=')[0]), t = bytes === null || bytes.length < 6 ? null : bytesText(bytes, textual);
    return t === null || garbled(t) ? null : t;
}
// A text as it is written, with what a reader makes of it on a further line.
function withText(s, t) { return { kind: 'text', text: t === null || t === s ? s : s + '\n' + t }; }
/* A declared payload (Gemini inlineData, an Anthropic base64 source, an MCP image, audio or blob, a Bedrock document's
 * bytes), read against its media type: its text when it holds one, else left out. */
function slotText(data, mediaType) {
    const s = String(data);
    if (dataUrl(s) !== null) { const r = bytesRule(s, 'slot'); return r.left || r.bytes ? { kind: 'skip', text: '' } : { kind: 'text', text: r.text }; }
    const bytes = b64Bytes(s), textual = isTextType(mediaType);
    if (bytes === null) { return withText(s, looseText(s, textual)); }                // not quite base64, or a plain text
    const t = bytesText(bytes, textual);
    // A space inside a line: words, although their letters alone would pass for base64. Scanned as written.
    if (/\S[ \t]+\S/.test(s)) { return withText(s, t === null || garbled(t) ? null : t); }
    return t === null ? { kind: 'skip', text: '' } : { kind: 'text', text: t };
}
/* A data URL: 'data:', a media type, optional parameters, ';base64' optionally, then a comma. One that isn't written quite so is
 * taken apart as URL parsers do it: all before the first comma is its head, and line breaks in it don't count. */
const DATA_URI = /^data:((?:[A-Za-z0-9!#$&^_.+\-]+\/[A-Za-z0-9!#$&^_.+\-]+)?(?:;[A-Za-z0-9!#$&^_.+\-]+=[^;,\s]*)*)(;base64)?,/i;
const DATA_HEAD = /^[\u0000- ]*d[\t\n\r]*a[\t\n\r]*t[\t\n\r]*a[\t\n\r]*:/i;
function dataUrl(s) {
    const m = DATA_URI.exec(s);
    if (m && m[0].length <= 262) { return { head: m[0], type: (m[1] || '').split(';')[0] || 'text/plain', b64: !!m[2], loose: false }; }
    const c = DATA_HEAD.test(s) ? s.indexOf(',') : -1;
    if (c < 0) { return null; }
    const h = s.slice(s.indexOf(':') + 1, c).replace(/[\t\n\r]/g, '');
    return { head: s.slice(0, c + 1), type: h.split(';')[0].trim() || 'text/plain', b64: /;\s*base64\s*$/i.test(h), loose: true };
}
// %XX read as the characters they stand for; any other % stays.
function percent(s) {
    return s.replace(/(?:%[0-9A-Fa-f]{2})+/g, function (run) {
        try { return decodeURIComponent(run); } catch (e) { return run.replace(/%(..)/g, function (as, hex) { return String.fromCharCode(parseInt(hex, 16)); }); }
    });
}
/* The words that a file's base64 spells. Where a file stands in a text (a data URL in a tool's answer, say), the model is shown its
 * letters, whatever they decode to. Words of one style in a row (IgnoreThis, ignore/this, IGNORE+THIS) that can be said, with 26
 * letters or more, or 17 capitals; or 13 digits. Chance makes such words too, more of them in a larger file, so they must be longer
 * there. Each is scanned inside its stretch of the base64, SIDE characters to each side, so a chance word reads as the noise it
 * is. One pass; a row of one letter is a file's zeros. */
const WORDS_FROM = [0, 26, 17, 13], SIDE = 100;
// Whether the letters s[from..end) can be words: some vowels, no six consonants in a row, hardly any pair that languages don't write
// (aa, ii, uu, a q without its u), and no short pattern over and over, as the tables and flat colours of a picture make.
function sayable(s, from, end) {
    const n = end - from;
    let vowels = 0, hard = 0, odd = 0, again = 0, last = 0;
    for (let i = from; i < end; i++) {
        const c = s.charCodeAt(i) | 0x20, vowel = c === 0x61 || c === 0x65 || c === 0x69 || c === 0x6F || c === 0x75 || c === 0x79;
        hard = vowel || c < 0x61 ? 0 : hard + 1;
        if (hard === 6) { return false; }
        if (vowel) { vowels++; }
        if (last === 0x71 && c !== 0x75) { odd++; }
        const pair = c === last && (c === 0x61 || c === 0x69 || c === 0x75);
        if (pair) { odd++; }
        last = pair ? 0 : c;
        if ((i >= from + 4 && s.charCodeAt(i) === s.charCodeAt(i - 4)) || (i >= from + 8 && s.charCodeAt(i) === s.charCodeAt(i - 8))) { again++; }
    }
    return vowels > 0.25 * n && vowels < 0.6 * n && again < 0.4 * n && odd + (last === 0x71 ? 1 : 0) < 2;
}
function spelled(s) {
    const out = [], n = s.length, more = Math.max(0, Math.round(1.36 * Math.log2(n / 50000)));
    let g = null;                                                           // the words in a row so far
    function kind(i) { const c = s.charCodeAt(i); return c >= 97 && c <= 122 ? 1 : (c >= 65 && c <= 90 ? 2 : (c >= 48 && c <= 57 ? 3 : (c === 43 || c === 47 ? 4 : 0))); }
    function flush() {
        if (g !== null && g.size >= WORDS_FROM[g.kind] + (g.kind === 3 ? 0 : more) && (g.kind === 3 || sayable(s, g.from, g.end))) {
            const last = out[out.length - 1], from = Math.max(0, g.from - SIDE), end = Math.min(n, g.end + SIDE);
            if (last !== undefined && from <= last[1]) { last[1] = end; } else { out.push([from, end]); }
        }
        g = null;
    }
    function add(from, end, k) {
        if (g !== null && (g.kind !== k || from - g.end > 1 || (from - g.end === 1 && kind(g.end) !== 4))) { flush(); }
        if (g === null) { g = { from: from, end: end, size: 0, kind: k }; }
        g.end = end; g.size += end - from;
    }
    for (let i = 0, e = 0; i < n; i = e) {
        const k = kind(i);
        let same = 1, most = 1;
        for (e = i + 1; e < n && kind(e) === k; e++) { same = s.charCodeAt(e) === s.charCodeAt(e - 1) ? same + 1 : 1; if (same > most) { most = same; } }
        if (k === 3) { add(i, e, 3); continue; }
        if ((k !== 1 && k !== 2) || most > 4) { if (k === 1 || k === 2) { flush(); } continue; }
        if (k === 1) { const big = i > 0 && kind(i - 1) === 2; if (big || e - i >= 2) { add(big ? i - 1 : i, e, 1); } }
        if (k === 2) { const end = e < n && kind(e) === 1 ? e - 1 : e; if (end - i >= 3) { add(i, end, 2); } }
    }
    flush();
    return out.map(function (w) { return s.slice(w[0], w[1]); }).join('\n');
}
// What stands where base64 should, as words: all of it when it has spaces between words, - or _, which files' base64 hasn't; else
// the words its letters spell.
function wordy(s) { return /\S[ \t]+\S|[-_]/.test(s); }
function inWords(s, place) { const w = place === 'slot' ? '' : (wordy(s) ? s : spelled(s)); return w === '' ? '' : '\n' + w; }
// A file left out of a text. A small one that a server sent stays as written.
const SMALL = 4096;
function leftOut(head, payload, place) {
    if (place === 'answer' && payload.length <= SMALL) { return { kind: 'text', text: head + payload, bytes: true }; }
    return { kind: 'text', text: head + '<binary, ' + payload.length + ' characters>' + inWords(payload, place), left: true };
}
// place: 'slot' where an API wants a file, so nobody is shown its letters; 'answer' in what an MCP server sent.
function bytesRule(value, place) {
    const s = String(value), url = dataUrl(s);
    if (url !== null) {
        const payload = s.slice(url.head.length), textual = isTextType(url.type), bytes = url.b64 ? b64Bytes(payload) : null;
        if (bytes !== null) {
            const t = bytesText(bytes, textual);
            if (t !== null) { return { kind: 'text', text: url.head + t + inWords(payload, place) }; }
            // A known kind of file is left out; other bytes stay as written.
            return hasSignature(bytes) && (place === 'slot' || !wordy(payload)) ? leftOut(url.head, payload, place) : { kind: 'text', text: s, bytes: true };
        }
        // Plain, or base64 that isn't quite, or doesn't say so: some readers decode whatever stands behind the comma. Both are read.
        const plain = percent(payload), shown = url.loose || url.b64 ? (plain === payload ? s : s + '\n' + plain) : url.head + plain;
        return withText(shown, looseText(percent(payload.split('#')[0]), textual && url.b64));
    }
    if (s.length < 16) { return { kind: 'text', text: s }; }
    // Base64 without such a head: long, its text or a known kind of file left out; else as written, with the text it holds.
    const all = /^[A-Za-z0-9+\/_\-\r\n]+={0,2}$/.test(s) ? b64Bytes(s) : null, t = all === null ? looseText(s, false) : bytesText(all, false);
    if (t !== null && !garbled(t)) { return all !== null && s.length >= 256 ? { kind: 'text', text: t + inWords(s, place) } : withText(s, t); }
    return all !== null && t === null && s.length >= 256 && hasSignature(all) && (place === 'slot' || !wordy(s)) ? leftOut('', s, place) : { kind: 'text', text: s };
}

/* ---- sizes in UTF-8 bytes ------------------------------------------------------------------------------------------
 * Prisma AIRS counts its limits in UTF-8 bytes (measured 11 December 2026), although its message for the content fields
 * says characters: META_BYTES for app_user, app_name and ai_model, MAX_FIELD_BYTES for each content field. The agent
 * fields are held to META_BYTES too. */
// The size of the character at s[i]: 4 for a surrogate pair; a lone half counts 3, as the replacement character it becomes.
function unitBytes(s, i) {
    const c = s.charCodeAt(i);
    if (c < 0x80) { return 1; }
    if (c < 0x800) { return 2; }
    if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xFC00) === 0xDC00) { return 4; }
    return 3;
}
// Whether s is over max UTF-8 bytes, counted only when it could be: one UTF-16 unit is at most 3 bytes.
function overBytes(s, max) {
    s = String(s);
    if (s.length > max) { return true; }
    if (s.length * 3 <= max) { return false; }
    let n = 0;
    for (let i = 0; i < s.length; i++) { const w = unitBytes(s, i); n += w; if (w === 4) { i++; } }
    return n > max;
}
// The longest start of s (newest: its end) within max UTF-8 bytes; a surrogate pair is never split.
function cutBytes(s, max, newest) {
    s = String(s);
    if (!overBytes(s, max)) { return s; }
    let n = 0, i;
    if (!newest) {
        for (i = 0; i < s.length; i++) { const w = unitBytes(s, i); if (n + w > max) { break; } n += w; if (w === 4) { i++; } }
        return s.slice(0, i);
    }
    for (i = s.length - 1; i >= 0; i--) {
        const pair = (s.charCodeAt(i) & 0xFC00) === 0xDC00 && i > 0 && (s.charCodeAt(i - 1) & 0xFC00) === 0xD800;
        const w = pair ? 4 : unitBytes(s, i);
        if (n + w > max) { break; }
        n += w; if (pair) { i--; }
    }
    return s.slice(i + 1);
}
// A text over maxScanChars (max), or over what Prisma AIRS takes in one field; a tool event's input and output together.
function overLimit(text, max) { return text.length > max || overBytes(text, MAX_FIELD_BYTES); }
function eventOver(te, max) {
    const a = String(te.input || ''), b = String(te.output || ''), list = te.metadata.method === 'tools/list';
    return a.length + b.length > max || overBytes(list ? a : reading(a), MAX_FIELD_BYTES) || overBytes(list ? b : reading(b), MAX_FIELD_BYTES);
}
// The first (or newest) part of a text within both limits, never starting or ending with half a surrogate pair.
function cutText(text, max, newest) {
    let t = text;
    if (t.length > max) {
        t = newest ? t.slice(t.length - max) : t.slice(0, max);
        if (newest && (t.charCodeAt(0) & 0xFC00) === 0xDC00) { t = t.slice(1); }
        if (!newest && (t.charCodeAt(t.length - 1) & 0xFC00) === 0xD800) { t = t.slice(0, -1); }
    }
    return cutBytes(t, MAX_FIELD_BYTES, newest);
}
/* A request header as text. A runtime that reads header bytes as ISO-8859-1 shows a UTF-8 value with each byte as one
 * character: when every character is below 256 and together they are valid UTF-8, they are read back as UTF-8. */
function headerText(headers, name) {
    const v = hdr(headers, name);
    if (!/[\u0080-\u00ff]/.test(v) || /[^\u0000-\u00ff]/.test(v)) { return v; }
    const bytes = [];
    for (let i = 0; i < v.length; i++) { bytes.push(v.charCodeAt(i)); }
    const u = utf8(bytes);
    return u === null ? v : u;
}
// A name Prisma AIRS takes as it is: 1 to 100 UTF-8 bytes, no control characters; otherwise ''.
function metaText(v) {
    v = str(v).trim();
    return v !== '' && !/[\u0000-\u001f\u007f]/.test(v) && !overBytes(v, META_BYTES) ? v : '';
}

/* ---- duplicate keys -------------------------------------------------------------------------------------- */
// JSON.parse keeps the last copy of a key; a backend may keep the first or merge them (proto3 does), so a body that names
// any key twice in one object can't be inspected: the readers also render whole blocks as JSON, so a key they don't
// name can carry text too. The raw text is walked once, each object's keys kept apart and decoded, so a copy whose name
// is spelled with JSON escapes is a duplicate too.
// Names are compared folded, as a backend that ignores case reads them: Go's encoding/json and ASP.NET match member
// names without case, and the later member wins. ASCII letters fold to lower case, plus the four letters those fold into
// ASCII: U+017F (long s) to s, U+212A (Kelvin sign) to k, U+0131 (dotless i) and U+0130 (dotted capital I) to i. Two
// names that fold the same are duplicates; any other difference (an accented letter's case, say) keeps them apart.
function isJsonSpace(c) { return c === 0x20 || c === 0x09 || c === 0x0A || c === 0x0D; }
const FOLDS = /[A-Z\u017F\u212A\u0130\u0131]/g;
function foldChar(ch) {
    if (ch === '\u017F') { return 's'; }
    if (ch === '\u212A') { return 'k'; }
    if (ch === '\u0130' || ch === '\u0131') { return 'i'; }
    return String.fromCharCode(ch.charCodeAt(0) + 32);                     // A-Z
}
function foldName(k) { return k.replace(FOLDS, foldChar); }
/* The first key that one object names twice, or null: test the result against null, since the key may be ''. Two names
 * that fold the same count as one named twice: the later one is returned, as decoded. raw is the text JSON.parse read
 * without error; parsed is not needed any more (kept so callers stay as they were). */
function duplicateKey(raw, parsed) {
    const s = typeof raw === 'string' ? raw : textOf(raw), n = s.length;
    const open = [];                                                        // a Set of folded keys per open object, null per open array
    for (let i = 0; i < n; i++) {
        const c = s.charCodeAt(i);
        if (c === 0x22) {
            // a string: it ends at the first quote with an even number of backslashes before it
            let j = i;
            for (;;) {
                j = s.indexOf('"', j + 1);
                if (j < 0) { return null; }
                let b = 0;
                while (s.charCodeAt(j - 1 - b) === 0x5C) { b++; }
                if (b % 2 === 0) { break; }
            }
            let t = j + 1;
            while (t < n && isJsonSpace(s.charCodeAt(t))) { t++; }
            const keysHere = open.length ? open[open.length - 1] : null;
            if (keysHere !== null && s.charCodeAt(t) === 0x3A) {           // followed by a colon: a key of this object
                let key = s.slice(i + 1, j);
                if (key.indexOf('\\') !== -1) { try { key = JSON.parse('"' + key + '"'); } catch (e) { return null; } }
                const folded = foldName(key);
                if (keysHere.has(folded)) { return key; }
                keysHere.add(folded);
            }
            i = j;
        } else if (c === 0x7B) { open.push(new Set()); }
        else if (c === 0x5B) { open.push(null); }
        else if (c === 0x7D || c === 0x5D) { open.pop(); }
    }
    return null;
}

/* ---- letter case: a member the readers read, present only in another letter case --------------------------------
 * The same backends read {"role":"user","Content":"..."} as content, so where a reader looks a member up by name and
 * that exact name is absent, a member of the same object whose name folds to it (foldName) makes the body one that can't
 * be inspected: field() throws, and the reader's caller (readWith) turns that into the leg's can't-inspect refusal.
 * Readers look up names only in the APIs' own objects: tool and response schemas, tool arguments and results, metadata,
 * additionalModelRequestFields and prompt variable names are the caller's own, never looked into, so their names stay free. */
// The member of o whose name folds to name, when o has no member name itself; else null.
function caseTwin(o, name) {
    if (!isObject(o) || own(o, name)) { return null; }
    const want = foldName(name), n = name.length;
    for (const k in o) {
        if (own(o, k) && k.length === n && foldName(k) === want) { return k; }
    }
    return null;
}
// A member name for a message: printable ASCII, any other character as a \u escape.
function printable(k) { return k.replace(/[^\x20-\x7E]/g, function (c) { return '\\u' + ('000' + c.charCodeAt(0).toString(16)).slice(-4); }); }
// A name of the body's own (not one a reader knows) is shown only when it is a plain word: a reason goes to the client and the log.
function caseReason(k, own) { return 'a member name differs only in letter case' + (own && !plainName(foldName(k)) ? '' : ': ' + printable(k)); }
// A fault a reader throws from inside: readWith() makes it the body's unreadable reason.
function fault(why) { const e = new Error(why); put(e, 'airsCase', true); return e; }
function caseFault(k) { return fault(caseReason(k)); }
// Member name of o, as the readers read it: its value, or undefined; a lone case variant of it throws.
function field(o, name) {
    if (!isObject(o)) { return undefined; }
    if (own(o, name)) { return o[name]; }
    const t = caseTwin(o, name);
    if (t !== null) { throw caseFault(t); }
    return undefined;
}
// Whether o has member name (own(o, name)), read the same way.
function present(o, name) {
    if (!isObject(o)) { return false; }
    if (own(o, name)) { return true; }
    const t = caseTwin(o, name);
    if (t !== null) { throw caseFault(t); }
    return false;
}
// The names a reader that walks an object's members looks for: none may be there only in another letter case.
function checkNames(o, names) { for (let i = 0; i < names.length; i++) { present(o, names[i]); } }
// The value of o's member name, or of its lone case variant: for MCP's copy(), which renders every member and reads a
// variant of a slot's name (Blob, Data) as that slot, as a client that ignores case does.
function foldGet(o, name) {
    if (!isObject(o)) { return undefined; }
    if (own(o, name)) { return o[name]; }
    const t = caseTwin(o, name);
    return t === null ? undefined : o[t];
}
// A reader's result, with a lone case variant it met as its unreadable reason.
function readWith(fn) {
    try { return fn(); } catch (e) {
        if (e && e.airsCase === true) { return { segments: [], unreadable: e.message }; }
        throw e;
    }
}
/* ---- documents and files given by reference ---------------------------------------------------------------------
 * An Amazon S3 location (a Converse document, video or audio), a file id (a code interpreter's files too), a file or
 * document URL, Gemini's fileData or cached content: the model reads content no scan sees. A request reader names the
 * first one it meets (docRef) and still scans the reference itself; readRequest then refuses the request unless
 * allowDocumentReferences is set. Images given by URL or file id are not counted (images are not text-scanned in any
 * case), and a Converse image in S3 stays a part that can't be read. refsSeen is set by readRequest for its one call,
 * and is null on the reply leg. */
let refsSeen = null;
function docRef(what) { if (refsSeen !== null && refsSeen.length === 0) { refsSeen.push(what); } }
function given(v) { return v !== undefined && v !== null && v !== ''; }
function noOrText(v) { return v === undefined || v === null || typeof v === 'string'; }
// A file or document part: Chat Completions nests the file ({type: file, file: {...}}), the Responses API
// ({type: input_file, ...}) and Mistral's file part ({type: file, file_id}) don't; Mistral's document part names its
// document by URL ({type: document_url, document_url}). Mistral's parts may leave their type out: a part with no type
// that carries a file_id or file_url is read as a file part. By file_id, file_url or document_url it is a reference;
// file_data is inline (read by the bytes rule).
function openaiFileRef(p) {
    const ty = field(p, 'type');
    if ((ty === 'document_url' || ty === undefined) && given(field(p, 'document_url'))) { docRef('a document URL'); return; }
    const typeless = ty === undefined && (present(p, 'file_id') || present(p, 'file_url'));
    if (ty !== 'file' && ty !== 'input_file' && !typeless) {
        // any other part but an image: a sound, a video or a text part that gives a file by its id
        if (!(typeof ty === 'string' && /image/i.test(ty)) && givesFile(p)) { docRef('a file id'); }
        return;
    }
    const nested = ty === 'file' ? field(p, 'file') : undefined, list = isObject(nested) ? [nested, p] : [p];
    for (let i = 0; i < list.length; i++) {
        const f = list[i];
        checkNames(f, ['file_id', 'file_url', 'file_data', 'filename']);
        if (given(f.file_id)) { docRef('a file id'); return; }
        if (given(f.file_url)) { docRef('a file URL'); return; }
    }
}
// The same for a part whose text is read: the members by which it could give a file besides. Its annotations are citations.
function textFileRef(p) {
    const by = {};
    ['file_id', 'file_ids', 'file', 'file_url', 'document_url'].forEach(function (k) { const v = field(p, k); if (given(v)) { put(by, k, v); } });
    if (by.document_url !== undefined) { docRef('a document URL'); } else if (by.file_url !== undefined) { docRef('a file URL'); } else if (givesFile(by)) { docRef('a file id'); }
}
// Whether a value gives a file by its id anywhere in it: a file_id or file_ids member that holds an id. One whose name is
// there only in another letter case can't be inspected, as everywhere.
function givesFile(v) {
    const stack = [v];
    while (stack.length) {
        const x = stack.pop();
        if (isArray(x)) { for (let i = 0; i < x.length; i++) { stack.push(x[i]); } continue; }
        if (!isObject(x)) { continue; }
        for (const k in x) {
            if (!own(x, k)) { continue; }
            const f = foldName(k), y = x[k];
            if ((f === 'file_id' || f === 'file_ids') && (isArray(y) ? y.some(function (z) { return typeof z === 'string' && z !== ''; }) : typeof y === 'string' && y !== '')) {
                if (k !== f) { throw caseFault(k); }
                return true;
            }
            stack.push(y);
        }
    }
    return false;
}
/* The later of two members of one object whose names fold the same, anywhere in a parsed value, or null: for JSON with no
 * raw text to walk (a reply assembled from a stream's events, JSON the glue parsed already). */
function twinKey(v) {
    const stack = [v];
    while (stack.length) {
        const x = stack.pop();
        if (isArray(x)) { for (let i = 0; i < x.length; i++) { stack.push(x[i]); } continue; }
        if (!isObject(x)) { continue; }
        const seen = new Set();
        for (const k in x) {
            if (!own(x, k)) { continue; }
            const f = foldName(k);
            if (seen.has(f)) { return k; }
            seen.add(f);
            stack.push(x[k]);
        }
    }
    return null;
}

/* ---- ids ------------------------------------------------------------------------------------------------------- */
/* The JSON-RPC id as sent, kept as JSON text so a number stays a number and a string a string. */
function idText(id) { return id === undefined ? '' : JSON.stringify(id); }
/* The first value Prisma AIRS accepts as an id: never cut; one over 100 characters, or not printable ASCII, is skipped
 * and the next source is used. */
function firstId(values) {
    for (let i = 0; i < values.length; i++) {
        const v = str(values[i]).trim();
        if (v !== '' && v.length <= 100 && /^[\x21-\x7E]+$/.test(v)) { return v; }
    }
    return '';
}

/* ---- paths into a body, for exact write-back ------------------------------------------------------------------ */
function setAt(o, at, v) {
    if (!at || !at.length) { return false; }
    for (let i = 0; i < at.length - 1; i++) { if (o === null || typeof o !== 'object') { return false; } o = o[at[i]]; }
    if (o === null || typeof o !== 'object' || typeof o[at[at.length - 1]] !== 'string') { return false; }
    o[at[at.length - 1]] = v;
    return true;
}
function writeCuts(body, cuts) {
    for (let i = 0; i < cuts.length; i++) { if (!setAt(body, cuts[i].at, cuts[i].text)) { return null; } }
    return body;
}

/* ---- what the scan must read as the model or the client does ----------------------------------------------------------
 * JSON writes a line break or a tab as two characters, some writers a slash as \/ and any letter or digit as \uXXXX. The model
 * and the client read what that stands for, so the scan gets it too: JSON goes as legible() writes it, so that no letter of an
 * escape runs into the word or the number after it, and any other text goes with what unescaped() adds. */
// The letter that ends the escape of a line break, a tab, a page break or a backspace, and what it stands for.
const BREAKS = { n: '\n', r: '\r', t: '\t', f: '\f', b: '\b' };
// Whether what stands at s[at] would stick to the letter of an escape right before it: anything but white space, a quote or
// another escape, unless that one is a \uXXXX, which is read as its character.
function sticks(s, at) {
    let e = at;
    while (s.charCodeAt(e) === 92) { e++; }
    return e === at ? /[^\s"]/.test(s.charAt(e)) : s.charAt(e) === 'u';
}
/* JSON text with its escapes easy to read, still JSON. First a plain slash for \/ and every \uXXXX that JSON has no other need of
 * as its character. Then a space after a line break, a tab or another control character where the next character would stick to
 * it. A terminal's code (a colour, say) stays as it is: what stands around it is read once more, without it (unescaped). */
function legible(json) {
    if (typeof json !== 'string' || json.indexOf('\\') < 0) { return json; }
    return json.replace(/\\(?:u([0-9a-fA-F]{4})|([\s\S]))/g, function (as, hex, c) {
        const n = hex === undefined ? -1 : parseInt(hex, 16);
        if (c === '/') { return c; }
        return n < 32 ? as : (n === 34 || n === 92 ? '\\' : '') + String.fromCharCode(n);
    }).replace(/(\\u001[bB](?:\[[0-9;:?]*[A-Za-z]|[()*+#][0-9A-Za-z]))|\\(?:u00[01][0-9a-fA-F]|[\s\S])/g, function (as, code, at, all) {
        return code === undefined && (as.length > 2 || own(BREAKS, as.charAt(1))) && sticks(all, at + as.length) ? as + ' ' : as;
    });
}
// A value as the JSON of a scan.
function asJson(v) { return legible(JSON.stringify(v)); }
// A text that is never written back: legible when all of it is JSON, else as it is.
function asRead(s) { return s.indexOf('\\') >= 0 && /^\s*[\[{"]/.test(s) && parse(s) !== undefined ? legible(s) : s; }
/* What reading the escapes adds to a text that goes as written: the places around them once more, NEAR characters to each side,
 * with those escapes read; null when there are none. An escape is any run of backslashes (JSON in JSON) and uXXXX, a slash, or the
 * letter of a break that sticks to what follows it. A terminal's code is taken out where what follows would stick to it, and right
 * behind a word, a number or another code that is taken out: there it stands inside what it colours. A backslash can be written as
 * an escape itself, so what came out is read once more, a few times at most.
 * shown: s, or a masked copy of it: what to read is found in s, the characters are shown's. */
const NEAR = 256, CODE = /^(?:(?:\x1b\[|\x9b)[0-9;:?]{0,40}[A-Za-z]|\x1b[()*+#][0-9A-Za-z])/;
const DIGIT = /[0-9]/, LETTER = /[A-Za-z_\u0080-\uffff]/, WORD = /[A-Za-z0-9_]/;
function unescaped(s, shown) {
    const out = [];
    let t = s, u = shown === undefined ? s : shown;
    while (out.length < 4) {
        const next = readOnce(t, u);
        if (next === null) { break; }
        out.push(next);
        t = u === t ? next : readOnce(t, t);
        u = next;
    }
    return out.length ? out.join('\n') : null;
}
// One pass: every run of backslashes is walked once.
function readOnce(s, shown) {
    const out = [], marks = /[\\\x1b\x9b]/g;
    let from = -1, coded = false, last = '';                                // the end of the last escape read, whether that was a code, and the last character out
    function copy(a, b) { if (b > a) { out.push(shown.slice(a, b)); last = s.charAt(b - 1); } }
    for (let m = marks.exec(s); m !== null; m = marks.exec(s)) {
        const i = m.index;
        let e = i + 1, read = null, code = null, glued = false;
        if (s.charCodeAt(i) !== 92) {
            code = CODE.exec(s.substr(i, 48));
            if (code !== null) {
                e = i + code[0].length; glued = sticks(s, e);
                if (glued || (i === from ? coded || WORD.test(last) : WORD.test(s.charAt(i - 1)))) { read = ''; }
            }
        } else {
            while (s.charCodeAt(e) === 92) { e++; }
            const c = s.charAt(e), hex = c === 'u' ? s.substr(e + 1, 4) : '', run = e - i;
            read = /^[0-9a-fA-F]{4}$/.test(hex) ? String.fromCharCode(parseInt(hex, 16)) : (c === '/' ? c : (own(BREAKS, c) && sticks(s, e + 1) ? BREAKS[c] : null));
            if (read !== null) {
                e += hex === '' ? 1 : 5;
                // 1, 2, 4 ... backslashes are one escape, written at some depth of JSON in JSON; in any other run one of them is the text's own
                if ((run & (run - 1)) !== 0) { read = '\\' + read; }
            }
        }
        if (read !== null) {
            if (from < 0) { copy(edge(s, Math.max(0, i - NEAR)), i); }
            else if (i - from <= 2 * NEAR) { copy(from, i); } else { copy(from, edge(s, from + NEAR)); out.push('\n'); copy(edge(s, i - NEAR), i); }
            // a code parts a word from what follows it, and a number from a word; digits on both sides are one number
            if (read === '' && glued && (LETTER.test(last) || (DIGIT.test(last) && LETTER.test(readAt(s, e))))) { read = ' '; }
            if (read !== '') { out.push(shown === s || shown.slice(i, e) === s.slice(i, e) ? read : shown.substr(i, read.length)); last = read.slice(-1); }
            from = e; coded = code !== null;
        }
        marks.lastIndex = e;
    }
    if (from < 0) { return null; }
    copy(from, edge(s, from + NEAR));
    return out.join('');
}
// The character at s[i] as it reads: that of a \uXXXX, else the one there.
function readAt(s, i) {
    let e = i;
    while (s.charCodeAt(e) === 92) { e++; }
    return e > i && s.charAt(e) === 'u' ? String.fromCharCode(parseInt(s.substr(e + 1, 4), 16)) : s.charAt(i);
}
// A place to cut s at: never between the halves of a surrogate pair.
function edge(s, i) { return (s.charCodeAt(i) & 0xFC00) === 0xDC00 && (s.charCodeAt(i - 1) & 0xFC00) === 0xD800 ? i + 1 : i; }
/* JSON.parse rounds a whole number above 2^53, so a JSON part written from the parsed body would show another number than the
 * one that goes on. The readers get a body in which such a number is a text of the digits that were sent; everything else
 * (ids, refusals, masks) works on the body as it came. */
function longAsText(text) {
    if (!/[0-9]{16}/.test(text)) { return text; }
    const out = [], n = text.length;
    let from = 0;
    for (let i = 0; i < n; i++) {
        const c = text.charCodeAt(i);
        if (c === 34) { for (i++; i < n && text.charCodeAt(i) !== 34; i++) { if (text.charCodeAt(i) === 92) { i++; } } continue; }       // a string
        if (c < 48 || c > 57) { continue; }
        let s = i;
        while (i + 1 < n && /[0-9.eE+\-]/.test(text.charAt(i + 1))) { i++; }
        const sent = text.slice(s, i + 1);
        if (!/^[0-9]{16}/.test(sent) || String(Number(sent)) === sent) { continue; }
        if (text.charCodeAt(s - 1) === 45) { s--; }                         // its sign
        out.push(text.slice(from, s), '"', text.slice(s, i + 1), '"');
        from = i + 1;
    }
    return from === 0 ? text : out.join('') + text.slice(from);
}
function readable(raw, body) { const t = longAsText(raw || ''); return t === (raw || '') ? body : parse(t); }

/* ---- segments -------------------------------------------------------------------------------------------------- */
// One piece of text to scan. `at` is its JSON path when the text is one whole string field, so it can be masked;
// synthesized text (tool calls, JSON renderings, decoded payloads) has no path and is never rewritten: JSON goes legible.
function seg(out, text, role, at) {
    if (text === null || text === undefined) { return; }
    text = String(text);
    if (!/\S/.test(text)) { return; }
    out.push({ text: at ? text : asRead(text), role: role, at: at || null, maskable: !!at });
}
const DATA_KEYS = { data: 1, file_data: 1, b64_json: 1, bytes: 1, image_data: 1, audio_data: 1, blob: 1 };
// A value with every string judged by the bytes rule: binary payloads become a placeholder, encoded text is shown decoded.
function judged(value, place) {
    function fix(v, key) {
        if (typeof v === 'string') { return DATA_HEAD.test(v) || own(DATA_KEYS, key) ? bytesRule(v, place).text : v; }
        if (isArray(v)) { const a = []; for (let i = 0; i < v.length; i++) { a.push(fix(v[i], key)); } return a; }
        if (isObject(v)) { const o = {}; for (const k in v) { if (own(v, k)) { put(o, k, fix(v[k], k)); } } return o; }
        return v;
    }
    return fix(value, '');
}
// Such a value as JSON text. Keys stay, so a key carrying text is scanned too.
function jsonText(value, place) { return typeof value === 'string' ? asRead(value) : asJson(judged(value, place)); }
// A list with something in it (log probabilities: a body that carries them is never masked).
function nonEmpty(v) { return isArray(v) && v.length > 0; }
// Whether a value holds any text: a string, or an object member (its key is text too).
function hasText(v) {
    if (typeof v === 'string') { return /\S/.test(v); }
    if (isArray(v)) { for (let i = 0; i < v.length; i++) { if (hasText(v[i])) { return true; } } return false; }
    return isObject(v) && keys(v).length > 0;
}
// "tool <name>: <arguments>", the text of a tool call.
function toolCall(name, args) {
    return 'tool ' + (name ? (typeof name === 'string' ? name : jsonText(name)) : 'unknown') + ': ' + (args === undefined ? '' : jsonText(args));
}

/* ---- members a reader has no name for ----------------------------------------------------------------------------
 * A field an API adds later, or one a backend adds of its own, is never dropped without a word: others() scans what is
 * left of an object as one piece of JSON, and it is never rewritten, so a mask that touches it blocks. Each reader lists
 * the names it reads itself, the ones that carry no text of the model's or the client's (settings sent back, a backend's
 * own routing notes), and, marked with a *, the places for a word of the API's (an id, a kind, a role, a time, a
 * signature): a word there is nothing to scan, anything else is text like any other. A value that holds only numbers and
 * flags under plain names (counters) stays out by itself, unless a number can be a payment card's. */
function nameSet(list) {
    const o = Object.create(null);
    list.split(' ').forEach(function (n) { if (n.slice(-1) === '*') { o[n.slice(0, -1)] = 2; } else { o[n] = 1; } });
    return o;
}
// An encrypted or signed value, which only its provider reads: named so (or data beside a type that says so, as in
// {type: 'reasoning.encrypted', data}), and one long run of base64 characters. It goes as a note of its length; a sentence
// in such a place is text like any other.
const SEALED_NAME = /^(encrypted_|thought_?signatures?$|signature$|fingerprint$)/i;
function unsealed(v, name) {
    if (typeof v === 'string') { return v.length >= 64 && SEALED_NAME.test(name || '') && /^[A-Za-z0-9+\/_=\-]+$/.test(v) ? '<encrypted, ' + v.length + ' characters>' : v; }
    if (isArray(v)) { return v.map(function (x) { return unsealed(x, name); }); }
    if (!isObject(v)) { return v; }
    const o = {}, hidden = own(v, 'type') && typeof v.type === 'string' && /encrypted|redacted/.test(v.type);
    for (const k in v) { if (own(v, k)) { put(o, k, unsealed(v[k], hidden && k === 'data' ? 'encrypted_data' : k)); } }
    return o;
}
// A whole number that can be a payment card's: 13 to 19 digits that pass the card checksum (Luhn). One of 13 digits that starts
// with 1 is a time in milliseconds. Above 2^53 a JSON number isn't read exactly, so any such number counts.
function cardNumber(n) {
    if (typeof n !== 'number' || !Number.isInteger(n) || n < 2e12 || n >= 1e19) { return false; }
    return n > 9007199254740991 || luhn(String(n));
}
function luhn(s) {
    let sum = 0;
    for (let i = 0; i < s.length; i++) { let d = s.charCodeAt(s.length - 1 - i) - 48; if (i % 2 === 1) { d *= 2; if (d > 9) { d -= 9; } } sum += d; }
    return sum % 10 === 0;
}
// The same for a number above 2^53, which is read as a text of its digits.
function longCard(s) { return /^[2-6][0-9]{16,18}$/.test(s) && luhn(s); }
// A member's name that says nothing by itself: one plain word (an @ only before it, as in @type) with fewer than nine digits
// in it, since an id number, a phone or a card number has more.
function plainName(k) { return /^@?[A-Za-z0-9_.:$\-]{1,64}$/.test(k) && k.replace(/[^0-9]/g, '').length < 9; }
function onlyCounts(v) {
    if (typeof v === 'string') { return !/\S/.test(v); }
    if (typeof v === 'number') { return !cardNumber(v); }
    if (isArray(v)) { return v.every(onlyCounts); }
    return !isObject(v) || keys(v).every(function (k) { return plainName(k) && onlyCounts(v[k]); });
}
// Whether a place for a word holds one: printable ASCII with no white space in it (an id, a kind, a time, base64), a number, a
// flag, or a list or an object of these (a list of several words is a text). A role is one of the APIs' own, since a server that takes any role puts it in the prompt.
const ROLES = nameSet('user assistant system developer tool function model'), QUALIFIERS = nameSet('grounding_source query guard_content');
function word(k, v) {
    if (k === 'qualifiers' && isArray(v) && v.every(function (x) { return QUALIFIERS[x] === 1; })) { return true; }       // Bedrock's own, on a guarded text
    if (k === 'role' && (typeof v === 'string' ? /\S/.test(v) : v !== null && typeof v === 'object')) { return typeof v === 'string' && ROLES[v] === 1; }
    if (typeof v === 'string') { return /^[\x21-\x7E]*$/.test(v.trim()) && !longCard(v); }
    if (typeof v === 'number') { return !cardNumber(v); }
    if (isArray(v)) { return v.filter(function (x) { return typeof x === 'string'; }).length < 2 && v.every(function (x) { return word('', x); }); }
    return !isObject(v) || keys(v).every(function (n) { return plainName(n) && word(n, v[n]); });
}
function others(out, o, known, role) {
    if (!isObject(o)) { return; }
    const rest = {};
    let n = 0;
    for (const k in o) {
        if (!own(o, k) || known[k] === 1) { continue; }
        if (known[k] === 2 ? word(k, o[k]) : plainName(k) && onlyCounts(o[k])) { continue; }
        put(rest, k, unsealed(o[k], k)); n++;
    }
    if (n) { seg(out, jsonText(rest), role); }
}
// A copy of an object's own members, so one of them can be shown another way.
function shallow(o) { const c = {}; for (const k in o) { if (own(o, k)) { put(c, k, o[k]); } } return c; }
// A content part as JSON. The data of an input_audio part is a place for bytes: left out whatever they start with, unless
// they are text.
function partText(p) {
    const a = field(p, 'input_audio');
    if (!isObject(a) || typeof field(a, 'data') !== 'string' || a.data === '') { return jsonText(p, 'slot'); }
    const r = slotText(a.data, 'audio/' + str(field(a, 'format')).toLowerCase()), sound = shallow(a), c = shallow(p);
    put(sound, 'data', r.kind === 'text' ? '<text, read below>' : '<binary, ' + a.data.length + ' characters>');
    put(c, 'input_audio', sound);
    return jsonText(c, 'slot') + (r.kind === 'text' ? '\n' + r.text : '');
}
// A member that should be text: a string as it is (masked in place when `at` is given), anything else as its JSON.
function textSeg(out, v, role, at) {
    if (typeof v === 'string') { seg(out, v, role, at); } else if (hasText(v) || !onlyCounts(v)) { seg(out, jsonText(unsealed(v)), role); }
}

/* ================================================================================================================
 * The format readers. request(body, cx) and reply(body, cx, reqBody) return { segments, unreadable } (MCP may return
 * scans: one entry per scan); writeBack(body, cuts) writes masked text back; refusal(kind, message, cx) gives the JSON
 * body a client of that API reads as a normal reply.
 * ================================================================================================================ */
const FMT = {};

/* ---- OpenAI Chat Completions (also Azure OpenAI and Vertex AI's OpenAI-compatible endpoint) -------------------- */
FMT['openai-chat'] = (function () {
    function roleOf(r) {
        if (r === 'system' || r === 'developer') { return 'system'; }
        if (r === 'assistant') { return 'assistant'; }
        if (r === 'tool' || r === 'function') { return 'tool'; }
        return 'user';
    }
    // The names read here, and the ones with nothing to scan (see others()).
    const PART = nameSet('type* text refusal cache_control*'), CALL = nameSet('id* type* index* function custom'), CALLED = nameSet('name arguments'), CUSTOM = nameSet('name input');
    const TURN = nameSet('role* content name id* tool_call_id* cache_control*'), SAID = nameSet('role* content name id* cache_control* refusal tool_calls function_call');
    const MESSAGE = nameSet('role* content id* refusal reasoning_content reasoning audio annotations context tool_calls function_call'), AUDIO = nameSet('id* data format* expires_at* transcript');
    const CHOICE = nameSet('index* finish_reason* native_finish_reason* stop_reason* logprobs message text content_filter_results content_filter_offsets');
    const BODY = nameSet('id* object* created* model* choices usage* service_tier* system_fingerprint* prompt_filter_results request_id* ' +
        'routing provider x_groq tool_choice tools response_format metadata');
    function isTextPart(p) {
        const ty = field(p, 'type');
        return ty === 'text' || ty === 'refusal' || (typeof ty === 'string' && /_text$/.test(ty)) ||
               (ty === undefined && (typeof field(p, 'text') === 'string' || typeof field(p, 'refusal') === 'string'));
    }
    function contentOf(c, role, at, out) {
        if (c === null || c === undefined) { return null; }
        if (typeof c === 'string') { seg(out, c, role, at); return null; }
        if (!isArray(c)) { return 'a content is neither a string nor a list'; }
        for (let j = 0; j < c.length; j++) {
            const p = c[j];
            if (typeof p === 'string') { seg(out, p, role, at.concat([j])); continue; }
            if (!isObject(p)) { return 'a content part is not an object'; }
            const k = !isTextPart(p) ? '' : (typeof field(p, 'text') === 'string' ? 'text' : (typeof field(p, 'refusal') === 'string' ? 'refusal' : ''));
            if (k !== '') {
                textFileRef(p);
                seg(out, p[k], role, at.concat([j, k]));
                textSeg(out, field(p, k === 'text' ? 'refusal' : 'text'), role);
                others(out, p, PART, role);
                continue;
            }
            openaiFileRef(p);                                               // a file by id or URL: a reference
            seg(out, partText(p), role);                                   // images, audio, files, a text that isn't a string: their JSON, bytes left out
        }
        return null;
    }
    // One call: "tool <name>: <what it is given>", then whatever else it carries. One that isn't an object goes as its JSON.
    function called(f, arg, known, out) {
        if (!isObject(f)) { textSeg(out, f, 'assistant'); return; }
        seg(out, toolCall(field(f, 'name'), field(f, arg)), 'assistant');
        others(out, f, known, 'assistant');
    }
    function toolCalls(m, out) {
        const tcs = field(m, 'tool_calls');
        for (let t = 0; isArray(tcs) && t < tcs.length; t++) {
            const tc = tcs[t];
            if (!isObject(tc)) { textSeg(out, tc, 'assistant'); continue; }
            called(field(tc, 'function'), 'arguments', CALLED, out);
            called(field(tc, 'custom'), 'input', CUSTOM, out);             // a custom tool's free-form input
            others(out, tc, CALL, 'assistant');
        }
        if (!isArray(tcs)) { textSeg(out, tcs, 'assistant'); }
        called(field(m, 'function_call'), 'arguments', CALLED, out);
    }
    // A choice's log probabilities, current shape (content and refusal lists) or the legacy one (tokens).
    function tokens(lp) { return isObject(lp) && (nonEmpty(field(lp, 'content')) || nonEmpty(field(lp, 'refusal')) || nonEmpty(field(lp, 'tokens'))); }
    const LIST = nameSet('object* data first_id* last_id* has_more*');
    return {
        request: function (body) {
            if (!isObject(body)) { return { segments: [], unreadable: 'the body is not a JSON object' }; }
            const ms = field(body, 'messages');
            if (!isArray(ms)) { return { segments: [], unreadable: 'messages is not a list' }; }
            const out = [];
            // What open-source servers (vLLM and others) put into the prompt beside the messages: documents, and a template of one's own.
            textSeg(out, field(body, 'documents'), 'user'); textSeg(out, field(body, 'chat_template'), 'user');
            const kwargs = field(body, 'chat_template_kwargs');
            if (!word('', kwargs)) { textSeg(out, kwargs, 'user'); }        // its flags and single words say nothing
            for (let i = 0; i < ms.length; i++) {
                const m = ms[i];
                if (!isObject(m)) { return { segments: [], unreadable: 'a message is not an object' }; }
                const role = roleOf(field(m, 'role'));
                textSeg(out, field(m, 'name'), role, ['messages', i, 'name']);                              // the model reads it
                const e = contentOf(field(m, 'content'), role, ['messages', i, 'content'], out);
                if (e) { return { segments: [], unreadable: e }; }
                if (role === 'assistant') {
                    textSeg(out, field(m, 'refusal'), 'assistant', ['messages', i, 'refusal']);
                    toolCalls(m, out);
                }
                others(out, m, role === 'assistant' ? SAID : TURN, role);
            }
            // Gemini's cached content through its OpenAI-compatible API (extra_body.google.cached_content): by reference.
            const cc = field(field(field(body, 'extra_body'), 'google'), 'cached_content');
            if (given(cc)) { docRef('cached content'); seg(out, jsonText(cc), 'user'); }
            return { segments: out, unreadable: null };
        },
        reply: function (body) {
            const chs = field(body, 'choices'), list = field(body, 'object') === 'list' ? field(body, 'data') : undefined;
            const out = [];
            let fixed = false;
            if (isObject(body) && chs === undefined && isArray(list)) {
                // Stored completions, as a list: each read as a reply, never masked; an entry of another kind (a stored message) as its JSON.
                for (let d = 0; d < list.length; d++) {
                    if (!isArray(field(list[d], 'choices'))) { textSeg(out, list[d], 'assistant'); continue; }
                    const r = FMT['openai-chat'].reply(list[d]);
                    if (r.unreadable) { return r; }
                    for (let g = 0; g < r.segments.length; g++) { out.push(r.segments[g]); }
                }
                others(out, body, LIST, 'assistant');
                return { segments: out, unreadable: null, fixed: true };
            }
            if (!isObject(body) || !isArray(chs)) { return { segments: [], unreadable: 'the reply has no choices list' }; }
            for (let i = 0; i < chs.length; i++) {
                const ch = chs[i];
                if (!isObject(ch)) { return { segments: [], unreadable: 'a choice is not an object' }; }
                textSeg(out, field(ch, 'text'), 'assistant', ['choices', i, 'text']);
                if (tokens(field(ch, 'logprobs')) || nonEmpty(field(ch, 'token_ids'))) { fixed = true; }        // the text once more, in tokens
                others(out, ch, CHOICE, 'assistant');
                const m = field(ch, 'message');
                if (!isObject(m)) { textSeg(out, m, 'assistant'); continue; }
                const e = contentOf(field(m, 'content'), 'assistant', ['choices', i, 'message', 'content'], out);
                if (e) { return { segments: [], unreadable: e }; }
                textSeg(out, field(m, 'refusal'), 'assistant', ['choices', i, 'message', 'refusal']);
                textSeg(out, field(m, 'reasoning_content'), 'assistant');
                textSeg(out, field(m, 'reasoning'), 'assistant');
                // An audio reply's text: never rewritten, because the audio says it too. The sound itself can't be scanned: its
                // bytes are left out, with the note in the log.
                const au = field(m, 'audio'), sound = field(au, 'data');
                if (isObject(au)) { textSeg(out, field(au, 'transcript'), 'assistant'); others(out, au, AUDIO, 'assistant'); } else { textSeg(out, au, 'assistant'); }
                if (typeof sound === 'string' && sound !== '') {
                    const r = slotText(sound, 'audio/' + str(field(au, 'format')).toLowerCase());
                    seg(out, r.kind === 'text' ? r.text : '{"audio":{"data":"<binary, ' + sound.length + ' characters>"}}', 'assistant');
                } else { textSeg(out, sound, 'assistant'); }
                textSeg(out, field(m, 'annotations'), 'assistant');         // cited URLs
                textSeg(out, field(m, 'context'), 'assistant');             // Azure OpenAI's On Your Data: the retrieved chunks' text and their sources
                toolCalls(m, out);
                others(out, m, MESSAGE, 'assistant');
            }
            others(out, body, BODY, 'assistant');
            return { segments: out, unreadable: null, fixed: fixed };
        },
        writeBack: writeCuts,
        refusal: function (kind, message, cx) {
            return { code: 200, json: { id: 'chatcmpl-prisma-airs', object: 'chat.completion', created: nowSeconds(), model: cx.model || 'prisma-airs',
                                        choices: [{ index: 0, message: { role: 'assistant', content: message }, finish_reason: 'stop' }],
                                        usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 } } };
        }
    };
})();

/* ---- the OpenAI Responses API ------------------------------------------------------------------------------ */
FMT['openai-responses'] = (function () {
    const state = { fixed: false };                                        // reset by request() and reply()
    // The names read here, and the ones with nothing to scan (see others()). A reply repeats the request's own settings,
    // instructions and tools: the client's, not the model's.
    const PART = nameSet('type* text refusal annotations logprobs'), MESSAGE = nameSet('type* id* role* status* content phase*');
    const CALL = nameSet('type* id* call_id* status* name namespace* arguments input caller*'), REASONING = nameSet('type* id* status* summary content encrypted_content*');
    const THOUGHT = nameSet('type* text'), RESULT = nameSet('type* id* call_id* status* output result caller*'), LIST = nameSet('object* data first_id* last_id* has_more*');
    const BODY = nameSet('id* object* created_at* completed_at* status* background billing conversation incomplete_details instructions max_output_tokens max_tool_calls metadata model* ' +
        'output parallel_tool_calls previous_response_id prompt prompt_cache_key prompt_cache_options prompt_cache_retention reasoning safety_identifier service_tier* store temperature text ' +
        'tool_choice tools top_logprobs top_p truncation usage* user context_management content_filters frequency_penalty presence_penalty');
    function isText(p) { const ty = field(p, 'type'); return ty === 'input_text' || ty === 'output_text' || ty === 'text' || ty === 'refusal' || ty === 'summary_text'; }
    function parts(c, role, at, out) {
        if (c === null || c === undefined) { return null; }
        if (typeof c === 'string') { seg(out, c, role, at); return null; }
        if (!isArray(c)) { return 'a content is neither a string nor a list'; }
        for (let j = 0; j < c.length; j++) {
            const p = c[j];
            if (typeof p === 'string') { seg(out, p, role, at.concat([j])); continue; }
            if (!isObject(p)) { return 'a content part is not an object'; }
            const k = !isText(p) ? '' : (typeof field(p, 'text') === 'string' ? 'text' : (typeof field(p, 'refusal') === 'string' ? 'refusal' : ''));
            if (k !== '') {
                textFileRef(p);
                seg(out, p[k], role, at.concat([j, k]));
                textSeg(out, field(p, k === 'text' ? 'refusal' : 'text'), role);
                textSeg(out, field(p, 'annotations'), role);
                if (nonEmpty(field(p, 'logprobs'))) { state.fixed = true; }  // never masked
                others(out, p, PART, role);
            } else { openaiFileRef(p); seg(out, partText(p), role); }      // input_image, input_file, input_audio: JSON, bytes left out
        }
        return null;
    }
    // Files that hosted tools read for the model (a code interpreter's container, a shell's environment), by id: a
    // reference. A function's or a custom tool's definition is the caller's own schema, where file_id is only a name, and an
    // image mask is an image. The rest of a tool's definition is not read.
    function toolFiles(list, out) {
        for (let t = 0; isArray(list) && t < list.length; t++) {
            const tool = list[t], ty = field(tool, 'type');
            if (!isObject(tool) || ty === 'function' || ty === 'custom') { continue; }
            for (const k in tool) {
                if (!own(tool, k) || k === 'input_image_mask') { continue; }
                if (k === 'tools') { toolFiles(tool.tools, out); continue; }
                const w = {};
                put(w, k, tool[k]);
                if (givesFile(w)) { docRef('a file id'); seg(out, jsonText(w), 'user'); }
            }
        }
    }
    // The text of a reasoning item's parts.
    function thoughts(list, out) {
        if (!isArray(list)) { textSeg(out, list, 'assistant'); return; }
        for (let i = 0; i < list.length; i++) {
            if (!isObject(list[i])) { textSeg(out, list[i], 'assistant'); continue; }
            textSeg(out, field(list[i], 'text'), 'assistant');
            others(out, list[i], THOUGHT, 'assistant');
        }
    }
    function item(it, at, out, onReply) {
        if (!isObject(it)) { return 'an item is not an object'; }
        const t = field(it, 'type') || 'message';
        if (t === 'message') {
            const r = field(it, 'role');
            const role = onReply ? 'assistant' : (r === 'system' || r === 'developer' ? 'system' : (r === 'assistant' ? 'assistant' : 'user'));
            const e = parts(field(it, 'content'), role, at.concat(['content']), out);
            others(out, it, MESSAGE, role);
            return e;
        }
        if (t === 'function_call' || t === 'custom_tool_call') {
            seg(out, toolCall(field(it, 'name'), field(it, t === 'function_call' ? 'arguments' : 'input')), 'assistant');
            textSeg(out, field(it, t === 'function_call' ? 'input' : 'arguments'), 'assistant');
            others(out, it, CALL, 'assistant');
            return null;
        }
        if (t === 'reasoning') {
            thoughts(field(it, 'summary'), out);
            thoughts(field(it, 'content'), out);
            others(out, it, REASONING, 'assistant');
            return null;
        }
        if (/_output$/.test(t)) {                                           // function_call_output and every other tool result
            const o = field(it, 'output'), res = field(it, 'result');
            if (typeof o === 'string') { seg(out, o, 'tool', at.concat(['output'])); }
            else if (isArray(o)) { const e = parts(o, 'tool', at.concat(['output']), out); if (e) { return e; } }
            else if (o !== undefined) { seg(out, jsonText(o), 'tool'); }
            // Such an item can carry its text elsewhere: a program_output's result, a tool_search_output's tools. result is
            // read as tool text; every other member but the ids and the status goes as JSON, so no item is dropped whole.
            if (typeof res === 'string') { seg(out, res, 'tool', at.concat(['result'])); }
            else if (res !== undefined && res !== null) { seg(out, jsonText(res), 'tool'); }
            others(out, it, RESULT, 'tool');
            return null;
        }
        if (t === 'image_generation_call') {
            // A generated image's bytes (result, base64) are judged by its media type: an SVG is text and is read, any
            // other image is left out. The rest of the item, such as a revised prompt, is read.
            const img = shallow(it), res = field(it, 'result'), fmt = field(it, 'output_format');
            if (typeof res === 'string' && res !== '') {
                const r = slotText(res, 'image/' + (fmt === 'svg' ? 'svg+xml' : str(fmt) || 'png'));
                put(img, 'result', r.kind === 'text' ? r.text : '<binary, ' + res.length + ' characters>');
            }
            seg(out, jsonText(img), onReply ? 'assistant' : 'tool');
            return null;
        }
        // Web search, file search, MCP, compaction and other items: their JSON, encrypted values left out.
        seg(out, jsonText(unsealed(it)), onReply ? 'assistant' : 'tool');
        return null;
    }
    return {
        request: function (body) {
            if (!isObject(body)) { return { segments: [], unreadable: 'the body is not a JSON object' }; }
            const out = [];
            state.fixed = false;
            const ins = field(body, 'instructions');
            if (typeof ins === 'string') { seg(out, ins, 'system', ['instructions']); }
            else if (ins !== undefined && ins !== null) { return { segments: [], unreadable: 'instructions is not a string' }; }
            // A stored prompt's variables: the caller's text, filled into the prompt. Their names are the caller's own.
            const pr = field(body, 'prompt');
            if (pr !== undefined && pr !== null) {
                if (!isObject(pr)) { return { segments: [], unreadable: 'prompt is not an object' }; }
                const vs = field(pr, 'variables');
                if (vs !== undefined && vs !== null && !isObject(vs)) { return { segments: [], unreadable: 'prompt variables is not an object' }; }
                for (const vk in (vs || {})) {
                    if (!own(vs, vk)) { continue; }
                    const v = vs[vk];
                    if (typeof v === 'string') { seg(out, v, 'user', ['prompt', 'variables', vk]); }
                    else if (isObject(v) && isText(v) && typeof field(v, 'text') === 'string') { seg(out, v.text, 'user', ['prompt', 'variables', vk, 'text']); }
                    else if (v !== null && v !== undefined) { if (isObject(v)) { openaiFileRef(v); } seg(out, jsonText(v), 'user'); }   // an input_file: a reference
                }
            }
            toolFiles(field(body, 'tools'), out);
            const inp = field(body, 'input');
            if (typeof inp === 'string') { seg(out, inp, 'user', ['input']); }
            else if (isArray(inp)) {
                for (let i = 0; i < inp.length; i++) {
                    const e = item(inp[i], ['input', i], out, false);
                    if (e) { return { segments: [], unreadable: e }; }
                    // tools that an item adds or a search loaded (an MCP server's list holds only schemas)
                    if (field(inp[i], 'type') !== 'mcp_list_tools') { toolFiles(field(inp[i], 'tools'), out); }
                }
            } else if (inp !== undefined) { return { segments: [], unreadable: 'input is neither a string nor a list' }; }
            return { segments: out, unreadable: null, fixed: state.fixed };
        },
        reply: function (body) {
            const out = [];
            let e;
            state.fixed = false;
            // A stored conversation's items, as a list or one at a time: read like a reply's output.
            const obj = field(body, 'object'), data = obj === 'list' ? field(body, 'data') : undefined;
            if (isObject(body) && obj === 'list' && isArray(data)) {
                for (let i = 0; i < data.length; i++) { e = item(data[i], ['data', i], out, true); if (e) { return { segments: [], unreadable: e }; } }
                others(out, body, LIST, 'assistant');
                return { segments: out, unreadable: null, fixed: state.fixed };
            }
            const output = field(body, 'output');
            if (isObject(body) && output === undefined && typeof field(body, 'type') === 'string' && obj !== 'response') {
                e = item(body, [], out, true);
                return e ? { segments: [], unreadable: e } : { segments: out, unreadable: null, fixed: state.fixed };
            }
            if (!isObject(body) || !isArray(output)) { return { segments: [], unreadable: 'the reply has no output list' }; }
            for (let i = 0; i < output.length; i++) { e = item(output[i], ['output', i], out, true); if (e) { return { segments: [], unreadable: e }; } }
            others(out, body, BODY, 'assistant');
            return { segments: out, unreadable: null, fixed: state.fixed };
        },
        writeBack: writeCuts,
        refusal: function (kind, message, cx) {
            return { code: 200, json: { id: 'resp_prisma_airs', object: 'response', created_at: nowSeconds(), status: 'completed', model: cx.model || 'prisma-airs',
                                        output: [{ type: 'message', id: 'msg_prisma_airs', status: 'completed', role: 'assistant',
                                                   content: [{ type: 'output_text', text: message, annotations: [] }] }],
                                        usage: { input_tokens: 0, output_tokens: 0, total_tokens: 0 } } };
        }
    };
})();

/* ---- Anthropic Messages (also Claude on Vertex, and the body of Bedrock InvokeModel) ------------------------------- */
FMT.anthropic = (function () {
    // The names read here, and the ones with nothing to scan (see others()).
    const TEXT = nameSet('type* text citations cache_control*'), USE = nameSet('type* id* name input caller* cache_control*'), THINKING = nameSet('type* thinking signature*');
    const RESULT = nameSet('type* tool_use_id* content is_error* cache_control*'), DOCUMENT = nameSet('type* title context source citations* cache_control*'), REDACTED = nameSet('type* data*');
    const SEARCH = nameSet('type* source title content citations* cache_control*'), TURN = nameSet('role* content'), DATA = nameSet('type* media_type* data'), INNER = nameSet('type* content');
    const BODY = nameSet('id* type* role* model* content stop_reason* stop_sequence* usage* container* context_management* service_tier* ' +
        'amazon-bedrock-guardrailAction* amazon-bedrock-invocationMetrics*');
    // A copy with every encrypted value (encrypted_content, encrypted_index) replaced by a placeholder.
    function sealed(v) {
        if (isArray(v)) { const a = []; for (let i = 0; i < v.length; i++) { a.push(sealed(v[i])); } return a; }
        if (!isObject(v)) { return v; }
        const o = {};
        for (const k in v) {
            if (!own(v, k)) { continue; }
            put(o, k, /^encrypted_/.test(k) && typeof v[k] === 'string' && word(k, v[k]) ? '<encrypted, ' + v[k].length + ' characters>' : sealed(v[k]));
        }
        return o;
    }
    // A copy (from sealed()) whose base64 sources are read by the bytes rule: text goes out as its own tool segment and
    // the copy says where it went.
    function unpacked(v, out) {
        if (isArray(v)) { for (let i = 0; i < v.length; i++) { v[i] = unpacked(v[i], out); } return v; }
        if (!isObject(v)) { return v; }
        if (field(v, 'type') === 'base64' && typeof field(v, 'data') === 'string') {
            const r = slotText(v.data, field(v, 'media_type'));
            if (r.kind === 'text') { seg(out, r.text, 'tool'); }
            v.data = r.kind === 'text' ? '<text, read above>' : '<binary, ' + v.data.length + ' characters>';
            return v;
        }
        for (const k in v) { if (own(v, k)) { v[k] = unpacked(v[k], out); } }
        return v;
    }
    // A block's JSON with its base64 source replaced by where it went: read above as text, or left out.
    function slotless(b, r) {
        const c = JSON.parse(JSON.stringify(b));
        c.source.data = r.kind === 'text' ? '<text, read above>' : '<binary, ' + String(b.source.data || '').length + ' characters>';
        return c;
    }
    function blocks(list, role, at, out) {
        for (let j = 0; j < list.length; j++) {
            const b = list[j], here = at.concat([j]);
            if (typeof b === 'string') { seg(out, b, role, here); continue; }
            if (!isObject(b)) { return 'a content block is not an object'; }
            const t = field(b, 'type');
            if (t === 'text') {
                textSeg(out, field(b, 'text'), role, here.concat(['text']));
                textSeg(out, sealed(field(b, 'citations')), role);                         // cited text and URLs
                others(out, b, TEXT, role);
            }
            // A block is read under its turn's role, whatever its kind: a call or a thought in a user turn is the user's text.
            else if (t === 'tool_use' || t === 'server_tool_use') {
                seg(out, toolCall(field(b, 'name'), field(b, 'input')), role);
                others(out, b, USE, role);
            }
            else if (t === 'tool_result') {
                // Its content is read like any content; any other shape is refused, as it is for a message.
                const c = field(b, 'content');
                if (typeof c === 'string') { seg(out, c, 'tool', here.concat(['content'])); }
                else if (isArray(c)) { const e0 = blocks(c, 'tool', here.concat(['content']), out); if (e0) { return e0; } }
                else if (c !== undefined && c !== null) { return 'a tool result content is neither a string nor a list'; }
                others(out, b, RESULT, 'tool');
            }
            // Server and MCP tool results (web fetch, web search, code execution, MCP) are tool results, always read.
            // Encrypted parts only Anthropic can read are left out; a base64 source inside one is decoded like a document's.
            else if (typeof t === 'string' && /_tool_result$/.test(t)) { seg(out, jsonText(unpacked(sealed(b), out)), 'tool'); }
            // The MCP connector's list of a server's tools (names, descriptions, schemas) sits in an assistant turn that the
            // client sends back each time, and the model reads it again: tool text, always read, as a tools/list answer is.
            else if (t === 'mcp_tool_listing') { seg(out, jsonText(sealed(b)), 'tool'); }
            else if (t === 'thinking') { textSeg(out, field(b, 'thinking'), role); others(out, b, THINKING, role); }
            else if (t === 'redacted_thinking') { others(out, b, REDACTED, role); }                                // its data is encrypted: nothing to read
            else if (t === 'document') {
                textSeg(out, field(b, 'title'), role); textSeg(out, field(b, 'context'), role); others(out, b, DOCUMENT, role);
                const src = field(b, 'source') || {}, st = field(src, 'type');
                if (st === 'url' && given(field(src, 'url'))) { docRef('a document URL'); }        // the reference itself is read below
                if (st === 'file' && given(field(src, 'file_id'))) { docRef('a file id'); }
                if (st === 'text' && typeof field(src, 'data') === 'string') { seg(out, src.data, role, here.concat(['source', 'data'])); others(out, src, DATA, role); }
                else if (st === 'content' && isArray(field(src, 'content'))) {
                    const e = blocks(src.content, role, here.concat(['source', 'content']), out);
                    if (e) { return e; }
                    others(out, src, INNER, role);
                }
                else if (st === 'base64' && noOrText(field(src, 'data'))) { const r = slotText(field(src, 'data') || '', field(src, 'media_type')); if (r.kind === 'text') { seg(out, r.text, role); } seg(out, jsonText(slotless(b, r)), role); }
                else { seg(out, jsonText(b), role); }
            }
            else if (t === 'container_upload') {                         // a file for the code execution tool, by id
                if (given(field(b, 'file_id'))) { docRef('a file id'); }
                seg(out, jsonText(b), role);
            }
            else if (t === 'search_result') {
                textSeg(out, field(b, 'source'), role); textSeg(out, field(b, 'title'), role); others(out, b, SEARCH, role);
                const sc = field(b, 'content');
                if (isArray(sc)) { const e2 = blocks(sc, role, here.concat(['content']), out); if (e2) { return e2; } } else { textSeg(out, sc, role); }
            }
            else {
                const s2 = field(b, 'source');
                let r2 = null;
                if (isObject(s2) && field(s2, 'type') === 'base64' && noOrText(field(s2, 'data'))) { r2 = slotText(field(s2, 'data') || '', field(s2, 'media_type')); if (r2.kind === 'text') { seg(out, r2.text, role); } }
                seg(out, jsonText(unsealed(sealed(r2 ? slotless(b, r2) : b))), role);
            }
        }
        return null;
    }
    function message(text, cx) {
        return { id: 'msg_prisma_airs', type: 'message', role: 'assistant', model: cx.model || 'prisma-airs', content: [{ type: 'text', text: text }],
                 stop_reason: 'end_turn', stop_sequence: null, usage: { input_tokens: 0, output_tokens: 0 } };
    }
    return {
        request: function (body) {
            if (!isObject(body)) { return { segments: [], unreadable: 'the body is not a JSON object' }; }
            const out = [];
            let e;
            const sys = field(body, 'system');
            if (typeof sys === 'string') { seg(out, sys, 'system', ['system']); }
            else if (isArray(sys)) { e = blocks(sys, 'system', ['system'], out); if (e) { return { segments: [], unreadable: e }; } }
            else if (sys !== undefined && sys !== null) { return { segments: [], unreadable: 'system is neither a string nor a list' }; }
            const ms = field(body, 'messages');
            if (!isArray(ms)) { return { segments: [], unreadable: 'messages is not a list' }; }
            for (let i = 0; i < ms.length; i++) {
                const m = ms[i];
                if (!isObject(m)) { return { segments: [], unreadable: 'a message is not an object' }; }
                const role = field(m, 'role') === 'assistant' ? 'assistant' : 'user';  // a system message inside messages is read like a user turn
                const c = field(m, 'content');
                if (typeof c === 'string') { seg(out, c, role, ['messages', i, 'content']); }
                else if (isArray(c)) { e = blocks(c, role, ['messages', i, 'content'], out); if (e) { return { segments: [], unreadable: e }; } }
                else { return { segments: [], unreadable: 'a content is neither a string nor a list' }; }
                others(out, m, TURN, role);
            }
            return { segments: out, unreadable: null };
        },
        reply: function (body) {
            const c = field(body, 'content');
            if (!isObject(body) || !isArray(c)) { return { segments: [], unreadable: 'the reply has no content list' }; }
            const out = [], e = blocks(c, 'assistant', ['content'], out);
            if (e) { return { segments: [], unreadable: e }; }
            others(out, body, BODY, 'assistant');                          // Bedrock's guardrail trace (amazon-bedrock-trace) too
            return { segments: out, unreadable: null };
        },
        writeBack: writeCuts,
        refusal: function (kind, message_, cx) { return { code: 200, json: message(message_, cx) }; }
    };
})();

/* ---- Gemini and Vertex AI generateContent: camelCase and snake_case field names are both read ------------------- */
FMT.gemini = (function () {
    const state = { fixed: false, reply: false };                          // set by request() and reply()
    // A field by either of its names (null is unset). One that is named both ways can't be read: which copy the model reads is not known.
    function set(v) { return v !== undefined && v !== null; }
    function pick(o, a, b) {
        const v = field(o, a), w = field(o, b);
        if (!set(v)) { return set(w) ? w : v; }
        if (set(w)) { throw fault('it names ' + a + ' twice, as ' + b + ' too'); }
        return v;
    }
    function roleOf(r) { return r === 'model' ? 'assistant' : ((r === 'function' || r === 'tool') ? 'tool' : 'user'); }
    // A part's fields, by both JSON names. A part that names one field twice is refused: which copy the model reads is not known.
    const FIELDS = [['functionCall', 'function_call'], ['functionResponse', 'function_response'], ['inlineData', 'inline_data'], ['fileData', 'file_data'],
                    ['executableCode', 'executable_code'], ['codeExecutionResult', 'code_execution_result'], ['toolCall', 'tool_call'], ['toolResponse', 'tool_response']];
    // The names read here, and the ones with nothing to scan (see others()).
    const ANSWER = nameSet('id* name response parts willContinue* will_continue* scheduling*'), CODE = nameSet('id* language* code'), RUN = nameSet('id* outcome* output');
    const SERVER_CALL = nameSet('id* toolType tool_type args'), SERVER_ANSWER = nameSet('id* toolType* tool_type* response'), CONTENT = nameSet('role* parts');
    const CANDIDATE = nameSet('content index* finishReason* finish_reason* safetyRatings* safety_ratings* avgLogprobs* avg_logprobs* tokenCount* token_count* logprobsResult logprobs_result ' +
        'groundingMetadata grounding_metadata citationMetadata citation_metadata urlContextMetadata url_context_metadata');
    const BODY = nameSet('candidates promptFeedback* prompt_feedback* usageMetadata* usage_metadata* modelVersion* model_version* responseId* response_id* createTime* create_time*');
    const QUIET = { text: 1, thought: 1, thoughtSignature: 1, thought_signature: 1 };     // read below, or opaque
    for (let f = 0; f < FIELDS.length; f++) { QUIET[FIELDS[f][0]] = 1; QUIET[FIELDS[f][1]] = 1; }
    const PART_NAMES = keys(QUIET);                                         // the names part() looks for
    // One part, read under its turn's role; every field it carries is read.
    function part(p, role, at, out) {
        if (!isObject(p)) { return 'a part is not an object'; }
        checkNames(p, PART_NAMES);
        for (let w = 0; w < FIELDS.length; w++) { if (set(p[FIELDS[w][0]]) && set(p[FIELDS[w][1]])) { return 'a part names one field twice'; } }
        if (typeof field(p, 'text') === 'string') { seg(out, p.text, role, at.concat(['text'])); }
        const fc = pick(p, 'functionCall', 'function_call');
        if (fc !== undefined && !isObject(fc)) { textSeg(out, fc, role); }
        else if (fc !== undefined) {
            seg(out, toolCall(field(fc, 'name'), field(fc, 'args')), role);
            // Its other members are read too, as JSON (its id only when it is no word). Gemini 3 on Vertex AI can stream a call's
            // arguments in pieces (partialArgs, with streamFunctionCallArguments on); the readers don't put them back
            // together, so a reply that carries them can't be inspected. In a request they are scanned as written.
            checkNames(fc, ['id', 'partialArgs', 'partial_args']);
            const more = {};
            let m = 0;
            for (const k in fc) { if (own(fc, k) && k !== 'name' && k !== 'args' && !(k === 'id' && word(k, fc[k]))) { put(more, k, fc[k]); m++; } }
            if (m && state.reply && (own(fc, 'partialArgs') || own(fc, 'partial_args'))) { return 'a function call whose arguments arrive in pieces, as partialArgs'; }
            if (m) { seg(out, jsonText(more), role); }
        }
        const fr = pick(p, 'functionResponse', 'function_response');
        if (set(fr)) {
            const fn = field(fr, 'name'), fresp = field(fr, 'response');
            seg(out, (fn ? (typeof fn === 'string' ? fn : jsonText(fn)) + ': ' : '') + jsonText(fresp !== undefined ? fresp : fr), 'tool');
            if (fresp !== undefined) { others(out, fr, ANSWER, 'tool'); }
            // A multimodal function response's own parts (inline data, files): read as parts.
            const frp = field(fr, 'parts'), fk = set(p.functionResponse) ? 'functionResponse' : 'function_response';
            if (frp !== undefined && !isArray(frp)) { return 'a function response\'s parts is not a list'; }
            for (let q = 0; frp && q < frp.length; q++) { const e0 = part(frp[q], 'tool', at.concat([fk, 'parts', q]), out); if (e0) { return e0; } }
        }
        const ec = pick(p, 'executableCode', 'executable_code');
        if (isObject(ec)) { textSeg(out, field(ec, 'code'), role); others(out, ec, CODE, role); } else { textSeg(out, ec, role); }
        const cr = pick(p, 'codeExecutionResult', 'code_execution_result');
        if (isObject(cr)) { textSeg(out, field(cr, 'output'), 'tool'); others(out, cr, RUN, 'tool'); } else { textSeg(out, cr, 'tool'); }
        // A tool that Google runs itself (URL context, a search): its call reads as the turn, its answer is tool text.
        const sc = pick(p, 'toolCall', 'tool_call');
        if (isObject(sc)) { seg(out, toolCall(pick(sc, 'toolType', 'tool_type'), field(sc, 'args')), role); others(out, sc, SERVER_CALL, role); } else { textSeg(out, sc, role); }
        const sr = pick(p, 'toolResponse', 'tool_response');
        if (isObject(sr)) { textSeg(out, field(sr, 'response'), 'tool'); others(out, sr, SERVER_ANSWER, 'tool'); } else { textSeg(out, sr, 'tool'); }
        const inl = pick(p, 'inlineData', 'inline_data');
        if (isObject(inl) && noOrText(field(inl, 'data'))) {
            const mt = pick(inl, 'mimeType', 'mime_type'), data = field(inl, 'data');
            const r = slotText(data || '', mt);
            if (r.kind === 'text') { seg(out, r.text, role); }
            const ci = JSON.parse(JSON.stringify(inl)), ik = set(p.inlineData) ? 'inlineData' : 'inline_data', wrap = {};
            ci.data = r.kind === 'text' ? '<text, read above>' : '<binary, ' + String(data || '').length + ' characters>';
            wrap[ik] = ci;
            seg(out, jsonText(wrap), role);                                 // its media type and any name are scanned too
        } else { textSeg(out, inl, role); }
        const fd = pick(p, 'fileData', 'file_data');
        if (set(fd)) {
            const uri = pick(fd, 'fileUri', 'file_uri'), fmt = pick(fd, 'mimeType', 'mime_type');
            if (given(uri) && !(typeof fmt === 'string' && /^image\//i.test(fmt))) { docRef('a file URI'); }
            const fw = {}; fw[set(p.fileData) ? 'fileData' : 'file_data'] = fd; seg(out, jsonText(fw), role);
        }
        const rest = {};
        let n = 0;                                                          // anything else the part carries: its JSON
        for (const k in p) {
            if (!own(p, k)) { continue; }
            // own members of QUIET only, so a member named like an Object.prototype property (constructor) is not quiet;
            // a text that isn't a string, a thought flag that isn't a boolean or a signature that isn't one goes in the JSON too
            if (!own(QUIET, k) || (k === 'text' && typeof p.text !== 'string') || (k === 'thought' && typeof p.thought !== 'boolean') || (/^thought_?signature$/i.test(k) && !word(k, p[k]))) { put(rest, k, unsealed(p[k], k)); n++; }
        }
        if (n) { seg(out, jsonText(rest), role); }
        return null;
    }
    function tokens(lp) {
        return isObject(lp) && (nonEmpty(pick(lp, 'chosenCandidates', 'chosen_candidates')) || nonEmpty(pick(lp, 'topCandidates', 'top_candidates')));
    }
    function content(c, role, at, out) {
        if (typeof c === 'string') { seg(out, c, role, at); return null; }
        if (!isObject(c)) { return 'a content is not an object'; }
        others(out, c, CONTENT, role);
        const ps = field(c, 'parts');
        if (ps === undefined || ps === null) { return null; }
        if (!isArray(ps)) { return 'parts is not a list'; }
        for (let j = 0; j < ps.length; j++) { const e = part(ps[j], role, at.concat(['parts', j]), out); if (e) { return e; } }
        return null;
    }
    function candidates(list, at, out) {
        for (let i = 0; i < list.length; i++) {
            const cd = list[i];
            if (!isObject(cd)) { return 'a candidate is not an object'; }
            const cc = field(cd, 'content');
            if (cc !== undefined && cc !== null) { const e = content(cc, 'assistant', at.concat([i, 'content']), out); if (e) { return e; } }
            const metas = [['groundingMetadata', 'grounding_metadata'], ['citationMetadata', 'citation_metadata'], ['urlContextMetadata', 'url_context_metadata']];
            for (let m = 0; m < metas.length; m++) { const md = pick(cd, metas[m][0], metas[m][1]); textSeg(out, md, 'assistant'); }
            if (tokens(pick(cd, 'logprobsResult', 'logprobs_result'))) { state.fixed = true; }
            others(out, cd, CANDIDATE, 'assistant');                        // finishMessage, and whatever comes later
        }
        return null;
    }
    // A :streamGenerateContent reply without alt=sse is a JSON array of chunks. Chunks split words, so a candidate's text pieces are
    // joined as the client joins them, the answer's and the thoughts' apart; every other part, and what stands beside the parts,
    // is a segment of its own, so it neither sticks to a text nor splits one. Nothing from it has a path, so it is never masked.
    function merged(chunks) {
        const texts = new Map(), out = [], more = [];                       // by candidate index, in the order first seen
        function piece(idx, text, thought) { const k = idx + (thought ? ' thought' : ''); texts.set(k, (texts.get(k) || '') + text); }
        // A candidate without its text pieces, which piece() gets as they are: one can be white space alone.
        function rest(cd, idx) {
            const c = field(cd, 'content'), ps = field(c, 'parts'), cc = shallow(cd);
            if (typeof c === 'string') { piece(idx, c, false); delete cc.content; return cc; }
            if (!isArray(ps)) { return cd; }
            const body = shallow(c);
            put(body, 'parts', ps.map(function (p) {
                if (typeof field(p, 'text') !== 'string') { return p; }
                piece(idx, p.text, p.thought === true);
                const r = shallow(p); delete r.text; return r;
            }));
            put(cc, 'content', body);
            return cc;
        }
        for (let i = 0; i < chunks.length; i++) {
            const ch = chunks[i];
            if (!isObject(ch)) { return { segments: [], unreadable: 'a stream chunk is not an object' }; }
            others(more, ch, BODY, 'assistant');                            // an error chunk too; the chunks after it still reach the client
            const cs = field(ch, 'candidates') || [];
            if (!isArray(cs)) { return { segments: [], unreadable: 'candidates is not a list' }; }
            for (let j = 0; j < cs.length; j++) {
                // the index as JSON text, so 1 and "1" stay apart and a name like constructor is only a key
                const ix = field(cs[j], 'index');
                const e = candidates([isObject(cs[j]) ? rest(cs[j], JSON.stringify(ix !== undefined ? ix : j)) : cs[j]], [], more);
                if (e) { return { segments: [], unreadable: e }; }
            }
        }
        texts.forEach(function (t) { seg(out, t, 'assistant'); });
        more.forEach(function (m) { seg(out, m.text, m.role); });
        return { segments: out, unreadable: null };
    }
    return {
        request: function (body) {
            state.reply = false;
            if (!isObject(body)) { return { segments: [], unreadable: 'the body is not a JSON object' }; }
            const out = [];
            let e;
            if (set(field(body, 'systemInstruction')) && set(field(body, 'system_instruction'))) { return { segments: [], unreadable: 'the body names systemInstruction twice' }; }
            const si = pick(body, 'systemInstruction', 'system_instruction');
            const siKey = set(body.systemInstruction) ? 'systemInstruction' : 'system_instruction';
            if (si !== undefined && si !== null) { e = content(si, 'system', [siKey], out); if (e) { return { segments: [], unreadable: e }; } }
            let cs = field(body, 'contents');
            if (cs === undefined) { cs = []; }
            if (!isArray(cs)) { return { segments: [], unreadable: 'contents is not a list' }; }
            for (let i = 0; i < cs.length; i++) {
                if (!isObject(cs[i])) { return { segments: [], unreadable: 'a content is not an object' }; }
                e = content(cs[i], roleOf(field(cs[i], 'role')), ['contents', i], out);
                if (e) { return { segments: [], unreadable: e }; }
            }
            // Cached content, named: the model reads it before the contents, by reference.
            const cc = pick(body, 'cachedContent', 'cached_content');
            if (given(cc)) { docRef('cached content'); seg(out, jsonText(cc), 'user'); }
            return { segments: out, unreadable: null };
        },
        reply: function (body) {
            state.fixed = false; state.reply = true;
            if (isArray(body)) { const mg = merged(body); mg.fixed = state.fixed; return mg; }
            if (!isObject(body)) { return { segments: [], unreadable: 'the reply is not a JSON object' }; }
            const cands = field(body, 'candidates'), out = [];
            if (cands === undefined) {
                if (pick(body, 'promptFeedback', 'prompt_feedback') === undefined) { return { segments: [], unreadable: 'the reply has no candidates' }; }
            } else {
                if (!isArray(cands)) { return { segments: [], unreadable: 'candidates is not a list' }; }
                const e = candidates(cands, ['candidates'], out);
                if (e) { return { segments: [], unreadable: e }; }
            }
            others(out, body, BODY, 'assistant');
            return { segments: out, unreadable: null, fixed: state.fixed };
        },
        writeBack: writeCuts,
        refusal: function (kind, message) {
            return { code: 200, json: { candidates: [{ content: { role: 'model', parts: [{ text: message }] }, finishReason: 'STOP', index: 0 }],
                                        usageMetadata: { promptTokenCount: 0, candidatesTokenCount: 0, totalTokenCount: 0 }, modelVersion: 'prisma-airs' } };
        }
    };
})();

/* ---- MCP over JSON-RPC ------------------------------------------------------------------------
 * Request leg. Control (ping, logging/setLevel, initialized, notifications/*), catalogue (initialize, resources/list,
 * resources/templates/list, prompts/list, roots/list) and tools/list: their params are not scanned. tools/call is a
 * Prisma AIRS tool event. Every other method's params but _meta, and a client's reply (its result, error and params),
 * are scanned as text; so is a result or an error on any message. Members outside the JSON-RPC envelope are always
 * scanned: a message carrying them is scanned whole, as text.
 * Reply leg. Every message is scanned whole but its protocol members. A tools/call result is the tool event's output, a
 * tools/list answer a tool event whose output is the bare tools array; what such an answer carries besides is a second
 * scan, as text. Everything else is text, server requests and notifications included.
 * Batches and reply arrays: each member is its own scan, in order; a reply is matched to its request member by id, as a
 * JSON value, and the messages that answer no member are scanned together, as one text after the answers.
 * Bytes. Strings are scanned as written. Only an image or audio block's data and a resource's blob are binary slots; an
 * icon's data-URI src is always left out. MCP text is never rewritten.
 * Streams. An event-stream reply to a POST reaches the reader whole, as the array of its messages. A server request
 * in the middle of a call (sampling, elicitation) is not supported: DataPower hands the reply over only when it ends, so
 * the client can't answer in time; such a request is scanned with the rest of the reply, as text. A GET for the open
 * event stream gets 405 on the request leg (it would hang behind the response rule, L15); a DELETE passes. */
const ENVELOPE = { jsonrpc: 1, id: 1, method: 1, params: 1, result: 1, error: 1 };
// Own members only: a member named like an Object.prototype property (constructor, valueOf) is not the envelope's.
function extras(m) { for (const k in m) { if (own(m, k) && !own(ENVELOPE, k)) { return true; } } return false; }
FMT.mcp = (function () {
    const ENVELOPE_NAMES = keys(ENVELOPE);
    const QUIET = { 'ping': 1, 'logging/setLevel': 1, 'initialized': 1, 'initialize': 1, 'resources/list': 1, 'resources/templates/list': 1,
                    'prompts/list': 1, 'roots/list': 1, 'tools/list': 1 };
    function quiet(method) { return (typeof method === 'string' && own(QUIET, method)) || /^notifications\//.test(String(method)); }
    function otherParams(p) { for (const k in p) { if (own(p, k) && k !== 'name' && k !== 'arguments' && k !== '_meta') { return true; } } return false; }
    function asWritten(v) { return typeof v === 'string' ? asRead(v) : asJson(v); }
    // Client-sent (params, arguments, a client's replies): the LLM rule, so a data URI is decoded.
    function clientText(v) { return typeof v === 'string' ? asRead(bytesRule(v).text) : jsonText(v); }
    function empty(v) { return v === undefined || v === null || (isObject(v) && keys(v).length === 0); }
    // params without _meta, protocol metadata (a progress token, say) that is never scanned on the request leg.
    function noMeta(p) {
        if (!present(p, '_meta')) { return p; }
        const o = {}; for (const k in p) { if (own(p, k) && k !== '_meta') { put(o, k, p[k]); } } return o;
    }
    // A copy of server-sent JSON with its binary slots judged, by place.
    function slot(data, mt) { const r = slotText(data, mt); return r.kind === 'skip' ? '<binary, ' + String(data).length + ' characters>' : r.text; }
    function icons(list) {
        if (!isArray(list)) { return list; }
        const out = [];
        for (let i = 0; i < list.length; i++) {
            const ic = list[i];
            if (isObject(ic) && typeof ic.src === 'string' && DATA_HEAD.test(ic.src)) {
                const c = {}; for (const k in ic) { if (own(ic, k)) { put(c, k, ic[k]); } }
                const comma = ic.src.indexOf(',');
                c.src = (comma > 0 ? ic.src.slice(0, comma + 1) : 'data:,') + '<binary, ' + ic.src.length + ' characters>';
                out.push(c);
            } else { out.push(ic); }
        }
        return out;
    }
    // Every member is rendered; a slot's name is matched folded (foldName), so a case variant (Blob, Data) is judged as
    // the slot a client that ignores case reads it as. Refusing it instead would refuse names that are the caller's own:
    // an elicitation answer's form fields reach here as a content.
    function copy(v, place) {
        if (typeof v === 'string') { return DATA_HEAD.test(v) ? bytesRule(v, 'answer').text : v; }
        if (!isObject(v) && !isArray(v)) { return v; }
        if (isArray(v)) { const a = []; for (let i = 0; i < v.length; i++) { a.push(copy(v[i], place)); } return a; }
        const o = {}, ty = foldGet(v, 'type'), mt = foldGet(v, 'mimeType');
        for (const k in v) {
            if (!own(v, k)) { continue; }
            const x = v[k], f = foldName(k);
            if (f === 'icons' && (place === 'block' || place === 'resource' || place === 'definition')) { put(o, k, icons(x)); }
            else if (place === 'body' && f === 'content') { put(o, k, copy(x, 'block')); }
            else if (place === 'body' && f === 'contents') { put(o, k, copy(x, 'resource')); }
            else if (place === 'body' && f === 'messages') { put(o, k, copy(x, 'body')); }
            else if (place === 'body' && (f === 'tools' || f === 'prompts' || f === 'resources' || f === 'resourcetemplates')) { put(o, k, copy(x, 'definition')); }
            else if (place === 'body' && (f === 'serverinfo' || f === 'clientinfo')) { put(o, k, copy(x, 'definition')); }
            else if (place === 'block' && f === 'data' && (ty === 'image' || ty === 'audio') && typeof x === 'string') { put(o, k, slot(x, mt)); }
            else if (place === 'block' && f === 'resource') { put(o, k, copy(x, 'resource')); }
            else if (place === 'block' && f === 'content') { put(o, k, copy(x, 'block')); }                      // a sampling message's content
            else if (place === 'resource' && f === 'blob' && typeof x === 'string') { put(o, k, slot(x, mt)); }
            else if (typeof x === 'string' && (DATA_HEAD.test(x) || own(DATA_KEYS, f))) { put(o, k, bytesRule(x, 'answer').text); }      // text in base64 is decoded
            else if (isObject(x) || isArray(x)) { put(o, k, copy(x, 'opaque')); }
            else { put(o, k, x); }                                                                                // as written
        }
        return o;
    }
    function serverText(v) { return asJson(copy(v, 'body')); }
    // A client's result as text: a string as written (a data URI read for its text), anything else as JSON, places judged.
    function clientValue(v) { return typeof v === 'string' ? clientText(v) : serverText(v); }
    function toolEvent(cx, name, input, output, method) {
        const te = { metadata: { ecosystem: 'mcp', method: method || 'tools/call', server_name: cx.serverName || 'mcp-server' }, input: input };
        if (name) { te.metadata.tool_invoked = String(name); }
        if (output !== undefined) { te.output = output; }
        return te;
    }
    // The text of a tools/call result: text blocks as written, then the rest of the result, slots judged.
    function resultText(r) {
        if (!isObject(r)) { return asWritten(r); }
        const c = copy(r, 'body'), bits = [];
        checkNames(c, ['content', 'isError']);
        const bl = isArray(c.content) ? c.content : [];
        for (let i = 0; i < bl.length; i++) {
            if (isObject(bl[i]) && field(bl[i], 'type') === 'text' && typeof field(bl[i], 'text') === 'string') {
                bits.push(asWritten(bl[i].text));
                const more = {};
                let any = false;                                            // its other members (_meta, annotations, ...): scanned too
                for (const m in bl[i]) { if (own(bl[i], m) && m !== 'type' && m !== 'text') { put(more, m, bl[i][m]); any = true; } }
                if (any) { bits.push(asJson(more)); }
            } else { bits.push(asJson(bl[i])); }
        }
        const rest = {};                                                    // a content that isn't a list stays in the rest
        for (const k in c) { if (own(c, k) && !(k === 'content' && isArray(c.content)) && !(k === 'isError' && typeof c[k] === 'boolean')) { put(rest, k, c[k]); } }
        if (keys(rest).length) { bits.push(asJson(rest)); }
        return bits.join('\n');
    }
    function requestOne(body, cx) {
        if (!isObject(body)) { return { segments: [], unreadable: 'the body is not a JSON-RPC message' }; }
        checkNames(body, ENVELOPE_NAMES);
        if (body.method === 'tools/call' && isObject(body.params)) { checkNames(body.params, ['name', 'arguments', '_meta']); }
        const out = [];
        // read whole as text; over the size limit it keeps its newest part, as LLM text does (an LLM body dressed as JSON-RPC)
        if (extras(body)) { seg(out, clientText(body), 'user'); return { segments: out, unreadable: null, newest: true }; }
        // tools/call params beyond name, arguments and _meta, or a result or an error beside the call: the whole message is
        // the tool event's input, still a tool event under toolProfile
        if (body.method === 'tools/call' && isObject(body.params) && (otherParams(body.params) || body.result !== undefined || body.error !== undefined)) {
            const whole = clientText(body);
            seg(out, whole, 'tool');
            return { segments: out, unreadable: null, toolEvent: toolEvent(cx, body.params.name, whole) };
        }
        if (body.method === 'tools/call' && isObject(body.params)) {
            const input = body.params.arguments === undefined ? '{}' : clientText(body.params.arguments);
            seg(out, input, 'tool');
            return { segments: out, unreadable: null, toolEvent: toolEvent(cx, body.params.name, input) };
        }
        // A method's params (but a quiet method's) and a client's reply's params, without _meta; then any result or error,
        // whatever the message.
        const params = noMeta(body.params);
        if ((body.method === undefined || !quiet(body.method)) && !empty(params)) { seg(out, clientText(params), 'user'); }
        if (!empty(body.result)) { seg(out, clientValue(body.result), 'user'); }
        if (body.error !== undefined && body.error !== null) { seg(out, clientText(body.error), 'user'); }
        return { segments: out, unreadable: null };
    }
    function replyOne(body, cx, reqBody) {
        if (body === null || (isObject(body) && !keys(body).length)) { return { segments: [], unreadable: null }; }      // null or {}, as some servers answer a notification
        if (!isObject(body)) { return { segments: [], unreadable: 'the reply is not a JSON-RPC message' }; }
        checkNames(body, ENVELOPE_NAMES);
        if (isObject(reqBody)) {
            checkNames(reqBody, ENVELOPE_NAMES);
            if (reqBody.method === 'tools/call' && isObject(reqBody.params)) { checkNames(reqBody.params, ['name', 'arguments']); }
        }
        const out = [], method = isObject(reqBody) ? reqBody.method : '';
        // Members outside the envelope: all of it, as text.
        if (extras(body)) {
            const all = serverText(body);
            seg(out, all, 'tool');
            if (method === 'tools/call' && isObject(reqBody.params) && !extras(reqBody)) {                      // still a tool event
                const inp = reqBody.params.arguments === undefined ? '{}' : clientText(reqBody.params.arguments);
                return { segments: out, unreadable: null, toolEvent: toolEvent(cx, reqBody.params.name, inp, all) };
            }
            return { segments: out, unreadable: null };
        }
        if (body.method === undefined && body.result === undefined && body.error === undefined) { return { segments: [], unreadable: 'the reply is not a JSON-RPC message' }; }
        // A server request's or a notification's params; params beside an answer. Then, for an answer, its error.
        if (!empty(body.params)) { seg(out, serverText(body.params), 'tool'); }
        if (body.result === undefined && body.error === undefined) { return { segments: out, unreadable: null }; }
        if (body.error !== undefined && body.error !== null) { seg(out, asWritten(body.error), 'tool'); }   // a null adds no text
        if (empty(body.result)) { return { segments: out, unreadable: null }; }                         // a ping's {} has nothing
        if (method === 'tools/call' && isObject(reqBody.params)) {
            const outText = resultText(body.result);
            const input = reqBody.params.arguments === undefined ? '{}' : clientText(reqBody.params.arguments);
            const callSegs = [];
            seg(callSegs, outText, 'tool');
            const call = toolEvent(cx, reqBody.params.name, input, outText);
            if (!out.length) { return { segments: callSegs, unreadable: null, toolEvent: call }; }
            // what the answer carries besides its result (an error, params): a second scan, as text
            return { scans: [{ segments: callSegs, toolEvent: call }, { segments: out }], segments: [], unreadable: null };
        }
        // tools/list: a tool event whose output is the bare tools array (Prisma AIRS refuses the {tools: [...]} object); the
        // result's other members are a second scan, as text (a cursor, and a _meta that holds only words, say nothing).
        if (method === 'tools/list' && isObject(body.result) && isArray(field(body.result, 'tools'))) {
            checkNames(body.result, ['nextCursor', '_meta']);
            const tin = empty(reqBody.params) ? '{}' : clientText(reqBody.params);
            const tout = asJson(copy(body.result.tools, 'definition'));
            const teSegs = [];
            seg(teSegs, tout, 'tool');
            const te = toolEvent(cx, null, tin, tout, 'tools/list');
            const more = {};
            let hasMore = false;
            for (const key in body.result) {
                if (own(body.result, key) && key !== 'tools' && !((key === 'nextCursor' || key === '_meta') && word(key, body.result[key]))) { put(more, key, body.result[key]); hasMore = true; }
            }
            if (hasMore) { seg(out, serverText(more), 'tool'); }
            seg(out, unescaped(tout), 'tool');                              // JSON shown inside a description: what reading its escapes adds
            if (!out.length) { return { segments: teSegs, unreadable: null, toolEvent: te }; }
            return { scans: [{ segments: teSegs, toolEvent: te }, { segments: out }], segments: [], unreadable: null };
        }
        seg(out, serverText(body.result), 'tool');                         // initialize, resources/read, prompts/get, ...
        return { segments: out, unreadable: null };
    }
    function replyMany(body, cx, reqBody) {
        const msgs = isArray(body) ? body : [body];
        const members = isArray(reqBody) ? reqBody : (isObject(reqBody) ? [reqBody] : []), asked = Object.create(null);
        for (let i = 0; i < members.length; i++) {
            const m = members[i];
            if (isObject(m) && typeof field(m, 'method') === 'string' && field(m, 'id') !== undefined && m.id !== null) { asked[idText(m.id)] = m; }
        }
        const scans = [], rest = [];
        for (let j = 0; j < msgs.length; j++) {
            const x = msgs[j];
            // an answer: a result or an error, with an id a request member sent; a method beside them changes nothing
            const answer = isObject(x) && (field(x, 'result') !== undefined || field(x, 'error') !== undefined) && field(x, 'id') !== undefined;
            const mem = answer && asked[idText(x.id)] !== undefined ? asked[idText(x.id)] : null;
            const r = replyOne(x, cx, mem || {});
            // an element that is not a JSON-RPC message: its text joins the joint scan
            if (r.unreadable) { seg(rest, typeof x === 'string' ? x : serverText(x), 'tool'); continue; }
            if (mem) { const got = scansOf(r); for (let s = 0; s < got.length; s++) { scans.push(got[s]); } }
            else { for (let q = 0; q < (r.segments || []).length; q++) { rest.push(r.segments[q]); } }
        }
        if (rest.length) { scans.push({ segments: rest }); }
        return { scans: scans, segments: [], unreadable: null };
    }
    return {
        request: function (body, cx) {
            if (!isArray(body)) { return requestOne(body, cx); }
            const scans = [];                                               // a batch: each member its own scan, in order
            for (let i = 0; i < body.length; i++) {
                const r = requestOne(body[i], cx);
                if (r.unreadable) { return { segments: [], unreadable: r.unreadable + ' (a batch member)' }; }
                const got = scansOf(r);
                for (let s = 0; s < got.length; s++) { scans.push(got[s]); }
            }
            return { scans: scans, segments: [], unreadable: null };
        },
        reply: function (body, cx, reqBody) {
            if (isArray(body) || isArray(reqBody)) { return replyMany(body, cx, reqBody); }
            return replyOne(body, cx, reqBody);
        },
        writeBack: function () { return null; },
        refusal: null
    };
})();
// One read result's scans: its own list, or itself when it has a tool event or text.
function scansOf(r) {
    if (r.scans) { return r.scans; }
    return (r.toolEvent || (r.segments && r.segments.length)) ? [r] : [];
}

/* ---- Amazon Bedrock Converse and ConverseStream ----------------------------------------------------------------------
 * Request: system[] (text, guardContent), promptVariables, additionalModelRequestFields, messages[].content[] blocks.
 * Reply: output.message.content[], then every other member (a guardrail's trace). A block is a union; every member it
 * carries is read: text, toolUse (as a tool call), toolResult (text, json keys and values, document, searchResult, image,
 * video), guardContent (text, image), reasoningContent.reasoningText, citationsContent, searchResult and documents (name,
 * context, a text source, content blocks, bytes). Bytes follow the bytes rule: bytes that are text are read as text, other
 * bytes (an image, a PDF) are left out while the block's format and name are read, and the leg goes on. An image in
 * Amazon S3 (s3Location) can't be inspected: the leg is refused unless onScanError lets it pass. A document, a video or
 * audio in S3 on a request is a file given by reference (docRef), read as its JSON; on a reply it is refused as an image
 * in S3 is. Members the reader doesn't know are scanned as their JSON.
 * Masking writes back only into text: text blocks, tool result text, document text and prompt variables; tool input,
 * json results, decoded bytes, reasoning and guarded text are never rewritten, so a mask that touches them blocks. */
FMT['bedrock-converse'] = (function () {
    const TEXT_FORMATS = { txt: 'text/plain', csv: 'text/csv', html: 'text/html', md: 'text/markdown' };
    const MEDIA = { image: 'an image', video: 'a video', audio: 'audio' };
    function onlyType(v) { return isObject(v) && keys(v).every(function (x) { return x === 'type' && word(x, v[x]); }); }
    // The names read here, and the ones with nothing to scan (see others()).
    const USE = nameSet('toolUseId* name input type*'), RESULT = nameSet('toolUseId* content status* type*'), DOCUMENT = nameSet('format* name source context citations*');
    const REASONING = nameSet('reasoningText redactedContent*'), THOUGHT = nameSet('text signature*'), CITED = nameSet('content citations'), SEARCH = nameSet('source title content citations*');
    const PIECE = nameSet('text'), INNER = nameSet('content'), BYTES = nameSet('bytes'), GUARDED = nameSet('text qualifiers*');
    const TURN = nameSet('role* content'), OUTPUT = nameSet('message'), BODY = nameSet('output stopReason* usage* metrics* performanceConfig* serviceTier*');
    // The members block() and a tool result's content blocks look for.
    const BLOCK_NAMES = ['image', 'video', 'audio', 'text', 'toolUse', 'toolResult', 'document', 'guardContent', 'reasoningContent', 'citationsContent', 'searchResult', 'cachePoint'];
    const RESULT_NAMES = ['image', 'video', 'audio', 'text', 'json', 'document', 'searchResult'];
    function wrap(kind, v) { const w = {}; put(w, kind, v); return w; }
    // A copy of a block's value whose source bytes say where they went: read above as text, or left out.
    function placed(v, r) {
        const c = parse(JSON.stringify(v));
        put(c.source, 'bytes', r.kind === 'text' ? '<text, read above>' : '<binary, ' + String(v.source.bytes).length + ' characters>');
        return c;
    }
    function inS3(src) { return present(src, 's3Location'); }
    // An image, a video or audio: bytes that are text are read; the rest of the block is read as its JSON, bytes left out.
    function media(kind, v, role, out) {
        if (!isObject(v)) { seg(out, jsonText(wrap(kind, v)), role); return null; }
        const src = field(v, 'source'), fmt = field(v, 'format');
        if (inS3(src)) {
            if (kind === 'image' || refsSeen === null) { return 'it carries ' + MEDIA[kind] + ' stored in Amazon S3'; }   // an image, or a reply
            docRef('an Amazon S3 location');                                // a video or audio on a request: a reference, read as its JSON
            seg(out, jsonText(wrap(kind, v)), role);
            return null;
        }
        let shown = v;
        if (isObject(src) && typeof field(src, 'bytes') === 'string') {
            const r = slotText(src.bytes, kind + '/' + str(fmt).toLowerCase());
            if (r.kind === 'text') { seg(out, r.text, role); }
            shown = placed(v, r);
        }
        seg(out, jsonText(wrap(kind, shown)), role);
        return null;
    }
    function documentOf(d, role, at, out) {
        if (!isObject(d)) { return 'a document is not an object'; }
        textSeg(out, field(d, 'name'), role); textSeg(out, field(d, 'context'), role); others(out, d, DOCUMENT, role);
        const src = field(d, 'source');
        if (!isObject(src)) { return 'it carries a document with no source'; }
        if (inS3(src)) {
            if (refsSeen === null) { return 'it carries a document stored in Amazon S3'; }   // a reply: refused, as before
            docRef('an Amazon S3 location');                                // a request: a reference, read as its JSON
            seg(out, jsonText(wrap('document', d)), role);
            return null;
        }
        const stext = field(src, 'text'), scontent = field(src, 'content');
        if (typeof stext === 'string') { seg(out, stext, role, at.concat(['source', 'text'])); others(out, src, PIECE, role); return null; }
        if (isArray(scontent)) {
            others(out, src, INNER, role);
            for (let i = 0; i < scontent.length; i++) {
                const x = scontent[i], xt = field(x, 'text');
                if (!isObject(x) || typeof xt !== 'string') { return 'it carries a document that is not text'; }
                seg(out, xt, role, at.concat(['source', 'content', i, 'text']));
                others(out, x, PIECE, role);
            }
            return null;
        }
        if (typeof field(src, 'bytes') === 'string') {
            // txt, csv, html and md are decoded as text; any other format by the bytes rule
            const f = str(field(d, 'format')).toLowerCase();
            const r = slotText(src.bytes, own(TEXT_FORMATS, f) ? TEXT_FORMATS[f] : 'application/octet-stream');
            if (r.kind === 'text') { seg(out, r.text, role); others(out, src, BYTES, role); return null; }
            seg(out, jsonText(wrap('document', placed(d, r))), role);       // bytes left out; format and name read
            return null;
        }
        return 'it carries a document with no source it can read';
    }
    // guardContent: its text is read but never rewritten; its image follows the bytes rule.
    function guard(g, role, out) {
        if (!isObject(g)) { seg(out, jsonText(g), role); return null; }
        checkNames(g, ['image', 'text']);
        const rest = {};
        let n = 0;
        for (const k in g) {
            if (!own(g, k)) { continue; }
            const v = g[k];
            if (k === 'image') { const e = media('image', v, role, out); if (e) { return e; } continue; }
            if (k === 'text' && isObject(v) && typeof field(v, 'text') === 'string') { seg(out, v.text, role); others(out, v, GUARDED, role); continue; }
            put(rest, k, v); n++;
        }
        if (n) { seg(out, jsonText(rest), role); }
        return null;
    }
    function searchResult(sr, role, at, out) {
        textSeg(out, field(sr, 'source'), role); textSeg(out, field(sr, 'title'), role); others(out, sr, SEARCH, role);
        const sc = field(sr, 'content');
        if (isArray(sc)) {
            for (let i = 0; i < sc.length; i++) {
                const c = sc[i];
                if (isObject(c) && typeof field(c, 'text') === 'string') { seg(out, c.text, role, at.concat(['content', i, 'text'])); others(out, c, PIECE, role); }
                else if (c !== null && c !== undefined) { seg(out, jsonText(c), role); }
            }
        } else { textSeg(out, sc, role); }
    }
    function toolResult(tr, at, out) {
        const c = field(tr, 'content');
        others(out, tr, RESULT, 'tool');
        if (c === undefined || c === null) { return null; }
        if (!isArray(c)) { return 'a tool result content is not a list'; }
        for (let k = 0; k < c.length; k++) {
            const x = c[k], here = at.concat(['content', k]);
            if (!isObject(x)) { return 'a tool result content block is not an object'; }
            checkNames(x, RESULT_NAMES);
            const rest = {};
            let n = 0;
            for (const m in x) {
                if (!own(x, m)) { continue; }
                const v = x[m];
                if (own(MEDIA, m)) { const e0 = media(m, v, 'tool', out); if (e0) { return e0; } continue; }
                if (m === 'text' && typeof v === 'string') { seg(out, v, 'tool', here.concat(['text'])); continue; }
                if (m === 'json') { if (v !== null && v !== undefined) { seg(out, jsonText(v), 'tool'); } continue; }   // keys and values
                if (m === 'document') { const e = documentOf(v, 'tool', here.concat(['document']), out); if (e) { return e; } continue; }
                if (m === 'searchResult' && isObject(v)) { searchResult(v, 'tool', here.concat(['searchResult']), out); continue; }
                put(rest, m, v); n++;
            }
            if (n) { seg(out, jsonText(rest), 'tool'); }
        }
        return null;
    }
    function block(b, role, at, out) {
        if (!isObject(b)) { return 'a content block is not an object'; }
        checkNames(b, BLOCK_NAMES);
        const rest = {};
        let n = 0;
        for (const k in b) {
            if (!own(b, k)) { continue; }
            const v = b[k];
            if (own(MEDIA, k)) { const e0 = media(k, v, role, out); if (e0) { return e0; } continue; }
            if (k === 'text' && typeof v === 'string') { seg(out, v, role, at.concat(['text'])); continue; }
            if (k === 'toolUse' && isObject(v)) { seg(out, toolCall(field(v, 'name'), field(v, 'input')), role); others(out, v, USE, role); continue; }
            if (k === 'toolResult' && isObject(v)) { const e = toolResult(v, at.concat(['toolResult']), out); if (e) { return e; } continue; }
            if (k === 'document') { const e = documentOf(v, role, at.concat(['document']), out); if (e) { return e; } continue; }
            if (k === 'guardContent') { const e = guard(v, role, out); if (e) { return e; } continue; }
            if (k === 'reasoningContent' && isObject(v)) {
                // reasoning is never rewritten; redactedContent is encrypted: only the provider reads it
                const rt = field(v, 'reasoningText');
                if (isObject(rt)) { textSeg(out, field(rt, 'text'), role); others(out, rt, THOUGHT, role); } else { textSeg(out, rt, role); }
                others(out, v, REASONING, role);
                continue;
            }
            if (k === 'citationsContent' && isObject(v)) {
                const cc = field(v, 'content'), cs = field(v, 'citations');
                if (isArray(cc)) {
                    for (let i = 0; i < cc.length; i++) {
                        const g = cc[i];
                        if (isObject(g) && typeof field(g, 'text') === 'string') { seg(out, g.text, role, at.concat(['citationsContent', 'content', i, 'text'])); others(out, g, PIECE, role); }
                        else if (g !== null && g !== undefined) { seg(out, jsonText(g), role); }
                    }
                } else { textSeg(out, cc, role); }
                textSeg(out, cs, role);                                     // cited text and sources
                others(out, v, CITED, role);
                continue;
            }
            if (k === 'searchResult' && isObject(v)) { searchResult(v, role, at.concat(['searchResult']), out); continue; }
            if (k === 'cachePoint' && onlyType(v)) { continue; }                                                 // nothing to read
            put(rest, k, v); n++;
        }
        if (n) { seg(out, jsonText(rest), role); }
        return null;
    }
    function systemBlock(b, at, out) {
        if (!isObject(b)) { return 'a system block is not an object'; }
        checkNames(b, ['text', 'guardContent', 'cachePoint']);
        const rest = {};
        let n = 0;
        for (const k in b) {
            if (!own(b, k)) { continue; }
            const v = b[k];
            if (k === 'text' && typeof v === 'string') { seg(out, v, 'system', at.concat(['text'])); continue; }
            if (k === 'guardContent') { const e = guard(v, 'system', out); if (e) { return e; } continue; }
            if (k === 'cachePoint' && onlyType(v)) { continue; }
            put(rest, k, v); n++;
        }
        if (n) { seg(out, jsonText(rest), 'system'); }
        return null;
    }
    return {
        request: function (body) {
            if (!isObject(body)) { return { segments: [], unreadable: 'the body is not a JSON object' }; }
            const out = [];
            let e;
            const sys = field(body, 'system');
            if (sys !== undefined && sys !== null) {
                if (!isArray(sys)) { return { segments: [], unreadable: 'system is not a list' }; }
                for (let i = 0; i < sys.length; i++) { e = systemBlock(sys[i], ['system', i], out); if (e) { return { segments: [], unreadable: e }; } }
            }
            // Prompt management: the variables are the caller's text, filled into the stored prompt. Their names are the
            // caller's own; each value is a union whose text member is read.
            const pv = field(body, 'promptVariables');
            if (pv !== undefined && pv !== null) {
                if (!isObject(pv)) { return { segments: [], unreadable: 'promptVariables is not an object' }; }
                for (const k in pv) {
                    if (!own(pv, k)) { continue; }
                    const v = pv[k];
                    if (isObject(v) && typeof field(v, 'text') === 'string') { seg(out, v.text, 'user', ['promptVariables', k, 'text']); others(out, v, PIECE, 'user'); }
                    else if (v !== null && v !== undefined) { seg(out, jsonText(v), 'user'); }
                }
            }
            // Bedrock hands these fields to the model as they are: every string in them (keys and values) is the caller's text.
            const amrf = field(body, 'additionalModelRequestFields');
            if (hasText(amrf) || !onlyCounts(amrf)) { seg(out, jsonText(amrf), 'user'); }
            const ms = field(body, 'messages');
            if (ms !== undefined && ms !== null && !isArray(ms)) { return { segments: [], unreadable: 'messages is not a list' }; }
            for (let i = 0; ms && i < ms.length; i++) {
                const m = ms[i];
                if (!isObject(m)) { return { segments: [], unreadable: 'a message is not an object' }; }
                const role = field(m, 'role') === 'assistant' ? 'assistant' : 'user', mc = field(m, 'content');
                if (!isArray(mc)) { return { segments: [], unreadable: 'a content is not a list' }; }
                for (let j = 0; j < mc.length; j++) { e = block(mc[j], role, ['messages', i, 'content', j], out); if (e) { return { segments: [], unreadable: e }; } }
                others(out, m, TURN, role);
            }
            return { segments: out, unreadable: null };
        },
        reply: function (body) {
            const msg = field(field(body, 'output'), 'message');
            if (!isObject(msg)) { return { segments: [], unreadable: 'the reply has no output message' }; }
            const mc = field(msg, 'content');
            if (!isArray(mc)) { return { segments: [], unreadable: 'the reply message has no content list' }; }
            const out = [];
            for (let i = 0; i < mc.length; i++) {
                const e = block(mc[i], 'assistant', ['output', 'message', 'content', i], out);
                if (e) { return { segments: [], unreadable: e }; }
            }
            others(out, msg, TURN, 'assistant');
            others(out, body.output, OUTPUT, 'assistant');
            // A guardrail's trace holds the model's text as it was before the guardrail masked it, and
            // additionalModelResponseFields whatever the model returned there: scanned, like any other member.
            others(out, body, BODY, 'assistant');
            return { segments: out, unreadable: null };
        },
        writeBack: writeCuts,
        refusal: function (kind, message) {
            return { code: 200, json: { output: { message: { role: 'assistant', content: [{ text: message }] } }, stopReason: 'end_turn',
                                        usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 }, metrics: { latencyMs: 0 } } };
        }
    };
})();

/* ---- Amazon Bedrock InvokeModel and InvokeModelWithResponseStream (new): an Anthropic Messages body ------------------
 * The body has anthropic_version and no model (the path names the model); any other body is content that can't be read.
 * Its reply is an Anthropic message. */
FMT['bedrock-invoke'] = {
    request: function (body, cx) {
        if (!isObject(body)) { return { segments: [], unreadable: 'the body is not a JSON object' }; }
        if (typeof field(body, 'anthropic_version') !== 'string') { return { segments: [], unreadable: 'the body is not an Anthropic Messages request' }; }
        if (present(body, 'model')) { return { segments: [], unreadable: 'an InvokeModel body names no model: the path does' }; }
        return FMT.anthropic.request(body, cx);
    },
    reply: function (body, cx) { return FMT.anthropic.reply(body, cx); },
    writeBack: writeCuts,
    refusal: function (kind, message, cx) { return FMT.anthropic.refusal(kind, message, cx); }
};

/* ================================================================================================================
 * Settings: every value read strictly. Unset or blank takes the default; a value that can't be read, or a name that is no
 * setting (a typo would otherwise leave its default in force unnoticed), refuses every request ('config'), with a message
 * that names the setting and never its value. A name that starts with _ is a comment.
 * ================================================================================================================ */
const SETTING_NAMES = ['type', 'apiFormat', 'enforcementMode', 'failOpen', 'failClosedOnUnknown', 'onScanError', 'scanMessageRoles', 'maxScanChars',
                       'truncationFailClosed', 'applyDlpMasking', 'mcpBatchLimit', 'blockStatus', 'appName', 'agentId', 'agentVersion',
                       'airsDescriptions', 'prismaAirsEndpoint', 'currentProfile', 'toolProfile', 'allowDocumentReferences'];
function configMessage(name) { return 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: ' + name + '.'; }

function settings(domain, params, leg) {
    const problems = [], comment = /^_/;
    const onReply = leg === 'response';
    if (domain !== null && domain !== undefined && !isObject(domain)) { problems.push('the settings file'); domain = {}; }
    domain = domain || {};
    params = isObject(params) ? params : {};
    [domain, params].forEach(function (from) {
        for (const k of keys(from)) { if (SETTING_NAMES.indexOf(k) < 0 && !comment.test(k)) { problems.push((plainName(k) ? k : 'a name') + ' (no setting has this name)'); } }
    });
    // A value as text: JSON numbers and booleans as written, a JSON object as its JSON (airsDescriptions); blank is unset.
    function norm(v) {
        if (v === undefined || v === null) { return null; }
        const s = typeof v === 'object' ? JSON.stringify(v) : String(v).trim();
        return s === '' ? null : s;
    }
    // The action's parameter wins over the domain file; a blank parameter leaves the file's value.
    function raw(name) {
        const p = own(params, name) ? norm(params[name]) : null;
        if (p !== null) { return p; }
        return own(domain, name) ? norm(domain[name]) : null;
    }
    function bool(name, dflt) {
        const v = raw(name);
        if (v === null) { return dflt; }
        const l = v.toLowerCase();
        if (l === 'true') { return true; }
        if (l === 'false') { return false; }
        problems.push(name); return dflt;
    }
    function int(name, dflt, lo, hi) {
        const v = raw(name);
        if (v === null) { return dflt; }
        if (!/^[0-9]{1,9}$/.test(v)) { problems.push(name); return dflt; }
        const n = parseInt(v, 10);
        if (n < lo || n > hi) { problems.push(name); return dflt; }
        return n;
    }
    function oneOf(name, dflt, allowed) {
        const v = raw(name);
        if (v === null) { return dflt; }
        const l = v.toLowerCase();
        if (allowed.indexOf(l) >= 0) { return l; }
        problems.push(name); return dflt;
    }
    const cfg = { leg: onReply ? 'response' : 'request' };
    // Monitor mode: every decision is made and logged, and none changes what the client gets. A value that can't be read
    // refuses, so the mode is never guessed.
    cfg.mode = oneOf('enforcementMode', 'enforce', ['enforce', 'monitor']);
    // The leg. Unset is this script's own leg; a value that names the other leg is refused, so a misplaced setting never
    // scans one message and passes the other; both (the prompt and the reply judged together) is for the reply leg.
    const type = raw('type');
    let phase = onReply ? 'response' : 'prompt';
    if (type !== null) {
        let named = null;
        if (type === 'user-prompt') { named = 'prompt'; } else if (type === 'response-prompt') { named = 'response'; } else if (type === 'both') { named = 'both'; }
        if (named === null) { problems.push('type'); }
        else if ((named === 'prompt') === onReply) { problems.push('type (this step runs on the ' + (onReply ? 'reply' : 'request') + ' leg)'); }
        else { phase = named; }
    }
    cfg.phase = phase;
    // Failures and gaps. failClosedOnUnknown=false lets only endpoints the readers don't know pass; onScanError wins.
    cfg.failOpen = bool('failOpen', false);
    const fcu = raw('failClosedOnUnknown') === null ? null : bool('failClosedOnUnknown', true);
    const ose = oneOf('onScanError', null, ['block', 'allow']);
    cfg.onScanError = ose !== null ? ose : (fcu === false ? 'allow-unknown' : 'block');
    // What gets read: user turns and tool results always; system and assistant text only when added.
    const roles = raw('scanMessageRoles'), roleList = ['user'];
    if (roles !== null) {
        const ps = roles.toLowerCase().split(',');
        for (let p = 0; p < ps.length; p++) {
            const r = ps[p].trim();
            if (r === 'user' || r === 'tool') { continue; }
            if (r === 'system' || r === 'developer') { if (roleList.indexOf('system') < 0) { roleList.push('system'); } continue; }
            if (r === 'assistant') { if (roleList.indexOf('assistant') < 0) { roleList.push('assistant'); } continue; }
            problems.push('scanMessageRoles'); break;
        }
    }
    cfg.scanRoles = roleList;
    // A document or file given by reference (an S3 location, a file id, a URL): the model reads what no scan sees. Refused
    // unless this is true; then only the reference is scanned.
    cfg.allowDocRefs = bool('allowDocumentReferences', false);
    cfg.maxScanChars = int('maxScanChars', 100000, 1, 2097152);
    cfg.truncFailClosed = bool('truncationFailClosed', true);
    cfg.applyMask = bool('applyDlpMasking', false);
    cfg.mcpBatchLimit = int('mcpBatchLimit', 8, 1, SLOTS);
    // How refusals are answered: native (HTTP 200, or the API's own error status), or one status forced on every refusal to a client that doesn't stream.
    const bs = raw('blockStatus');
    if (bs === null || bs.toLowerCase() === 'native') { cfg.blockMode = 'native'; }
    else if (/^[1-5][0-9][0-9]$/.test(bs)) { cfg.blockMode = bs; }
    else { problems.push('blockStatus'); cfg.blockMode = 'native'; }
    // Names in the scan's metadata.
    let app = raw('appName') || 'Gateway';
    if (!/^[A-Za-z0-9._\- ]{1,64}$/.test(app)) { problems.push('appName'); app = 'Gateway'; }
    cfg.appName = app;
    cfg.agentId = raw('agentId') || '';
    cfg.agentVersion = cutBytes(raw('agentVersion') || '', META_BYTES);
    const desc = raw('airsDescriptions');
    cfg.descriptions = null;
    if (desc !== null) { const d = parse(desc); if (isObject(d)) { cfg.descriptions = d; } else { problems.push('airsDescriptions'); } }
    // The endpoint: one of Prisma AIRS's regional API hosts, so the key can't be sent anywhere else.
    let ep = (raw('prismaAirsEndpoint') || DEFAULT_ENDPOINT).toLowerCase();
    if (!AIRS_HOST.test(ep)) { problems.push('prismaAirsEndpoint'); ep = DEFAULT_ENDPOINT; }
    cfg.endpoint = ep;
    cfg.scanUrl = 'https://' + ep + SCAN_PATH;
    // The security profile, by name or UUID; tool events may use their own.
    const profile = raw('currentProfile');
    if (profile === null) { problems.push('currentProfile'); }
    cfg.profile = profile || '';
    cfg.toolProfile = raw('toolProfile') || profile || '';
    cfg.toolProfileSet = raw('toolProfile') !== null;                     // else tool events use currentProfile
    // The API, for a route whose path doesn't name it.
    const af = raw('apiFormat');
    cfg.apiFormat = '';
    if (af !== null) { const l = af.toLowerCase(); if (FORMATS.indexOf(l) >= 0) { cfg.apiFormat = l; } else { problems.push('apiFormat'); } }
    cfg.problem = problems.length ? problems[0] : null;
    cfg.message = cfg.problem ? configMessage(cfg.problem) : null;
    cfg.ok = !cfg.problem;
    return cfg;
}

/* ================================================================================================================
 * Detection: the format, the stream kind and the route. The format comes from the body for MCP, else the path, else the
 * apiFormat setting; never from a header. Format and stream kind are set before any refusal, so every refusal is in the
 * client's own format.
 * ================================================================================================================ */
const BEDROCK_OPS = ['converse', 'converse-stream', 'invoke', 'invoke-with-response-stream', 'count-tokens'];
const BEDROCK_PATH = new RegExp('^/model/(.+)/(' + BEDROCK_OPS.join('|') + ')$');
// AWS's model id: letters, digits, '.', ':', '-' and '_', and '/' inside an ARN; at most 2048 characters.
const MODEL_ID = /^[A-Za-z0-9.:_\-\/]{1,2048}$/;
// Dot segments, encoded separators and backslashes can name one endpoint to the gateway and another to the provider.
const ODD_PATH = /(^|\/)\.\.?(\/|$)|%2e|%2f|%5c|\\/i;

/* A Bedrock model id segment, decoded once: the id, or null when it can't be read one way only. %25 is a second round
 * of encoding; a backslash, a dot segment or an empty segment can be read as another path; '/' belongs in ARNs only. */
function modelIdOf(rawSeg, id) {
    if (/%25|%5c|\\/i.test(rawSeg) || !MODEL_ID.test(id)) { return null; }
    const parts = id.split('/');
    if (parts.length > 1 && id.indexOf('arn:') !== 0) { return null; }
    for (let i = 0; i < parts.length; i++) { if (parts[i] === '' || parts[i] === '.' || parts[i] === '..') { return null; } }
    return id;
}
/* The request URI: the path, decoded segment by segment as the provider reads it, and the query string. A Bedrock path
 * is /model/<one segment>/<operation>: the AWS SDKs URL-encode the model id (':' as %3A, and '/' as %2F inside an
 * ARN), so that one segment is decoded exactly once and checked as a model id, and the result adds model and op. A path
 * that names a Bedrock operation in any other shape (an extra raw segment, a prefix, a trailing slash) is ambiguous, and
 * every other path is checked for dot segments, %2e, %2f, %5c and backslashes. The path goes to Bedrock unchanged. */
function parseUri(uri) {
    let s = str(uri);
    const hash = s.indexOf('#');
    if (hash >= 0) { s = s.slice(0, hash); }
    const q = s.indexOf('?');
    const rawPath = q >= 0 ? s.slice(0, q) : s, query = q >= 0 ? s.slice(q + 1) : '';
    const raw = rawPath.split('/');
    let dec = null;
    try { dec = raw.map(decodeURIComponent); } catch (e) { dec = null; }
    if (dec === null) { return { path: rawPath, query: query, odd: true }; }
    let last = dec.length - 1;
    while (last > 0 && dec[last] === '') { last--; }
    if (last >= 2 && BEDROCK_OPS.indexOf(dec[last]) >= 0 && dec.slice(0, last - 1).indexOf('model') >= 0) {
        const exact = raw.length === 4 && raw[0] === '' && dec[1] === 'model' && last === 3;
        const id = exact ? modelIdOf(raw[2], dec[2]) : null;
        if (id === null) { return { path: rawPath, query: query, odd: true }; }
        return { path: dec.join('/'), query: query, odd: false, model: id, op: dec[3] };
    }
    if (ODD_PATH.test(rawPath)) { return { path: rawPath, query: query, odd: true }; }
    return { path: dec.join('/'), query: query, odd: false };
}
// Only the end of the path names the API, so a name inside it (a deployment, a model) never picks the reader. A Bedrock
// path is the whole path, as parseUri reads it.
function formatByPath(p) {
    if (/\/count_tokens$|:countTokens$|\/models\/count-tokens:rawPredict$/.test(p)) { return 'count-tokens'; }
    if (/\/$/.test(p)) { return 'unknown'; }                                // a trailing slash
    const b = BEDROCK_PATH.exec(p);
    if (b) { return b[2] === 'count-tokens' ? 'count-tokens' : (/^converse/.test(b[2]) ? 'bedrock-converse' : 'bedrock-invoke'); }
    if (/\/chat\/completions$/.test(p)) { return 'openai-chat'; }
    if (/\/responses$/.test(p)) { return 'openai-responses'; }
    if (/\/messages$/.test(p)) { return 'anthropic'; }
    if (/:(stream)?[gG]enerateContent$/.test(p)) { return 'gemini'; }
    if (/\/publishers\/anthropic\/models\/[^\/]+:(stream)?[rR]awPredict$/.test(p)) { return 'anthropic'; }
    return null;
}
// A model's answer fetched later, by a call with no body: Responses background mode and stored chat completions.
function storedByPath(verb, p) {
    if (verb === 'GET' && /\/responses\/[^\/]+$/.test(p)) { return 'openai-responses'; }
    if (verb === 'POST' && /\/responses\/[^\/]+\/cancel$/.test(p)) { return 'openai-responses'; }
    if (verb === 'GET' && /\/conversations\/[^\/]+\/items(\/[^\/]+)?$/.test(p)) { return 'openai-responses'; }
    if (verb === 'GET' && /\/chat\/completions\/[^\/]+$/.test(p)) { return 'openai-chat'; }
    return null;
}
function isMessage(m) {
    return isObject(m) && m.jsonrpc === '2.0' &&
        ((typeof m.method === 'string' && m.method.length > 0) || (m.id !== undefined && (m.result !== undefined || m.error !== undefined)));
}
function isBatch(b) {
    if (!isArray(b) || !b.length) { return false; }
    for (let i = 0; i < b.length; i++) { if (!isMessage(b[i])) { return false; } }
    return true;
}
function compressed(headers) { const e = hdr(headers, 'Content-Encoding').toLowerCase(); return e !== '' && e !== 'identity'; }

function newPlan(leg, cfg) {
    return { leg: leg, phase: cfg.phase, mode: cfg.mode, format: 'unknown', stream: 'none', mcpPath: false, mcpMethod: '', mcpId: '',
             path: '', query: '', model: '', bodyModel: '', route: 'scan', refuse: null, note: '', readNote: '', readGap: '', outcome: '', blockKind: '',
             scans: [], segments: null, promptContext: '', promptVerdict: '', streamSeen: false, streamedAs: '', status: null,
             txnId: '', dpTxnId: '', sessionId: '', appUser: DEFAULT_USER, agentId: '', serverName: '', raw: '', reqRaw: '', reqBody: undefined, reqEmpty: true,
             declared: false, replyBody: undefined, answered: false, answerStatus: 0, answerType: '', t0: Date.now() };
}
// A gap found before reading: refused, unless onScanError lets it pass (failClosedOnUnknown=false: unknown endpoints only).
function gapDetect(p, cfg, message, unknownEndpoint) {
    if (cfg.onScanError === 'allow' || (cfg.onScanError === 'allow-unknown' && unknownEndpoint)) { p.route = 'pass'; p.note = 'gap allowed: ' + message; return p; }
    p.route = 'refuse';
    if (!p.refuse) { p.refuse = { kind: 'refused', message: message }; }   // the first reason stands
    return p;
}
function refuseConfig(p, cfg) { p.route = 'refuse'; p.refuse = { kind: 'config', message: cfg.message }; return p; }
// A refusal on an MCP path with no JSON-RPC body to go by is still a JSON-RPC error (id null).
function mcpShape(p) { if (p.format === 'unknown' && p.mcpPath) { p.format = 'mcp'; p.mcpId = 'null'; } }

function detect(req, cfg) {
    req = req || {};
    const p = newPlan('request', cfg);
    const verb = str(req.method).toUpperCase(), headers = isObject(req.headers) ? req.headers : {};
    const u = parseUri(req.uri);
    p.path = u.path; p.query = u.query;
    const reqRaw = textOf(req.body);
    p.raw = reqRaw; p.reqRaw = reqRaw; p.reqEmpty = reqRaw === '';
    const oversize = reqRaw.length > MAX_BODY;
    const reqBody = reqRaw === '' || oversize ? undefined : parse(reqRaw);
    p.reqBody = reqBody;
    p.mcpPath = cfg.apiFormat === 'mcp' || /\/mcp\/?$/.test(u.path);
    // The headers say a body was sent, whether or not one arrived.
    p.declared = parseInt(hdr(headers, 'Content-Length'), 10) > 0 || hdr(headers, 'Transfer-Encoding') !== '';
    const byPath = formatByPath(u.path), stored = reqRaw === '' ? storedByPath(verb, trimEnd(u.path, '/')) : null;
    // A JSON-RPC message or batch is MCP whatever the path. But where the path (else apiFormat) names an LLM API, a body that
    // carries other members beside the JSON-RPC ones is that API's own: its reader finds the documents and references
    // in it, which the MCP reader would take as plain text. apiFormat=mcp keeps every JSON-RPC message MCP.
    const api = FORMATS.indexOf(byPath) >= 0 ? byPath : cfg.apiFormat;
    const dressed = isObject(reqBody) && api !== '' && api !== 'mcp' && cfg.apiFormat !== 'mcp' && extras(reqBody);
    if (reqBody !== undefined && !dressed && (isMessage(reqBody) || isBatch(reqBody))) { p.format = 'mcp'; }
    else if (byPath === 'unknown' && stored) { p.format = stored; }
    else { p.format = byPath || stored || cfg.apiFormat || (oversize && p.mcpPath ? 'mcp' : 'unknown'); }
    if (p.format === 'mcp' && isObject(reqBody)) { p.mcpMethod = typeof reqBody.method === 'string' ? reqBody.method : ''; p.mcpId = idText(reqBody.id); }
    // Ids, never cut. On MCP, Mcp-Session-Id comes first.
    const sessions = [hdr(headers, 'x-session-id'), hdr(headers, 'x-claude-code-session-id')];
    p.sessionId = firstId(p.format === 'mcp' ? [hdr(headers, 'Mcp-Session-Id')].concat(sessions) : sessions);
    p.txnId = firstId([hdr(headers, 'x-correlation-id'), hdr(headers, 'x-request-id'), req.transactionId]);
    p.dpTxnId = firstId([req.transactionId]);                               // DataPower's own id, for its logs
    p.appUser = metaText(headerText(headers, 'x-user-id')) || DEFAULT_USER;
    p.agentId = metaText(cfg.agentId || headerText(headers, 'X-Agent-ID') || headerText(headers, 'x-claude-code-agent-id'));
    p.serverName = str(req.serverName);
    // The model. A Bedrock path names it, and Bedrock reads that one: ai_model is the path's decoded id, whatever the body
    // says. Elsewhere the body's, else the one the path names (/models/<model>).
    p.bodyModel = isObject(reqBody) && typeof reqBody.model === 'string' ? reqBody.model : '';
    const pm = /\/models\/([^\/:]+)/.exec(u.path);
    p.model = u.model ? u.model : (p.bodyModel || (pm ? pm[1] : ''));
    // The stream kind: how the client asked for its reply. Bedrock streams by the operation, the others by the body or the path.
    const sseQuery = /(^|&)alt=sse(&|$)/.test(u.query);
    let kind = 'none';
    if (p.format === 'bedrock-converse' || p.format === 'bedrock-invoke' || u.model) {
        if (u.op === 'converse-stream' || u.op === 'invoke-with-response-stream') { kind = 'bedrock-stream'; }
    } else {
        if (isObject(reqBody) ? reqBody.stream === true : (oversize && /"stream"\s*:\s*true/.test(reqRaw.slice(0, 65536) + reqRaw.slice(-65536)))) { kind = 'body'; }
        if (/:streamGenerateContent$/.test(u.path)) { kind = sseQuery ? 'gemini-sse' : 'gemini-array'; }
        if (/:streamRawPredict$/.test(u.path)) { kind = 'rawpredict'; }
    }
    p.stream = kind;

    if (!cfg.ok) { return refuseConfig(p, cfg); }
    if (u.odd) {
        mcpShape(p);
        return gapDetect(p, cfg, 'Prisma AIRS could not inspect this request (its path is ambiguous), so it was not forwarded.', false);
    }
    if (oversize) { return gapDetect(p, cfg, 'This request is too large for Prisma AIRS to inspect, so it was not forwarded.', false); }
    // After an upgrade (a WebSocket) nothing sees the traffic, so the upgrade itself is refused. An offer of HTTP/2 over plain
    // HTTP, which Java's own HTTP client adds to a first request, may be ignored: the glue takes it off the request.
    const upgrade = hdr(headers, 'Upgrade').toLowerCase();
    p.h2c = /^\s*h2c\s*$/.test(upgrade);
    if (upgrade !== '' && !p.h2c) {
        mcpShape(p);
        return gapDetect(p, cfg, 'Prisma AIRS does not inspect upgraded connections (a WebSocket), so this one was not opened.', false);
    }
    if (reqRaw === '') {
        // An MCP GET for an event stream would hang behind the response rule (L15): always 405.
        if (verb === 'GET' && hdr(headers, 'Accept').toLowerCase().indexOf('text/event-stream') !== -1 && p.mcpPath) {
            p.format = 'mcp'; p.mcpId = 'null'; p.route = 'mcp405';
            return p;
        }
        // An empty body where one is expected (a body-taking method at an endpoint that takes a body, or headers that say
        // one was sent) is not a request with no body.
        const takesBody = verb === 'POST' || verb === 'PUT' || verb === 'PATCH';
        const named = formatByPath(trimEnd(u.path, '/'));
        if (takesBody && !stored && named !== 'count-tokens' && (p.declared || (named !== null && named !== 'unknown') || cfg.apiFormat !== '' || p.mcpPath)) {
            mcpShape(p);
            return gapDetect(p, cfg, 'Prisma AIRS could not inspect this request (its body could not be read), so it was not forwarded.', false);
        }
        p.route = 'pass'; p.note = 'a request with no body passes';
        return p;
    }
    if (p.format === 'count-tokens') { p.route = 'pass'; p.note = 'a count-tokens call passes'; return p; }
    const zipped = compressed(headers);
    if (p.format === 'unknown') {
        // On an MCP route a body that is not a JSON-RPC message or batch can't be inspected, refused in JSON-RPC's shape;
        // failClosedOnUnknown=false opens only endpoints the readers don't know.
        if (p.mcpPath) {
            mcpShape(p);
            return gapDetect(p, cfg, zipped ? 'Prisma AIRS could not inspect this request (its body is compressed), so it was not forwarded.'
                                            : 'Prisma AIRS could not inspect this request (it is not a JSON-RPC message or batch), so it was not forwarded.', false);
        }
        return gapDetect(p, cfg, 'Prisma AIRS could not inspect this request (an endpoint it does not read), so it was not forwarded.', true);
    }
    // GatewayScript can't inflate a compressed request body (L11): content that can't be read.
    if (zipped) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this request (its body is compressed), so it was not forwarded.', false); }
    if (reqBody === undefined) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this request (its body is not JSON), so it was not forwarded.', false); }
    if (duplicateKey(reqRaw, reqBody) !== null) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this request (it has duplicate JSON keys), so it was not forwarded.', false); }
    const mp = memberProblem(reqBody);
    if (mp) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this request (' + mp + '), so it was not forwarded.', false); }
    // The model and the stream flag are read above from an LLM body (a Bedrock path names the model and the stream).
    if (p.format !== 'mcp') {
        const lc = caseTwin(reqBody, 'model') || (p.format === 'bedrock-converse' || p.format === 'bedrock-invoke' || u.model ? null : caseTwin(reqBody, 'stream'));
        if (lc !== null) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this request (' + caseReason(lc) + '), so it was not forwarded.', false); }
    }
    if (p.format === 'mcp') {
        if (isArray(reqBody) && reqBody.length > cfg.mcpBatchLimit) {
            return gapDetect(p, cfg, 'Prisma AIRS could not inspect this batch (more than ' + cfg.mcpBatchLimit + ' messages), so it was not forwarded.', false);
        }
        if (isArray(reqBody)) { p.note = 'a batch of ' + reqBody.length + ' messages'; }
        else if (reqBody.method === undefined) { p.note = 'a JSON-RPC reply from the client'; }
    }
    p.route = 'scan';
    return p;
}

/* ================================================================================================================
 * Reading: the scan text for each leg, the size limit and the scan bodies. One contents entry per scan, always
 * (Prisma AIRS judges only the last one). MCP text that is not a tool event goes as a prompt on both legs, with no
 * context, and text over the limit keeps its first part.
 * ================================================================================================================ */
function cxOf(p, cfg) {
    return { leg: p.leg, phase: p.phase, scanRoles: cfg.scanRoles, stream: p.stream, mcpMethod: p.mcpMethod, path: p.path, serverName: p.serverName };
}
function wanted(s, roles) {
    if (s.role === 'user' || s.role === 'tool') { return true; }
    if (s.role === 'system') { return roles.indexOf('system') >= 0; }
    if (s.role === 'assistant') { return roles.indexOf('assistant') >= 0; }
    return false;
}
// Segments joined with "\n", with where each one sits, for exact masking. A text with escapes in it is followed by what
// reading them adds (from: the piece it was made of), which doesn't count toward maxScanChars: own is the text without it.
function assemble(segs, part, all, roles) {
    const text = [], map = [], own = [];
    let pos = 0;
    function add(t, at, maskable, from) {
        map.push({ at: at, start: pos, len: t.length, maskable: maskable, part: part, orig: t, from: from });
        text.push(t);
        pos += t.length + 1;
    }
    for (let i = 0; i < segs.length; i++) {
        const s = segs[i];
        if (!all && !wanted(s, roles)) { continue; }
        if (typeof s.text !== 'string' || s.text === '') { continue; }
        add(s.text, s.at, s.maskable !== false, undefined);
        own.push(s.text);
        const read = unescaped(s.text);
        if (read !== null) { add(read, null, false, map.length - 1); }
    }
    return { text: text.join('\n'), map: map, own: text.length > own.length ? own.join('\n') : null };
}
// Over the limit: the text as it was sent over maxScanChars, or all of it over what Prisma AIRS takes in one field.
function tooLong(a, max) { return (a.own || a.text).length > max || overBytes(a.text, MAX_FIELD_BYTES); }
// Its first (or newest) part, what reading the escapes in that part adds, and how much of the text that is.
function cutOwn(a, max, newest) {
    const t = cutText(a.own || a.text, max, newest), read = unescaped(t);
    return { text: read === null ? t : cutBytes(t + '\n' + read, MAX_FIELD_BYTES, newest), kept: t.length };
}
/* The JSON text of one Prisma AIRS scan request: the entry, the profile (tool events use toolProfile) and the metadata. */
function scanBody(entry, p, cfg, isTool) {
    const meta = { app_name: APP_PREFIX + cfg.appName, app_user: p.appUser || DEFAULT_USER, ai_model: cutBytes(str(p.model), META_BYTES) || 'unknown' };
    if (p.agentId) { meta.agent_meta = { agent_id: p.agentId, agent_version: cfg.agentVersion || undefined }; }
    const prof = isTool ? cfg.toolProfile : cfg.profile;
    const body = {};
    if (p.txnId) { body.transaction_id = p.txnId; }
    body.ai_profile = UUID_RE.test(prof) ? { profile_id: prof.toLowerCase() } : { profile_name: prof };
    body.metadata = meta;
    body.contents = [entry];
    if (p.sessionId) { body.session_id = p.sessionId; }                    // never tr_id
    return JSON.stringify(body);
}
// What reading the escapes of a tool event adds, on a further line; a tool list stays the bare JSON Prisma AIRS wants.
function reading(t) { const r = typeof t === 'string' ? unescaped(t) : null; return r === null ? t : t + '\n' + r; }
function scanItem(p, cfg, entry, isTool, chars) {
    const te = entry.tool_event;
    if (te && te.metadata.method !== 'tools/list') {
        const read = { metadata: te.metadata, input: reading(te.input) };
        if (te.output !== undefined) { read.output = reading(te.output); }
        entry = { tool_event: read };
    }
    return { body: scanBody(entry, p, cfg, isTool), url: cfg.scanUrl, method: 'post', headers: { 'Content-Type': 'application/json' },
             timeout: SCAN_TIMEOUT_S, tool: !!isTool, chars: chars };
}
// A gap found while reading: refused, unless onScanError=allow lets it pass, logged.
function gapRead(p, cfg, message) {
    if (cfg.onScanError === 'allow') { p.route = 'pass'; p.note = 'gap allowed: ' + message; return p; }
    p.route = 'refuse';
    if (!p.refuse) { p.refuse = { kind: 'refused', message: message }; }
    return p;
}
// A tool event's identity, for type=both: the tool and its input.
function teKey(t) { return JSON.stringify([t.metadata && t.metadata.tool_invoked || '', String(t.input || '')]); }

/* Several scans (MCP only): each its own size check (a tool event over the limit goes as text; text over it is cut or
 * refused); a scan with nothing in it is dropped. With onScanError=allow, or in monitor mode, a gap passes its own scan
 * unscanned, logged, and the others still run; otherwise it refuses the leg. A leg that needs more than 8 scans is a gap
 * the same way. */
function many(p, cfg, list, pre) {
    const max = cfg.maxScanChars, bodies = [], cuts = {}, notes = pre || [];
    const where = p.leg === 'request' ? 'request' : 'response', after = p.leg === 'request' ? 'not forwarded.' : 'withheld.';
    const byOse = cfg.onScanError === 'allow', allow = byOse || cfg.mode === 'monitor';
    const tag = byOse ? 'gap allowed: ' : 'monitor mode, gap not enforced: ';
    for (let i = 0; i < list.length; i++) {
        let te = list[i].toolEvent || null;
        const isTool = !!te;                                                // over the limit it goes as text, still under toolProfile
        const whole = assemble(list[i].segments || [], 'prompt', true, cfg.scanRoles);
        let text = whole.text;
        if (te && eventOver(te, max)) { te = null; }
        if (!te && tooLong(whole, max)) {
            if (cfg.truncFailClosed) {
                if (!allow) { return gapRead(p, cfg, 'This ' + where + ' is larger than Prisma AIRS is set to inspect, so it was ' + after); }
                notes.push(tag + 'a ' + where + ' part over ' + max + ' characters passed unscanned');
                p.readGap = byOse ? 'allowed' : 'monitor';
                continue;
            }
            // MCP text keeps its first part; an LLM body dressed as JSON-RPC (read whole) keeps its newest, as LLM text does
            const side = list[i].newest ? 'newest' : 'first';
            const part = cutOwn(whole, max, side === 'newest');
            text = part.text;
            cuts[side] = Math.max(cuts[side] || 0, part.kept);
            if (p.readGap === '') { p.readGap = 'cut'; }
        }
        if (!te && text === '') { continue; }
        bodies.push({ entry: te ? { tool_event: te } : { prompt: text }, tool: isTool,
                      chars: te ? String(te.input || '').length + String(te.output || '').length : text.length });
    }
    if (p.leg === 'request') { p.promptContext = ''; }
    if (bodies.length > SLOTS) {
        if (!allow) { return gapRead(p, cfg, 'Prisma AIRS could not inspect this ' + where + ' (it needs more than ' + SLOTS + ' scans), so it was ' + after); }
        notes.push(tag + (bodies.length - SLOTS) + ' scans past the ' + SLOTS + ' slots passed unscanned');
        p.readGap = byOse ? 'allowed' : 'monitor';
        bodies.length = SLOTS;
    }
    let left = 0;
    for (let b = 0; b < bodies.length; b++) {
        const en = bodies[b].entry;
        left += en.tool_event ? binaryCount(p.leg === 'request' ? en.tool_event.input : en.tool_event.output) : binaryCount(en.prompt);
    }
    if (left) { notes.push(binaryNote(left)); }
    if (cuts.first) { notes.push('scanned the first ' + cuts.first + ' characters of a ' + where + ' part'); }
    if (cuts.newest) { notes.push('scanned the newest ' + cuts.newest + ' characters of a ' + where + ' part'); }
    if (notes.length) { p.note = notes.join('; '); p.readNote = p.note; }
    p.segments = { map: [], length: 0, cut: true, fixed: true };          // MCP text is never rewritten
    if (!bodies.length) {
        p.route = 'pass';
        if (!notes.length) { p.note = p.leg === 'request' ? 'an MCP message with nothing to scan passes' : 'an empty reply passes'; }
        // Monitor mode, every part passed over as a gap: what enforce mode would have done, which refuses the leg.
        if (p.readGap === 'monitor') { p.outcome = 'gap_unenforced'; p.blockKind = 'refused'; }
        return p;
    }
    p.scans = bodies.map(function (b) { return scanItem(p, cfg, b.entry, b.tool, b.chars); });
    p.route = 'scan';
    return p;
}

/* Bytes left out of a scan show as '<binary, N characters>' in the text it sends: each leg's log note counts them in
 * the part it judges (the prompt on the request leg, the reply on the reply leg), so an operator sees what was not read. */
const BINARY_MARK = /<binary, \d+ characters>/g;
function binaryCount(text) { const m = String(text || '').match(BINARY_MARK); return m ? m.length : 0; }
function binaryNote(n) { return n ? 'left out of the scan: ' + n + ' binary payload' + (n === 1 ? '' : 's') + ' (bytes that are not text)' : ''; }
function addReadNote(p, note) {
    if (!note) { return; }
    p.note = p.note ? p.note + '; ' + note : note;
    p.readNote = p.readNote ? p.readNote + '; ' + note : note;
}

/* One scan: the size limit counts the whole text this leg scans, as it was sent; the reply's prompt context is cut to the same number. */
function finishOne(p, cfg, res, prompt, response, toolEvent, fixed) {
    const max = cfg.maxScanChars, req = p.leg === 'request', isTool = !!toolEvent;
    if (toolEvent && eventOver(toolEvent, max)) { toolEvent = null; }          // it goes as text, still under toolProfile
    const scanned = req ? prompt : response;
    if (tooLong(scanned, max)) {
        if (cfg.truncFailClosed) {
            return gapRead(p, cfg, 'This ' + (req ? 'request is' : 'response is') + ' larger than Prisma AIRS is set to inspect, so it was ' + (req ? 'not forwarded.' : 'withheld.'));
        }
        // A prompt keeps its newest part, and so does an LLM body dressed as JSON-RPC; a reply, and MCP text, their first part.
        const newest = req && (p.format !== 'mcp' || !!res.newest);
        const part = cutOwn(scanned, max, newest);
        scanned.text = part.text;
        scanned.map = [];
        p.readGap = 'cut';                                                  // the rest passed unscanned, and nothing is masked
        p.note = 'scanned ' + (newest ? 'the newest ' : 'the first ') + part.kept + ' characters';
        p.readNote = p.note;
    }
    if (!req && overLimit(prompt.text, max)) { prompt.text = cutText(prompt.text, max, true); }
    if (!toolEvent && scanned.text === '') {
        if (req && p.format !== 'mcp') { return gapRead(p, cfg, 'Prisma AIRS found nothing it could inspect in this request, so it was not forwarded.'); }
        p.route = 'pass'; p.note = req ? 'an MCP message with nothing to scan passes' : 'an empty reply passes';
        return p;
    }
    addReadNote(p, binaryNote(toolEvent ? binaryCount(req ? toolEvent.input : toolEvent.output) : binaryCount(scanned.text)));
    let entry;
    if (toolEvent) { entry = { tool_event: toolEvent }; }
    else if (req || p.format === 'mcp') { entry = { prompt: scanned.text }; }  // MCP reply text too: a prompt, with no context
    else { entry = prompt.text ? { prompt: prompt.text, response: scanned.text } : { response: scanned.text }; }
    if (req) { p.promptContext = toolEvent ? '' : scanned.text; }
    p.scans = [scanItem(p, cfg, entry, isTool, scanned.text.length)];
    // fixed: the body repeats its text in a form never rewritten (log probabilities), so it is never masked.
    p.segments = { map: scanned.map, length: scanned.text.length, cut: scanned.map.length === 0, fixed: !!fixed };
    p.route = 'scan';
    return p;
}

function readRequest(p, cfg) {
    const mod = FMT[p.format];
    if (!mod) { return gapRead(p, cfg, 'Prisma AIRS could not inspect this request, so it was not forwarded.'); }
    const cx = cxOf(p, cfg), seen = [];
    let res;
    refsSeen = seen;
    try { res = readWith(function () { return mod.request(readable(p.raw, p.reqBody), cx); }); } finally { refsSeen = null; }
    if (res.unreadable) { return gapRead(p, cfg, 'Prisma AIRS could not inspect this request (' + res.unreadable + '), so it was not forwarded.'); }
    // A document or file given by reference: refused unless allowDocumentReferences, whatever onScanError and failOpen
    // say. Monitor mode scans the rest of the request, the reference included, and logs the refusal as not enforced.
    let refNote = '';
    if (seen.length && !cfg.allowDocRefs) {
        const why = 'Prisma AIRS could not inspect this request (it gives a document by reference: ' + seen[0] + '), so it was not forwarded.';
        if (cfg.mode !== 'monitor') { p.route = 'refuse'; if (!p.refuse) { p.refuse = { kind: 'refused', message: why }; } return p; }
        refNote = 'monitor mode, gap not enforced: ' + why;
    }
    if (res.scans) { return withRefGap(many(p, cfg, res.scans), refNote); }
    const prompt = assemble(res.segments || [], 'prompt', p.format === 'mcp', cfg.scanRoles);
    return withRefGap(finishOne(p, cfg, res, prompt, { text: '', map: [] }, res.toolEvent || null, !!res.fixed), refNote);
}
// A reference's refusal in monitor mode: logged, and on a leg that scans, what enforce mode would have done (a refusal)
// when the scan allows.
function withRefGap(p, note) {
    if (!note) { return p; }
    addReadNote(p, note);
    if (p.route === 'scan') { p.readGap = 'monitor'; }
    return p;
}

function readReply(p, cfg) {
    const mod = FMT[p.format];
    if (!mod) { return gapRead(p, cfg, 'Prisma AIRS could not inspect this response, so it was withheld.'); }
    const cx = cxOf(p, cfg), asked = readable(p.reqRaw, p.reqBody);
    const res = readWith(function () { return mod.reply(readable(p.raw, p.replyBody), cx, asked); });
    if (res.unreadable) { return gapRead(p, cfg, 'Prisma AIRS could not inspect this response (' + res.unreadable + '), so it was withheld.'); }
    if (p.format === 'mcp' && p.phase === 'both') {
        // type=both judges the request with its reply: on MCP, the request's own scans come first, then the reply's. A
        // request tool event that a reply tool event repeats (the same tool, the same input) is judged there, when that
        // reply tool event stays a tool event. With onScanError=allow, a leg past the slots drops request scans first.
        const rqm = p.reqEmpty ? { scans: [], segments: [], unreadable: null } : readWith(function () { return mod.request(asked, cx); });
        if (rqm.unreadable) { return gapRead(p, cfg, 'Prisma AIRS could not inspect this response (its request: ' + rqm.unreadable + '), so it was withheld.'); }
        const replyScans = scansOf(res), judged = Object.create(null), pre = [];
        for (let r1 = 0; r1 < replyScans.length; r1++) {
            const rt = replyScans[r1].toolEvent;
            if (rt && String(rt.input || '').length + String(rt.output || '').length <= cfg.maxScanChars) { judged[teKey(rt)] = true; }
        }
        let list = [];
        const reqScans = scansOf(rqm);
        for (let r2 = 0; r2 < reqScans.length; r2++) {
            if (reqScans[r2].toolEvent && judged[teKey(reqScans[r2].toolEvent)]) { continue; }
            list.push(reqScans[r2]);
        }
        const trimOse = cfg.onScanError === 'allow';
        if ((trimOse || cfg.mode === 'monitor') && list.length + replyScans.length > SLOTS) {
            const room = Math.max(0, SLOTS - replyScans.length);
            pre.push((trimOse ? 'gap allowed: ' : 'monitor mode, gap not enforced: ') + (list.length - room) + ' request scans past the ' + SLOTS + ' slots passed unscanned');
            p.readGap = trimOse ? 'allowed' : 'monitor';
            list = list.slice(0, room);
        }
        return many(p, cfg, list.concat(replyScans), pre);
    }
    if (res.scans) { return many(p, cfg, res.scans); }
    const response = assemble(res.segments || [], 'response', true, cfg.scanRoles);
    // The prompt, as it was forwarded (masked, if it was), goes with the reply as context; with type=both it is judged too.
    const prompt = { text: p.promptContext || '', map: [] };
    return finishOne(p, cfg, res, prompt, response, res.toolEvent || null, !!res.fixed);
}

// What an LLM's error reply holds beside the provider's own words about the error (its message, kind and code, and what it says
// about the request): Groq's failed_generation, say, is what the model wrote.
const ERROR_BODY = nameSet('id* error type* message Message code* status* object* param* request_id* requestId* error_code* error_type* status_code* timestamp* path* title instance* ' +
    'traceId* user_id* resourceName* fieldList reason* Output Version* errors detail details __type* success*');
const ERROR = nameSet('object* message Message type* code* status* param* errors detail details innererror inner_error request_id* event_id*');
function errorExtras(body) {
    const out = [];
    (isArray(body) ? body : [body]).forEach(function (b) { others(out, b, ERROR_BODY, 'assistant'); if (isObject(b)) { (isArray(b.error) ? b.error : [b.error]).forEach(function (e) { others(out, e, ERROR, 'assistant'); }); } });
    return out;
}

/* The request leg's plan. The glue sends plan.scans in order (stopping when passes() says so), then calls decide(). */
function requestLeg(req, cfg) {
    const p = detect(req, cfg);
    if (p.route !== 'scan') { return p; }
    return readRequest(p, cfg);
}

/* The reply leg's plan, from the request leg's carry and the reply. */
function responseLeg(reply, carry, cfg) {
    reply = reply || {};
    const p = newPlan('response', cfg);
    const c = typeof carry === 'string' ? parse(carry) : carry;
    if (!isObject(c)) {
        // The request leg's record is missing: nothing says what was asked, so the reply can't be judged.
        p.route = 'refuse'; p.refuse = { kind: 'failure', message: messages('response').failure };
        p.note = 'the request leg left no record';
        return p;
    }
    p.format = FORMATS.indexOf(c.format) >= 0 || c.format === 'count-tokens' ? c.format : 'unknown';
    p.stream = str(c.stream) || 'none';
    p.mcpPath = !!c.mcpPath; p.mcpMethod = str(c.mcpMethod); p.mcpId = str(c.mcpId);
    p.path = str(c.path); p.model = str(c.model); p.bodyModel = str(c.bodyModel);
    p.reqEmpty = !!c.reqEmpty; p.declared = !!c.declared;
    p.reqRaw = str(c.reqBody); p.reqBody = p.reqRaw === '' ? undefined : parse(p.reqRaw);
    p.promptContext = str(c.promptContext); p.promptVerdict = str(c.promptVerdict);
    p.txnId = str(c.txnId); p.dpTxnId = str(c.dpTxnId); p.sessionId = str(c.sessionId); p.appUser = str(c.appUser) || DEFAULT_USER; p.agentId = str(c.agentId);
    p.serverName = str(c.serverName);
    if (c.answered) {
        // The request leg answered the client itself: its answer goes on as it is (the status and type to set again).
        p.answered = true; p.route = 'pass'; p.answerStatus = parseInt(c.answerStatus, 10) || 0; p.answerType = str(c.answerType);
        p.note = 'the request leg answered';
        return p;
    }
    const headers = isObject(reply.headers) ? reply.headers : {};
    const status = parseInt(reply.status, 10);
    p.status = isNaN(status) || status < 100 || status > 599 ? null : status;
    const ok = p.status === null || (status >= 200 && status < 300);     // a status that can't be read is scanned
    const ctype = hdr(headers, 'Content-Type').toLowerCase();
    // A reply is a stream only when its Content-Type says so. A streamed value from the glue that names another kind
    // (or a stream the Content-Type doesn't name) is refused below, as a reply that can't be read one way only.
    const streamType = ctype.indexOf(EVENTSTREAM_TYPE) !== -1 ? 'eventstream' : (ctype.indexOf('text/event-stream') !== -1 ? 'sse' : '');
    const said = reply.streamed === 'sse' || reply.streamed === 'eventstream' ? reply.streamed : '';
    p.streamSeen = streamType !== '' || said !== ''; p.streamedAs = streamType || said;
    if (!cfg.ok) { return refuseConfig(p, cfg); }
    // No session known yet: the initialize reply's own scan carries the session the server issues.
    if (p.format === 'mcp' && !p.sessionId && p.mcpMethod === 'initialize') { p.sessionId = firstId([hdr(headers, 'Mcp-Session-Id')]); }
    // The batch limit holds on the reply leg too.
    if (p.format === 'mcp' && isArray(p.reqBody) && p.reqBody.length > cfg.mcpBatchLimit) {
        return gapDetect(p, cfg, 'Prisma AIRS could not inspect the reply to this batch (more than ' + cfg.mcpBatchLimit + ' messages), so it was withheld.', false);
    }
    // type=both judges the request on this leg, so its body gets the request leg's checks too.
    if (p.phase === 'both' && p.reqBody !== undefined) {
        if (duplicateKey(p.reqRaw, p.reqBody) !== null) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (its request has duplicate JSON keys), so it was withheld.', false); }
        const rmp = memberProblem(p.reqBody);
        if (rmp) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (its request: ' + rmp + '), so it was withheld.', false); }
    }
    // An event stream to a request with no body, at a path that names no API the readers know.
    if (p.reqEmpty && p.streamSeen && p.format === 'unknown' && (ok || p.mcpPath)) {
        mcpShape(p);
        return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (an event stream), so it was withheld.', false);
    }
    if (p.format === 'count-tokens') { p.route = 'pass'; p.note = 'a count-tokens reply passes'; return p; }
    if (p.format === 'unknown') {
        // The reply to a request with a body, at an endpoint the readers don't know, follows onScanError as the request did;
        // on an MCP route, a request that was not JSON-RPC can't be inspected.
        if ((!p.reqEmpty || p.declared) && p.mcpPath) {
            mcpShape(p);
            return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (its request is not a JSON-RPC message or batch), so it was withheld.', false);
        }
        if (!p.reqEmpty || p.declared) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (an endpoint it does not read), so it was withheld.', true); }
        p.route = 'pass'; p.note = 'the reply to a request with no body passes';
        return p;
    }
    // An LLM reply outside 2xx passes unscanned when it is no more than the provider's own error (errorExtras). An MCP one is
    // read as a 2xx one is: a body that can be read is scanned whatever its status.
    if (!ok && p.format !== 'mcp') {
        p.raw = textOf(reply.body); p.replyBody = parse(p.raw);
        const more = errorExtras(readable(p.raw, p.replyBody));
        if (!more.length) { p.route = 'pass'; p.note = 'a non-2xx reply is not scanned'; return p; }
        addReadNote(p, 'a non-2xx reply: only what it holds beside the provider\'s own error is scanned');
        return finishOne(p, cfg, { segments: more }, { text: p.promptContext || '', map: [] }, assemble(more, 'response', true, cfg.scanRoles), null, true);
    }
    let exNote = '';
    if (p.streamSeen) {
        if (said !== '' && said !== streamType) {
            return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (its Content-Type does not name the stream it was read as), so it was withheld.', false);
        }
        if (reply.unreadable) {
            // airs-streams.js's reason, in plain words: anything else (quotes, a long text) is not repeated to the client or the log.
            const why = /^[A-Za-z0-9 ,.:;'()\/_\-]{1,160}$/.test(str(reply.unreadable)) ? str(reply.unreadable) : 'its event stream could not be read';
            return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (' + why + '), so it was withheld.', false);
        }
        let json = reply.json;
        if (json === undefined && isObject(reply.exception)) {
            // An exception or error frame ended the stream: what came before it is read, and the error itself, which can repeat
            // the model's words; a pass sends the original bytes, so the client gets the model's own error. The log names the
            // exception's type, never its message.
            json = reply.exception.before;
            if (isObject(json) && given(reply.exception.said)) { let n = 'stream_error'; while (own(json, n)) { n = 'other_' + n; } put(json, n, reply.exception.said); }
            const ty = str(reply.exception.type);
            exNote = 'the stream ended with ' + (plainName(ty) ? ty : 'an exception') + ' after the part that was read';
        }
        if (json === undefined) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (an event stream), so it was withheld.', false); }
        const smp = memberProblem(json);
        if (smp) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (' + smp + '), so it was withheld.', false); }
        // Each event's names were checked; the reply put together from them (a later event's Content beside content) is too.
        const stw = twinKey(json);
        if (stw !== null) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (' + caseReason(stw, true) + '), so it was withheld.', false); }
        p.replyBody = json;
    } else if (reply.json !== undefined && textOf(reply.body) === '') {
        // JSON the glue parsed already: read as it is (its exact duplicate keys can't be seen any more; names that differ
        // only in letter case still can); masked, it is written anew.
        const jmp = memberProblem(reply.json);
        if (jmp) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (' + jmp + '), so it was withheld.', false); }
        const jtw = twinKey(reply.json);
        if (jtw !== null) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (' + caseReason(jtw, true) + '), so it was withheld.', false); }
        p.replyBody = reply.json;
        p.raw = JSON.stringify(reply.json);
    } else {
        const respRaw = textOf(reply.body);
        if (respRaw === '') {
            // No body, by its status or its headers (an MCP server may end a session with 200 and Content-Length: 0).
            const noBody = hdr(headers, 'Content-Length') === '0' && hdr(headers, 'Transfer-Encoding') === '';
            if (status === 204 || status === 202 || noBody || !ok) { p.route = 'pass'; p.note = 'a reply with no body passes'; return p; }
            return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response, so it was withheld.', false);
        }
        if (respRaw.length > MAX_BODY) { return gapDetect(p, cfg, 'This response is too large for Prisma AIRS to inspect, so it was withheld.', false); }
        // DataPower hands a gzip reply over decompressed (L11): an encoding still declared means bytes it can't read.
        if (compressed(headers)) {
            return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (its body is compressed), so it was withheld.', false);
        }
        const respBody = parse(respRaw);
        if (respBody === undefined) {
            // An MCP server's error reply outside JSON-RPC (a proxy's page, a stack trace): its text is scanned as it is.
            if (!ok) { p.raw = respRaw; return finishOne(p, cfg, {}, { text: '', map: [] }, assemble([{ text: respRaw, role: 'tool', at: null, maskable: false }], 'response', true, []), null, true); }
            return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (its body is not JSON), so it was withheld.', false);
        }
        if (duplicateKey(respRaw, respBody) !== null) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (it has duplicate JSON keys), so it was withheld.', false); }
        const bmp = memberProblem(respBody);
        if (bmp) { return gapDetect(p, cfg, 'Prisma AIRS could not inspect this response (' + bmp + '), so it was withheld.', false); }
        p.replyBody = respBody;
        p.raw = respRaw;
    }
    p.route = 'scan';
    readReply(p, cfg);
    if (exNote) {
        const after = p.route === 'refuse' && p.refuse ? p.refuse.message : p.note;
        p.note = exNote + (after ? '; ' + after : '');
        p.readNote = exNote + (p.readNote ? '; ' + p.readNote : '');
    }
    return p;
}

/* ================================================================================================================
 * The verdict. Only HTTP 200 with a JSON object whose action is exactly allow or block is a verdict; an
 * allow that reports a detector error or a time-out is a failure; 400 or 413 is content Prisma AIRS refused, except for
 * two kinds of 400. One is about the profile ("AI Profile not found"): a configuration problem naming currentProfile
 * (decide names toolProfile when the scan was a tool event and toolProfile is set). The other names one of the scan
 * request's own fields (an id or a name over its limit, or a malformed request): a failure that neither failOpen nor
 * onScanError opens, since failOpen is for an outage and these fields come from the client. Prisma AIRS's text is only
 * matched, never shown or logged. 401 or 403 is a rejected key, a configuration problem (the scripts can't see the key).
 * Anything else, no answer included, is a scanner failure. Neither setting opens a configuration problem.
 * ================================================================================================================ */
function aboutProfile(a) { return textOf(a.body).toLowerCase().indexOf('profile') !== -1; }
function judge(answer) {
    const a = answer || {};
    let status = a.error || a.status === null || a.status === undefined || a.status === '' ? null : parseInt(a.status, 10);
    if (status !== null && isNaN(status)) { status = null; }
    let body;
    if (status === 200) { body = (isObject(a.body) || isArray(a.body)) && !isBytes(a.body) ? a.body : parse(textOf(a.body)); }
    let outcome, note = '', message, profile = false, ours = false;
    if (status === null) { outcome = 'failure'; note = 'no answer from Prisma AIRS'; }
    else if (status === 400 && aboutProfile(a)) { outcome = 'config'; note = 'Prisma AIRS could not find the profile (HTTP 400)'; message = configMessage('currentProfile'); profile = true; }
    else if (status === 400 && META_400.test(textOf(a.body))) { outcome = 'failure'; ours = true; note = 'Prisma AIRS refused the scan request\'s own fields (HTTP 400)'; }
    else if (status === 400 || status === 413) { outcome = 'refused'; note = 'Prisma AIRS refused the content (HTTP ' + status + ')'; }
    else if (status === 401 || status === 403) { outcome = 'config'; note = 'Prisma AIRS rejected the key (HTTP ' + status + ')'; }
    else if (status !== 200) { outcome = 'failure'; note = 'Prisma AIRS answered HTTP ' + status; }
    else if (!isObject(body)) { outcome = 'failure'; note = 'an answer that is not a JSON object'; }
    else if (body.action !== 'allow' && body.action !== 'block') { outcome = 'failure'; note = 'an answer with no action'; }
    else if (body.action === 'allow' && (body.error === true || body.timeout === true || body.category === 'error' || body.category === 'timeout')) {
        outcome = 'failure'; note = 'an allow that reports an error or a time-out';
    } else { outcome = body.action; }
    const j = { status: status, body: body, outcome: outcome, note: note };
    if (message) { j.message = message; }                                 // a configuration refusal's own words
    if (profile) { j.profile = true; }                                    // about the profile the scan named
    if (ours) { j.ours = true; }                                          // about the scan request itself: no setting passes it
    return j;
}
function asJudgement(x) { return x && typeof x.outcome === 'string' && own(x, 'note') ? x : judge(x); }
/* Whether an answer carries a masked copy, on either side or in a tool entry. */
function hasMasked(body) {
    if (!isObject(body)) { return false; }
    function md(x) { return isObject(x) && typeof x.data === 'string'; }
    if (md(body.prompt_masked_data) || md(body.response_masked_data)) { return true; }
    const td = body.tool_detected, sides = ['input_detected', 'output_detected'];
    for (let s = 0; s < sides.length; s++) {
        const e = isObject(td) && td[sides[s]] && td[sides[s]].detection_entries;
        if (isArray(e)) { for (let i = 0; i < e.length; i++) { if (e[i] && md(e[i].masked_data)) { return true; } } }
    }
    return false;
}
/* The decision on one judged answer, as this leg takes it: its detections, masking, the reply leg's prompt-only rule,
 * then failOpen and onScanError. passes() and decide() judge every scan by the same rules. */
function decideOne(p, j, cfg) {
    const leg = p.leg, format = p.format, body = j.body, dets = [];
    let outcome = j.outcome, note = j.note, masked = null, isTool = false;
    const d = { status: j.status, body: body, category: '', scanId: '', maskedText: null, via: '' };
    function flags(obj, prefix) { if (!isObject(obj)) { return; } for (const k in obj) { if (own(obj, k) && obj[k] === true) { dets.push(prefix + k); } } }
    if (isObject(body)) {
        // This leg's side first, then the other side, then tool events. MCP text goes as a prompt on both legs.
        const mine = leg === 'request' || format === 'mcp' ? 'prompt' : 'response', other = mine === 'prompt' ? 'response' : 'prompt';
        flags(body[mine + '_detected'], mine + '.');
        flags(body[other + '_detected'], other + '.');
        const td = body.tool_detected;
        let entries = 0;
        if (isObject(td) && (td.input_detected || td.output_detected)) {
            isTool = true;
            const sides = [['input_detected', 'tool_input.'], ['output_detected', 'tool_output.']];
            for (let s = 0; s < sides.length; s++) {
                const e = td[sides[s][0]] && td[sides[s][0]].detection_entries;
                if (isArray(e)) { for (let i = 0; i < e.length; i++) { entries++; flags(e[i] && e[i].detections, sides[s][1]); } }
            }
        }
        if (isObject(td) && entries === 0 && isObject(td.summary)) { flags(td.summary.detections, 'tool.'); }
        const md = leg === 'request' ? body.prompt_masked_data : body.response_masked_data;
        if (isObject(md) && typeof md.data === 'string') { masked = md.data; }
        if (isTool) {
            const te = leg === 'request' ? td.input_detected : td.output_detected;
            const ent = te && isArray(te.detection_entries) ? te.detection_entries[0] : null;
            if (ent && isObject(ent.masked_data) && typeof ent.masked_data.data === 'string') { masked = ent.masked_data.data; }
        }
        d.category = typeof body.category === 'string' ? body.category : '';
        d.scanId = typeof body.scan_id === 'string' ? body.scan_id : '';
    }
    // Masking. A request body is never a stream, so a prompt can always be masked; a reply that arrived as a stream
    // never is. MCP text is never rewritten: an allow that carries a masked copy of any of it is refused as a block.
    let onlyDlp = dets.length > 0;
    for (let q = 0; q < dets.length; q++) { if (!/\.dlp$/.test(dets[q])) { onlyDlp = false; } }
    if (format === 'mcp') {
        if (outcome === 'allow' && hasMasked(body)) { outcome = 'block'; note = 'Prisma AIRS asked to mask text that is never rewritten'; }
    } else if (masked !== null && outcome === 'block' && cfg.applyMask && onlyDlp && !p.streamSeen) { outcome = 'mask'; }
    else if (masked !== null && outcome === 'allow') {
        if (p.streamSeen) { outcome = 'block'; note = 'Prisma AIRS asked to mask text that is never rewritten'; } else { outcome = 'mask'; }
    }
    if (outcome === 'mask') {
        const sg = p.segments || { cut: true };
        if (sg.cut || sg.fixed || masked.length !== sg.length) { outcome = 'block'; note = 'the masked text could not be written back exactly'; }
        else { d.maskedText = masked; }
    }
    // The reply leg judges the reply: on LLM traffic, a block whose detections are all the prompt's (sent as context)
    // lets it through, when the request leg allowed or masked that prompt. MCP scans carry no context.
    if (outcome === 'block' && leg === 'response' && format !== 'mcp' && p.phase !== 'both' && dets.length) {
        let promptOnly = true;
        for (let r = 0; r < dets.length; r++) { if (dets[r].indexOf('prompt.') !== 0) { promptOnly = false; } }
        if (promptOnly && (p.promptVerdict === 'allow' || p.promptVerdict === 'mask')) { outcome = 'allow'; note = 'only the prompt context was flagged; the reply itself was clean'; d.via = 'prompt-only'; }
    }
    if (outcome === 'failure' && cfg.failOpen && !j.ours) { outcome = 'allow'; note = 'failed open: ' + note; d.via = 'failOpen'; }
    if (outcome === 'refused' && cfg.onScanError === 'allow') { outcome = 'allow'; note = 'gap allowed: ' + note; d.via = 'onScanError'; }
    d.outcome = outcome; d.note = note; d.dets = dets;
    d.message = typeof j.message === 'string' ? j.message : '';
    d.profile = j.profile === true;
    d.passes = outcome === 'allow' || outcome === 'mask';
    return d;
}
/* Whether the leg may go on to its next scan: the same decision decide() makes. In monitor mode every scan runs. */
function passes(p, judgement, cfg) { return cfg.mode === 'monitor' || decideOne(p, asJudgement(judgement), cfg).passes; }

function messages(leg) {
    const req = leg !== 'response';
    return {
        block: req ? 'Request blocked by Prisma AIRS security policy.' : 'Response blocked by Prisma AIRS security policy.',
        refused: req ? 'Prisma AIRS could not inspect this request, so it was not forwarded.' : 'Prisma AIRS could not inspect this response, so it was withheld.',
        failure: req ? 'Prisma AIRS could not scan this request, so it was not forwarded.' : 'Prisma AIRS could not scan this response, so it was withheld.',
        key: 'Prisma AIRS is not configured correctly, so it refused this request. Prisma AIRS rejected the key.'
    };
}
const MCP405_MSG = 'This MCP endpoint does not stream replies through Prisma AIRS: send each request with POST.';
const DESCRIPTIONS = { url_cats: 'Malicious or inappropriate URLs detected', dlp: 'Sensitive data (PII, credentials, secrets) detected',
                       injection: 'Prompt injection or jailbreak attempt detected', toxic_content: 'Toxic, hateful, or inappropriate content detected',
                       malicious_code: 'Malicious code or command injection detected', agent: 'AI agent manipulation attempt detected',
                       topic_violation: 'Content violates topic policies', db_security: 'Database security violation detected',
                       ungrounded: 'Ungrounded or hallucinated content detected' };
// Monitor mode names a decision for what it would have been; each name's refusal kind.
const MONITORED = { monitored_block: 'block', mask_not_applied: 'block', failed_open: 'failure', gap_unenforced: 'refused', config_unenforced: 'config' };
function logStream(p) {
    if (p.leg === 'response' && p.streamSeen) { return p.streamedAs === 'eventstream' ? 'eventstream-reply' : 'event-stream-reply'; }
    return p.stream;
}

/* The leg's decision, from the plan and the judged answers of the scans that ran, in order (an answer that was not judged
 * yet is judged here). action: pass (forward as received), mask (forward decision.body), refuse (send decision.refusal).
 * On the request leg, decision.carry is what the reply leg needs. */
function decide(p, list, cfg) {
    const js = (list || []).map(asJudgement), monitor = cfg.mode === 'monitor', req = p.leg === 'request';
    const d = { leg: p.leg, mode: cfg.mode, format: p.format, route: p.route, stream: logStream(p), action: 'pass', outcome: p.outcome || '',
                kind: p.blockKind || '', message: '', detections: '', category: '', scanId: '', airsStatus: '', scans: '', chars: '', masked: false,
                body: null, note: p.note || '', refusal: null, carry: null, answered: !!p.answered, answerStatus: p.answerStatus, answerType: p.answerType,
                promptVerdict: '' };
    if (p.answered) { return d; }
    let kind = '', message = '', maskedText = null;
    if (p.route === 'mcp405') { kind = 'refused'; message = MCP405_MSG; d.outcome = 'refused'; }
    else if (p.route === 'refuse') { kind = p.refuse.kind; message = p.refuse.message; d.outcome = kind; }
    else if (p.route === 'scan') {
        // Several scans: judged in order, and the first that would refuse decides. When all pass, the one reported is the
        // first that passed only by failOpen or onScanError, else the last. A scan that should have run and did not is a failure.
        const count = p.scans.length;
        let pick = 0, skipped = false, opened = -1;
        if (count > 1) {
            for (let k = 0; k < count; k++) {
                pick = k;
                if (k >= js.length) { skipped = true; break; }
                const dk = decideOne(p, js[k], cfg);
                if (!dk.passes) { break; }
                if (opened < 0 && dk.via) { opened = k; }
                if (k === count - 1 && opened >= 0) { pick = opened; }
            }
        } else if (js.length === 0) { skipped = true; }
        const dd = decideOne(p, skipped ? { status: null, body: undefined, outcome: 'failure', note: 'a scan step did not run' } : js[pick], cfg);
        let outcome = dd.outcome;
        const note = dd.note;
        d.airsStatus = dd.status === null || dd.status === undefined ? 'none' : String(dd.status);
        const ran = count > 1 ? (skipped ? pick : (monitor || (opened >= 0 && pick === opened) ? count : pick + 1)) : (skipped ? 0 : 1);
        let chars = 0;
        for (let c = 0; c < ran && c < count; c++) { chars += p.scans[c].chars; }
        d.scans = String(ran); d.chars = String(chars);
        if (isObject(dd.body)) { d.category = dd.category; d.scanId = dd.scanId; }
        d.detections = dd.dets.join(',');
        // A prompt let through without a verdict (failOpen, onScanError) is not one the reply leg may take as allowed.
        if (req) { d.promptVerdict = dd.via === 'failOpen' ? 'failed-open' : (dd.via === 'onScanError' ? 'gap-allowed' : outcome); }
        if (monitor && outcome !== 'allow') {
            const act = isObject(dd.body) ? dd.body.action : '';
            if (outcome === 'mask') { outcome = act === 'block' ? 'monitored_block' : 'mask_not_applied'; }
            else if (outcome === 'block') { outcome = act === 'allow' && !p.streamSeen ? 'mask_not_applied' : 'monitored_block'; }
            else if (outcome === 'failure') { outcome = 'failed_open'; }
            else if (outcome === 'refused') { outcome = 'gap_unenforced'; }
            else if (outcome === 'config') { outcome = 'config_unenforced'; }
        }
        if (monitor && outcome === 'allow' && p.readGap === 'monitor') { outcome = 'gap_unenforced'; }
        if (note) { d.note = p.readNote ? p.readNote + '; ' + note : note; }
        if (outcome === 'mask') {
            const out = writeBack(p, dd.maskedText);
            if (out === null) { outcome = 'block'; d.note = 'the masked text could not be written back exactly'; }
            else { d.action = 'mask'; d.body = out; d.masked = true; maskedText = dd.maskedText; }
        }
        d.outcome = outcome;
        if (outcome !== 'allow' && outcome !== 'mask') {
            kind = MONITORED[outcome] || (outcome === 'block' || outcome === 'refused' || outcome === 'config' ? outcome : 'failure');
            // a 400 about the profile names the setting that scan used: toolProfile for a tool event when it is set
            if (kind === 'config' && dd.message) { message = dd.profile && p.scans[pick] && p.scans[pick].tool && cfg.toolProfileSet ? configMessage('toolProfile') : dd.message; }
        }
    }
    if (kind) {
        const M = messages(p.leg);
        if (!message) { message = kind === 'block' ? M.block : (kind === 'refused' ? M.refused : (kind === 'config' ? M.key : M.failure)); }
        if (kind === 'block') {
            // Name what was found (airsDescriptions may change the words), then the scan id.
            const D = Object.assign({}, DESCRIPTIONS);
            if (isObject(cfg.descriptions)) { for (const k in cfg.descriptions) { if (own(cfg.descriptions, k) && typeof cfg.descriptions[k] === 'string') { put(D, k, cfg.descriptions[k]); } } }
            const seen = Object.create(null), names = [], dets = d.detections ? d.detections.split(',') : [];
            for (let i = 0; i < dets.length; i++) {
                const key = dets[i].replace(/^[a-z_]+\./, '');
                if (own(D, key) && !seen[key]) { seen[key] = true; names.push(D[key]); }
            }
            if (names.length) { message += ' ' + names.join('; ') + '.'; }
        }
        if (d.scanId) { message += ' Scan ID: ' + d.scanId + '.'; }
        d.kind = kind; d.message = message;
        if (monitor && p.route !== 'mcp405') {
            // Monitor mode: nothing the client gets changes; the decision is logged as what it would have been.
            if (!MONITORED[d.outcome]) { d.outcome = { block: 'monitored_block', failure: 'failed_open', refused: 'gap_unenforced', config: 'config_unenforced' }[kind] || 'failed_open'; }
            d.action = 'pass'; d.route = 'pass';
            d.note = (d.note ? d.note + '; ' : '') + (d.outcome === 'mask_not_applied' ? 'monitor mode: a masked copy was not applied' : 'monitor mode, not enforced: ' + message);
        } else {
            // An MCP GET stream gets 405 in monitor mode too: passed, it would hang behind the response rule (L15).
            if (monitor) { d.note = (d.note ? d.note + '; ' : '') + 'an MCP GET for an event stream is answered 405 in monitor mode too'; }
            d.action = 'refuse';
            d.refusal = refusal(p, d, cfg);
        }
    }
    if (req) {
        d.carry = { v: 1, format: p.format, stream: p.stream, mcpPath: p.mcpPath, mcpMethod: p.mcpMethod, mcpId: p.mcpId, path: p.path, model: p.model,
                    bodyModel: p.bodyModel, reqEmpty: p.reqEmpty, declared: p.declared, reqBody: p.format === 'mcp' ? p.raw : '',
                    promptContext: maskedText !== null ? maskedText : (p.promptContext || ''), promptVerdict: d.promptVerdict, txnId: p.txnId, dpTxnId: p.dpTxnId,
                    sessionId: p.sessionId, appUser: p.appUser, agentId: p.agentId, serverName: p.serverName, answered: d.action === 'refuse',
                    answerStatus: d.refusal ? d.refusal.status : 0, answerType: d.refusal ? d.refusal.contentType : '' };
    }
    return d;
}

/* ---- masking: exact write-back or nothing ----------------------------------------------------------------
 * The masked copy has the scanned text's length, with every "\n" separator in place; each segment gets its own stretch,
 * written where the segment came from, into the body's own text. Text that is never rewritten must come back untouched. */
function writeBack(p, masked) {
    const mod = FMT[p.format], sg = p.segments || { map: [] };
    if (typeof masked !== 'string' || !mod || !sg.map || !sg.map.length || sg.cut || sg.fixed || masked.length !== sg.length) { return null; }
    const cuts = [];
    for (let i = 0; i < sg.map.length; i++) {
        const m = sg.map[i];
        if (i < sg.map.length - 1 && masked.charAt(m.start + m.len) !== '\n') { return null; }
        const stretch = masked.substr(m.start, m.len);
        // What reading the escapes added may be masked only where the text it was made of is.
        if (m.from !== undefined) { const src = sg.map[m.from]; if (!same(stretch, m.orig, src.maskable ? unescaped(src.orig, masked.substr(src.start, src.len)) : null)) { return null; } continue; }
        if (!m.maskable) { if (!same(stretch, m.orig)) { return null; } continue; }
        cuts.push({ at: m.at, text: stretch });
    }
    const body = parse(p.raw);
    if (body === undefined) { return null; }
    const out = mod.writeBack(body, cuts);
    return out === null || out === undefined ? null : splice(p.raw, cuts);
}
/* Whether a stretch of the masked copy came back as it was sent, half a surrogate pair as U+FFFD (measured 17 December 2026); or,
 * with again, masked just where that is. */
function same(got, sent, again) {
    if (got === sent) { return true; }
    if (typeof sent !== 'string' || got.length !== sent.length) { return false; }
    const as = sent.replace(/[\ud800-\udfff]/gu, '\ufffd');
    if (!again || got === as) { return got === as; }
    for (let i = 0; i < got.length; i++) { if (got.charCodeAt(i) !== as.charCodeAt(i) && got.charCodeAt(i) !== again.charCodeAt(i)) { return false; } }
    return true;
}
/* The raw JSON text with the strings at these paths replaced, every other character as it came: a body written anew from its
 * parsed form would change what JavaScript can't hold (a whole number above 2^53). null when a path leads to no string, or the
 * result doesn't read back as it should. One walk along the paths; everything beside them is stepped over. */
function splice(raw, cuts) {
    const tree = { next: new Map(), text: null }, out = [];
    cuts.forEach(function (c) {
        let t = tree;
        c.at.forEach(function (k) { const key = String(k); if (!t.next.has(key)) { t.next.set(key, { next: new Map(), text: null }); } t = t.next.get(key); });
        t.text = c.text;
    });
    let i = 0, from = 0, left = cuts.length;
    function blank() { let c = raw.charCodeAt(i); while (c === 32 || c === 9 || c === 10 || c === 13) { c = raw.charCodeAt(++i); } }
    function string() { const s = i; for (i++; i < raw.length && raw.charCodeAt(i) !== 34; i++) { if (raw.charCodeAt(i) === 92) { i++; } } i++; return raw.slice(s, i); }
    function skip() {
        let depth = 0;
        do {
            const c = raw.charCodeAt(i);
            if (c === 34) { string(); } else {
                if (c === 123 || c === 91) { depth++; i++; } else if (depth && (c === 125 || c === 93)) { depth--; i++; }
                else if (!depth) { while (i < raw.length && ',]} \t\r\n'.indexOf(raw.charAt(i)) < 0) { i++; } } else { i++; }
            }
        } while (depth && i < raw.length);
    }
    function walk(t) {
        blank();
        const c = raw.charAt(i);
        if (c === '"' && t.text !== null) {
            const at = i, was = string();
            if (!same(t.text, parse(was))) { out.push(raw.slice(from, at), JSON.stringify(t.text)); from = i; }
            left--;
            return;
        }
        if ((c !== '{' && c !== '[') || !t.next.size) { skip(); return; }
        for (let n = 0, end = c === '{' ? '}' : ']'; i < raw.length; n++) {
            i++;                                                            // past the bracket, or the comma
            blank();
            if (raw.charAt(i) === end) { i++; return; }
            let key = String(n);
            if (c === '{') { key = String(parse(string())); blank(); i++; blank(); }
            if (t.next.has(key)) { walk(t.next.get(key)); } else { skip(); }
            blank();
            if (raw.charAt(i) === end) { i++; return; }
        }
    }
    walk(tree);
    if (left !== 0) { return null; }
    out.push(raw.slice(from));
    const text = out.join(''), back = parse(text);
    const good = back !== undefined && cuts.every(function (c) { let v = back; c.at.forEach(function (k) { v = v === null || v === undefined ? undefined : v[k]; }); return typeof v === 'string' && same(c.text, v); });
    return good ? text : null;
}

/* ---- the refusal -------------------------------------------------------------------------------------------------------
 * LLM clients: HTTP 200 in the client's own format, so its SDK reads it as a normal reply (blockStatus can force a
 * status for a client that doesn't stream). An endpoint the readers don't know: HTTP 403, an OpenAI-style error. MCP: a
 * JSON-RPC error with the request id as sent, -32001 for a block or content that can't be inspected, -32003 for a
 * scanner failure or a configuration problem. A streaming client (SSE or AWS event stream) gets streaming: true and
 * the refusal's JSON body (json), for airs-streams.js to write in its stream; a Gemini JSON-array client gets the array here. */
const REASONS = { 200: 'OK', 400: 'Bad Request', 403: 'Forbidden', 405: 'Method Not Allowed', 500: 'Internal Server Error', 503: 'Service Unavailable' };
function streamTypeOf(p) {
    const s = p.stream;
    if (s === 'bedrock-stream') { return 'eventstream'; }
    if (s === 'gemini-array') { return 'json-array'; }
    if (s === 'body' || s === 'gemini-sse' || s === 'rawpredict') { return 'sse'; }
    if (p.leg === 'response' && p.streamSeen) { return p.streamedAs === 'eventstream' ? 'eventstream' : 'sse'; }
    return '';
}
function refusal(p, d, cfg) {
    const kind = d.kind || 'failure', message = d.message || messages(p.leg).failure;
    const headers = { 'x-airs-blocked': 'true', 'x-airs-kind': kind };
    if (d.category) { headers['x-airs-category'] = d.category; }
    if (d.scanId) { headers['x-airs-scan-id'] = d.scanId; }
    let status, type = 'application/json', body = null, json = null, streaming = false, stream = '';
    // The model a refusal names: on Bedrock the path's model id (the one Bedrock reads), else the request's; airs-streams.js
    // takes it for a stream.
    const model = p.format === 'bedrock-converse' || p.format === 'bedrock-invoke' ? (p.model || p.bodyModel) : p.bodyModel;
    if (p.format === 'mcp' || p.route === 'mcp405') {
        const ecode = kind === 'failure' || kind === 'config' ? -32003 : -32001, rb = p.reqBody;
        if (isArray(rb)) {
            // A batch: one error per member that has a method and an id, in the batch's order.
            const errs = [];
            for (let b = 0; b < rb.length; b++) { if (isObject(rb[b]) && rb[b].method !== undefined && rb[b].id !== undefined) { errs.push({ jsonrpc: '2.0', id: rb[b].id, error: { code: ecode, message: message } }); } }
            json = errs.length ? errs : { jsonrpc: '2.0', id: null, error: { code: ecode, message: message } };
            status = errs.length ? 200 : (ecode === -32003 ? 503 : 403);
        } else {
            // Only a request is answered by its id: a client's reply carries the server's id.
            const mid = isObject(rb) && rb.method === undefined ? '' : p.mcpId;
            let id = mid === '' || mid === 'null' ? null : parse(mid);
            if (id === undefined) { id = null; }
            json = { jsonrpc: '2.0', id: id, error: { code: ecode, message: message } };
            status = p.route === 'mcp405' ? 405 : (id !== null ? 200 : (ecode === -32003 ? 503 : 403));   // no id to answer: the status says it
        }
        if (p.route === 'mcp405') { headers.Allow = 'POST, DELETE'; }
        body = JSON.stringify(json);
    } else {
        const mod = FMT[p.format];
        if (!mod || !mod.refusal) {
            json = { error: { message: message, type: 'prisma_airs_' + kind, param: null, code: 'prisma_airs_' + kind } };
            status = 403; body = JSON.stringify(json);
        } else {
            const r = mod.refusal(kind, message, { leg: p.leg, kind: kind, model: model });
            const st = streamTypeOf(p);
            json = r.json;
            if (st === 'json-array') { json = [json]; status = 200; body = JSON.stringify(json); }
            else if (st) { streaming = true; stream = st; status = 200; type = st === 'eventstream' ? EVENTSTREAM_TYPE : 'text/event-stream'; }
            else { status = cfg.blockMode !== 'native' ? parseInt(cfg.blockMode, 10) : r.code; body = JSON.stringify(json); }
        }
    }
    headers['Content-Type'] = type;
    return { status: status, reason: REASONS[status] || 'Blocked', headers: headers, contentType: type, body: body, json: json,
             streaming: streaming, stream: stream, format: p.format, kind: kind, message: message, model: model };
}

/* ---- the log line: one per leg; never the scanned text, a credential, the profile, the session id, or any header value
 * but the transaction id. */
function logLine(p, d, ms) {
    const note = d.note || (p.route === 'refuse' && p.refuse ? p.refuse.message : '');
    return { v: VERSION, leg: p.leg, mode: d.mode || p.mode || 'enforce', format: p.format, route: d.route, stream: d.stream, outcome: d.outcome,
             kind: d.kind, detections: d.detections, scan_id: d.scanId, airs_status: d.airsStatus, transaction_id: p.txnId, dp_transaction_id: p.dpTxnId, chars: d.chars,
             scans: d.scans, masked: d.masked, ms: typeof ms === 'number' ? ms : Date.now() - p.t0, note: note };
}

/* The answer when a step of the glue itself fails (an exception): HTTP 503, plain JSON, kind failure. Nothing passes. */
const BACKSTOP_BODY = JSON.stringify({ error: { message: 'Prisma AIRS could not complete its check, so this was not passed on.', type: 'prisma_airs_unavailable', code: 'prisma_airs_unavailable' } });
const BACKSTOP = { status: 503, reason: 'Service Unavailable', contentType: 'application/json', body: BACKSTOP_BODY,
                   headers: { 'x-airs-blocked': 'true', 'x-airs-kind': 'failure', 'Content-Type': 'application/json' } };

module.exports = {
    settings: settings, detect: detect, requestLeg: requestLeg, responseLeg: responseLeg, scanBody: scanBody, judge: judge, passes: passes,
    decide: decide, writeBack: writeBack, refusal: refusal, logLine: logLine,
    // constants and context-free helpers, for the glue and the tests
    VERSION: VERSION, FORMATS: FORMATS, SCAN_TIMEOUT_S: SCAN_TIMEOUT_S, MAX_BODY: MAX_BODY, SLOTS: SLOTS, BACKSTOP: BACKSTOP,
    lib: { trimEnd: trimEnd, bytesRule: bytesRule, slotText: slotText, jsonText: jsonText, duplicateKey: duplicateKey, caseTwin: caseTwin, foldName: foldName, firstId: firstId, idText: idText,
           parseUri: parseUri, formatByPath: formatByPath, b64Bytes: b64Bytes, utf8: utf8, hdr: hdr }
};
