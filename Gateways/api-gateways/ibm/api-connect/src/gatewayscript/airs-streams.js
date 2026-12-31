'use strict';
/*
 * airs-streams.js: streamed replies for the Prisma AIRS integration on DataPower.
 *
 * DataPower hands the response rule a streamed reply whole (L8), so a stream is read in one piece here: an AWS event
 * stream (Bedrock) or a Server-Sent Events stream becomes the JSON reply the same call without streaming would get, and
 * the JSON readers scan that. A refusal goes back in the client's own stream format. An allowed reply is never
 * rewritten: the caller passes its original bytes on.
 *
 * Formats: openai-chat, anthropic, gemini, openai-responses and mcp stream as Server-Sent Events; bedrock-converse and
 * bedrock-invoke as AWS event streams. Stream kinds: sse, eventstream, and json-array (Gemini without alt=sse); when no
 * kind is given, the Content-Type names it.
 *
 * CommonJS, plain JavaScript (L2), Buffer only: no DataPower module, no Node-only module and no zlib (L11b), so the
 * same file runs in GatewayScript and in Node (the tests). Strict mode, and safe with frozen built-in prototypes
 * (GatewayScript): a member taken from a stream is always defined (put), never assigned; no eval, no new
 * Function, no globalThis.
 */

module.exports = {
    crc32,          // CRC32 of bytes (or of bytes[start, end)), IEEE polynomial: the same number zlib.crc32 gives
    decode,         // AWS event stream bytes -> [{headers, types, payload}]; throws an Error whose code is cut, prelude-crc, message-crc, length, header or input
    encode,         // [{headers, types?, payload}] -> AWS event stream bytes, both CRCs written
    parse,          // Server-Sent Events (text or bytes) -> [{event, data, id}], by the HTML spec's rules
    assembleReply,  // (format, streamKind, bytes, contentType[, {duplicateKey}]) -> {json} | {unreadable: reason} | {exception: {type, message, before, said}}
    refusalStream,  // (format, text, meta) -> {contentType, body: Buffer}, a refusal as the client's stream; null for a format with none
    foldName        // a member name folded as airs-core.js folds it (the tests compare the two)
};

const SSE_TYPE = 'text/event-stream';
const ES_TYPE = 'application/vnd.amazon.eventstream';
const JSON_TYPE = 'application/json';
const PRELUDE = 12;                       // total length, headers length, prelude CRC
const MIN_FRAME = 16;                     // a prelude and a message CRC, with no headers and no payload
const MAX_FRAME = 16 * 1024 * 1024;       // the AWS SDKs' limit for one message
const MAX_HEADERS = 128 * 1024;           // and for its headers
const MAX_STREAM = 10485760;              // a longer stream is not read: the core's MAX_BODY, in characters (bytes for an event stream)
const TWO32 = 4294967296;

/* ---- small helpers ------------------------------------------------------------------------------------------------ */

function isObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
function get(o, k) { return o !== null && typeof o === 'object' && own(o, k) ? o[k] : undefined; }
// Sets a member by defining it, so a member named __proto__ stays a member and never becomes the prototype.
function put(o, k, v) { Object.defineProperty(o, k, { value: v, writable: true, enumerable: true, configurable: true }); return v; }
function copy(v) { return v === undefined ? undefined : JSON.parse(JSON.stringify(v)); }
function str(v) { return typeof v === 'string' ? v : ''; }
function sorted(map) { return Array.from(map.keys()).sort((a, b) => a - b); }
function unreadable(reason) { const e = new Error(reason); e.airsUnreadable = true; throw e; }
// The core's duplicate-key walker (text -> the key named twice, or null), set by assembleReply for the one synchronous
// call it makes: JSON.parse keeps a key's last copy, so each event's text is checked before it is read.
let dupCheck = null;
function checkedJson(text, notJson, label) {
    let v;
    try { v = JSON.parse(longAsText(text)); } catch (e) { return unreadable(notJson); }
    if (dupCheck !== null && dupCheck(text) !== null) { unreadable(label + ' has duplicate JSON keys'); }
    return v;
}
// JSON.parse rounds a whole number above 2^53. What is put together here is only for the scan (the client gets the stream's
// own bytes), so such a number goes in as a text of the digits that were sent.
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
function index(v, what) {
    if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > 1000000) { unreadable(what + ' is not a whole number, or too large a one'); }
    return v;
}
// Letter case. A client that matches member names without case (Go's encoding/json, ASP.NET's case-insensitive binding)
// reads Delta as delta, so where a reader looks a member up by name and that exact name is absent, a member whose name
// folds to it makes the stream unreadable. The fold is airs-core.js's: ASCII letters to lower case, U+017F to s, U+212A
// to k, U+0130 and U+0131 to i. Its own check needs no walker passed in.
const FOLDS = /[A-Z\u017F\u212A\u0130\u0131]/g;
function foldChar(ch) {
    if (ch === '\u017F') { return 's'; }
    if (ch === '\u212A') { return 'k'; }
    if (ch === '\u0130' || ch === '\u0131') { return 'i'; }
    return String.fromCharCode(ch.charCodeAt(0) + 32);                   // A-Z
}
function foldName(k) { return String(k).replace(FOLDS, foldChar); }
// A member name for a reason: printable ASCII, any other character as a \u escape.
function printable(k) { return k.replace(/[^\x20-\x7E]/g, c => '\\u' + ('000' + c.charCodeAt(0).toString(16)).slice(-4)); }
// The names a reader looks up in o: none may be there only in another letter case.
function known(o, names, where) {
    if (!isObject(o)) { return; }
    let byFold = null;
    for (const name of names) {
        if (own(o, name)) { continue; }
        if (byFold === null) { byFold = new Map(); for (const k of Object.keys(o)) { byFold.set(foldName(k), k); } }
        const k = byFold.get(foldName(name));
        if (k !== undefined) { unreadable(where + ': a member name differs only in letter case: ' + printable(k)); }
    }
}
function asBytes(x) {
    if (Buffer.isBuffer(x)) { return x; }
    if (x instanceof Uint8Array) { return Buffer.from(x.buffer, x.byteOffset, x.byteLength); }
    const e = new Error('the stream must be given as bytes (a Buffer)');
    e.code = 'input';
    throw e;
}
// Adds a later piece of a value to the value so far, which is this reader's own copy. Lists grow at their end, objects
// member by member. Text goes on in 'delta' mode (fragments of one value); in 'snapshot' mode a later copy of the whole
// value takes the earlier one's place only when it holds it, so no text is lost. Two kinds of value are both kept.
function merge(old, v, mode) {
    if (v === undefined || v === null) { return old; }
    if (old === undefined || old === null) { return copy(v); }
    if (Array.isArray(old)) {
        if (mode === 'delta' && !Array.isArray(v)) {                        // a piece of another kind than what came first: its text goes on joining
            if (typeof v === 'string' && typeof old[old.length - 1] === 'string') { old[old.length - 1] += v; return old; }
            if (bare(v)) { return old; }
        }
        for (const x of Array.isArray(v) ? v : [v]) { if (mode !== 'delta' || !joinPiece(old[old.length - 1], x)) { old.push(copy(x)); } }
        return old;
    }
    if (isObject(old) && isObject(v)) {
        for (const k of Object.keys(v)) {
            if (mode === 'delta' && FIXED.has(k) && get(old, k) === v[k]) { continue; }       // the same type or name in every piece
            put(old, k, merge(get(old, k), v[k], mode));
        }
        return old;
    }
    if (typeof old === 'string' && typeof v === 'string') { return mode === 'delta' ? old + v : holding(old, v); }
    if (bare(v)) { return old; }                                           // first: the piece is small, the value so far may be large
    return bare(old) ? copy(v) : [old].concat(copy(v));
}
// Two copies of one text: the one that holds the other, else both, one after the other, on lines of their own where a number
// would stick to what stands beside it.
function holds(a, b) { return a === b || (b.length > a.length && b.slice(0, a.length) === a); }
function holding(a, b) { return holds(a, b) ? b : a + (glues(a, b) ? '\n' : '') + b; }
// Whether a number at the end of a, or at the start of b, would run into a letter or a digit, and read as another one.
function glues(a, b) { const e = a.slice(-1), s = b.slice(0, 1); return /\w/.test(e) && /\w/.test(s) && (/\d/.test(e) || /\d/.test(s)); }
// Texts that came one after another under one name. They may be pieces of one text or texts of their own (a progress note in
// every event), and nothing says which: joined they are the first, and lines() gives them apart when a number would stick.
function pieces() {
    const all = [];
    let stuck = false;
    return { add: v => { stuck = stuck || (all.length > 0 && glues(all[all.length - 1], v)); all.push(v); }, lines: () => (stuck ? all.join('\n') : '') };
}
// A list entry that goes on with the last one (a reasoning detail, a thinking part): every member the piece has is the
// same there, but for its text, which is joined. False when it doesn't, and then nothing was changed.
const FIXED = new Set(['type', 'id', 'index', 'format', 'object', 'role', 'name', 'status']);
const PIECES = new Set(['text', 'thinking', 'summary', 'refusal', 'data', 'transcript']);
function joinPiece(last, piece) {
    if (!isObject(last) || !isObject(piece)) { return false; }
    const grow = [];
    for (const k of Object.keys(piece)) {
        const a = get(last, k), b = piece[k];
        if (PIECES.has(k) && ((typeof a === 'string' && typeof b === 'string') || (Array.isArray(a) && Array.isArray(b)))) { grow.push(k); }
        else if (a !== b && (a === undefined || JSON.stringify(a) !== JSON.stringify(b))) { return false; }
    }
    if (!grow.length) { return false; }
    for (const k of grow) { put(last, k, merge(last[k], piece[k], 'delta')); }
    return true;
}
// Whether a value holds no text: numbers (but a payment card's), flags, blank strings, and objects of these under plain
// names (counters). A member's own name can be text too: empty() says whether neither holds any.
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
function bare(v) {
    if (typeof v === 'string') { return !/\S/.test(v); }
    if (typeof v === 'number') { return !cardNumber(v); }
    if (Array.isArray(v)) { return v.every(bare); }
    return !isObject(v) || Object.keys(v).every(k => plainName(k) && bare(v[k]));
}
// What stands where a list should, as a list's first entry; nothing when it holds no text.
function listOf(v) { return bare(v) ? [] : [v]; }
function empty(name, v) { return plainName(name) && bare(v === undefined ? null : v); }
// A place for a word of the API's (an id, a kind, a role, a count, a signature, padding) holds one when nothing in it has white
// space or is outside ASCII, as in airs-core.js: anything else there is text, and is kept like any other.
const WORDS = new Set(['type', 'id', 'index', 'object', 'created', 'model', 'system_fingerprint', 'service_tier', 'finish_reason', 'role', 'usage', 'sequence_number', 'item_id',
                       'output_index', 'content_index', 'summary_index', 'annotation_index', 'response_id', 'event_id', 'contentBlockIndex', 'stopReason', 'metrics', 'performanceConfig',
                       'serviceTier', 'partial_image_index', 'output_format', 'background', 'quality', 'size', 'status', 'created_at', 'completed_at']);
function words(v) {
    if (typeof v === 'string') { return /^[\x21-\x7E]*$/.test(v.trim()) && !longCard(v); }
    if (typeof v === 'number') { return !cardNumber(v); }
    if (Array.isArray(v)) { return v.filter(x => typeof x === 'string').length < 2 && v.every(words); }      // several words are a text
    return !isObject(v) || Object.keys(v).every(k => plainName(k) && words(v[k]));
}
// A kind named in a reason, which goes to the client and the log: only when it is a word.
function label(t) { return typeof t === 'string' && plainName(t) ? t : 'unknown'; }
// Adds a piece of member k to o: text goes on, and a name that is a sentence is kept beside a null too.
function grow(o, k, v) {
    if (v === null || v === undefined) { if (!empty(k, v) && !own(o, k)) { put(o, k, null); } return; }
    put(o, k, merge(get(o, k), v, 'delta'));
}
/* What a stream's events carry beside the parts their reader puts together: members and whole events of a kind added
 * later, or a backend's own. They go into the JSON under their own names (whole events under other_events, by type), where
 * the core scans them. Text in pieces is joined; a value that comes again (a provider's name in every chunk, a list
 * repeated in full) is kept once. */
const PADDING = ['p', 'obfuscation'];
function padding(k, v) { return PADDING.indexOf(k) >= 0 && typeof v === 'string' && words(v); }
// Adds a value to the JSON under its own name, or with other_ before it when the name holds something already.
function beside(o, name, v) { let k = name; while (!bare(get(o, k))) { k = 'other_' + k; } put(o, k, v); }
function leftovers() {
    const names = new Map(), events = new Map();
    function add(name, v) {
        if (typeof v === 'string' && plainName(name) ? v === '' : empty(name, v)) { return; }       // a blank piece may stand between two words
        let e = names.get(name);
        if (!e) { e = { text: null, first: null, same: true, seen: new Set(), list: [], apart: pieces() }; names.set(name, e); }
        if (typeof v === 'string') {
            e.apart.add(v);
            if (e.text === null) { e.text = e.first = v; } else { e.same = e.same && v === e.first; e.text = e.same || !holds(e.text, v) ? e.text + v : v; }
            return;
        }
        const key = JSON.stringify(v === undefined ? null : v, (k, x) => (typeof x === 'number' && !cardNumber(x) ? 0 : x));
        if (!e.seen.has(key)) { e.seen.add(key); e.list.push(v === undefined ? null : copy(v)); }
    }
    const members = (o, known) => { for (const k of Object.keys(o)) { if ((known.has(k) ? WORDS.has(k) && !words(o[k]) : !padding(k, o[k]))) { add(k, o[k]); } } };
    // Writes a member that a later event may write again: what the earlier one said, if more than a word, is kept.
    const replace = (o, k, v) => { const old = get(o, k); if (old !== undefined && old !== null && !words(old)) { add(k, old); } put(o, k, v); };
    const event = (type, o, known) => {
        if (!events.has(type)) { events.set(type, leftovers()); }
        events.get(type).members(o, known);
    };
    function into(o) {
        names.forEach((e, name) => {
            const apart = e.same ? '' : e.apart.lines(), all = (e.text === null || empty(name, e.text) ? [] : [e.same ? e.first : e.text]).concat(apart === '' ? [] : [apart], e.list);
            if (all.length) { beside(o, name, all.length === 1 ? all[0] : all); }
        });
        const others = {};
        events.forEach((e, type) => { const v = e.into({}); if (Object.keys(v).length) { put(others, type, v); } });
        if (Object.keys(others).length) { beside(o, 'other_events', others); }
        return o;
    }
    return { add, members, event, replace, into };
}
// Every text in a value, but for ids and the like (where they are words); and whether a value says something that is not among them.
const ROLES = new Set(['user', 'assistant', 'system', 'developer', 'tool', 'function', 'model']);
function about(k, v) { return IDS.has(k) && (k === 'role' ? ROLES.has(v) || bare(v) : words(v)); }
const IDS = new Set(['type', 'id', 'index', 'status', 'object', 'role', 'phase', 'call_id', 'item_id', 'encrypted_content']);
// The members of a Responses reply that repeat the request's settings, and its output, which is read item by item.
const SETTINGS_BACK = new Set(['output', 'background', 'billing', 'conversation', 'incomplete_details', 'instructions', 'max_output_tokens', 'max_tool_calls', 'metadata', 'parallel_tool_calls',
                               'previous_response_id', 'prompt', 'prompt_cache_key', 'prompt_cache_options', 'prompt_cache_retention', 'reasoning', 'safety_identifier', 'store', 'temperature', 'text',
                               'tool_choice', 'tools', 'top_logprobs', 'top_p', 'truncation', 'user', 'context_management', 'content_filters', 'frequency_penalty', 'presence_penalty']);
function texts(v, seen) {
    if (typeof v === 'string') { seen.add(v); }
    else if (typeof v === 'number') { if (cardNumber(v)) { seen.add(String(v)); } }
    else if (Array.isArray(v)) { for (const x of v) { texts(x, seen); } }
    else if (isObject(v)) { for (const k of Object.keys(v)) { if (!plainName(k)) { seen.add(k); } if (k !== 'logprobs' && !about(k, v[k])) { texts(v[k], seen); } } }      // no scan reads log probabilities
    return seen;
}
function saysMore(v, seen) {
    if (typeof v === 'string') { return /\S/.test(v) && !seen.has(v); }
    if (typeof v === 'number') { return cardNumber(v) && !seen.has(String(v)); }
    if (Array.isArray(v)) { return v.some(x => saysMore(x, seen)); }
    return isObject(v) && Object.keys(v).some(k => (!plainName(k) && !seen.has(k)) || (k !== 'logprobs' && !about(k, v[k]) && saysMore(v[k], seen)));
}

/* ---- CRC32 -------------------------------------------------------------------------------------------------------- */

const CRC_TABLE = (() => {
    const t = new Int32Array(256);
    for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) { c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1); }
        t[n] = c;
    }
    return t;
})();

function crc32(bytes, start, end) {
    const b = typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : asBytes(bytes);
    const s = start === undefined ? 0 : start, e = end === undefined ? b.length : end;
    let c = -1;
    for (let i = s; i < e; i++) { c = CRC_TABLE[(c ^ b[i]) & 0xFF] ^ (c >>> 8); }
    return (c ^ -1) >>> 0;
}

/* ---- AWS event stream: decode --------------------------------------------------------------------------------------
 * One message: total length (4 bytes), headers length (4), CRC32 of those 8 bytes, the headers, the payload, and a
 * CRC32 of everything before it. Numbers are big-endian. Each header: name length (1), name, value type (1), value. */

function frameError(code, n, at, text) {
    const e = new Error('frame ' + n + ' at byte ' + at + ': ' + text);
    e.code = code;
    e.frame = n;
    e.offset = at;
    return e;
}
function hex32(v) { return '0x' + ('0000000' + v.toString(16)).slice(-8); }
function u16(b, i) { return (b[i] << 8) | b[i + 1]; }
function u32(b, i) { return b[i] * 0x1000000 + ((b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]); }
function i32(b, i) { return (b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]; }
// A signed 64-bit value: a number when it is exact as one, else a BigInt where the runtime has them, else null.
function int64(b, i) {
    const hi = i32(b, i), lo = u32(b, i + 4), v = hi * TWO32 + lo;
    if (Number.isSafeInteger(v)) { return v; }
    if (typeof BigInt === 'function') { return BigInt(hi) * BigInt(TWO32) + BigInt(lo); }
    return null;
}
// Text only when the bytes are valid UTF-8 (they decode and encode back to the same bytes), else null.
function utf8(b, s, e) {
    const text = b.toString('utf8', s, e), back = Buffer.from(text, 'utf8');
    if (back.length !== e - s) { return null; }
    for (let i = 0; i < back.length; i++) { if (back[i] !== b[s + i]) { return null; } }
    return text;
}
function uuidText(b, p) {
    const h = b.toString('hex', p, p + 16);
    return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
}

function decode(input) {
    const b = asBytes(input), frames = [];
    let at = 0, n = 0;
    while (at < b.length) {
        const left = b.length - at;
        if (left < PRELUDE) { throw frameError('cut', n, at, 'the stream ends inside the prelude (' + left + ' of 12 bytes)'); }
        // The prelude CRC comes first: until it holds, the lengths can't be trusted.
        const total = u32(b, at), hlen = u32(b, at + 4), said = u32(b, at + 8), got = crc32(b, at, at + 8);
        if (said !== got) { throw frameError('prelude-crc', n, at, 'bad prelude CRC32: the frame says ' + hex32(said) + ', its bytes give ' + hex32(got)); }
        if (total < MIN_FRAME) { throw frameError('length', n, at, 'total length ' + total + ' is below the 16-byte minimum'); }
        if (total > MAX_FRAME) { throw frameError('length', n, at, 'total length ' + total + ' is above the 16 MiB limit'); }
        if (hlen > MAX_HEADERS) { throw frameError('length', n, at, 'headers length ' + hlen + ' is above the 128 KiB limit'); }
        if (hlen > total - MIN_FRAME) { throw frameError('length', n, at, 'headers length ' + hlen + ' does not fit in total length ' + total); }
        if (left < total) { throw frameError('cut', n, at, 'the stream ends inside the frame (' + left + ' of ' + total + ' bytes)'); }
        const end = at + total, mclaim = u32(b, end - 4), mgot = crc32(b, at, end - 4);
        if (mclaim !== mgot) { throw frameError('message-crc', n, at, 'bad message CRC32: the frame says ' + hex32(mclaim) + ', its bytes give ' + hex32(mgot)); }
        const h = readHeaders(b, at + PRELUDE, at + PRELUDE + hlen, n, at);
        frames.push({ headers: h.headers, types: h.types, payload: b.slice(at + PRELUDE + hlen, end - 4) });
        at = end;
        n++;
    }
    return frames;
}

function readHeaders(b, start, end, n, at) {
    const headers = {}, types = {};
    const bad = text => frameError('header', n, at, text);
    let p = start, k = 0;
    while (p < end) {
        const nl = b[p];
        if (nl === 0) { throw bad('header ' + k + ' has an empty name'); }
        if (p + 1 + nl > end) { throw bad('header ' + k + '\'s name runs past the headers'); }
        const name = utf8(b, p + 1, p + 1 + nl);
        if (name === null) { throw bad('header ' + k + '\'s name is not UTF-8'); }
        p += 1 + nl;
        if (p >= end) { throw bad('header ' + name + ' has no value type'); }
        const t = b[p++];
        const need = len => { if (p + len > end) { throw bad('header ' + name + '\'s value runs past the headers'); } };
        let v;
        switch (t) {
            case 0: v = true; break;
            case 1: v = false; break;
            case 2: need(1); v = b[p] > 127 ? b[p] - 256 : b[p]; p += 1; break;
            case 3: need(2); v = u16(b, p); if (v > 32767) { v -= 65536; } p += 2; break;
            case 4: need(4); v = i32(b, p); p += 4; break;
            case 5:
                need(8); v = int64(b, p);
                if (v === null) { throw bad('header ' + name + ' holds a long this runtime can\'t hold exactly'); }
                p += 8; break;
            case 6: case 7: {
                need(2);
                const len = u16(b, p);
                p += 2;
                need(len);
                if (t === 6) { v = b.slice(p, p + len); }
                else {
                    v = utf8(b, p, p + len);
                    if (v === null) { throw bad('header ' + name + '\'s string is not UTF-8'); }
                }
                p += len; break;
            }
            case 8:
                need(8); v = int64(b, p);
                if (typeof v !== 'number' || Math.abs(v) > 8.64e15) { throw bad('header ' + name + '\'s timestamp is out of range'); }
                v = new Date(v); p += 8; break;
            case 9: need(16); v = uuidText(b, p); p += 16; break;
            default: throw bad('header ' + name + ' has an unknown value type ' + t);
        }
        // Two copies of a header could be read differently by the client and by the scan.
        if (own(headers, name)) { throw bad('header ' + name + ' appears twice'); }
        put(headers, name, v);
        put(types, name, t);
        k++;
    }
    return { headers, types };
}

/* ---- AWS event stream: encode -------------------------------------------------------------------------------------- */

const TYPE_NAMES = { boolean: 0, byte: 2, short: 3, integer: 4, long: 5, bytes: 6, string: 7, timestamp: 8, uuid: 9 };

function encode(frames) {
    if (!Array.isArray(frames)) { throw new Error('encode takes a list of frames'); }
    return Buffer.concat(frames.map(encodeFrame));
}

function be32(v) { return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]; }

function encodeFrame(f, n) {
    if (!isObject(f)) { throw new Error('frame ' + n + ' is not an object'); }
    const headers = isObject(f.headers) ? f.headers : {}, types = isObject(f.types) ? f.types : {};
    const hb = Buffer.concat(Object.keys(headers).map(name => encodeHeader(name, headers[name], get(types, name), n)));
    const payload = payloadBytes(f.payload, n);
    const total = PRELUDE + hb.length + payload.length + 4;
    if (hb.length > MAX_HEADERS) { throw new Error('frame ' + n + ': its headers are above the 128 KiB limit'); }
    if (total > MAX_FRAME) { throw new Error('frame ' + n + ': it is above the 16 MiB limit'); }
    const prelude = Buffer.from(be32(total).concat(be32(hb.length)));
    const body = Buffer.concat([prelude, Buffer.from(be32(crc32(prelude))), hb, payload]);
    return Buffer.concat([body, Buffer.from(be32(crc32(body)))]);
}

function payloadBytes(p, n) {
    if (p === undefined || p === null) { return Buffer.from([]); }
    if (typeof p === 'string') { return Buffer.from(p, 'utf8'); }
    if (p instanceof Uint8Array) { return asBytes(p); }
    if (typeof p === 'object') { return Buffer.from(JSON.stringify(p), 'utf8'); }
    throw new Error('frame ' + n + ': a payload is bytes, text or a JSON value');
}

// The value type a header gets when the frame names none.
function typeOf(v, where) {
    if (typeof v === 'boolean') { return v ? 0 : 1; }
    if (typeof v === 'string') { return 7; }
    if (v instanceof Uint8Array) { return 6; }
    if (v instanceof Date) { return 8; }
    if (typeof v === 'bigint') { return 5; }
    if (typeof v === 'number' && Number.isInteger(v)) { return v >= -2147483648 && v <= 2147483647 ? 4 : 5; }
    throw new Error(where + ': no header type holds this value');
}
function intIn(v, lo, hi, where) {
    if (typeof v !== 'number' || !Number.isInteger(v) || v < lo || v > hi) { throw new Error(where + ': needs a whole number from ' + lo + ' to ' + hi); }
    return v;
}
function int64Bytes(v, where) {
    let hi, lo;
    if (typeof v === 'bigint') {
        if (BigInt.asIntN(64, v) !== v) { throw new Error(where + ': a long holds 64 bits'); }
        const u = BigInt.asUintN(64, v), w = BigInt(TWO32);
        hi = Number(u / w);
        lo = Number(u % w);
    } else if (typeof v === 'number' && Number.isSafeInteger(v)) {
        hi = Math.floor(v / TWO32);
        lo = v - hi * TWO32;
        hi = hi >>> 0;                                                   // two's complement of the high word
    } else {
        throw new Error(where + ': a long needs a whole number (a BigInt beyond 2^53)');
    }
    return be32(hi).concat(be32(lo));
}
function uuidBytes(v, where) {
    if (v instanceof Uint8Array && v.length === 16) { return asBytes(v); }
    const h = typeof v === 'string' ? v.replace(/-/g, '') : '';
    if (!/^[0-9a-fA-F]{32}$/.test(h)) { throw new Error(where + ': a UUID needs 16 bytes or 32 hex digits'); }
    return Buffer.from(h, 'hex');
}

function encodeHeader(name, value, type, n) {
    const where = 'frame ' + n + ', header ' + name;
    const nb = Buffer.from(name, 'utf8');
    if (nb.length === 0 || nb.length > 255) { throw new Error(where + ': a name is 1 to 255 bytes'); }
    let t = type;
    if (typeof t === 'string') {
        if (!own(TYPE_NAMES, t)) { throw new Error(where + ': unknown type ' + t); }
        t = TYPE_NAMES[t];
    }
    if (t === undefined || t === null) { t = typeOf(value, where); }
    if (typeof t !== 'number' || !Number.isInteger(t) || t < 0 || t > 9) { throw new Error(where + ': unknown type ' + type); }
    let vb;
    switch (t) {
        case 0: case 1:
            if (typeof value !== 'boolean') { throw new Error(where + ': a boolean header holds true or false'); }
            if (typeof type === 'number' && (type === 0) !== value) { throw new Error(where + ': type ' + type + ' does not hold ' + value); }
            t = value ? 0 : 1;
            vb = Buffer.from([]);
            break;
        case 2: vb = Buffer.from([intIn(value, -128, 127, where) & 255]); break;
        case 3: { const v = intIn(value, -32768, 32767, where); vb = Buffer.from([(v >> 8) & 255, v & 255]); break; }
        case 4: vb = Buffer.from(be32(intIn(value, -2147483648, 2147483647, where) >>> 0)); break;
        case 5: vb = Buffer.from(int64Bytes(value, where)); break;
        case 6: case 7: {
            let bytes;
            if (t === 6) {
                if (!(value instanceof Uint8Array)) { throw new Error(where + ': a byte array header holds bytes'); }
                bytes = asBytes(value);
            } else {
                if (typeof value !== 'string') { throw new Error(where + ': a string header holds text'); }
                bytes = Buffer.from(value, 'utf8');
            }
            if (bytes.length > 65535) { throw new Error(where + ': a value is at most 65535 bytes'); }
            vb = Buffer.concat([Buffer.from([bytes.length >> 8, bytes.length & 255]), bytes]);
            break;
        }
        case 8: {
            const ms = value instanceof Date ? value.getTime() : value;
            if (typeof ms !== 'number' || !Number.isSafeInteger(ms)) { throw new Error(where + ': a timestamp is a Date or whole milliseconds'); }
            vb = Buffer.from(int64Bytes(ms, where));
            break;
        }
        default: vb = uuidBytes(value, where); break;   // 9
    }
    return Buffer.concat([Buffer.from([nb.length]), nb, Buffer.from([t]), vb]);
}

/* ---- Server-Sent Events --------------------------------------------------------------------------------------------
 * The HTML spec's parsing rules: one leading byte order mark dropped; lines end with CRLF, LF or CR; a line starting
 * with a colon is a comment; "field: value" loses one space after the colon; data lines join with "\n"; a blank line
 * ends an event, which is dispatched only if it had a data line; the last event ID carries over to later events, and
 * an id holding NUL is ignored; an event with no event field is a "message". One rule differs: a final event with no
 * blank line after it is kept, because reading more never lets text pass unscanned. */

function parse(input) {
    let s = typeof input === 'string' ? input : asBytes(input).toString('utf8');
    if (s.charCodeAt(0) === 0xFEFF) { s = s.slice(1); }
    const out = [];
    let data = '', type = '', lastId = '';
    const dispatch = () => {
        if (data !== '') { out.push({ event: type === '' ? 'message' : type, data: data.slice(0, -1), id: lastId }); }
        data = '';
        type = '';
    };
    for (const line of s.split(/\r\n|\r|\n/)) {
        if (line === '') { dispatch(); continue; }
        if (line.charCodeAt(0) === 58) { continue; }                     // ':' a comment
        const c = line.indexOf(':');
        const field = c < 0 ? line : line.slice(0, c);
        let value = c < 0 ? '' : line.slice(c + 1);
        if (value.charCodeAt(0) === 32) { value = value.slice(1); }
        if (field === 'data') { data += value + '\n'; }
        else if (field === 'event') { type = value; }
        else if (field === 'id') { if (value.indexOf('\u0000') < 0) { lastId = value; } }
        // retry and every other field: ignored, as the spec says
    }
    dispatch();
    return out;
}

/* ---- assembling a whole streamed reply -----------------------------------------------------------------------------
 * Each reader returns the JSON reply a call without streaming would get. A stream that can't be read whole is
 * unreadable, never an empty reply. An exception or error event ends the stream: it comes back with the JSON of what came
 * before it and what the event itself said (said), both for the scan; anything after it (content no SDK reads, though a raw
 * client still gets it) is unreadable. */

const KIND_TYPES = { sse: SSE_TYPE, eventstream: ES_TYPE, 'json-array': JSON_TYPE };
const KIND_NAMES = { sse: 'Server-Sent Events', eventstream: 'an AWS event stream', 'json-array': 'a JSON array' };
const READERS = {
    'openai-chat': { sse: chatStream },
    'anthropic': { sse: anthropicStream },
    'gemini': { sse: geminiStream, 'json-array': geminiArray },
    'openai-responses': { sse: responsesStream },
    'mcp': { sse: mcpStream },
    'bedrock-converse': { eventstream: converseStream },
    'bedrock-invoke': { eventstream: invokeStream }
};

function mediaType(ct) { return typeof ct === 'string' ? ct.split(';')[0].trim().toLowerCase() : ''; }

function assembleReply(format, streamKind, bytes, contentType, opts) {
    dupCheck = opts && typeof opts.duplicateKey === 'function' ? opts.duplicateKey : null;
    try {
        if (typeof format !== 'string' || !own(READERS, format)) { unreadable('there is no stream reader for the format ' + JSON.stringify(format)); }
        const readers = READERS[format], mt = mediaType(contentType);
        let kind = streamKind;
        if (kind === undefined || kind === null || kind === '') {
            kind = Object.keys(readers).filter(k => KIND_TYPES[k] === mt)[0];
            if (!kind) { unreadable(mt === '' ? 'the reply has no Content-Type that names its stream kind' : format + ' replies do not stream as ' + mt); }
        }
        if (typeof kind !== 'string' || !own(KIND_TYPES, kind)) { unreadable(JSON.stringify(kind) + ' is not a stream kind (sse, eventstream or json-array)'); }
        if (!own(readers, kind)) { unreadable(format + ' replies do not come as ' + KIND_NAMES[kind]); }
        if (mt !== '' && mt !== KIND_TYPES[kind]) { unreadable('the reply\'s Content-Type is ' + mt + ', not ' + KIND_TYPES[kind]); }
        return readers[kind](bytes);
    } catch (e) {
        if (e && (e.airsUnreadable || e.code === 'input')) { return { unreadable: e.message }; }
        return { unreadable: 'the stream could not be read' };
    } finally {
        dupCheck = null;
    }
}

/* SSE helpers */
function whole(bytes) {
    const text = typeof bytes === 'string' ? bytes : asBytes(bytes).toString('utf8');
    if (text.length > MAX_STREAM) { unreadable('it is too large to inspect'); }
    return text;
}
function sseEvents(bytes) {
    const text = whole(bytes), events = parse(text);
    if (events.length === 0) {
        const body = text.charCodeAt(0) === 0xFEFF ? text.slice(1) : text;
        if (body.split(/\r\n|\r|\n/).some(l => l !== '' && l.charCodeAt(0) !== 58)) { unreadable('the reply holds no events, but it is not empty'); }
    }
    return events;
}
function dataJson(e, i) {
    return checkedJson(e.data, 'event ' + i + ' is not JSON', 'event ' + i);
}
function nothingAfter(events, i) {
    for (let j = i + 1; j < events.length; j++) {
        if (events[j].data !== '' && events[j].data !== '[DONE]') { unreadable('event ' + j + ' follows the error in event ' + i); }
    }
}
// An error object's kind and message: OpenAI {type, code, message}, Gemini {code, message, status}, Anthropic {type, message}.
function errorOf(er) {
    if (typeof er === 'string') { return { type: 'error', message: er }; }
    const o = isObject(er) ? er : {};
    const t = [o.type, o.status, o.code].filter(x => (typeof x === 'string' && x !== '') || typeof x === 'number')[0];
    return { type: t === undefined ? 'error' : String(t), message: str(o.message) };
}

/* -- OpenAI Chat Completions: chat.completion.chunk events, by choice index, then [DONE] -- */
const CHAT_CHUNK = ['error', 'id', 'model', 'system_fingerprint', 'service_tier', 'created', 'usage', 'choices'];
const CHAT_CHOICE = ['index', 'finish_reason', 'logprobs', 'delta', 'message', 'text'];
const CHAT_DELTA = ['role', 'content', 'refusal', 'tool_calls', 'function_call', 'audio'];
// Read here or with nothing to scan; the other members of a chunk and of a choice are kept as leftovers.
const CHAT_CHUNK_READ = new Set(CHAT_CHUNK.concat(['object', 'prompt_filter_results']));
const CHAT_CHOICE_READ = new Set(CHAT_CHOICE.concat(['content_filter_results', 'content_filter_offsets']));
function chatStream(bytes) {
    const events = sseEvents(bytes);
    const st = { top: {}, choices: new Map(), usage: undefined, rest: leftovers() };
    for (let i = 0; i < events.length; i++) {
        if (events[i].data === '[DONE]') { continue; }                  // the end mark; chunks after it are read too
        const d = dataJson(events[i], i);
        if (!isObject(d)) { unreadable('event ' + i + ' is not a JSON object'); }
        known(d, CHAT_CHUNK, 'event ' + i);
        chatChunk(st, d, 'event ' + i);
        if (d.error !== undefined && d.error !== null) {
            nothingAfter(events, i);
            const er = errorOf(d.error);
            return { exception: { type: er.type, message: er.message, before: chatJson(st), said: copy(d.error) } };
        }
    }
    return { json: chatJson(st) };
}
function chatChunk(st, d, where) {
    for (const k of ['id', 'model', 'system_fingerprint', 'service_tier']) {
        if (st.top[k] === undefined && typeof d[k] === 'string' && d[k] !== '') { st.top[k] = d[k]; }
    }
    if (st.top.created === undefined && typeof d.created === 'number' && d.created > 0) { st.top.created = d.created; }
    if (isObject(d.usage)) { st.usage = copy(d.usage); }
    st.rest.members(d, CHAT_CHUNK_READ);
    if (d.choices === undefined || d.choices === null) { return; }
    if (!Array.isArray(d.choices)) { unreadable(where + ': choices is not a list'); }
    d.choices.forEach((c, j) => {
        if (!isObject(c)) { unreadable(where + ': choice ' + j + ' is not an object'); }
        known(c, CHAT_CHOICE, where);
        const idx = c.index === undefined || c.index === null ? j : index(c.index, where + ': a choice index');
        let ch = st.choices.get(idx);
        if (!ch) {
            ch = { index: idx, message: { role: 'assistant', content: null, refusal: null }, finish: null, logprobs: null, calls: new Map(), fn: null,
                   rest: leftovers(), whole: undefined, text: '', sound: 0, apart: new Map() };
            st.choices.set(idx, ch);
        }
        ch.rest.members(c, CHAT_CHOICE_READ);
        if (c.finish_reason !== undefined && c.finish_reason !== null) { ch.finish = c.finish_reason; }
        if (isObject(c.logprobs)) { ch.logprobs = merge(ch.logprobs, c.logprobs, 'snapshot'); }
        // A server that puts a whole message in a chunk: read like a delta, so its text is kept. A message or a text
        // beside a delta is kept apart, and shown when it says more than the deltas did.
        const both = c.delta !== undefined && c.delta !== null, dl = both ? c.delta : c.message;
        if (both && c.message !== undefined) { ch.whole = merge(ch.whole, c.message, 'snapshot'); }
        if (dl === undefined || dl === null) {
            if (typeof c.text === 'string') { addText(ch.message, c.text); } else { ch.rest.add('text', c.text); }
            return;
        }
        if (typeof c.text === 'string') { ch.text += c.text; } else { ch.rest.add('text', c.text); }
        if (!isObject(dl)) { unreadable(where + ': the delta of choice ' + idx + ' is not an object'); }
        chatDelta(ch, dl, where);
    });
}
function addText(m, s) {
    if (Array.isArray(m.content)) {
        const last = m.content[m.content.length - 1];
        if (isObject(last) && last.type === 'text' && typeof last.text === 'string' && Object.keys(last).length === 2) { last.text += s; }
        else { m.content.push({ type: 'text', text: s }); }
    } else {
        m.content = (m.content === null ? '' : m.content) + s;
    }
}
// Content is text, or a list of parts; a part that isn't text turns the content into a list of parts, as the JSON has it.
function addContent(m, v, where) {
    const one = p => {
        if (typeof p === 'string') { addText(m, p); return; }
        if (!isObject(p)) { unreadable(where + ': a content part is neither text nor an object'); }
        if (typeof p.text === 'string' && (p.type === undefined || p.type === 'text') && Object.keys(p).every(k => k === 'type' || k === 'text')) { addText(m, p.text); return; }
        if (!Array.isArray(m.content)) { m.content = m.content === null || m.content === '' ? [] : [{ type: 'text', text: m.content }]; }
        if (!joinPiece(m.content[m.content.length - 1], p)) { m.content.push(copy(p)); }
    };
    if (typeof v === 'string') { addText(m, v); }
    else if (Array.isArray(v)) { v.forEach(one); }
    else { unreadable(where + ': a content that is neither text nor a list'); }
}
function chatDelta(ch, dl, where) {
    const m = ch.message;
    known(dl, CHAT_DELTA, where);
    for (const k of Object.keys(dl)) {
        const v = dl[k];
        if (v === null || v === undefined) { if (!empty(k, v)) { put(m, k, null); } continue; }
        switch (k) {
            case 'role': if (typeof v === 'string') { ch.rest.replace(m, 'role', v); } else { ch.rest.add('role', v); } break;
            case 'content': addContent(m, v, where); break;
            case 'refusal':
                if (typeof v !== 'string') { unreadable(where + ': a refusal that is not text'); }
                m.refusal = (m.refusal === null ? '' : m.refusal) + v;
                break;
            case 'tool_calls':
                if (!Array.isArray(v)) { unreadable(where + ': tool_calls is not a list'); }
                v.forEach((tc, t) => chatToolCall(ch, tc, t, where));
                break;
            case 'function_call':                                       // the legacy single call
                if (!isObject(v)) { unreadable(where + ': function_call is not an object'); }
                known(v, ['name', 'arguments'], where);
                ch.fn = ch.fn || { name: '', arguments: '' };
                for (const fk of Object.keys(v)) {
                    if (fk === 'name' && typeof v.name === 'string') { if (v.name !== ch.fn.name) { ch.fn.name = merge(ch.fn.name, v.name, 'delta'); } }
                    else { grow(ch.fn, fk, v[fk]); }
                }
                break;
            case 'audio': {                                             // the transcript and any other text join
                if (!isObject(v)) { unreadable(where + ': audio is not an object'); }
                known(v, ['data', 'transcript'], where);
                const a = get(m, 'audio') || put(m, 'audio', {});
                for (const ak of Object.keys(v)) {
                    const av = v[ak];
                    if (av === null || av === undefined) { grow(a, ak, av); continue; }
                    // The sound is base64, and its pieces don't join: their length is kept for the note in the log. Words are text.
                    if (ak === 'data' && typeof av === 'string' && /^[A-Za-z0-9+/_=\-\r\n]*$/.test(av)) { ch.sound += av.length; continue; }
                    if (ak === 'transcript') {
                        if (typeof av !== 'string') { unreadable(where + ': an audio transcript that is not text'); }
                        put(a, 'transcript', str(get(a, 'transcript')) + av);
                    } else if (!(FIXED.has(ak) && get(a, ak) === av)) { put(a, ak, merge(get(a, ak), av, 'delta')); }
                }
                break;
            }
            default:                                                    // reasoning, annotations, context and the rest
                if (typeof v === 'string' && !/^reasoning/.test(k)) { if (!ch.apart.has(k)) { ch.apart.set(k, pieces()); } ch.apart.get(k).add(v); }
                put(m, k, merge(get(m, k), v, 'delta'));
        }
    }
}
function chatToolCall(ch, tc, t, where) {
    if (!isObject(tc)) { unreadable(where + ': a tool call is not an object'); }
    known(tc, ['index', 'function', 'custom', 'id', 'type'], where);
    const idx = tc.index === undefined || tc.index === null ? t : index(tc.index, where + ': a tool call index');
    let call = ch.calls.get(idx);
    if (!call) { call = {}; ch.calls.set(idx, call); }
    for (const k of Object.keys(tc)) {
        const v = tc[k];
        if (k === 'index') { continue; }
        if (v === null || v === undefined) { grow(call, k, v); continue; }
        if (k === 'function' || k === 'custom') {
            if (!isObject(v)) { unreadable(where + ': a tool call\'s ' + k + ' is not an object'); }
            known(v, ['name'], where);
            const f = get(call, k) || put(call, k, {});
            for (const fk of Object.keys(v)) {
                const fv = v[fk];
                if (fv === null || fv === undefined) { grow(f, fk, fv); continue; }
                if (fk === 'name' && typeof fv === 'string') { if (fv !== get(f, 'name')) { put(f, 'name', merge(get(f, 'name'), fv, 'delta')); } }   // whole, in the call's first fragment; or in pieces
                else { put(f, fk, merge(get(f, fk), fv, 'delta')); }                          // arguments, input: fragments
            }
        } else if ((k === 'id' || k === 'type') && typeof v === 'string') {
            if (v !== '' && get(call, k) === undefined) { put(call, k, v); } else if (v !== get(call, k) && !words(v)) { ch.rest.add('tool_call_' + k, v); }     // the same in every piece
        } else {
            put(call, k, merge(get(call, k), v, 'delta'));
        }
    }
}
function chatJson(st) {
    const out = {};
    if (st.top.id !== undefined) { out.id = st.top.id; }
    out.object = 'chat.completion';
    if (st.top.created !== undefined) { out.created = st.top.created; }
    if (st.top.model !== undefined) { out.model = st.top.model; }
    const apart = [];
    out.choices = sorted(st.choices).map(i => {
        const ch = st.choices.get(i), m = copy(ch.message);
        if (ch.calls.size) {
            m.tool_calls = sorted(ch.calls).map(t => {
                const c = copy(ch.calls.get(t));
                if (c.type === undefined && c.function !== undefined) { c.type = 'function'; }
                return c;
            });
        }
        if (ch.fn) { m.function_call = copy(ch.fn); }
        if (ch.sound) { put(m.audio, 'data', str(get(m.audio, 'data')) + '<binary, ' + ch.sound + ' characters>'); }
        const choice = { index: ch.index, message: m, finish_reason: ch.finish, logprobs: copy(ch.logprobs) }, said = texts(m, new Set());
        if (ch.text !== '' && saysMore(ch.text, said)) { choice.text = ch.text; }
        if (saysMore(ch.whole, said)) { apart.push({ index: ch.index, message: copy(ch.whole), finish_reason: null }); }
        ch.apart.forEach((p, k) => { if (p.lines() !== '') { ch.rest.add(k, p.lines()); } });
        return ch.rest.into(choice);
    }).concat(apart);
    if (st.usage !== undefined) { out.usage = copy(st.usage); }
    if (st.top.system_fingerprint !== undefined) { out.system_fingerprint = st.top.system_fingerprint; }
    if (st.top.service_tier !== undefined) { out.service_tier = st.top.service_tier; }
    return st.rest.into(out);
}

/* -- Anthropic Messages: message_start ... message_stop (SSE, or Bedrock chunk frames) -- */
const ANTHROPIC_EVENT = ['type', 'message', 'index', 'content_block', 'delta', 'usage', 'error'];
const ANTHROPIC_DELTA = ['type', 'text', 'partial_json', 'thinking', 'signature', 'citation'];
// Read here or with nothing to scan, by event type; the other members, and other event types, are kept as leftovers.
const ANTHROPIC_READ = { message_start: ['message'], content_block_start: ['index', 'content_block'], content_block_delta: ['index', 'delta'], content_block_stop: ['index'],
                         message_delta: ['delta', 'usage'], message_stop: [], ping: [] };
for (const k of Object.keys(ANTHROPIC_READ)) { ANTHROPIC_READ[k] = new Set(ANTHROPIC_READ[k].concat(['type'])); }
const ANTHROPIC_END = new Set(['stop_reason', 'stop_sequence', 'container']);
const TYPE_ONLY = new Set(['type']);
function anthropicStream(bytes) {
    const events = sseEvents(bytes), acc = anthropicAccumulator();
    for (let i = 0; i < events.length; i++) {
        const e = events[i];
        if (e.data === '[DONE]') { continue; }
        const d = dataJson(e, i);
        known(d, ANTHROPIC_EVENT, 'event ' + i);
        if (!isObject(d) || typeof d.type !== 'string') { unreadable('event ' + i + ' is not an Anthropic event'); }
        if (d.type === 'error' || e.event === 'error') {
            nothingAfter(events, i);
            return { exception: anthropicError(d, acc) };
        }
        acc.add(d, 'event ' + i);
    }
    return { json: acc.json() };
}
function anthropicError(d, acc) {
    const er = errorOf(isObject(d.error) ? d.error : {});
    return { type: er.type, message: er.message, before: acc.json(), said: copy(d) };
}
function anthropicAccumulator() {
    let msg = null;
    const blocks = new Map(), rest = leftovers();
    function add(d, where) {
        if (own(ANTHROPIC_READ, d.type)) { rest.members(d, ANTHROPIC_READ[d.type]); } else { rest.event(d.type, d, TYPE_ONLY); }
        switch (d.type) {
            case 'message_start':
                if (!isObject(d.message)) { unreadable(where + ': message_start holds no message'); }
                if (msg !== null) { unreadable(where + ': message_start is not the first event of its message'); }
                msg = copy(d.message);
                break;
            case 'content_block_start': {
                const idx = index(d.index, where + ': a content block index');
                if (blocks.has(idx)) { unreadable(where + ': content block ' + idx + ' starts twice'); }
                known(d.content_block, ['type'], where);
                if (!isObject(d.content_block) || typeof d.content_block.type !== 'string') { unreadable(where + ': content block ' + idx + ' has no type'); }
                blocks.set(idx, { block: copy(d.content_block), json: '', jsonDelta: false, more: {} });
                break;
            }
            case 'content_block_delta': {
                const idx = index(d.index, where + ': a content block index');
                const b = blocks.get(idx);
                if (!b) { unreadable(where + ': a delta for content block ' + idx + ', which never started'); }
                anthropicDelta(b, d.delta, idx, where);
                break;
            }
            case 'message_delta':
                if (!msg) { msg = {}; }
                if (!isObject(d.delta)) { rest.add('delta', d.delta); }
                for (const k of isObject(d.delta) ? Object.keys(d.delta) : []) {
                    if (ANTHROPIC_END.has(k)) { rest.replace(msg, k, copy(d.delta[k])); }
                    else if (k === 'content') { put(msg, k, merge(get(msg, k), d.delta[k], 'snapshot')); }
                    else { rest.add(k, d.delta[k]); }
                }
                if (isObject(d.usage)) {
                    if (!isObject(get(msg, 'usage'))) { rest.replace(msg, 'usage', {}); }
                    for (const k of Object.keys(d.usage)) { rest.replace(msg.usage, k, copy(d.usage[k])); }
                } else { rest.add('usage', d.usage); }
                break;
            default: break;   // content_block_stop, message_stop, ping; an event type added later is among the leftovers
        }
    }
    function json() {
        const m = msg ? copy(msg) : {};
        if (m.type === undefined) { m.type = 'message'; }
        if (m.role === undefined) { m.role = 'assistant'; }
        // content arrives empty in message_start; whatever else a stream puts there stays, ahead of the blocks
        const content = Array.isArray(m.content) ? m.content : (m.content === undefined || m.content === null ? [] : [m.content]);
        for (const idx of sorted(blocks)) { content.push(anthropicBlock(blocks.get(idx), idx)); }
        m.content = content;
        return rest.into(m);
    }
    return { add, json, rest };
}
function anthropicDelta(b, dl, idx, where) {
    known(dl, ANTHROPIC_DELTA, where);
    if (!isObject(dl) || typeof dl.type !== 'string') { unreadable(where + ': a delta with no type'); }
    const blk = b.block, t = blk.type;
    const fits = ok => { if (!ok) { unreadable(where + ': a ' + dl.type + ' for content block ' + idx + ', ' + (label(t) === 'unknown' ? 'an unknown' : 'a ' + t) + ' block'); } };
    const text = (v, name) => { if (typeof v !== 'string') { unreadable(where + ': a ' + dl.type + ' without its ' + name); } return v; };
    switch (dl.type) {
        case 'text_delta': fits(t === 'text'); put(blk, 'text', merge(blk.text, text(dl.text, 'text'), 'delta')); break;
        case 'input_json_delta': fits(/tool_use$/.test(t)); b.json += text(dl.partial_json, 'partial_json'); b.jsonDelta = true; break;
        case 'thinking_delta': fits(t === 'thinking'); put(blk, 'thinking', merge(blk.thinking, text(dl.thinking, 'thinking'), 'delta')); break;
        case 'signature_delta': fits(t === 'thinking'); put(blk, 'signature', merge(blk.signature, text(dl.signature, 'signature'), 'delta')); break;
        case 'citations_delta':
            fits(t === 'text');
            if (!Array.isArray(blk.citations)) { blk.citations = listOf(blk.citations); }
            blk.citations.push(copy(dl.citation));
            break;
        default: break;                                                 // a type added later: its members below
    }
    // Every other member goes into the block under its own name, text in pieces joined: a narration's text, a summary.
    const read = own(ANTHROPIC_PIECE, dl.type) ? ANTHROPIC_PIECE[dl.type] : '';
    for (const k of Object.keys(dl)) { if (k !== read && (k !== 'type' || !words(dl.type))) { grow(b.more, k, dl[k]); } }
}
const ANTHROPIC_PIECE = { text_delta: 'text', input_json_delta: 'partial_json', thinking_delta: 'thinking', signature_delta: 'signature', citations_delta: 'citation' };
// A tool call's input put together from its pieces; one the call already had when it started (normally {}) is kept when it
// says more.
function setInput(o, input, before) {
    put(o, 'input', input);
    if (saysMore(before, texts(input, new Set()))) { beside(o, 'input', copy(before)); }
}
// Puts what a block's deltas brought under names of their own into the block.
function withMore(o, more) {
    for (const k of Object.keys(more)) { if (!empty(k, more[k])) { beside(o, k, copy(more[k])); } }
    return o;
}
function anthropicBlock(b, idx) {
    const blk = copy(b.block);
    // A tool's input arrives as JSON text in pieces: parsed when whole, kept as the text when cut short.
    if (b.jsonDelta && b.json !== '') { setInput(blk, jsonOrText(b.json, 'the tool input of content block ' + idx), blk.input); }
    return withMore(blk, b.more);
}
// Parsed when whole, kept as the text when cut short. The whole text is checked with the core's walker too: no one
// event names the key twice when the pieces split it, and the same input in a JSON reply is refused.
function jsonOrText(s, label) {
    let v;
    try { v = JSON.parse(longAsText(s)); } catch (e) { return s; }
    if (dupCheck !== null && dupCheck(s) !== null) { unreadable(label + ' has duplicate JSON keys'); }
    return v;
}

/* -- Gemini: SSE events (alt=sse) or a JSON array, each a GenerateContentResponse chunk; candidates merged by index -- */
const FIRST_WINS = new Set(['modelVersion', 'model_version', 'responseId', 'response_id', 'createTime', 'create_time']);
const REPLACED = new Set(['usageMetadata', 'usage_metadata', 'finishReason', 'finish_reason', 'safetyRatings', 'safety_ratings', 'avgLogprobs', 'avg_logprobs', 'tokenCount', 'token_count']);
const TEXT_PART_KEYS = new Set(['text', 'thought', 'thoughtSignature', 'thought_signature']);

function geminiStream(bytes) {
    const events = sseEvents(bytes), chunks = [];
    for (let i = 0; i < events.length; i++) { if (events[i].data !== '[DONE]') { chunks.push(dataJson(events[i], i)); } }
    return geminiMerge(chunks, 'event');
}
function geminiArray(bytes) {
    const v = checkedJson(whole(bytes), 'the reply is not JSON', 'the reply');
    if (!Array.isArray(v)) { unreadable('the reply is not a JSON array'); }
    return geminiMerge(v, 'chunk');
}
const GEMINI_TOP = ['error', 'candidates'].concat(Array.from(FIRST_WINS), Array.from(REPLACED));
const GEMINI_CANDIDATE = ['content', 'index'].concat(Array.from(REPLACED));
function geminiMerge(chunks, what) {
    const top = {}, cands = new Map(), rest = leftovers(), sides = new Map();       // sides: a candidate's texts that have no name here
    const done = () => geminiJson(top, cands, rest, sides), side = idx => { if (!sides.has(idx)) { sides.set(idx, leftovers()); } return sides.get(idx); };
    for (let i = 0; i < chunks.length; i++) {
        const c = chunks[i];
        if (!isObject(c)) { unreadable(what + ' ' + i + ' is not a JSON object'); }
        known(c, GEMINI_TOP, what + ' ' + i);
        for (const k of Object.keys(c)) {
            const v = c[k];
            if (k === 'candidates' || k === 'error') { continue; }
            if (v === null || v === undefined) { if (!empty(k, v)) { put(top, k, null); } continue; }
            if (FIRST_WINS.has(k)) { if (!own(top, k) && v !== '') { put(top, k, copy(v)); } else if (!words(v)) { rest.add(k, v); } }
            else if (REPLACED.has(k)) { rest.replace(top, k, copy(v)); }
            else if (typeof v === 'string') { rest.add(k, v); }
            else { put(top, k, merge(get(top, k), v, 'snapshot')); }
        }
        const cs = c.candidates === undefined || c.candidates === null ? [] : c.candidates;
        if (!Array.isArray(cs)) { unreadable(what + ' ' + i + ': candidates is not a list'); }
        cs.forEach((cd, j) => {
            if (!isObject(cd)) { unreadable(what + ' ' + i + ': candidate ' + j + ' is not an object'); }
            known(cd, GEMINI_CANDIDATE, what + ' ' + i);
            const idx = cd.index === undefined || cd.index === null ? j : index(cd.index, what + ' ' + i + ': a candidate index');
            let t = cands.get(idx);
            if (!t) { t = {}; cands.set(idx, t); }
            for (const k of Object.keys(cd)) {
                const v = cd[k];
                if (v === null || v === undefined) { if (!empty(k, v)) { put(t, k, null); } continue; }
                if (k === 'content') { geminiContent(t, v, what + ' ' + i, () => side(idx)); }
                else if (k === 'index') { t.index = idx; }
                else if (REPLACED.has(k)) { side(idx).replace(t, k, copy(v)); }
                else if (typeof v === 'string') { side(idx).add(k, v); }
                else { put(t, k, merge(get(t, k), v, 'snapshot')); }
            }
        });
        if (c.error !== undefined && c.error !== null) {
            if (i < chunks.length - 1) { unreadable(what + ' ' + (i + 1) + ' follows the error in ' + what + ' ' + i); }
            const er = errorOf(c.error);
            const before = done();
            if (before.candidates === undefined) { before.candidates = []; }              // the error alone: nothing came before it
            return { exception: { type: er.type, message: er.message, before, said: copy(c.error) } };
        }
    }
    return { json: done() };
}
function geminiContent(t, v, where, side) {
    if (!isObject(v)) { unreadable(where + ': a candidate\'s content is not an object'); }
    known(v, ['parts', 'role'], where);
    if (!isObject(get(t, 'content'))) { put(t, 'content', {}); }
    const tc = t.content;
    for (const k of Object.keys(v)) {
        const x = v[k];
        if (x === null || x === undefined) { grow(tc, k, x); continue; }
        if (k === 'parts') {
            if (!Array.isArray(x)) { unreadable(where + ': parts is not a list'); }
            if (!Array.isArray(get(tc, 'parts'))) { tc.parts = []; }
            for (const p of x) { geminiPart(tc.parts, p, where); }
        } else if (k === 'role') {
            if (get(tc, 'role') === undefined) { tc.role = x; } else if (x !== tc.role && !(typeof x === 'string' && ROLES.has(x))) { side().add('role', x); }
        } else {
            put(tc, k, merge(get(tc, k), x, 'snapshot'));
        }
    }
}
// A text with no more than a thought flag and a signature beside it.
function plainText(p) {
    return isObject(p) && typeof p.text === 'string' && Object.keys(p).every(k => k === 'text' || (k === 'thought' ? typeof p.thought === 'boolean' || bare(p.thought) : TEXT_PART_KEYS.has(k) && words(p[k])));
}
function signed(p) { return p.thoughtSignature !== undefined || p.thought_signature !== undefined; }
// Text split over chunks is joined into one part, as the reply without streaming has it; other parts are kept as sent.
function geminiPart(parts, p, where) {
    if (!isObject(p)) { unreadable(where + ': a part is not an object'); }
    known(p, Array.from(TEXT_PART_KEYS), where);
    if (plainText(p)) {
        if (p.text === '' && !signed(p) && p.thought === undefined) { return; }   // carries nothing
        const last = parts[parts.length - 1];
        if (plainText(last) && !!last.thought === !!p.thought && !(signed(last) && signed(p))) {
            last.text += p.text;
            for (const k of ['thoughtSignature', 'thought_signature']) { if (p[k] !== undefined) { last[k] = p[k]; } }
            return;
        }
    }
    parts.push(copy(p));
}
function geminiJson(top, cands, rest, sides) {
    const out = {};
    if (cands.size) { out.candidates = sorted(cands).map(i => (sides.has(i) ? sides.get(i).into(copy(cands.get(i))) : copy(cands.get(i)))); }
    for (const k of Object.keys(top)) { put(out, k, copy(top[k])); }
    return rest.into(out);
}

/* -- OpenAI Responses: the response.completed (or incomplete, failed) event's response; without one, the response is
 *    built from the item, part and delta events. Every text the stream carried stays in the JSON: a delta's text that
 *    differs from the final response's, and an item or a part with a text the output doesn't have (a backend may send an
 *    empty final output), each go as one more output item, so all are scanned. -- */
const RESPONSE_TEXT = {
    'response.output_text': { at: 'content', field: 'text', part: 'output_text', item: 'message', done: 'text' },
    'response.refusal': { at: 'content', field: 'refusal', part: 'refusal', item: 'message', done: 'refusal' },
    'response.reasoning_text': { at: 'content', field: 'text', part: 'reasoning_text', item: 'reasoning', done: 'text' },
    'response.reasoning_summary_text': { at: 'summary', field: 'text', part: 'summary_text', item: 'reasoning', done: 'text' },
    'response.function_call_arguments': { at: 'item', field: 'arguments', item: 'function_call', done: 'arguments' },
    'response.custom_tool_call_input': { at: 'item', field: 'input', item: 'custom_tool_call', done: 'input' },
    'response.mcp_call_arguments': { at: 'item', field: 'arguments', item: 'mcp_call', done: 'arguments' },
    'response.code_interpreter_call_code': { at: 'item', field: 'code', item: 'code_interpreter_call', done: 'code' }
};

const RESPONSES_EVENT = ['type', 'error', 'response', 'item', 'part', 'output_index', 'content_index', 'summary_index', 'annotation', 'delta',
                         'text', 'refusal', 'arguments', 'input', 'code'];
// What an event says about itself (ids and places). Its other members, but for the one this reader reads there (and the
// tokens of a text it reads), and other event types, are kept as leftovers when they say something new.
const RESPONSES_ABOUT = new Set(['type', 'sequence_number', 'item_id', 'output_index', 'content_index', 'summary_index', 'annotation_index', 'response_id', 'event_id']);
function aboutAnd(names) { return new Set(Array.from(RESPONSES_ABOUT).concat(names)); }
const RESPONSES_READ = { response: aboutAnd(['response']), item: aboutAnd(['item']), part: aboutAnd(['part']), annotation: aboutAnd(['annotation']), delta: aboutAnd(['delta', 'logprobs']) };
const IMAGE_READ = new Set(Array.from(RESPONSES_ABOUT).concat(['partial_image_b64', 'partial_image_index', 'output_format', 'background', 'quality', 'size']));
function responsesStream(bytes) {
    const events = sseEvents(bytes);
    const st = { head: null, terminal: null, over: [], items: new Map(), parts: [], notes: [], texts: new Map(), loose: new Map(), sent: [], sound: 0, rest: leftovers() };
    for (let i = 0; i < events.length; i++) {
        const e = events[i];
        if (e.data === '[DONE]') { continue; }
        const d = dataJson(e, i);
        if (!isObject(d)) { unreadable('event ' + i + ' is not a JSON object'); }
        known(d, RESPONSES_EVENT, 'event ' + i);
        const type = typeof d.type === 'string' ? d.type : e.event;
        if (type === 'error' || e.event === 'error') {
            nothingAfter(events, i);
            const er = isObject(d.error) ? d.error : d;
            const code = [er.code, er.type].filter(x => typeof x === 'string' && x !== '' && x !== 'error')[0];
            return { exception: { type: code || 'error', message: str(er.message), before: responsesJson(st), said: copy(d) } };
        }
        responsesEvent(st, type, d, 'event ' + i);
    }
    return { json: responsesJson(st) };
}
function responsesEvent(st, type, d, where) {
    const at = (k, what) => (d[k] === undefined || d[k] === null ? 0 : index(d[k], where + ': ' + what));
    const outputOf = r => { if (isObject(r) && Array.isArray(r.output)) { for (const it of r.output) { st.sent.push(it); } } };
    switch (type) {
        case 'response.created': case 'response.in_progress': case 'response.queued':
            if (isObject(d.response)) { if (st.head) { st.over.push(st.head); } st.head = copy(d.response); outputOf(d.response); } else { st.rest.add('response', d.response); }
            st.rest.members(d, RESPONSES_READ.response);
            return;
        case 'response.completed': case 'response.incomplete': case 'response.failed':
            if (!isObject(d.response)) { unreadable(where + ': ' + type + ' holds no response'); }
            outputOf(st.terminal);
            if (st.terminal) { st.over.push(st.terminal); }
            st.terminal = copy(d.response);
            st.rest.members(d, RESPONSES_READ.response);
            return;
        case 'response.output_item.added': case 'response.output_item.done':
            if (!isObject(d.item)) { unreadable(where + ': ' + type + ' holds no item'); }
            st.items.set(at('output_index', 'output_index'), copy(d.item));
            st.sent.push(d.item);
            st.rest.members(d, RESPONSES_READ.item);
            return;
        case 'response.image_generation_call.partial_image':            // an image's bytes so far: judged as the finished image's are
            st.sent.push({ type: 'image_generation_call', output_format: d.output_format, result: d.partial_image_b64 });
            st.rest.members(d, IMAGE_READ);
            return;
        case 'response.content_part.added': case 'response.content_part.done':
        case 'response.reasoning_summary_part.added': case 'response.reasoning_summary_part.done': {
            if (!isObject(d.part)) { unreadable(where + ': ' + type + ' holds no part'); }
            const summary = type.indexOf('summary') >= 0;
            st.parts.push({ at: summary ? 'summary' : 'content', item: summary ? 'reasoning' : 'message', oi: at('output_index', 'output_index'),
                            sub: at(summary ? 'summary_index' : 'content_index', summary ? 'summary_index' : 'content_index'), part: copy(d.part) });
            st.sent.push(summary ? { type: 'reasoning', summary: [d.part] } : { type: 'message', role: 'assistant', content: [d.part] });
            st.rest.members(d, RESPONSES_READ.part);
            return;
        }
        case 'response.output_text.annotation.added':                   // a cited source: its title and URL are text too
            if (d.annotation !== undefined && d.annotation !== null) {
                st.notes.push({ oi: at('output_index', 'output_index'), sub: at('content_index', 'content_index'), annotation: copy(d.annotation) });
            }
            st.rest.members(d, RESPONSES_READ.annotation);
            return;
        default: break;
    }
    const m = /^(.*)\.(delta|done)$/.exec(type || '');
    const kind = m ? m[1] : '', spec = own(RESPONSE_TEXT, kind) ? RESPONSE_TEXT[kind] : null;
    if (!spec) {
        // A text delta this reader can't place (an audio transcript, say) still goes in the JSON, and so does what any other
        // event says beside its ids and places. Audio itself is base64.
        if (m && m[2] === 'delta' && typeof d.delta === 'string') {
            st.rest.members(d, RESPONSES_READ.delta);
            if (/audio$/.test(kind) && words(d.delta)) { st.sound += d.delta.length; return; }        // its length is kept, for the note in the log
            const key = kind + '|' + (d.output_index === undefined ? '' : d.output_index);
            st.loose.set(key, (st.loose.get(key) || '') + d.delta);
        } else { st.rest.event(type || 'message', d, RESPONSES_ABOUT); }
        return;
    }
    st.rest.members(d, m[2] === 'delta' ? RESPONSES_READ.delta : aboutAnd([spec.done, 'logprobs']));
    const oi = at('output_index', 'output_index'), sub = spec.at === 'item' ? 0 : at(spec.at === 'summary' ? 'summary_index' : 'content_index', 'a part index');
    const key = kind + '|' + oi + '|' + sub;
    let g = st.texts.get(key);
    if (!g) { g = { spec, kind, oi, sub, delta: null, done: null }; st.texts.set(key, g); }
    if (m[2] === 'delta') {
        if (typeof d.delta !== 'string') { unreadable(where + ': a ' + type + ' whose delta is not text'); }
        g.delta = (g.delta === null ? '' : g.delta) + d.delta;
    } else {
        const v = d[spec.done];
        if (typeof v !== 'string') { unreadable(where + ': a ' + type + ' without its ' + spec.done); }
        if (g.done !== null && g.done !== v) { st.sent.push(responseExtra(spec, g.done)); }            // a second one for this place
        g.done = v;
    }
}
function responsesJson(st) {
    const ctx = { items: new Map(), slots: new Map(), made: new Map(), more: [] }, extras = [];
    let r;
    for (const x of st.over.concat(st.head || [], st.terminal || [])) {
        if (x.output !== undefined && x.output !== null && !Array.isArray(x.output)) { unreadable('the output of its response is not a list'); }
    }
    if (st.terminal) {
        r = copy(st.terminal);
        if (st.head) { for (const k of Object.keys(st.head)) { if (!own(r, k)) { put(r, k, st.head[k]); } } }
        if (Array.isArray(r.output)) { r.output.forEach((it, i) => ctx.items.set(i, it)); }
    } else {
        r = st.head ? copy(st.head) : { object: 'response' };
        for (const oi of st.items.keys()) { ctx.items.set(oi, copy(st.items.get(oi))); }
        for (const p of st.parts) {
            const fresh = !ctx.slots.has(p.at + '|' + p.oi + '|' + p.sub);
            const s = responseSlot(ctx, p.at, p.oi, p.sub, p.item, p.part.type);
            if (fresh) { for (const k of Object.keys(p.part)) { if (get(s, k) === undefined || get(s, k) === '') { put(s, k, copy(p.part[k])); } } }
        }
    }
    const noted = new Map();                                             // each slot's annotations so far, as JSON text
    for (const n of st.notes) {
        const s = responseSlot(ctx, 'content', n.oi, n.sub, 'message', 'output_text');
        const list = Array.isArray(get(s, 'annotations')) ? s.annotations : put(s, 'annotations', listOf(get(s, 'annotations')));
        if (!noted.has(s)) { noted.set(s, new Set(list.map(a => JSON.stringify(a)))); }
        const one = JSON.stringify(n.annotation);
        if (!noted.get(s).has(one)) { noted.get(s).add(one); list.push(n.annotation); }
    }
    for (const g of st.texts.values()) {
        for (const text of [g.delta, g.done]) {
            if (text === null) { continue; }
            const item = responseItem(ctx, g.oi, g.spec.item);
            const target = g.spec.at === 'item' ? item : responseSlot(ctx, g.spec.at, g.oi, g.sub, g.spec.item, g.spec.part);
            const cur = get(target, g.spec.field);
            if (cur === undefined || cur === null || cur === '') { put(target, g.spec.field, text); }
            else if (cur !== text) { extras.push(responseExtra(g.spec, text, get(item, 'name'))); }
        }
    }
    for (const text of st.loose.values()) { extras.push({ type: 'message', role: 'assistant', content: [{ type: 'output_text', text }] }); }
    if (st.sound) { extras.push({ type: 'message', role: 'assistant', content: [{ type: 'output_audio', data: '<binary, ' + st.sound + ' characters>' }] }); }
    r.output = sorted(ctx.items).map(i => ctx.items.get(i)).concat(ctx.more, extras);
    // Whatever else the events sent and the output doesn't say: an item or a part, then members and event types of a kind
    // added later.
    const said = texts(r.output, new Set()), unsaid = [];
    for (let i = st.sent.length - 1; i >= 0; i--) { if (saysMore(st.sent[i], said)) { unsaid.push(copy(st.sent[i])); texts(st.sent[i], said); } }      // the last first: it is the whole one
    r.output = r.output.concat(unsaid.reverse());
    const rest = st.rest.into({}), events = get(rest, 'other_events') || {}, more = {}, members = {};
    for (const type of Object.keys(events)) { if (saysMore(events[type], said)) { put(more, type, events[type]); } }
    for (const k of Object.keys(rest)) { if (k !== 'other_events' && (!plainName(k) || saysMore(rest[k], said))) { put(members, k, rest[k]); } }
    if (Object.keys(members).length) { beside(r, 'other_members', members); }       // an event's, not the response's own
    // What an earlier copy of the response said under a name that a later one wrote again (an error, say), but for the
    // request's settings sent back.
    const earlier = {}, told = new Map();
    for (const h of st.over.concat(st.terminal && st.head ? [st.head] : [])) {
        for (const k of Object.keys(h)) {
            if (SETTINGS_BACK.has(k) || (WORDS.has(k) && words(h[k]))) { continue; }
            if (!told.has(k)) { told.set(k, texts(get(r, k), new Set())); }
            if (saysMore(h[k], told.get(k))) { put(earlier, k, merge(get(earlier, k), [copy(h[k])], 'snapshot')); texts(h[k], told.get(k)); }
        }
    }
    if (Object.keys(earlier).length) { beside(r, 'earlier_members', earlier); }
    if (Object.keys(more).length) { beside(r, 'other_events', more); }
    return r;
}
// The item at an output index, made when there is none. One that is there but is not an object stays as it is, and the
// item made for that index goes after the others.
function responseItem(ctx, oi, type) {
    const it = ctx.items.get(oi);
    if (isObject(it)) { return it; }
    if (ctx.made.has(oi)) { return ctx.made.get(oi); }
    const made = type === 'message' ? { type, role: 'assistant', content: [] } : { type };
    if (it === undefined) { ctx.items.set(oi, made); } else { ctx.made.set(oi, made); ctx.more.push(made); }
    return made;
}
// The part at (content or summary, output index, part index), made when the item doesn't have it. A part index past the
// list's end appends, so no list grows holes.
function responseSlot(ctx, at, oi, sub, itemType, partType) {
    const key = at + '|' + oi + '|' + sub;
    if (ctx.slots.has(key)) { return ctx.slots.get(key); }
    const it = responseItem(ctx, oi, itemType);
    const was = get(it, at);                                              // a text where the list should be stays, as its first entry
    const list = Array.isArray(was) ? was : put(it, at, was === undefined || was === null || was === '' ? [] : [was]);
    let p = sub < list.length ? list[sub] : undefined;
    if (!isObject(p)) {
        p = partType === undefined ? {} : { type: partType };
        if (sub < list.length && (list[sub] === undefined || list[sub] === null)) { list[sub] = p; } else { list.push(p); }
    }
    ctx.slots.set(key, p);
    return p;
}
function responseExtra(spec, text, name) {
    if (spec.item === 'message') { return { type: 'message', role: 'assistant', content: [spec.field === 'refusal' ? { type: 'refusal', refusal: text } : { type: 'output_text', text }] }; }
    if (spec.item === 'reasoning') {
        return spec.at === 'summary' ? { type: 'reasoning', summary: [{ type: 'summary_text', text }] } : { type: 'reasoning', content: [{ type: 'reasoning_text', text }] };
    }
    const it = { type: spec.item };
    if (typeof name === 'string') { it.name = name; }
    it[spec.field] = text;
    return it;
}

/* -- MCP over Streamable HTTP: each event's data is a JSON-RPC message (or, before 2025-06-18, a batch) -- */
function mcpStream(bytes) {
    const events = sseEvents(bytes), out = [];
    for (let i = 0; i < events.length; i++) {
        if (events[i].data === '') { continue; }                         // an event with an id and no message: it primes a reconnect
        const d = dataJson(events[i], i);
        if (Array.isArray(d) && d.length === 0) { unreadable('event ' + i + ' is an empty batch'); }
        for (const m of Array.isArray(d) ? d : [d]) {
            if (!isObject(m)) { unreadable('event ' + i + ' is not a JSON-RPC message'); }
            out.push(m);
        }
    }
    return { json: out };
}

/* -- Bedrock: AWS event streams -- */
function framesOf(bytes) {
    if (asBytes(bytes).length > MAX_STREAM) { unreadable('it is too large to inspect'); }
    try { return decode(bytes); } catch (e) {
        if (e.code === 'input') { throw e; }
        return unreadable('the event stream is broken: ' + e.message);
    }
}
function messageKind(f, n) {
    const mt = get(f.headers, ':message-type');
    if (typeof mt !== 'string') { unreadable('frame ' + n + ' has no :message-type header'); }
    if (mt !== 'event' && mt !== 'exception' && mt !== 'error') { unreadable('frame ' + n + ' has an unknown :message-type'); }
    return mt;
}
// An exception frame names its kind in :exception-type and its message in a JSON payload; an error frame uses headers.
function frameException(f, kind, frames, n) {
    let ex;
    const text = f.payload.toString('utf8');
    let said = text;
    try { said = JSON.parse(longAsText(text)); } catch (e) { /* not JSON: the payload is a text */ }
    if (said !== text && dupCheck !== null && dupCheck(text) !== null) { unreadable('the payload of frame ' + n + ' has duplicate JSON keys'); }
    if (kind === 'error') {
        ex = { type: str(get(f.headers, ':error-code')) || 'error', message: str(get(f.headers, ':error-message')) };
        ex.said = text === '' ? ex.message : { message: ex.message, payload: said };
    } else {
        const m = isObject(said) ? (said.message !== undefined ? said.message : said.Message) : undefined;
        ex = { type: str(get(f.headers, ':exception-type')) || 'exception', message: typeof m === 'string' ? m : text, said };
    }
    if (!plainName(ex.type)) { ex.said = { type: ex.type, error: ex.said }; }             // a kind that is no word is a text too
    if (n < frames.length - 1) { unreadable('frame ' + (n + 1) + ' follows the ' + (label(ex.type) === 'unknown' ? 'exception' : ex.type) + ' in frame ' + n); }
    return ex;
}
function eventOf(f, n) {
    const et = get(f.headers, ':event-type');
    if (typeof et !== 'string' || et === '') { unreadable('event frame ' + n + ' has no :event-type header'); }
    let d;
    const what = 'the payload of frame ' + n + ' (' + label(et) + ')';
    d = checkedJson(f.payload.toString('utf8'), what + ' is not JSON', what);
    if (!isObject(d)) { unreadable(what + ' is not a JSON object'); }
    return { type: et, data: d };
}

/* ConverseStream -> the Converse reply: {output: {message: {role, content}}, stopReason, usage, metrics, ...}. A text
 * block has no contentBlockStart; a tool use, tool result or image block does. "p" is Bedrock's padding. */
// Read here or with nothing to scan, by event type; the other members, and other event types, are kept as leftovers.
const CONVERSE_READ = { messageStart: ['role'], contentBlockStart: ['contentBlockIndex', 'start'], contentBlockDelta: ['contentBlockIndex', 'delta'], contentBlockStop: ['contentBlockIndex'],
                        messageStop: ['stopReason'], metadata: ['usage', 'metrics', 'performanceConfig', 'serviceTier'] };
for (const k of Object.keys(CONVERSE_READ)) { CONVERSE_READ[k] = new Set(CONVERSE_READ[k]); }
const NONE = new Set();
function converseStream(bytes) {
    const frames = framesOf(bytes), st = { role: null, blocks: new Map(), top: {}, rest: leftovers() };
    for (let n = 0; n < frames.length; n++) {
        const kind = messageKind(frames[n], n);
        if (kind !== 'event') {
            const ex = frameException(frames[n], kind, frames, n);
            return { exception: { type: ex.type, message: ex.message, before: converseJson(st), said: ex.said } };
        }
        const ev = eventOf(frames[n], n), d = ev.data, where = 'frame ' + n + ' (' + label(ev.type) + ')';
        const last = ev.type === 'messageStop' || ev.type === 'metadata';
        if (!own(CONVERSE_READ, ev.type)) { st.rest.event(ev.type, d, NONE); } else if (!last) { st.rest.members(d, CONVERSE_READ[ev.type]); }
        switch (ev.type) {
            case 'messageStart': known(d, ['role'], where); if (typeof d.role === 'string') { st.role = d.role; } else { st.rest.add('role', d.role); } break;
            case 'contentBlockStart': converseStart(st, d, where); break;
            case 'contentBlockDelta': converseDelta(st, d, where); break;
            case 'contentBlockStop': break;
            case 'messageStop': case 'metadata':
                known(d, ['p', 'output'], where);
                // trace and additionalModelResponseFields included; an "output" never replaces the message, nor a second
                // copy the first: both are kept
                for (const k of Object.keys(d)) {
                    if (padding(k, d[k])) { continue; }
                    if (k === 'output' || (own(st.top, k) && !CONVERSE_READ[ev.type].has(k))) { st.rest.add(k, d[k]); } else { st.rest.replace(st.top, k, copy(d[k])); }
                }
                break;
            default: break;   // contentBlockStop; an event type added later is among the leftovers
        }
    }
    return { json: converseJson(st) };
}
function converseBlock(kind, head) {
    switch (kind) {
        case 'text': return { kind, text: '', citations: [] };
        case 'toolUse': return { kind, head: head || {}, input: '', first: undefined };
        case 'reasoning': return { kind, text: '', signature: undefined, redacted: '' };
        case 'toolResult': return { kind, head: head || {}, content: [] };
        case 'image': return { kind, head: head || {}, bytes: '', error: undefined };
        default: return { kind: 'other' };                              // a kind added later: all of it is in more
    }
}
function converseStart(st, d, where) {
    known(d, ['contentBlockIndex', 'start'], where);
    const idx = index(d.contentBlockIndex, where + ': contentBlockIndex');
    if (st.blocks.has(idx)) { unreadable(where + ': content block ' + idx + ' starts a second time, or after its first delta'); }
    const s = d.start;
    if (!isObject(s) || Object.keys(s).length !== 1 || !isObject(s[Object.keys(s)[0]])) { unreadable(where + ': the start of content block ' + idx + ' does not name one kind'); }
    const k = Object.keys(s)[0], head = copy(s[k]);
    const b = converseBlock(k, head);
    if (b.kind === 'other') { b.more = {}; put(b.more, k, head); }
    if (k === 'toolUse' && own(head, 'input')) {
        if (typeof head.input === 'string') { b.input = head.input; } else { b.first = head.input; }
        delete head.input;
    }
    st.blocks.set(idx, b);
}
// Keeps what a delta carries beside the members read here, to show it inside its block.
function inside(b, v, read) { for (const k of Object.keys(v)) { if (read.indexOf(k) < 0) { b.inside = b.inside || {}; grow(b.inside, k, v[k]); } } }
const CONVERSE_DELTA = ['text', 'citation', 'toolUse', 'reasoningContent', 'toolResult', 'image'];
function converseDelta(st, d, where) {
    known(d, ['contentBlockIndex', 'delta'], where);
    const idx = index(d.contentBlockIndex, where + ': contentBlockIndex'), dl = d.delta;
    if (!isObject(dl)) { unreadable(where + ': the delta of content block ' + idx + ' is not an object'); }
    known(dl, CONVERSE_DELTA, where);
    let b = st.blocks.get(idx);
    const into = kind => {
        if (!b) { b = converseBlock(kind); st.blocks.set(idx, b); }
        else if (b.kind !== kind) { unreadable(where + ': content block ' + idx + ' mixes ' + b.kind + ' with ' + kind); }
    };
    const bad = what => unreadable(where + ': ' + what);
    for (const k of Object.keys(dl)) {
        const v = dl[k];
        if (v === null || v === undefined) {
            if (!empty(k, v)) { if (!b) { b = converseBlock('other'); st.blocks.set(idx, b); } b.more = b.more || {}; grow(b.more, k, v); }
            continue;
        }
        switch (k) {
            case 'text': if (typeof v !== 'string') { bad('a text delta that is not text'); } into('text'); b.text += v; break;
            case 'citation': if (!isObject(v)) { bad('a citation that is not an object'); } into('text'); b.citations.push(copy(v)); break;
            case 'toolUse':
                if (!isObject(v)) { bad('a toolUse delta that is not an object'); }
                known(v, ['input'], where);
                into('toolUse');
                if (v.input !== undefined && v.input !== null) {
                    if (typeof v.input !== 'string') { bad('a toolUse input that is not text'); }
                    b.input += v.input;
                }
                inside(b, v, ['input']);
                break;
            case 'reasoningContent':
                if (!isObject(v)) { bad('a reasoningContent delta that is not an object'); }
                known(v, ['text', 'signature', 'redactedContent'], where);
                into('reasoning');
                for (const rk of Object.keys(v)) {
                    const rv = v[rk];
                    if (rv === null || rv === undefined) { b.inside = b.inside || {}; grow(b.inside, rk, rv); continue; }
                    if (typeof rv !== 'string') { bad('a reasoningContent ' + rk + ' that is not text'); }
                    if (rk === 'text') { b.text += rv; }
                    else if (rk === 'signature') { b.signature = str(b.signature) + rv; }
                    else if (rk === 'redactedContent') { b.redacted += rv; }
                    else { b.inside = b.inside || {}; put(b.inside, rk, str(get(b.inside, rk)) + rv); }        // one added later
                }
                break;
            case 'toolResult':
                if (!Array.isArray(v)) { bad('a toolResult delta that is not a list'); }
                into('toolResult');
                for (const item of v) {
                    if (!isObject(item)) { bad('a toolResult piece that is not an object'); }
                    known(item, ['text'], where);
                    const last = b.content[b.content.length - 1];
                    if (typeof item.text === 'string' && Object.keys(item).length === 1 && isObject(last) && Object.keys(last).length === 1 && typeof last.text === 'string') { last.text += item.text; }
                    else { b.content.push(copy(item)); }
                }
                break;
            case 'image':
                if (!isObject(v)) { bad('an image delta that is not an object'); }
                known(v, ['source', 'error'], where);
                known(v.source, ['bytes'], where);
                into('image');
                if (isObject(v.source) && typeof v.source.bytes === 'string') { b.bytes += v.source.bytes; }
                if (v.error !== undefined) { b.error = copy(v.error); }
                inside(b, v, ['source', 'error']);
                if (isObject(v.source)) { inside(b, v.source, ['bytes']); }
                break;
            default:                                                    // a kind added later: kept under its own name, text in pieces joined
                if (!b) { b = converseBlock('other'); st.blocks.set(idx, b); }
                if (!b.more) { b.more = {}; }
                put(b.more, k, merge(get(b.more, k), v, 'delta'));
        }
    }
}
function converseJson(st) {
    const content = sorted(st.blocks).map(i => withMore(converseOne(st.blocks.get(i), i), st.blocks.get(i).more || {}));
    const out = { output: { message: { role: st.role || 'assistant', content } } };
    for (const k of Object.keys(st.top)) { put(out, k, copy(st.top[k])); }
    return st.rest.into(out);
}
function converseOne(b, i) {
    switch (b.kind) {
        case 'toolUse': {
            const tu = copy(b.head);
            // The input arrives as JSON text in pieces: parsed when whole, kept as the text when cut short.
            if (b.input !== '') { setInput(tu, jsonOrText(b.input, 'the toolUse input of content block ' + i), b.first); } else { tu.input = b.first !== undefined ? copy(b.first) : {}; }
            return { toolUse: withMore(tu, b.inside || {}) };
        }
        case 'reasoning': {
            const rc = {};
            if (b.text !== '' || b.signature !== undefined || b.redacted === '') {
                rc.reasoningText = { text: b.text };
                if (b.signature !== undefined) { rc.reasoningText.signature = b.signature; }
            }
            if (b.redacted !== '') { rc.redactedContent = b.redacted; }
            return { reasoningContent: withMore(rc, b.inside || {}) };
        }
        case 'toolResult': { const tr = copy(b.head); tr.content = copy(b.content); return { toolResult: tr }; }
        case 'image': {
            const im = copy(b.head);
            if (b.bytes !== '') { im.source = { bytes: b.bytes }; }
            if (b.error !== undefined) { im.error = copy(b.error); }
            return { image: withMore(im, b.inside || {}) };
        }
        case 'other': return {};
        default:                                                    // text, which with citations is a citationsContent block
            return b.citations.length ? { citationsContent: { content: [{ text: b.text }], citations: copy(b.citations) } } : { text: b.text };
    }
}

/* InvokeModelWithResponseStream -> the Anthropic message: chunk frames whose payload is {"bytes": base64 of one
 * Anthropic stream event}. A chunk that doesn't hold an Anthropic event is unreadable (no other model is read here). */
function isBase64(b) {
    if (b.length % 4 !== 0) { return false; }
    const end = b.length - (b.slice(-2) === '==' ? 2 : (b.slice(-1) === '=' ? 1 : 0));
    return !/[^A-Za-z0-9+/]/.test(end === b.length ? b : b.slice(0, end));
}
const CHUNK_READ = new Set(['bytes']);
function invokeStream(bytes) {
    const frames = framesOf(bytes), acc = anthropicAccumulator();
    for (let n = 0; n < frames.length; n++) {
        const kind = messageKind(frames[n], n);
        if (kind !== 'event') {
            const ex = frameException(frames[n], kind, frames, n);
            return { exception: { type: ex.type, message: ex.message, before: acc.json(), said: ex.said } };
        }
        const ev = eventOf(frames[n], n), where = 'chunk frame ' + n;
        if (ev.type !== 'chunk') { acc.rest.event(ev.type, ev.data, NONE); continue; }                        // an event type added later
        known(ev.data, ['bytes'], where);
        acc.rest.members(ev.data, CHUNK_READ);
        const b64 = ev.data.bytes;
        if (typeof b64 !== 'string' || !isBase64(b64)) { unreadable(where + ': its bytes are not base64'); }
        let d;
        d = checkedJson(Buffer.from(b64, 'base64').toString('utf8'), where + ': its bytes are not JSON', where + ': its bytes');
        known(d, ANTHROPIC_EVENT, where);
        if (!isObject(d) || typeof d.type !== 'string') { unreadable(where + ': its bytes are not an Anthropic event'); }
        if (d.type === 'error') {
            if (n < frames.length - 1) { unreadable('frame ' + (n + 1) + ' follows the error event in frame ' + n); }
            return { exception: anthropicError(d, acc) };
        }
        acc.add(d, where);
    }
    return { json: acc.json() };
}

/* ---- refusals as streams -------------------------------------------------------------------------------------------
 * The SSE ones are the events each API sends for a short reply; the Bedrock ones are event streams shaped as Bedrock
 * writes them, with valid CRCs. meta: {model, id, created (seconds), streamKind ('json-array' for a
 * Gemini client without alt=sse)}. Gemini's modelVersion is always prisma-airs. */

function sse(event, obj) { return (event ? 'event: ' + event + '\n' : '') + 'data: ' + (typeof obj === 'string' ? obj : JSON.stringify(obj)) + '\n\n'; }
function sseBody(text) { return { contentType: SSE_TYPE, body: Buffer.from(text, 'utf8') }; }
function esEvent(type, obj) { return { headers: { ':event-type': type, ':content-type': JSON_TYPE, ':message-type': 'event' }, payload: JSON.stringify(obj) }; }

function refusalStream(format, text, meta) {
    const m = isObject(meta) ? meta : {};
    const t = text === undefined || text === null ? '' : String(text);
    const now = typeof m.created === 'number' ? m.created : Math.floor(Date.now() / 1000);
    const model = typeof m.model === 'string' && m.model !== '' ? m.model : 'prisma-airs';
    const id = fallback => (typeof m.id === 'string' && m.id !== '' ? m.id : fallback);
    switch (format) {
        case 'openai-chat': {
            const chunk = choice => ({ id: id('chatcmpl-prisma-airs'), object: 'chat.completion.chunk', created: now, model, choices: [choice] });
            return sseBody(sse('', chunk({ index: 0, delta: { role: 'assistant', content: t }, finish_reason: null })) +
                           sse('', chunk({ index: 0, delta: {}, finish_reason: 'stop' })) + 'data: [DONE]\n\n');
        }
        case 'anthropic':
            return sseBody(anthropicRefusal(t, id('msg_prisma_airs'), model).map(e => sse(e.type, e)).join(''));
        case 'gemini': {
            const body = { candidates: [{ content: { role: 'model', parts: [{ text: t }] }, finishReason: 'STOP', index: 0 }],
                           usageMetadata: { promptTokenCount: 0, candidatesTokenCount: 0, totalTokenCount: 0 }, modelVersion: 'prisma-airs' };
            if (m.streamKind === 'json-array') { return { contentType: JSON_TYPE, body: Buffer.from(JSON.stringify([body]), 'utf8') }; }
            return sseBody('data: ' + JSON.stringify(body) + '\r\n\r\n');
        }
        case 'openai-responses':
            return sseBody(responsesRefusal(t, id('resp_prisma_airs'), model, now));
        case 'bedrock-converse':
            return { contentType: ES_TYPE, body: encode([
                esEvent('messageStart', { role: 'assistant' }),
                esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { text: t } }),
                esEvent('contentBlockStop', { contentBlockIndex: 0 }),
                esEvent('messageStop', { stopReason: 'end_turn' }),
                esEvent('metadata', { usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 }, metrics: { latencyMs: 0 } })
            ]) };
        case 'bedrock-invoke':
            return { contentType: ES_TYPE, body: encode(anthropicRefusal(t, id('msg_prisma_airs'), model)
                .map(e => esEvent('chunk', { bytes: Buffer.from(JSON.stringify(e), 'utf8').toString('base64') }))) };
        default:
            return null;
    }
}
function anthropicRefusal(text, id, model) {
    const head = { id, type: 'message', role: 'assistant', model, content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 0, output_tokens: 0 } };
    return [
        { type: 'message_start', message: head },
        { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
        { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text } },
        { type: 'content_block_stop', index: 0 },
        { type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output_tokens: 0 } },
        { type: 'message_stop' }
    ];
}
function responsesRefusal(text, id, model, now) {
    const part = { type: 'output_text', text, annotations: [] };
    const item = { type: 'message', id: 'msg_prisma_airs', status: 'completed', role: 'assistant', content: [part] };
    const usage = () => ({ input_tokens: 0, output_tokens: 0, total_tokens: 0 });
    const head = { id, object: 'response', created_at: now, status: 'in_progress', model, output: [], usage: usage() };
    const done = { id, object: 'response', created_at: now, status: 'completed', model, output: [item], usage: usage() };
    const where = extra => Object.assign({ item_id: 'msg_prisma_airs', output_index: 0, content_index: 0 }, extra);
    const list = [
        ['response.created', { response: head }],
        ['response.output_item.added', { output_index: 0, item: { type: 'message', id: 'msg_prisma_airs', status: 'in_progress', role: 'assistant', content: [] } }],
        ['response.content_part.added', where({ part: { type: 'output_text', text: '', annotations: [] } })],
        ['response.output_text.delta', where({ delta: text })],
        ['response.output_text.done', where({ text })],
        ['response.content_part.done', where({ part })],
        ['response.output_item.done', { output_index: 0, item }],
        ['response.completed', { response: done }]
    ];
    return list.map((e, seq) => { const o = e[1]; o.type = e[0]; o.sequence_number = seq; return sse(e[0], o); }).join('');
}
