'use strict';
/*
 * What the stream tests share: the module under test, the fixtures, and a list of cases per file. Not a test file
 * itself (run.js runs only *.test.js). Test text is harmless markers only (AIRSIBM-MARKER, the test card).
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const ROOT = path.join(__dirname, '..', '..');
// AIRS_STREAMS names another copy of the module to test (a mutation check: a broken copy must fail cases).
const S = require(process.env.AIRS_STREAMS || path.join(ROOT, 'src', 'gatewayscript', 'airs-streams.js'));
const FIX = path.join(ROOT, 'test', 'fixtures');
const ES_TYPE = 'application/vnd.amazon.eventstream';
const SSE_TYPE = 'text/event-stream';
const MARKER = 'AIRSIBM-MARKER';
const CARD = '4111 1111 1111 1111';

// A file's cases: test(title, fn) adds one; a case fails when fn throws.
function suite() {
    const cases = [];
    return { cases, test: (name, fn) => { cases.push({ name, fn }); } };
}
function bytes(rel) { return fs.readFileSync(path.join(FIX, rel)); }
function text(rel) { return fs.readFileSync(path.join(FIX, rel), 'utf8'); }
function json(rel) { return JSON.parse(text(rel)); }
function generated() { return json('streams/generated/index.json'); }

// The Error decode throws for these bytes; a failure when it throws none.
function decodeError(buf) {
    try { S.decode(buf); } catch (e) { return e; }
    throw new assert.AssertionError({ message: 'decode did not throw' });
}
// A frame from raw header bytes. Its CRCs come from zlib, not from the module under test.
function rawFrame(hb, payload, total, hlen) {
    const p = Buffer.isBuffer(payload) ? payload : Buffer.from(payload || '', 'utf8');
    const t = total === undefined ? 12 + hb.length + p.length + 4 : total;
    const prelude = Buffer.alloc(8);
    prelude.writeUInt32BE(t, 0);
    prelude.writeUInt32BE(hlen === undefined ? hb.length : hlen, 4);
    const pc = Buffer.alloc(4);
    pc.writeUInt32BE(zlib.crc32(prelude), 0);
    const msg = Buffer.concat([prelude, pc, hb, p]);
    const mc = Buffer.alloc(4);
    mc.writeUInt32BE(zlib.crc32(msg), 0);
    return Buffer.concat([msg, mc]);
}
// One raw string header (type 7).
function strHeader(name, value) {
    const n = Buffer.from(name, 'utf8'), v = Buffer.from(value, 'utf8'), len = Buffer.alloc(2);
    len.writeUInt16BE(v.length, 0);
    return Buffer.concat([Buffer.from([n.length]), n, Buffer.from([7]), len, v]);
}
// An event frame as Bedrock writes one, through the module's encoder.
function esEvent(type, obj) {
    return { headers: { ':event-type': type, ':content-type': 'application/json', ':message-type': 'event' }, payload: JSON.stringify(obj) };
}
function esException(type, message) {
    return { headers: { ':exception-type': type, ':content-type': 'application/json', ':message-type': 'exception' }, payload: JSON.stringify({ message }) };
}
// One SSE event, as a server writes it; eol is "\n", "\r\n" or "\r".
function ev(event, data, eol) {
    const e = eol || '\n';
    return (event ? 'event: ' + event + e : '') + 'data: ' + (typeof data === 'string' ? data : JSON.stringify(data)) + e + e;
}
// The assembled reply, or a failure that shows what came back instead.
function assembled(r) {
    if (!r || r.json === undefined) { throw new assert.AssertionError({ message: 'expected {json}, got ' + JSON.stringify(r) }); }
    return r.json;
}
function unreadableOf(r, part) {
    if (!r || typeof r.unreadable !== 'string') { throw new assert.AssertionError({ message: 'expected {unreadable}, got ' + JSON.stringify(r).slice(0, 600) }); }
    if (part !== undefined && r.unreadable.indexOf(part) < 0) {
        throw new assert.AssertionError({ message: 'the reason ' + JSON.stringify(r.unreadable) + ' does not say ' + JSON.stringify(part) });
    }
    return r.unreadable;
}
function exceptionOf(r) {
    if (!r || !r.exception) { throw new assert.AssertionError({ message: 'expected {exception}, got ' + JSON.stringify(r).slice(0, 600) }); }
    return r.exception;
}
function without(obj, keys) { const o = JSON.parse(JSON.stringify(obj)); for (const k of keys) { delete o[k]; } return o; }
// A small seeded generator, so the random cases are the same on every run.
function rng(seed) {
    let a = seed >>> 0;
    return () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

module.exports = {
    S, assert, fs, path, zlib, ROOT, FIX, ES_TYPE, SSE_TYPE, MARKER, CARD,
    suite, bytes, text, json, generated, decodeError, rawFrame, strHeader, esEvent, esException, ev,
    assembled, unreadableOf, exceptionOf, without, rng
};
