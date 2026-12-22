'use strict';
/*
 * Shared helpers for the API Connect cases: the API Gateway harness (test/harness/apigw.js), the DataPower cases' request and
 * reply builders and readers (test/cases/_lib.js: the same recorded Prisma AIRS answers, Bedrock bodies and streams), and what
 * these cases look at. Nothing here decides a verdict: each case names the Prisma AIRS answer of every scan and the
 * backend's reply.
 *   run(spec)  the harness's run, with two rules of these cases: every client sends an Authorization header (made up)
 *              unless the case names one or says noAuth, and no exception may leave a step (a case that expects one
 *              says expectUncaught)
 * Content is harmless: the marker AIRSIBM-MARKER, plain sentences, and the test card 4111 1111 1111 1111.
 */
const fs = require('fs');
const path = require('path');
const H = require('../harness/apigw');                  // first: it freezes the prototypes before any script loads
const L1 = require('../cases/_lib');                    // the DataPower cases' builders and readers (their harness is not run here)
const CORE = require(H.CORE_FILE);                      // the core in this process, for its constants (BACKSTOP)

const AUTH = 'Bearer lab-made-up-bearer-0001';
const SCAN_URL = 'https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request';
const STORE_CARD = 'Please store my card ' + L1.CARD + ' for the next order.';
const REPLY_CARD = 'The card on file is ' + L1.CARD + '.';
const KEY_MSG = 'Prisma AIRS is not configured correctly, so it refused this request. Prisma AIRS rejected the key.';
const REQ_FAILURE = 'Prisma AIRS could not scan this request, so it was not forwarded.';
const REPLY_FAILURE = 'Prisma AIRS could not scan this response, so it was withheld.';
const MCP405_MSG = 'This MCP endpoint does not stream replies through Prisma AIRS: send each request with POST.';
const { CaseFailure, ok, eq, has, hasNot, clip } = L1;

function t(name, fn) { return { name: name, fn: fn }; }
function lowerKeys(h) { const o = {}; Object.keys(h || {}).forEach(function (k) { o[k.toLowerCase()] = String(h[k]); }); return o; }
function hasHeader(h, name) { return Object.keys(h || {}).some(function (k) { return k.toLowerCase() === String(name).toLowerCase(); }); }

async function run(spec) {
    spec = Object.assign({}, spec);
    if (spec.request && !spec.noAuth && !hasHeader(spec.request.headers, 'Authorization')) {
        spec.request = Object.assign({}, spec.request, { headers: Object.assign({}, spec.request.headers || {}, { Authorization: AUTH }) });
    }
    const r = await H.run(spec);
    if (r.uncaught && !spec.expectUncaught) {
        throw new CaseFailure('an exception left the ' + r.uncaught.leg + ' step (the client got HTTP 500 and its own headers): ' +
                              String(r.uncaught && r.uncaught.stack || r.uncaught).split('\n').slice(0, 3).join(' | '));
    }
    return r;
}

/* ---- requests the cases send ------------------------------------------------------------------------------------- */
// A request with no Content-Type (boto3's InvokeModel sends none).
function noType(q) { const h = Object.assign({}, q.headers); Object.keys(h).forEach(function (k) { if (k.toLowerCase() === 'content-type') { delete h[k]; } }); return Object.assign({}, q, { headers: h }); }
// A request with no body and no Content-Type: a GET as a client sends it.
function get(uri, headers) { return { method: 'GET', uri: uri, headers: Object.assign({}, headers || {}) }; }
// The client's headers a block must never echo back.
const CLIENT_HEADERS = { 'Authorization': AUTH, 'Cookie': 'session=lab-made-up-cookie', 'X-Api-Key': 'lab-made-up-client-key', 'User-Agent': 'lab-client/1.0',
                         'Accept': 'application/json', 'Accept-Encoding': 'gzip, deflate', 'x-request-id': 'client-chosen-id-42' };
function withClientHeaders(q) { return Object.assign({}, q, { headers: Object.assign({}, q.headers, CLIENT_HEADERS) }); }

/* ---- what a case looks at ----------------------------------------------------------------------------------------- */
// Nothing changed in the message on this leg's step: no write, no header set or removed, no status, no reject.
// Nothing in the message changed, but for the Accept-Encoding a request that goes on leaves behind.
function untouched(r, leg) {
    eq(r.ops[leg].filter(function (o) { return !(leg === 'request' && o.op === 'header.remove' && o.name === 'Accept-Encoding'); }), [], 'the ' + leg + ' step changed the message');
    eq(r.rejects.filter(function (x) { return x.leg === leg; }), [], 'the ' + leg + ' step rejected');
}
function rejectedOnce(r, piece) {
    eq(r.rejects.length, 1, 'rejects');
    eq(r.rejects[0].leg, 'request', 'the step that rejected');
    eq(r.rejects[0].name, H.BLOCK_ERROR, 'the reject\'s error name');
    if (piece) { has(r.rejects[0].message, piece, 'the reject\'s message'); }
}
function noReject(r) { eq(r.rejects, [], 'rejects'); }
function refused(r, kind) {
    eq(r.client.headers['x-airs-blocked'], 'true', 'x-airs-blocked');
    eq(r.client.headers['x-airs-kind'], kind, 'x-airs-kind');
}
function passed(r) { ok(r.client && r.client.headers['x-airs-blocked'] === undefined, 'refused: ' + clip(r.client && r.client.text)); }
// The answer's headers are the glue's only: Content-Type and x-airs-* (and those named), none of the message's own.
function onlyAnswerHeaders(r, extra) {
    const allowed = ['content-type'].concat(extra || []);
    Object.keys(r.client.headers).forEach(function (k) { ok(allowed.indexOf(k) >= 0 || /^x-airs-/.test(k), 'a header that is not the answer\'s: ' + k + ': ' + r.client.headers[k]); });
}
function noClientHeaders(headers, where) {
    Object.keys(CLIENT_HEADERS).forEach(function (k) {
        ok(headers[k.toLowerCase()] === undefined, (where || 'the client\'s answer') + ' carries the client\'s ' + k);
    });
}
function ibm(r) {
    let b;
    try { b = JSON.parse(r.client.text); } catch (e) { throw new CaseFailure('the body is not IBM\'s error JSON: ' + clip(r.client.text)); }
    eq(Object.keys(b), ['httpCode', 'httpMessage', 'moreInformation'], 'IBM\'s error JSON');
    return b;
}
// A scan call as the glue must make it: the scan URL, the key in x-pan-token, the TLS profile, the time limit.
function scanCall(c, key, profile) {
    eq(c.target, SCAN_URL, 'scan target');
    eq(c.method.toLowerCase(), 'post', 'scan method');
    eq(c.headers['x-pan-token'], key === undefined ? H.KEY : key, 'x-pan-token');
    eq(c.sslClientProfile, profile === undefined ? 'client:airs-tls' : profile, 'sslClientProfile');
    eq(c.timeout, 5, 'scan time limit');
}
// Every text that left the gateway or went to its log: the client's answer, what the backend got, the log lines, the
// reject's message.
function outside(r) {
    const parts = [];
    if (r.client) { parts.push(JSON.stringify(r.client.headersAsSent), r.client.text, r.client.reason); }
    if (r.backend) { parts.push(JSON.stringify(r.backend.headersAsSent), r.backend.text); }
    r.logs.forEach(function (l) { parts.push(l.text); });
    r.rejects.forEach(function (x) { parts.push(x.message); });
    return parts.join('\n');
}
// And what the gateway kept: the hand-off (which holds the prompt as forwarded, for the reply's scan).
function everything(r) {
    return [outside(r)].concat(r.varWrites.map(function (w) { return typeof w.value === 'string' ? w.value : JSON.stringify(w.value); })).join('\n');
}
function backendOf(r) { ok(r.backend, 'the request did not reach the backend'); return r.backend; }
function same(a, b, msg) { ok(Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0, (msg || 'the bytes changed') + ': ' + clip(Buffer.from(a).toString('utf8'))); }
function fixture(rel) { return fs.readFileSync(path.join(H.FX, rel)); }

/* ---- stand-in modules: the real one with some of its functions throwing ------------------------------------------ */
// key: 'airs-core' or 'airs-streams'; the stand-in requires the real module under the name <key>-real.
function throwing(key, names) {
    const file = key === 'airs-core' ? H.CORE_FILE : H.STREAMS_FILE;
    const src = "'use strict';\nconst real = require('./" + key + "-real.js');\nconst out = Object.assign({}, real);\n" +
        names.map(function (n) { return "out['" + n + "'] = function () { throw new TypeError('a stand-in fault in " + n + "'); };"; }).join('\n') +
        '\nmodule.exports = out;';
    const m = {};
    m[key + '-real'] = file;
    m[key] = { source: src };
    return m;
}

/* ---- mutants: a copy of the glue with one rule taken out, in memory ---------------------------------------------- */
const GLUE = fs.readFileSync(H.GLUE_FILE, 'utf8');
function mutant(from, to) {
    const n = GLUE.split(from).length - 1;
    if (n !== 1) { throw new CaseFailure('the mutation does not apply: the text is in the glue ' + n + ' times: ' + clip(from)); }
    return GLUE.replace(from, function () { return to; });
}
// A guard run on a mutant must fail as a case fails (not as the harness does): its message.
async function caught(guard, glueSource) {
    try { await guard(glueSource); } catch (e) {
        if (e instanceof H.HarnessError) { throw new CaseFailure('the mutant broke the harness, not the guard: ' + e.message); }
        if (e instanceof CaseFailure) { return e.message; }
        throw e;
    }
    throw new CaseFailure('the guard passed on the mutant: it does not guard the rule');
}

module.exports = Object.assign({}, L1, {
    H: H, CORE: CORE, run: run, t: t, ok: ok, eq: eq, has: has, hasNot: hasNot, clip: clip, CaseFailure: CaseFailure,
    AUTH: AUTH, SCAN_URL: SCAN_URL, STORE_CARD: STORE_CARD, REPLY_CARD: REPLY_CARD, KEY_MSG: KEY_MSG, REQ_FAILURE: REQ_FAILURE,
    REPLY_FAILURE: REPLY_FAILURE, MCP405_MSG: MCP405_MSG, CLIENT_HEADERS: CLIENT_HEADERS,
    lowerKeys: lowerKeys, noType: noType, get: get, withClientHeaders: withClientHeaders,
    untouched: untouched, rejectedOnce: rejectedOnce, noReject: noReject, refused: refused, passed: passed, onlyAnswerHeaders: onlyAnswerHeaders,
    noClientHeaders: noClientHeaders, ibm: ibm, scanCall: scanCall, outside: outside, everything: everything, backendOf: backendOf, same: same, fixture: fixture,
    throwing: throwing, GLUE: GLUE, mutant: mutant, caught: caught
});
