'use strict';
/*
 * airs-error.js: the error rule's GatewayScript action for Prisma AIRS on IBM DataPower Gateway.
 *
 * DataPower runs the error rule when it fails itself: a script that stopped, a back side that timed out, a body over
 * the gateway's size cap. Without this action the client would get DataPower's SOAP fault. Here it gets a refusal in
 * its own format, x-airs-kind: failure, saying the check could not be completed: as a stream for a client that asked
 * for one, a JSON-RPC error with the request's id on MCP, and a fixed HTTP 503 JSON when the format is unknown.
 * Nothing the client sent is passed on from here.
 *
 * The client's format comes from the request leg's hand-off in the 'airs' context (pending or final), else from the
 * request's path and this action's settings (the MCP gateway's actions carry apiFormat=mcp). The status goes in
 * var://service/error-protocol-response and on headerMetadata.response, and its reason phrase in
 * var://service/error-protocol-reason-phrase (left alone, DataPower keeps its own: "200 Internal Server Error"). One log
 * line, with no content and no key.
 */

// Where the modules and settings live in the domain. The offline harness maps these paths to the source tree.
const CORE_PATH = 'local:///airs/airs-core.js';
const STREAMS_PATH = 'local:///airs/airs-streams.js';
const SETTINGS_PATH = 'local:///airs/airs-config.json';
const CONTEXT_NAME = 'airs';
const STATE_NAME = 'state';
// The answer when even the core can't be loaded: the core's own fixed answer, written out here.
const FIXED = {
    status: 503, contentType: 'application/json', headers: { 'x-airs-blocked': 'true', 'x-airs-kind': 'failure' },
    body: '{"error":{"message":"Prisma AIRS could not complete its check, so this was not passed on.","type":"prisma_airs_unavailable","code":"prisma_airs_unavailable"}}'
};

const hm = require('header-metadata');
const sm = require('service-metadata');
const fs = require('fs');
let core = null, streams = null;
try { core = require(CORE_PATH); } catch (e) { core = null; }
try { streams = require(STREAMS_PATH); } catch (e) { streams = null; }

const t0 = Date.now();
let written = false, logged = false;

/* ---- small helpers ------------------------------------------------------------------------------------------------ */

// A service variable by its var://service/ name (measured, L7), else by the service-metadata property of the same
// meaning, else the fallback (getVar throws for a name DataPower doesn't know).
function serviceVar(name, prop, fallback) {
    let v;
    try { v = sm.getVar(name); } catch (e) { v = undefined; }
    if (v === undefined || v === null || v === '') { try { v = sm[prop]; } catch (e2) { v = undefined; } }
    return v === undefined || v === null || v === '' ? fallback : String(v);
}
function asBuffer(x) {
    if (Buffer.isBuffer(x)) { return x; }
    return Buffer.from(x === undefined || x === null ? '' : String(x), 'utf8');
}
function parsed(text) {
    if (typeof text !== 'string' || text === '') { return undefined; }
    try { return JSON.parse(text); } catch (e) { return undefined; }
}
// The request leg's hand-off, pending or final; undefined when there is none.
function readState() {
    let raw;
    try {
        const ctx = session.name(CONTEXT_NAME);
        raw = ctx ? ctx.getVariable(STATE_NAME) : undefined;
    } catch (e) {
        return undefined;
    }
    if (Buffer.isBuffer(raw)) { raw = raw.toString('utf8'); }
    const s = parsed(raw);
    return s !== null && typeof s === 'object' && !Array.isArray(s) ? s : undefined;
}
function readSettings(done) {
    let called = false;
    function once(v) { if (!called) { called = true; done(v); } }
    try {
        fs.readAsJSON(SETTINGS_PATH, function (err, obj) { once(err ? false : obj); });
    } catch (e) {
        if (called) { throw e; }                                       // it came from the steps after the read
        once(false);
    }
}

/* ---- the answer --------------------------------------------------------------------------------------------------- */

function fixedAnswer() {
    return { status: FIXED.status, headers: Object.assign({}, FIXED.headers), contentType: FIXED.contentType, body: asBuffer(FIXED.body) };
}
function answerOf(r) {
    let body = null, type = r.contentType || 'application/json';
    if (r.streaming && streams) {
        const s = streams.refusalStream(r.format, r.message, { model: r.model });
        if (s && s.body) { body = s.body; type = s.contentType; }
    }
    if (body === null) {
        body = r.body !== null && r.body !== undefined ? r.body : JSON.stringify(r.json);
        if (r.streaming) { type = 'application/json'; }
    }
    const headers = {};
    Object.keys(r.headers || {}).forEach(function (k) { if (k.toLowerCase() !== 'content-type') { headers[k] = String(r.headers[k]); } });
    return { status: r.status, reason: r.reason || '', headers: headers, contentType: type, body: asBuffer(body) };
}
// The plan the core's refusal() reads: the request's path and settings, with what the hand-off says on top.
function planFor(cfg, state) {
    const p = core.detect({ method: serviceVar('var://service/protocol-method', 'protocolMethod', 'POST'), uri: serviceVar('var://service/URI', 'URI', ''), headers: {}, body: '',
                            transactionId: serviceVar('var://service/global-transaction-id', 'globalTransactionId', serviceVar('var://service/transaction-id', 'transactionId', '')),
                            serverName: serviceVar('var://service/processor-name', 'processorName', '') }, cfg);
    if (state) {
        if (typeof state.format === 'string') { p.format = state.format; }
        if (typeof state.stream === 'string') { p.stream = state.stream; }
        p.mcpPath = !!state.mcpPath || p.mcpPath;
        p.mcpId = typeof state.mcpId === 'string' ? state.mcpId : '';
        if (typeof state.model === 'string') { p.model = state.model; }
        if (typeof state.bodyModel === 'string') { p.bodyModel = state.bodyModel; }
        p.reqBody = parsed(state.reqBody);
        if (typeof state.txnId === 'string' && state.txnId !== '') { p.txnId = state.txnId; }     // the id the request leg sent and logged
        if (typeof state.dpTxnId === 'string' && state.dpTxnId !== '') { p.dpTxnId = state.dpTxnId; }
    }
    if (p.format === 'unknown' && p.mcpPath) { p.format = 'mcp'; }
    p.route = 'refuse';
    return p;
}
function send(ans) {
    if (written) { return; }                                           // one write
    try { sm.setVar('var://service/error-protocol-response', String(ans.status)); } catch (e) { /* the status below still holds */ }
    if (ans.reason) { try { sm.setVar('var://service/error-protocol-reason-phrase', ans.reason); } catch (e) { /* DataPower's own phrase stays */ } }
    hm.response.statusCode = ans.status;
    Object.keys(ans.headers).forEach(function (k) { hm.response.set(k, ans.headers[k]); });
    hm.response.set('Content-Type', ans.contentType);
    hm.current.set('Content-Type', ans.contentType);
    session.output.write(ans.body);
    written = true;
}
function log(line) {
    if (logged) { return; }
    logged = true;
    console.warn(JSON.stringify(line));
}
// DataPower's own error code (a hex number), for the log line; never its message, which may quote what failed.
function errorCode() {
    const c = serviceVar('var://service/error-code', 'errorCode', '');
    return /^0x[0-9a-fA-F]{1,8}$/.test(c) ? c : '';
}

function answer(domain) {
    const cfg = core.settings(domain, session.parameters || {}, 'request');
    const state = readState();
    const p = planFor(cfg, state);
    let ans = null;
    if (core.FORMATS.indexOf(p.format) >= 0) {
        const message = JSON.parse(core.BACKSTOP.body).error.message;
        ans = answerOf(core.refusal(p, { kind: 'failure', message: message, category: '', scanId: '' }, cfg));
    }
    if (!ans) {
        const b = core.BACKSTOP, headers = {};
        Object.keys(b.headers).forEach(function (k) { if (k.toLowerCase() !== 'content-type') { headers[k] = b.headers[k]; } });
        ans = { status: b.status, reason: b.reason, headers: headers, contentType: b.contentType, body: asBuffer(b.body) };
    }
    send(ans);
    const code = errorCode();
    const d = { mode: cfg.mode, route: 'refuse', stream: p.stream, outcome: 'failure', kind: 'failure', detections: '', scanId: '', airsStatus: '',
                chars: '', scans: '', masked: false, note: 'the error rule answered' + (code ? ' (DataPower error ' + code + ')' : '') + (state ? '' : '; no hand-off') };
    const line = core.logLine(p, d, Date.now() - t0);
    line.leg = 'error';
    log(line);
}

// A step above failed: the fixed answer, unless an answer went out already.
function last(e) {
    const before = written;
    try { send(fixedAnswer()); } catch (e2) { /* nothing more can be done here */ }
    const name = e && e.name ? String(e.name).replace(/[^A-Za-z]/g, '').slice(0, 40) : 'Error';
    const note = before ? 'the error rule stopped after its answer (' + name + ')' : 'the error rule used its fixed answer (' + name + ')';
    try { log({ v: 'panw-airs-dp1', leg: 'error', outcome: 'failure', kind: 'failure', note: note }); } catch (e3) { /* no log */ }
}

try {
    if (!core) { throw new Error('the core could not be loaded'); }
    readSettings(function (domain) {
        try { answer(domain); } catch (e) { last(e); }
    });
} catch (e) {
    last(e);
}
