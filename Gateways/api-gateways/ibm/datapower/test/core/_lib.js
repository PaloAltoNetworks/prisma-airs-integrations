'use strict';
/*
 * Shared helpers for the airs-core unit cases: the request shapes, the recorded Prisma AIRS answers, and exchange(),
 * which drives both legs the way the DataPower glue does (settings, plan, scans in order with the early stop, decide,
 * carry). Nothing here decides a verdict: each case names the answers its scans get.
 * Content is harmless: the marker AIRSIBM-MARKER, plain sentences, and the test card 4111 1111 1111 1111.
 */
const fs = require('fs');
const path = require('path');
// AIRS_CORE_PATH runs the cases against another copy of the core (a staged package, say).
const core = require(process.env.AIRS_CORE_PATH || path.join(__dirname, '..', '..', 'src', 'gatewayscript', 'airs-core.js'));

const CARD = '4111 1111 1111 1111';
const MASKED = 'XXXXXXXXXXXXXXXXXXX';
const MARK = 'AIRSIBM-MARKER';
const FX = path.join(__dirname, 'fixtures', 'airs');
const BEDROCK_FX = path.join(__dirname, '..', 'fixtures', 'bedrock');
const MODEL_ID = 'us.anthropic.claude-haiku-4-5-20251001-v1:0';
const MODEL_ENC = 'us.anthropic.claude-haiku-4-5-20251001-v1%3A0';

/* ---- the registry and assertions ---------------------------------------------------------------------------------- */
const tests = [];
let currentFile = '';
function setFile(f) { currentFile = f; }
function test(name, fn) { tests.push({ name: name, fn: fn, file: currentFile }); }
class Failure extends Error {}
function ok(cond, msg) { if (!cond) { throw new Failure(msg || 'expected true'); } }
function eq(a, b, msg) {
    const sa = JSON.stringify(a), sb = JSON.stringify(b);
    if (sa !== sb) { throw new Failure((msg ? msg + ': ' : '') + 'got ' + clip(sa) + ', want ' + clip(sb)); }
}
function has(text, piece, msg) { if (String(text).indexOf(piece) === -1) { throw new Failure((msg ? msg + ': ' : '') + clip(JSON.stringify(piece)) + ' not in ' + clip(JSON.stringify(String(text)))); } }
function hasNot(text, piece, msg) { if (String(text).indexOf(piece) !== -1) { throw new Failure((msg ? msg + ': ' : '') + clip(JSON.stringify(piece)) + ' found in ' + clip(JSON.stringify(String(text)))); } }
function clip(s) { s = String(s); return s.length > 300 ? s.slice(0, 300) + '...' : s; }
// The pieces appear in this order; returns null, or the first piece out of place.
function inOrder(t, pieces) { let at = 0; for (let i = 0; i < pieces.length; i++) { const f = t.indexOf(pieces[i], at); if (f < 0) { return pieces[i]; } at = f + pieces[i].length; } return null; }

/* ---- recorded and written Prisma AIRS answers ------------------------------------------------------------------- */
function fixture(name) { return JSON.parse(fs.readFileSync(path.join(FX, name + '.json'), 'utf8')); }
function recorded(name) { const fx = fixture(name); return { status: fx.status, body: JSON.stringify(fx.body) }; }
// A recorded block-with-masked-copy turned into an allow, as a profile whose sensitive-data action is allow would answer.
function asAllow(name) { const fx = fixture(name); fx.body.action = 'allow'; fx.body.category = 'benign'; return { status: fx.status, body: JSON.stringify(fx.body) }; }
function status(code, body) { return { status: code, body: body === undefined ? '' : (typeof body === 'string' ? body : JSON.stringify(body)) }; }
function synthetic(obj) { return status(200, obj); }
// No answer at all: urlopen's error, as DataPower gives it (L4).
function noAnswer() { return { error: { errorCode: '0x01130006', errorDescription: 'timed out' } }; }
function bedrockFixture(name) { return fs.readFileSync(path.join(BEDROCK_FX, name), 'utf8'); }

/* ---- request and reply shapes ------------------------------------------------------------------------------------- */
const P = {
    gemini: '/v1/projects/p/locations/global/publishers/google/models/gemini-x:generateContent',
    geminiStream: '/v1/projects/p/locations/global/publishers/google/models/gemini-x:streamGenerateContent',
    chat: '/v1/chat/completions', responses: '/v1/responses', anthropic: '/v1/messages',
    claudeVertex: '/v1/projects/p/locations/global/publishers/anthropic/models/claude-x:rawPredict',
    mcp: '/mcp',
    converse: '/model/' + MODEL_ENC + '/converse', converseStream: '/model/' + MODEL_ENC + '/converse-stream',
    invoke: '/model/' + MODEL_ENC + '/invoke', invokeStream: '/model/' + MODEL_ENC + '/invoke-with-response-stream'
};
function req(uri, body, headers, method) {
    return { method: method || 'POST', uri: uri, headers: Object.assign({ 'Content-Type': 'application/json' }, headers || {}),
             body: body === undefined ? '' : (typeof body === 'string' ? body : JSON.stringify(body)), transactionId: '700001', serverName: 'airs-mcp' };
}
function chat(messages, extra, headers) { return req(P.chat, Object.assign({ model: 'm', messages: messages }, extra || {}), headers); }
function anthropic(messages, extra, headers) { return req(P.anthropic, Object.assign({ model: 'm', max_tokens: 32000, messages: messages }, extra || {}), headers); }
function responses(input, extra, headers) { return req(P.responses, Object.assign({ model: 'm', input: input }, extra || {}), headers); }
function gemini(contents, extra, headers) { return req(P.gemini, Object.assign({ contents: contents }, extra || {}), headers); }
function converse(messages, extra, headers, uri) { return req(uri || P.converse, Object.assign({ messages: messages }, extra || {}), headers); }
function invoke(messages, extra, headers, uri) { return req(uri || P.invoke, Object.assign({ anthropic_version: 'bedrock-2023-05-31', max_tokens: 60, messages: messages }, extra || {}), headers); }
function user(text) { return { role: 'user', parts: [{ text: text }] }; }
function cuser(text) { return { role: 'user', content: [{ text: text }] }; }
function mcpReq(body, headers) { return req(P.mcp, body, Object.assign({ Accept: 'application/json, text/event-stream' }, headers || {})); }
function rpc(method, params, id) { const m = { jsonrpc: '2.0' }; if (id !== undefined) { m.id = id; } m.method = method; if (params !== undefined) { m.params = params; } return m; }
function mcp(method, params, id, headers) { return mcpReq(rpc(method, params || {}, id === undefined ? 1 : id), headers); }
function call(id, text, name) { return rpc('tools/call', { name: name || 'echo', arguments: { text: text } }, id); }
function reply(body, contentType, st, headers) {
    return { status: st || 200, headers: Object.assign({ 'Content-Type': contentType || 'application/json' }, headers || {}), body: typeof body === 'string' ? body : JSON.stringify(body) };
}
// A stream that airs-streams.js assembled into its JSON shape.
function streamed(json, kind) { return { status: 200, headers: { 'Content-Type': kind === 'eventstream' ? 'application/vnd.amazon.eventstream' : 'text/event-stream' }, body: '', json: json, streamed: kind || 'sse' }; }
function answer(id, result) { return reply({ jsonrpc: '2.0', id: id, result: result }); }
function chatReply(text) { return reply({ id: 'chatcmpl-1', object: 'chat.completion', model: 'm', choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: 'stop' }] }); }
function filler(n) { const s = 'The bakery on the corner opens at seven and sells rye bread until noon. '; let out = ''; while (out.length < n) { out += s; } return out.slice(0, n); }
function b64(s) { return Buffer.from(s, 'utf8').toString('base64'); }

/* ---- driving the legs as the glue does ---------------------------------------------------------------------------- */
// The text a set of scans sent, every entry's prompt, response, and tool event input and output.
function textOfScans(scans) {
    const out = [];
    scans.forEach(function (s) {
        (s && s.contents || []).forEach(function (c) {
            if (c.prompt) { out.push(c.prompt); }
            if (c.response) { out.push(c.response); }
            if (c.tool_event) { out.push(String(c.tool_event.input || '')); if (c.tool_event.output) { out.push(String(c.tool_event.output)); } }
        });
    });
    return out.join('\n');
}
function legResult(cfg, plan, calls, decision) {
    const scans = calls.map(function (c) { return JSON.parse(c.body); });
    const r = decision.refusal;
    return { cfg: cfg, plan: plan, decision: decision, calls: calls, scans: scans, scanned: textOfScans(scans), refusal: r,
             refused: decision.action === 'refuse', log: core.logLine(plan, decision, 1), outcome: decision.outcome, kind: decision.kind,
             status: r ? r.status : null, body: r ? r.body : null, json: r ? r.json : null, headers: r ? r.headers : {} };
}
/*
 * o: { req, vars (request action parameters), domain (settings file; currentProfile defaults to PROFILE_NAME),
 *      airs: [answers, in turn; the last repeats], reply, replyVars, carry (reply leg only, no request leg) }
 * Returns { request, response }: each leg's plan, decision, scans and refusal, and what the client or backend gets.
 */
function exchange(o) {
    const domain = Object.assign({ currentProfile: 'PROFILE_NAME' }, o.domain || {});
    const airs = (o.airs || []).map(function (a) { return typeof a === 'string' ? recorded(a) : a; });
    let n = 0;
    function next() { const a = airs.length ? airs[Math.min(n, airs.length - 1)] : noAnswer(); n++; return a; }
    function scanAll(plan, cfg) {
        const calls = [], js = [];
        for (let i = 0; i < plan.scans.length; i++) {
            calls.push(plan.scans[i]);
            const j = core.judge(next());
            js.push(j);
            if (!core.passes(plan, j, cfg)) { break; }
        }
        return { calls: calls, js: js };
    }
    const out = {};
    let carry = o.carry;
    if (o.req) {
        const cfg = core.settings(domain, o.vars || {}, 'request');
        const plan = core.requestLeg(o.req, cfg);
        const s = scanAll(plan, cfg);
        const d = core.decide(plan, s.js, cfg);
        out.request = legResult(cfg, plan, s.calls, d);
        out.request.forwarded = d.action === 'mask' ? d.body : (d.action === 'pass' ? o.req.body : null);
        carry = JSON.parse(JSON.stringify(d.carry));                   // as the context stores it: JSON
    }
    if (o.reply && carry && (!out.request || out.request.decision.action !== 'refuse' || o.always)) {
        const cfg = core.settings(domain, o.replyVars || {}, 'response');
        const plan = core.responseLeg(o.reply, carry, cfg);
        const s = scanAll(plan, cfg);
        const d = core.decide(plan, s.js, cfg);
        out.response = legResult(cfg, plan, s.calls, d);
        out.response.client = d.action === 'mask' ? d.body : (d.action === 'pass' ? o.reply.body : (d.refusal && d.refusal.body));
    }
    return out;
}
// The message a refusal carries, whatever the client's format.
function said(x) {
    const b = x && x.json;
    if (!b) { return null; }
    try {
        if (Array.isArray(b)) { return b[0].error ? b[0].error.message : b[0].candidates[0].content.parts[0].text; }
        if (b.jsonrpc && b.error) { return b.error.message; }
        if (b.object === 'chat.completion') { return b.choices[0].message.content; }
        if (b.object === 'response') { return b.output[0].content[0].text; }
        if (b.type === 'message') { return b.content[0].text; }
        if (b.candidates) { return b.candidates[0].content.parts[0].text; }
        if (b.output && b.output.message) { return b.output.message.content[0].text; }
        if (b.error) { return b.error.message; }
    } catch (e) { return null; }
    return null;
}
function passed(x, msg) { ok(x && !x.refused, (msg ? msg + ': ' : '') + 'refused: ' + (x ? clip(x.decision.message) : 'the leg did not run')); }
// Refused with x-airs-blocked: true and this kind, before any scan when noScan.
function refused(x, kind, noScan) {
    ok(x, 'the leg did not run');
    ok(x.refused, 'not refused (outcome ' + x.decision.outcome + ', route ' + x.decision.route + ', note ' + x.decision.note + ')');
    eq(x.headers['x-airs-blocked'], 'true', 'x-airs-blocked');
    eq(x.headers['x-airs-kind'], kind, 'x-airs-kind');
    if (noScan) { eq(x.calls.length, 0, 'scans before the refusal'); }
}
// A JSON-RPC refusal: HTTP 200, this code, and the request id as sent.
function rpcRefused(x, code, id, st) {
    ok(x && x.refused, 'not refused');
    const b = x.json;
    ok(b && b.jsonrpc === '2.0' && b.error, 'not a JSON-RPC error: ' + clip(x.body));
    eq(x.status, st === undefined ? 200 : st, 'status');
    eq(b.error.code, code, 'code');
    ok(Object.prototype.hasOwnProperty.call(b, 'id'), 'no id member');
    eq(b.id, id, 'id');
}
function batchRefused(x, ids, code) {
    ok(x && x.refused, 'not refused');
    ok(Array.isArray(x.json), 'not an array: ' + clip(x.body));
    eq(x.status, 200, 'status');
    eq(x.json.map(function (e) { return e && e.error && e.error.code === code ? e.id : 'bad'; }), ids, 'ids');
}
function settingsOf(vars, leg, domain) { return core.settings(Object.assign({ currentProfile: 'PROFILE_NAME' }, domain || {}), vars || {}, leg || 'request'); }
function plan(r, vars, domain) { return core.requestLeg(r, settingsOf(vars, 'request', domain)); }
function seg(p) { return p.segments || {}; }
function scanText(p) { return textOfScans(p.scans.map(function (s) { return JSON.parse(s.body); })); }

module.exports = {
    core: core, test: test, tests: tests, setFile: setFile, Failure: Failure, ok: ok, eq: eq, has: has, hasNot: hasNot, inOrder: inOrder, clip: clip,
    CARD: CARD, MASKED: MASKED, MARK: MARK, MODEL_ID: MODEL_ID, MODEL_ENC: MODEL_ENC, P: P,
    fixture: fixture, recorded: recorded, asAllow: asAllow, status: status, synthetic: synthetic, noAnswer: noAnswer, bedrockFixture: bedrockFixture,
    req: req, chat: chat, anthropic: anthropic, responses: responses, gemini: gemini, converse: converse, invoke: invoke, user: user, cuser: cuser,
    mcpReq: mcpReq, rpc: rpc, mcp: mcp, call: call, reply: reply, streamed: streamed, answer: answer, chatReply: chatReply, filler: filler, b64: b64,
    exchange: exchange, said: said, passed: passed, refused: refused, rpcRefused: rpcRefused, batchRefused: batchRefused,
    settingsOf: settingsOf, plan: plan, seg: seg, scanText: scanText, textOfScans: textOfScans
};
