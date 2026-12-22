'use strict';
/*
 * Shared helpers for the glue cases: request and reply shapes, the assertions, and readers for what a case looks at
 * (the client's answer in any format or stream kind, the scans, the log lines). Nothing here decides a verdict: each
 * case names the Prisma AIRS answer of every scan and the backend's reply.
 * Content is harmless: the marker AIRSIBM-MARKER, plain sentences, and the test card 4111 1111 1111 1111.
 */
const path = require('path');
const DP = require('../harness/datapower');
const streams = require(path.join(DP.SRC, 'airs-streams.js'));

const CARD = '4111 1111 1111 1111';
const MASKED = 'XXXXXXXXXXXXXXXXXXX';
const MARK = 'AIRSIBM-MARKER';
const MODEL_ID = 'us.anthropic.claude-haiku-4-5-20251001-v1:0';
const MODEL_ENC = 'us.anthropic.claude-haiku-4-5-20251001-v1%3A0';
const ES = 'application/vnd.amazon.eventstream';
const BLOCK_MSG = 'Request blocked by Prisma AIRS security policy.';
const REPLY_BLOCK_MSG = 'Response blocked by Prisma AIRS security policy.';
const GLUE_FAILURE = 'Prisma AIRS could not complete its check, so this was not passed on.';

/* ---- cases and assertions ----------------------------------------------------------------------------------------- */
class CaseFailure extends Error { constructor(m) { super(m); Object.defineProperty(this, 'name', { value: 'CaseFailure' }); } }
function clip(s) { s = String(s); return s.length > 400 ? s.slice(0, 400) + '...' : s; }
function ok(cond, msg) { if (!cond) { throw new CaseFailure(msg || 'expected true'); } }
function eq(a, b, msg) {
    const sa = JSON.stringify(a), sb = JSON.stringify(b);
    if (sa !== sb) { throw new CaseFailure((msg ? msg + ': ' : '') + 'got ' + clip(sa) + ', want ' + clip(sb)); }
}
function has(text, piece, msg) { if (String(text).indexOf(piece) === -1) { throw new CaseFailure((msg ? msg + ': ' : '') + clip(JSON.stringify(piece)) + ' not in ' + clip(JSON.stringify(String(text)))); } }
function hasNot(text, piece, msg) { if (String(text).indexOf(piece) !== -1) { throw new CaseFailure((msg ? msg + ': ' : '') + clip(JSON.stringify(piece)) + ' found in ' + clip(JSON.stringify(String(text)))); } }
function t(name, fn) { return { name: name, fn: fn }; }

/* ---- requests ----------------------------------------------------------------------------------------------------- */
const P = {
    gemini: '/v1/projects/p/locations/global/publishers/google/models/gemini-x:generateContent',
    geminiStream: '/v1/projects/p/locations/global/publishers/google/models/gemini-x:streamGenerateContent',
    chat: '/v1/chat/completions', responses: '/v1/responses', anthropic: '/v1/messages',
    bedrockAnthropic: '/anthropic/v1/messages', bedrockChat: '/openai/v1/chat/completions', bedrockResponses: '/openai/v1/responses',
    claudeVertex: '/v1/projects/p/locations/global/publishers/anthropic/models/claude-x:rawPredict',
    mcp: '/mcp',
    converse: '/model/' + MODEL_ENC + '/converse', converseStream: '/model/' + MODEL_ENC + '/converse-stream',
    invoke: '/model/' + MODEL_ENC + '/invoke', invokeStream: '/model/' + MODEL_ENC + '/invoke-with-response-stream'
};
function req(uri, body, headers, method) {
    return { method: method || 'POST', uri: uri, headers: Object.assign({ 'Content-Type': 'application/json' }, headers || {}),
             body: body === undefined ? '' : (typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body)) };
}
function chat(messages, extra, headers, uri) { return req(uri || P.chat, Object.assign({ model: 'm', messages: messages }, extra || {}), headers); }
function anthropic(messages, extra, headers, uri) { return req(uri || P.anthropic, Object.assign({ model: 'm', max_tokens: 32000, messages: messages }, extra || {}), headers); }
function responses(input, extra, headers, uri) { return req(uri || P.responses, Object.assign({ model: 'm', input: input }, extra || {}), headers); }
function gemini(contents, extra, headers, uri) { return req(uri || P.gemini, Object.assign({ contents: contents }, extra || {}), headers); }
function converse(messages, extra, headers, uri) { return req(uri || P.converse, Object.assign({ messages: messages }, extra || {}), headers); }
function invoke(messages, extra, headers, uri) { return req(uri || P.invoke, Object.assign({ anthropic_version: 'bedrock-2023-05-31', max_tokens: 60, messages: messages }, extra || {}), headers); }
function user(text) { return { role: 'user', parts: [{ text: text }] }; }
function cuser(text) { return { role: 'user', content: [{ text: text }] }; }
function rpc(method, params, id) { const m = { jsonrpc: '2.0' }; if (id !== undefined) { m.id = id; } m.method = method; if (params !== undefined) { m.params = params; } return m; }
function mcpReq(body, headers, method) { return req(P.mcp, body, Object.assign({ Accept: 'application/json, text/event-stream' }, headers || {}), method); }
function mcp(method, params, id, headers) { return mcpReq(rpc(method, params || {}, id === undefined ? 1 : id), headers); }
function call(id, text, name) { return rpc('tools/call', { name: name || 'echo', arguments: { text: text } }, id); }
// A recorded Bedrock request body, as boto3 sent it (test/fixtures/bedrock/<name>.req.json).
function bedrockReq(name, uri) { return req(uri, require('fs').readFileSync(path.join(DP.FX, 'bedrock', name + '.req.json'), 'utf8')); }

/* ---- backend replies ---------------------------------------------------------------------------------------------- */
function reply(body, contentType, status, headers) {
    return { status: status || 200, headers: Object.assign({ 'Content-Type': contentType || 'application/json' }, headers || {}),
             body: typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body) };
}
function chatReply(text, extra) { return reply(Object.assign({ id: 'chatcmpl-1', object: 'chat.completion', model: 'm', choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: 'stop' }] }, extra || {})); }
function anthropicReply(text) { return reply({ id: 'msg_1', type: 'message', role: 'assistant', model: 'm', content: [{ type: 'text', text: text }], stop_reason: 'end_turn', usage: { input_tokens: 1, output_tokens: 1 } }); }
function responsesReply(text) { return reply({ id: 'resp_1', object: 'response', status: 'completed', model: 'm', output: [{ type: 'message', id: 'msg_1', role: 'assistant', content: [{ type: 'output_text', text: text, annotations: [] }] }] }); }
function geminiReply(text) { return reply({ candidates: [{ content: { role: 'model', parts: [{ text: text }] }, finishReason: 'STOP', index: 0 }] }); }
function converseReply(text) { return reply({ output: { message: { role: 'assistant', content: [{ text: text }] } }, stopReason: 'end_turn', usage: { inputTokens: 1, outputTokens: 1, totalTokens: 2 }, metrics: { latencyMs: 1 } }); }
function mcpAnswer(id, result, headers) { return reply({ jsonrpc: '2.0', id: id, result: result }, 'application/json', 200, headers); }
function sseOf(events) { return events.map(function (e) { return (e.event ? 'event: ' + e.event + '\n' : '') + 'data: ' + (typeof e.data === 'string' ? e.data : JSON.stringify(e.data)) + '\n\n'; }).join(''); }
function chatStreamOf(text) {
    return sseOf([{ data: { id: 'c1', object: 'chat.completion.chunk', model: 'm', choices: [{ index: 0, delta: { role: 'assistant', content: text }, finish_reason: null }] } },
                  { data: { id: 'c1', object: 'chat.completion.chunk', model: 'm', choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] } }, { data: '[DONE]' }]);
}
function anthropicStreamOf(text) {
    return streams.refusalStream('anthropic', text, { model: 'm', id: 'msg_x' }).body.toString('utf8');
}
// An event stream as Bedrock writes it (the same framing airs-streams.js writes refusals in), for a made-up reply text.
function converseStreamOf(text) { return streams.refusalStream('bedrock-converse', text, {}).body; }
function invokeStreamOf(text) { return streams.refusalStream('bedrock-invoke', text, { model: 'anthropic.claude-haiku-4-5-20251001-v1:0' }).body; }

/* ---- what a case looks at ----------------------------------------------------------------------------------------- */
function textOfScan(s) {
    const out = [];
    (s && s.contents || []).forEach(function (c) {
        if (c.prompt) { out.push(c.prompt); }
        if (c.response) { out.push(c.response); }
        if (c.tool_event) { out.push(String(c.tool_event.input || '')); if (c.tool_event.output) { out.push(String(c.tool_event.output)); } }
    });
    return out.join('\n');
}
// Every text a leg (or both) sent to Prisma AIRS.
function scanned(r, leg) { return r.calls.filter(function (c) { return !leg || c.leg === leg; }).map(function (c) { return textOfScan(c.json); }).join('\n'); }
function callsOn(r, leg) { return r.calls.filter(function (c) { return c.leg === leg; }); }
function json(r) { try { return JSON.parse(r.client.text); } catch (e) { throw new CaseFailure('the client body is not JSON: ' + clip(r.client.text)); } }
// The client's body as its JSON shape: a stream is assembled as a client SDK would read it.
function shape(r, format) {
    const ct = String(r.client.headers['content-type'] || '').split(';')[0].trim();
    if (ct === 'text/event-stream' || ct === ES) {
        const a = streams.assembleReply(format, ct === ES ? 'eventstream' : 'sse', r.client.body, ct);
        if (!a.json) { throw new CaseFailure('the client stream does not read back (' + JSON.stringify(a).slice(0, 200) + ')'); }
        return a.json;
    }
    return json(r);
}
// The text a client reads first, whatever its format.
function said(b) {
    if (Array.isArray(b)) { return said(b[0]); }
    if (!b || typeof b !== 'object') { return null; }
    if (b.jsonrpc && b.error) { return b.error.message; }
    if (b.choices && b.choices[0]) { return b.choices[0].message ? b.choices[0].message.content : b.choices[0].delta && b.choices[0].delta.content; }
    if (b.object === 'response' && b.output) { return b.output[0].content[0].text; }
    if (b.type === 'message' && b.content) { return b.content[0].text; }
    if (b.candidates) { return b.candidates[0].content.parts[0].text; }
    if (b.output && b.output.message) { return b.output.message.content[0].text; }
    if (b.error) { return b.error.message; }
    return null;
}
function saidBy(r, format) { return said(shape(r, format)); }
function frames(r) { return streams.decode(r.client.body); }
function sseEvents(r) { return streams.parse(r.client.body); }
// A refusal the glue wrote: x-airs-blocked true and this kind; no backend call when the request leg refused.
function refused(r, kind, leg) {
    eq(r.client.headers['x-airs-blocked'], 'true', 'x-airs-blocked');
    eq(r.client.headers['x-airs-kind'], kind, 'x-airs-kind');
    if (leg === 'request') { ok(r.skipped && r.backend === null, 'the request reached the backend'); }
}
// Not refused: on a run of the request leg alone (legs: ['request']), the request went on to the backend.
function passed(r) {
    if (r.client === null) { ok(r.backend && !r.skipped, 'the request leg answered the client itself'); return; }
    ok(r.client.headers['x-airs-blocked'] === undefined, 'refused: ' + clip(r.client.text));
}
function lines(r, leg) { return r.logs.filter(function (l) { return !leg || l.leg === leg; }); }
function line(r, leg) {
    const ls = lines(r, leg);
    eq(ls.length, 1, 'log lines on the ' + leg + ' leg');
    ok(ls[0].json, 'the log line is not JSON: ' + clip(ls[0].text));
    return ls[0].json;
}
function filler(n) { const s = 'The bakery on the corner opens at seven and sells rye bread until noon. '; let out = ''; while (out.length < n) { out += s; } return out.slice(0, n); }
function b64(s) { return Buffer.from(s, 'utf8').toString('base64'); }
// A recorded answer turned into an allow, as a profile whose sensitive-data action is allow would answer.
function asAllow(name) { return { fixture: name, change: function (b) { b.action = 'allow'; b.category = 'benign'; } }; }
const run = DP.run;

module.exports = {
    DP: DP, run: run, streams: streams, t: t, ok: ok, eq: eq, has: has, hasNot: hasNot, clip: clip, CaseFailure: CaseFailure,
    CARD: CARD, MASKED: MASKED, MARK: MARK, MODEL_ID: MODEL_ID, MODEL_ENC: MODEL_ENC, ES: ES, BLOCK_MSG: BLOCK_MSG, REPLY_BLOCK_MSG: REPLY_BLOCK_MSG,
    GLUE_FAILURE: GLUE_FAILURE, P: P,
    req: req, chat: chat, anthropic: anthropic, responses: responses, gemini: gemini, converse: converse, invoke: invoke, user: user, cuser: cuser,
    rpc: rpc, mcpReq: mcpReq, mcp: mcp, call: call, bedrockReq: bedrockReq,
    reply: reply, chatReply: chatReply, anthropicReply: anthropicReply, responsesReply: responsesReply, geminiReply: geminiReply,
    converseReply: converseReply, mcpAnswer: mcpAnswer, sseOf: sseOf, chatStreamOf: chatStreamOf, anthropicStreamOf: anthropicStreamOf,
    converseStreamOf: converseStreamOf, invokeStreamOf: invokeStreamOf,
    textOfScan: textOfScan, scanned: scanned, callsOn: callsOn, json: json, shape: shape, said: said, saidBy: saidBy, frames: frames,
    sseEvents: sseEvents, refused: refused, passed: passed, lines: lines, line: line, filler: filler, b64: b64, asAllow: asAllow
};
