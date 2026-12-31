'use strict';
/*
 * One battery of exchanges, run twice by 05-strict.test.js: in the test process, and in a child process whose built-in
 * prototypes are frozen before the core loads, as GatewayScript's are. In strict mode, assigning a member that a
 * frozen prototype holds (constructor, toString) throws, so a body that names one must be read the same in both runs.
 * Run as a script: node _frozen.js <airs-core.js> prints the battery's results as JSON, every prototype frozen.
 * Harmless content only: the marker AIRSIBM-MARKER and the test card.
 */
const M = 'AIRSIBM-MARKER', C = '4111 1111 1111 1111';
const MODEL = 'us.anthropic.claude-haiku-4-5-20251001-v1%3A0';
// Names a frozen Object.prototype holds; each becomes a member of the bodies below.
const NAMES = ['constructor', 'toString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable', 'toLocaleString',
               '__defineGetter__', '__defineSetter__', '__lookupGetter__', '__lookupSetter__'];
function members(text) { const o = {}; NAMES.forEach(function (n) { Object.defineProperty(o, n, { value: text + ' ' + n, enumerable: true, writable: true, configurable: true }); }); return o; }
function withMembers(base, text) { const o = members(text); Object.keys(base).forEach(function (k) { Object.defineProperty(o, k, { value: base[k], enumerable: true, writable: true, configurable: true }); }); return o; }
function allow() { return { status: 200, body: '{"action":"allow","category":"benign","scan_id":"S1"}' }; }
function block() { return { status: 200, body: '{"action":"block","category":"malicious","scan_id":"S2","prompt_detected":{"dlp":true},"response_detected":{"dlp":true}}' }; }

function battery(core) {
    const dom = { currentProfile: 'P', airsDescriptions: { dlp: 'Card data', toString: 'custom words', constructor: 'more words' } };
    function summary(plan, d) {
        const r = d.refusal;
        let body = r && r.body ? r.body : null;
        if (body) { body = body.replace(/"created(_at)?":\d+/g, '"created":0'); }
        return { route: plan.route, action: d.action, outcome: d.outcome, kind: d.kind, message: d.message, note: d.note,
                 scans: (plan.scans || []).map(function (s) { return s.body; }), status: r ? r.status : null, body: body, masked: d.body };
    }
    function leg(name, req, answers, reply, replyAnswers) {
        try {
            const cfg = core.settings(dom, {}, 'request');
            const plan = core.requestLeg(req, cfg);
            const d = core.decide(plan, (answers || []).slice(0, plan.scans.length).map(core.judge), cfg);
            const out = { name: name, request: summary(plan, d) };
            if (reply) {
                const rc = core.settings(dom, {}, 'response');
                const rp = core.responseLeg(reply, JSON.parse(JSON.stringify(d.carry)), rc);
                const rd = core.decide(rp, (replyAnswers || []).slice(0, rp.scans.length).map(core.judge), rc);
                out.response = summary(rp, rd);
            }
            out.log = core.logLine(plan, d, 1).note;
            return out;
        } catch (e) { return { name: name, threw: String(e && e.message || e) }; }
    }
    function req(uri, body, headers) { return { method: 'POST', uri: uri, headers: Object.assign({ 'Content-Type': 'application/json' }, headers || {}), body: typeof body === 'string' ? body : JSON.stringify(body), transactionId: 'tx-1', serverName: 'srv' }; }
    function json(body, ct) { return { status: 200, headers: { 'Content-Type': ct || 'application/json' }, body: JSON.stringify(body) }; }
    const odd = members(M);
    return [
        leg('chat: odd members in a message, a content part and an image part', req('/v1/chat/completions', { model: 'm', messages: [withMembers({ role: 'user', content: [withMembers({ type: 'text', text: 'hi' }, M), withMembers({ type: 'image_url', image_url: { url: 'https://x' } }, M)] }, M)] }), [allow()],
            json({ choices: [{ index: 0, message: withMembers({ role: 'assistant', content: 'Paris.', annotations: [odd] }, M) }] }), [allow()]),
        leg('chat: a card blocked, airsDescriptions naming toString', req('/v1/chat/completions', { model: 'm', messages: [{ role: 'user', content: 'Card ' + C }] }), [block()]),
        leg('responses: odd members in an item and a tool output', req('/v1/responses', { model: 'm', input: [withMembers({ type: 'function_call_output', call_id: 'c', output: { x: odd } }, M), { role: 'user', content: 'hi' }] }), [allow()],
            json({ object: 'response', output: [withMembers({ type: 'web_search_call', action: odd }, M)] }), [allow()]),
        leg('anthropic: odd members in blocks, a document, a server tool result', req('/v1/messages', { model: 'm', max_tokens: 5, messages: [{ role: 'user', content: [withMembers({ type: 'text', text: 'hi' }, M),
            withMembers({ type: 'document', source: { type: 'base64', media_type: 'text/plain', data: Buffer.from(M).toString('base64') } }, M)] },
            { role: 'assistant', content: [withMembers({ type: 'web_fetch_tool_result', content: odd }, M)] }, { role: 'user', content: 'go on' }] }), [allow()],
            json({ type: 'message', role: 'assistant', content: [withMembers({ type: 'text', text: 'ok', citations: [odd] }, M)] }), [allow()]),
        leg('gemini: odd part members, and a JSON array reply whose candidate index is constructor', req('/v1/models/g:streamGenerateContent', { contents: [{ role: 'user', parts: [withMembers({ text: 'hi' }, M)] }] }), [allow()],
            json([{ candidates: [{ index: 'constructor', content: { role: 'model', parts: [{ text: 'a' }] } }] }, { candidates: [{ index: 'toString', content: { role: 'model', parts: [{ text: 'b' }] } }] }]), [allow()]),
        leg('mcp: odd members in arguments and in a result', req('/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 't', arguments: odd } }, { Accept: 'application/json, text/event-stream' }), [allow()],
            json({ jsonrpc: '2.0', id: 1, result: withMembers({ content: [withMembers({ type: 'text', text: 'done' }, M)], structuredContent: odd }, M) }), [allow()]),
        leg('mcp: odd members in a tools/list reply', req('/mcp', { jsonrpc: '2.0', id: 2, method: 'tools/list' }, { Accept: 'application/json, text/event-stream' }), [],
            json({ jsonrpc: '2.0', id: 2, result: withMembers({ tools: [withMembers({ name: 't', description: 'd', inputSchema: odd }, M)] }, M) }), [allow(), allow()]),
        leg('converse: odd members in blocks, a tool result, a guard block, an image, and additionalModelRequestFields', req('/model/' + MODEL + '/converse', { messages: [{ role: 'user', content: [withMembers({ text: 'hi' }, M),
            { toolResult: { toolUseId: 't', content: [withMembers({ json: odd }, M)] } }, { guardContent: withMembers({ text: { text: 'g' } }, M) },
            { image: withMembers({ format: 'png', source: { bytes: 'iVBORw0KGgoAAAANSUhEUgAA' } }, M) }] }], additionalModelRequestFields: odd }), [allow()],
            json({ output: { message: { role: 'assistant', content: [withMembers({ text: 'ok' }, M)] } }, stopReason: 'end_turn' }), [allow()]),
        leg('invoke: a masked card written back', req('/model/' + MODEL + '/invoke', { anthropic_version: 'bedrock-2023-05-31', max_tokens: 5, messages: [{ role: 'user', content: 'Card ' + C }] }),
            [{ status: 200, body: '{"action":"allow","category":"benign","prompt_masked_data":{"data":"Card XXXXXXXXXXXXXXXXXXX"}}' }]),
        leg('a body with a member named __proto__ is refused', req('/v1/chat/completions', '{"model":"m","messages":[{"role":"user","content":"hi","__proto__":{"x":1}}]}'), [allow()]),
        leg('a duplicate key written with an escape is refused', req('/v1/chat/completions', '{"model":"m","messages":[{"role":"user","content":"a","\\u0063ontent":"b"}]}'), [allow()]),
        leg('a key named twice by letter case is refused', req('/v1/chat/completions', '{"model":"m","messages":[{"role":"user","content":"a"}],"me\\u017f\\u017fages":[{"role":"user","Content":"' + M + '"}],"Messages":[]}'), [allow()]),
        leg('a lone case variant of a member the readers read is refused, on the request and on the reply', req('/v1/messages', '{"model":"m","max_tokens":5,"messages":[{"role":"user","content":[{"type":"text","text":"a"},{"type":"tool_result","tool_use_id":"t","Content":"' + M + '"}]}]}'), [allow()]),
        leg('a reply holding a lone case variant is withheld', req('/v1/chat/completions', { model: 'm', messages: [{ role: 'user', content: 'hi' }] }), [allow()],
            json({ choices: [{ index: 0, message: { role: 'assistant', Content: M } }] }), [allow()])
    ];
}
module.exports = { battery: battery };

if (require.main === module) {
    // The child: freeze the built-in prototypes first, as GatewayScript has them, then load the core.
    [Object, Array, String, Function, Buffer, Number, Boolean, RegExp, Date, Error, TypeError, Map, Set, Uint8Array, Promise].forEach(function (c) { Object.freeze(c.prototype); });
    [Object, Array, JSON, Math].forEach(function (o) { Object.freeze(o); });
    const out = battery(require(process.argv[2]));
    process.stdout.write(JSON.stringify({ frozen: Object.isFrozen(Object.prototype) && Object.isFrozen(Array.prototype) && Object.isFrozen(Buffer.prototype), results: out }));
}
