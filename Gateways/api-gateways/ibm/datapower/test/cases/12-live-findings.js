'use strict';
/*
 * Rules that live runs on DataPower showed the need for:
 *   - boto3's invoke_model and invoke_model_with_response_stream send no Content-Type. A write gives the forwarded body
 *     binary/octet-stream (L5), and Bedrock answers 400 "The provided Content Type is invalid". The request leg sends a
 *     body read as one of the JSON formats on as application/json, Bedrock's own default; other bodies keep what
 *     DataPower sets, and a request that has a Content-Type keeps its own.
 *   - a key named twice in one event of a streamed reply is found too, although each event is parsed by itself;
 *   - every log line of a transaction carries the client's id as transaction_id: the error rule's, and the glue's own
 *     failure lines (the reply leg's before its plan, the error rule's after a request leg that could not write, and both
 *     legs' after a request whose body could not be read);
 *   - a Gemini function call's members besides name and args are read, so arguments streamed in pieces (partialArgs,
 *     Vertex AI's streamFunctionCallArguments) never pass unscanned.
 */
const path = require('path');
const L = require('./_lib');
const { t, ok, eq, has, run, P, MARK, CARD } = L;

function noType(r) { delete r.headers['Content-Type']; return r; }
// A script's module with one function that throws (only on that leg, when one is named); the rest is the real module.
function throwing(file, fn, onlyLeg) {
    const real = 'local:///airs/' + file.replace(/\.js$/, '-real.js');
    const when = onlyLeg ? "p && p.leg === '" + onlyLeg + "'" : 'true';
    return {
        [real]: path.join(L.DP.SRC, file),
        ['local:///airs/' + file]: { source: "'use strict';\nconst real = require('" + real + "');\nconst out = {};\n" +
            "Object.keys(real).forEach(function (k) { if (k !== '" + fn + "') { Object.defineProperty(out, k, { value: real[k], enumerable: true }); } });\n" +
            "Object.defineProperty(out, '" + fn + "', { enumerable: true, value: function (p) { if (" + when + ") { throw new TypeError('a stand-in fault'); } return real['" + fn + "'].apply(null, arguments); } });\n" +
            'module.exports = out;' }
    };
}
const CLIENT_ID = { 'x-request-id': 'client-chosen-id-42' };
// Every line of the run carries the client's id as transaction_id and DataPower's as dp_transaction_id.
function clientIds(r, legs) {
    eq(r.logs.map(function (l) { return l.leg; }), legs, 'the legs that logged');
    r.logs.forEach(function (l) {
        ok(l.json, 'a log line that is not JSON');
        eq(l.json.transaction_id, 'client-chosen-id-42', l.leg + ' line transaction_id');
        ok(/^[0-9a-f]{24}$/.test(l.json.dp_transaction_id), l.leg + ' line dp_transaction_id: DataPower\'s id');
    });
}

module.exports = [
    t('LIVE-1: an InvokeModel request with no Content-Type reaches Bedrock as application/json', async function () {
        const r = await run({ request: noType(L.invoke([{ role: 'user', content: 'Hello ' + MARK }])), legs: ['request'], airs: ['allow-prompt'] });
        eq(r.backend.headers['content-type'], 'application/json');
    }),
    t('LIVE-1: an InvokeModelWithResponseStream request with no Content-Type too', async function () {
        const r = await run({ request: noType(L.invoke([{ role: 'user', content: 'Hello ' + MARK }], null, null, L.P.invokeStream)), legs: ['request'], airs: ['allow-prompt'] });
        eq(r.backend.headers['content-type'], 'application/json');
    }),
    t('LIVE-1: a request that came with a Content-Type keeps its own', async function () {
        const q = L.invoke([{ role: 'user', content: 'Hello ' + MARK }]);
        q.headers['Content-Type'] = 'application/json; charset=utf-8';
        const r = await run({ request: q, legs: ['request'], airs: ['allow-prompt'] });
        eq(r.backend.headers['content-type'], 'application/json; charset=utf-8');
    }),
    t('DUP-STREAM: a streamed chat reply whose event names a key twice is withheld, in the client\'s stream', async function () {
        const body = L.sseOf([{ data: '{"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"Card ' + CARD + '","content":"fine"},"finish_reason":null}]}' },
                              { data: { id: 'c1', object: 'chat.completion.chunk', model: 'm', choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] } }, { data: '[DONE]' }]);
        const r = await run({ request: L.chat([{ role: 'user', content: 'Say ready.' }], { stream: true }), airs: ['allow-prompt'],
                              backend: L.reply(body, 'text/event-stream') });
        eq(r.client.headers['x-airs-blocked'], 'true'); eq(r.client.headers['x-airs-kind'], 'refused');
        has(L.line(r, 'response').note, 'duplicate JSON keys');
        ok(r.client.text.indexOf(CARD) < 0, 'the card reached the client');
    }),
    t('IDS-ERROR: after a back-side timeout, the error rule logs the transaction_id the request leg sent (the client\'s), and DataPower\'s own id', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }], {}, { 'x-request-id': 'client-chosen-id-42' }), airs: ['allow-prompt'],
                              backend: { timeout: true } });
        const req = L.line(r, 'request'), err = L.line(r, 'error');
        eq([req.transaction_id, err.transaction_id], ['client-chosen-id-42', 'client-chosen-id-42']);
        eq(err.dp_transaction_id, req.dp_transaction_id); ok(/^[0-9a-f]{24}$/.test(err.dp_transaction_id), 'DataPower\'s id');
    }),
    t('IDS-REPLY-GLUE: the reply glue failing before its plan (a stream it can\'t hand to the reader) logs the client\'s id', async function () {
        const sse = L.sseOf([{ data: { id: 'c1', object: 'chat.completion.chunk', model: 'm', choices: [{ index: 0, delta: { role: 'assistant', content: 'Hello' }, finish_reason: null }] } }, { data: '[DONE]' }]);
        const r = await run({ request: L.chat([{ role: 'user', content: 'Say ready.' }], { stream: true }, CLIENT_ID), airs: ['allow-prompt'],
                              modules: throwing('airs-streams.js', 'assembleReply'), backend: L.reply(sse, 'text/event-stream') });
        clientIds(r, ['request', 'response']); has(L.line(r, 'response').note, 'the response script stopped');
    }),
    t('IDS-REQUEST-WRITE: a request leg that can\'t write its refusal hands over; the error rule logs the client\'s id', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Store my card ' + CARD }], {}, CLIENT_ID), airs: ['block-dlp-prompt-masked'], faults: { request: ['write'] } });
        eq(r.errorRule, 'the request rule failed'); clientIds(r, ['error']);
    }),
    t('IDS-REQUEST-READ: a request whose body can\'t be read (one was sent) logs the client\'s id on both legs', async function () {
        const r = await run({ request: L.req(P.chat, { model: 'm', messages: [{ role: 'user', content: 'Hi' }] }, Object.assign({ 'Content-Length': '57' }, CLIENT_ID)),
                              airs: [], faults: { request: ['readAsBuffer'] }, afterSkip: 'response-rule' });
        eq(r.backend, null); clientIds(r, ['request', 'response']); has(L.line(r, 'request').note, 'the request script stopped');
    }),
    t('IDS-REQUEST-CORE: a core step that throws on the request leg after the plan: the client\'s id on both legs', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }], {}, CLIENT_ID), airs: ['allow-prompt'], modules: throwing('airs-core.js', 'decide', 'request'), afterSkip: 'response-rule' });
        eq(r.backend, null); clientIds(r, ['request', 'response']);
    }),
    t('GEMINI-PARTIAL: a Gemini stream whose function call arguments arrive as partialArgs is withheld; the card never reaches the client', async function () {
        const chunk = function (value, more, last) {
            const cd = { index: 0, content: { role: 'model', parts: [{ functionCall: { name: 'save_note', partialArgs: [{ jsonPath: '$.text', stringValue: value, willContinue: more }], willContinue: more } }] } };
            if (last) { cd.finishReason = 'STOP'; }
            return { data: { candidates: [cd] } };
        };
        const body = L.sseOf([chunk(MARK + ' ', true, false), chunk(CARD, false, true)]);
        const r = await run({ request: L.gemini([L.user('Save my note.')], {}, {}, P.geminiStream + '?alt=sse'), airs: ['allow-prompt'], backend: L.reply(body, 'text/event-stream') });
        eq(r.client.headers['x-airs-blocked'], 'true'); eq(r.client.headers['x-airs-kind'], 'refused');
        has(L.line(r, 'response').note, 'partialArgs');
        ok(r.client.text.indexOf(CARD) < 0, 'the card reached the client');
    }),
];
