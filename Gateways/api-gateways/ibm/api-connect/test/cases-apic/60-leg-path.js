'use strict';
/*
 * Which leg a step is (the leg property, required: a status in the message is no leg), a response step with no reply in
 * the message, and the path the core reads: request.path whole when it names an API the core reads, else with the API's
 * base path taken off; kept as sent (a model id stays encoded).
 */
const L = require('./_lib');
const G = require('./_guards');
const { t, ok, eq, has, hasNot, run, P, MARK, MODEL_ID, MODEL_ENC } = L;

const hi = function () { return L.chat([{ role: 'user', content: 'Hi ' + MARK }]); };
const LEG_MSG = 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: leg.';
const bedrock = { root: 'bedrock', name: 'bedrock' };

module.exports = [
    t('leg named: request before the invoke and response after it, in any letter case', async function () {
        const r = await run({ request: hi(), paramsFor: { request: { leg: 'Request' }, response: { leg: 'RESPONSE' } }, airs: ['allow-prompt', 'allow-prompt-response'], backend: L.chatReply('Paris.') });
        eq(L.lines(r).map(function (l) { return l.json.leg; }), ['request', 'response']);
        eq(r.calls.map(function (c) { return c.leg; }), ['request', 'response']); L.passed(r);
    }),
    t('leg required: a step without it is refused as config naming leg and rejects, before the invoke and after it', async function () {
        await G.legRequired();
    }),
    t('leg blank (spaces): refused as config naming leg; the backend is never called', async function () {
        const r = await run({ request: hi(), params: { leg: '  ' }, airs: ['allow-prompt'], legs: ['request'] });
        L.rejectedOnce(r, LEG_MSG); L.refused(r, 'config'); eq(r.backend, null); eq(r.calls.length, 0);
    }),
    t('a response step with no reply in the message (an invoke whose output is a variable): refused as config naming leg, rejected, the client\'s headers removed', async function () {
        await G.responseNoReply();
    }),
    t('an invalid leg is a configuration refusal naming leg, and the step rejects: on the request step, and on the response step (the reply withheld)', async function () {
        let r = await run({ request: L.withClientHeaders(hi()), params: { leg: 'both' }, airs: [] });
        L.rejectedOnce(r, LEG_MSG); L.refused(r, 'config'); eq(r.calls.length, 0); eq(r.backend, null); L.noClientHeaders(r.client.headers);
        r = await run({ request: hi(), paramsFor: { response: { leg: 'reply' } }, airs: ['allow-prompt'], backend: L.chatReply('Paris. ' + MARK) });
        eq(r.rejects.length, 1); eq(r.rejects[0].leg, 'response'); L.refused(r, 'config'); hasNot(r.client.text, 'Paris.'); has(L.said(L.json(r)), 'Check the setting: leg.');
    }),
    t('base path: a Bedrock path under the API\'s base path (/bedrock/model/<id>/converse) is read as Bedrock Converse', async function () {
        await G.basePath();
    }),
    t('base path: under base path /model, the whole request.path /model/<id>/converse is Converse (what an invoke to $(request.path) sends)', async function () {
        await G.basePathWhole();
    }),
    t('base path: InvokeModel and its stream under /bedrock too', async function () {
        let r = await run({ request: L.bedrockReq('invoke-text', P.invoke), api: bedrock, airs: ['allow-prompt'], legs: ['request'] });
        eq(L.line(r, 'request').format, 'bedrock-invoke'); L.untouched(r, 'request');
        r = await run({ request: L.bedrockReq('invoke-stream-text', P.invokeStream), api: bedrock, airs: ['allow-prompt'], legs: ['request'] });
        eq([L.line(r, 'request').format, r.state.stream], ['bedrock-invoke', 'bedrock-stream']);
    }),
    t('an API at / (api.root \'\'): the Bedrock path is the request path', async function () {
        const r = await run({ request: L.bedrockReq('converse-text', P.converse), api: { root: '' }, airs: ['allow-prompt'], legs: ['request'] });
        eq(r.txn.request.path, P.converse); eq(L.line(r, 'request').format, 'bedrock-converse'); eq(r.calls[0].json.metadata.ai_model, MODEL_ID);
    }),
    t('a percent-encoded model id stays encoded: an inference-profile ARN (with %2F) is one model id, sent on as it came', async function () {
        const arn = 'arn:aws:bedrock:us-west-2:123456789012:inference-profile/' + MODEL_ID;
        const seg = encodeURIComponent(arn);
        const r = await run({ request: L.converse([L.cuser('Hi ' + MARK)], {}, {}, '/model/' + seg + '/converse'), api: bedrock, airs: ['allow-prompt'], legs: ['request'] });
        eq(L.line(r, 'request').format, 'bedrock-converse'); eq(r.calls[0].json.metadata.ai_model, arn);
        eq(L.backendOf(r).path, '/bedrock/model/' + seg + '/converse'); L.untouched(r, 'request');
    }),
    t('the query string goes to the core with the path (Gemini\'s alt=sse names an SSE stream)', async function () {
        const r = await run({ request: L.gemini([L.user('Hi ' + MARK)], {}, {}, P.geminiStream + '?alt=sse'), airs: ['allow-prompt'], legs: ['request'] });
        eq([L.line(r, 'request').format, r.state.stream], ['gemini', 'gemini-sse']);
        eq(r.txn.request.search, '?alt=sse');
    })
];
