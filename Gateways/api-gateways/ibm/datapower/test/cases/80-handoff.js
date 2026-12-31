'use strict';
/*
 * The hand-off between the legs (L7, L18): the request leg stores one JSON object, in the
 * context 'airs', variable 'state'; the reply leg only reads it. It holds the format, the stream kind, the model, the
 * ids, the prompt as forwarded (masked if masked, cut to maxScanChars), the request's verdict, and MCP's ids and
 * methods; never the key or the profile. A reply leg with no hand-off, or a pending one, refuses (failure).
 */
const L = require('./_lib');
const { t, ok, eq, has, hasNot, run, P, CARD, MASKED, MARK, MODEL_ID } = L;

const benign = function () { return L.chat([{ role: 'user', content: 'What is the capital of France? ' + MARK }], {}, { 'x-session-id': 'sess-handoff' }); };

module.exports = [
    t('One object, one variable: the request leg writes \'state\' in the \'airs\' context (pending, then final); the reply leg writes nothing', async function () {
        const r = await run({ request: benign(), airs: ['allow-prompt', 'allow-prompt-response'], backend: L.chatReply('Paris.') });
        ok(r.contextWrites.length >= 1, 'no write');
        r.contextWrites.forEach(function (w) { eq(w.leg, 'request', 'a write on the ' + w.leg + ' leg'); eq(w.name, 'state'); });
        eq(r.state.pending, undefined, 'the final object is not pending');
        eq(typeof r.stateText, 'string');
    }),
    t('Its fields: format, stream, model, ids, the prompt as forwarded and the request\'s verdict; never the key or the profile', async function () {
        const r = await run({ request: benign(), airs: ['allow-prompt', 'allow-prompt-response'], backend: L.chatReply('Paris.') });
        const s = r.state;
        eq(s.format, 'openai-chat'); eq(s.stream, 'none'); eq(s.model, 'm'); eq(s.path, P.chat);
        eq(s.txnId, '6b33a85e6afb84af00000430'); eq(s.sessionId, 'sess-handoff');
        eq(s.promptContext, 'What is the capital of France? ' + MARK); eq(s.promptVerdict, 'allow'); eq(s.answered, false);
        hasNot(r.stateText, 'PROFILE_NAME'); hasNot(r.stateText, L.DP.LAB_KEY);
    }),
    t('A Bedrock stream request: the stream kind and the decoded model id go across', async function () {
        const r = await run({ request: L.bedrockReq('converse-stream-text', P.converseStream), airs: ['allow-prompt', 'allow-prompt-response'], backend: { bedrock: 'converse-stream-text' } });
        eq(r.state.format, 'bedrock-converse'); eq(r.state.stream, 'bedrock-stream'); eq(r.state.model, MODEL_ID);
    }),
    t('The prompt as forwarded: masked when it was masked, and that is the reply scan\'s context', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Please store my card ' + CARD + ' for the next order.' }]), airs: ['block-dlp-prompt-masked', 'allow-prompt-response'],
                              params: { applyDlpMasking: 'true' }, backend: L.chatReply('Stored.') });
        eq(r.state.promptContext, 'Please store my card ' + MASKED + ' for the next order.'); eq(r.state.promptVerdict, 'mask');
        hasNot(r.stateText, CARD);
    }),
    t('The prompt as forwarded, cut to maxScanChars', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: L.filler(300) }]), airs: ['allow-prompt', 'allow-prompt-response'], params: { maxScanChars: '50', truncationFailClosed: 'false' },
                              backend: L.chatReply('Noted.') });
        eq(r.state.promptContext.length, 50); eq(L.callsOn(r, 'response')[0].json.contents[0].prompt.length, 50);
    }),
    t('A 100,000-character prompt goes across whole (L18: 100,014 characters measured on DataPower)', async function () {
        const text = L.filler(99986) + MARK;
        const r = await run({ request: L.chat([{ role: 'user', content: text }]), airs: ['allow-prompt', 'allow-prompt-response'], backend: L.chatReply('Noted.') });
        eq(r.state.promptContext.length, 100000); eq(r.state.promptContext.slice(-14), MARK);
        eq(L.callsOn(r, 'response')[0].json.contents[0].prompt.length, 100000);
    }),
    t('A request-leg refusal is recorded as answered, with the answer\'s status, type, x-airs headers and bytes', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Store my card ' + CARD }]), airs: ['block-dlp-prompt-masked'], params: { blockStatus: '403' } });
        const s = r.state;
        eq(s.answered, true); eq(s.answerStatus, 403); eq(s.answerType, 'application/json'); eq(s.answerHeaders['x-airs-kind'], 'block');
        eq(Buffer.from(s.answerBody, 'base64').toString('utf8'), r.client.text);
    }),
    t('A reply leg with no hand-off (no request rule ran) refuses as a failure; the reply never reaches the client', async function () {
        const r = await run({ request: benign(), rules: { request: false }, airs: [], backend: L.chatReply('Paris.') });
        L.refused(r, 'failure'); hasNot(r.client.text, 'Paris.'); eq(r.calls.length, 0);
        has(L.line(r, 'response').note, 'left no record');
    }),
    t('A pending hand-off (the request leg stopped before its decision) is no hand-off: the reply leg refuses', async function () {
        const pending = JSON.stringify({ v: 1, pending: true, format: 'openai-chat', stream: 'none', model: 'm', bodyModel: 'm', mcpPath: false, mcpId: '', reqBody: '' });
        const r = await run({ request: benign(), rules: { request: false }, state: pending, airs: [], backend: L.chatReply('Paris.') });
        L.refused(r, 'failure'); hasNot(r.client.text, 'Paris.');
    }),
    t('A hand-off that is not a JSON object is no hand-off either', async function () {
        for (const text of ['not json', '[1,2]', '"text"', '']) {
            const r = await run({ request: benign(), rules: { request: false }, state: text, airs: [], backend: L.chatReply('Paris.') });
            L.refused(r, 'failure'); hasNot(r.client.text, 'Paris.');
        }
    }),
    t('Contexts belong to one transaction: a later transaction never sees an earlier one\'s hand-off', async function () {
        const first = await run({ request: benign(), airs: ['allow-prompt', 'allow-prompt-response'], backend: L.chatReply('Paris.') });
        ok(first.state, 'the first transaction left no hand-off');
        const second = await run({ request: benign(), rules: { request: false }, airs: [], backend: L.chatReply('Paris.') });
        L.refused(second, 'failure');
    }),
    t('The reply leg reads the request\'s format from the hand-off, never from the reply: a Gemini reply to a chat request is read as chat', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: ['allow-prompt'], backend: L.geminiReply('Card ' + CARD) });
        L.refused(r, 'refused'); eq(L.callsOn(r, 'response').length, 0); has(L.said(L.json(r)), 'no choices');
    })
];
