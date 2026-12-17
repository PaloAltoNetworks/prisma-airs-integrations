'use strict';
/*
 * Streamed replies (the response step sees the whole stream, M5): Bedrock ConverseStream and InvokeModel streams (AWS
 * event stream), and Server-Sent Events (Anthropic, OpenAI). An allow passes the stream byte for byte; a block replaces
 * it with a refusal in the client's own stream kind. And the hand-off: none, or a pending one, refuses the reply
 * (failure); an answered one (a global post-flow after a request block) passes that answer on unscanned.
 */
const L = require('./_lib');
const { t, ok, eq, has, hasNot, run, P, ES, MARK, CARD } = L;

const ALLOW = ['allow-prompt', 'allow-prompt-response'], BLOCK = ['allow-prompt', 'block-dlp-response-masked'];
const bedrock = { root: 'bedrock', name: 'bedrock' };

// A refused stream: the client's kind, the x-airs-* headers, no reject, and this text first.
function refusedStream(r, contentType, format, text) {
    L.noReject(r); L.refused(r, 'block'); L.onlyAnswerHeaders(r);
    eq(r.client.headers['content-type'], contentType, 'Content-Type'); eq(r.client.status, 200);
    has(L.saidBy(r, format), text);
}

module.exports = [
    t('ConverseStream: an allowed stream passes byte for byte, untouched', async function () {
        const r = await run({ request: L.bedrockReq('converse-stream-text', P.converseStream), api: bedrock, airs: ALLOW, backend: { bedrock: 'converse-stream-text' } });
        L.untouched(r, 'response'); L.same(r.client.body, L.fixture('bedrock/converse-stream-text.bin'));
        eq(r.client.headers['content-type'], ES); eq(L.line(r, 'response').stream, 'eventstream-reply');
        ok(L.callsOn(r, 'response').length === 1, 'the stream was not scanned');
    }),
    t('ConverseStream: a blocked stream is replaced by a refusal event stream', async function () {
        const r = await run({ request: L.bedrockReq('converse-stream-text', P.converseStream), api: bedrock, airs: BLOCK, backend: { bedrock: 'converse-stream-text' } });
        refusedStream(r, ES, 'bedrock-converse', L.REPLY_BLOCK_MSG);
        ok(L.frames(r).length >= 3, 'not an event stream of several frames');
    }),
    t('InvokeModel stream: allowed byte for byte; blocked, a refusal event stream an Anthropic reader takes', async function () {
        let r = await run({ request: L.bedrockReq('invoke-stream-text', P.invokeStream), api: bedrock, airs: ALLOW, backend: { bedrock: 'invoke-stream-text' } });
        L.untouched(r, 'response'); L.same(r.client.body, L.fixture('bedrock/invoke-stream-text.bin'));
        r = await run({ request: L.bedrockReq('invoke-stream-text', P.invokeStream), api: bedrock, airs: BLOCK, backend: { bedrock: 'invoke-stream-text' } });
        refusedStream(r, ES, 'bedrock-invoke', L.REPLY_BLOCK_MSG);
    }),
    t('Anthropic SSE: allowed byte for byte; blocked, a refusal SSE stream', async function () {
        const q = L.anthropic([{ role: 'user', content: 'Say hi.' }], { stream: true });
        let r = await run({ request: q, airs: ALLOW, backend: { sse: 'anthropic/plain' } });
        L.untouched(r, 'response'); L.same(r.client.body, L.fixture('streams/recorded/anthropic/plain.sse')); eq(r.client.headers['content-type'], 'text/event-stream');
        r = await run({ request: q, airs: BLOCK, backend: { sse: 'anthropic/plain' } });
        refusedStream(r, 'text/event-stream', 'anthropic', L.REPLY_BLOCK_MSG);
        eq(L.sseEvents(r)[0].event, 'message_start');
    }),
    t('OpenAI SSE: allowed byte for byte; blocked, a refusal SSE stream ending in [DONE]', async function () {
        const q = L.chat([{ role: 'user', content: 'Say hi.' }], { stream: true });
        let r = await run({ request: q, airs: ALLOW, backend: { sse: 'openai/plain' } });
        L.untouched(r, 'response'); L.same(r.client.body, L.fixture('streams/recorded/openai/plain.sse'));
        r = await run({ request: q, airs: BLOCK, backend: { sse: 'openai/plain' } });
        refusedStream(r, 'text/event-stream', 'openai-chat', L.REPLY_BLOCK_MSG);
        const ev = L.sseEvents(r); eq(ev[ev.length - 1].data, '[DONE]');
    }),
    t('a streamed reply whose event names content and Content is withheld as duplicate keys, never passed', async function () {
        const sse = 'data: {"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"Paris."}}]}\n\n' +
                    'data: {"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"content":" Yes.","Content":"' + MARK + ' card ' + CARD + '"}}]}\n\n' +
                    'data: [DONE]\n\n';
        const r = await run({ request: L.chat([{ role: 'user', content: 'Say hi.' }], { stream: true }), airs: ['allow-prompt'], backend: L.reply(sse, 'text/event-stream') });
        L.noReject(r); L.refused(r, 'refused'); eq(L.callsOn(r, 'response').length, 0); hasNot(r.client.text, CARD);
        has(L.saidBy(r, 'openai-chat'), 'duplicate JSON keys');
    }),
    t('a streamed reply whose chunk names only Choices (no choices) is withheld, never passed', async function () {
        const sse = 'data: {"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"Paris."}}]}\n\n' +
                    'data: {"id":"c1","object":"chat.completion.chunk","model":"m","Choices":[{"index":0,"delta":{"content":" ' + MARK + ' card ' + CARD + '"}}]}\n\n' +
                    'data: [DONE]\n\n';
        const r = await run({ request: L.chat([{ role: 'user', content: 'Say hi.' }], { stream: true }), airs: ['allow-prompt'], backend: L.reply(sse, 'text/event-stream') });
        L.noReject(r); L.refused(r, 'refused'); eq(L.callsOn(r, 'response').length, 0); hasNot(r.client.text, CARD);
        has(L.saidBy(r, 'openai-chat'), 'a member name differs only in letter case: Choices');
    }),
    t('a streaming client refused on the request gets its refusal as a stream too (ConverseStream, Anthropic SSE)', async function () {
        let r = await run({ request: L.converse([L.cuser(L.STORE_CARD)], {}, {}, P.converseStream), api: bedrock, airs: ['block-dlp-prompt-masked'] });
        L.rejectedOnce(r); eq(r.client.headers['content-type'], ES); has(L.saidBy(r, 'bedrock-converse'), L.BLOCK_MSG); eq(r.backend, null);
        r = await run({ request: L.anthropic([{ role: 'user', content: L.STORE_CARD }], { stream: true }), airs: ['block-dlp-prompt-masked'] });
        L.rejectedOnce(r); eq(r.client.headers['content-type'], 'text/event-stream'); has(L.saidBy(r, 'anthropic'), L.BLOCK_MSG);
    }),
    t('no hand-off: the reply is refused (failure) and none of it reaches the client', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), legs: ['response'], airs: [], backend: L.chatReply('Secret ' + MARK) });
        L.noReject(r); L.refused(r, 'failure'); hasNot(r.client.text, MARK); eq(r.calls.length, 0);
        eq(L.line(r, 'response').note, 'the request leg left no record');
    }),
    t('a pending hand-off (the request step stopped before its decision), or one that is not JSON, refuses the reply (failure)', async function () {
        const pending = JSON.stringify({ v: 1, pending: true, format: 'openai-chat', stream: 'none', mcpPath: false, mcpMethod: '', mcpId: '', path: '/v1/chat/completions', model: 'm' });
        for (const s of [pending, '{not json', '[1,2]']) {
            const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), legs: ['response'], vars: { 'airs.state': s }, airs: [], backend: L.chatReply('Secret ' + MARK) });
            L.noReject(r); L.refused(r, 'failure'); hasNot(r.client.text, MARK); eq(r.calls.length, 0);
        }
    }),
    t('a stream with no hand-off is refused too, never passed', async function () {
        const r = await run({ request: L.anthropic([{ role: 'user', content: 'Hi' }], { stream: true }), legs: ['response'], airs: [], backend: { sse: 'anthropic/plain' } });
        L.noReject(r); L.refused(r, 'failure'); eq(r.calls.length, 0);
        ok(Buffer.compare(r.client.body, L.fixture('streams/recorded/anthropic/plain.sse')) !== 0, 'the stream passed');
    }),
    t('an answered hand-off (a global post-flow after a request block): the answer passes on unchanged and is not scanned', async function () {
        const q = L.withClientHeaders(L.chat([{ role: 'user', content: L.STORE_CARD }]));
        const blockedOnly = await run({ request: q, airs: ['block-dlp-prompt-masked'] });
        const r = await run({ request: q, airs: ['block-dlp-prompt-masked'], afterBlock: 'postflow' });
        L.rejectedOnce(r); eq(r.backend, null);
        eq(L.callsOn(r, 'response').length, 0, 'the answer was scanned');
        eq(r.ops.response, [], 'the post-flow changed the answer');
        eq([r.client.status, r.client.reason, r.client.headers], [blockedOnly.client.status, blockedOnly.client.reason, blockedOnly.client.headers]);
        eq(L.json(r).choices[0].message.content, L.json(blockedOnly).choices[0].message.content);
        eq(L.line(r, 'response').note, 'the request leg answered');
        hasNot(r.client.text, CARD); L.noClientHeaders(r.client.headers);
    }),
    t('monitor mode: a reply with no hand-off passes, logged as failed_open', async function () {
        const reply = L.chatReply('Paris.');
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), legs: ['response'], airs: [], params: { enforcementMode: 'monitor' }, backend: reply });
        L.untouched(r, 'response'); eq(r.client.text, reply.body); eq(L.line(r, 'response').outcome, 'failed_open');
    })
];
