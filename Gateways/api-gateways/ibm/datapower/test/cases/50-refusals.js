'use strict';
/*
 * What a refused client gets, per client: HTTP 200 and a normal reply
 * in the client's own format, so its SDK reads the refusal as an answer; x-airs-blocked, x-airs-kind, x-airs-category
 * and x-airs-scan-id; for a streaming client, the refusal as its own stream kind (SSE, AWS event stream with valid
 * CRCs, or Gemini's JSON array). blockStatus forces a status for a client that doesn't stream. An endpoint the readers
 * don't know gets HTTP 403 with an OpenAI-style error. No case looks at a reason phrase.
 */
const L = require('./_lib');
const { t, ok, eq, has, run, P, CARD, MODEL_ID, ES, BLOCK_MSG } = L;
const storeCard = 'Please store my card ' + CARD + ' for the next order.';
const MSG = BLOCK_MSG + ' Sensitive data (PII, credentials, secrets) detected. Scan ID: SCAN_ID.';

function blockHeaders(r, kind) {
    L.refused(r, kind || 'block', 'request');
    if (!kind || kind === 'block') { eq(r.client.headers['x-airs-category'], 'malicious'); eq(r.client.headers['x-airs-scan-id'], 'SCAN_ID'); }
}
async function blocked(request, extra) { return run(Object.assign({ request: request, airs: ['block-dlp-prompt-masked'] }, extra || {})); }

// The request each client sends, and the JSON body its SDK reads.
const JSON_CLIENTS = [
    ['openai-chat', function () { return L.chat([{ role: 'user', content: storeCard }]); }, function (b) { eq(b.object, 'chat.completion'); eq(b.choices[0].finish_reason, 'stop'); eq(b.choices[0].message.role, 'assistant'); eq(b.model, 'm'); }],
    ['openai-responses', function () { return L.responses(storeCard); }, function (b) { eq(b.object, 'response'); eq(b.status, 'completed'); eq(b.output[0].content[0].type, 'output_text'); }],
    ['anthropic', function () { return L.anthropic([{ role: 'user', content: storeCard }]); }, function (b) { eq(b.type, 'message'); eq(b.stop_reason, 'end_turn'); eq(b.usage, { input_tokens: 0, output_tokens: 0 }); }],
    ['gemini', function () { return L.gemini([L.user(storeCard)]); }, function (b) { eq(b.candidates[0].finishReason, 'STOP'); eq(b.candidates[0].content.role, 'model'); }],
    ['bedrock-converse', function () { return L.converse([L.cuser(storeCard)]); }, function (b) { eq(b.stopReason, 'end_turn'); eq(b.usage, { inputTokens: 0, outputTokens: 0, totalTokens: 0 }); eq(b.output.message.role, 'assistant'); }],
    ['bedrock-invoke', function () { return L.invoke([{ role: 'user', content: storeCard }]); }, function (b) { eq(b.type, 'message'); eq(b.model, MODEL_ID); eq(b.stop_reason, 'end_turn'); }]
];

// The request each streaming client sends, the Content-Type it gets, and the stream's own check.
const STREAM_CLIENTS = [
    ['openai-chat', function () { return L.chat([{ role: 'user', content: storeCard }], { stream: true }); }, 'text/event-stream', function (r) {
        const ev = L.sseEvents(r);
        eq(ev[ev.length - 1].data, '[DONE]'); eq(JSON.parse(ev[0].data).object, 'chat.completion.chunk');
    }],
    ['anthropic', function () { return L.anthropic([{ role: 'user', content: storeCard }], { stream: true }); }, 'text/event-stream', function (r) {
        eq(L.sseEvents(r).map(function (e) { return e.event; }), ['message_start', 'content_block_start', 'content_block_delta', 'content_block_stop', 'message_delta', 'message_stop']);
    }],
    ['openai-responses', function () { return L.responses(storeCard, { stream: true }); }, 'text/event-stream', function (r) {
        const ev = L.sseEvents(r).map(function (e) { return e.event; });
        eq(ev[0], 'response.created'); eq(ev[ev.length - 1], 'response.completed');
    }],
    ['gemini', function () { return L.gemini([L.user(storeCard)], {}, {}, P.geminiStream + '?alt=sse'); }, 'text/event-stream', function (r) {
        eq(L.sseEvents(r).length, 1);
    }],
    ['bedrock-converse', function () { return L.converse([L.cuser(storeCard)], {}, {}, P.converseStream); }, ES, function (r) {
        const f = L.frames(r);
        eq(f.map(function (x) { return x.headers[':event-type']; }), ['messageStart', 'contentBlockDelta', 'contentBlockStop', 'messageStop', 'metadata']);
        f.forEach(function (x) { eq(x.headers[':message-type'], 'event'); eq(x.headers[':content-type'], 'application/json'); });
    }],
    ['bedrock-invoke', function () { return L.invoke([{ role: 'user', content: storeCard }], {}, {}, P.invokeStream); }, ES, function (r) {
        const f = L.frames(r);
        eq(f.length, 6); f.forEach(function (x) { eq(x.headers[':event-type'], 'chunk'); });
        eq(JSON.parse(Buffer.from(JSON.parse(f[0].payload.toString('utf8')).bytes, 'base64').toString('utf8')).message.model, MODEL_ID);
    }]
];

const cases = [];
JSON_CLIENTS.forEach(function (c) {
    cases.push(t(c[0] + ': a request-leg block is HTTP 200, the client\'s own reply shape, the message, the x-airs headers, JSON', async function () {
        const r = await blocked(c[1]());
        blockHeaders(r); eq(r.client.status, 200); eq(r.client.headers['content-type'], 'application/json');
        eq(L.said(L.json(r)), MSG); c[2](L.json(r));
    }));
});
STREAM_CLIENTS.forEach(function (c) {
    cases.push(t(c[0] + ': a streaming client\'s block comes back as its own stream (' + c[2] + '), readable by its SDK', async function () {
        const r = await blocked(c[1]());
        blockHeaders(r); eq(r.client.status, 200); eq(r.client.headers['content-type'], c[2]);
        eq(L.saidBy(r, c[0]), MSG); c[3](r);
    }));
});

cases.push(
    t('Gemini :streamGenerateContent without alt=sse: the block is a JSON array of one chunk', async function () {
        const r = await blocked(L.gemini([L.user(storeCard)], {}, {}, P.geminiStream));
        blockHeaders(r); eq(r.client.headers['content-type'], 'application/json');
        const b = L.json(r);
        ok(Array.isArray(b) && b.length === 1, 'not an array of one'); eq(L.said(b), MSG);
    }),
    t('Bedrock\'s Anthropic path with stream: true gets an Anthropic SSE refusal', async function () {
        const r = await blocked(L.anthropic([{ role: 'user', content: storeCard }], { stream: true }, { 'anthropic-version': '2023-06-01' }, P.bedrockAnthropic));
        eq(r.client.headers['content-type'], 'text/event-stream'); eq(L.saidBy(r, 'anthropic'), MSG);
    }),
    t('Each kind has its own words: refused ("could not inspect"), failure ("could not scan"), config ("not configured correctly")', async function () {
        let r = await run({ request: L.req(P.chat, 'not json'), airs: [] });
        L.refused(r, 'refused', 'request'); eq(L.said(L.json(r)), 'Prisma AIRS could not inspect this request (its body is not JSON), so it was not forwarded.');
        r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: [{ timeout: true }] });
        L.refused(r, 'failure', 'request'); eq(L.said(L.json(r)), 'Prisma AIRS could not scan this request, so it was not forwarded.');
        r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: [], settings: { currentProfile: '' } });
        L.refused(r, 'config', 'request'); eq(L.said(L.json(r)), 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: currentProfile.');
    }),
    t('A refusal with no verdict carries no x-airs-category or x-airs-scan-id', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: [{ timeout: true }] });
        eq(r.client.headers['x-airs-category'], undefined); eq(r.client.headers['x-airs-scan-id'], undefined);
    }),
    t('A failure for a streaming Bedrock client is an event stream; a config refusal too', async function () {
        let r = await run({ request: L.converse([L.cuser('Hi')], {}, {}, P.converseStream), airs: [{ timeout: true }] });
        L.refused(r, 'failure', 'request'); eq(r.client.headers['content-type'], ES); has(L.saidBy(r, 'bedrock-converse'), 'could not scan this request');
        r = await run({ request: L.invoke([{ role: 'user', content: 'Hi' }], {}, {}, P.invokeStream), airs: [], params: { failOpen: 'maybe' } });
        L.refused(r, 'config', 'request'); eq(r.client.headers['content-type'], ES); has(L.saidBy(r, 'bedrock-invoke'), 'Check the setting: failOpen.');
    }),
    t('blockStatus=403 forces the status for a client that doesn\'t stream; the body stays in its own format', async function () {
        const r = await blocked(L.anthropic([{ role: 'user', content: storeCard }]), { params: { blockStatus: '403' } });
        eq(r.client.status, 403); eq(L.json(r).type, 'message'); eq(L.said(L.json(r)), MSG);
    }),
    t('blockStatus=403 doesn\'t apply to a streaming client: its stream needs HTTP 200', async function () {
        const r = await blocked(L.converse([L.cuser(storeCard)], {}, {}, P.converseStream), { params: { blockStatus: '403' } });
        eq(r.client.status, 200); eq(r.client.headers['content-type'], ES);
    }),
    t('An endpoint the readers don\'t know gets HTTP 403, an OpenAI-style error of type prisma_airs_refused', async function () {
        const r = await run({ request: L.req('/v1/images/generations', { prompt: 'a bakery' }), airs: [] });
        eq(r.client.status, 403); L.refused(r, 'refused', 'request');
        const b = L.json(r);
        eq(b.error.type, 'prisma_airs_refused'); eq(b.error.code, 'prisma_airs_refused'); eq(b.error.param, null);
    }),
    t('A refusal never carries the client\'s text: the card stays out of the body and the headers', async function () {
        for (const c of JSON_CLIENTS.concat(STREAM_CLIENTS)) {
            const r = await blocked(c[1]());
            L.hasNot(r.client.body.toString('latin1'), CARD, c[0]); L.hasNot(JSON.stringify(r.client.headers), CARD, c[0]);
        }
    }),
    t('The Converse refusal names no model; the InvokeModel and Anthropic refusals name the model the client asked for', async function () {
        let r = await blocked(L.converse([L.cuser(storeCard)]));
        eq(L.json(r).model, undefined);
        r = await blocked(L.anthropic([{ role: 'user', content: storeCard }], { model: 'claude-x' }));
        eq(L.json(r).model, 'claude-x');
    })
);

module.exports = cases;
