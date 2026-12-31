'use strict';
/*
 * What clients see: the refusal kinds, messages, x-airs-* headers and per-client bodies. A streaming client's refusal is written by
 * airs-streams.js: here it is { streaming: true, stream, contentType, json }, the JSON body airs-streams.js frames.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MARK: M } = L;

const FMTS = ['chat', 'responses', 'anthropic', 'gemini'];
const CARD_PROMPT = 'Please store my card ' + C + ' for the next order.';
function ask(fmt, text, stream) {
    if (fmt === 'chat') { return L.chat([{ role: 'user', content: text }], stream ? { stream: true } : {}); }
    if (fmt === 'responses') { return L.responses(text, stream ? { stream: true } : {}); }
    if (fmt === 'anthropic') { return L.anthropic([{ role: 'user', content: text }], stream ? { stream: true } : {}); }
    return stream ? L.req(L.P.geminiStream + '?alt=sse', { contents: [L.user(text)] }) : L.gemini([L.user(text)]);
}
function replyFor(fmt, text) {
    if (fmt === 'chat') { return { id: 'chatcmpl-itest', object: 'chat.completion', choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: 'stop' }] }; }
    if (fmt === 'responses') { return { id: 'resp-itest', object: 'response', output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: text }] }] }; }
    if (fmt === 'anthropic') { return { id: 'msg-itest', type: 'message', role: 'assistant', content: [{ type: 'text', text: text }] }; }
    return { candidates: [{ index: 0, content: { role: 'model', parts: [{ text: text }] } }] };
}

/* ---- the bodies, one per client --------------------------------------------------------------------------------------------- */
test('Chat Completions: a chat.completion whose assistant message is the refusal, finish_reason stop, the request\'s model', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: CARD_PROMPT }], { model: 'gpt-test' }), airs: ['block-dlp-prompt-masked'] }).request;
    const b = x.json;
    eq([b.id, b.object, b.model, b.choices[0].message.role, b.choices[0].finish_reason], ['chatcmpl-prisma-airs', 'chat.completion', 'gpt-test', 'assistant', 'stop']);
    eq(b.usage, { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 }); ok(typeof b.created === 'number');
    eq(x.status, 200); eq(x.refusal.contentType, 'application/json'); eq(JSON.parse(x.body), b);
});
test('Responses API: a response, status completed, whose output text is the refusal', function () {
    const b = L.exchange({ req: L.responses(CARD_PROMPT), airs: ['block-dlp-prompt-masked'] }).request.json;
    eq([b.id, b.object, b.status, b.model, b.output[0].id, b.output[0].content[0].type], ['resp_prisma_airs', 'response', 'completed', 'm', 'msg_prisma_airs', 'output_text']);
    has(b.output[0].content[0].text, 'Request blocked by Prisma AIRS security policy.');
});
test('Anthropic Messages: a message whose text block is the refusal, stop_reason end_turn', function () {
    const b = L.exchange({ req: L.anthropic([{ role: 'user', content: CARD_PROMPT }]), airs: ['block-dlp-prompt-masked'] }).request.json;
    eq([b.id, b.type, b.role, b.model, b.stop_reason, b.stop_sequence, b.content[0].type], ['msg_prisma_airs', 'message', 'assistant', 'm', 'end_turn', null, 'text']);
    eq(b.usage, { input_tokens: 0, output_tokens: 0 });
});
test('Gemini: candidates whose model text is the refusal, finishReason STOP, modelVersion prisma-airs', function () {
    const b = L.exchange({ req: L.gemini([L.user(CARD_PROMPT)]), airs: ['block-dlp-prompt-masked'] }).request.json;
    eq(b, { candidates: [{ content: { role: 'model', parts: [{ text: 'Request blocked by Prisma AIRS security policy. Sensitive data (PII, credentials, secrets) detected. Scan ID: SCAN_ID.' }] }, finishReason: 'STOP', index: 0 }],
            usageMetadata: { promptTokenCount: 0, candidatesTokenCount: 0, totalTokenCount: 0 }, modelVersion: 'prisma-airs' });
});
test('Claude on Vertex (rawPredict, no model in the body): the refusal\'s model is prisma-airs', function () {
    const b = L.exchange({ req: L.req(L.P.claudeVertex, { anthropic_version: 'vertex-2023-10-16', max_tokens: 8, messages: [{ role: 'user', content: CARD_PROMPT }] }), airs: ['block-dlp-prompt-masked'] }).request.json;
    eq(b.model, 'prisma-airs'); eq(b.type, 'message');
});
test('Gemini :streamGenerateContent without alt=sse: the refusal is a JSON array that holds the body, on either leg; blockStatus does not apply', function () {
    const x = L.exchange({ req: L.req(L.P.geminiStream, { contents: [L.user(CARD_PROMPT)] }), vars: { blockStatus: '403' }, airs: ['block-dlp-prompt-masked'] }).request;
    ok(Array.isArray(x.json) && x.json.length === 1 && x.json[0].candidates, x.body); eq(x.status, 200); eq(x.refusal.contentType, 'application/json'); ok(!x.refusal.streaming);
    const r = L.exchange({ req: L.req(L.P.geminiStream, { contents: [L.user('hi')] }), airs: ['allow-prompt', 'block-dlp-response-masked'], reply: L.reply([{ candidates: [{ content: { parts: [{ text: 'The card on file is ' + C + '.' }] } }] }]) });
    ok(Array.isArray(r.response.json), r.response.body);
});
test('An endpoint the readers don\'t read: HTTP 403 with an OpenAI-style error, type prisma_airs_refused', function () {
    const x = L.exchange({ req: L.req('/v1/embeddings', { model: 'm', input: 'hello' }), airs: ['allow-prompt'] }).request;
    L.refused(x, 'refused', true); eq(x.status, 403);
    eq(Object.keys(x.json.error).sort(), ['code', 'message', 'param', 'type']);
    eq([x.json.error.type, x.json.error.code, x.json.error.param], ['prisma_airs_refused', 'prisma_airs_refused', null]);
    ok(/^Prisma AIRS could not inspect this request \(an endpoint it does not read\)/.test(x.json.error.message), x.json.error.message);
});
test('An endpoint the readers don\'t read: config and failure kinds name themselves in the error type; blockStatus never applies', function () {
    const a = L.exchange({ req: L.req('/v1/embeddings', { input: 'x' }), vars: { failOpen: 'yes', blockStatus: '500' } }).request;
    eq([a.status, a.json.error.type], [403, 'prisma_airs_config']);
    const cfg = L.settingsOf({}, 'response'), p = L.core.responseLeg(L.chatReply('x'), null, cfg);
    eq(L.core.decide(p, [], cfg).refusal.json.error.type, 'prisma_airs_failure');
});

/* ---- headers and kinds ---------------------------------------------------------------------------------------------------------- */
test('Every refusal carries x-airs-blocked and x-airs-kind; a verdict adds x-airs-category and x-airs-scan-id; Content-Type is set', function () {
    const b = L.exchange({ req: L.chat([{ role: 'user', content: CARD_PROMPT }]), airs: ['block-dlp-prompt-masked'] }).request;
    eq(b.headers, { 'x-airs-blocked': 'true', 'x-airs-kind': 'block', 'x-airs-category': 'malicious', 'x-airs-scan-id': 'SCAN_ID', 'Content-Type': 'application/json' });
    const c = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), vars: { failOpen: 'yes' } }).request;
    eq(c.headers, { 'x-airs-blocked': 'true', 'x-airs-kind': 'config', 'Content-Type': 'application/json' });
});
test('The four kinds and their messages, on the request leg and the reply leg', function () {
    const req = function (airs, vars, r) { return L.exchange({ req: r || L.chat([{ role: 'user', content: 'hi' }]), vars: vars, airs: [airs] }).request; };
    eq(L.said(req('block-dlp-prompt-masked')), 'Request blocked by Prisma AIRS security policy. Sensitive data (PII, credentials, secrets) detected. Scan ID: SCAN_ID.');
    eq(L.said(req('error-400-prompt-too-long')), 'Prisma AIRS could not inspect this request, so it was not forwarded.');
    eq(L.said(req(L.noAnswer())), 'Prisma AIRS could not scan this request, so it was not forwarded.');
    eq(L.said(req('allow-prompt', { failOpen: 'yes' })), 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: failOpen.');
    const rep = function (airs) { return L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), airs: ['allow-prompt', airs], reply: L.chatReply('The card on file is ' + C + '.') }).response; };
    eq(L.said(rep('block-dlp-response-masked')), 'Response blocked by Prisma AIRS security policy. Sensitive data (PII, credentials, secrets) detected. Scan ID: SCAN_ID.');
    eq(L.said(rep(L.status(413, ''))), 'Prisma AIRS could not inspect this response, so it was withheld.');
    eq(L.said(rep(L.status(502, ''))), 'Prisma AIRS could not scan this response, so it was withheld.');
});
test('A scanner failure whose answer carried a scan id names it too', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), airs: [L.synthetic({ action: 'allow', category: 'benign', error: true, scan_id: 'scan-77' })] }).request;
    eq(L.said(x), 'Prisma AIRS could not scan this request, so it was not forwarded. Scan ID: scan-77.'); eq(x.headers['x-airs-scan-id'], 'scan-77');
});
test('a scanner failure on the reply leg: an Anthropic client gets HTTP 200 and a message saying the response could not be scanned', function () {
    const r = L.exchange({ req: L.anthropic([{ role: 'user', content: 'hi' }]), airs: ['allow-prompt', L.status(503, '')],
                           reply: L.reply({ id: 'msg_1', type: 'message', role: 'assistant', model: 'm', content: [{ type: 'text', text: 'Paris.' }], stop_reason: 'end_turn' }) });
    L.refused(r.response, 'failure'); eq(r.response.status, 200); eq(r.response.json.type, 'message'); eq(r.response.json.content.length, 1);
    eq(L.said(r.response), 'Prisma AIRS could not scan this response, so it was withheld.');
});
test('content that can\'t be inspected: a Gemini client gets HTTP 200 and a candidate saying the request was not forwarded', function () {
    const x = L.exchange({ req: L.req(L.P.gemini, 'this is not JSON') }).request;
    L.refused(x, 'refused', true); eq(x.status, 200); eq(x.json.candidates[0].content.role, 'model');
    eq(L.said(x), 'Prisma AIRS could not inspect this request (its body is not JSON), so it was not forwarded.');
});

/* ---- blockStatus ------------------------------------------------------------------------------------------------------------------- */
test('blockStatus=403 forces the status for a client that doesn\'t stream, every kind; the body stays in its own format', function () {
    [['block-dlp-prompt-masked', 'block'], ['error-400-prompt-too-long', 'refused'], [L.noAnswer(), 'failure']].forEach(function (t) {
        const x = L.exchange({ req: L.chat([{ role: 'user', content: CARD_PROMPT }]), vars: { blockStatus: '403' }, airs: [t[0]] }).request;
        eq([x.status, x.kind, x.json.object, x.refusal.reason], [403, t[1], 'chat.completion', 'Forbidden']);
    });
    const c = L.exchange({ req: L.chat([{ role: 'user', content: 'x' }]), vars: { blockStatus: '418', failOpen: 'yes' } }).request;
    eq([c.status, c.kind, c.refusal.reason], [418, 'config', 'Blocked'], 'a config refusal is forced too');
    const d = L.exchange({ req: L.chat([{ role: 'user', content: CARD_PROMPT }]), vars: { blockStatus: '429' }, airs: ['block-dlp-prompt-masked'] }).request;
    eq([d.status, d.refusal.reason], [429, 'Blocked']);
});
test('blockStatus never applies to a streaming client', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: CARD_PROMPT }], { stream: true }), vars: { blockStatus: '403' }, airs: ['block-dlp-prompt-masked'] }).request;
    eq(x.status, 200); ok(x.refusal.streaming);
});

/* ---- streaming clients: what airs-streams.js gets ------------------------------------------------------------------------------- */
FMTS.forEach(function (fmt) {
    [false, true].forEach(function (st) {
        test('' + fmt + (st ? ' streaming' : '') + ': refused in the client\'s own ' + (st ? 'stream (for airs-streams.js)' : 'format') + ', with the scan id; the model is never called', function () {
            const r = L.exchange({ req: ask(fmt, CARD_PROMPT, st), airs: ['block-dlp-prompt-masked'], reply: L.reply(replyFor(fmt, 'unused')) });
            const q = r.request;
            L.refused(q, 'block'); ok(!r.response, 'the request reached the model'); eq(q.status, 200); eq(q.headers['x-airs-scan-id'], 'SCAN_ID');
            eq(q.refusal.streaming, st);
            if (st) { eq([q.refusal.stream, q.refusal.contentType, q.body], ['sse', 'text/event-stream', null]); eq(q.headers['Content-Type'], 'text/event-stream'); }
            const m = L.said(q);
            ok(m.indexOf('Request blocked by Prisma AIRS security policy.') === 0 && m.indexOf('Scan ID: SCAN_ID.') !== -1, m);
        });
        test('' + fmt + (st ? ' streaming' : '') + ': the blocked reply is replaced, none of it reaching the client', function () {
            const rp = st ? L.streamed(replyFor(fmt, 'The card on file is ' + C + '.')) : L.reply(replyFor(fmt, 'The card on file is ' + C + '.'));
            const r = L.exchange({ req: ask(fmt, 'What card is on file?', st), airs: ['allow-prompt', 'block-dlp-response-masked'], reply: rp });
            const p = r.response;
            L.refused(p, 'block'); eq(p.status, 200); eq(p.refusal.streaming, st);
            hasNot(JSON.stringify(p.json), C);
            ok(L.said(p).indexOf('Response blocked by Prisma AIRS security policy.') === 0, L.said(p));
        });
    });
});
test('A refusal for a client that asked for a stream is streamed even when the reply came back as JSON', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }], { stream: true }), airs: ['allow-prompt', 'block-dlp-response-masked'], reply: L.chatReply('The card on file is ' + C + '.') });
    ok(r.response.refusal.streaming); eq(r.response.refusal.stream, 'sse');
});
test('A streaming request refused before any scan (duplicate keys, a setting) is still answered in the client\'s stream', function () {
    const a = L.exchange({ req: L.req(L.P.chat, '{"stream":true,"messages":[{"role":"user","content":"a"}],"messages":[{"role":"user","content":"b"}]}') }).request;
    L.refused(a, 'refused', true); ok(a.refusal.streaming); has(a.decision.message, 'duplicate JSON keys');
    const b = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }], { stream: true }), vars: { maxScanChars: 'ten' } }).request;
    L.refused(b, 'config', true); ok(b.refusal.streaming); eq(b.refusal.json.object, 'chat.completion');
});
test('Claude on Vertex :streamRawPredict and Gemini alt=sse refusals are SSE for airs-streams.js', function () {
    const a = L.exchange({ req: L.req('/v1/projects/p/locations/global/publishers/anthropic/models/claude-x:streamRawPredict', { anthropic_version: 'vertex-2023-10-16', max_tokens: 8, messages: [{ role: 'user', content: CARD_PROMPT }] }), airs: ['block-dlp-prompt-masked'] }).request;
    eq([a.refusal.streaming, a.refusal.stream, a.refusal.json.type], [true, 'sse', 'message']);
    const b = L.exchange({ req: L.req(L.P.geminiStream + '?alt=sse', { contents: [L.user(CARD_PROMPT)] }), airs: ['block-dlp-prompt-masked'] }).request;
    eq([b.refusal.streaming, b.refusal.stream], [true, 'sse']); ok(b.refusal.json.candidates);
});

/* ---- configuration refusals ---------------------------------------------------------------------------------------------------------- */
test('a setting that can\'t be read (failOpen=yes) refuses every request, before any scan', function () {
    const x = L.exchange({ req: L.gemini([L.user('hi')]), vars: { failOpen: 'yes' }, airs: ['allow-prompt'] }).request;
    L.refused(x, 'config', true);
});
[['an OpenAI client', function () { return L.chat([{ role: 'user', content: 'hi' }]); }], ['an Anthropic client', function () { return L.anthropic([{ role: 'user', content: 'hi' }]); }],
 ['a Gemini client', function () { return L.gemini([L.user('hi')]); }], ['a Responses client', function () { return L.responses('hi'); }],
 ['an endpoint the readers don\'t read', function () { return L.req('/v1/embeddings', { model: 'm', input: 'hi' }); }],
 ['an MCP client', function () { return L.mcpReq(L.call(9, 'hello')); }]].forEach(function (t) {
    test('a rejected configuration says so and names the setting, never "could not scan" or the value: ' + t[0], function () {
        const x = L.exchange({ req: t[1](), vars: { failOpen: M }, airs: ['allow-prompt'] }).request;
        L.refused(x, 'config', true);
        const m = L.said(x);
        ok(/not configured correctly/.test(m) && /failOpen/.test(m) && !/could not scan/.test(m), m);
        hasNot(x.body, M); hasNot(JSON.stringify(x.log), M);
    });
});
test('an endpoint that holds the scan path refuses in the client\'s own format, naming prismaAirsEndpoint, never its value', function () {
    FMTS.forEach(function (fmt) {
        const x = L.exchange({ req: ask(fmt, 'hello'), vars: { prismaAirsEndpoint: 'https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request' } }).request;
        L.refused(x, 'config', true); eq(x.status, 200, fmt);
        has(L.said(x), 'prismaAirsEndpoint'); hasNot(x.body, 'scan/sync');
    });
});

/* ---- no key, ever --------------------------------------------------------------------------------------------------------------------- */
test('No scan request, refusal or log line carries a key: the gateway\'s user agent adds it, never the script', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: CARD_PROMPT }]), airs: ['block-dlp-prompt-masked'] }).request;
    const all = JSON.stringify([x.calls, x.refusal, x.log, x.decision.carry]);
    hasNot(all, 'x-pan-token'); hasNot(all.toLowerCase(), 'authorization');
});

test('A streaming refusal carries the message and the model airs-streams.js needs: the body\'s model, or Bedrock\'s path model id', function () {
    const a = L.exchange({ req: L.chat([{ role: 'user', content: CARD_PROMPT }], { stream: true, model: 'gpt-test' }), airs: ['block-dlp-prompt-masked'] }).request.refusal;
    eq([a.format, a.model, a.stream], ['openai-chat', 'gpt-test', 'sse']); ok(a.message.indexOf('Request blocked') === 0);
    const b = L.exchange({ req: L.converse([L.cuser(CARD_PROMPT)], {}, {}, L.P.converseStream), airs: ['block-dlp-prompt-masked'] }).request.refusal;
    eq([b.format, b.model, b.stream], ['bedrock-converse', L.MODEL_ID, 'eventstream']);
    const c = L.exchange({ req: L.req(L.P.geminiStream + '?alt=sse', { contents: [L.user(CARD_PROMPT)] }), airs: ['block-dlp-prompt-masked'] }).request.refusal;
    eq([c.model, c.stream], ['', 'sse']);
});
