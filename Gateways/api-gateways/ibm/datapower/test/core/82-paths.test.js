'use strict';
/*
 * Bedrock paths. A Bedrock path is /model/<one segment>/<operation>: the model id
 * segment is decoded exactly once and must be an AWS model id (letters, digits, '.', ':', '-', '_', and '/' in an ARN,
 * at most 2048 characters); %25, dot segments, %5c or a backslash, and any extra raw segment are refused as an ambiguous
 * path; ai_model is the decoded id. The path table: converse and converse-stream (bedrock-converse), invoke and
 * invoke-with-response-stream (bedrock-invoke), count-tokens (passes), /anthropic/v1/messages (the Anthropic
 * reader), /openai/v1/chat/completions and /openai/v1/responses (the OpenAI readers), anything else onScanError.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MARK: M, MODEL_ID, MODEL_ENC } = L;
const core = L.core;

const AMBIGUOUS = 'Prisma AIRS could not inspect this request (its path is ambiguous), so it was not forwarded.';
function conv(uri, extra) { return L.converse([L.cuser('hi ' + M)], extra, {}, uri); }
function run(r, vars, airs) { return L.exchange({ req: r, vars: vars, airs: airs || ['allow-prompt'] }).request; }
function ambiguous(uri, why) { const x = run(conv(uri)); L.refused(x, 'refused', true); eq(x.decision.message, AMBIGUOUS, why + ': ' + uri); return x; }
const ARN = 'arn:aws:bedrock:us-west-2:123456789012:inference-profile/us.anthropic.claude-haiku-4-5-20251001-v1:0';

/* ---- item 4: the model id segment ----------------------------------------------------------------------------------------------- */
test('parseUri: a Bedrock path gives the decoded model id and the operation; other paths give neither', function () {
    eq(core.lib.parseUri('/model/' + MODEL_ENC + '/converse-stream'), { path: '/model/' + MODEL_ID + '/converse-stream', query: '', odd: false, model: MODEL_ID, op: 'converse-stream' });
    eq(core.lib.parseUri('/model/' + encodeURIComponent(ARN) + '/invoke?x=1').model, ARN);
    eq(core.lib.parseUri('/v1/chat/completions'), { path: '/v1/chat/completions', query: '', odd: false });
});
test('The model id is decoded exactly once: %3A is a colon; %253A (a second round of encoding) is refused', function () {
    eq(run(conv('/model/' + MODEL_ENC + '/converse')).scans[0].metadata.ai_model, MODEL_ID);
    ambiguous('/model/us.anthropic.claude-haiku-4-5-20251001-v1%253A0/converse', 'double encoding');
    ambiguous('/model/' + encodeURIComponent(encodeURIComponent(ARN)) + '/converse', 'a double-encoded ARN');
});
test('A model id with a backslash, raw or as %5c, is refused', function () {
    ambiguous('/model/us.anthropic%5Cx/converse', '%5C'); ambiguous('/model/us.anthropic%5cx/converse', '%5c'); ambiguous('/model/us.anthropic\\x/converse', 'a raw backslash');
});
test('A model id that decodes to a dot segment, or to an ARN with a dot or empty segment, is refused', function () {
    ['/model/./converse', '/model/../converse', '/model/%2E/converse', '/model/.%2e/converse', '/model/arn%3Aaws%3Abedrock%3A%3A%3Ax%2F..%2Fy/converse',
     '/model/arn%3Aaws%3Abedrock%3Aus-west-2%3A1%3Aapplication-inference-profile%2F%2Fx/converse', '/model/arn%3Aaws%3Abedrock%3Aus-west-2%3A1%3Afoundation-model%2F/converse']
        .forEach(function (u) { ambiguous(u, 'a dot or empty segment'); });
});
test('A model id must be AWS\'s pattern: a space, @, +, a quote, a control character or a non-ASCII letter is refused', function () {
    ['/model/a%20b/converse', '/model/a%40b/converse', '/model/a+b/converse', '/model/a%22b/converse', '/model/a%0Ab/converse', '/model/caf%C3%A9/converse', '/model/a%zzb/converse']
        .forEach(function (u) { ambiguous(u, 'not a model id'); });
    eq(run(conv('/model/Model_1.x-y:z/converse')).plan.model, 'Model_1.x-y:z', 'letters, digits, ".", ":", "-" and "_" are a model id');
});
test('A "/" belongs in an ARN only: a plain model id that decodes to two segments is refused; the ARN is read', function () {
    ambiguous('/model/us.anthropic%2Fclaude/converse', 'a slash outside an ARN');
    const x = run(conv('/model/' + encodeURIComponent(ARN) + '/converse'));
    L.passed(x); eq(x.plan.model, ARN); eq(x.scans[0].metadata.ai_model, ARN.slice(0, 100));
});
test('A model id of 2,048 characters is read; one of 2,049 is refused', function () {
    const long = 'a'.repeat(2048);
    const x = run(conv('/model/' + long + '/converse'));
    L.passed(x); eq(x.plan.model.length, 2048); eq(x.scans[0].metadata.ai_model, 'a'.repeat(100));
    ambiguous('/model/' + long + 'a/converse', 'over 2048 characters');
});
test('Any extra raw segment is refused: a raw "/" inside the id, segments before /model/, after the operation, or an empty id', function () {
    ambiguous('/model/' + ARN + '/converse', 'a raw ARN (its "/" not encoded)');
    ambiguous('/model/a/b/converse', 'two raw segments');
    ambiguous('/v1/model/' + MODEL_ENC + '/converse', 'a prefix');
    ambiguous('/model/' + MODEL_ENC + '/converse/', 'a trailing slash');
    ambiguous('/model//converse', 'an empty id');
    ambiguous('/model/' + MODEL_ENC + '/invoke/model/' + MODEL_ENC + '/invoke', 'two operations');
});
test('The ambiguous Bedrock path stays refused with failClosedOnUnknown=false; only onScanError=allow passes it, logged', function () {
    L.refused(run(conv('/model/a/b/converse'), { failClosedOnUnknown: 'false' }), 'refused', true);
    const x = run(conv('/model/a/b/converse'), { onScanError: 'allow' });
    L.passed(x); eq(x.calls.length, 0); ok(/^gap allowed: Prisma AIRS could not inspect this request \(its path is ambiguous\)/.test(x.decision.note), x.decision.note);
});
test('On every path that is not a Bedrock path: an encoded slash, an encoded dot, a dot segment or a backslash is refused', function () {
    ['/openai/v1%2Fchat/completions', '/anthropic/v1/%2e%2e/messages', '/anthropic/v1/../v1/messages', '/openai/v1\\chat/completions'].forEach(function (u) {
        const x = run(L.req(u, { model: 'm', messages: [{ role: 'user', content: 'hi' }] }));
        L.refused(x, 'refused', true); eq(x.decision.message, AMBIGUOUS, u);
    });
});
test('ai_model is the decoded path id even when a Converse body names another model; the refusal names the path id', function () {
    const x = L.exchange({ req: conv(L.P.converseStream, { model: 'other-model' }), airs: ['block-dlp-prompt-masked'] }).request;
    eq(x.scans[0].metadata.ai_model, MODEL_ID); eq(x.refusal.model, MODEL_ID); eq(x.decision.carry.model, MODEL_ID);
});
test('An InvokeModel body that names a model is not Bedrock\'s Anthropic body (the path names the model): it can\'t be inspected', function () {
    const x = run(L.invoke([{ role: 'user', content: 'hi' }], { model: 'claude-x' }));
    L.refused(x, 'refused', true); eq(x.decision.message, 'Prisma AIRS could not inspect this request (an InvokeModel body names no model: the path does), so it was not forwarded.');
    L.passed(run(L.invoke([{ role: 'user', content: 'hi' }], { model: 'claude-x' }), { onScanError: 'allow' }), 'onScanError=allow');
});
test('The path goes to Bedrock unchanged: the core rewrites no path, and an allowed body is forwarded as it came', function () {
    const r = conv('/model/' + encodeURIComponent(ARN) + '/converse');
    const x = run(r);
    L.passed(x); eq(x.forwarded, r.body); eq(r.uri, '/model/' + encodeURIComponent(ARN) + '/converse');
    ok(!('uri' in x.decision) && !('path' in x.decision), 'a decision never carries a path to write');
});
test('An encoded letter in the operation or in "model" is read as Bedrock reads it; the stream kind comes from the operation', function () {
    const a = run(conv('/model/' + MODEL_ENC + '/converse%2Dstream'));
    eq([a.plan.format, a.plan.stream], ['bedrock-converse', 'bedrock-stream']);
    eq(run(conv('/m%6Fdel/' + MODEL_ENC + '/converse')).plan.format, 'bedrock-converse');
});

/* ---- item 5: the path table ----------------------------------------------------------------------------------------------------- */
test('/model/{id}/converse and /converse-stream read bedrock-converse; /invoke and /invoke-with-response-stream read bedrock-invoke', function () {
    [['converse', 'bedrock-converse', 'none'], ['converse-stream', 'bedrock-converse', 'bedrock-stream'],
     ['invoke', 'bedrock-invoke', 'none'], ['invoke-with-response-stream', 'bedrock-invoke', 'bedrock-stream']].forEach(function (t) {
        const u = '/model/' + MODEL_ENC + '/' + t[0];
        const r = t[1] === 'bedrock-converse' ? conv(u) : L.invoke([{ role: 'user', content: 'hi ' + M }], {}, {}, u);
        const x = run(r);
        eq([x.plan.format, x.plan.stream, x.plan.model], [t[1], t[2], MODEL_ID], t[0]); has(x.scanned, M); L.passed(x);
    });
});
test('/anthropic/v1/messages is read by the Anthropic reader, the body\'s model as ai_model; a block is an Anthropic message', function () {
    const body = { model: 'us.anthropic.claude-haiku-4-5-20251001-v1:0', max_tokens: 50, messages: [{ role: 'user', content: 'Card ' + C }] };
    const x = L.exchange({ req: L.req('/anthropic/v1/messages', body, { 'anthropic-version': '2023-06-01' }), airs: ['block-dlp-prompt-masked'] }).request;
    eq(x.plan.format, 'anthropic'); eq(x.scans[0].metadata.ai_model, body.model); L.refused(x, 'block');
    eq([x.status, x.json.type, x.json.role, x.json.stop_reason], [200, 'message', 'assistant', 'end_turn']); ok(/^Request blocked/.test(L.said(x)));
});
test('/anthropic/v1/messages with stream: true is a streaming client: its refusal is SSE for airs-streams.js; its SSE reply is read', function () {
    const body = { model: 'm', max_tokens: 50, stream: true, messages: [{ role: 'user', content: 'Card ' + C }] };
    const a = L.exchange({ req: L.req('/anthropic/v1/messages', body), airs: ['block-dlp-prompt-masked'] }).request;
    eq([a.plan.stream, a.refusal.streaming, a.refusal.stream, a.refusal.contentType, a.refusal.format], ['body', true, 'sse', 'text/event-stream', 'anthropic']);
    const ok2 = L.exchange({ req: L.req('/anthropic/v1/messages', Object.assign({}, body, { messages: [{ role: 'user', content: 'hi' }] })), airs: ['allow-prompt', 'allow-prompt-response'],
                            reply: L.streamed({ type: 'message', role: 'assistant', content: [{ type: 'text', text: M + ' streamed' }] }, 'sse') });
    L.passed(ok2.response); eq(ok2.response.scans[0].contents[0].response, M + ' streamed');
});
test('/openai/v1/chat/completions (gpt-oss on Bedrock) is read by the Chat Completions reader; /openai/v1/responses by its Responses reader', function () {
    const a = run(L.req('/openai/v1/chat/completions', { model: 'openai.gpt-oss-20b-1:0', messages: [{ role: 'user', content: 'hi ' + M }] }));
    eq([a.plan.format, a.scans[0].metadata.ai_model], ['openai-chat', 'openai.gpt-oss-20b-1:0']); has(a.scanned, M);
    const b = run(L.req('/openai/v1/responses', { model: 'openai.gpt-oss-20b-1:0', input: 'hi ' + M }));
    eq(b.plan.format, 'openai-responses'); has(b.scanned, M);
    const s = L.exchange({ req: L.req('/openai/v1/chat/completions', { model: 'g', stream: true, messages: [{ role: 'user', content: 'Card ' + C }] }), airs: ['block-dlp-prompt-masked'] }).request;
    eq([s.refusal.stream, s.refusal.format], ['sse', 'openai-chat']);
});
test('Count-tokens on the Bedrock Anthropic path passes unscanned', function () {
    const x = run(L.req('/anthropic/v1/messages/count_tokens', { model: 'm', messages: [{ role: 'user', content: 'Card ' + C }] }), {}, []);
    L.passed(x); eq([x.plan.format, x.calls.length, x.decision.note], ['count-tokens', 0, 'a count-tokens call passes']);
});
test('Anything else Bedrock serves can\'t be inspected (onScanError): refused by default with HTTP 403; failClosedOnUnknown=false lets it pass', function () {
    ['/openai/v1/embeddings', '/model/' + MODEL_ENC + '/apply-guardrail', '/async-invoke', '/anthropic/v1/complete'].forEach(function (u) {
        const x = run(L.req(u, { model: 'm', input: 'Card ' + C }));
        L.refused(x, 'refused', true); eq([x.status, x.plan.format], [403, 'unknown'], u);
    });
    const y = run(L.req('/async-invoke', { modelId: 'x' }), { failClosedOnUnknown: 'false' });
    L.passed(y); ok(/^gap allowed: Prisma AIRS could not inspect this request \(an endpoint it does not read\)/.test(y.decision.note));
});
test('GET calls with no body on Bedrock\'s other endpoints pass, logged', function () {
    const r = L.exchange({ req: L.req('/async-invoke/arn%3Ax', '', {}, 'GET'), reply: L.reply({ status: 'Completed' }) });
    L.passed(r.request); eq(r.request.decision.note, 'a request with no body passes'); L.passed(r.response);
});
test('An empty POST to a Bedrock operation is refused (its body could not be read), with or without Content-Length', function () {
    ['converse', 'invoke-with-response-stream'].forEach(function (op) {
        const a = run(L.req('/model/' + MODEL_ENC + '/' + op, '')); L.refused(a, 'refused', true); has(a.decision.message, 'its body could not be read');
        const b = run(L.req('/model/' + MODEL_ENC + '/' + op, '', { 'Content-Length': '120' })); L.refused(b, 'refused', true);
    });
    const s = run(L.req(L.P.converseStream, ''));
    eq([s.refusal.streaming, s.refusal.stream], [true, 'eventstream'], 'refused in the client\'s own stream');
});
