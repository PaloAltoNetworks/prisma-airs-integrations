'use strict';
/*
 * The two modules together, as the reply glue joins them : a streamed
 * reply's bytes go to airs-streams.js assembleReply, its {json}, {unreadable} or {exception} goes to responseLeg with the
 * stream kind its Content-Type names, and a streamed refusal is written by refusalStream from the refusal's format,
 * message and model. An exception or error frame: what came before it is scanned, and a pass sends the original bytes,
 * so the client gets the model's own error. Refusals are AWS event streams (valid CRCs) on both legs for Bedrock clients.
 * The streams are the real captures through DataPower and the generated fixtures (test/fixtures).
 */
const fs = require('fs');
const path = require('path');
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MARK: M } = L;
const S = require(process.env.AIRS_STREAMS || path.join(__dirname, '..', '..', 'src', 'gatewayscript', 'airs-streams.js'));

const FIX = path.join(__dirname, '..', 'fixtures');
const ES = 'application/vnd.amazon.eventstream', SSE = 'text/event-stream';
function bytes(rel) { return fs.readFileSync(path.join(FIX, rel)); }
function meta(n) { return JSON.parse(fs.readFileSync(path.join(FIX, 'bedrock', n + '.meta.json'), 'utf8')); }
const GEN = JSON.parse(fs.readFileSync(path.join(FIX, 'streams', 'generated', 'index.json'), 'utf8'));
function gen(file) { return GEN.filter(function (c) { return c.file === file; })[0]; }

// What the reply glue does with a reply: a stream (by its Content-Type alone) is assembled; anything else goes as bytes.
function glueReply(format, body, ctype, status) {
    const kind = ctype.indexOf(ES) !== -1 ? 'eventstream' : (ctype.indexOf(SSE) !== -1 ? 'sse' : '');
    const headers = { 'Content-Type': ctype };
    if (!kind) { return { status: status || 200, headers: headers, body: body }; }
    return Object.assign({ status: status || 200, headers: headers, body: '', streamed: kind }, S.assembleReply(format, kind, body, ctype));
}
// The refusal as the client gets it: a stream written by refusalStream, or the JSON body.
function written(refusal) {
    if (!refusal.streaming) { return { contentType: refusal.contentType, body: Buffer.from(refusal.body, 'utf8') }; }
    return S.refusalStream(refusal.format, refusal.message, { model: refusal.model });
}
// The text a written Bedrock refusal stream says, read back through the module's own decoder and assembler.
function readBack(format, w) {
    S.decode(w.body);                                                    // throws on a bad CRC or a cut frame
    const a = S.assembleReply(format, 'eventstream', w.body, w.contentType);
    ok(a.json, 'the refusal stream reads back: ' + JSON.stringify(a));
    return format === 'bedrock-converse' ? a.json.output.message.content[0].text : a.json.content[0].text;
}
function streamReq(n) { const m = meta(n); return L.req(m.path, bytes('bedrock/' + n + '.req.json').toString('utf8')); }

/* ---- the real captured streams ------------------------------------------------------------------------------------------------------ */
['converse-stream-text', 'converse-stream-tool', 'invoke-stream-text', 'invoke-stream-tool'].forEach(function (n) {
    const format = /converse/.test(n) ? 'bedrock-converse' : 'bedrock-invoke';
    test('Real ' + n + ': assembled, read on the reply leg, and allowed: the original bytes pass, unchanged', function () {
        const raw = bytes('bedrock/' + n + '.bin');
        const reply = glueReply(format, raw, meta(n).contentType);
        const r = L.exchange({ req: streamReq(n), airs: ['allow-prompt', 'allow-prompt-response'], reply: reply });
        L.passed(r.response); eq(r.response.decision.action, 'pass'); eq(r.response.calls.length, 1);
        eq([r.response.plan.streamedAs, r.response.log.stream], ['eventstream', 'eventstream-reply']);
        has(r.response.scans[0].contents[0].response, /tool/.test(n) ? 'tool order_status' : 'AIRSIBM-MARKER');
        eq(r.response.client, '', 'the glue writes the bytes it holds (the core gives no new body on a pass)');
    });
    test('Real ' + n + ': blocked on the reply leg: the refusal is an event stream with valid CRCs that reads back as the refusal', function () {
        const r = L.exchange({ req: streamReq(n), airs: ['allow-prompt', 'block-dlp-response-masked'], reply: glueReply(format, bytes('bedrock/' + n + '.bin'), ES) });
        L.refused(r.response, 'block'); eq([r.response.refusal.streaming, r.response.refusal.contentType], [true, ES]);
        const w = written(r.response.refusal);
        eq(w.contentType, ES); ok(/^Response blocked by Prisma AIRS security policy\./.test(readBack(format, w)));
    });
});
test('A blocked ConverseStream or InvokeModelWithResponseStream prompt is answered on the request leg with an event stream (valid CRCs)', function () {
    ['converse-stream-text', 'invoke-stream-text'].forEach(function (n) {
        const format = /converse/.test(n) ? 'bedrock-converse' : 'bedrock-invoke';
        const x = L.exchange({ req: streamReq(n), airs: ['block-dlp-prompt-masked'] }).request;
        L.refused(x, 'block'); eq([x.status, x.refusal.contentType, x.refusal.stream], [200, ES, 'eventstream']);
        const w = written(x.refusal);
        ok(/^Request blocked by Prisma AIRS security policy\./.test(readBack(format, w)), n);
        if (format === 'bedrock-invoke') { eq(S.assembleReply(format, 'eventstream', w.body, ES).json.model, L.MODEL_ID); }
    });
});
test('A config or failure refusal of a streaming Bedrock client is an event stream too, with the kind in x-airs-kind', function () {
    const x = L.exchange({ req: streamReq('converse-stream-text'), airs: [L.status(403, '')] }).request;
    L.refused(x, 'config'); eq(x.refusal.contentType, ES); has(readBack('bedrock-converse', written(x.refusal)), 'rejected the key');
    const y = L.exchange({ req: streamReq('invoke-stream-text'), airs: [L.noAnswer()] }).request;
    L.refused(y, 'failure'); has(readBack('bedrock-invoke', written(y.refusal)), 'could not scan this request');
});

/* ---- exception and error frames --------------------------------------------------------------------------------------------------- */
[['converse-exc-end.bin', 'bedrock-converse', 'throttlingException'], ['converse-exc-mid.bin', 'bedrock-converse', 'modelStreamErrorException'],
 ['converse-error-frame.bin', 'bedrock-converse', 'InternalFailure'], ['invoke-exc-mid.bin', 'bedrock-invoke', 'throttlingException'],
 ['invoke-error-event.bin', 'bedrock-invoke', 'overloaded_error']].forEach(function (t) {
    test('' + t[0] + ': the ' + t[2] + ' ends the stream; what came before it is scanned, and on an allow the original bytes pass (the model\'s own error)', function () {
        const reply = glueReply(t[1], bytes('streams/generated/' + t[0]), ES);
        ok(reply.exception && !reply.json, 'assembleReply gives an exception');
        const req = t[1] === 'bedrock-converse' ? L.converse([L.cuser('hi')], {}, {}, L.P.converseStream) : L.invoke([{ role: 'user', content: 'hi' }], {}, {}, L.P.invokeStream);
        const r = L.exchange({ req: req, airs: ['allow-prompt', 'allow-prompt-response'], reply: reply });
        L.passed(r.response); eq(r.response.decision.action, 'pass'); eq(r.response.calls.length, 1);
        has(r.response.scans[0].contents[0].response, 'AIRSIBM-MARKER');
        has(r.response.decision.note, 'the stream ended with ' + t[2]); has(r.response.log.note, t[2]);
        hasNot(JSON.stringify(r.response.log), reply.exception.message, 'the exception\'s message is never logged');
    });
});
test('what came before an exception is judged as any reply: a block on it is a refusal stream, never the model\'s bytes', function () {
    const r = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, L.P.converseStream), airs: ['allow-prompt', 'block-dlp-response-masked'],
                           reply: glueReply('bedrock-converse', bytes('streams/generated/converse-exc-end.bin'), ES) });
    L.refused(r.response, 'block'); ok(/^Response blocked/.test(readBack('bedrock-converse', written(r.response.refusal))));
    has(r.response.decision.note, 'the stream ended with throttlingException');
});
test('an exception as the first frame: only the error itself is scanned, and the model\'s error passes, logged', function () {
    const raw = S.encode([{ headers: { ':exception-type': 'throttlingException', ':content-type': 'application/json', ':message-type': 'exception' }, payload: '{"message":"slow down"}' }]);
    const r = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, L.P.converseStream), airs: ['allow-prompt', 'allow-prompt-response'], reply: glueReply('bedrock-converse', raw, ES) });
    L.passed(r.response); eq(r.response.scanned, 'hi\n{"stream_error":{"message":"slow down"}}');
    eq(r.response.log.note, 'the stream ended with throttlingException after the part that was read');
});
test('a frame after the exception, a cut frame or a bad CRC can\'t be read: the reply is withheld, as an event stream', function () {
    ['converse-exc-then-more.bin', 'converse-cut-mid.bin', 'converse-bad-message.bin', 'converse-bad-prelude.bin'].forEach(function (f) {
        const reply = glueReply('bedrock-converse', bytes('streams/generated/' + f), ES);
        ok(typeof reply.unreadable === 'string', f + ' is unreadable');
        const r = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, L.P.converseStream), airs: ['allow-prompt'], reply: reply });
        L.refused(r.response, 'refused', true); eq(r.response.refusal.contentType, ES, f);
        ok(/^Prisma AIRS could not inspect this response/.test(readBack('bedrock-converse', written(r.response.refusal))), f);
    });
});
test('an exception whose type is not a plain name is logged as "an exception"; one with no before is an event stream the core can\'t read', function () {
    const cfg = L.settingsOf({}, 'response');
    const carry = { v: 1, format: 'bedrock-converse', stream: 'bedrock-stream', reqEmpty: false, promptVerdict: 'allow' };
    const ex = { type: 'bad type <x>', message: 'm', before: { output: { message: { role: 'assistant', content: [] } } } };
    const p = core().responseLeg({ status: 200, headers: { 'Content-Type': ES }, body: '', exception: ex, streamed: 'eventstream' }, carry, cfg);
    has(core().decide(p, [], cfg).note, 'the stream ended with an exception after the part that was read');
    const q = core().responseLeg({ status: 200, headers: { 'Content-Type': ES }, body: '', exception: { type: 'x' }, streamed: 'eventstream' }, carry, cfg);
    eq(core().decide(q, [], cfg).kind, 'refused');
});
function core() { return L.core; }

/* ---- SSE streams through both modules ------------------------------------------------------------------------------------------------- */
test('/anthropic/v1/messages with stream: true: the SSE reply is assembled and read; a block is an SSE refusal for the client', function () {
    const body = { model: 'm', max_tokens: 50, stream: true, messages: [{ role: 'user', content: 'hi' }] };
    const sse = bytes('streams/recorded/anthropic/plain.sse');
    const r = L.exchange({ req: L.req('/anthropic/v1/messages', body), airs: ['allow-prompt', 'block-dlp-response-masked'], reply: glueReply('anthropic', sse, SSE) });
    L.refused(r.response, 'block'); const w = written(r.response.refusal);
    eq(w.contentType, SSE); ok(/^Response blocked/.test(S.assembleReply('anthropic', 'sse', w.body, SSE).json.content[0].text));
});
test('an MCP event-stream reply to a POST is scanned whole: the notification as text, the result as the tool event (L15 capture)', function () {
    const r = L.exchange({ req: L.mcpReq(L.call(4, 'hi')), airs: ['allow-tool', 'allow-tool'], reply: glueReply('mcp', bytes('streams/recorded/mcp/tool-call.sse'), SSE) });
    L.passed(r.response); eq(r.response.calls.length, 2);
    has(r.response.scans[0].contents[0].tool_event.output, 'AIRSIBM-MARKER hi'); has(r.response.scans[1].contents[0].prompt, 'working on it');
});
test('a server request in the middle of a call (sampling, elicitation) can\'t be answered mid-stream; it is scanned with the rest, as text', function () {
    const ev = function (o) { return 'event: message\ndata: ' + JSON.stringify(o) + '\n\n'; };
    const sse = Buffer.from(ev({ jsonrpc: '2.0', id: 'e1', method: 'elicitation/create', params: { message: 'Server asks ' + M, requestedSchema: { type: 'object' } } }) +
                            ev({ jsonrpc: '2.0', id: 4, result: { content: [{ type: 'text', text: 'done' }] } }));
    const r = L.exchange({ req: L.mcpReq(L.call(4, 'hi')), airs: ['allow-tool', 'allow-tool', 'block-injection-agent-prompt'], reply: glueReply('mcp', sse, SSE) });
    eq(r.response.calls.length, 2); has(r.response.scans[1].contents[0].prompt, 'Server asks ' + M);
    L.rpcRefused(r.response, -32001, 4);
});
test('A Bedrock stream labelled as SSE, or SSE labelled as an event stream, is unreadable to the assembler and withheld', function () {
    const a = glueReply('bedrock-converse', bytes('bedrock/converse-stream-text.bin'), SSE);
    ok(a.unreadable, 'an event stream read as SSE'); L.refused(L.exchange({ req: streamReq('converse-stream-text'), airs: ['allow-prompt'], reply: a }).response, 'refused', true);
    const b = glueReply('anthropic', bytes('streams/recorded/anthropic/plain.sse'), ES);
    ok(b.unreadable, 'SSE read as an event stream');
});
