'use strict';
/*
 * Detection: the format from the body (MCP) or the path or apiFormat, never a header; the request URI as DataPower gives
 * it (path and query string, encoded); what is refused or passed before any reading: paths, WebSocket upgrades, empty
 * bodies, count-tokens calls, and a compressed request body (GatewayScript can't inflate it, L11).
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MARK: M } = L;
const core = L.core;

function run(r, vars, airs) { return L.exchange({ req: r, vars: vars, airs: airs || ['allow-prompt'] }).request; }
function refusedNoScan(r, vars) { const x = run(r, vars); L.refused(x, 'refused', true); return x; }
const CHAT_BODY = { model: 'm', messages: [{ role: 'user', content: 'hi' }] };

/* ---- the URI -------------------------------------------------------------------------------------------------------------------- */
test('parseUri: the path decoded segment by segment as the provider reads it, the query string apart, a fragment dropped', function () {
    eq(core.lib.parseUri('/v1/chat/completions?api-version=2024-10-21#frag'), { path: '/v1/chat/completions', query: 'api-version=2024-10-21', odd: false });
    eq(core.lib.parseUri('/v1/models/gemini-x%3AgenerateContent?alt=sse').path, '/v1/models/gemini-x:generateContent');
    eq(core.lib.parseUri('/model/' + L.MODEL_ENC + '/converse').path, '/model/' + L.MODEL_ID + '/converse');
    eq(core.lib.parseUri('').path, '');
});
test('The query string doesn\'t count: a chat path with api-version is Chat Completions', function () {
    eq(run(L.req('/openai/deployments/gpt-6.luna-2026/chat/completions?api-version=2024-10-21', CHAT_BODY)).plan.format, 'openai-chat');
});
test('An encoded colon in a Gemini path is decoded before matching', function () {
    eq(run(L.req('/v1/projects/p/locations/global/publishers/google/models/gemini-x%3AgenerateContent', { contents: [L.user('hi')] })).plan.format, 'gemini');
});
[['dot segments', '/v1/../v1/chat/completions'], ['a single dot segment', '/v1/./chat/completions'], ['an encoded dot', '/v1/%2e%2e/chat/completions'],
 ['an encoded slash', '/v1/chat%2Fcompletions'], ['an encoded backslash', '/v1/chat%5ccompletions'], ['a backslash', '/v1\\chat/completions'],
 ['an invalid escape', '/v1/chat/completions%zz']].forEach(function (t) {
    test('A path with ' + t[0] + ' is ambiguous: refused before any scan', function () {
        const x = refusedNoScan(L.req(t[1], CHAT_BODY));
        eq(x.decision.message, 'Prisma AIRS could not inspect this request (its path is ambiguous), so it was not forwarded.');
    });
});
test('An ambiguous MCP path is refused in JSON-RPC\'s shape; onScanError=allow lets an ambiguous path pass, logged', function () {
    const x = run(L.req('/a/../mcp', '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"t","arguments":{}}}'));
    L.rpcRefused(x, -32001, 3);
    const y = run(L.req('/v1/../chat/completions', CHAT_BODY), { onScanError: 'allow' });
    L.passed(y); ok(/^gap allowed/.test(y.decision.note));
});

/* ---- endpoints the readers don't read --------------------------------------------------------------------------------------------- */
test('an endpoint the readers don\'t recognise (embeddings) is refused by default, HTTP 403', function () {
    const x = refusedNoScan(L.req('/v1/embeddings', { model: 'm', input: 'Card on file: ' + C })); eq(x.status, 403);
});
test('A path with a trailing slash is an endpoint the readers don\'t read', function () { eq(refusedNoScan(L.req('/v1/chat/completions/', CHAT_BODY)).plan.format, 'unknown'); });
test('failClosedOnUnknown=false lets an unknown endpoint pass, logged, and its reply too', function () {
    const r = L.exchange({ req: L.req('/x/v2/chat', CHAT_BODY), vars: { failClosedOnUnknown: 'false' }, replyVars: { failClosedOnUnknown: 'false' }, reply: L.reply({ answer: 'Hi.' }) });
    L.passed(r.request); eq(r.request.calls.length, 0); ok(/^gap allowed: Prisma AIRS could not inspect this request \(an endpoint it does not read\)/.test(r.request.decision.note));
    L.passed(r.response); eq(r.response.calls.length, 0);
});
test('with onScanError=allow, an unknown endpoint and its reply pass unscanned, the body forwarded unchanged', function () {
    const rq = L.req('/x/v2/chat', CHAT_BODY);
    const r = L.exchange({ req: rq, vars: { onScanError: 'allow' }, replyVars: { onScanError: 'allow' }, reply: L.reply({ answer: 'Hi.' }) });
    eq(r.request.forwarded, rq.body); L.passed(r.response);
});
test('The reply of an unknown endpoint to a request with a body is withheld by default, as the request would be', function () {
    const cfg = L.settingsOf({}, 'response');
    const p = core.responseLeg(L.reply({ answer: 'x' }), { v: 1, format: 'unknown', stream: 'none', reqEmpty: false }, cfg);
    const d = core.decide(p, [], cfg);
    eq([d.action, d.kind, d.refusal.status], ['refuse', 'refused', 403]); has(d.message, 'an endpoint it does not read');
});
test('onScanError=block wins over failClosedOnUnknown=false: an unknown endpoint is refused', function () { refusedNoScan(L.req('/v1/embeddings', { input: 'x' }), { onScanError: 'block', failClosedOnUnknown: 'false' }); });
test('failClosedOnUnknown=false never lets an unreadable body at a known path pass', function () { refusedNoScan(L.req(L.P.gemini, 'not json'), { failClosedOnUnknown: 'false' }); });
test('Only the end of the path names the API: count-tokens inside a path is not a count-tokens call', function () {
    const x = run(L.req('/v1/count-tokens/x/chat/completions', { model: 'm', messages: [{ role: 'user', content: M }] }));
    eq(x.plan.format, 'openai-chat'); has(x.scanned, M);
});

/* ---- bodies that can't be read -------------------------------------------------------------------------------------------------------- */
test('a body that is not JSON, at a Gemini path, is refused', function () { refusedNoScan(L.req(L.P.gemini, 'this is not JSON')); });
test('A compressed request body (Content-Encoding: gzip) can\'t be read in GatewayScript: refused, the reason named', function () {
    const gz = String.fromCharCode(0x1f, 0x8b, 0x08, 0x00) + 'compressed';
    const x = refusedNoScan(L.req(L.P.chat, gz, { 'Content-Encoding': 'gzip' }));
    eq(x.decision.message, 'Prisma AIRS could not inspect this request (its body is compressed), so it was not forwarded.');
    const y = refusedNoScan(L.req(L.P.chat, JSON.stringify(CHAT_BODY), { 'Content-Encoding': 'br' }));
    has(y.decision.message, 'compressed');
});
test('Content-Encoding: identity is no compression; a compressed MCP body is refused in JSON-RPC\'s shape', function () {
    L.passed(run(L.req(L.P.chat, CHAT_BODY, { 'Content-Encoding': 'identity' })));
    const x = run(L.req(L.P.mcp, '\u001f\u008bxx', { 'Content-Encoding': 'gzip' }));
    L.rpcRefused(x, -32001, null, 403); has(x.json.error.message, 'compressed');
});
test('A compressed body at an endpoint the readers don\'t read follows failClosedOnUnknown as that endpoint does', function () {
    L.passed(run(L.req('/v1/embeddings', '\u001f\u008bxx', { 'Content-Encoding': 'gzip' }), { failClosedOnUnknown: 'false' }));
});
test('a duplicate top-level contents key is refused, and so is a duplicate of a key the readers don\'t name', function () {
    refusedNoScan(L.req(L.P.gemini, '{"contents":[{"parts":[{"text":"a"}]}],"contents":[{"parts":[{"text":"' + M + '"}]}]}'));
    refusedNoScan(L.req(L.P.chat, '{"model":"m","temperature":1,"temperature":2,"messages":[{"role":"user","content":"hi"}]}'));
});
test('A key text inside a string value is not counted as a key', function () {
    L.passed(run(L.req(L.P.chat, JSON.stringify({ model: 'm', messages: [{ role: 'user', content: 'he wrote "messages": twice, "content": too' }] }))));
});
test('A body over 10,485,760 characters is refused before it is parsed, as too large', function () {
    const x = refusedNoScan(L.req(L.P.chat, '{"messages":[{"role":"user","content":"' + new Array(10485762).join('a') + '"}]}'));
    eq(x.decision.message, 'This request is too large for Prisma AIRS to inspect, so it was not forwarded.');
});
test('An oversize body at /mcp is refused in JSON-RPC\'s shape', function () {
    const x = run(L.req(L.P.mcp, '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"x":"' + new Array(10485762).join('a') + '"}}'));
    L.rpcRefused(x, -32001, null, 403);
});
test('An oversize body with stream:true near its start or end is still a streaming client', function () {
    const x = run(L.req(L.P.chat, '{"stream": true, "messages":[{"role":"user","content":"' + new Array(10485762).join('a') + '"}]}'));
    ok(x.refusal.streaming, 'not streamed'); eq(x.plan.stream, 'body');
});

/* ---- no body ---------------------------------------------------------------------------------------------------------------------------- */
test('A request with no body passes, logged; its reply at a path that names no API passes too', function () {
    const r = L.exchange({ req: L.req('/v1/models', '', {}, 'GET'), reply: L.reply({ data: [] }) });
    eq(r.request.decision.note, 'a request with no body passes'); eq(r.response.decision.note, 'the reply to a request with no body passes');
});
test('An empty POST where a body is expected is refused: at a known path, with a Content-Length above 0, or with apiFormat', function () {
    has(refusedNoScan(L.req(L.P.chat, '')).decision.message, 'its body could not be read');
    refusedNoScan(L.req('/v1/other', '', { 'Content-Length': '96' }));
    refusedNoScan(L.req('/v1/other', ''), { apiFormat: 'openai-chat' });
    refusedNoScan(L.req('/v1/other', '', { 'Transfer-Encoding': 'chunked' }));
});
test('An empty POST that names no API with Content-Length: 0 passes (an Anthropic message batch cancel)', function () {
    L.passed(run(L.req('/v1/messages/batches/msgbatch_1/cancel', '', { 'Content-Length': '0' })));
});
test('An empty POST to a count-tokens path passes, and an empty POST to cancel a stored response passes', function () {
    L.passed(run(L.req('/v1/messages/count_tokens', '')));
    const x = run(L.req('/v1/responses/resp_1/cancel', '')); L.passed(x); eq(x.plan.format, 'openai-responses');
});
test('A WebSocket upgrade (Upgrade: websocket) is refused, even with no body', function () {
    const x = refusedNoScan(L.req(L.P.chat, '', { Upgrade: 'websocket', Connection: 'Upgrade' }, 'GET'));
    eq(x.decision.message, 'Prisma AIRS does not inspect upgraded connections (a WebSocket), so this one was not opened.');
});
test('A reply to a bodiless request at a path that names no API, sent as an event stream with a 2xx status, is withheld', function () {
    const r = L.exchange({ req: L.req('/v1/feed', '', {}, 'GET'), reply: L.streamed({ x: 1 }) });
    L.refused(r.response, 'refused', true); has(r.response.decision.message, 'an event stream');
    const s = L.exchange({ req: L.req('/v1/feed', '', {}, 'GET'), reply: { status: 500, headers: { 'Content-Type': 'text/event-stream' }, body: 'data: x\n\n' } });
    L.passed(s.response);
});

/* ---- the format comes from the body (MCP), else the path, else apiFormat ------------------------------------------------------------ */
test('A JSON-RPC body is MCP on any path; apiFormat never overrides the path', function () {
    eq(run(L.req('/anything/at/all', L.call(1, 'hi')), {}, ['allow-tool']).plan.format, 'mcp');
    eq(run(L.req(L.P.chat, CHAT_BODY), { apiFormat: 'gemini' }).plan.format, 'openai-chat');
    eq(run(L.req('/x/y', CHAT_BODY), { apiFormat: 'OPENAI-CHAT' }).plan.format, 'openai-chat');
});
test('An LLM body that adds jsonrpc, id and method is read by the API its path names, and scanned whole as MCP where the path names none: the messages are never skipped', function () {
    const body = { model: 'gpt-test', messages: [{ role: 'user', content: 'Card on file: ' + C }], jsonrpc: '2.0', id: 1, method: 'ping' };
    [[L.P.chat, 'openai-chat'], ['/x/y', 'mcp']].forEach(function (t) {
        const x = run(L.req(t[0], body), {}, ['block-dlp-prompt-masked']);
        eq(x.plan.format, t[1]); has(x.scanned, 'Card on file: ' + C); ok(x.refused);
    });
});
test('detect() alone gives the format, stream kind and route before any reading, and no scans', function () {
    const cfg = L.settingsOf();
    const p = core.detect(L.chat([{ role: 'user', content: 'hi' }], { stream: true }), cfg);
    eq([p.format, p.stream, p.route, p.scans.length], ['openai-chat', 'body', 'scan', 0]);
    eq(core.detect(L.req('/v1/embeddings', { input: 'x' }), cfg).route, 'refuse');
    eq(core.detect(L.req(L.P.mcp, '', { Accept: 'text/event-stream' }, 'GET'), cfg).route, 'mcp405');
});
test('requestLeg with no request object reads a request with no body (it passes); a POST at a chat path with no body is refused', function () {
    const cfg = L.settingsOf();
    eq(core.requestLeg(undefined, cfg).route, 'pass');
    eq(core.requestLeg({ method: 'POST', uri: L.P.chat }, cfg).route, 'refuse');
});
test('The request body may come as a Buffer, as session.input.readAsBuffer gives it', function () {
    const x = run({ method: 'POST', uri: L.P.chat, headers: { 'Content-Type': 'application/json' }, body: Buffer.from(JSON.stringify({ messages: [{ role: 'user', content: M + ' bytes é' }] })), transactionId: '1' });
    eq(x.scanned, M + ' bytes é');
});
test('Headers are read in any letter case, a list of values joined', function () {
    eq(core.lib.hdr({ 'content-ENCODING': ' gzip ' }, 'Content-Encoding'), 'gzip');
    eq(core.lib.hdr({ Accept: ['application/json', 'text/event-stream'] }, 'accept'), 'application/json, text/event-stream');
    eq(core.lib.hdr(null, 'x'), '');
});

/* ---- the bytes rule, directly ------------------------------------------------------------------------------------------------------------- */
test('bytesRule: text data URIs decode; binary data URIs keep their header; long binary base64 is left out; anything else stays as written', function () {
    const br = core.lib.bytesRule;
    eq(br('data:text/plain;base64,' + L.b64('hello')).text, 'data:text/plain;base64,hello');
    eq(br('data:,a%20b').text, 'data:,a b');
    eq(br('data:,bad%zz').text, 'data:,bad%zz');
    const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(300, 0xff)]).toString('base64');
    eq(br('data:image/png;base64,' + png).text, 'data:image/png;base64,<binary, ' + png.length + ' characters>');
    eq(br(png), { kind: 'text', text: '<binary, ' + png.length + ' characters>', left: true });
    eq(br('data: a sentence, then more').text, 'data: a sentence, then more');
    eq(br(L.b64(new Array(300).join('x'))).kind, 'text');
});
test('slotText: a text media type decodes leniently (Latin-1 kept), valid UTF-8 is text, other bytes are left out, non-base64 stays as written', function () {
    const st = core.lib.slotText;
    eq(st(Buffer.from([0x63, 0x61, 0x66, 0xe9]).toString('base64'), 'text/csv'), { kind: 'text', text: 'café' });
    eq(st(L.b64('plain ascii'), 'application/octet-stream'), { kind: 'text', text: 'plain ascii' });
    eq(st(Buffer.from([0xff, 0xfe, 0x00, 0x81]).toString('base64'), 'image/png').kind, 'skip');
    eq(st('not base64!', 'image/png'), { kind: 'text', text: 'not base64!' });
});
test('utf8 is strict and b64Bytes rejects characters that are not base64', function () {
    eq(core.lib.utf8([0xc3, 0xa9]), 'é'); eq(core.lib.utf8([0xc3]), null); eq(core.lib.utf8([0xf0, 0x9f, 0x98, 0x80]).length, 2);
    eq(core.lib.b64Bytes('aGk='), [104, 105]); eq(core.lib.b64Bytes('a*b'), null); eq(core.lib.b64Bytes('aGk-_w'), [104, 105, 62, 255]);
});
test('firstId and idText: ids never cut, a number stays a number', function () {
    eq(core.lib.firstId(['', 'a b', 'x'.repeat(101), ' ok-1 ']), 'ok-1'); eq(core.lib.firstId([null, undefined]), '');
    eq([core.lib.idText(7), core.lib.idText('7'), core.lib.idText(null), core.lib.idText(undefined)], ['7', '"7"', 'null', '']);
});
