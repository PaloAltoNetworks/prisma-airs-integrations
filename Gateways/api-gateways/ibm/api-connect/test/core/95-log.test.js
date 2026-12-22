'use strict';
/*
 * The log line (the README's Logging section): one per leg, ids, outcome, kind, sizes and timings; never the scanned
 * text, a credential, the profile, the session id, or a header value but the transaction id.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MARK: M } = L;
const FIELDS = ['v', 'leg', 'mode', 'format', 'route', 'stream', 'outcome', 'kind', 'detections', 'scan_id', 'airs_status', 'transaction_id', 'dp_transaction_id', 'chars', 'scans', 'masked', 'ms', 'note'];

test('the log line holds the transaction id and the scan id, never the prompt, the reply, a header value, the session id or the profile', function () {
    const rq = L.req(L.P.chat, { model: 'm', messages: [{ role: 'user', content: 'Please remember ' + M + '-PROMPT.' }] }, { 'x-correlation-id': 'tx-1', 'x-user-id': M + '-USER', 'x-session-id': M + '-SESSION' });
    const r = L.exchange({ req: rq, vars: { currentProfile: M + '-PROFILE' }, replyVars: { currentProfile: M + '-PROFILE' }, airs: ['allow-prompt', 'allow-prompt-response'], reply: L.chatReply(M + '-REPLY') });
    eq(r.request.scans[0].session_id, M + '-SESSION', 'the session id was sent, so the check proves something');
    [r.request.log, r.response.log].forEach(function (l) {
        hasNot(JSON.stringify(l), M); eq([l.transaction_id, l.scan_id], ['tx-1', 'SCAN_ID']); eq(Object.keys(l), FIELDS);
    });
    eq([r.request.log.leg, r.response.log.leg], ['request', 'response']);
});
test('a block\'s log line names the outcome, the kind and the detections, never the prompt or its masked copy', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'Please store my card ' + C + ' for the next order.' }], {}, { 'x-correlation-id': 'tx-2' }), airs: ['block-dlp-prompt-masked'] }).request;
    const s = JSON.stringify(x.log);
    hasNot(s, C); hasNot(s, 'Please store'); hasNot(s, 'XXXX');
    eq([x.log.outcome, x.log.kind, x.log.detections, x.log.transaction_id, x.log.route, x.log.airs_status, x.log.scans, x.log.chars, x.log.masked],
       ['block', 'block', 'prompt.dlp', 'tx-2', 'scan', '200', '1', '60', false]);
    eq(x.log.v, 'panw-airs-dp1'); eq(x.log.mode, 'enforce'); eq(x.log.format, 'openai-chat'); eq(x.log.stream, 'none'); ok(typeof x.log.ms === 'number');
});
test('A refusal before any scan: outcome refused (or config), route refuse, no scan counts, and its note is the client\'s message', function () {
    const x = L.exchange({ req: L.req(L.P.gemini, 'not json') }).request;
    eq([x.log.outcome, x.log.kind, x.log.route, x.log.scans, x.log.chars, x.log.airs_status], ['refused', 'refused', 'refuse', '', '', '']);
    eq(x.log.note, 'Prisma AIRS could not inspect this request (its body is not JSON), so it was not forwarded.');
    const y = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), vars: { failOpen: M } }).request;
    eq([y.log.outcome, y.log.kind], ['config', 'config']); has(y.log.note, 'Check the setting: failOpen.'); hasNot(JSON.stringify(y.log), M);
});
test('A pass with no scan: outcome empty, route pass, and the reason in the note', function () {
    const x = L.exchange({ req: L.req('/v1/models', '', {}, 'GET') }).request;
    eq([x.log.outcome, x.log.kind, x.log.route, x.log.note], ['', '', 'pass', 'a request with no body passes']);
});
test('A masked leg logs outcome mask and masked true', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'Please store my card ' + C + ' for the next order.' }]), vars: { applyDlpMasking: 'true' }, airs: ['block-dlp-prompt-masked'] }).request;
    eq([x.log.outcome, x.log.masked, x.log.kind], ['mask', true, '']);
});
test('The MCP 405 is logged with format mcp and route mcp405', function () {
    const x = L.exchange({ req: L.req(L.P.mcp, '', { Accept: 'text/event-stream' }, 'GET') }).request;
    eq([x.log.format, x.log.route, x.log.outcome, x.log.kind], ['mcp', 'mcp405', 'refused', 'refused']);
});
test('The reply leg logs how the reply arrived: event-stream-reply for SSE, eventstream-reply for an AWS event stream', function () {
    const a = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }], { stream: true }), airs: ['allow-prompt', 'allow-prompt-response'], reply: L.streamed({ choices: [{ message: { content: 'x' } }] }) });
    eq([a.request.log.stream, a.response.log.stream], ['body', 'event-stream-reply']);
    const b = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, L.P.converseStream), airs: ['allow-prompt', 'allow-prompt-response'], reply: L.streamed({ output: { message: { content: [{ text: 'x' }] } } }, 'eventstream') });
    eq(b.response.log.stream, 'eventstream-reply');
});
test('logLine takes the milliseconds the glue measured, else counts from the plan', function () {
    const cfg = L.settingsOf(), p = L.core.requestLeg(L.req('/v1/models', '', {}, 'GET'), cfg), d = L.core.decide(p, [], cfg);
    eq(L.core.logLine(p, d, 42).ms, 42); ok(L.core.logLine(p, d).ms >= 0);
});
test('A failed-open leg\'s note keeps the reason; an oversize MCP part passed by onScanError keeps its own note first', function () {
    const x = L.exchange({ req: L.mcpReq([L.call(1, L.filler(300)), L.call(2, 'short')]), vars: { maxScanChars: '100', onScanError: 'allow', failOpen: 'true' }, airs: [L.noAnswer()] }).request;
    L.passed(x);
    eq(x.log.note, 'gap allowed: a request part over 100 characters passed unscanned; failed open: no answer from Prisma AIRS');
});
test('The carry and the log line never hold Prisma AIRS\'s answer, a key or a token', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), airs: [L.status(500, { error: { message: M + ' internal' } })] });
    hasNot(JSON.stringify([r.request.log, r.request.decision.carry]), M);
});

/* ---- bytes left out of a scan: the note counts them ----------------------------------------------------------------- */
const PDF = Buffer.concat([Buffer.from('%PDF-1.7\n%'), Buffer.from([0xE2, 0xE3, 0xCF, 0xD3]), Buffer.from('\n' + M + ' card ' + C)]).toString('base64');
const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]), Buffer.alloc(300, 0xFF)]).toString('base64');
const LEFT1 = 'left out of the scan: 1 binary payload (bytes that are not text)';
test('A Converse PDF document\'s bytes are not read: only its name and format are scanned, and the log note says a payload was left out', function () {
    const x = L.exchange({ req: L.converse([{ role: 'user', content: [{ text: 'Summarise the attached file.' }, { document: { format: 'pdf', name: 'report', source: { bytes: PDF } } }] }]),
                           airs: ['allow-prompt'] }).request;
    L.passed(x); eq(x.calls.length, 1); hasNot(x.scanned, M); has(x.scanned, 'report'); eq(x.log.note, LEFT1);
});
test('An Anthropic base64 PDF and a PNG image: two payloads left out, one note; a text document is read and adds no note', function () {
    const x = L.exchange({ req: L.anthropic([{ role: 'user', content: [{ type: 'text', text: 'Two files.' },
        { type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: PDF } },
        { type: 'image', source: { type: 'base64', media_type: 'image/png', data: PNG } }] }]), airs: ['allow-prompt'] }).request;
    L.passed(x); hasNot(x.scanned, M); eq(x.log.note, 'left out of the scan: 2 binary payloads (bytes that are not text)');
    const t = L.exchange({ req: L.converse([{ role: 'user', content: [{ document: { format: 'txt', name: 'notes', source: { bytes: Buffer.from('plain ' + M).toString('base64') } } }] }]),
                           airs: ['allow-prompt'] }).request;
    has(t.scanned, 'plain ' + M); eq(t.log.note, '');
});
test('An MCP tool result with an image: the reply leg\'s note counts it; the tool\'s text is still scanned', function () {
    const r = L.exchange({ req: L.mcpReq(L.call(4, 'hello')), airs: ['allow-tool', 'allow-tool'],
                           reply: L.reply({ jsonrpc: '2.0', id: 4, result: { content: [{ type: 'text', text: 'chart below' }, { type: 'image', mimeType: 'image/png', data: PNG }] } }) });
    L.passed(r.response); has(r.response.scanned, 'chart below'); eq(r.response.log.note, LEFT1);
});

/* ---- a reply status that can't be read is scanned, never passed as an error reply --------------------------------------- */
test('A reply whose status can\'t be read (missing, not a number, 0) is scanned as a 2xx one is', function () {
    [undefined, 'abc', 0, 999].forEach(function (st) {
        const rp = L.chatReply('The card is ' + C); rp.status = st;
        const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), airs: ['allow-prompt', 'block-dlp-response-masked'], reply: rp });
        eq(r.response.calls.length, 1, 'scans for status ' + st); L.refused(r.response, 'block');
    });
});
