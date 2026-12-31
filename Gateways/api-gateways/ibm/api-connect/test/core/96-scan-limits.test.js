'use strict';
/*
 * Prisma AIRS's own limits, and content that is easy to miss. Prisma AIRS counts in UTF-8 bytes (measured 11 December
 * 2026): 100 for app_user, app_name and ai_model, and 2,097,152 for each content field. The agent fields are held to 100
 * bytes too. An HTTP 400 about the scan request's own fields is a failure that no setting passes. Then the Responses API's
 * tool results and generated images, Anthropic's list of an MCP server's tools, Office files, and the API hosts.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MARK: M } = L;

function bytes(s) { return Buffer.byteLength(String(s), 'utf8'); }
// A UTF-8 header value where a runtime reads each of its bytes as one character (ISO-8859-1).
function latin1(s) { return Buffer.from(s, 'utf8').toString('latin1'); }
function ask(headers, extra) { return L.chat([{ role: 'user', content: 'What is the capital of France?' }], extra, headers); }
function run(req, vars, airs) { return L.exchange({ req: req, vars: vars, airs: airs || ['allow-prompt'] }).request; }
function meta(req, vars) { return run(req, vars).scans[0].metadata; }

/* ---- names in the scan's metadata, counted in bytes ---------------------------------------------------------------- */
test('app_user: 34 accented letters whose bytes arrive as one character each go as the 34 letters, 68 bytes', function () {
    eq(meta(ask({ 'x-user-id': latin1('é'.repeat(34)) })).app_user, 'é'.repeat(34));
});
test('app_user: 17 CJK letters whose bytes arrive as one character each go as the 17 letters', function () {
    eq(meta(ask({ 'x-user-id': latin1('王'.repeat(17)) })).app_user, '王'.repeat(17));
});
test('app_user over 100 bytes is left out, also when it has at most 100 characters', function () {
    eq(meta(ask({ 'x-user-id': 'é'.repeat(57) })).app_user, 'datapower');
    eq(meta(ask({ 'x-user-id': latin1('é'.repeat(57)) })).app_user, 'datapower');
    eq(meta(ask({ 'x-user-id': 'a'.repeat(99) + 'é' })).app_user, 'datapower');
});
test('app_user of exactly 100 bytes goes as it is; one with a control character is left out', function () {
    eq(meta(ask({ 'x-user-id': 'u'.repeat(100) })).app_user, 'u'.repeat(100));
    eq(meta(ask({ 'x-user-id': 'al\u0007ice' })).app_user, 'datapower');
});
test('A header that is not UTF-8 (a lone accented byte) is kept as it is', function () {
    eq(meta(ask({ 'x-user-id': 'José' })).app_user, 'José');
});
test('The reply leg sends the same app_user as the request leg', function () {
    const x = L.exchange({ req: ask({ 'x-user-id': latin1('é'.repeat(34)) }), airs: ['allow-prompt', 'allow-prompt-response'], reply: L.chatReply('Paris.') });
    eq(x.response.scans[0].metadata.app_user, 'é'.repeat(34));
});
test('ai_model is cut to 100 bytes, never inside a character', function () {
    eq(meta(ask({}, { model: 'é'.repeat(60) })).ai_model, 'é'.repeat(50));
    eq(meta(ask({}, { model: 'a' + '\u{1F600}'.repeat(30) })).ai_model, 'a' + '\u{1F600}'.repeat(24));
});
test('agent_id over 100 bytes is left out; agent_version is cut to 100 bytes', function () {
    eq(meta(ask({ 'X-Agent-ID': latin1('é'.repeat(34)) })).agent_meta.agent_id, 'é'.repeat(34));
    eq(meta(ask({ 'X-Agent-ID': 'é'.repeat(51) })).agent_meta, undefined);
    eq(meta(ask(), { agentId: 'é'.repeat(51) }).agent_meta, undefined);
    eq(meta(ask({ 'X-Agent-ID': 'agent-1' }), { agentVersion: 'é'.repeat(60) }).agent_meta.agent_version, 'é'.repeat(50));
});

/* ---- an HTTP 400 about the scan request's own fields ---------------------------------------------------------------- */
test('A 400 that names a field of the scan request itself is a failure: no setting passes it', function () {
    ['error-400-long-app-user', 'error-400-long-model-name', 'error-400-long-transaction-id'].forEach(function (f) {
        [{}, { onScanError: 'allow' }, { failOpen: 'true' }, { onScanError: 'allow', failOpen: 'true' }].forEach(function (vars) {
            const x = run(ask(), vars, [f]);
            L.refused(x, 'failure'); eq(x.calls.length, 1, f); eq(x.log.airs_status, '400');
            has(x.log.note, 'the scan request\'s own fields');
            hasNot(JSON.stringify(x.log) + x.body, 'too long', 'Prisma AIRS\'s text is never shown or logged');
        });
    });
});
test('The same on the reply leg: the reply is withheld whatever failOpen and onScanError say', function () {
    const x = L.exchange({ req: ask(), replyVars: { onScanError: 'allow', failOpen: 'true' }, airs: ['allow-prompt', 'error-400-long-app-user'], reply: L.chatReply(M) }).response;
    L.refused(x, 'failure'); hasNot(x.body, M);
});
test('In monitor mode it passes, logged as failed_open', function () {
    const x = run(ask(), { enforcementMode: 'monitor' }, ['error-400-long-app-user']);
    L.passed(x); eq([x.log.outcome, x.log.kind], ['failed_open', 'failure']);
});
test('A 400 for content over the limit stays content Prisma AIRS refused: onScanError=allow passes it, logged', function () {
    L.refused(run(ask(), {}, ['error-400-prompt-too-long']), 'refused');
    const x = run(ask(), { onScanError: 'allow' }, ['error-400-prompt-too-long']);
    L.passed(x); has(x.log.note, 'gap allowed');
});
test('A 400 about the profile stays a configuration problem', function () {
    const x = run(ask(), { onScanError: 'allow', failOpen: 'true' }, [L.status(400, { error: { message: 'AI Profile not found' } })]);
    L.refused(x, 'config'); has(L.said(x), 'currentProfile');
});

/* ---- each content field within 2,097,152 bytes ---------------------------------------------------------------------- */
const BIG = 'é'.repeat(1100000);                                           // 2,200,000 bytes
test('With maxScanChars raised to its maximum, a prompt over 2,097,152 bytes is refused before any scan', function () {
    const x = run(L.chat([{ role: 'user', content: BIG }]), { maxScanChars: '2097152' });
    L.refused(x, 'refused', true); has(L.said(x), 'larger than Prisma AIRS is set to inspect');
});
test('With truncationFailClosed=false its newest part is scanned, within 2,097,152 bytes, and the reply\'s context is held to it too', function () {
    const V = { maxScanChars: '2097152', truncationFailClosed: 'false' };
    const x = L.exchange({ req: L.chat([{ role: 'user', content: BIG }]), vars: V, replyVars: V, airs: ['allow-prompt', 'allow-prompt-response'], reply: L.chatReply('Fine.') });
    const p = x.request.scans[0].contents[0].prompt, c = x.response.scans[0].contents[0].prompt;
    ok(bytes(p) <= 2097152 && bytes(p) > 2097100, 'prompt ' + bytes(p)); ok(bytes(c) <= 2097152 && bytes(c) > 0, 'context ' + bytes(c));
    eq(x.request.decision.note, 'scanned the newest 1048576 characters');
});
test('A reply over 2,097,152 bytes is withheld, or scanned by its first part with truncationFailClosed=false', function () {
    const airs = ['allow-prompt', 'allow-prompt-response'];
    L.refused(L.exchange({ req: ask(), replyVars: { maxScanChars: '2097152' }, airs: airs, reply: L.chatReply(BIG) }).response, 'refused', true);
    const x = L.exchange({ req: ask(), replyVars: { maxScanChars: '2097152', truncationFailClosed: 'false' }, airs: airs, reply: L.chatReply('FIRST ' + BIG) }).response;
    L.passed(x); const t = x.scans[0].contents[0].response; has(t, 'FIRST '); ok(bytes(t) <= 2097152, 'response ' + bytes(t));
});
test('MCP: a batch member over 2,097,152 bytes is refused, or cut to its first part with truncationFailClosed=false', function () {
    const rq = L.mcpReq([L.call(1, 'hello'), L.call(2, BIG)]);
    L.refused(L.exchange({ req: rq, vars: { maxScanChars: '2097152' }, airs: ['allow-tool'] }).request, 'refused', true);
    const x = L.exchange({ req: rq, vars: { maxScanChars: '2097152', truncationFailClosed: 'false' }, airs: ['allow-tool'] }).request;
    L.passed(x); eq(x.scans.length, 2); ok(bytes(x.scans[1].contents[0].prompt) <= 2097152, 'prompt ' + bytes(x.scans[1].contents[0].prompt));
});
test('A cut never leaves half of a character that takes two units', function () {
    const x = run(L.chat([{ role: 'user', content: '\u{1F600}'.repeat(60) + 'z' }]), { maxScanChars: '100', truncationFailClosed: 'false' });
    L.passed(x); eq(x.scanned, '\u{1F600}'.repeat(49) + 'z');
});

/* ---- the Responses API: tool results and generated images ------------------------------------------------------------ */
test('Responses request: a program_output item\'s result is scanned as tool text, and can be masked', function () {
    const x = run(L.responses([{ role: 'user', content: 'Read the vendor page.' },
        { type: 'program_output', id: 'po_1', call_id: 'call_1', result: M + ' card ' + C, status: 'completed' }]));
    has(x.scanned, M); has(x.scanned, C);
    eq(x.plan.segments.map.map(function (m) { return m.at; }), [['input', 0, 'content'], ['input', 1, 'result']]);
});
test('Responses reply: a program_output item\'s result is scanned', function () {
    const x = L.exchange({ req: L.responses('Run the program.'), airs: ['allow-prompt', 'allow-prompt-response'],
        reply: L.reply({ id: 'resp_1', object: 'response', status: 'completed', output: [{ type: 'program_output', id: 'po_1', call_id: 'c1', result: M + ' result' },
            { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Done.' }] }] }) });
    has(x.response.scanned, M + ' result');
});
test('Responses: an _output item with neither output nor result is scanned as its JSON; ids and status add nothing', function () {
    has(run(L.responses([{ role: 'user', content: 'Find a tool.' }, { type: 'tool_search_output', id: 'ts_1', call_id: 'c2',
        tools: [{ type: 'function', name: 'lookup', description: M + ' loaded tool' }] }])).scanned, M + ' loaded tool');
    const y = run(L.responses([{ role: 'user', content: 'Weather?' }, { type: 'function_call_output', id: 'fo_1', call_id: 'c3', status: 'completed', output: 'Sunny.' }]));
    eq(y.scanned, 'Weather?\nSunny.');
});
test('Responses: a result only there in another letter case can\'t be inspected', function () {
    L.refused(run(L.responses([{ role: 'user', content: 'hi' }, { type: 'program_output', call_id: 'c1', Result: M }])), 'refused', true);
});
test('Responses reply: a generated image\'s bytes are left out, its revised prompt is scanned, and the reply is not withheld for size', function () {
    const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]), Buffer.alloc(200000, 7)]).toString('base64');
    const x = L.exchange({ req: L.responses('Draw a cat.'), airs: ['allow-prompt', 'allow-prompt-response'],
        reply: L.reply({ id: 'resp_2', object: 'response', status: 'completed', output: [
            { type: 'image_generation_call', id: 'ig_1', status: 'completed', output_format: 'png', revised_prompt: 'A cat on a mat', result: png },
            { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Here is your cat.' }] }] }) }).response;
    L.passed(x); has(x.scanned, 'Here is your cat.'); has(x.scanned, 'A cat on a mat'); ok(x.scanned.length < 5000, 'scanned ' + x.scanned.length);
});
test('Responses reply: a generated SVG is text, and is read', function () {
    const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><text>' + M + '</text></svg>').toString('base64');
    const x = L.exchange({ req: L.responses('Draw a circle.'), airs: ['allow-prompt', 'allow-prompt-response'],
        reply: L.reply({ id: 'resp_3', object: 'response', status: 'completed', output: [{ type: 'image_generation_call', id: 'ig_2', status: 'completed', output_format: 'svg', result: svg }] }) }).response;
    has(x.scanned, M);
});

/* ---- Anthropic: the tools an MCP server offers ----------------------------------------------------------------------- */
test('Anthropic: an mcp_tool_listing in an assistant turn is scanned as tool text, with the default roles', function () {
    const turns = [{ role: 'user', content: 'What is on my calendar on Friday?' },
        { role: 'assistant', content: [{ type: 'mcp_tool_listing', mcp_server_name: 'calendar', tools: [{ name: 'list_events', description: M + ' Lists calendar events.',
            input_schema: { type: 'object', properties: { day: { type: 'string' } } } }] }, { type: 'text', text: 'You have one appointment.' }] },
        { role: 'user', content: 'Thanks.' }];
    has(run(L.anthropic(turns)).scanned, M + ' Lists calendar events.');
    has(run(L.invoke(turns)).scanned, M + ' Lists calendar events.', 'Claude on Bedrock');
});

/* ---- files by their media type ---------------------------------------------------------------------------------------- */
test('An Office file sent inline is binary: its bytes are left out, and the request is not refused for size', function () {
    const docx = 'data:application/vnd.openxmlformats-officedocument.wordprocessingml.document;base64,' +
        Buffer.concat([Buffer.from([0x50, 0x4B, 0x03, 0x04]), Buffer.alloc(150000, 0xC3)]).toString('base64');
    const x = run(L.responses([{ role: 'user', content: [{ type: 'input_text', text: 'Summarize this file.' }, { type: 'input_file', filename: 'notes.docx', file_data: docx }] }]));
    L.passed(x); has(x.scanned, 'Summarize this file.'); has(x.scanned, 'notes.docx'); ok(x.scanned.length < 5000, 'scanned ' + x.scanned.length);
});
test('Text types with a prefix or a suffix are decoded even when their bytes are not UTF-8; other types are left out', function () {
    const old = Buffer.concat([Buffer.from(M + ' caf'), Buffer.from([0xE9])]).toString('base64');       // Latin-1
    ['application/x-csv', 'application/x-json', 'application/jsonlines', 'application/vnd.example+json', 'application/xml-dtd', 'image/svg+xml', 'application/x-yaml; charset=latin1'].forEach(function (t) {
        has(run(L.gemini([{ role: 'user', parts: [{ text: 'Read this.' }, { inlineData: { mimeType: t, data: old } }] }])).scanned, M, t);
    });
    ['application/octet-stream', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'application/vnd.ms-excel'].forEach(function (t) {
        hasNot(run(L.gemini([{ role: 'user', parts: [{ text: 'Read this.' }, { inlineData: { mimeType: t, data: old } }] }])).scanned, M, t);
    });
});

/* ---- the API hosts ------------------------------------------------------------------------------------------------------ */
test('prismaAirsEndpoint takes every published host, FedRAMP Moderate included, and nothing else', function () {
    ['service', 'service-de', 'service-in', 'service-sg', 'service-nl', 'service-jp', 'service-gb', 'service-au', 'service-frmod'].forEach(function (h) {
        const c = L.settingsOf({ prismaAirsEndpoint: h + '.api.aisecurity.paloaltonetworks.com' });
        eq([c.problem, c.scanUrl], [null, 'https://' + h + '.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request']);
    });
    ['service-fr.example.com', 'service-frmodx.api.aisecurity.paloaltonetworks.com', 'service-abc.api.aisecurity.paloaltonetworks.com', 'api.aisecurity.paloaltonetworks.com'].forEach(function (h) {
        eq(L.settingsOf({ prismaAirsEndpoint: h }).problem, 'prismaAirsEndpoint', h);
    });
});

/* ---- input made to be slow to read ------------------------------------------------------------------------------------- */
// Runs fn and fails when it takes longer than limit milliseconds; the limits are far above what a linear reader needs.
function within(limit, what, fn) {
    const t0 = Date.now(); const r = fn(); const ms = Date.now() - t0;
    ok(ms < limit, what + ' took ' + ms + ' ms'); return r;
}
test('Padding characters in the middle of base64 don\'t slow a reader down: the time grows with the length, not with its square', function () {
    const pad = '='.repeat(300000) + 'A';
    within(1500, 'a data URI', function () { return run(L.chat([{ role: 'user', content: [{ type: 'text', text: 'hi' }, { type: 'file', file: { file_data: 'data:application/pdf;base64,' + pad } }] }])); });
    within(1500, 'an Anthropic source', function () { return run(L.anthropic([{ role: 'user', content: [{ type: 'image', source: { type: 'base64', media_type: 'image/png', data: pad } }] }])); });
    within(1500, 'a Converse document', function () { return run(L.converse([{ role: 'user', content: [{ text: 'hi' }, { document: { format: 'pdf', name: 'd', source: { bytes: pad } } }] }])); });
});
test('A path of many slashes doesn\'t either', function () {
    within(1500, 'a path', function () { return run(L.req('/v1' + '/'.repeat(200000) + 'x', { model: 'm' })); });
    within(1500, 'a path with no body', function () { return run(L.req('/v1' + '/'.repeat(200000) + 'x', '', {}, 'GET')); });
});
