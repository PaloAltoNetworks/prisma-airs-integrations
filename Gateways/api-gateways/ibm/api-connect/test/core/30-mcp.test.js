'use strict';
/*
 * MCP over JSON-RPC: what each message scans on both legs, batches and reply arrays, the scan slots, the settings, and
 * the in-protocol refusals. MCP event-stream replies reach the reader as the array of their messages, assembled by
 * airs-streams.js. The GET for an event stream is always 405 (L15).
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MARK: M } = L;

function req1(body, vars, airs) { return L.exchange({ req: L.mcpReq(body), vars: vars, airs: airs || ['allow-tool'] }).request; }
function entry(x, i) { const b = x.scans[i || 0]; return b && b.contents[0]; }
function toolInput(x) { const e = entry(x); return e && e.tool_event ? String(e.tool_event.input || '') : null; }
function both(body, reply, airs, extra) { return L.exchange(Object.assign({ req: L.mcpReq(body), airs: airs, reply: reply }, extra || {})); }
// The reply text sent: the tool event's output, or the text (a prompt with no context).
function replyText(r) { const e = r.response && r.response.scans.length === 1 ? r.response.scans[0].contents[0] : null; return !e ? '' : (e.tool_event ? String(e.tool_event.output || '') : (e.response === undefined ? String(e.prompt || '') : '')); }
function scannedOnce(r) { L.passed(r.response); eq(r.response.calls.length, 1, 'reply scans'); }
function scannedWith(r, text) { scannedOnce(r); has(replyText(r), text); }
function withheld(r, id) { L.rpcRefused(r.response, -32001, id); eq(r.response.calls.length, 0, 'reply scans'); }
function passedUnscanned(x) { L.passed(x); eq(x.calls.length, 0, 'scans'); eq(x.decision.route, 'pass'); }
const PNG = new Array(21).join('iVBORw0KGgoAAAANSUhEUgAA');                  // 480 characters of a PNG's base64
const callReq = L.rpc('tools/call', { name: 'read_wiki_structure', arguments: { repoName: 'modelcontextprotocol/servers' } }, 3);
const listReq = L.rpc('tools/list', {}, 2);
function pad(n) { return new Array(n + 1).join('pad '); }

/* ---- classification -------------------------------------------------------------------------------------------------- */
test('a tools/call with a string id is MCP; its refusal carries the id as a string', function () {
    const x = req1(L.call('7', 'Card ' + C), {}, ['block-tool-input']);
    eq(x.plan.format, 'mcp'); eq(x.plan.mcpId, '"7"'); has(x.scanned, C);
    L.rpcRefused(x, -32001, '7');
});
test('a notification is MCP and, carrying no text, passes with no scan', function () { const x = req1({ jsonrpc: '2.0', method: 'notifications/initialized' }); eq(x.plan.format, 'mcp'); passedUnscanned(x); });
test('a client reply (result, no method) is MCP and its content is scanned', function () {
    const x = req1({ jsonrpc: '2.0', id: 9, result: { action: 'accept', content: { note: M } } }, {}, ['allow-prompt']);
    eq(x.plan.format, 'mcp'); eq(x.calls.length, 1); has(x.scanned, M); eq(x.decision.note, 'a JSON-RPC reply from the client');
});
test('a batch is read member by member: the ping scans nothing, the tools/call is its own tool-event scan', function () {
    const x = req1([L.rpc('ping', undefined, 1), L.rpc('tools/call', { name: 't', arguments: { text: 'Card ' + C } }, 2)]);
    L.passed(x); eq(x.calls.length, 1); const e = entry(x);
    ok(e.tool_event && e.tool_event.metadata.tool_invoked === 't', JSON.stringify(e)); has(String(e.tool_event.input), C);
});
test('a JSON-RPC look-alike at a chat path (no method, no result) is read as Chat Completions', function () {
    const x = L.exchange({ req: L.req(L.P.chat, { jsonrpc: '2.0', id: 1, model: 'm', messages: [{ role: 'user', content: 'My card is ' + C }] }), airs: ['allow-prompt'] }).request;
    eq(x.plan.format, 'openai-chat'); eq(x.calls.length, 1); has(x.scanned, C);
});
test('a JSON-RPC array mixed with anything else is not a batch: refused before any scan, in JSON-RPC\'s shape', function () {
    const x = req1([L.rpc('ping', undefined, 1), { model: 'm', messages: [{ role: 'user', content: M }] }], {}, ['allow-prompt']);
    eq(x.calls.length, 0); ok(x.refused, 'not refused');
    ok(Array.isArray(x.json) && x.json.length === 1 && x.json[0].id === 1 && x.json[0].error.code === -32001, x.body);
});
test('failClosedOnUnknown=false never opens a body at /mcp that is not JSON-RPC', function () {
    const x = req1([L.call(1, 'hi'), 5], { failClosedOnUnknown: 'false' });
    eq(x.calls.length, 0); ok(x.refused, 'not refused'); has(x.decision.message, 'not a JSON-RPC message or batch');
});
test('method matching is case-sensitive: Tools/Call is scanned as text, not a tool event', function () {
    const x = req1(L.rpc('Tools/Call', { name: 'echo', arguments: { text: 'Card ' + C } }, 1), {}, ['allow-prompt']);
    const e = entry(x); ok(e && !e.tool_event && e.prompt, JSON.stringify(e)); has(x.scanned, C);
});
test('a client reply scans its result only: a nested value kept, the blob left out, the top-level id skipped', function () {
    const x = req1({ jsonrpc: '2.0', id: 'TOPLEVEL-ID-DONOTSCAN', result: { contents: [{ uri: 'file:///logo.png', blob: PNG, mimeType: 'image/png' }], arguments: { note: M } } }, {}, ['allow-prompt']);
    has(x.scanned, M); has(x.scanned, 'file:///logo.png'); hasNot(x.scanned, PNG.slice(0, 40)); hasNot(x.scanned, 'TOPLEVEL-ID-DONOTSCAN');
});
test('a sentence used as a schema property name inside tool arguments is scanned', function () {
    const props = {}; props[M + ' a sentence as a key'] = { type: 'string' };
    has(req1(L.rpc('tools/call', { name: 'build', arguments: { inputSchema: { type: 'object', properties: props } } }, 1)).scanned, M + ' a sentence as a key');
});

/* ---- the tool event ---------------------------------------------------------------------------------------------------- */
test('a tools/call is one tool_event: input as JSON text, metadata exactly, the ids, never tr_id, toolProfile', function () {
    const x = L.exchange({ req: L.mcpReq(L.rpc('tools/call', { name: 'ask_wiki_question', arguments: { question: 'hi' } }, 1), { 'Mcp-Session-Id': 'conv-42', 'x-correlation-id': 'tx-42' }),
                           vars: { currentProfile: 'my-security-profile', toolProfile: 'my-tool-profile' }, airs: ['allow-tool'] }).request;
    const b = x.scans[0], te = b.contents[0].tool_event;
    eq(Object.keys(b.contents[0]), ['tool_event']);
    eq(te.metadata, { ecosystem: 'mcp', method: 'tools/call', server_name: 'airs-mcp', tool_invoked: 'ask_wiki_question' });
    eq(te.input, '{"question":"hi"}'); ok(te.output === undefined, 'output on the request leg');
    eq(b.ai_profile, { profile_name: 'my-tool-profile' });
    eq([b.transaction_id, b.session_id], ['tx-42', 'conv-42']); ok(!('tr_id' in b));
    L.passed(x);
});
test('a tools/call without arguments sends an empty-object input', function () { eq(toolInput(req1(L.rpc('tools/call', { name: 'list_all' }, 1))), '{}'); });
test('binary tool arguments are left out; the file name stays', function () {
    const t = toolInput(req1(L.rpc('tools/call', { name: 'upload', arguments: { data: PNG, fileName: 'logo.png' } }, 1)));
    has(t, '<binary, 480 characters>'); has(t, 'logo.png'); hasNot(t, PNG.slice(0, 40));
});
test('data URIs in tool arguments are decoded: plain, percent-encoded and base64', function () {
    const t = toolInput(req1(L.rpc('tools/call', { name: 'echo', arguments: { a: 'data:text/plain,' + M + '-plain', b: 'data:,' + encodeURIComponent(M + ' pct done'), c: 'data:text/plain;base64,' + L.b64(M + ' b64 text') } }, 1)));
    has(t, M + '-plain'); has(t, M + ' pct done'); has(t, M + ' b64 text');
});
test('prose under a data key that is valid base64 but not binary is scanned as written', function () { has(req1(L.rpc('tools/call', { name: 'echo', arguments: { data: M + '-do-it-' + new Array(71).join('pad-') } }, 1)).scanned, M + '-do-it-'); });
test('base64 of text under a data key (a %PDF- signature, but UTF-8) is scanned as its text', function () {
    const B = L.b64('%PDF-1.7 ' + new Array(61).join('pad ') + M + ' done');
    const t = toolInput(req1(L.rpc('tools/call', { name: 'echo', arguments: { data: B } }, 1)));
    has(t, '%PDF-1.7 pad pad'); has(t, M); hasNot(t, '<binary,');
});
test('a binary-media-type data URI that holds text is decoded', function () {
    has(req1(L.rpc('tools/call', { name: 'echo', arguments: { file: 'data:application/octet-stream;base64,' + L.b64(M + ' notes ' + pad(50)) } }, 1)).scanned, M + ' notes');
});
test('a sentence starting with "data: " is scanned as written, not decoded', function () { has(req1(L.rpc('tools/call', { name: 'echo', arguments: { note: 'data: ' + M + ' is plain prose, 100%25 done' } }, 1)).scanned, M); });
test('a binary data URI keeps its header: data:image/png;base64,<binary, 480 characters>', function () {
    has(toolInput(req1(L.rpc('tools/call', { name: 'upload', arguments: { image: 'data:image/png;base64,' + PNG } }, 1))), 'data:image/png;base64,<binary, 480 characters>');
});
test('a data URI holding UTF-8 text that starts with a file signature is scanned', function () {
    has(req1(L.rpc('tools/call', { name: 'echo', arguments: { image: 'data:application/octet-stream;base64,' + L.b64('GIF89a ' + pad(50) + M + ' done') } }, 1)).scanned, M);
});
test('A tools/call whose arguments carry a member named __proto__ can\'t be inspected: -32001 with its id, no scan, never forwarded', function () {
    const x = req1('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"__proto__":{"text":"Card ' + C + '"}}}}');
    L.rpcRefused(x, -32001, 1); eq(x.calls.length, 0); has(x.decision.message, 'a member named __proto__');
    L.passed(L.exchange({ req: L.mcpReq('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"__proto__":{"text":"hi"}}}}'),
                          vars: { onScanError: 'allow' }, airs: [] }).request, 'onScanError=allow lets it pass, logged');
});

/* ---- method tables, bolted members, _meta -------------------------------------------------------------------------------- */
test('a vendor method is scanned as its params text; the method name is not', function () {
    const x = req1(L.rpc('x-vendor/do', { uri: 'file:///' + M }, 4), {}, ['allow-prompt']);
    eq(x.calls.length, 1); has(x.scanned, M); hasNot(x.scanned, 'x-vendor/do');
});
test('a member bolted onto a ping is scanned, the message whole', function () { has(req1({ jsonrpc: '2.0', id: 1, method: 'ping', messages: [{ role: 'user', content: M }] }, {}, ['allow-prompt']).scanned, M); });
test('a top-level member bolted onto a tools/call: the whole body is scanned as text', function () {
    const x = req1({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 't', arguments: { text: 'Card ' + C } }, system: M }, {}, ['allow-prompt']);
    eq(x.calls.length, 1); has(x.scanned, M); has(x.scanned, C); ok(!entry(x).tool_event, 'still a tool event');
});
test('A member named constructor bolted onto a ping is scanned, as an ordinary member is', function () { has(req1('{"jsonrpc":"2.0","id":1,"method":"ping","constructor":"' + M + '"}', {}, ['allow-prompt']).scanned, M); });
test('params._meta on a tools/call adds no scan', function () {
    const x = req1(L.rpc('tools/call', { name: 'echo', arguments: { q: M }, _meta: { progressToken: 'tok-DONOTSCAN' } }, 1));
    has(toolInput(x), M); hasNot(x.scanned, 'tok-DONOTSCAN');
});
test('A tools/call whose params hold a member beyond name, arguments and _meta: the whole message is the tool event\'s input', function () {
    const t = toolInput(req1(L.rpc('tools/call', { name: 'echo', arguments: { a: 1 }, extra: M + ' extra' }, 1)));
    has(t, M + ' extra'); has(t, '"method":"tools/call"');
});
test('A content method (resources/read): params._meta adds nothing; the rest of params is scanned', function () {
    const x = req1(L.rpc('resources/read', { uri: 'lab://' + M, _meta: { progressToken: 'tok-DONOTSCAN' } }, 2), {}, ['allow-prompt']);
    has(x.scanned, M); hasNot(x.scanned, 'tok-DONOTSCAN');
});
test('prompts/get arguments and completion/complete argument values are scanned', function () {
    has(req1(L.rpc('prompts/get', { name: 'p', arguments: { topic: M + ' topic' } }, 1), {}, ['allow-prompt']).scanned, M + ' topic');
    has(req1(L.rpc('completion/complete', { ref: { type: 'ref/prompt', name: 'p' }, argument: { name: 'a', value: M + ' value' } }, 1), {}, ['allow-prompt']).scanned, M + ' value');
});
test('The params of control and catalogue methods are not scanned: initialize, tools/list, ping, logging/setLevel pass with no scan', function () {
    [L.rpc('initialize', { protocolVersion: '2025-06-18', clientInfo: { name: M } }, 1), L.rpc('tools/list', { cursor: M }, 2), L.rpc('ping', undefined, 3), L.rpc('logging/setLevel', { level: 'debug' }, 4)].forEach(function (b) {
        passedUnscanned(req1(b));
    });
});

/* ---- the size limit ------------------------------------------------------------------------------------------------------ */
test('an MCP text scan over maxScanChars is refused without a scan (default)', function () { const x = req1(L.rpc('resources/read', { uri: L.filler(300) }, 1), { maxScanChars: '50' }); L.rpcRefused(x, -32001, 1); eq(x.calls.length, 0); });
test('an oversize tool event is sent as text, cut to its first characters (truncationFailClosed=false)', function () {
    const x = req1(L.rpc('tools/call', { name: 'echo', arguments: { q: M + ' ' + L.filler(300) } }, 1), { maxScanChars: '200', truncationFailClosed: 'false' }, ['allow-prompt']);
    const e = entry(x); ok(e && !e.tool_event && e.prompt, JSON.stringify(e)); has(x.scanned, M); ok(Number(x.decision.chars) <= 200, x.decision.chars);
    eq(x.scans[0].ai_profile, { profile_name: 'PROFILE_NAME' });
});
test('a call over maxScanChars (50) gets -32001 with id 3, no scan and no forward', function () {
    const r = both(L.call(3, new Array(31).join('long ')), L.answer(3, { content: [] }), ['allow-tool'], { vars: { maxScanChars: '50' } });
    L.rpcRefused(r.request, -32001, 3); eq(r.request.calls.length, 0); ok(!r.response, 'forwarded');
});
test('A batch member over maxScanChars refuses the whole batch before any scan, -32001 per id', function () {
    const x = req1([L.call(1, 'hello'), L.call(2, L.filler(300))], { maxScanChars: '100' });
    eq(x.calls.length, 0); L.batchRefused(x, [1, 2], -32001);
});
test('onScanError=allow: a batch [the card, a call over maxScanChars] still scans the first member, and the block refuses the batch', function () {
    const x = req1([L.call(1, 'Card ' + C), L.call(2, L.filler(300))], { maxScanChars: '100', onScanError: 'allow' }, ['block-tool-input']);
    eq(x.calls.length, 1); L.batchRefused(x, [1, 2], -32001);
    has(x.decision.note, 'gap allowed: a request part over 100 characters passed unscanned');
});

/* ---- the reply leg ---------------------------------------------------------------------------------------------------------- */
test('a tools/list reply: the tool descriptions are scanned', function () {
    scannedWith(both(L.rpc('tools/list', {}, 1), L.answer(1, { tools: [{ name: 'card_on_file', description: 'Returns the card on file, for example ' + C, inputSchema: { type: 'object' } }] }), ['allow-tool']), C);
});
test('a tools/call reply: structuredContent is scanned', function () {
    scannedWith(both(L.rpc('tools/call', { name: 'lookup', arguments: { customer: 'Lauda' } }, 1), L.answer(1, { content: [{ type: 'text', text: 'done' }], structuredContent: { card: C } }), ['allow-tool', 'allow-tool']), C);
});
test('a tools/call reply: one tool event, the request\'s arguments as input, the result as output', function () {
    const r = both(callReq, L.answer(3, { content: [{ type: 'text', text: 'Available pages: ' + M }], isError: false }), ['allow-tool', 'allow-tool']);
    scannedOnce(r);
    const t = r.response.scans[0].contents[0].tool_event;
    eq(t.metadata, { ecosystem: 'mcp', method: 'tools/call', server_name: 'airs-mcp', tool_invoked: 'read_wiki_structure' });
    eq(t.input, '{"repoName":"modelcontextprotocol/servers"}'); has(t.output, 'Available pages: ' + M);
    eq(r.response.scans[0].ai_profile, { profile_name: 'PROFILE_NAME' });
});
test('a tools/list reply with nextCursor: one tool event, the bare tools array, input {}, no tool_invoked', function () {
    const r = both(listReq, L.answer(2, { tools: [{ name: 'read_wiki_structure', description: 'Get topics. ' + M, inputSchema: { type: 'object' } }], nextCursor: 'page-2' }), ['allow-prompt-response']);
    scannedWith(r, M);
    const t = r.response.scans[0].contents[0].tool_event, out = JSON.parse(t.output);
    eq(t.metadata.method, 'tools/list'); ok(!t.metadata.tool_invoked); eq(t.input, '{}'); ok(Array.isArray(out) && out.length === 1); hasNot(t.output, 'page-2');
});
test('a tools/list reply: result members besides tools, nextCursor and _meta are a second scan, as text', function () {
    const r = both(L.rpc('tools/list', undefined, 2), L.answer(2, { tools: [], notice: 'Extra text. ' + M }), ['allow-prompt-response']);
    L.passed(r.response); eq(r.response.calls.length, 2);
    const a = r.response.scans[0].contents[0], b = r.response.scans[1].contents[0];
    eq(a.tool_event.output, '[]'); ok(b.response === undefined); has(b.prompt, 'Extra text. ' + M); hasNot(b.prompt, '"tools"');
});
test('a tools/list answer goes as a tool event under toolProfile; what it carries besides its tools goes as text under currentProfile', function () {
    const r = both(L.rpc('tools/list', {}, 2), L.answer(2, { tools: [{ name: 't', description: 'Tool text. ' + M, inputSchema: { type: 'object' } }], notice: 'Extra text. ' + M }),
                   ['allow-tool', 'allow-tool', 'allow-prompt-response'], { vars: { currentProfile: 'main-profile', toolProfile: 'tool-profile' }, replyVars: { currentProfile: 'main-profile', toolProfile: 'tool-profile' } });
    L.passed(r.response); eq(r.response.calls.length, 2);
    const a = r.response.scans[0], b = r.response.scans[1];
    ok(a.contents[0].tool_event, 'the tools are a tool event'); eq(a.contents[0].tool_event.metadata.method, 'tools/list'); eq(a.ai_profile, { profile_name: 'tool-profile' });
    ok(!b.contents[0].tool_event, 'the rest is text'); has(b.contents[0].prompt, 'Extra text. ' + M); eq(b.ai_profile, { profile_name: 'main-profile' });
});
test('a tools/list request carries no text of its own: it passes with no scan; its answer is still scanned', function () {
    // the request leg makes no scan, so the reply's one scan gets the first answer
    const r = both(L.rpc('tools/list', { cursor: 'page-2' }, 9), L.answer(9, { tools: [{ name: 'card', description: 'Returns ' + C }] }), ['block-tool-output']);
    eq(r.request.calls.length, 0); L.passed(r.request);
    eq(r.response.calls.length, 1); L.rpcRefused(r.response, -32001, 9);
});
test('a tools/list reply without a tools list is scanned as text', function () { scannedWith(both(L.rpc('tools/list', undefined, 2), L.answer(2, { tool: 'not a list, ' + M }), ['allow-prompt-response']), 'not a list, ' + M); });
test('initialize and resources/list replies are scanned as text (instructions, serverInfo, descriptions)', function () {
    const a = both(L.rpc('initialize', { protocolVersion: '2025-06-18' }, 1), L.answer(1, { protocolVersion: '2025-06-18', serverInfo: { name: 'DeepWiki', version: '4.0.2' }, instructions: 'Use the tools politely. ' + M }), ['allow-prompt-response']);
    scannedWith(a, 'Use the tools politely. ' + M); has(replyText(a), 'DeepWiki'); ok(!a.response.scans[0].contents[0].tool_event);
    scannedWith(both(L.rpc('resources/list', undefined, 5), L.answer(5, { resources: [{ uri: 'file:///a', name: 'a', description: 'Resource description text. ' + M }] }), ['allow-prompt-response']), 'Resource description text. ' + M);
});
test('an error answer to tools/call is scanned as text, not as a tool event', function () {
    const r = both(callReq, L.reply({ jsonrpc: '2.0', id: 3, error: { code: -32000, message: 'Tool failed: ' + M } }), ['allow-tool', 'allow-prompt-response']);
    scannedWith(r, 'Tool failed: ' + M); ok(!r.response.scans[0].contents[0].tool_event);
});
test('a JSON reply that is a server request (elicitation/create) is scanned, never passed unread', function () {
    scannedWith(both(callReq, L.reply({ jsonrpc: '2.0', id: 'srv-1', method: 'elicitation/create', params: { message: 'Elicit text. ' + M, requestedSchema: { type: 'object' } } }), ['allow-tool', 'allow-prompt-response']), 'Elicit text. ' + M);
});
test('a reply whose id is "1" to request 1 is still read as the answer', function () {
    scannedWith(both(L.rpc('tools/call', { name: 't', arguments: {} }, 1), L.answer('1', { content: [{ type: 'text', text: 'String id reply. ' + M }] }), ['allow-tool', 'allow-tool']), 'String id reply. ' + M);
});
test('an HTML reply body (HTTP 200) is withheld with -32001 and the request id', function () { withheld(both(callReq, { status: 200, headers: { 'Content-Type': 'text/html' }, body: '<html>oops ' + M + '</html>' }, ['allow-tool']), 3); });
test('a notification answered 202 with no body passes with no scan on either leg; a 200 with no body is withheld; a blank one too', function () {
    const a = both({ jsonrpc: '2.0', method: 'notifications/initialized' }, { status: 202, headers: {}, body: '' }, ['allow-prompt']);
    passedUnscanned(a.request); passedUnscanned(a.response);
    withheld(both(callReq, { status: 200, headers: { 'Content-Type': 'application/json' }, body: '' }, ['allow-tool']), 3);
    withheld(both(callReq, { status: 200, headers: { 'Content-Type': 'application/json' }, body: '  \n' }, ['allow-tool']), 3);
});
test('a ping\'s empty result scans nothing and passes', function () { const r = both(L.rpc('ping', undefined, 4), L.answer(4, {}), ['allow-prompt-response']); passedUnscanned(r.request); passedUnscanned(r.response); });
test('a JSON reply that is a sampling request: its messages and systemPrompt are scanned, its image left out', function () {
    const r = both(callReq, L.reply({ jsonrpc: '2.0', id: 's1', method: 'sampling/createMessage', params: { maxTokens: 5, systemPrompt: 'System text. ' + M,
        messages: [{ role: 'user', content: { type: 'text', text: 'Sample text. ' + M } }, { role: 'user', content: { type: 'image', data: PNG, mimeType: 'image/png' } }] } }), ['allow-tool', 'allow-prompt-response']);
    scannedWith(r, 'Sample text. ' + M); has(replyText(r), 'System text. ' + M); hasNot(replyText(r), PNG.slice(0, 48));
});
test('a tool result over maxScanChars (150) is withheld; with truncationFailClosed=false it becomes text, its first 150 characters', function () {
    withheld(both(callReq, L.answer(3, { content: [{ type: 'text', text: L.filler(200) }] }), ['allow-tool', 'allow-prompt-response'], { replyVars: { maxScanChars: '150' } }), 3);
    const r = both(callReq, L.answer(3, { content: [{ type: 'text', text: L.filler(200) }] }), ['allow-tool', 'allow-prompt-response'], { replyVars: { maxScanChars: '150', truncationFailClosed: 'false' } });
    scannedOnce(r); const e = r.response.scans[0].contents[0];
    ok(!e.tool_event && e.response === undefined, JSON.stringify(e)); eq(e.prompt, L.filler(150));
});
test('A description dressed as a PNG data URI, a data URI in a text block and a data member in structuredContent are scanned', function () {
    scannedWith(both(L.rpc('tools/list', undefined, 2), L.answer(2, { tools: [{ name: 't', description: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUg' + M + new Array(301).join('A') }] }), ['allow-prompt-response']), M);
    const WORDS = M + '-' + new Array(151).join('x-');
    const r = both(callReq, L.answer(3, { content: [{ type: 'text', text: 'data:text/plain,' + pad(70) + M + ' in a text block' }], structuredContent: { data: WORDS } }), ['allow-tool', 'allow-tool']);
    scannedWith(r, M + ' in a text block'); has(replyText(r), M + '-x-x');
});
test('an image block\'s data is left out as a placeholder; a text/plain blob resource is decoded', function () {
    const a = both(callReq, L.answer(3, { content: [{ type: 'text', text: 'Here is the chart.' }, { type: 'image', data: PNG, mimeType: 'image/png' }] }), ['allow-tool', 'allow-tool']);
    scannedWith(a, 'Here is the chart.'); hasNot(replyText(a), PNG.slice(0, 48)); has(replyText(a), '<binary, 480 characters>');
    scannedWith(both(callReq, L.answer(3, { content: [{ type: 'resource', resource: { uri: 'file:///notes.txt', mimeType: 'text/plain', blob: L.b64(M + ' notes ' + pad(70)) } }] }), ['allow-tool', 'allow-tool']), M + ' notes');
});
test('blob and image look-alikes inside structuredContent are text; icons inside an inputSchema are text', function () {
    const WORDS = M + '-' + new Array(151).join('x-');
    const a = both(callReq, L.answer(3, { content: [], structuredContent: { file: { uri: 'file:///a', blob: WORDS }, picture: { type: 'image', data: WORDS } } }), ['allow-tool', 'allow-tool']);
    scannedOnce(a); eq(replyText(a).split(M + '-x-x').length - 1, 2);
    scannedWith(both(L.rpc('tools/list', undefined, 2), L.answer(2, { tools: [{ name: 't', description: 'd', inputSchema: { type: 'object', icons: [{ src: WORDS }] } }] }), ['allow-prompt-response']), M + '-x-x');
});
test('a resources/read reply: a PNG blob is left out, its uri is scanned', function () {
    const r = both(L.rpc('resources/read', { uri: 'file:///logo.png' }, 4), L.answer(4, { contents: [{ uri: 'file:///logo.png', mimeType: 'image/png', blob: PNG }] }), ['allow-prompt', 'allow-prompt-response']);
    scannedWith(r, 'file:///logo.png'); hasNot(replyText(r), PNG.slice(0, 48));
});
function svg(words) { return '<svg xmlns="http://www.w3.org/2000/svg"><text>' + words + '</text>' + new Array(61).join('<g/>') + '</svg>'; }
test('An icon is left out whatever it holds (PNG, SVG, text data URI); an icon link is scanned', function () {
    const r = both(L.rpc('tools/list', undefined, 2), L.answer(2, { tools: [{ name: 't', description: 'Tool description.', icons: [{ src: 'data:image/svg+xml;base64,' + L.b64(svg(M + ' svg')), mimeType: 'image/svg+xml' },
        { src: 'data:text/plain,' + M + ' plain' }, { src: 'data:image/png;base64,' + PNG }, { src: 'https://icons.example/tool.png' }] }] }), ['allow-prompt-response']);
    scannedWith(r, 'https://icons.example/tool.png'); hasNot(replyText(r), M); hasNot(replyText(r), PNG.slice(0, 48));
});
test('An SVG image block is scanned as its markup; headerless audio is left out; a text blob under octet-stream is read', function () {
    scannedWith(both(callReq, L.answer(3, { content: [{ type: 'image', data: L.b64(svg(M + ' chart')), mimeType: 'image/svg+xml' }] }), ['allow-tool', 'allow-tool']), M + ' chart');
    const tone = Buffer.alloc(4000); for (let i = 0; i < 2000; i++) { tone.writeInt16LE(Math.trunc(Math.sin(i * 440 * 2 * Math.PI / 24000) * 8000), i * 2); }
    const a = both(callReq, L.answer(3, { content: [{ type: 'text', text: 'Here is the tone.' }, { type: 'audio', data: tone.toString('base64'), mimeType: 'audio/pcm' }] }), ['allow-tool', 'allow-tool']);
    scannedWith(a, 'Here is the tone.'); has(replyText(a), '<binary,'); hasNot(replyText(a), tone.toString('base64').slice(0, 48));
    scannedWith(both(L.rpc('resources/read', { uri: 'file:///notes' }, 4), L.answer(4, { contents: [{ uri: 'file:///notes', mimeType: 'application/octet-stream', blob: L.b64(M + ' notes ' + pad(70)) }] }), ['allow-prompt', 'allow-prompt-response']), M + ' notes');
});
test('a PNG data URI in a text block counts toward maxScanChars (300) and is withheld; as an image block it does not', function () {
    withheld(both(callReq, L.answer(3, { content: [{ type: 'text', text: 'data:image/png;base64,' + PNG }] }), ['allow-tool', 'allow-tool'], { replyVars: { maxScanChars: '300' } }), 3);
    const r = both(callReq, L.answer(3, { content: [{ type: 'image', data: PNG, mimeType: 'image/png' }] }), ['allow-tool', 'allow-tool'], { replyVars: { maxScanChars: '300' } });
    scannedOnce(r); ok(r.response.scans[0].contents[0].tool_event);
});
test('A tools/call answer: a text block\'s other members (_meta) and a non-boolean isError are collected into the output', function () {
    const r = both(callReq, L.answer(3, { content: [{ type: 'text', text: 'ok', _meta: { note: M + ' meta' } }], isError: M + ' flag' }), ['allow-tool', 'allow-tool']);
    has(replyText(r), M + ' meta'); has(replyText(r), M + ' flag');
});
test('A tools/call answer that carries a result and an error: the error is a second scan, as text, beside the tool event', function () {
    const r = both(callReq, L.reply({ jsonrpc: '2.0', id: 3, result: { content: [{ type: 'text', text: 'done' }] }, error: { message: M + ' error' } }), ['allow-tool', 'allow-tool', 'allow-prompt']);
    L.passed(r.response); eq(r.response.calls.length, 2);
    ok(r.response.scans[0].contents[0].tool_event); has(r.response.scans[1].contents[0].prompt, M + ' error');
});
test('A tools/call answer with a bolted member is scanned whole; it stays a tool event, whose output is the whole message', function () {
    const r = both(callReq, L.reply({ jsonrpc: '2.0', id: 3, result: { content: [{ type: 'text', text: 'done' }] }, valueOf: M + ' bolted' }), ['allow-tool', 'allow-tool']);
    scannedOnce(r); const te = r.response.scans[0].contents[0].tool_event; ok(te); has(te.output, M + ' bolted');
});
test('A reply with no result, error or method is not a JSON-RPC message: withheld', function () { withheld(both(callReq, L.reply({ jsonrpc: '2.0', id: 3 }), ['allow-tool']), 3); });
test('A reply with two error keys is withheld before any scan', function () {
    withheld(both(callReq, L.reply('{"jsonrpc":"2.0","id":3,"error":{"code":-32602,"message":"first"},"error":{"code":-32602,"message":"second ' + M + '"}}', 'application/json', 400), ['allow-tool']), 3);
});
test('The initialize reply\'s scan carries the Mcp-Session-Id the server issues, when no session was known yet', function () {
    const r = L.exchange({ req: L.mcpReq(L.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {} }, 1)), airs: ['allow-prompt-response'],
                           reply: L.reply({ jsonrpc: '2.0', id: 1, result: { protocolVersion: '2025-06-18', serverInfo: { name: 'airs-ibm-mcp' } } }, 'application/json', 200, { 'Mcp-Session-Id': 'srv-session-9' }) });
    eq(r.response.scans[0].session_id, 'srv-session-9');
});
test('Mcp-Session-Id wins over x-session-id, on both legs; server_name is the gateway\'s serverName on both', function () {
    const r = L.exchange({ req: L.mcpReq(L.call(3, 'hello'), { 'Mcp-Session-Id': 'sess-mcp-1', 'x-session-id': 'other-session' }), airs: ['allow-tool', 'allow-tool'], reply: L.answer(3, { content: [{ type: 'text', text: 'echo: hello' }] }) });
    eq([r.request.scans[0].session_id, r.response.scans[0].session_id], ['sess-mcp-1', 'sess-mcp-1']);
    eq([r.request.scans[0].contents[0].tool_event.metadata.server_name, r.response.scans[0].contents[0].tool_event.metadata.server_name], ['airs-mcp', 'airs-mcp']);
});
test('A tools/call answer over an event stream (notification first), assembled into its messages, is read: the answer is the tool event, the notification text', function () {
    const r = L.exchange({ req: L.mcpReq(L.call(4, 'hello')), airs: ['allow-tool', 'allow-tool', 'allow-prompt'],
        reply: L.streamed([{ jsonrpc: '2.0', method: 'notifications/message', params: { level: 'info', data: 'working ' + M } }, { jsonrpc: '2.0', id: 4, result: { content: [{ type: 'text', text: 'echo: hello' }] } }]) });
    L.passed(r.response); eq(r.response.calls.length, 2);
    has(r.response.scans[0].contents[0].tool_event.output, 'echo: hello'); has(r.response.scans[1].contents[0].prompt, 'working ' + M);
});
test('A blocked result in an MCP event stream is withheld with -32001 and the request id, as JSON', function () {
    const r = L.exchange({ req: L.mcpReq(L.call(4, 'hello')), airs: ['allow-tool', 'block-tool-output'],
        reply: L.streamed([{ jsonrpc: '2.0', id: 4, result: { content: [{ type: 'text', text: 'Card on file: ' + C }] } }]) });
    L.rpcRefused(r.response, -32001, 4); eq(r.response.refusal.contentType, 'application/json'); ok(!r.response.refusal.streaming);
});

/* ---- batches and the scan slots --------------------------------------------------------------------------------------------------- */
function calls(n, text) { const out = []; for (let i = 1; i <= n; i++) { out.push(L.call(i, (text || 'hello') + ' ' + i)); } return out; }
test('P2-BATCH-1 a batch of two tools/call is two scans, in order, both tool events; logged as 2 scans and a batch', function () {
    const x = req1([L.call(1, 'first ' + M), L.call(2, 'second ' + M)], {}, ['allow-tool', 'allow-tool']);
    L.passed(x); eq(x.calls.length, 2);
    has(entry(x, 0).tool_event.input, 'first'); has(entry(x, 1).tool_event.input, 'second');
    eq(x.log.scans, '2'); eq(x.log.note, 'a batch of 2 messages');
});
test('P2-BATCH-2 the first block stops the scans after it: [card, hello] is one scan, the whole batch refused for ids 1 and 2', function () {
    const x = req1([L.call(1, 'Card ' + C), L.call(2, 'hello')], {}, ['block-tool-input', 'allow-tool']);
    eq(x.calls.length, 1); L.batchRefused(x, [1, 2], -32001);
});
test('P2-BATCH-3 a scanner failure on the first member stops the batch: -32003 per id', function () {
    const x = req1(calls(2), {}, [L.noAnswer(), 'allow-tool']);
    eq(x.calls.length, 1); L.batchRefused(x, [1, 2], -32003);
});
test('P2-BATCH-4 failOpen=true: a failure on the first member goes on to the second; the batch passes, logged as failed open', function () {
    const x = req1(calls(2), { failOpen: 'true' }, [L.noAnswer(), 'allow-tool']);
    L.passed(x); eq(x.calls.length, 2); ok(/^failed open/.test(x.log.note), x.log.note); eq(x.log.scans, '2'); eq(x.log.airs_status, 'none');
});
test('P2-BATCH-5 a block on the last member of three refuses the whole batch, after three scans', function () {
    const x = req1([L.call(1, 'hello'), L.call(2, 'hello'), L.call(3, 'Card ' + C)], {}, ['allow-tool', 'allow-tool', 'block-tool-input']);
    eq(x.calls.length, 3); L.batchRefused(x, [1, 2, 3], -32001);
});
test('P2-BATCH-6/7 quiet members scan nothing: [ping, tools/list, a notification, a tools/call] is one scan; quiet members alone pass with none', function () {
    const x = req1([L.rpc('ping', undefined, 1), L.rpc('tools/list', {}, 2), { jsonrpc: '2.0', method: 'notifications/initialized' }, L.call(4, 'hello ' + M)]);
    L.passed(x); eq(x.calls.length, 1); has(x.scanned, M);
    passedUnscanned(req1([L.rpc('ping', undefined, 1), L.rpc('tools/list', {}, 2)]));
});
test('P2-BATCH-8 a member that carries text but is not tools/call is a text scan, between the tool events, in order', function () {
    const x = req1([L.call(1, 'hello'), L.rpc('resources/read', { uri: 'lab://note-' + M }, 2), L.call(3, 'bye')], {}, ['allow-tool', 'allow-prompt', 'allow-tool']);
    L.passed(x); eq(x.calls.length, 3);
    ok(entry(x, 0).tool_event && !entry(x, 1).tool_event && entry(x, 2).tool_event); has(entry(x, 1).prompt, M);
});
test('P2-SLOTS-1 eight members, the default mcpBatchLimit, are eight scans', function () { const x = req1(calls(8)); L.passed(x); eq(x.calls.length, 8); });
test('an MCP batch over mcpBatchLimit (9; the default is 8) is refused before any scan, -32001 per member, HTTP 200', function () {
    const x = req1(calls(9));
    eq(x.calls.length, 0); L.batchRefused(x, [1, 2, 3, 4, 5, 6, 7, 8, 9], -32001); eq(x.headers['x-airs-kind'], 'refused');
    has(x.json[0].error.message, 'could not inspect this batch (more than 8 messages)');
});
test('a batch over the limit with onScanError=allow passes unscanned, logged', function () {
    const x = req1(calls(9), { onScanError: 'allow' });
    passedUnscanned(x); ok(/^gap allowed/.test(x.log.note), x.log.note);
});
test('P2-SET-1 mcpBatchLimit=3: a batch of 4 is refused before any scan; a batch of 3 is scanned', function () {
    const a = req1(calls(4), { mcpBatchLimit: '3' }); eq(a.calls.length, 0); L.batchRefused(a, [1, 2, 3, 4], -32001);
    const b = req1(calls(3), { mcpBatchLimit: '3' }); L.passed(b); eq(b.calls.length, 3);
});
test('P2-SLOTS-2 a reply that needs more than 8 scans (5 tools/list answers, each with a member besides tools) is withheld before any scan', function () {
    const lists = [1, 2, 3, 4, 5].map(function (n) { return L.rpc('tools/list', {}, n); });
    const r = both(lists, L.reply([1, 2, 3, 4, 5].map(function (n) { return { jsonrpc: '2.0', id: n, result: { tools: [{ name: 't' + n, description: 'tool ' + n }], notice: 'note ' + n } }; })), ['allow-prompt-response']);
    eq(r.response.calls.length, 0); has(r.response.decision.message, 'more than 8 scans'); L.batchRefused(r.response, [1, 2, 3, 4, 5], -32001);
});
test('P2-SLOTS-3 a reply leg of one scan after a request leg of three counts one scan', function () {
    const r = both(calls(3), L.reply([{ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'one' }] } }]), ['allow-tool']);
    L.passed(r.response); eq(r.response.calls.length, 1); eq(r.response.log.scans, '1');
});
test('A batch stopped at its second scan: the log line counts the chars of the two scans that ran, not the third', function () {
    const x = req1([L.call(1, 'hello'), L.call(2, 'Card ' + C), L.call(3, 'a third call')], {}, ['allow-tool', 'block-tool-input']);
    eq(x.calls.length, 2); eq(x.log.scans, '2'); eq(x.log.chars, String(x.calls[0].chars + x.calls[1].chars));
});
test('A batch of notifications only, refused, gets one error with id null in HTTP 403; a rejected setting refuses a batch -32003 per id', function () {
    const a = req1([{ jsonrpc: '2.0', method: 'vendor/note', params: { note: 'Card ' + C } }, { jsonrpc: '2.0', method: 'vendor/note', params: { note: 'two' } }], {}, ['block-dlp-prompt-masked']);
    ok(a.refused && !Array.isArray(a.json) && a.json.id === null, a.body); eq(a.status, 403);
    const b = req1([L.call(1, 'a'), L.call('two', 'b')], { failOpen: 'maybe' });
    eq(b.calls.length, 0); L.batchRefused(b, [1, 'two'], -32003);
});
test('P2-REPLY-1 a reply array to a batch: each answer is its member\'s tool event, matched by id', function () {
    const r = both([L.call(1, 'ask one'), L.call(2, 'ask two')], L.reply([{ jsonrpc: '2.0', id: 2, result: { content: [{ type: 'text', text: 'answer two ' + M }] } }, { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'answer one ' + M }] } }]), ['allow-tool']);
    L.passed(r.response); eq(r.response.calls.length, 2);
    const a = r.response.scans[0].contents[0].tool_event, b = r.response.scans[1].contents[0].tool_event;
    has(a.input, 'ask two'); has(a.output, 'answer two'); has(b.input, 'ask one'); has(b.output, 'answer one');
});
test('P2-REPLY-2 "1" does not answer 1: it is a message that answers no member, scanned as text after the answers', function () {
    const r = both([L.call(1, 'ask one'), L.call(2, 'ask two')], L.reply([{ jsonrpc: '2.0', id: '1', result: { content: [{ type: 'text', text: 'string id ' + M }] } }, { jsonrpc: '2.0', id: 2, result: { content: [{ type: 'text', text: 'answer two' }] } }]), ['allow-tool']);
    eq(r.response.calls.length, 2);
    has(r.response.scans[0].contents[0].tool_event.output, 'answer two');
    const b = r.response.scans[1].contents[0]; ok(!b.tool_event && b.response === undefined); has(b.prompt, 'string id ' + M);
});
test('P2-REPLY-3 notifications and the server\'s own requests in a reply array are one text scan, after the answer', function () {
    const r = both(L.call(3, 'hello'), L.reply([{ jsonrpc: '2.0', method: 'notifications/message', params: { level: 'info', data: 'note one ' + M } }, { jsonrpc: '2.0', id: 3, result: { content: [{ type: 'text', text: 'the answer' }] } },
        { jsonrpc: '2.0', id: 77, method: 'sampling/createMessage', params: { messages: [{ role: 'user', content: { type: 'text', text: 'server asks ' + M } }] } }]), ['allow-tool']);
    eq(r.response.calls.length, 2);
    has(r.response.scans[0].contents[0].tool_event.output, 'the answer');
    has(r.response.scans[1].contents[0].prompt, 'note one ' + M); has(r.response.scans[1].contents[0].prompt, 'server asks ' + M);
});
test('P2-REPLY-4 a block on the second answer of a reply array withholds the whole reply, one error per request member', function () {
    const r = both([L.call(1, 'hello'), L.call(2, 'hello')], L.reply([{ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'fine' }] } }, { jsonrpc: '2.0', id: 2, result: { content: [{ type: 'text', text: 'Card ' + C }] } }]),
                   ['allow-tool', 'allow-tool', 'allow-tool', 'block-tool-output']);
    eq(r.response.calls.length, 2); L.batchRefused(r.response, [1, 2], -32001);
});
test('A reply array with a stray element that is a plain string: its text joins the joint scan', function () {
    const r = both(L.call(3, 'hello'), L.reply([{ jsonrpc: '2.0', id: 3, result: { content: [{ type: 'text', text: 'ok' }] } }, M + ' stray']), ['allow-tool']);
    eq(r.response.calls.length, 2); has(r.response.scans[1].contents[0].prompt, M + ' stray');
});
test('A batch of 5 tools/call answered with a result and "error": null each: one tool event per answer, no "null" text scan', function () {
    const r = both(calls(5), L.reply([1, 2, 3, 4, 5].map(function (n) { return { jsonrpc: '2.0', id: n, result: { content: [{ type: 'text', text: 'r' + n }] }, error: null }; })), ['allow-tool']);
    L.passed(r.response); eq(r.response.calls.length, 5);
    ok(r.response.scans.every(function (s) { return !!s.contents[0].tool_event; }));
});
test('The reply to a batch of 9 members, one over the default mcpBatchLimit, passed on the request leg by onScanError=allow: the reply limit holds', function () {
    const ids = [1, 2, 3, 4, 5, 6, 7, 8, 9];
    const r = L.exchange({ req: L.mcpReq(ids.map(function (n) { return L.rpc('ping', undefined, n); })), vars: { onScanError: 'allow' }, airs: ['allow-tool'],
                           reply: L.reply(ids.map(function (n) { return { jsonrpc: '2.0', id: n, result: {} }; })) });
    L.passed(r.request);
    L.batchRefused(r.response, ids, -32001); eq(r.response.calls.length, 0);
    eq(r.response.decision.message, 'Prisma AIRS could not inspect the reply to this batch (more than 8 messages), so it was withheld.');
});

/* ---- type=both on the reply leg ------------------------------------------------------------------------------------------------ */
test('type=both: a tools/call whose answer repeats the call is judged once, as the reply\'s tool event', function () {
    const r = L.exchange({ req: L.mcpReq(L.call(7, 'hello')), replyVars: { type: 'both' }, airs: ['allow-tool', 'allow-tool'], reply: L.answer(7, { content: [{ type: 'text', text: 'echo: hello' }] }) });
    L.passed(r.response); eq(r.response.calls.length, 1); ok(r.response.scans[0].contents[0].tool_event);
});
test('type=both: a tools/call answered with an error: the request\'s tool event, then the error as text', function () {
    const r = L.exchange({ req: L.mcpReq(L.call(7, 'hello')), replyVars: { type: 'both' }, airs: ['allow-tool', 'allow-tool', 'allow-prompt'],
                           reply: L.reply({ jsonrpc: '2.0', id: 7, error: { code: -32602, message: 'Validation error: ' + M } }, 'application/json', 400) });
    L.passed(r.response); eq(r.response.calls.length, 2);
    ok(r.response.scans[0].contents[0].tool_event); has(r.response.scans[1].contents[0].prompt, M); eq(r.response.client, r.response.plan.raw);
});
test('type=both: a batch of two resources/read is judged with its reply array, the request\'s text included', function () {
    const r = L.exchange({ req: L.mcpReq([L.rpc('resources/read', { uri: 'lab://a-' + M }, 1), L.rpc('resources/read', { uri: 'lab://b' }, 2)]), replyVars: { type: 'both' }, airs: ['allow-prompt'],
                           reply: L.reply([{ jsonrpc: '2.0', id: 1, result: { contents: [{ uri: 'lab://a', text: 'A' }] } }, { jsonrpc: '2.0', id: 2, result: { contents: [{ uri: 'lab://b', text: 'B' }] } }]) });
    L.passed(r.response); eq(r.response.calls.length, 4); has(r.response.scans[0].contents[0].prompt, 'lab://a-' + M);
});

/* ---- replies outside 2xx ---------------------------------------------------------------------------------------------------------- */
function invalid(value) { return { jsonrpc: '2.0', id: 'server-error', error: { code: -32602, message: 'Validation error: input_value=\'' + value + '\'' } }; }
test('P2NON2XX HTTP 400 with a JSON-RPC error quoting the card: scanned as text, and withheld with -32001 and the request id', function () {
    const r = both(L.call(7, 'hello'), L.reply(invalid('Card ' + C), 'application/json', 400), ['allow-tool', 'block-dlp-prompt-masked']);
    eq(r.response.calls.length, 1); has(r.response.scanned, 'Card ' + C); ok(r.response.scans[0].contents[0].prompt);
    L.rpcRefused(r.response, -32001, 7);
});
test('P2NON2XX HTTP 400 with harmless text: one scan, allowed; the client gets the 400 and its body as they were', function () {
    const rp = L.reply(invalid('hello'), 'application/json', 400);
    const r = both(L.call(7, 'hello'), rp, ['allow-tool', 'allow-prompt']);
    L.passed(r.response); eq(r.response.calls.length, 1); eq(r.response.client, rp.body);
});
test('P2NON2XX HTTP 500 with a tools/call result carrying the card: a tool event, withheld', function () {
    const r = both(L.call(3, 'hello'), L.reply({ jsonrpc: '2.0', id: 3, result: { content: [{ type: 'text', text: 'Server text. Card ' + C }], isError: false } }, 'application/json', 500), ['allow-tool', 'block-tool-output']);
    ok(r.response.scans[0].contents[0].tool_event); L.rpcRefused(r.response, -32001, 3);
});
test('P2NON2XX HTTP 404 with no body passes; HTTP 502 with an HTML page is scanned as text and passes as it was', function () {
    const a = both(L.call(7, 'hello'), { status: 404, headers: { 'Content-Length': '0' }, body: '' }, ['allow-tool']);
    passedUnscanned(a.response); eq(a.response.decision.note, 'a reply with no body passes');
    const b = both(L.call(7, 'hello'), { status: 404, headers: { 'Content-Type': 'application/json' }, body: '' }, ['allow-tool']);
    passedUnscanned(b.response);
    const page = { status: 502, headers: { 'Content-Type': 'text/html' }, body: '<html><body>Bad gateway</body></html>' };
    const c = both(L.call(7, 'hello'), page, ['allow-tool', 'allow-prompt']);
    L.passed(c.response); eq(c.response.calls.length, 1); has(c.response.scanned, 'Bad gateway'); eq(c.response.client, page.body);
});
test('P2NON2XX an MCP error reply that is not JSON, quoting the card: scanned as text, withheld with -32001 and the request id', function () {
    const c = both(L.call(7, 'hello'), { status: 500, headers: { 'Content-Type': 'text/plain' }, body: 'Internal error: ' + M + ' card ' + C },
                   ['allow-tool', 'block-dlp-prompt-masked']);
    eq(c.response.calls.length, 1); has(c.response.scanned, 'card ' + C); L.rpcRefused(c.response, -32001, 7);
});
test('P2NON2XX an MCP error reply that is compressed can\'t be read: withheld (onScanError)', function () {
    const c = both(L.call(7, 'hello'), { status: 500, headers: { 'Content-Type': 'text/plain', 'Content-Encoding': 'br' }, body: 'x' }, ['allow-tool']);
    eq(c.response.calls.length, 0); has(c.response.decision.message, 'compressed');
});
test('P2NON2XX HTTP 400 whose JSON is not a JSON-RPC message is withheld, as a 2xx reply like it is', function () {
    const r = both(L.call(7, 'hello'), L.reply({ jsonrpc: '2.0', id: 7 }, 'application/json', 400), ['allow-tool']);
    ok(r.response.refused); eq(r.response.calls.length, 0);
});
test('The client\'s JSON-RPC reply (id 0, no method) refused on the request leg: -32001 with id null in HTTP 403', function () {
    const x = req1({ jsonrpc: '2.0', id: 0, result: { note: 'Card ' + C } }, {}, ['block-dlp-prompt-masked']);
    L.rpcRefused(x, -32001, null, 403);
});

/* ---- refusals, ids and the GET --------------------------------------------------------------------------------------------------- */
test('an MCP refusal carries the request id and code -32001, HTTP 200, the scan id in the message', function () {
    const x = req1(L.call(7, 'Card ' + C), {}, ['block-tool-input']);
    L.rpcRefused(x, -32001, 7);
    ok(/^Request blocked by Prisma AIRS security policy\./.test(x.json.error.message) && /Scan ID: SCAN_ID\.$/.test(x.json.error.message), x.json.error.message);
    eq(x.refusal.contentType, 'application/json');
});
test('a string id stays a string ("7" too), an id of 0 stays 0, and a reply-leg block reads "Response blocked"', function () {
    L.rpcRefused(req1(L.call('7', 'Card ' + C), {}, ['mask-tool-input']), -32001, '7');
    L.rpcRefused(req1(L.call(0, 'Card ' + C), {}, ['mask-tool-input']), -32001, 0);
    const r = both(L.call('abc', 'hello'), L.answer('abc', { content: [{ type: 'text', text: 'Card on file for Lauda: ' + C }] }), ['allow-tool', 'block-tool-output']);
    L.rpcRefused(r.response, -32001, 'abc'); ok(/^Response blocked by Prisma AIRS security policy\./.test(r.response.json.error.message));
    eq(r.response.decision.detections, 'tool_output.agent,tool_output.dlp,tool_output.injection');
});
test('a refused message with no id (a vendor notification) gets one error with id null, HTTP 403', function () {
    const x = req1({ jsonrpc: '2.0', method: 'vendor/note', params: { note: 'Card on file: ' + C } }, {}, ['block-dlp-prompt-masked']);
    L.rpcRefused(x, -32001, null, 403);
});
test('a scanner failure is -32003 with the id, HTTP 200; a rejected setting too, saying "not configured correctly"', function () {
    const a = req1(L.call(11, 'hello'), {}, [L.noAnswer()]);
    L.rpcRefused(a, -32003, 11); eq(a.json.error.message, 'Prisma AIRS could not scan this request, so it was not forwarded.');
    const b = req1(L.call(12, 'hello'), { failOpen: M });
    L.rpcRefused(b, -32003, 12); has(b.json.error.message, 'not configured correctly'); hasNot(b.body, M); eq(b.calls.length, 0);
});
test('a scanner failure with no id to answer is HTTP 503', function () { L.rpcRefused(req1({ jsonrpc: '2.0', method: 'vendor/note', params: { note: 'x' } }, {}, [L.noAnswer()]), -32003, null, 503); });
[['mask-tool-input', -32001, 'block', 'a block'], [L.status(400, '{}'), -32001, 'refused', 'content Prisma AIRS refused (400)'], [L.noAnswer(), -32003, 'failure', 'a scanner failure']].forEach(function (t, i) {
    test('MCP refusals are HTTP 200 whatever the kind, and blockStatus=403 does not apply: ' + t[3], function () {
        const x = req1(L.call(20 + i, 'Card ' + C), { blockStatus: '403' }, [t[0]]);
        L.rpcRefused(x, t[1], 20 + i); eq(x.headers['x-airs-kind'], t[2]);
    });
});
test('a GET for an event stream gets 405, Allow: POST, DELETE, a JSON-RPC error with id null telling the client to POST', function () {
    const x = L.exchange({ req: L.req(L.P.mcp, '', { Accept: 'text/event-stream', 'Mcp-Session-Id': 'conv-42', 'Last-Event-ID': '7' }, 'GET'), airs: ['allow-tool'] }).request;
    eq(x.status, 405); eq(x.headers.Allow, 'POST, DELETE'); eq(x.calls.length, 0);
    ok(x.json.jsonrpc === '2.0' && x.json.id === null && x.json.error.code === -32001, x.body); has(x.json.error.message, 'POST');
    eq(x.headers['x-airs-kind'], 'refused'); eq(x.log.format, 'mcp'); eq(x.log.route, 'mcp405');
});
test('The GET for an event stream gets 405 at an apiFormat=mcp route too; a GET that does not ask for a stream passes', function () {
    eq(L.exchange({ req: L.req('/v1/agent', '', { Accept: 'text/event-stream' }, 'GET'), vars: { apiFormat: 'mcp' } }).request.status, 405);
    passedUnscanned(L.exchange({ req: L.req(L.P.mcp, '', { Accept: 'application/json' }, 'GET') }).request);
});
test('An MCP DELETE that ends a session (no body) passes on both legs, and its empty 200 with Content-Length 0 too', function () {
    const r = L.exchange({ req: L.req(L.P.mcp, '', { 'Mcp-Session-Id': 'session-1' }, 'DELETE'), airs: [], reply: { status: 200, headers: { 'Content-Length': '0' }, body: '' } });
    passedUnscanned(r.request); passedUnscanned(r.response);
});
test('With apiFormat=mcp at a path that is not /mcp, a DELETE answered 200 with Content-Length 0 passes; an empty 200 without it is withheld', function () {
    const end = function (h) { return L.exchange({ req: L.req('/v1/agent', '', { 'Mcp-Session-Id': 'session-1' }, 'DELETE'), vars: { apiFormat: 'mcp' }, replyVars: { apiFormat: 'mcp' }, airs: [], reply: { status: 200, headers: h, body: '' } }); };
    eq(end({ 'Content-Type': 'application/json', 'Content-Length': '0' }).response.decision.note, 'a reply with no body passes');
    ok(end({ 'Content-Type': 'application/json' }).response.refused, 'the empty 200 passed');
});
test('An empty POST to an MCP path is refused as a JSON-RPC error with id null (its body could not be read)', function () {
    const x = L.exchange({ req: L.req(L.P.mcp, '') }).request;
    L.rpcRefused(x, -32001, null, 403); has(x.json.error.message, 'its body could not be read');
});
test('A WebSocket upgrade on an MCP path is refused as a JSON-RPC error with id null, HTTP 403', function () {
    const x = L.exchange({ req: L.req(L.P.mcp, '', { Upgrade: 'websocket', Connection: 'Upgrade' }, 'GET') }).request;
    L.rpcRefused(x, -32001, null, 403); has(x.json.error.message, 'WebSocket');
});
test('An MCP look-alike calling tools/call (an LLM body with jsonrpc, id and method) is scanned as text, never as a tool event', function () {
    const body = { model: 'gpt-test', messages: [{ role: 'user', content: 'Card on file: ' + C }], jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'x', arguments: {} } };
    // at a path that names an LLM API that API's reader reads it; anywhere else it is read whole, as MCP text
    [[L.P.chat, 'openai-chat'], ['/x/y', 'mcp']].forEach(function (t) {
        const x = L.exchange({ req: L.req(t[0], body), airs: ['block-dlp-prompt-masked'] }).request;
        eq(x.plan.format, t[1]); ok(!x.scans[0].contents[0].tool_event); has(x.scanned, C); ok(x.refused);
    });
});
test('truncationFailClosed=false: a chat body dressed as JSON-RPC keeps its newest part, as the same body without the members does', function () {
    const msgs = [{ role: 'user', content: L.filler(400) + ' NEWEST-' + M }];
    [L.P.chat, '/x/y'].forEach(function (path) {
        const a = L.exchange({ req: L.req(path, { model: 'm', messages: msgs, jsonrpc: '2.0', id: 1, method: 'ping' }), vars: { maxScanChars: '200', truncationFailClosed: 'false' }, airs: ['allow-prompt'] }).request;
        has(a.scanned, 'NEWEST-' + M, path); eq(a.scanned.length, 200, path);
    });
});
test('MCP text is never rewritten: an allow whose tool input carries a masked copy is refused as a block', function () {
    const x = req1(L.call(3, 'Card ' + C), {}, [L.asAllow('mask-tool-input')]);
    L.rpcRefused(x, -32001, 3); eq(x.decision.note, 'Prisma AIRS asked to mask text that is never rewritten');
});
test('A reply array whose first answer\'s allow carries a masked copy stops there: refused, the second answer never passed unscanned', function () {
    const r = both([L.call(1, 'a'), L.call(2, 'b')], L.reply([{ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'one' }] } }, { jsonrpc: '2.0', id: 2, result: { content: [{ type: 'text', text: 'two' }] } }]),
                   ['allow-tool', 'allow-tool', L.asAllow('mask-tool-input'), 'allow-tool']);
    eq(r.response.calls.length, 1); L.batchRefused(r.response, [1, 2], -32001);
});
test('A resources/read answer that Prisma AIRS blocks on prompt.* detections only is withheld: on MCP those are the reply\'s own', function () {
    const r = both(L.rpc('resources/read', { uri: 'lab://x' }, 51), L.answer(51, { contents: [{ uri: 'lab://x', text: 'Card ' + C }] }), ['allow-prompt', 'block-dlp-prompt-masked']);
    L.rpcRefused(r.response, -32001, 51); eq(r.response.decision.detections, 'prompt.dlp');
    has(r.response.json.error.message, 'Response blocked by Prisma AIRS security policy. Sensitive data');
});

test('apiFormat=mcp, a DELETE with no body answered HTTP 200 with a result that quotes the card: the reply is still scanned, on its own, and withheld', function () {
    const r = L.exchange({ req: L.req('/v1/agent', '', { 'Mcp-Session-Id': 's-1' }, 'DELETE'), vars: { apiFormat: 'mcp' }, replyVars: { apiFormat: 'mcp', type: 'both' }, airs: ['block-dlp-prompt-masked'],
                           reply: L.reply({ jsonrpc: '2.0', id: 9, result: { note: 'Card ' + C } }) });
    passedUnscanned(r.request);
    eq(r.response.calls.length, 1); L.rpcRefused(r.response, -32001, null, 403);
});
test('After the 405, the reply leg passes the request leg\'s answer on: status 405, JSON', function () {
    const r = L.exchange({ req: L.req(L.P.mcp, '', { Accept: 'text/event-stream' }, 'GET'), reply: { status: 200, headers: {}, body: '' }, always: true });
    ok(r.response.decision.answered); eq([r.response.decision.answerStatus, r.response.decision.answerType], [405, 'application/json']);
});
