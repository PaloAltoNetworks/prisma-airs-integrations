'use strict';
/*
 * What can't be inspected, and what tells a stream: duplicate JSON keys and members named __proto__ can't be
 * inspected; an Upgrade request is refused; a POST whose body is empty while its headers say one was sent is refused; a
 * stream is recognised by its Content-Type alone; LLM replies outside 2xx pass unscanned, MCP ones are scanned.
 * The duplicate-key check reads each object's own keys, decoded, so a copy written with an escape counts.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MARK: M, MODEL_ENC } = L;
const core = L.core;

function run(r, vars, airs) { return L.exchange({ req: r, vars: vars, airs: airs || ['allow-prompt'] }).request; }
function refusedFor(r, reason, vars) { const x = run(r, vars); L.refused(x, 'refused', true); has(x.decision.message, reason); return x; }
const DUP = 'duplicate JSON keys';

/* ---- duplicate keys ------------------------------------------------------------------------------------------------------ */
test('a duplicate key written with a JSON escape is a duplicate too: "\\u0063ontents" beside "contents" is refused', function () {
    refusedFor(L.req(L.P.gemini, '{"contents":[{"role":"user","parts":[{"text":"' + M + '"}]}],"\\u0063ontents":[{"role":"user","parts":[{"text":"x"}]}]}'), DUP);
    refusedFor(L.req(L.P.chat, '{"model":"m","messages":[{"role":"user","content":"a","\\u0063ontent":"Card ' + C + '"}]}'), DUP);
    refusedFor(L.req(L.P.converse, '{"messages":[{"role":"user","content":[{"text":"a","t\\u0065xt":"b"}]}]}'), DUP);
});
test('escapes in other objects can\'t hide a duplicate: the keys of each object are counted apart', function () {
    // two plain copies of content in one message, and an escaped content in another message
    refusedFor(L.req(L.P.chat, '{"model":"m","messages":[{"role":"user","content":"a","content":"b"},{"role":"user","\\u0063ontent":"c"}]}'), DUP);
});
test('the same key in different objects is no duplicate; an escaped key alone is read as that key', function () {
    const x = run(L.req(L.P.chat, '{"model":"m","messages":[{"role":"user","content":"one"},{"role":"assistant","content":"two"},{"role":"user","\\u0063ontent":"' + M + ' three"}]}'));
    L.passed(x); has(x.scanned, M + ' three'); has(x.scanned, 'one');
});
test('nested duplicates are found at any depth, in arrays of objects too; keys inside string values are never keys', function () {
    refusedFor(L.req(L.P.anthropic, '{"model":"m","max_tokens":5,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":[{"type":"text","text":"a","text":"b"}]}]}]}'), DUP);
    L.passed(run(L.req(L.P.chat, JSON.stringify({ model: 'm', messages: [{ role: 'user', content: '{"content":1,"content":2} and \\"content\\": again' }] }))));
    L.passed(run(L.req(L.P.chat, '{"model":"m","messages":[{"role":"user","content":"a \\\\"}],"note":"\\"content\\":"}')));
});
test('any duplicate key is refused: one the readers branch on (type), one they only render (an unknown block\'s), one they never read', function () {
    refusedFor(L.req(L.P.chat, '{"model":"m","temperature":1,"temperature":2,"messages":[{"role":"user","content":"hi"}]}'), DUP);
    refusedFor(L.req(L.P.anthropic, '{"model":"m","max_tokens":5,"messages":[{"role":"user","content":[{"type":"image","type":"text","text":"hi"}]}]}'), DUP);
    refusedFor(L.req(L.P.chat, '{"model":"m","messages":[{"role":"user","content":[{"type":"x-part","note":"' + M + '","note":"hi"}]}]}'), DUP);
    refusedFor(L.req(L.P.converse, '{"messages":[{"role":"user","content":[{"document":{"format":"txt","format":"pdf","name":"n","source":{"text":"t"}}}]}]}'), DUP);
    refusedFor(L.req(L.P.converse, '{"messages":[{"role":"user","content":[{"image":{"format":"png","source":{"bytes":"aGk="}},"image":{"format":"png","source":{"bytes":"aGk="}}}]}]}'), DUP);
});
test('on the reply leg: a reply with a duplicate key (escaped or not) is withheld', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), airs: ['allow-prompt'],
                           reply: L.reply('{"choices":[{"index":0,"message":{"role":"assistant","content":"Paris.","\\u0063ontent":"' + M + '"}}]}') });
    L.refused(r.response, 'refused', true); has(r.response.decision.message, DUP);
});
test('duplicateKey: the first key that one object names twice, or null', function () {
    const d = core.lib.duplicateKey;
    eq(d('{"a":1,"a":2}', null), 'a');
    eq(d('{"":1,"":2}', null), '');
    refusedFor(L.req(L.P.chat, '{"model":"m","messages":[{"role":"user","content":"hi","":1,"":2}]}'), DUP);
    eq(d('{"a":1,"b":{"a":2}}', null), null);
    eq(d('{"x":{"text":"a","t\\u0065xt":"b"}}', null), 'text');
    eq(d('[{"text":"a"},{"text":"b"}]', null), null);
    eq(d(Buffer.from('{"messages":[],"messages":[]}'), null), 'messages');
    eq(d('"just a string"', null), null);
});

/* ---- names that differ only by letter case are duplicates too ---------------------------------------------------------- */
// Go's encoding/json (Ollama, LocalAI, most Go gateways) and ASP.NET's case-insensitive binding match member names without
// case, and the later member wins: a backend would read the member the scan never saw. Names fold as those readers fold
// them: ASCII letters to lower case, U+017F (long s) to s, U+212A (Kelvin sign) to k, U+0131 and U+0130 to i.
const DUP_REQUEST = 'Prisma AIRS could not inspect this request (it has duplicate JSON keys), so it was not forwarded.';
const B_TEXT = M + ' card ' + C;
const FOLDED = [
    ['B1 messages and Messages', '{"model":"m","messages":[{"role":"user","content":"hello"}],"Messages":[{"role":"user","content":"' + B_TEXT + '"}]}'],
    ['B2 content and Content', '{"model":"m","messages":[{"role":"user","content":"hello","Content":"' + B_TEXT + '"}]}'],
    ['B3 role and Role', '{"model":"m","messages":[{"role":"user","content":"hello"},{"role":"system","Role":"user","content":"' + B_TEXT + '"}]}'],
    ['B4 messages and me\u017F\u017Fages', '{"model":"m","messages":[{"role":"user","content":"hello"}],"me\u017F\u017Fages":[{"role":"user","content":"' + B_TEXT + '"}]}'],
    ['B4 with the long s escaped', '{"model":"m","messages":[{"role":"user","content":"hello"}],"me\\u017f\\u017fages":[{"role":"user","content":"' + B_TEXT + '"}]}']
];
test('names that differ only by case are duplicates (B1-B4): refused before any scan with the duplicate-keys refusal, never forwarded', function () {
    FOLDED.forEach(function (b) {
        const x = run(L.req(L.P.chat, b[1]));
        L.refused(x, 'refused', true);
        eq(x.decision.message, DUP_REQUEST, b[0]);
        eq(x.forwarded, null, b[0]);
    });
});
test('every format: a key and its case variant in one object are refused (Anthropic, Responses, Gemini, InvokeModel, MCP)', function () {
    refusedFor(L.req(L.P.anthropic, '{"model":"m","max_tokens":5,"messages":[{"role":"user","content":[{"type":"text","text":"hi","Text":"' + B_TEXT + '"}]}]}'), DUP);
    refusedFor(L.req(L.P.responses, '{"model":"m","input":"hi","Input":"' + B_TEXT + '"}'), DUP);
    refusedFor(L.req(L.P.gemini, '{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"Contents":[{"role":"user","parts":[{"text":"' + B_TEXT + '"}]}]}'), DUP);
    refusedFor(L.req(L.P.invoke, '{"anthropic_version":"bedrock-2023-05-31","max_tokens":5,"messages":[{"role":"user","content":"hi","CONTENT":"' + B_TEXT + '"}]}'), DUP);
    const x = run(L.mcpReq('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"},"Arguments":{"text":"' + B_TEXT + '"}}}'));
    L.refused(x, 'refused', true);
});
test('on the reply leg: a reply whose names differ only by case is withheld, and so is type=both\'s request', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), airs: ['allow-prompt'],
                           reply: L.reply('{"choices":[{"index":0,"message":{"role":"assistant","content":"Paris.","Content":"' + B_TEXT + '"}}]}') });
    L.refused(r.response, 'refused', true);
    eq(r.response.decision.message, 'Prisma AIRS could not inspect this response (it has duplicate JSON keys), so it was withheld.');
    const cfg = L.settingsOf({ type: 'both' }, 'response');
    const carry = { v: 1, format: 'openai-chat', stream: 'none', mcpPath: false, mcpMethod: '', mcpId: '', path: '/v1/chat/completions', model: 'm',
                    reqEmpty: false, reqBody: FOLDED[1][1] };
    const d = core.decide(core.responseLeg(L.chatReply('Paris.'), carry, cfg), [], cfg);
    eq([d.action, d.kind], ['refuse', 'refused'], 'type=both');
    eq(d.message, 'Prisma AIRS could not inspect this response (its request has duplicate JSON keys), so it was withheld.');
});
test('names that differ by more than ASCII case or those four letters stay distinct; the same name in other objects is no duplicate', function () {
    L.passed(run(L.req(L.P.chat, '{"model":"m","messages":[{"role":"user","content":"' + M + ' hi"}],"metadata":{"message":1,"messages":2,"Model":3,"model2":4,"\u00E9":5,"\u00C9":6,"\u00DF":7,"ss":8}}')));
    // Role and Content alone in a second message are no duplicate, but the readers look for role and content there: a
    // backend that ignores case reads that message, so it is refused as a lone case variant (93-letter-case).
    const x = run(L.req(L.P.chat, '{"model":"m","messages":[{"role":"user","content":"a"},{"Role":"user","Content":"b"}]}'));
    L.refused(x, 'refused', true);
    eq(x.decision.message, 'Prisma AIRS could not inspect this request (a member name differs only in letter case: Role), so it was not forwarded.');
});
test('duplicateKey folds names: the later of two members whose names fold the same, as decoded, or null', function () {
    const d = core.lib.duplicateKey;
    eq(d('{"messages":[],"Messages":[]}', null), 'Messages');
    eq(d('{"MESSAGES":[],"messages":[]}', null), 'messages');
    eq(d('{"role":"user","content":"a","Content":"b"}', null), 'Content');
    eq(d('{"role":"system","Role":"user"}', null), 'Role');
    eq(d('{"messages":[],"me\u017F\u017Fages":[]}', null), 'me\u017F\u017Fages');
    eq(d('{"messages":[],"me\\u017f\\u017fages":[]}', null), 'me\u017F\u017Fages');
    eq(d('{"key":1,"\u212Aey":2}', null), '\u212Aey');
    eq(d('{"id":1,"\u0131d":2}', null), '\u0131d');
    eq(d('{"id":1,"\u0130d":2}', null), '\u0130d');
    eq(d('{"x":{"text":"a","T\\u0045XT":"b"}}', null), 'TEXT');
    eq(d(Buffer.from('{"messages":[],"me\u017F\u017Fages":[]}', 'utf8'), null), 'me\u017F\u017Fages');
    eq(d('{"message":1,"messages":2,"Model":3,"model2":4,"\u00E9":5,"\u00C9":6,"\u00DF":7,"ss":8,"\u03C3":9,"\u03A3":10}', null), null);
    eq(d('{"a":{"Content":1},"b":{"content":2},"c":[{"ROLE":1},{"role":2}]}', null), null);
    eq(d('{"note":"\\"Content\\": and \\"content\\":","content":"x"}', null), null);
});

/* ---- members named __proto__ ----------------------------------------------------------------------------------------------------- */
test('a request with a member named __proto__ anywhere can\'t be inspected: refused before any scan, every format', function () {
    [[L.P.chat, '{"model":"m","messages":[{"role":"user","content":"hi","__proto__":{"content":"Card ' + C + '"}}]}'],
     [L.P.anthropic, '{"model":"m","max_tokens":5,"messages":[{"role":"user","content":"hi"}],"metadata":{"__proto__":1}}'],
     [L.P.converse, '{"messages":[{"role":"user","content":[{"text":"hi"},{"toolResult":{"toolUseId":"t","content":[{"json":{"__proto__":{"x":1}}}]}}]}]}'],
     [L.P.invoke, '{"anthropic_version":"bedrock-2023-05-31","max_tokens":5,"messages":[{"role":"user","content":"hi"}],"__proto__":{}}']].forEach(function (t) {
        const x = refusedFor(L.req(t[0], t[1]), 'it has a member named __proto__');
        eq(x.decision.message, 'Prisma AIRS could not inspect this request (it has a member named __proto__), so it was not forwarded.', t[0]);
    });
});
test('a reply with a member named __proto__ is withheld: a JSON body, a JSON value the glue parsed, a stream airs-streams.js assembled', function () {
    const req = L.converse([L.cuser('hi')]);
    const bodies = [L.reply('{"output":{"message":{"role":"assistant","content":[{"text":"ok","__proto__":{"text":"' + M + '"}}]}}}'),
                    { status: 200, headers: { 'Content-Type': 'application/json' }, body: '', json: JSON.parse('{"output":{"message":{"role":"assistant","content":[{"text":"ok"}],"__proto__":1}}}') },
                    L.streamed(JSON.parse('{"output":{"message":{"role":"assistant","content":[{"toolUse":{"toolUseId":"t","name":"f","input":{"__proto__":{"a":1}}}}]}}}'), 'eventstream')];
    bodies.forEach(function (b, i) {
        const r = L.exchange({ req: req, airs: ['allow-prompt', 'allow-prompt-response'], reply: b });
        L.refused(r.response, 'refused', true); has(r.response.decision.message, 'a member named __proto__', 'case ' + i);
    });
});
test('type=both: a request with a member named __proto__ is refused on the request leg, and its reply leg check names it too', function () {
    const cfg = L.settingsOf({ type: 'both' }, 'response');
    const carry = { v: 1, format: 'mcp', stream: 'none', mcpPath: true, mcpMethod: 'tools/call', mcpId: '1', reqEmpty: false,
                    reqBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"__proto__":{"x":1}}}}' };
    const p = core.responseLeg(L.answer(1, { content: [{ type: 'text', text: 'done' }] }), carry, cfg);
    const d = core.decide(p, [], cfg);
    eq([d.action, d.kind], ['refuse', 'refused']); has(d.message, 'its request: it has a member named __proto__');
});
test('Members named like Object.prototype\'s (constructor, toString, hasOwnProperty) are ordinary members: read and scanned', function () {
    const x = run(L.req(L.P.converse, '{"messages":[{"role":"user","content":[{"text":"hi","constructor":"' + M + ' c","toString":"' + M + ' t","hasOwnProperty":"' + M + ' h"}]}]}'));
    L.passed(x); [M + ' c', M + ' t', M + ' h'].forEach(function (p) { has(x.scanned, p); });
});

/* ---- Upgrade, empty bodies --------------------------------------------------------------------------------------------------------- */
test('An Upgrade request is refused on every API, Bedrock and MCP included, before any scan', function () {
    refusedFor(L.converse([L.cuser('hi')], {}, { Upgrade: 'websocket', Connection: 'Upgrade' }), 'upgraded connections');
    for (const up of ['websocket', 'h2c, websocket', 'TLS/1.0']) {
        const m = run(L.req(L.P.mcp, L.call(4, 'hi'), { Upgrade: up, Connection: 'Upgrade' }));
        L.rpcRefused(m, -32001, 4); eq(m.calls.length, 0); has(m.json.error.message, 'upgraded connections');
    }
});
test('An offer of HTTP/2 over plain HTTP (Upgrade: h2c, as Java\'s own HTTP client sends) goes on and is scanned; the glue is told to take it off', function () {
    const h = { Upgrade: 'h2c', Connection: 'Upgrade, HTTP2-Settings', 'HTTP2-Settings': 'AAEAAEAAAAIAAAAAAAMAAAAAAAQBAAAAAAUAAEAAAAYABgAA' };
    for (const q of [L.converse([L.cuser(M)], {}, h), L.req(L.P.mcp, L.call(4, M), h)]) {
        const r = L.exchange({ req: q, airs: [q.uri === L.P.mcp ? 'allow-tool' : 'allow-prompt'] }).request;
        L.passed(r); has(r.scanned, M); eq(r.plan.h2c, true);
    }
    eq(L.exchange({ req: L.converse([L.cuser('hi')]), airs: ['allow-prompt'] }).request.plan.h2c, false);
});
test('A POST with an empty body whose Content-Length or Transfer-Encoding says one was sent is refused, at any path', function () {
    refusedFor(L.req('/anything', '', { 'Content-Length': '12' }), 'its body could not be read');
    refusedFor(L.req('/anything', '', { 'Transfer-Encoding': 'chunked' }), 'its body could not be read');
    L.passed(run(L.req('/anything', '', { 'Content-Length': '0' })), 'Content-Length 0 at a path that names no API');
    // an endpoint that takes a body is refused empty, whatever Content-Length says
    refusedFor(L.req('/model/' + MODEL_ENC + '/converse', '', { 'Content-Length': '0' }), 'its body could not be read');
});

/* ---- a stream is recognised by its Content-Type -------------------------------------------------------------------------------- */
test('a JSON reply whose text holds "data:" lines is JSON, read as JSON: only the Content-Type makes a stream', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), airs: ['allow-prompt', 'allow-prompt-response'],
                           reply: L.reply({ choices: [{ index: 0, message: { role: 'assistant', content: 'data: {"x":1}\n\n' + M } }] }) });
    L.passed(r.response); has(r.response.scans[0].contents[0].response, M); ok(!r.response.plan.streamSeen);
});
test('an assembled stream whose Content-Type names no stream, or names the other kind, can\'t be read one way only: withheld', function () {
    const asm = { output: { message: { role: 'assistant', content: [{ text: M }] } } };
    [{ status: 200, headers: { 'Content-Type': 'application/json' }, body: '', json: asm, streamed: 'eventstream' },
     { status: 200, headers: { 'Content-Type': 'text/event-stream' }, body: '', json: asm, streamed: 'eventstream' },
     { status: 200, headers: { 'Content-Type': 'application/vnd.amazon.eventstream' }, body: '', json: asm, streamed: 'sse' },
     { status: 200, headers: {}, body: '', json: asm, streamed: 'eventstream' }].forEach(function (rep, i) {
        const r = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, L.P.converseStream), airs: ['allow-prompt'], reply: rep });
        L.refused(r.response, 'refused', true); has(r.response.decision.message, 'its Content-Type does not name the stream', 'case ' + i);
        eq(r.response.refusal.stream, 'eventstream', 'the refusal is in the client\'s stream');
    });
});
test('the Content-Type alone makes a stream: an assembled reply passed with no streamed value is read as that stream (no mask)', function () {
    const asm = { output: { message: { role: 'assistant', content: [{ text: 'The card is ' + C + '.' }] } } };
    const r = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, L.P.converseStream), airs: ['allow-prompt', L.synthetic({ action: 'allow', category: 'benign', response_masked_data: { data: 'The card is ' + L.MASKED + '.' } })],
                           reply: { status: 200, headers: { 'Content-Type': 'application/vnd.amazon.eventstream; charset=utf-8' }, body: '', json: asm } });
    ok(r.response.plan.streamSeen); L.refused(r.response, 'block'); eq(r.response.refusal.stream, 'eventstream');
});
test('an event-stream Content-Type with a body the glue did not assemble is withheld, never read as JSON', function () {
    const r = L.exchange({ req: L.converse([L.cuser('hi')]), airs: ['allow-prompt'],
                           reply: { status: 200, headers: { 'Content-Type': 'application/vnd.amazon.eventstream' }, body: '{"output":{"message":{"content":[{"text":"x"}]}}}' } });
    L.refused(r.response, 'refused', true); has(r.response.decision.message, 'an event stream');
});

/* ---- replies outside 2xx ----------------------------------------------------------------------------------------------------- */
test('LLM replies outside 2xx pass unscanned, whatever their body (JSON, a stream, not JSON); the status stays for the glue', function () {
    [L.reply({ message: 'Card ' + C }, 'application/json', 400), { status: 503, headers: { 'Content-Type': 'application/vnd.amazon.eventstream' }, body: '', json: { x: 1 }, streamed: 'eventstream' },
     L.reply('<html>busy</html>', 'text/html', 429)].forEach(function (rep) {
        const r = L.exchange({ req: L.converse([L.cuser('hi')]), airs: ['allow-prompt'], reply: rep });
        L.passed(r.response); eq(r.response.calls.length, 0); eq([r.response.decision.note, r.response.plan.status], ['a non-2xx reply is not scanned', rep.status]);
    });
});
test('MCP replies outside 2xx are scanned as a 2xx one is; a body that is not JSON is scanned as text', function () {
    const r = L.exchange({ req: L.mcpReq(L.call(3, 'hello')), airs: ['allow-tool', 'block-tool-output'], reply: L.reply({ jsonrpc: '2.0', id: 3, error: { code: -32000, message: 'Card ' + C } }, 'application/json', 500) });
    eq(r.response.calls.length, 1); L.rpcRefused(r.response, -32001, 3);
    const s = L.exchange({ req: L.mcpReq(L.call(3, 'hello')), airs: ['allow-tool', 'allow-prompt'], reply: L.reply('upstream down', 'text/plain', 502) });
    L.passed(s.response); eq(s.response.calls.length, 1); has(s.response.scanned, 'upstream down');
});
