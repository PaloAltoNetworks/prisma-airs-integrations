'use strict';
/*
 * MCP through an API (M12): JSON-RPC with JSON and SSE replies, tool calls as Prisma AIRS tool events on both legs,
 * JSON-RPC refusals with the request's id (-32001 for a block), the GET for a server stream answered 405 (it would hang
 * behind the response step; a GET has no body object), and notifications.
 */
const L = require('./_lib');
const G = require('./_guards');
const { t, ok, eq, has, hasNot, run, CARD, MARK } = L;

const mcpApi = { root: 'tools', name: 'airs-mcp' };
function mcpRun(o) { return run(Object.assign({ api: mcpApi }, o)); }
function rpcRefused(r, code, id, status) {
    eq(r.client.status, status === undefined ? 200 : status, 'status');
    eq(r.client.headers['content-type'], 'application/json', 'Content-Type');
    const b = L.json(r);
    ok(b.jsonrpc === '2.0' && b.error, 'not a JSON-RPC error: ' + L.clip(r.client.text));
    eq(b.error.code, code, 'code'); eq(b.id, id, 'id');
    return b;
}

module.exports = [
    t('tools/call with a JSON reply: a tool event on each leg (the server named by the API), both allowed, nothing changed', async function () {
        const reply = L.mcpAnswer(3, { content: [{ type: 'text', text: 'done ' + MARK }] });
        const r = await mcpRun({ request: L.mcpReq(L.call(3, 'hello ' + MARK)), airs: ['allow-tool', 'allow-tool'], backend: reply });
        L.untouched(r, 'request'); L.untouched(r, 'response'); L.passed(r);
        const q = L.callsOn(r, 'request')[0].json.contents[0].tool_event, a = L.callsOn(r, 'response')[0].json.contents[0].tool_event;
        eq(q.metadata, { ecosystem: 'mcp', method: 'tools/call', server_name: 'airs-mcp', tool_invoked: 'echo' });
        eq(q.input, '{"text":"hello ' + MARK + '"}'); eq(a.output, 'done ' + MARK);
        eq(r.client.text, reply.body);
        r.calls.forEach(function (c) { L.scanCall(c); });
    }),
    t('tools/call with an SSE reply: scanned whole; an allow passes the stream byte for byte', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.rpc('tools/call', { name: 'echo', arguments: { text: MARK + ' hi' } }, 4)), airs: ['allow-tool', 'allow-tool', 'allow-prompt'], backend: { sse: 'mcp/tool-call' } });
        has(L.scanned(r, 'response'), 'working on it'); L.untouched(r, 'response');
        L.same(r.client.body, L.fixture('streams/recorded/mcp/tool-call.sse')); eq(r.client.headers['content-type'], 'text/event-stream');
    }),
    t('a blocked tool call never reaches the server: -32001 with the request\'s id, HTTP 200, and the reject', async function () {
        const r = await mcpRun({ request: L.withClientHeaders(L.mcpReq(L.call(7, 'Card ' + CARD))), airs: ['block-tool-input'] });
        const b = rpcRefused(r, -32001, 7); L.rejectedOnce(r); eq(r.backend, null);
        has(b.error.message, L.BLOCK_MSG); L.noClientHeaders(r.client.headers); L.onlyAnswerHeaders(r);
    }),
    t('a string id stays a string ("7"), and an id of 0 stays 0', async function () {
        for (const id of ['7', 0, 'call-7']) {
            const r = await mcpRun({ request: L.mcpReq(L.call(id, 'Card ' + CARD)), airs: ['block-tool-input'] });
            rpcRefused(r, -32001, id);
        }
    }),
    t('a blocked tool result is withheld: -32001 with the id, no reject', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(3, 'lookup')), airs: ['allow-tool', 'block-tool-output'],
                                 backend: L.mcpAnswer(3, { content: [{ type: 'text', text: 'Card ' + CARD }] }, { 'Mcp-Session-Id': 'sess-9' }) });
        L.backendOf(r); rpcRefused(r, -32001, 3); L.noReject(r); hasNot(r.client.text, CARD); L.onlyAnswerHeaders(r);
    }),
    t('a blocked SSE reply becomes a JSON-RPC error with the request\'s id, as JSON', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.rpc('tools/call', { name: 'echo', arguments: { text: MARK + ' hi' } }, 4)), airs: ['allow-tool', 'block-tool-output'], backend: { sse: 'mcp/tool-call' } });
        rpcRefused(r, -32001, 4); L.noReject(r); hasNot(r.client.text, 'working on it');
    }),
    t('a GET for a server stream (no body object) gets 405 with Allow: POST, DELETE, never reaching the server', async function () {
        await G.mcpGetNoBodyObject();
    }),
    t('the same GET when the platform gives it a body object that reads as the text null: still 405', async function () {
        await G.mcpGetNullText();
    }),
    t('the GET gets 405 in monitor mode too (passed, it would hang behind the response step)', async function () {
        const r = await mcpRun({ request: L.get('/mcp', { Accept: 'text/event-stream' }), airs: [], params: { enforcementMode: 'monitor' } });
        eq(r.client.status, 405); eq(r.backend, null);
    }),
    t('notifications/initialized passes unscanned and untouched, and its 202 with no body too', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.rpc('notifications/initialized')), airs: [], backend: { status: 202, headers: {}, body: '' } });
        eq(r.calls.length, 0); L.untouched(r, 'request'); L.untouched(r, 'response');
        eq(r.noBodyObject.response, false, 'the 202 had no body object (measured, M16: a reply always has one)');
        eq([r.client.status, r.client.reason, r.client.text], [202, 'Accepted', '']);
    }),
    t('a reply with no body passes as sent: a notification answered 202, 200 (typed JSON or not) or 204 with no body, and a HEAD whose reply says Content-Length: 76, in enforce and monitor mode with no gap logged', async function () {
        const note = L.mcpReq(L.rpc('notifications/initialized'));
        for (const mode of ['enforce', 'monitor']) {
            for (const backend of [{ status: 202, headers: { 'Content-Type': 'application/json', 'Content-Length': '0' }, body: '' },
                                   { status: 200, headers: { 'Content-Type': 'application/json' }, body: '' }, { status: 200, headers: { 'Content-Length': '0' }, body: '' },
                                   { status: 204, headers: {}, body: '' }]) {
                const r = await mcpRun({ request: note, airs: [], params: { enforcementMode: mode }, backend: backend });
                L.passed(r); eq([r.client.status, r.client.text], [backend.status, ''], mode + ' ' + backend.status); eq(r.calls.length, 0);
                eq(L.line(r, 'response').outcome, '', mode); eq(L.line(r, 'response').note, 'a reply with no body passes', mode);
            }
            const h = await mcpRun({ request: L.req(L.P.mcp, undefined, { Accept: 'application/json, text/event-stream' }, 'HEAD'), airs: [], params: { enforcementMode: mode },
                                     backend: { status: 200, headers: { 'Content-Type': 'application/json', 'Content-Length': '76' }, body: '' } });
            L.passed(h); eq([h.client.status, h.client.text], [200, ''], mode + ' HEAD'); eq(L.line(h, 'response').outcome, '', mode + ' HEAD');
        }
    }),
    t('a ping and its result pass unscanned', async function () {
        const r = await mcpRun({ request: L.mcp('ping', undefined, 9), airs: [], backend: L.mcpAnswer(9, {}) });
        eq(r.calls.length, 0); L.passed(r); eq(L.json(r).id, 9);
    }),
    t('DELETE (ending a session) passes unscanned with its session id', async function () {
        const r = await mcpRun({ request: { method: 'DELETE', uri: '/mcp', headers: { 'Mcp-Session-Id': 'sess-1' } }, airs: [], backend: { status: 200, headers: { 'Content-Length': '0' }, body: '' } });
        eq(r.calls.length, 0); eq(r.backend.method, 'DELETE'); eq(r.backend.headers['mcp-session-id'], 'sess-1'); eq(r.client.status, 200);
    })
];
