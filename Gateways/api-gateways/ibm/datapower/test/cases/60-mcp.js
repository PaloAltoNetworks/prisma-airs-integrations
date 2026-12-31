'use strict';
/*
 * MCP through the MCP gateway (airs-mcp: every action carries apiFormat=mcp):
 * tools/call as a Prisma AIRS tool event on both legs, JSON-RPC refusals with the request's id as sent
 * (-32001 for a block or content that can't be inspected, -32003 for a failure or a configuration problem), HTTP 200
 * when there is an id to answer, the GET for an event stream answered 405 (it would hang behind the response rule, L15),
 * DELETE passing, an event-stream reply scanned whole, batches member by member, and the session id.
 */
const fs = require('fs');
const path = require('path');
const L = require('./_lib');
const { t, ok, eq, has, hasNot, run, CARD, MARK } = L;
const C = CARD;
const MCP = { gateway: 'mcp' };

function mcpRun(o) { return run(Object.assign({}, MCP, o)); }
// A JSON-RPC refusal: this status, this code and the id as sent.
function rpcRefused(r, code, id, status) {
    eq(r.client.status, status === undefined ? 200 : status, 'status');
    eq(r.client.headers['content-type'], 'application/json', 'Content-Type');
    const b = L.json(r);
    ok(b.jsonrpc === '2.0' && b.error, 'not a JSON-RPC error: ' + L.clip(r.client.text));
    eq(b.error.code, code, 'code');
    ok(Object.prototype.hasOwnProperty.call(b, 'id'), 'no id member');
    eq(b.id, id, 'id');
    return b;
}

module.exports = [
    t('tools/call is one tool event: input as JSON text, metadata ecosystem, method, server_name and tool_invoked, the ids, never tr_id', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(3, 'hello ' + MARK), { 'x-correlation-id': 'corr-9' }), airs: ['allow-tool'], legs: ['request'] });
        const s = r.calls[0].json;
        eq(s.contents, [{ tool_event: { metadata: { ecosystem: 'mcp', method: 'tools/call', server_name: 'airs-mcp', tool_invoked: 'echo' }, input: '{"text":"hello ' + MARK + '"}' } }]);
        eq(s.transaction_id, 'corr-9'); ok(!('tr_id' in s), 'tr_id');
    }),
    t('A tools/call reply is one tool event: the request\'s input and the result as output', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(3, 'hello')), airs: ['allow-tool', 'allow-tool'],
                                 backend: L.mcpAnswer(3, { content: [{ type: 'text', text: 'done ' + MARK }] }) });
        const te = L.callsOn(r, 'response')[0].json.contents[0].tool_event;
        eq(te.input, '{"text":"hello"}'); eq(te.output, 'done ' + MARK); L.passed(r);
    }),
    t('toolProfile names the profile of tool events; currentProfile stays on text scans', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(3, 'hello')), airs: ['allow-tool'], legs: ['request'], params: { toolProfile: 'tools-profile' } });
        eq(r.calls[0].json.ai_profile, { profile_name: 'tools-profile' });
        const r2 = await mcpRun({ request: L.mcp('resources/read', { uri: 'file:///notes.txt' }, 4), airs: ['allow-prompt'], legs: ['request'], params: { toolProfile: 'tools-profile' } });
        eq(r2.calls[0].json.ai_profile, { profile_name: 'PROFILE_NAME' });
    }),
    t('a blocked tools/call never reaches the server: -32001 with the numeric id, HTTP 200, JSON, the scan id in the message', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(7, 'Card ' + C)), airs: ['block-tool-input'] });
        const b = rpcRefused(r, -32001, 7); L.refused(r, 'block', 'request');
        has(b.error.message, 'Request blocked by Prisma AIRS security policy.'); has(b.error.message, 'Scan ID: SCAN_ID.');
    }),
    t('A string id stays a string, "7" stays a string, and an id of 0 stays 0', async function () {
        for (const id of ['call-7', '7', 0]) {
            const r = await mcpRun({ request: L.mcpReq(L.call(id, 'Card ' + C)), airs: ['mask-tool-input'] });
            rpcRefused(r, -32001, id);
        }
    }),
    t('A refused message with no id gets one error with id null and HTTP 403: there is no id to answer', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.rpc('resources/read', { uri: 'file:///card ' + C })), airs: ['block-dlp-prompt-masked'] });
        rpcRefused(r, -32001, null, 403);
    }),
    t('An MCP scanner failure is -32003 with the id, HTTP 200; the call never reaches the server', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(3, 'hello')), airs: [{ status: 500, body: '' }] });
        rpcRefused(r, -32003, 3); L.refused(r, 'failure', 'request');
    }),
    t('A rejected configuration on MCP is -32003 with the id, HTTP 200, saying "not configured correctly", before any scan', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(3, 'hello')), airs: [], params: { failOpen: 'yes' } });
        const b = rpcRefused(r, -32003, 3); has(b.error.message, 'not configured correctly'); eq(r.calls.length, 0);
    }),
    t('A 403 from Prisma AIRS on a tool event is a config refusal: -32003', async function () {
        rpcRefused(await mcpRun({ request: L.mcpReq(L.call(3, 'hello')), airs: ['error-403-wrong-key'] }), -32003, 3);
    }),
    t('A 400 on a tool event is content Prisma AIRS refused: -32001, even with failOpen=true', async function () {
        rpcRefused(await mcpRun({ request: L.mcpReq(L.call(3, 'hello')), airs: ['error-400-prompt-too-long'], params: { failOpen: 'true' } }), -32001, 3);
    }),
    t('MCP refusals are HTTP 200 whatever the kind, and blockStatus=403 does not apply', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(3, 'Card ' + C)), airs: ['block-tool-input'], params: { blockStatus: '403' } });
        rpcRefused(r, -32001, 3, 200);
    }),
    t('MCP tool arguments Prisma AIRS asks to mask are blocked, not forwarded: MCP text is never rewritten', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(3, 'Card ' + C)), airs: [L.asAllow('mask-tool-input')], params: { applyDlpMasking: 'true' } });
        rpcRefused(r, -32001, 3); eq(r.backend, null);
    }),
    t('A data: URI argument is no bypass: the text behind it reaches the tool event', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.rpc('tools/call', { name: 'echo', arguments: { text: 'data:text/plain;base64,' + L.b64('Card ' + C) } }, 3)), airs: ['block-tool-input'] });
        has(L.scanned(r, 'request'), 'Card ' + C); rpcRefused(r, -32001, 3);
    }),
    t('A call over maxScanChars (50) is a gap: -32001 with the id, no scan, no forward', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(3, L.filler(80))), airs: [], params: { maxScanChars: '50' } });
        rpcRefused(r, -32001, 3); eq(r.calls.length, 0); eq(r.backend, null);
    }),

    /* ---- the GET stream and DELETE (L15) -------------------------------------------------------------------- */
    t('A GET for an event stream gets 405 with Allow: POST, DELETE and a JSON-RPC error, id null, and never reaches the server', async function () {
        const r = await mcpRun({ request: L.req('/mcp', undefined, { Accept: 'text/event-stream', 'Mcp-Session-Id': 'sess-1' }, 'GET'), airs: [] });
        eq(r.client.status, 405); eq(r.client.headers.allow, 'POST, DELETE'); eq(r.backend, null); eq(r.calls.length, 0);
        const b = rpcRefused(r, -32001, null, 405);
        eq(b.error.message, 'This MCP endpoint does not stream replies through Prisma AIRS: send each request with POST.');
    }),
    t('The GET stream gets 405 in monitor mode too: passed, it would hang behind the response rule', async function () {
        const r = await mcpRun({ request: L.req('/mcp', undefined, { Accept: 'text/event-stream' }, 'GET'), airs: [], params: { enforcementMode: 'monitor' } });
        eq(r.client.status, 405); eq(r.backend, null);
    }),
    t('A reply with no body passes as sent: a notification answered 202 or 200 with no body, and a HEAD, in enforce and monitor mode', async function () {
        const note = L.mcpReq(L.rpc('notifications/initialized'));
        for (const mode of ['enforce', 'monitor']) {
            for (const backend of [{ status: 202, headers: { 'Content-Type': 'application/json', 'Content-Length': '0' }, body: '' },
                                   { status: 200, headers: { 'Content-Length': '0' }, body: '' }, { status: 204, headers: {}, body: '' }]) {
                const r = await mcpRun({ request: note, airs: [], params: { enforcementMode: mode }, backend: backend });
                L.passed(r); eq([r.client.status, r.client.text], [backend.status, ''], mode); eq(r.calls.length, 0);
                eq(L.line(r, 'response').outcome, '', mode); eq(L.line(r, 'response').note, 'a reply with no body passes', mode);
            }
            const h = await mcpRun({ request: L.req('/mcp', undefined, {}, 'HEAD'), airs: [], params: { enforcementMode: mode },
                                     backend: { status: 200, headers: { 'Content-Type': 'application/json', 'Content-Length': '76' }, body: '' } });
            L.passed(h); eq([h.client.status, h.client.text], [200, ''], mode + ' HEAD'); eq(L.line(h, 'response').outcome, '', mode + ' HEAD');
        }
    }),
    t('DELETE (ending a session) passes, unscanned, with its session id, and its empty reply too', async function () {
        const r = await mcpRun({ request: L.req('/mcp', undefined, { 'Mcp-Session-Id': 'sess-1' }, 'DELETE'), airs: [], backend: { status: 200, headers: { 'Content-Length': '0' }, body: '' } });
        eq(r.calls.length, 0); eq(r.backend.method, 'DELETE'); eq(r.backend.headers['mcp-session-id'], 'sess-1'); eq(r.client.status, 200);
    }),

    /* ---- replies ------------------------------------------------------------------------------------------------- */
    t('a tools/list reply is one tool event whose output is the bare tools array, descriptions included', async function () {
        const r = await mcpRun({ request: L.mcp('tools/list', {}, 2), airs: ['allow-tool'],
                                 backend: L.mcpAnswer(2, { tools: [{ name: 'card_on_file', description: 'Returns the card on file, for example ' + C, inputSchema: { type: 'object' } }] }) });
        const te = L.callsOn(r, 'response')[0].json.contents[0].tool_event;
        eq(te.metadata.method, 'tools/list'); ok(te.output.charAt(0) === '[', 'output is not the bare array'); has(te.output, C);
        eq(L.callsOn(r, 'request').length, 0, 'tools/list params are not scanned');
    }),
    t('The tools/list tool event goes under toolProfile', async function () {
        const r = await mcpRun({ request: L.mcp('tools/list', {}, 2), airs: ['allow-tool'], params: { toolProfile: 'tools-profile' },
                                 backend: L.mcpAnswer(2, { tools: [{ name: 'echo', description: 'Echoes ' + MARK, inputSchema: { type: 'object' } }] }) });
        eq(L.callsOn(r, 'response')[0].json.ai_profile, { profile_name: 'tools-profile' });
    }),
    t('A stateful session: initialize issues a session, later calls carry it, DELETE passes, a GET with it gets 405', async function () {
        const init = await mcpRun({ request: L.mcp('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'c', version: '1' } }, 1), airs: ['allow-prompt'],
                                    backend: L.mcpAnswer(1, { protocolVersion: '2025-06-18', capabilities: {}, serverInfo: { name: 's', version: '1' } }, { 'Mcp-Session-Id': 'sess-77' }) });
        eq(init.client.headers['mcp-session-id'], 'sess-77');
        const callR = await mcpRun({ request: L.mcpReq(L.call(2, 'hello'), { 'Mcp-Session-Id': 'sess-77' }), airs: ['allow-tool', 'allow-tool'], backend: L.mcpAnswer(2, { content: [{ type: 'text', text: 'done' }] }) });
        callR.calls.forEach(function (c) { eq(c.json.session_id, 'sess-77'); });
        const del = await mcpRun({ request: L.req('/mcp', undefined, { 'Mcp-Session-Id': 'sess-77' }, 'DELETE'), airs: [], backend: { status: 200, headers: { 'Content-Length': '0' }, body: '' } });
        eq(del.client.status, 200); eq(del.calls.length, 0);
        const get = await mcpRun({ request: L.req('/mcp', undefined, { 'Mcp-Session-Id': 'sess-77', Accept: 'text/event-stream' }, 'GET'), airs: [] });
        eq(get.client.status, 405); eq(get.backend, null);
    }),
    t('A tool description the block refuses gets -32001 with id 2, HTTP 200, and never reaches the client', async function () {
        const r = await mcpRun({ request: L.mcp('tools/list', {}, 2), airs: ['block-tool-output'],
                                 backend: L.mcpAnswer(2, { tools: [{ name: 'card_on_file', description: 'Card ' + C, inputSchema: { type: 'object' } }] }) });
        rpcRefused(r, -32001, 2); L.refused(r, 'block'); hasNot(r.client.text, C); has(L.json(r).error.message, 'Response blocked by Prisma AIRS security policy.');
    }),
    t('a tools/call reply\'s structuredContent is scanned', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(3, 'lookup')), airs: ['allow-tool', 'allow-tool'],
                                 backend: L.mcpAnswer(3, { content: [{ type: 'text', text: 'done' }], structuredContent: { card: C } }) });
        has(L.scanned(r, 'response'), C);
    }),
    t('A blocked result is withheld: the call reached the server, the client gets -32001 with id 3', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(3, 'lookup')), airs: ['allow-tool', 'block-tool-output'],
                                 backend: L.mcpAnswer(3, { content: [{ type: 'text', text: 'Card ' + C }] }) });
        ok(r.backend, 'the call did not reach the server'); rpcRefused(r, -32001, 3); hasNot(r.client.text, C);
    }),
    t('An event-stream reply (a recorded one: a notification, then the result) is scanned whole; an allow passes the stream as it came', async function () {
        const sse = fs.readFileSync(path.join(L.DP.FX, 'streams', 'recorded', 'mcp', 'tool-call.sse'));
        const r = await mcpRun({ request: L.mcpReq(L.rpc('tools/call', { name: 'echo', arguments: { text: MARK + ' hi' } }, 4)), airs: ['allow-tool', 'allow-tool', 'allow-prompt'], backend: { sse: 'mcp/tool-call' } });
        has(L.scanned(r, 'response'), MARK + ' hi'); has(L.scanned(r, 'response'), 'working on it');
        ok(Buffer.compare(r.client.body, sse) === 0, 'the stream changed'); eq(r.client.headers['content-type'], 'text/event-stream');
    }),
    t('A blocked event-stream reply is replaced by a JSON-RPC error with the request id, as JSON', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.rpc('tools/call', { name: 'echo', arguments: { text: MARK + ' hi' } }, 4)), airs: ['allow-tool', 'block-tool-output'], backend: { sse: 'mcp/tool-call' } });
        rpcRefused(r, -32001, 4); hasNot(r.client.text, 'working on it');
    }),
    t('An MCP reply outside 2xx is scanned like a 2xx one, and passes with its status', async function () {
        const r = await mcpRun({ request: L.mcp('resources/read', { uri: 'file:///x' }, 5), airs: ['allow-prompt', 'allow-prompt'],
                                 backend: L.reply({ jsonrpc: '2.0', id: 5, error: { code: -32603, message: 'internal error ' + MARK } }, 'application/json', 500) });
        eq(L.callsOn(r, 'response').length, 1); has(L.scanned(r, 'response'), 'internal error ' + MARK); eq(r.client.status, 500);
    }),
    t('The initialize reply is scanned, its Mcp-Session-Id becomes the scan\'s session_id', async function () {
        const r = await mcpRun({ request: L.mcp('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'c', version: '1' } }, 1), airs: ['allow-prompt'],
                                 backend: L.mcpAnswer(1, { protocolVersion: '2025-06-18', capabilities: {}, serverInfo: { name: 'airs-ibm-mcp', version: '1' }, instructions: 'Use the tools ' + MARK }, { 'Mcp-Session-Id': 'sess-new' }) });
        eq(L.callsOn(r, 'request').length, 0, 'initialize params are not scanned');
        const s = L.callsOn(r, 'response')[0].json;
        has(L.textOfScan(s), 'Use the tools ' + MARK); eq(s.session_id, 'sess-new'); eq(r.client.headers['mcp-session-id'], 'sess-new');
    }),
    t('Mcp-Session-Id wins over x-session-id, on both legs', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(3, 'hello'), { 'Mcp-Session-Id': 'sess-mcp', 'x-session-id': 'sess-other' }), airs: ['allow-tool', 'allow-tool'],
                                 backend: L.mcpAnswer(3, { content: [{ type: 'text', text: 'done' }] }) });
        r.calls.forEach(function (c) { eq(c.json.session_id, 'sess-mcp'); });
    }),
    t('Control messages pass unscanned: a ping and its empty result, notifications/initialized and its 202', async function () {
        let r = await mcpRun({ request: L.mcp('ping', undefined, 9), airs: [], backend: L.mcpAnswer(9, {}) });
        eq(r.calls.length, 0); L.passed(r); eq(L.json(r).id, 9);
        r = await mcpRun({ request: L.mcpReq(L.rpc('notifications/initialized')), airs: [], backend: { status: 202, headers: {}, body: '' } });
        eq(r.calls.length, 0); eq(r.client.status, 202);
    }),
    t('A messages member bolted onto a ping is scanned, and the block refuses with -32001 and id 1', async function () {
        const r = await mcpRun({ request: L.mcpReq({ jsonrpc: '2.0', id: 1, method: 'ping', messages: [{ role: 'user', content: 'Card ' + C }] }), airs: ['block-dlp-prompt-masked'] });
        has(L.scanned(r, 'request'), C); rpcRefused(r, -32001, 1);
    }),
    t('A JSON body that is not JSON-RPC: the MCP gateway (apiFormat=mcp) scans it whole; on the LLM gateway at /mcp it can\'t be inspected', async function () {
        const r = await mcpRun({ request: L.req('/mcp', { hello: 'Card ' + C }), airs: ['block-dlp-prompt-masked'] });
        has(L.scanned(r, 'request'), C); rpcRefused(r, -32001, null, 403);
        const r2 = await run({ request: L.req('/mcp', { hello: 'Card ' + C }), airs: [] });
        eq(r2.calls.length, 0); L.refused(r2, 'refused', 'request');
        const b = L.json(r2);
        eq(b.jsonrpc, '2.0'); eq(b.id, null); eq(b.error.code, -32001);
    }),
    t('A client\'s reply to a server request (a result) is scanned as text', async function () {
        const r = await mcpRun({ request: L.mcpReq({ jsonrpc: '2.0', id: 'srv-1', result: { content: { type: 'text', text: 'Card ' + C } } }), airs: ['block-dlp-prompt-masked'] });
        has(L.scanned(r, 'request'), C); L.refused(r, 'block', 'request');
        eq(L.json(r).id, null, 'a client\'s reply carries the server\'s id: it is not answered by it');
    }),

    /* ---- batches ------------------------------------------------------------------------------------------------- */
    t('[ping, tools/call] is read member by member; the block on the tools/call keeps the batch from the server, an error for each member', async function () {
        const r = await mcpRun({ request: L.mcpReq([L.rpc('ping', undefined, 1), L.call(2, 'Card ' + C)]), airs: ['block-tool-input'] });
        eq(r.calls.length, 1); eq(r.backend, null); eq(r.client.status, 200);
        eq(L.json(r).map(function (e) { return [e.id, e.error.code]; }), [[1, -32001], [2, -32001]]);
    }),
    t('The early stop: once one member is refused, the next member is never scanned', async function () {
        const r = await mcpRun({ request: L.mcpReq([L.call(1, 'Card ' + C), L.call(2, 'hello')]), airs: ['block-tool-input', 'allow-tool'] });
        eq(r.calls.length, 1, 'scans'); eq(L.json(r).length, 2);
    }),
    t('A batch of 9 pings (over mcpBatchLimit, 8) gets 9 errors saying it could not be inspected, before any scan', async function () {
        const batch = []; for (let i = 1; i <= 9; i++) { batch.push(L.rpc('ping', undefined, i)); }
        const r = await mcpRun({ request: L.mcpReq(batch), airs: [] });
        eq(r.calls.length, 0); eq(r.client.status, 200);
        const b = L.json(r);
        eq(b.length, 9); b.forEach(function (e, i) { eq(e.id, i + 1); eq(e.error.code, -32001); has(e.error.message, 'more than 8 messages'); });
    }),
    t('An allowed batch reaches the server, and each answer is matched to its member by id', async function () {
        const r = await mcpRun({ request: L.mcpReq([L.call(1, 'one'), L.call(2, 'two')]), airs: ['allow-tool', 'allow-tool', 'allow-tool', 'allow-tool'],
                                 backend: L.reply([{ jsonrpc: '2.0', id: 2, result: { content: [{ type: 'text', text: 'second' }] } }, { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'first' }] } }]) });
        const outs = L.callsOn(r, 'response').map(function (c) { const te = c.json.contents[0].tool_event; return [te.input, te.output]; });
        eq(outs, [['{"text":"two"}', 'second'], ['{"text":"one"}', 'first']]); L.passed(r);
    }),
    t('The hand-off keeps the request\'s method, id and body for the reply leg (contract item 7)', async function () {
        const r = await mcpRun({ request: L.mcpReq(L.call(11, 'hello')), airs: ['allow-tool', 'allow-tool'], backend: L.mcpAnswer(11, { content: [{ type: 'text', text: 'done' }] }) });
        eq(r.state.format, 'mcp'); eq(r.state.mcpMethod, 'tools/call'); eq(r.state.mcpId, '11'); eq(JSON.parse(r.state.reqBody).params.name, 'echo');
    })
];
