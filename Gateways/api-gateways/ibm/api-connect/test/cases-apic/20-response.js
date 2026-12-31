'use strict';
/*
 * The response step (after the API's invoke): the message is now the backend's reply. An allow leaves it untouched; a
 * block replaces it (status, headers, body: nothing of the reply is left) without a reject; a mask rewrites the body.
 */
const zlib = require('zlib');
const L = require('./_lib');
const G = require('./_guards');
const { t, ok, eq, has, hasNot, run, CARD, MARK, MASKED } = L;

const hi = function () { return L.chat([{ role: 'user', content: 'Hi ' + MARK }]); };
const BACKEND_HEADERS = { 'Set-Cookie': 'backend=lab-made-up', 'X-Backend-Trace': 'trace-7' };

module.exports = [
    t('allow: the reply goes on untouched: its status, reason, headers and bytes as the backend sent them', async function () {
        const reply = L.reply({ id: 'chatcmpl-1', object: 'chat.completion', model: 'm', choices: [{ index: 0, message: { role: 'assistant', content: 'Paris. ' + MARK }, finish_reason: 'stop' }] },
                              'application/json; charset=utf-8', 200, BACKEND_HEADERS);
        reply.reason = 'OK From Backend';
        const r = await run({ request: hi(), airs: ['allow-prompt', 'allow-prompt-response'], backend: reply });
        L.untouched(r, 'response'); L.passed(r);
        eq([r.client.status, r.client.reason], [200, 'OK From Backend']);
        eq(r.client.headersAsSent, Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, BACKEND_HEADERS));
        eq(r.client.text, reply.body);
        has(L.scanned(r, 'response'), 'Paris. ' + MARK);
    }),
    t('block: the reply is replaced (status, x-airs-* headers, body), Content-Encoding and the backend\'s headers removed, and no reject', async function () {
        await G.replyBlockNoReject();
    }),
    t('block: a Converse reply\'s refusal is a Converse reply, HTTP 200', async function () {
        const r = await run({ request: L.converse([L.cuser('Hi')]), airs: ['allow-prompt', 'block-dlp-response-masked'], backend: L.converseReply(L.REPLY_CARD) });
        L.noReject(r); L.refused(r, 'block'); eq(r.client.status, 200);
        has(L.json(r).output.message.content[0].text, L.REPLY_BLOCK_MSG); hasNot(r.client.text, CARD);
    }),
    t('block: a backend reply with an error status is replaced with the refusal\'s own status', async function () {
        // An MCP reply is scanned whatever its status; its refusal is a JSON-RPC answer with HTTP 200.
        const r = await run({ request: L.mcp('resources/read', { uri: 'file:///notes.txt' }, 5), api: { root: 'tools' }, airs: ['allow-prompt', 'block-dlp-response-masked'],
                              backend: L.reply({ jsonrpc: '2.0', id: 5, error: { code: -32603, message: 'internal error ' + CARD } }, 'application/json', 500, BACKEND_HEADERS) });
        L.noReject(r); L.refused(r, 'block'); eq([r.client.status, r.client.reason], [200, 'OK']); L.onlyAnswerHeaders(r);
        eq(L.json(r).id, 5); hasNot(r.client.text, CARD);
    }),
    t('mask: the masked copy is written into the reply, its Content-Type and the backend\'s headers kept, no reject', async function () {
        const r = await run({ request: hi(), airs: ['allow-prompt', 'block-dlp-response-masked'], params: { applyDlpMasking: 'true' },
                              backend: L.reply({ id: 'chatcmpl-1', object: 'chat.completion', model: 'm', choices: [{ index: 0, message: { role: 'assistant', content: L.REPLY_CARD }, finish_reason: 'stop' }] },
                                               'application/json; charset=utf-8', 200, BACKEND_HEADERS) });
        L.noReject(r); L.passed(r);
        eq(L.json(r).choices[0].message.content, 'The card on file is ' + MASKED + '.'); eq(L.json(r).id, 'chatcmpl-1');
        eq(r.client.headers['content-type'], 'application/json; charset=utf-8'); eq(r.client.headers['x-backend-trace'], 'trace-7');
        eq(r.client.status, 200); eq(L.line(r, 'response').masked, true);
        ok(r.ops.response.some(function (o) { return o.op === 'write'; }), 'no write');
    }),
    t('a gzip reply arrives inflated: its text is scanned, and an allow passes it as the gateway gave it', async function () {
        const plain = JSON.stringify({ id: 'chatcmpl-1', object: 'chat.completion', model: 'm', choices: [{ index: 0, message: { role: 'assistant', content: 'Zipped ' + MARK }, finish_reason: 'stop' }] });
        const r = await run({ request: hi(), airs: ['allow-prompt', 'allow-prompt-response'],
                              backend: { status: 200, headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' }, body: zlib.gzipSync(Buffer.from(plain, 'utf8')) } });
        has(L.scanned(r, 'response'), 'Zipped ' + MARK); L.untouched(r, 'response');
        eq(r.client.text, plain); eq(r.client.headers['content-encoding'], undefined);
    }),
    t('a reply whose encoding the gateway did not undo can\'t be read: withheld, the encoding gone with the rest', async function () {
        const r = await run({ request: hi(), airs: ['allow-prompt'],
                              backend: { status: 200, headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'br' }, body: Buffer.from([0x1b, 0x2a, 0x00, 0xf8, 0x8d]) } });
        L.noReject(r); L.refused(r, 'refused'); eq(r.client.headers['content-encoding'], undefined); L.onlyAnswerHeaders(r);
        eq(L.callsOn(r, 'response').length, 0);
    }),
    t('an LLM reply outside 2xx passes unscanned, with its own status and reason', async function () {
        const r = await run({ request: hi(), airs: ['allow-prompt'], backend: { status: 429, reason: 'Too Many Requests', headers: { 'Content-Type': 'application/json', 'Retry-After': '3' }, body: '{"error":{"message":"slow down"}}' } });
        L.untouched(r, 'response'); eq([r.client.status, r.client.reason], [429, 'Too Many Requests']); eq(r.client.headers['retry-after'], '3');
        eq(L.callsOn(r, 'response').length, 0);
    }),
    t('monitor mode: a blocked reply changes nothing for the client; the log line says what would have happened', async function () {
        const reply = L.chatReply(L.REPLY_CARD);
        const r = await run({ request: hi(), airs: ['allow-prompt', 'block-dlp-response-masked'], params: { enforcementMode: 'monitor' }, backend: reply });
        L.untouched(r, 'response'); eq(r.client.text, reply.body); eq(r.client.status, 200);
        const line = L.line(r, 'response');
        eq([line.outcome, line.route], ['monitored_block', 'pass']); has(line.note, 'monitor mode, not enforced: ' + L.REPLY_BLOCK_MSG);
    }),
    t('a reply with no body passes as sent: the step sees no Content-Length on a reply (measured, M16) and reads it whole, so an empty buffer is a reply with no body: an empty 200 on a chat and a Converse path, with or without Content-Length: 0 from the backend, 204 and 202 too, in enforce and monitor mode with no gap logged', async function () {
        await G.emptyReplyPasses();
        for (const mode of ['enforce', 'monitor']) {
            for (const request of [hi(), L.converse([L.cuser('Hi ' + MARK)])]) {
                for (const backend of [{ status: 200, headers: { 'Content-Type': 'application/json', 'Content-Length': '0' }, body: '' }, { status: 200, headers: {}, body: '' },
                                       { status: 204, headers: {}, body: '' }, { status: 202, headers: { 'Content-Length': '0' }, body: '' }]) {
                    const r = await run({ request: request, airs: ['allow-prompt'], params: { enforcementMode: mode }, backend: backend });
                    const what = mode + ' ' + request.uri + ' ' + backend.status;
                    L.passed(r); L.untouched(r, 'response'); eq([r.client.status, r.client.text], [backend.status, ''], what);
                    eq(L.callsOn(r, 'response').length, 0, what);
                    eq(L.line(r, 'response').outcome, '', what); eq(L.line(r, 'response').note, 'a reply with no body passes', what);
                }
            }
        }
    })
];
