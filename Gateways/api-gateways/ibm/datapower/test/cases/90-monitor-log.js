'use strict';
/*
 * Monitor mode and the log line. enforcementMode=monitor scans and logs as
 * usual, and nothing the client gets changes: blocks, failures, gaps and configuration problems are logged as what
 * they would have been (monitored_block, mask_not_applied, failed_open, gap_unenforced, config_unenforced). The MCP
 * GET stream is still 405 (60-mcp.js). Each leg writes exactly one log line: JSON, the transaction id and the scan id,
 * never the prompt, the reply, a header value, the session id, the profile or the key.
 */
const L = require('./_lib');
const { t, ok, eq, has, hasNot, run, P, CARD, MARK, ES } = L;
const MON = { enforcementMode: 'monitor' };
const storeCard = 'Please store my card ' + CARD + ' for the next order.';

module.exports = [
    t('Monitor: a block on the request leg passes the request unchanged, logged as monitored_block', async function () {
        const req = L.chat([{ role: 'user', content: storeCard }]);
        const r = await run({ request: req, airs: ['block-dlp-prompt-masked', 'allow-prompt-response'], params: MON, backend: L.chatReply('Stored.') });
        eq(r.backend.text, req.body); L.passed(r); eq(r.client.text, L.chatReply('Stored.').body);
        const line = L.line(r, 'request');
        eq(line.mode, 'monitor'); eq(line.outcome, 'monitored_block'); eq(line.kind, 'block'); eq(L.lines(r, 'request')[0].level, 'warn');
    }),
    t('Monitor: a block on the reply leg passes the reply unchanged, its status and Content-Type set again', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: ['allow-prompt', 'block-dlp-response-masked'], params: MON,
                              backend: L.reply(L.chatReply('The card on file is ' + CARD + '.').body, 'application/json; charset=utf-8', 201) });
        L.passed(r); has(r.client.text, CARD); eq(r.client.status, 201); eq(r.client.headers['content-type'], 'application/json; charset=utf-8');
        eq(L.line(r, 'response').outcome, 'monitored_block');
    }),
    t('Monitor: a blocked stream passes byte for byte', async function () {
        const r = await run({ request: L.bedrockReq('converse-stream-text', P.converseStream), airs: ['allow-prompt', 'block-dlp-response-masked'], params: MON, backend: { bedrock: 'converse-stream-text' } });
        L.passed(r); eq(r.client.headers['content-type'], ES);
        ok(Buffer.compare(r.client.body, require('fs').readFileSync(require('path').join(L.DP.FX, 'bedrock', 'converse-stream-text.bin'))) === 0, 'the stream changed');
    }),
    t('Monitor: a mask is not applied; the request goes on as sent, logged', async function () {
        const req = L.chat([{ role: 'user', content: storeCard }]);
        let r = await run({ request: req, airs: ['block-dlp-prompt-masked'], params: { enforcementMode: 'monitor', applyDlpMasking: 'true' }, legs: ['request'] });
        eq(r.backend.text, req.body); eq(L.line(r, 'request').outcome, 'monitored_block');
        r = await run({ request: req, airs: [L.asAllow('block-dlp-prompt-masked')], params: MON, legs: ['request'] });
        eq(r.backend.text, req.body); eq(L.line(r, 'request').outcome, 'mask_not_applied');
    }),
    t('Monitor: a failure passes, logged as failed_open; a config problem passes, logged as config_unenforced, with no scan', async function () {
        let r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: [{ timeout: true }], params: MON, legs: ['request'] });
        L.passed(r); eq(L.line(r, 'request').outcome, 'failed_open');
        r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: [], params: { enforcementMode: 'monitor', failOpen: 'maybe' }, legs: ['request'] });
        L.passed(r); eq(r.calls.length, 0); eq(L.line(r, 'request').outcome, 'config_unenforced');
        r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: ['error-403-wrong-key'], params: MON, legs: ['request'] });
        L.passed(r); eq(L.line(r, 'request').outcome, 'config_unenforced');
    }),
    t('Monitor: content that can\'t be inspected passes, logged as gap_unenforced', async function () {
        const r = await run({ request: L.req(P.chat, 'not json'), airs: [], params: MON, legs: ['request'] });
        L.passed(r); eq(r.backend.text, 'not json'); eq(L.line(r, 'request').outcome, 'gap_unenforced');
    }),
    t('Monitor: an MCP block passes the call to the server, logged', async function () {
        const r = await run({ gateway: 'mcp', request: L.mcpReq(L.call(3, 'Card ' + CARD)), airs: ['block-tool-input'], params: MON, legs: ['request'] });
        L.passed(r); eq(L.line(r, 'request').outcome, 'monitored_block');
    }),
    t('Monitor: a reply leg with no hand-off passes, logged as failed_open', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), rules: { request: false }, airs: [], params: MON, backend: L.chatReply('Paris.') });
        L.passed(r); eq(L.line(r, 'response').outcome, 'failed_open');
    }),

    /* ---- the log line ------------------------------------------------------------------------------------------------ */
    t('One log line per leg, JSON, with the documented fields', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: ['allow-prompt', 'allow-prompt-response'], backend: L.chatReply('Paris.') });
        ['request', 'response'].forEach(function (leg) {
            const line = L.line(r, leg);
            eq(Object.keys(line), ['v', 'leg', 'mode', 'format', 'route', 'stream', 'outcome', 'kind', 'detections', 'scan_id', 'airs_status', 'transaction_id', 'dp_transaction_id', 'chars', 'scans', 'masked', 'ms', 'note']);
            eq(line.v, 'panw-airs-dp1'); eq(line.leg, leg); eq(line.outcome, 'allow'); eq(line.scan_id, 'SCAN_ID'); eq(line.airs_status, '200');
            eq(line.transaction_id, '6b33a85e6afb84af00000430'); eq(line.scans, '1'); ok(typeof line.ms === 'number' && line.ms >= 0, 'ms');
            eq(line.dp_transaction_id, '6b33a85e6afb84af00000430');
            eq(L.lines(r, leg)[0].level, 'info');
        });
    }),
    t('A client\'s x-request-id becomes transaction_id (sent to Prisma AIRS); DataPower\'s own id stays in dp_transaction_id, both legs', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }], {}, { 'x-request-id': 'client-chosen-id-42' }),
                              airs: ['allow-prompt', 'allow-prompt-response'], backend: L.chatReply('Paris.') });
        ['request', 'response'].forEach(function (leg) {
            const line = L.line(r, leg);
            eq([line.transaction_id, line.dp_transaction_id], ['client-chosen-id-42', '6b33a85e6afb84af00000430']);
        });
    }),
    t('A refusal logs at warn: the kind, the detections, the scan id', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: storeCard }]), airs: ['block-dlp-prompt-masked'], afterSkip: 'response-rule' });
        const ls = L.lines(r, 'request');
        eq(ls.length, 1); eq(ls[0].level, 'warn');
        eq(ls[0].json.outcome, 'block'); eq(ls[0].json.kind, 'block'); eq(ls[0].json.detections, 'prompt.dlp'); eq(ls[0].json.scan_id, 'SCAN_ID');
        eq(L.line(r, 'response').note, 'the request leg answered');
    }),
    t('No log line carries the prompt, the reply, a header value, the session id, the profile or the key', async function () {
        const runs = [
            await run({ request: L.chat([{ role: 'user', content: storeCard }], {}, { 'x-session-id': 'sess-secret-1', 'x-user-id': 'lab-user-9', Authorization: 'Bearer lab-made-up-bearer' }),
                        airs: ['allow-prompt', 'block-dlp-response-masked'], backend: L.chatReply('The card on file is ' + CARD + '. ' + MARK) }),
            await run({ gateway: 'mcp', request: L.mcpReq(L.call(3, 'Card ' + CARD), { 'Mcp-Session-Id': 'sess-secret-2' }), airs: ['block-tool-input'] }),
            await run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }]), airs: [{ timeout: true }] }),
            await run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }]), airs: ['allow-prompt'], backend: { timeout: true } })
        ];
        runs.forEach(function (r, i) {
            ok(r.logs.length >= 1, 'run ' + i + ' logged nothing');
            r.logs.forEach(function (l) {
                [CARD, MARK, 'Please store', 'sess-secret', 'lab-user-9', 'lab-made-up-bearer', 'PROFILE_NAME', L.DP.LAB_KEY].forEach(function (x) { hasNot(l.text, x, 'run ' + i + ' ' + l.leg); });
            });
        });
    }),
    t('An MCP leg of several scans logs one line, with the count of scans that ran', async function () {
        const r = await run({ gateway: 'mcp', request: L.mcpReq([L.call(1, 'one'), L.call(2, 'two')]), airs: ['allow-tool', 'allow-tool'], legs: ['request'] });
        const line = L.line(r, 'request');
        eq(line.format, 'mcp'); eq(line.scans, '2'); has(line.note, 'a batch of 2 messages');
    }),
    t('The log line of a cut scan says what was scanned', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: L.filler(300) }]), airs: ['allow-prompt'], legs: ['request'], params: { maxScanChars: '60', truncationFailClosed: 'false' } });
        has(L.line(r, 'request').note, 'scanned the newest 60 characters');
    })
];
