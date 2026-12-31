'use strict';
/*
 * Failures. Prisma AIRS unreachable, timing out or answering 5xx: with failOpen=false the step refuses (failure) in the
 * client's own format; with failOpen=true the message passes, as the core decides. Any exception inside the glue is
 * answered by the glue itself (the client-format failure, or the fixed 503): an exception that left the script would
 * give the platform's 500, which echoes the client's headers before the invoke (every run here checks none leaves).
 * And the platform failing under the glue: a body that can't be read, a body or header write that throws.
 */
const L = require('./_lib');
const G = require('./_guards');
const { t, ok, eq, has, hasNot, run, CARD, MARK } = L;

const hi = function (headers) { return L.chat([{ role: 'user', content: 'Hi ' + MARK }], {}, headers); };
const FAILURES = [{ refused: true }, { timeout: true }, { status: 503, body: '{"error":"upstream"}' }, { status: 500, body: '' }];
// The failure refusal on the request step, in the chat client's format: the core's words for a scan that failed, the
// fixed words (the core's BACKSTOP) for a step of the glue that stopped.
function requestFailure(r, words) {
    words = words || L.REQ_FAILURE;
    L.rejectedOnce(r, words); L.refused(r, 'failure'); eq(r.backend, null, 'the backend was called');
    eq(L.json(r).object, 'chat.completion'); eq(L.said(L.json(r)), words);
}

module.exports = [
    t('Prisma AIRS unreachable, timing out or answering 5xx, failOpen=false: a failure refusal in the client\'s format', async function () {
        for (const a of FAILURES) {
            const r = await run({ request: L.withClientHeaders(hi()), airs: [a] });
            requestFailure(r); L.noClientHeaders(r.client.headers);
        }
    }),
    t('the same failures with failOpen=true: the request passes, untouched', async function () {
        for (const a of FAILURES) {
            const q = hi();
            const r = await run({ request: q, airs: [a], params: { failOpen: 'true' }, legs: ['request'] });
            L.untouched(r, 'request'); eq(L.backendOf(r).text, q.body);
            has(L.line(r, 'request').note, 'failed open');
        }
    }),
    t('on the response step: failOpen=false withholds the reply (failure, no reject); failOpen=true passes it', async function () {
        let r = await run({ request: hi(), airs: ['allow-prompt', { timeout: true }], backend: L.chatReply('Paris. ' + MARK) });
        L.noReject(r); L.refused(r, 'failure'); eq(L.said(L.json(r)), L.REPLY_FAILURE); hasNot(r.client.text, 'Paris.');
        const reply = L.chatReply('Paris. ' + MARK);
        r = await run({ request: hi(), airs: ['allow-prompt', { refused: true }], params: { failOpen: 'true' }, backend: reply });
        L.untouched(r, 'response'); eq(r.client.text, reply.body);
    }),
    t('a 400 about the profile ("AI Profile not found", read with readAsBuffer) refuses as config naming currentProfile, even with failOpen and onScanError=allow', async function () {
        const r = await run({ request: L.withClientHeaders(hi()), airs: [{ status: 400, body: '{"error":{"message":"AI Profile not found"}}' }], params: { failOpen: 'true', onScanError: 'allow' } });
        L.rejectedOnce(r); L.refused(r, 'config'); eq(r.backend, null);
        eq(L.said(L.json(r)), 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: currentProfile.');
        L.noClientHeaders(r.client.headers);
    }),
    t('an answer whose body can\'t be read, and a call that can\'t be made, are failures too', async function () {
        requestFailure(await run({ request: hi(), airs: [{ status: 200, body: '{"action":"allow"}', bodyFails: true }] }));
        requestFailure(await run({ request: hi(), airs: [{ throws: true }] }));
    }),
    t('an exception inside the glue (the core\'s requestLeg throws): the client-format failure, logged, never an exception leaving the step', async function () {
        const r = await run({ request: L.withClientHeaders(hi()), airs: [], modules: L.throwing('airs-core', ['requestLeg']) });
        eq(r.uncaught, null); requestFailure(r, L.GLUE_FAILURE); L.noClientHeaders(r.client.headers);
        const line = L.line(r, 'request');
        eq([line.outcome, line.kind, line.format], ['failure', 'failure', 'openai-chat']); has(line.note, 'the request step stopped (TypeError)');
    }),
    t('an exception that also stops the failure answer (requestLeg and detect throw): the fixed 503', async function () {
        const r = await run({ request: L.withClientHeaders(hi()), airs: [], modules: L.throwing('airs-core', ['requestLeg', 'detect']) });
        eq(r.uncaught, null); L.rejectedOnce(r);
        eq([r.client.status, r.client.reason, r.client.text], [503, 'Service Unavailable', L.CORE.BACKSTOP.body]);
        L.noClientHeaders(r.client.headers); L.refused(r, 'failure');
    }),
    t('an exception before anything is read (the settings can\'t be made): the fixed 503, no exception leaving the step', async function () {
        await G.neverThrows();
    }),
    t('an exception on the response step (the core\'s responseLeg throws): the reply withheld, in the client\'s format, no reject', async function () {
        const r = await run({ request: hi(), airs: ['allow-prompt'], backend: L.chatReply('Paris. ' + MARK), modules: L.throwing('airs-core', ['responseLeg']) });
        eq(r.uncaught, null); L.noReject(r); L.refused(r, 'failure');
        eq(L.json(r).object, 'chat.completion'); hasNot(r.client.text, 'Paris.');
        has(L.line(r, 'response').note, 'the response step stopped (TypeError)');
    }),
    t('an exception reading a stream (the codec\'s assembleReply throws): the failure in the client\'s stream kind', async function () {
        const r = await run({ request: L.anthropic([{ role: 'user', content: 'Say hi.' }], { stream: true }), airs: ['allow-prompt'], backend: { sse: 'anthropic/plain' },
                              modules: L.throwing('airs-streams', ['assembleReply']) });
        eq(r.uncaught, null); L.noReject(r); L.refused(r, 'failure');
        eq(r.client.headers['content-type'], 'text/event-stream'); eq(L.saidBy(r, 'anthropic'), L.GLUE_FAILURE);
    }),
    t('monitor mode: an exception after the body was read lets the request go on unchanged, logged as failed_open', async function () {
        const q = hi();
        const r = await run({ request: q, airs: [], params: { enforcementMode: 'monitor' }, legs: ['request'], modules: L.throwing('airs-core', ['requestLeg']) });
        L.untouched(r, 'request'); eq(L.backendOf(r).text, q.body); eq(L.line(r, 'request').outcome, 'failed_open');
    }),
    t('a request body that can\'t be read (one was declared): a failure refusal; nothing reaches the backend', async function () {
        const r = await run({ request: hi(), airs: [], faults: { request: ['readAsBuffer'] } });
        requestFailure(r, L.GLUE_FAILURE); eq(r.calls.length, 0);
    }),
    t('a global post-flow whose read of the answer fails after a request block: the block is written again, not the failure', async function () {
        const q = L.chat([{ role: 'user', content: L.STORE_CARD }]);
        const blockedOnly = await run({ request: q, airs: ['block-dlp-prompt-masked'] });
        const r = await run({ request: q, airs: ['block-dlp-prompt-masked'], afterBlock: 'postflow', faults: { response: ['readAsBuffer'] } });
        // what is in the message can't be told, so the answer the request step stored is written over it
        L.rejectedOnce(r); eq(r.backend, null);
        eq([r.client.status, r.client.reason, r.client.headers, r.client.text], [blockedOnly.client.status, blockedOnly.client.reason, blockedOnly.client.headers, blockedOnly.client.text]);
        eq(L.line(r, 'response').note, 'the request leg answered');
    }),

    /* ---- a catch whose own steps answer: a block's answer passes as it is, any other reply is scanned ---- */
    t('after a block, a catch that calls another model: its reply is scanned like any other, without the blocked prompt, and blocked when Prisma AIRS blocks it', async function () {
        await G.anotherReplyScanned();
    }),
    t('... and passed unchanged when Prisma AIRS allows it, streamed or not', async function () {
        const q = L.chat([{ role: 'user', content: L.STORE_CARD }]);
        const fallback = L.chatReply('Paris. ' + MARK);
        let r = await run({ request: q, airs: ['block-dlp-prompt-masked', 'allow-prompt-response'], afterBlock: 'postflow', handler: fallback });
        eq(L.callsOn(r, 'response').length, 1); eq(r.ops.response, []); has(r.client.text, 'Paris. ' + MARK);
        r = await run({ request: L.chat([{ role: 'user', content: L.STORE_CARD }], { stream: true }), airs: ['block-dlp-prompt-masked', 'allow-prompt-response'], afterBlock: 'postflow', handler: { sse: 'openai/plain' } });
        eq(L.callsOn(r, 'response').length, 1); eq(L.callsOn(r, 'response')[0].json.contents[0].response, 'ready');
    }),

    /* ---- the platform failing under the glue: a write that throws: nothing reaches the backend,
     * and the reply never reaches the client. */
    t('WRITE-1: a block whose body.write throws is still answered (through context.set), and rejected: nothing reaches the backend', async function () {
        const r = await run({ request: L.withClientHeaders(L.chat([{ role: 'user', content: L.STORE_CARD }])), airs: ['block-dlp-prompt-masked'], faults: { request: ['write'] } });
        eq(r.backend, null, 'the blocked request reached the backend'); L.rejectedOnce(r);
        L.refused(r, 'block'); has(L.said(L.json(r)), L.BLOCK_MSG); L.noClientHeaders(r.client.headers);
    }),
    t('WRITE-2: a block that can\'t write any body (body.write and context.set throw) still rejects: nothing reaches the backend', async function () {
        const r = await run({ request: L.withClientHeaders(L.chat([{ role: 'user', content: L.STORE_CARD }])), airs: ['block-dlp-prompt-masked'], faults: { request: ['write', 'set-body'] } });
        eq(r.backend, null, 'the blocked request reached the backend'); L.rejectedOnce(r);
        L.noClientHeaders(r.client.headers);
    }),
    t('WRITE-3: a block whose header.set throws still rejects: nothing reaches the backend, no client header echoed', async function () {
        const r = await run({ request: L.withClientHeaders(L.chat([{ role: 'user', content: L.STORE_CARD }])), airs: ['block-dlp-prompt-masked'], faults: { request: ['header.set'] }, onReject: 'none' });
        eq(r.backend, null, 'the blocked request reached the backend'); L.rejectedOnce(r);
        L.noClientHeaders(r.client.headers); hasNot(r.client.text, CARD);
    }),
    t('WRITE-4: a mask whose body.write throws goes on masked (through context.set); one that can\'t be written at all is refused: the card never reaches the backend', async function () {
        let r = await run({ request: L.chat([{ role: 'user', content: L.STORE_CARD }]), airs: ['block-dlp-prompt-masked'], params: { applyDlpMasking: 'true' }, legs: ['request'], faults: { request: ['write'] } });
        L.noReject(r); has(L.backendOf(r).text, L.MASKED); hasNot(r.backend.text, CARD);
        r = await run({ request: L.chat([{ role: 'user', content: L.STORE_CARD }]), airs: ['block-dlp-prompt-masked'], params: { applyDlpMasking: 'true' }, faults: { request: ['write', 'set-body'] } });
        eq(r.backend, null, 'the unmasked request reached the backend'); L.rejectedOnce(r);
    }),
    t('WRITE-5: a reply block whose body.write throws still replaces the reply (through context.set): the blocked reply never reaches the client', async function () {
        const r = await run({ request: hi(), airs: ['allow-prompt', 'block-dlp-response-masked'], backend: L.chatReply(L.REPLY_CARD), faults: { response: ['write'] } });
        L.noReject(r); L.refused(r, 'block'); hasNot(r.client.text, CARD); has(L.said(L.json(r)), L.REPLY_BLOCK_MSG);
    }),
    t('WRITE-6: a reply block whose header.set throws still replaces the reply\'s body: the blocked reply never reaches the client', async function () {
        const r = await run({ request: hi(), airs: ['allow-prompt', 'block-dlp-response-masked'], backend: L.chatReply(L.REPLY_CARD), faults: { response: ['header.set'] } });
        L.noReject(r); hasNot(r.client.text, CARD);
        ok(r.ops.response.some(function (o) { return o.op === 'write' || o.op === 'set-body'; }), 'the reply\'s body was not replaced');
    }),
    t('a policy file that does not load, is empty or is cut short (the core or the stream codec): the fixed 503 of kind config, rejected; no exception, no client header', async function () {
        await G.installMissing();
    }),
    t('WRITE-7: a reply block that can\'t replace the body (body.write and context.set throw): the step ends with an exception, and the reply never reaches the client', async function () {
        await G.replyUnreplaceable();
    }),
    t('a reply that can\'t be read is refused as a failure, never passed as an empty reply', async function () {
        await G.replyReadError();
    }),
    t('a reply read as nothing at all (no error, not even an empty buffer) on a POST is refused, never passed on unscanned: only an empty buffer, or nothing for a HEAD, is a reply with no body', async function () {
        await G.nothingReadRefused();
    }),
];
