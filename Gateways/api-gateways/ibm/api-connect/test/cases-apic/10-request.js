'use strict';
/*
 * The request step (before the API's invoke): an allow leaves the message untouched; a block removes every header the
 * message held (the client's own, until the invoke), writes the answer in the client's format with x-airs-* headers and
 * rejects with PrismaAIRSBlock, so the invoke is skipped; a mask rewrites the body; monitor mode changes nothing;
 * blockAnswer=error gives a global pre-flow's answer an error status.
 */
const zlib = require('zlib');
const L = require('./_lib');
const G = require('./_guards');
const { t, ok, eq, has, hasNot, run, P, CARD, MARK, MASKED } = L;

const hello = function (headers) { return L.chat([{ role: 'user', content: 'What is the capital of France? ' + MARK }], {}, headers); };
const storeCard = function (headers) { return L.chat([{ role: 'user', content: L.STORE_CARD }], {}, headers); };

module.exports = [
    t('allow: the message goes on untouched (no write, no header set, no status), the client\'s headers but Accept-Encoding, and the body, as sent', async function () {
        const q = L.withClientHeaders(hello());
        const r = await run({ request: q, airs: ['allow-prompt'], legs: ['request'] });
        L.untouched(r, 'request');
        const b = L.backendOf(r);
        eq(b.text, q.body);
        const sent = r.txn.request.headers.object(); delete sent['Accept-Encoding'];
        eq(b.headersAsSent, sent, 'the headers that reached the backend');
        eq(b.headers.authorization, L.AUTH); eq(b.headers['accept-encoding'], undefined);
        eq(r.calls.length, 1); L.scanCall(r.calls[0]);
        has(L.textOfScan(r.calls[0].json), 'What is the capital of France? ' + MARK);
    }),
    t('allow: the hand-off is stored in airs.state, pending first, then final (not pending, not answered)', async function () {
        const r = await run({ request: hello(), airs: ['allow-prompt'], legs: ['request'] });
        eq(r.varWrites.map(function (w) { return w.name; }), ['airs.state', 'airs.state']);
        eq(JSON.parse(r.varWrites[0].value).pending, true, 'the first write is pending');
        ok(typeof r.stateText === 'string', 'the hand-off is not JSON text');
        ok(r.state.pending !== true, 'the final hand-off is pending');
        eq([r.state.format, r.state.stream, r.state.answered, r.state.promptVerdict], ['openai-chat', 'none', false, 'allow']);
        hasNot(r.stateText, L.H.KEY); hasNot(r.stateText, L.H.PROFILE);
    }),
    t('block with an assembly catch: every request header removed first, the answer in the client\'s format with x-airs-* headers, reject PrismaAIRSBlock', async function () {
        await G.blockWithCatch();
    }),
    t('block without a catch: the client gets the answer\'s status, reason and headers in IBM\'s error JSON, and never its own Authorization', async function () {
        await G.blockWithoutCatch();
    }),
    t('block: the hand-off says answered, with the answer to pass on (status, type, headers, body)', async function () {
        const r = await run({ request: storeCard(), airs: ['block-dlp-prompt-masked'] });
        const s = r.state;
        eq([s.answered, s.answerStatus, s.answerType], [true, 200, 'application/json']);
        eq(s.answerHeaders['x-airs-kind'], 'block');
        eq(Buffer.from(s.answerBody, 'base64').toString('utf8'), r.client.text);
    }),
    t('block in an Anthropic client\'s format, and in Bedrock Converse\'s', async function () {
        let r = await run({ request: L.anthropic([{ role: 'user', content: L.STORE_CARD }]), airs: ['block-dlp-prompt-masked'] });
        L.rejectedOnce(r); eq(L.json(r).type, 'message'); has(L.saidBy(r, 'anthropic'), L.BLOCK_MSG); L.onlyAnswerHeaders(r);
        r = await run({ request: L.converse([L.cuser(L.STORE_CARD)]), airs: ['block-dlp-prompt-masked'] });
        L.rejectedOnce(r); has(L.json(r).output.message.content[0].text, L.BLOCK_MSG); eq(r.backend, null);
    }),
    t('a request that goes on leaves Accept-Encoding behind, so no reply comes back in an encoding the step can\'t read; monitor mode too', async function () { await G.acceptEncoding(); }),
    t('an offer of HTTP/2 over plain HTTP (Upgrade: h2c, as Java\'s own HTTP client sends) is scanned, and goes on without the offer', async function () { await G.h2cOffer(); }),
    t('mask: the body is rewritten, its Content-Type kept, Accept-Encoding removed; the other headers go on', async function () {
        const r = await G.maskDropsAcceptEncoding();
        eq(r.state.promptVerdict, 'mask'); eq(L.line(r, 'request').masked, true);
        hasNot(r.backend.text, CARD);
    }),
    t('mask: a known format sent with no Content-Type goes on as application/json (a write keeps the message\'s type: none)', async function () {
        await G.maskSetsJsonType();
    }),
    t('mask: a request with a Content-Type keeps its own, other headers untouched', async function () {
        const q = L.withClientHeaders(storeCard({ 'Content-Type': 'application/json' }));
        const r = await run({ request: q, airs: ['block-dlp-prompt-masked'], params: { applyDlpMasking: 'true' }, legs: ['request'] });
        const b = L.backendOf(r);
        eq(b.headers['content-type'], 'application/json'); eq(b.headers.cookie, 'session=lab-made-up-cookie'); eq(b.headers['x-request-id'], 'client-chosen-id-42');
        eq(b.headers['accept-encoding'], undefined);
        has(b.text, MASKED);
        eq(r.ops.request.filter(function (o) { return o.op === 'header.remove'; }).map(function (o) { return o.name; }), ['Accept-Encoding']);
    }),
    t('monitor mode: a block changes nothing for the client; the log line says what would have happened', async function () {
        const q = L.withClientHeaders(storeCard());
        const r = await run({ request: q, airs: ['block-dlp-prompt-masked'], params: { enforcementMode: 'monitor' }, legs: ['request'] });
        L.untouched(r, 'request');
        eq(L.backendOf(r).text, q.body);
        const ls = L.lines(r, 'request');
        eq(ls.length, 1); eq(ls[0].level, 'warn');
        eq([ls[0].json.mode, ls[0].json.outcome, ls[0].json.route], ['monitor', 'monitored_block', 'pass']);
        has(ls[0].json.note, 'monitor mode, not enforced: ' + L.BLOCK_MSG);
    }),
    t('monitor mode: a mask is not applied, and a scan failure passes, both logged', async function () {
        let r = await run({ request: storeCard(), airs: [L.asAllow('block-dlp-prompt-masked')], params: { enforcementMode: 'monitor' }, legs: ['request'] });
        L.untouched(r, 'request'); eq(L.line(r, 'request').outcome, 'mask_not_applied');
        r = await run({ request: hello(), airs: [{ timeout: true }], params: { enforcementMode: 'monitor' }, legs: ['request'] });
        L.untouched(r, 'request'); eq(L.line(r, 'request').outcome, 'failed_open'); L.backendOf(r);
    }),
    t('blockAnswer=error: a 2xx refusal in the client\'s format becomes 403', async function () {
        const r = await run({ request: storeCard(), airs: ['block-dlp-prompt-masked'], params: { blockAnswer: 'error' } });
        L.rejectedOnce(r); eq([r.client.status, r.client.reason], [403, 'Forbidden']); L.refused(r, 'block');
        has(L.said(L.json(r)), L.BLOCK_MSG);
    }),
    t('blockAnswer=error: a scan failure and a configuration refusal become 503', async function () {
        let r = await run({ request: hello(), airs: [{ timeout: true }], params: { blockAnswer: 'error' } });
        L.refused(r, 'failure'); eq([r.client.status, r.client.reason], [503, 'Service Unavailable']);
        r = await run({ request: hello(), airs: [], api: { properties: {} }, params: { blockAnswer: 'error' } });
        L.refused(r, 'config'); eq(r.client.status, 503); eq(r.calls.length, 0);
    }),
    t('blockAnswer=error: a status that is already an error stays (the MCP GET\'s 405)', async function () {
        const r = await run({ request: L.get('/mcp', { Accept: 'text/event-stream' }), api: { root: 'tools' }, airs: [], params: { blockAnswer: 'error' } });
        eq([r.client.status, r.client.reason], [405, 'Method Not Allowed']); eq(r.client.headers.allow, 'POST, DELETE');
    }),
    t('blockAnswer=error in a global pre-flow with no catch: 403 in IBM\'s error JSON, and none of the client\'s headers', async function () {
        await G.preflowBlockAnswerError();
    }),
    t('the pre-flow trap (a pre-flow that catches its own block lets the API run): the backend gets the answer as written, never the prompt or the client\'s headers', async function () {
        const q = L.withClientHeaders(storeCard());
        const r = await run({ request: q, airs: ['block-dlp-prompt-masked'], onReject: 'preflow-catch', legs: ['request'] });
        ok(r.trap, 'the API did not run'); L.rejectedOnce(r);
        const b = L.backendOf(r);
        hasNot(b.text, CARD); has(b.text, L.BLOCK_MSG);
        L.noClientHeaders(b.headers, 'the backend\'s request');
        eq(b.headers['x-airs-blocked'], 'true');
    }),
    t('a gzip request arrives compressed: it can\'t be inspected, so it is refused, never forwarded', async function () {
        const body = zlib.gzipSync(Buffer.from(JSON.stringify({ model: 'm', messages: [{ role: 'user', content: L.STORE_CARD }] }), 'utf8'));
        const r = await run({ request: L.req(P.chat, body, { 'Content-Encoding': 'gzip' }), airs: [] });
        L.rejectedOnce(r); L.refused(r, 'refused'); has(L.said(L.json(r)), 'its body is compressed'); eq(r.calls.length, 0); eq(r.backend, null);
    }),
    t('member names that differ only by case are duplicate keys (messages and Messages; me\u017F\u017Fages with U+017F): refused before any scan, never forwarded', async function () {
        for (const second of ['Messages', 'me\u017F\u017Fages']) {
            const body = '{"model":"m","messages":[{"role":"user","content":"hello"}],"' + second + '":[{"role":"user","content":"' + MARK + ' card ' + CARD + '"}]}';
            const r = await run({ request: L.req(P.chat, body), airs: [] });
            L.rejectedOnce(r); L.refused(r, 'refused'); has(L.said(L.json(r)), 'it has duplicate JSON keys'); eq(r.calls.length, 0); eq(r.backend, null);
        }
    }),
    t('a member the readers read, present only in another letter case (Content; me\u017F\u017Fages has no exact twin either), is refused before any scan, never forwarded', async function () {
        for (const [body, name] of [['{"model":"m","messages":[{"role":"user","content":"hello"},{"role":"user","Content":"' + MARK + ' card ' + CARD + '"}]}', 'Content'],
                                    ['{"model":"m","me\u017F\u017Fages":[{"role":"user","content":"' + MARK + ' card ' + CARD + '"}]}', 'me\\u017f\\u017fages']]) {
            const r = await run({ request: L.req(P.chat, body), airs: [] });
            L.rejectedOnce(r); L.refused(r, 'refused'); has(L.said(L.json(r)), 'a member name differs only in letter case: ' + name); eq(r.calls.length, 0); eq(r.backend, null);
        }
    }),
    t('a request whose headers declare a body that never arrived is refused (it could not be read), not passed as empty', async function () {
        const r = await run({ request: { method: 'POST', uri: P.chat, headers: { 'Content-Type': 'application/json', 'Content-Length': '120' }, body: '', exactHeaders: true }, airs: [] });
        eq(r.noBodyObject.request, true);
        L.rejectedOnce(r); L.refused(r, 'refused'); has(L.said(L.json(r)), 'its body could not be read');
    }),
    t('a GET with no body to an LLM API passes unscanned and untouched', async function () {
        const r = await run({ request: L.get('/v1/models'), airs: [], legs: ['request'] });
        L.untouched(r, 'request'); eq(r.calls.length, 0); L.backendOf(r);
        eq(L.line(r, 'request').note, 'a request with no body passes');
    }),
    t('a body the headers do not declare (a chunked request, or one an earlier step wrote) is read as it is: scanned and blocked, or refused at a path the core does not read', async function () {
        await G.undeclaredBody();
    }),
    t('blockAnswer that names neither form is refused as config, with an error status', async function () {
        await G.blockAnswerChecked();
    }),
];
