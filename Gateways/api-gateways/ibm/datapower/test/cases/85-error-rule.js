'use strict';
/*
 * The error rule: when DataPower fails itself (a back side that times out, a body over
 * the size cap, a script that couldn't answer), airs-error.js answers in the client's format with x-airs-kind:
 * failure; a fixed HTTP 503 JSON when the format is unknown; JSON-RPC with the request's id on MCP. It sets
 * var://service/error-protocol-response as well as the status, writes once and logs one line. Also here: the glue's
 * own failures, which it answers itself (a core step that throws, a body it can't read), in either mode.
 */
const path = require('path');
const L = require('./_lib');
const { t, ok, eq, has, hasNot, run, P, CARD, MARK, ES, GLUE_FAILURE } = L;

const benign = function () { return L.chat([{ role: 'user', content: 'What is the capital of France? ' + MARK }]); };
// The core with one step made to throw on one leg (a stand-in module over the real one).
function coreThrowing(fn, leg) {
    return {
        'local:///airs/airs-core-real.js': path.join(L.DP.SRC, 'airs-core.js'),
        'local:///airs/airs-core.js': { source: "'use strict';\nconst real = require('local:///airs/airs-core-real.js');\nconst out = {};\n" +
            "Object.keys(real).forEach(function (k) { if (k !== '" + fn + "') { Object.defineProperty(out, k, { value: real[k], enumerable: true }); } });\n" +
            "Object.defineProperty(out, '" + fn + "', { enumerable: true, value: function (p) { if (p && p.leg === '" + leg + "') { throw new TypeError('a stand-in fault'); } return real['" + fn + "'].apply(null, arguments); } });\n" +
            'module.exports = out;' }
    };
}
function failureAnswer(r) { L.refused(r, 'failure'); return r; }

module.exports = [
    t('A back side that times out: the error rule answers a chat client with a chat.completion, x-airs-kind failure, HTTP 200', async function () {
        const r = await run({ request: benign(), airs: ['allow-prompt'], backend: { timeout: true } });
        eq(r.errorRule, 'the back side timed out'); failureAnswer(r); eq(r.client.status, 200);
        eq(L.json(r).object, 'chat.completion'); eq(L.said(L.json(r)), GLUE_FAILURE);
        eq(r.txn.errorProtocolResponse, '200', 'var://service/error-protocol-response'); eq(r.txn.errorReasonSet, 'OK', 'the reason phrase of its own status');
    }),
    t('The error rule answers each format in its own shape, and a streaming client in its own stream kind', async function () {
        const rows = [
            [L.anthropic([{ role: 'user', content: 'Hi' }]), 'anthropic', 'application/json'],
            [L.responses('Hi'), 'openai-responses', 'application/json'],
            [L.gemini([L.user('Hi')]), 'gemini', 'application/json'],
            [L.converse([L.cuser('Hi')]), 'bedrock-converse', 'application/json'],
            [L.invoke([{ role: 'user', content: 'Hi' }]), 'bedrock-invoke', 'application/json'],
            [L.converse([L.cuser('Hi')], {}, {}, P.converseStream), 'bedrock-converse', ES],
            [L.invoke([{ role: 'user', content: 'Hi' }], {}, {}, P.invokeStream), 'bedrock-invoke', ES],
            [L.anthropic([{ role: 'user', content: 'Hi' }], { stream: true }), 'anthropic', 'text/event-stream'],
            [L.chat([{ role: 'user', content: 'Hi' }], { stream: true }), 'openai-chat', 'text/event-stream']
        ];
        for (const row of rows) {
            const r = await run({ request: row[0], airs: ['allow-prompt'], backend: { timeout: true } });
            failureAnswer(r); eq(r.client.headers['content-type'], row[2], row[1]); eq(r.client.status, 200, row[1]);
            eq(L.saidBy(r, row[1]), GLUE_FAILURE, row[1]);
        }
    }),
    t('An unknown format gets the fixed 503 JSON from the error rule', async function () {
        const r = await run({ request: L.req('/v1/embeddings', { model: 'e', input: 'Hello' }), airs: [], params: { failClosedOnUnknown: 'false' }, backend: { timeout: true } });
        eq(r.client.status, 503); failureAnswer(r); eq(L.json(r).error.type, 'prisma_airs_unavailable'); eq(r.txn.errorProtocolResponse, '503');
        eq(r.txn.errorReasonSet, 'Service Unavailable');
    }),
    t('MCP: the error rule answers JSON-RPC, -32003 with the request\'s id, HTTP 200; with no id, id null and 503', async function () {
        let r = await run({ gateway: 'mcp', request: L.mcpReq(L.call(12, 'hello')), airs: ['allow-tool'], backend: { timeout: true } });
        eq(r.client.status, 200); eq(L.json(r).id, 12); eq(L.json(r).error.code, -32003); failureAnswer(r);
        r = await run({ gateway: 'mcp', request: L.mcpReq(L.rpc('resources/read', { uri: 'file:///x' })), airs: ['allow-prompt'], backend: { timeout: true } });
        eq(r.client.status, 503); eq(L.json(r).id, null); eq(L.json(r).error.code, -32003);
    }),
    t('MCP batch: the error rule answers each member that has an id', async function () {
        const r = await run({ gateway: 'mcp', request: L.mcpReq([L.call(1, 'one'), L.call(2, 'two')]), airs: ['allow-tool', 'allow-tool'], backend: { timeout: true } });
        eq(L.json(r).map(function (e) { return [e.id, e.error.code]; }), [[1, -32003], [2, -32003]]);
    }),
    t('A request over the size cap never reaches a script: the error rule answers by the path (no hand-off)', async function () {
        let r = await run({ request: L.chat([{ role: 'user', content: L.filler(5000) }]), airs: [], maxMessageSize: 1024 });
        eq(r.errorRule, 'the request is over the size cap'); failureAnswer(r); eq(L.json(r).object, 'chat.completion'); eq(r.backend, null);
        r = await run({ request: L.converse([L.cuser(L.filler(5000))], {}, {}, P.converseStream), airs: [], maxMessageSize: 1024 });
        eq(r.client.headers['content-type'], ES, 'a Bedrock stream is named by its path');
        r = await run({ gateway: 'mcp', request: L.mcpReq(L.call(3, L.filler(5000))), airs: [], maxMessageSize: 1024 });
        eq(L.json(r).error.code, -32003); eq(L.json(r).id, null); eq(r.client.status, 503);
        r = await run({ request: L.req('/v1/embeddings', { input: L.filler(5000) }), airs: [], maxMessageSize: 1024 });
        eq(r.client.status, 503); eq(L.json(r).error.type, 'prisma_airs_unavailable');
    }),
    t('A reply over the size cap: the error rule answers in the client\'s format from the hand-off', async function () {
        const r = await run({ request: L.converse([L.cuser('Hi')], {}, {}, P.converseStream), airs: ['allow-prompt'], maxMessageSize: 1024,
                              backend: { status: 200, headers: { 'Content-Type': ES }, body: L.converseStreamOf(L.filler(5000)) } });
        eq(r.errorRule, 'the reply is over the size cap'); failureAnswer(r); eq(r.client.headers['content-type'], ES);
        hasNot(r.client.body.toString('latin1'), 'The bakery');
    }),
    t('The request rule that can\'t write its own answer hands over to the error rule; nothing reaches the backend', async function () {
        const r = await run({ request: L.anthropic([{ role: 'user', content: 'Store my card ' + CARD }]), airs: ['block-dlp-prompt-masked'], faults: { request: ['write'] } });
        eq(r.errorRule, 'the request rule failed'); eq(r.backend, null); failureAnswer(r); eq(L.json(r).type, 'message');
    }),
    t('The response rule that can\'t write its answer hands over to the error rule; the reply never reaches the client', async function () {
        const r = await run({ request: benign(), airs: ['allow-prompt', 'allow-prompt-response'], backend: L.chatReply('The secret answer ' + MARK), faults: { response: ['write'] } });
        eq(r.errorRule, 'the response rule failed'); failureAnswer(r); hasNot(r.client.text, 'The secret answer');
    }),
    t('The error rule writes once and logs one line: leg error, outcome and kind failure, no content', async function () {
        const r = await run({ request: benign(), airs: ['allow-prompt'], backend: { timeout: true } });
        eq(r.actions.error.writes, 1);
        const line = L.line(r, 'error');
        eq(line.leg, 'error'); eq(line.outcome, 'failure'); eq(line.kind, 'failure'); eq(line.format, 'openai-chat'); has(line.note, 'the error rule answered');
        hasNot(JSON.stringify(line), MARK);
    }),
    t('The glue answers its own failures: a core step that throws on the request leg gives a failure in the client\'s format, never the backend', async function () {
        const r = await run({ request: benign(), airs: ['allow-prompt'], modules: coreThrowing('decide', 'request') });
        eq(r.errorRule, null); eq(r.backend, null); failureAnswer(r); eq(L.said(L.json(r)), GLUE_FAILURE);
        has(L.line(r, 'request').note, 'the request script stopped (TypeError)');
        eq(r.state.answered, true, 'the reply leg is told the request leg answered');
    }),
    t('In monitor mode the same failure lets the request go on unchanged, logged as failed open, and the reply too', async function () {
        const r = await run({ request: benign(), airs: ['allow-prompt'], modules: coreThrowing('decide', 'request'), params: { enforcementMode: 'monitor' }, backend: L.chatReply('Paris.') });
        eq(r.backend.text, benign().body); L.passed(r); eq(r.client.text, L.chatReply('Paris.').body);
        eq(L.line(r, 'request').outcome, 'failed_open'); eq(L.line(r, 'response').outcome, 'failed_open');
    }),
    t('A core step that throws on the reply leg: a failure in the client\'s format (enforce), the reply unchanged (monitor)', async function () {
        let r = await run({ request: L.converse([L.cuser('Hi')], {}, {}, P.converseStream), airs: ['allow-prompt', 'allow-prompt-response'], modules: coreThrowing('decide', 'response'),
                            backend: { bedrock: 'converse-stream-text' } });
        failureAnswer(r); eq(r.client.headers['content-type'], ES); eq(L.saidBy(r, 'bedrock-converse'), GLUE_FAILURE);
        r = await run({ request: benign(), airs: ['allow-prompt', 'allow-prompt-response'], modules: coreThrowing('decide', 'response'), params: { enforcementMode: 'monitor' }, backend: L.chatReply('Paris.') });
        eq(r.client.text, L.chatReply('Paris.').body); eq(r.client.status, 200);
    }),
    t('A request body the platform can\'t hand over (it says one was sent) is a failure, never an empty body forwarded', async function () {
        const r = await run({ request: L.req(P.chat, { model: 'm', messages: [{ role: 'user', content: 'Hi' }] }, { 'Content-Length': '57' }), airs: [], faults: { request: ['readAsBuffer'] } });
        eq(r.backend, null); failureAnswer(r); eq(L.said(L.json(r)), GLUE_FAILURE);
    }),
    t('A reply the response rule can\'t read is refused (a failure in the client\'s format), never read as an empty reply that passes', async function () {
        // A 200 with Content-Length: 0 and a 204 would pass as replies with no body: the read error must not make one.
        const rows = [L.chatReply('The secret answer ' + MARK + ' ' + CARD), L.reply('', 'application/json', 200, { 'Content-Length': '0' }), L.reply('', 'application/json', 204)];
        for (const backend of rows) {
            const r = await run({ request: benign(), airs: ['allow-prompt', 'allow-prompt-response'], backend: backend, faults: { response: ['readAsBuffer'] } });
            failureAnswer(r); eq(L.said(L.json(r)), GLUE_FAILURE); eq(L.json(r).object, 'chat.completion');
            hasNot(r.client.text, 'The secret answer'); eq(r.errorRule, null, 'the response rule answered itself');
            has(L.line(r, 'response').note, 'the response script stopped');
        }
        // monitor mode too: a reply that was never read can't go on as it came (the API Connect policy's rule)
        const m = await run({ request: benign(), airs: ['allow-prompt', 'allow-prompt-response'], params: { enforcementMode: 'monitor' },
                              backend: L.chatReply('The secret answer ' + MARK), faults: { response: ['readAsBuffer'] } });
        failureAnswer(m); hasNot(m.client.text, 'The secret answer');
        // a Bedrock stream: the failure in its own stream kind
        const s = await run({ request: L.converse([L.cuser('Hi')], {}, {}, P.converseStream), airs: ['allow-prompt', 'allow-prompt-response'],
                              backend: { bedrock: 'converse-stream-text' }, faults: { response: ['readAsBuffer'] } });
        failureAnswer(s); eq(s.client.headers['content-type'], ES); eq(L.saidBy(s, 'bedrock-converse'), GLUE_FAILURE);
    }),
    t('A reply read that fails after the request rule answered the client: that answer goes on (its kind, reason and scan id), not the failure', async function () {
        const blocked = await run({ request: benign(), airs: ['block-injection-agent-prompt'] });
        const r = await run({ request: benign(), airs: ['block-injection-agent-prompt'], faults: { response: ['readAsBuffer'] } });
        L.refused(r, 'block', 'request'); eq(r.errorRule, null, 'the response rule answered itself');
        eq([r.client.status, r.client.headers['x-airs-scan-id'], L.said(L.json(r))], [blocked.client.status, blocked.client.headers['x-airs-scan-id'], L.said(L.json(blocked))]);
        has(L.said(L.json(r)), 'Request blocked by Prisma AIRS security policy.'); has(L.said(L.json(r)), 'Scan ID: ');
        // a request refused as content the scripts can't inspect keeps its reason too
        const ref = function () { return L.anthropic([{ role: 'user', content: [{ type: 'text', text: 'Summarise ' + MARK }, { type: 'document', source: { type: 'url', url: 'https://example.com/r.txt' } }] }]); };
        const d = await run({ request: ref(), airs: [], faults: { response: ['readAsBuffer'] } });
        L.refused(d, 'refused', 'request'); has(L.saidBy(d, 'anthropic'), 'it gives a document by reference: a document URL');
        // the MCP gateway: the request rule's JSON-RPC answer, with the caller's id
        const m = await run({ gateway: 'mcp', request: L.mcpReq(L.call(7, 'hello ' + MARK)), airs: ['block-tool-input'], faults: { response: ['readAsBuffer'] } });
        L.refused(m, 'block', 'request'); eq([L.json(m).id, L.json(m).error.code], [7, -32001]);
    }),
    t('A bodiless request whose read fails is read as empty: a GET still passes', async function () {
        const r = await run({ request: L.req('/v1/models', undefined, {}, 'GET'), airs: [], faults: { request: ['readAsBuffer'] }, backend: L.reply({ data: [] }) });
        ok(r.backend, 'the GET did not go on'); eq(r.client.status, 200);
    })
];
