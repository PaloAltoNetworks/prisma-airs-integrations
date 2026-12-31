'use strict';
/*
 * The platform rules (measured on DataPower, VERIFICATION.md): bodies whole, Content-Type and status set on every path,
 * skipBackside for request-leg refusals, the hand-off context, the scan call (urlopen with airs-tls, a time limit, no
 * key in the script), and what reaches the backend. The first cases check the harness itself against the measured
 * traps, with stand-in scripts that skip a rule the glue keeps.
 */
const zlib = require('zlib');
const L = require('./_lib');
const { t, ok, eq, has, hasNot, run, P, MARK, CARD, MODEL_ID } = L;

const benign = function () { return L.chat([{ role: 'user', content: 'What is the capital of France? ' + MARK }]); };
const both = ['allow-prompt', 'allow-prompt-response'];
function stand(source) { return { source: "'use strict';\n" + source }; }

module.exports = [
    /* ---- the harness reproduces the measured traps ------------------------------------------------------------ */
    t('harness: a write that sets no Content-Type sends binary/octet-stream to the backend (L5)', async function () {
        const r = await run({ request: benign(), legs: ['request'],
                              modules: { 'local:///airs/airs-request.js': stand('session.input.readAsBuffer(function (e, b) { session.output.write(b); });') } });
        eq(r.backend.headers['content-type'], 'binary/octet-stream');
    }),
    t('harness: a reply leg that sets no status turns a backend 404 into 200 (L14)', async function () {
        const r = await run({ request: benign(), backend: L.reply({ error: 'not found' }, 'application/json', 404),
                              modules: { 'local:///airs/airs-request.js': stand("const hm = require('header-metadata'); session.input.readAsBuffer(function (e, b) { hm.current.set('Content-Type', 'application/json'); session.output.write(b); });"),
                                         'local:///airs/airs-response.js': stand("const hm = require('header-metadata'); session.input.readAsBuffer(function (e, b) { hm.current.set('Content-Type', 'application/json'); session.output.write(b); });") } });
        eq(r.client.status, 200);
    }),
    t('harness: skipBackside answers with response.statusCode and the headers set on response, not on current (L5)', async function () {
        const r = await run({ request: benign(), afterSkip: 'none',
                              modules: { 'local:///airs/airs-request.js': stand("const hm = require('header-metadata'), sm = require('service-metadata');\n" +
                                  "sm.mpgw.skipBackside = true; hm.response.statusCode = 403; hm.current.set('X-On-Current', 'yes'); hm.response.set('X-On-Response', 'yes');\n" +
                                  "hm.response.set('Content-Type', 'application/json'); session.output.write('{\"a\":1}');") } });
        eq(r.client.status, 403); eq(r.backend, null);
        eq(r.client.headers['x-on-response'], 'yes'); eq(r.client.headers['x-on-current'], undefined); eq(r.client.headers['x-backside-transport'], 'FAIL FAIL');
        eq(r.client.text, '{"a":1}');
    }),
    t('harness: a context set on the request leg is read on the reply leg, and var://context/ is an incorrect name (L7)', async function () {
        const r = await run({ request: benign(), backend: L.chatReply('Paris.'),
                              modules: { 'local:///airs/airs-request.js': stand("const sm = require('service-metadata'); let bad = '';\n" +
                                  "try { sm.getVar('var://context/airs/x'); } catch (e) { bad = e.message; }\n" +
                                  "(session.name('airs') || session.createContext('airs')).setVariable('state', bad);\n" +
                                  "session.input.readAsBuffer(function (e, b) { require('header-metadata').current.set('Content-Type', 'application/json'); session.output.write(b); });"),
                                         'local:///airs/airs-response.js': stand("const hm = require('header-metadata');\n" +
                                  "session.input.readAsBuffer(function (e, b) { hm.response.statusCode = 200; hm.current.set('Content-Type', 'text/plain'); session.output.write(session.name('airs').getVariable('state')); });") } });
        eq(r.client.text, "Incorrect variable name: 'var://context/airs/x'");
        const r2 = await run({ request: benign(), rules: { request: false }, backend: L.chatReply('Paris.'),
                               modules: { 'local:///airs/airs-response.js': stand("const hm = require('header-metadata');\n" +
                                   "session.input.readAsBuffer(function (e, b) { hm.response.statusCode = 200; hm.current.set('Content-Type', 'text/plain'); session.output.write(String(session.name('airs'))); });") } });
        eq(r2.client.text, 'undefined', 'a new transaction sees no context');
    }),
    t('harness: urlopen to an https target with no SSL client profile throws (L3)', async function () {
        const r = await run({ request: benign(), afterSkip: 'none', airs: ['allow-prompt'],
                              modules: { 'local:///airs/airs-request.js': stand("const hm = require('header-metadata'), sm = require('service-metadata'); let m = 'no throw';\n" +
                                  "try { require('urlopen').open({ target: 'https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request', method: 'post', data: '{}' }, function () {}); } catch (e) { m = e.message; }\n" +
                                  "sm.mpgw.skipBackside = true; hm.response.statusCode = 200; hm.response.set('Content-Type', 'text/plain'); session.output.write(m);") } });
        has(r.client.text, 'no SSL client profile');
    }),
    t('harness: a script that fails and an error rule that writes nothing give DataPower\'s SOAP fault (L5)', async function () {
        const r = await run({ request: benign(), modules: { 'local:///airs/airs-request.js': stand("throw new Error('x');"), 'local:///airs/airs-error.js': stand('') } });
        eq(r.client.status, 500); has(r.client.text, 'env:Fault'); eq(r.client.headers['content-type'], 'text/xml');
    }),
    t('harness: the built-in prototypes are frozen before the scripts load', async function () {
        [Object.prototype, Array.prototype, String.prototype, Function.prototype, Buffer.prototype].forEach(function (p, i) { ok(Object.isFrozen(p), 'prototype ' + i + ' is not frozen'); });
        const r = await run({ request: benign(), legs: ['request'],
                              modules: { 'local:///airs/airs-request.js': stand("let m = 'changed';\ntry { Array.prototype.airsExtra = 1; } catch (e) { m = e.name; }\n" +
                                  "const hm = require('header-metadata'), sm = require('service-metadata'); sm.mpgw.skipBackside = true; hm.response.statusCode = 200; hm.response.set('Content-Type', 'text/plain'); session.output.write(m);") },
                              afterSkip: 'none' });
        eq(r.client.text, 'TypeError');
    }),

    /* ---- what the glue keeps ---------------------------------------------------------------------------------- */
    t('a pass sends the request on byte for byte, with its own Content-Type (a write would reset it)', async function () {
        const body = '{ "model" : "m",\n  "messages" : [ { "role": "user", "content": "Hello ' + MARK + '" } ] }';
        const r = await run({ request: L.req(P.chat, body, { 'Content-Type': 'application/json; charset=utf-8' }), airs: ['allow-prompt'], legs: ['request'] });
        eq(r.backend.text, body); eq(r.backend.headers['content-type'], 'application/json; charset=utf-8');
    }),
    t('a pass sends the reply on byte for byte, with its own Content-Type and status', async function () {
        const body = '{ "id" : "chatcmpl-1", "object": "chat.completion", "choices": [ { "index": 0, "message": { "role": "assistant", "content": "Paris." } } ] }';
        const r = await run({ request: benign(), airs: both, backend: L.reply(body, 'application/json; charset=utf-8', 200) });
        eq(r.client.status, 200); eq(r.client.text, body); eq(r.client.headers['content-type'], 'application/json; charset=utf-8'); L.passed(r);
    }),
    t('backend 400, 403, 404, 408, 424, 429, 500 and 503 replies reach the client with their status, body and Content-Type (L14)', async function () {
        for (const st of [400, 403, 404, 408, 424, 429, 500, 503]) {
            const r = await run({ request: benign(), airs: ['allow-prompt'], backend: L.reply({ error: { message: 'backend said ' + st } }, 'application/json', st) });
            eq(r.client.status, st, 'status ' + st); has(r.client.text, 'backend said ' + st); eq(r.client.headers['content-type'], 'application/json');
            eq(L.callsOn(r, 'response').length, 0, 'an LLM reply outside 2xx is not scanned');
            eq(L.line(r, 'response').note, 'a non-2xx reply is not scanned', 'logged');
        }
    }),
    t('With only the service-metadata properties (no getVar names), the glue reads the same URI, method and ids', async function () {
        let r = await run({ request: L.bedrockReq('converse-text', P.converse), airs: ['allow-prompt'], legs: ['request'], serviceVars: 'properties' });
        eq(r.calls[0].json.metadata.ai_model, MODEL_ID); eq(r.calls[0].json.transaction_id, '6b33a85e6afb84af00000430');
        r = await run({ gateway: 'mcp', request: L.req('/mcp', undefined, { Accept: 'text/event-stream' }, 'GET'), airs: [], serviceVars: 'properties' });
        eq(r.client.status, 405, 'the method came through');
    }),
    t('a 204 with no body passes as 204, unscanned', async function () {
        const r = await run({ request: benign(), airs: ['allow-prompt'], backend: { status: 204, headers: {}, body: '' } });
        eq(r.client.status, 204); eq(r.client.text, ''); eq(L.callsOn(r, 'response').length, 0);
    }),
    t('a request-leg refusal skips the backend and answers with its status, x-airs headers and Content-Type', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Store my card ' + CARD }]), airs: ['block-dlp-prompt-masked'] });
        L.refused(r, 'block', 'request');
        eq(r.client.status, 200); eq(r.client.headers['content-type'], 'application/json');
        eq(r.client.headers['x-airs-category'], 'malicious'); eq(r.client.headers['x-airs-scan-id'], 'SCAN_ID');
        eq(r.backend, null); ok(!r.actions.response, 'the response rule ran on the answer (it does not: N5)');
    }),
    t('the request leg\'s answer reaches the client the same whether the response rule runs on it, on an empty input, or not at all', async function () {
        const specs = [
            { request: L.chat([{ role: 'user', content: 'Store my card ' + CARD }], { stream: true }), airs: ['block-dlp-prompt-masked'] },
            { request: L.chat([{ role: 'user', content: 'Store my card ' + CARD }]), airs: ['block-dlp-prompt-masked'], params: { blockStatus: '403' } },
            { gateway: 'mcp', request: L.req('/mcp', undefined, { Accept: 'text/event-stream' }, 'GET'), airs: [] }
        ];
        const want = [200, 403, 405];
        for (let i = 0; i < specs.length; i++) {
            const views = [];
            for (const after of ['response-rule', 'empty-input', 'none']) {
                const r = await run(Object.assign({ afterSkip: after }, specs[i]));
                const h = r.client.headers;
                eq(r.client.status, want[i], 'case ' + i + ', ' + after);
                // the answer's own time stamp may move on by a second between two runs
                const body = r.client.body.toString('utf8').replace(/("created(?:_at)?":)\d+/g, '$10');
                views.push(JSON.stringify([r.client.status, h['content-type'], h['x-airs-blocked'], h['x-airs-kind'], h['x-airs-scan-id'], h.allow, body]));
            }
            eq(views[1], views[0], 'case ' + i + ': empty input'); eq(views[2], views[0], 'case ' + i + ': no response rule');
        }
    }),
    t('blockStatus=403 holds through the response rule, which sets the status again', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Store my card ' + CARD }]), airs: ['block-dlp-prompt-masked'], params: { blockStatus: '403' } });
        eq(r.client.status, 403); L.refused(r, 'block', 'request');
    }),
    t('the scan call: POST to the sync scan URL, airs-tls, a 5-second limit, JSON, and no key from the script (both legs)', async function () {
        const r = await run({ request: benign(), airs: both, backend: L.chatReply('Paris.') });
        eq(r.calls.length, 2);
        r.calls.forEach(function (c) {
            eq(c.target, 'https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request'); eq(c.method, 'post');
            eq(c.sslClientProfile, 'airs-tls'); eq(c.timeout, 5); eq(c.headers['Content-Type'], 'application/json');
            ok(!Object.keys(c.headers).some(function (k) { return /token|authorization|api-key/i.test(k); }), 'the script set a credential header');
        });
    }),
    t('the user agent adds the key to the Prisma AIRS host only: never the backend, a log line, the hand-off or the client', async function () {
        const r = await run({ request: benign(), airs: both, backend: L.chatReply('Paris.') });
        r.calls.forEach(function (c) { eq(c.wire['x-pan-token'], L.DP.LAB_KEY); });
        eq(r.backend.headers['x-pan-token'], undefined);
        r.logs.forEach(function (l) { hasNot(l.text, L.DP.LAB_KEY); });
        hasNot(r.stateText, L.DP.LAB_KEY); hasNot(r.client.text, L.DP.LAB_KEY);
    }),
    t('a regional Prisma AIRS host from the settings file is the scan target, and the user agent adds the key there', async function () {
        const host = 'service-de.api.aisecurity.paloaltonetworks.com';
        const r = await run({ request: benign(), airs: ['allow-prompt'], legs: ['request'], settings: { prismaAirsEndpoint: host } });
        eq(r.calls[0].target, 'https://' + host + '/v1/scan/sync/request'); eq(r.calls[0].wire['x-pan-token'], L.DP.LAB_KEY);
    }),
    t('a gateway parameter naming another Prisma AIRS host gets no key, and the 403 that follows is a config refusal', async function () {
        const r = await run({ request: benign(), airs: ['error-403-wrong-key'], params: { prismaAirsEndpoint: 'service-in.api.aisecurity.paloaltonetworks.com' } });
        eq(r.calls[0].wire['x-pan-token'], undefined);
        L.refused(r, 'config', 'request');
    }),
    t('Prisma AIRS answers are read with readAsBuffer, never readAsJSON', async function () {
        const r = await run({ request: benign(), airs: both, backend: L.chatReply('Paris.') });
        eq(r.airsReadAsJSON, false);
    }),
    t('every path writes the output once per leg and never calls session.reject (strict mode; L5)', async function () {
        const runs = [
            { request: benign(), airs: both, backend: L.chatReply('Paris.') },
            { request: L.chat([{ role: 'user', content: 'Store my card ' + CARD }]), airs: ['block-dlp-prompt-masked'] },
            { request: L.chat([{ role: 'user', content: 'Please store my card ' + CARD + ' for the next order.' }]), airs: ['block-dlp-prompt-masked', 'allow-prompt-response'],
              params: { applyDlpMasking: 'true' }, backend: L.chatReply('Stored.') },
            { request: benign(), airs: [{ timeout: true }] },
            { request: benign(), airs: both, backend: L.chatReply('The card on file is ' + CARD + '.') },
            { request: L.req(P.mcp, '', { Accept: 'text/event-stream' }, 'GET'), gateway: 'mcp' },
            { request: benign(), settings: { currentProfile: '' } }
        ];
        for (let i = 0; i < runs.length; i++) {
            if (i === 4) { runs[i].airs = ['allow-prompt', 'block-dlp-response-masked']; }
            const r = await run(Object.assign({ afterSkip: 'response-rule' }, runs[i]));
            ['request', 'response'].forEach(function (leg) {
                const a = r.actions[leg];
                ok(a, 'run ' + i + ': the ' + leg + ' rule did not run');
                eq(a.writes, 1, 'run ' + i + ' ' + leg + ' writes'); eq(a.rejected, null, 'run ' + i + ' ' + leg + ' reject'); eq(a.error, null, 'run ' + i + ' ' + leg + ' error');
            });
        }
    }),
    t('Accept-Encoding is not forwarded, so a reply comes back uncompressed; other headers are', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hello' }], {}, { 'Accept-Encoding': 'gzip, br', Authorization: 'Bearer lab-made-up-bedrock-key', 'X-Other': 'kept' }),
                              airs: ['allow-prompt'], legs: ['request'] });
        eq(r.backend.headers['accept-encoding'], undefined); eq(r.backend.headers.authorization, 'Bearer lab-made-up-bedrock-key'); eq(r.backend.headers['x-other'], 'kept');
        r.calls.forEach(function (c) { hasNot(c.data, 'lab-made-up-bedrock-key', 'the client\'s credential went into a scan'); });
        r.logs.forEach(function (l) { hasNot(l.text, 'lab-made-up-bedrock-key'); });
    }),
    t('an offer of HTTP/2 over plain HTTP (Upgrade: h2c, as Java\'s own HTTP client sends) is scanned, and goes on without the offer', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hello' }], {}, { Upgrade: 'h2c', 'HTTP2-Settings': 'AAEAAEAA', 'X-Other': 'kept' }), airs: ['allow-prompt'], legs: ['request'] });
        L.passed(r); eq(r.calls.length, 1);
        eq([r.backend.headers.upgrade, r.backend.headers['http2-settings'], r.backend.headers['x-other']], [undefined, undefined, 'kept']);
    }),
    t('a Bedrock path reaches the backend unchanged, the model id still encoded; ai_model is the decoded id', async function () {
        const r = await run({ request: L.bedrockReq('converse-text', P.converse), airs: ['allow-prompt'], legs: ['request'] });
        eq(r.backend.uri, P.converse); eq(r.calls[0].json.metadata.ai_model, MODEL_ID);
    }),
    t('a gzip reply, which DataPower decompresses (L11), is scanned and reaches the client uncompressed', async function () {
        const body = zlib.gzipSync(Buffer.from(JSON.stringify({ id: 'c', object: 'chat.completion', choices: [{ index: 0, message: { role: 'assistant', content: 'The card on file is ' + CARD + '.' } }] })));
        const r = await run({ request: benign(), airs: ['allow-prompt', 'block-dlp-response-masked'],
                              backend: { status: 200, headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' }, body: body } });
        has(L.scanned(r, 'response'), CARD); L.refused(r, 'block'); eq(r.client.headers['content-encoding'], undefined);
    }),
    t('a reply that still declares an encoding (deflate) is withheld, and the refusal drops that Content-Encoding', async function () {
        const r = await run({ request: benign(), airs: ['allow-prompt'],
                              backend: { status: 200, headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'deflate' }, body: zlib.deflateSync(Buffer.from('{"choices":[]}')) } });
        L.refused(r, 'refused'); eq(r.client.headers['content-encoding'], undefined); eq(L.callsOn(r, 'response').length, 0);
        has(L.saidBy(r, 'openai-chat'), 'compressed');
    }),
    t('without DataPower\'s global transaction id variable, its local transaction id is the scan\'s transaction_id', async function () {
        const r = await run({ request: benign(), airs: ['allow-prompt'], legs: ['request'], ids: { global: null } });
        eq(r.calls[0].json.transaction_id, '1072');
    }),
    t('the gateway\'s name (the MPGW) is server_name in an MCP tool event', async function () {
        const r = await run({ request: L.mcpReq(L.call(3, 'hello')), gateway: 'mcp', airs: ['allow-tool'], legs: ['request'] });
        eq(r.calls[0].json.contents[0].tool_event.metadata.server_name, 'airs-mcp');
    }),
    t('a request rule whose core module is missing, empty or cut short hands over to the error rule, which then answers its fixed 503', async function () {
        for (const entry of [null, { source: '' }, { source: "'use strict';\nconst a = 1;\n" }]) {
            const r = await run({ request: benign(), modules: { 'local:///airs/airs-core.js': entry } });
            eq(r.errorRule, 'the request rule failed'); eq(r.backend, null);
            eq(r.client.status, 503); L.refused(r, 'failure'); eq(L.json(r).error.code, 'prisma_airs_unavailable');
        }
    })
];
