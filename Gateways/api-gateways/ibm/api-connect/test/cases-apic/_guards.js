'use strict';
/*
 * The checks that guard the platform rules the glue keeps (measured on the API Gateway, 17 Nov). Each one runs a whole
 * call through the harness, on the real glue (glue undefined) or on a copy given as text; 10-request.js and the other
 * case files run each on the real glue, and 90-mutations.js runs each on a copy with its rule taken out, where it must
 * fail. A guard throws CaseFailure when the rule is broken.
 */
const L = require('./_lib');
const { ok, eq, has, hasNot, P, CARD, MARK, MODEL_ID, MODEL_ENC } = L;

const blocked = function () { return L.withClientHeaders(L.chat([{ role: 'user', content: L.STORE_CARD }])); };

module.exports = {
    // Until the invoke the message is the client's request: a block removes every header first, so an answer without an
    // assembly catch (IBM's error JSON with the message's headers) never carries the client's Authorization.
    blockWithoutCatch: async function (glue) {
        const r = await L.run({ request: blocked(), airs: ['block-dlp-prompt-masked'], onReject: 'none', legs: ['request'], glueSource: glue });
        eq(r.backend, null, 'the backend was called'); L.rejectedOnce(r, L.BLOCK_MSG);
        L.noClientHeaders(r.client.headers); L.onlyAnswerHeaders(r);
        L.refused(r, 'block');
        eq([r.client.status, r.client.reason], [200, 'OK']);
        const b = L.ibm(r);
        eq(b, { httpCode: '200', httpMessage: 'OK', moreInformation: r.rejects[0].message });
        hasNot(L.outside(r), CARD);
        return r;
    },
    // With an assembly catch the client gets exactly the answer the step wrote, in its own format, and the invoke is skipped.
    blockWithCatch: async function (glue) {
        const r = await L.run({ request: blocked(), airs: ['block-dlp-prompt-masked'], legs: ['request'], glueSource: glue });
        eq(r.backend, null, 'the backend was called'); L.rejectedOnce(r, L.BLOCK_MSG);
        L.noClientHeaders(r.client.headers); L.onlyAnswerHeaders(r);
        eq(r.client.headers, { 'x-airs-blocked': 'true', 'x-airs-kind': 'block', 'x-airs-category': 'malicious', 'x-airs-scan-id': 'SCAN_ID', 'content-type': 'application/json' });
        eq([r.client.status, r.client.reason], [200, 'OK']);
        const b = L.json(r);
        eq(b.object, 'chat.completion'); has(L.said(b), L.BLOCK_MSG); has(L.said(b), 'Sensitive data'); has(L.said(b), 'Scan ID: SCAN_ID.');
        // Every header the message held was removed before the first one was set.
        const ops = r.ops.request, firstSet = ops.findIndex(function (o) { return o.op === 'header.set'; });
        ok(firstSet > 0, 'no header was set');
        ops.forEach(function (o, i) { if (o.op === 'header.remove') { ok(i < firstSet, 'a header removed after the answer\'s were set: ' + o.name); } });
        // The answer is written whole (body, status), then the reject.
        eq(ops[ops.length - 1].op, 'reject', 'the last thing the step did');
        ok(ops.some(function (o) { return o.op === 'write' || o.op === 'set-body'; }) && ops.some(function (o) { return o.op === 'status'; }), 'the answer was not written whole');
        return r;
    },
    // The response step answers by replacing the reply: no reject (a reject there is not how a reply is answered), and
    // nothing of the reply is left: its status, its headers (Content-Encoding and the backend's own) and its body.
    replyBlockNoReject: async function (glue) {
        const r = await L.run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }]), airs: ['allow-prompt', 'block-dlp-response-masked'], glueSource: glue,
                               backend: L.reply({ id: 'chatcmpl-1', object: 'chat.completion', model: 'm', choices: [{ index: 0, message: { role: 'assistant', content: L.REPLY_CARD }, finish_reason: 'stop' }] },
                                                'application/json', 200, { 'Content-Encoding': 'identity', 'Set-Cookie': 'backend=lab-made-up', 'X-Backend-Trace': 'trace-7' }) });
        L.noReject(r);
        L.refused(r, 'block'); L.onlyAnswerHeaders(r);
        eq(r.client.headers['content-encoding'], undefined, 'Content-Encoding');
        eq([r.client.status, r.client.reason], [200, 'OK']);
        has(L.said(L.json(r)), L.REPLY_BLOCK_MSG); hasNot(r.client.text, CARD);
        return r;
    },
    // A GET has no body object (measured): the glue reads it as empty, and the MCP GET for a server stream gets 405.
    mcpGetNoBodyObject: async function (glue) {
        const r = await L.run({ request: L.get('/mcp', { Accept: 'text/event-stream', 'Mcp-Session-Id': 'sess-1' }), api: { root: 'tools', name: 'airs-mcp' }, airs: [], legs: ['request'], glueSource: glue });
        eq(r.noBodyObject.request, true, 'the harness gave the GET a body object');
        eq(r.backend, null, 'the backend was called');
        eq([r.client.status, r.client.reason], [405, 'Method Not Allowed']);
        eq(r.client.headers.allow, 'POST, DELETE', 'Allow');
        const b = L.json(r);
        eq(b, { jsonrpc: '2.0', id: null, error: { code: -32001, message: L.MCP405_MSG } });
        eq(r.calls.length, 0, 'scans'); L.rejectedOnce(r);
        ok(r.ops.request.some(function (o) { return o.op === 'set-body'; }), 'the answer was not written with context.set(\'message.body\')');
        return r;
    },
    // When the platform does give a GET a body object, it reads as the text null: a request whose headers declare no
    // body is still read as empty.
    mcpGetNullText: async function (glue) {
        const r = await L.run({ request: L.get('/mcp', { Accept: 'text/event-stream' }), api: { root: 'tools', name: 'airs-mcp' }, airs: [], nullBody: 'text', legs: ['request'], glueSource: glue });
        eq(r.noBodyObject.request, false, 'the GET had no body object');
        eq(r.backend, null, 'the backend was called');
        eq(r.client.status, 405, 'status'); eq(r.client.headers.allow, 'POST, DELETE', 'Allow');
        eq(L.json(r).error.message, L.MCP405_MSG); eq(r.calls.length, 0, 'scans');
        return r;
    },
    // The TLS client profile is named 'client:<name>' (a plain name has no credentials here and the call fails).
    tlsClientPrefix: async function (glue) {
        const r = await L.run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }]), airs: ['allow-prompt'], legs: ['request'], glueSource: glue });
        eq(r.calls.length, 1, 'scans'); L.scanCall(r.calls[0]);
        L.untouched(r, 'request'); L.backendOf(r);
        return r;
    },
    // A profile named with its prefix already is not prefixed twice.
    tlsNotPrefixedTwice: async function (glue) {
        const r = await L.run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }]), airs: ['allow-prompt'], legs: ['request'], params: { tlsClientProfile: 'client:lab-tls' }, glueSource: glue });
        eq(r.calls.length, 1, 'scans'); eq(r.calls[0].sslClientProfile, 'client:lab-tls');
        return r;
    },
    // The domain's user agent adds nothing to these calls: the key travels in x-pan-token from the script, on both legs,
    // on scan calls only; the backend never gets it.
    keyHeader: async function (glue) {
        const r = await L.run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }]), airs: ['allow-prompt', 'allow-prompt-response'], backend: L.chatReply('Paris.'), glueSource: glue });
        eq(r.calls.map(function (c) { return c.leg; }), ['request', 'response']);
        r.calls.forEach(function (c) { L.scanCall(c); });
        eq(r.backend.headers['x-pan-token'], undefined, 'the backend got x-pan-token');
        L.passed(r);
        return r;
    },
    // The policy never throws: an exception gives a 500 that echoes the client's headers. A core that fails to load its
    // settings is answered with the fixed 503.
    neverThrows: async function (glue) {
        const r = await L.run({ request: L.withClientHeaders(L.chat([{ role: 'user', content: 'Hi ' + MARK }])), glueSource: glue, airs: [], legs: ['request'],
                               modules: { 'airs-core-real': L.H.CORE_FILE, 'airs-core': { source: "'use strict';\nconst real = require('./airs-core-real.js');\n" +
                                   "const out = Object.assign({}, real);\nout.settings = function () { throw new TypeError('a stand-in fault'); };\nmodule.exports = out;" } } });
        eq(r.uncaught, null, 'an exception left the step'); eq(r.backend, null, 'the backend was called');
        eq([r.client.status, r.client.reason], [503, 'Service Unavailable']);
        eq(r.client.text, L.CORE.BACKSTOP.body);
        L.noClientHeaders(r.client.headers); L.rejectedOnce(r);
        return r;
    },
    // The API's base path is not the Bedrock path: under base path /bedrock, /bedrock/model/<id>/converse is Converse,
    // its model id decoded once (by the core) for the scan, and sent on as it came.
    basePath: async function (glue) {
        const r = await L.run({ request: L.bedrockReq('converse-text', P.converse), api: { root: 'bedrock', name: 'bedrock' }, airs: ['allow-prompt'], legs: ['request'], glueSource: glue });
        eq(r.txn.request.path, '/bedrock/model/' + MODEL_ENC + '/converse', 'the gateway\'s request.path');
        eq(L.line(r, 'request').format, 'bedrock-converse', 'format');
        eq(r.calls.length, 1, 'scans'); eq(r.calls[0].json.metadata.ai_model, MODEL_ID);
        eq(L.backendOf(r).path, '/bedrock/model/' + MODEL_ENC + '/converse');
        L.untouched(r, 'request');
        return r;
    },
    // Every request that goes on leaves Accept-Encoding behind: the gateway undoes gzip only, and Node's fetch asks for br.
    acceptEncoding: async function (glue) {
        const q = L.chat([{ role: 'user', content: 'Hello' }], {}, { 'Accept-Encoding': 'br, gzip, deflate', 'X-Other': 'kept' });
        let r = await L.run({ request: q, airs: ['allow-prompt'], legs: ['request'], glueSource: glue });
        eq(L.backendOf(r).headers['accept-encoding'], undefined, 'Accept-Encoding'); eq(L.backendOf(r).headers['x-other'], 'kept', 'X-Other');
        L.untouched(r, 'request');
        r = await L.run({ request: q, airs: ['block-dlp-prompt-masked'], params: { enforcementMode: 'monitor' }, legs: ['request'], glueSource: glue });
        eq(L.backendOf(r).headers['accept-encoding'], undefined, 'Accept-Encoding, monitor mode');
        return r;
    },
    // An offer of HTTP/2 over plain HTTP (Java's own HTTP client) isn't passed on either; the call goes on in HTTP/1.1.
    h2cOffer: async function (glue) {
        const q = L.chat([{ role: 'user', content: 'Hello' }], {}, { Upgrade: 'h2c', 'HTTP2-Settings': 'AAEAAEAA', 'X-Other': 'kept' });
        const r = await L.run({ request: q, airs: ['allow-prompt'], legs: ['request'], glueSource: glue });
        L.noReject(r); eq(r.calls.length, 1, 'scans');
        const b = L.backendOf(r);
        eq([b.headers.upgrade, b.headers['http2-settings'], b.headers['x-other']], [undefined, undefined, 'kept'], 'headers');
        return r;
    },
    // A masked request goes on without Accept-Encoding too, its Content-Type as sent.
    maskDropsAcceptEncoding: async function (glue) {
        const q = L.chat([{ role: 'user', content: L.STORE_CARD }], {}, { 'Content-Type': 'application/json; charset=utf-8', 'Accept-Encoding': 'gzip, deflate' });
        const r = await L.run({ request: q, airs: ['block-dlp-prompt-masked'], params: { applyDlpMasking: 'true' }, legs: ['request'], glueSource: glue });
        L.noReject(r);
        const b = L.backendOf(r);
        eq(b.headers['accept-encoding'], undefined, 'Accept-Encoding');
        eq(b.headers['content-type'], 'application/json; charset=utf-8', 'Content-Type');
        eq(b.headers.authorization, L.AUTH, 'Authorization');
        eq(JSON.parse(b.text).messages[0].content, 'Please store my card ' + L.MASKED + ' for the next order.');
        return r;
    },
    // A masked body of a known format that came without a Content-Type goes on as application/json (boto3's
    // InvokeModel sends none; a write keeps whatever the message had, so none, and Bedrock answers 400).
    maskSetsJsonType: async function (glue) {
        const q = L.noType(L.invoke([{ role: 'user', content: L.STORE_CARD }], null, null, P.invoke));
        const r = await L.run({ request: q, airs: ['block-dlp-prompt-masked'], params: { applyDlpMasking: 'true' }, legs: ['request'], glueSource: glue });
        L.noReject(r);
        const b = L.backendOf(r);
        eq(b.headers['content-type'], 'application/json', 'Content-Type');
        has(b.text, L.MASKED); hasNot(b.text, CARD);
        return r;
    },
    // blockAnswer=error, for a global pre-flow (which must not catch the block): the gateway's error JSON replaces the body,
    // so a refusal that would be a 2xx in the client's format takes 403.
    preflowBlockAnswerError: async function (glue) {
        const r = await L.run({ request: blocked(), airs: ['block-dlp-prompt-masked'], params: { blockAnswer: 'error' }, onReject: 'none', legs: ['request'], glueSource: glue });
        eq(r.backend, null, 'the backend was called'); L.rejectedOnce(r);
        eq([r.client.status, r.client.reason], [403, 'Forbidden']);
        eq(L.ibm(r), { httpCode: '403', httpMessage: 'Forbidden', moreInformation: r.rejects[0].message });
        L.noClientHeaders(r.client.headers); L.refused(r, 'block');
        return r;
    },
    // A body is read as it is (measured, M15: a chunked request's Transfer-Encoding is gone from the message's headers,
    // and a body an earlier step wrote has no length). A prompt with the card and no Content-Length or Transfer-Encoding
    // is scanned and blocked at a path the core reads, and refused at one it doesn't: it never goes on unscanned.
    undeclaredBody: async function (glue) {
        const card = function (uri) { return Object.assign(L.withClientHeaders(L.chat([{ role: 'user', content: L.STORE_CARD }], {}, {}, uri)), { exactHeaders: true }); };
        let r = await L.run({ request: card(), airs: ['block-dlp-prompt-masked'], legs: ['request'], glueSource: glue });
        eq(r.calls.length, 1, 'scans'); eq(r.backend, null, 'the backend was called'); L.rejectedOnce(r); L.refused(r, 'block');
        r = await L.run({ request: card('/ask'), airs: ['allow-prompt'], legs: ['request'], glueSource: glue });
        eq(r.backend, null, 'the backend was called'); L.rejectedOnce(r); eq(r.calls.length, 0, 'scans');
        has(r.client.text, 'an endpoint it does not read'); hasNot(L.outside(r), CARD); L.noClientHeaders(r.client.headers);
        return r;
    },
    // A policy file that doesn't load (DataPower's own export of the policy holds only airs-apic.js) is answered with a
    // fixed 503 of kind config and rejected: no exception leaves the step (its 500 would echo the client's headers),
    // nothing reaches the backend, and the log line names the file.
    installMissing: async function (glue) {
        let r = null;
        // not there, empty, or cut short before its exports: none of them is a file this step can work with
        for (const [name, entry] of [['airs-core', null], ['airs-core', { source: '' }], ['airs-core', { source: "'use strict';\nconst a = 1;\n" }],
                                     ['airs-core', { source: "module.exports = { settings: function () { return {}; } };" }], ['airs-streams', null], ['airs-streams', { source: '' }]]) {
            const mods = {}; mods[name] = entry;
            r = await L.run({ request: L.withClientHeaders(L.chat([{ role: 'user', content: 'Hi ' + MARK }])), airs: ['allow-prompt'], legs: ['request'], modules: mods, glueSource: glue });
            eq(r.backend, null, 'the backend was called'); L.rejectedOnce(r, 'not installed correctly');
            eq([r.client.status, r.client.reason], [503, 'Service Unavailable']); L.refused(r, 'config');
            L.noClientHeaders(r.client.headers); L.onlyAnswerHeaders(r);
            has(r.logs.map(function (l) { return l.text; }).join('\n'), name + '.js');
        }
        return r;
    },
    // After a block, the response step (a global post-flow) passes the answer the request step stored and nothing else: a
    // reply that the API's catch got from another model is scanned, without the refused prompt, and blocked like any other.
    anotherReplyScanned: async function (glue) {
        const r = await L.run({ request: L.chat([{ role: 'user', content: L.STORE_CARD }]), airs: ['block-dlp-prompt-masked', 'block-dlp-response-masked'], afterBlock: 'postflow',
                               handler: L.chatReply(L.REPLY_CARD), glueSource: glue });
        eq(r.backend, null); eq(L.callsOn(r, 'response').length, 1, 'scans of the fallback model\'s reply');
        eq(L.callsOn(r, 'response')[0].json.contents[0], { response: L.REPLY_CARD }, 'the scan');
        L.refused(r, 'block'); hasNot(r.client.text, CARD); has(L.said(L.json(r)), L.REPLY_BLOCK_MSG);
        has(L.line(r, 'response').note, 'the request leg answered, and the message holds another reply');
        return r;
    },
    // A reply whose body can't be replaced (body.write and context.set both throw) never reaches the client: the response
    // step ends with an exception after removing the reply's headers, and the gateway's error JSON replaces the reply
    // (measured, M15: a throw on the response leg, in a callback too).
    replyUnreplaceable: async function (glue) {
        const r = await L.run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }]), airs: ['allow-prompt', 'block-dlp-response-masked'], glueSource: glue,
                               faults: { response: ['write', 'set-body'] }, expectUncaught: true,
                               backend: L.reply({ id: 'chatcmpl-1', object: 'chat.completion', model: 'm', choices: [{ index: 0, message: { role: 'assistant', content: L.REPLY_CARD }, finish_reason: 'stop' }] },
                                                'application/json', 200, { 'X-Backend-Trace': 'trace-7' }) });
        ok(r.uncaught && r.uncaught.leg === 'response', 'the response step did not end with an exception');
        eq([r.client.status, r.client.reason], [500, 'Internal Server Error']);
        hasNot(r.client.text, CARD); eq(r.client.headers['x-backend-trace'], undefined, 'the reply\'s own header');
        return r;
    },
    // A reply with no body passes as sent. The step after the invoke sees no Content-Length on a reply (measured, M16), so
    // a reply read whole that gave an empty buffer is one with no body: an empty 200 on a Converse path passes in enforce.
    emptyReplyPasses: async function (glue) {
        const r = await L.run({ request: L.converse([L.cuser('Hi ' + MARK)]), airs: ['allow-prompt'], glueSource: glue,
                               backend: { status: 200, headers: { 'Content-Type': 'application/json', 'Content-Length': '0' }, body: '' } });
        L.passed(r); L.noReject(r); eq([r.client.status, r.client.text], [200, '']);
        eq(L.line(r, 'response').note, 'a reply with no body passes');
        return r;
    },
    // Only a read that gave an empty buffer (or nothing at all for a HEAD, whose reply never has a body) is a reply with no
    // body: an allow leaves the message as it is, so a read that gave nothing at all must not pass a reply on unscanned.
    nothingReadRefused: async function (glue) {
        const r = await L.run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }]), airs: ['allow-prompt'], faults: { response: ['read-nothing'] },
                               backend: L.chatReply(L.REPLY_CARD), glueSource: glue });
        L.refused(r, 'refused'); hasNot(r.client.text, CARD);
        return r;
    },
    // A reply that can't be read is refused as a failure, never read as an empty reply (which would pass).
    replyReadError: async function (glue) {
        const r = await L.run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }]), airs: ['allow-prompt', 'allow-prompt-response'], faults: { response: ['readAsBuffer'] },
                               backend: L.chatReply(L.REPLY_CARD), glueSource: glue });
        L.refused(r, 'failure'); hasNot(r.client.text, CARD);
        return r;
    },
    // A response step with no reply in the message (an invoke whose output is a variable leaves the message as the
    // client's request, with no status: measured, M15) is refused as config naming leg, and rejects: it never passes the
    // empty message on (a reply moved into the message after it would go on unscanned). The client's headers are removed.
    responseNoReply: async function (glue) {
        const r = await L.run({ request: L.withClientHeaders(L.chat([{ role: 'user', content: 'Hi ' + MARK }])), airs: ['allow-prompt', 'allow-prompt-response'], invokeOutput: 'resp',
                               backend: L.chatReply(L.REPLY_CARD), glueSource: glue });
        eq(r.rejects.length, 1, 'rejects'); eq(r.rejects[0].leg, 'response', 'the step that rejected'); eq(r.rejects[0].name, L.H.BLOCK_ERROR);
        L.refused(r, 'config'); has(r.client.text, 'Check the setting: leg.');
        L.noClientHeaders(r.client.headers); hasNot(r.client.text, CARD);
        return r;
    },
    // The leg must be named. A step without it is refused as config naming leg and rejects, before the invoke and after
    // it alike: a status in the message makes no step a response step (an earlier step can set one).
    legRequired: async function (glue) {
        let r = await L.run({ request: L.withClientHeaders(L.chat([{ role: 'user', content: 'Hi ' + MARK }])), legParam: false, airs: ['allow-prompt'], legs: ['request'], glueSource: glue });
        eq(r.backend, null, 'the backend was called'); L.rejectedOnce(r, 'Check the setting: leg.'); L.refused(r, 'config'); eq(r.calls.length, 0, 'scans');
        L.noClientHeaders(r.client.headers);
        r = await L.run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }]), paramsFor: { response: { leg: '' } }, airs: ['allow-prompt', 'allow-prompt-response'],
                          backend: L.chatReply(L.REPLY_CARD), glueSource: glue });
        eq(r.rejects.length, 1, 'rejects'); eq(r.rejects[0].leg, 'response', 'the step that rejected'); L.refused(r, 'config'); hasNot(r.client.text, CARD);
        return r;
    },
    // blockAnswer names one of two forms: anything else (a typo) is refused as config naming it, with an error status
    // (in a global pre-flow, without a catch, a 2xx inside IBM's error JSON would read as a success).
    blockAnswerChecked: async function (glue) {
        const r = await L.run({ request: L.withClientHeaders(L.chat([{ role: 'user', content: 'Hi ' + MARK }])), params: { blockAnswer: 'erorr' }, onReject: 'none',
                               airs: ['allow-prompt'], legs: ['request'], glueSource: glue });
        eq(r.backend, null, 'the backend was called'); L.rejectedOnce(r, 'Check the setting: blockAnswer.');
        eq([r.client.status, r.client.reason], [503, 'Service Unavailable']);
        eq(L.ibm(r).httpCode, '503'); L.noClientHeaders(r.client.headers);
        return r;
    },
    // The whole request.path when it names an API the core reads: under base path /model (API paths /{modelId}/converse),
    // /model/<id>/converse is Converse, as an invoke to $(request.path) sends it, not an endpoint the core doesn't read.
    basePathWhole: async function (glue) {
        const r = await L.run({ request: L.bedrockReq('converse-text', '/' + MODEL_ENC + '/converse'), api: { root: 'model', name: 'bedrock' }, airs: ['allow-prompt'], legs: ['request'], glueSource: glue });
        eq(r.txn.request.path, '/model/' + MODEL_ENC + '/converse', 'the gateway\'s request.path');
        eq(L.line(r, 'request').format, 'bedrock-converse', 'format');
        eq(r.calls.length, 1, 'scans'); eq(r.calls[0].json.metadata.ai_model, MODEL_ID);
        L.untouched(r, 'request');
        return r;
    }
};
