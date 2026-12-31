'use strict';
/*
 * The module itself: it must run unchanged in GatewayScript, so it requires nothing (no DataPower module, no other file,
 * nothing Node-only: no fs, path or zlib) and uses no Node global but Buffer, which both sides have. Here it is loaded in
 * a bare sandbox that holds only module, exports and Buffer, and driven through one exchange.
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const L = require('./_lib');
const { test, ok, eq } = L;

const FILE = process.env.AIRS_CORE_PATH || path.join(__dirname, '..', '..', 'src', 'gatewayscript', 'airs-core.js');
const SOURCE = fs.readFileSync(FILE, 'utf8');
// The source without its comments and string literals, so a word in a comment doesn't count.
const CODE = SOURCE.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '').replace(/'(?:[^'\\\n]|\\.)*'/g, "''");

test('The core requires nothing and touches no Node-only global', function () {
    ['require(', 'process.', '__dirname', '__filename', 'global.', 'setTimeout(', 'setImmediate('].forEach(function (w) { ok(CODE.indexOf(w) === -1, 'the code uses ' + w); });
    ok(!/(^|[^.\w$])(zlib|fs|path)\s*\./.test(CODE), 'the code uses zlib, fs or path as a module');
    ok(!/\bzlib\b/.test(CODE), 'the code names zlib');
});
test('The core loads in a bare sandbox (module, exports, Buffer) and runs an exchange there', function () {
    const sandbox = { module: { exports: {} }, Buffer: Buffer };
    sandbox.exports = sandbox.module.exports;
    vm.runInNewContext(SOURCE, sandbox, { filename: 'airs-core.js' });
    const core = sandbox.module.exports;
    eq(Object.keys(core).slice(0, 11), ['settings', 'detect', 'requestLeg', 'responseLeg', 'scanBody', 'judge', 'passes', 'decide', 'writeBack', 'refusal', 'logLine']);
    const cfg = core.settings({ currentProfile: 'PROFILE_NAME' }, {}, 'request');
    const p = core.requestLeg(L.chat([{ role: 'user', content: 'hello' }]), cfg);
    eq(p.scans.length, 1);
    const d = core.decide(p, [core.judge(L.recorded('allow-prompt'))], cfg);
    eq(d.action, 'pass');
    const rc = core.settings({ currentProfile: 'PROFILE_NAME' }, {}, 'response');
    const rp = core.responseLeg(L.chatReply('Paris.'), JSON.stringify(d.carry), rc);
    eq(core.decide(rp, [L.recorded('block-dlp-response-masked')], rc).action, 'refuse');
});
test('The exported API is the documented set, each a function', function () {
    const core = L.core;
    ['settings', 'detect', 'requestLeg', 'responseLeg', 'scanBody', 'judge', 'passes', 'decide', 'writeBack', 'refusal', 'logLine'].forEach(function (n) {
        eq(typeof core[n], 'function', n); ok(SOURCE.indexOf(' *   ' + n + '(') !== -1, n + ' has no line in the API comment');
    });
    eq([core.SCAN_TIMEOUT_S, core.MAX_BODY, core.SLOTS], [5, 10485760, 8]);
    eq(core.FORMATS, ['openai-chat', 'openai-responses', 'anthropic', 'gemini', 'mcp', 'bedrock-converse', 'bedrock-invoke']);
});
test('BACKSTOP: HTTP 503, kind failure, plain JSON, for a step of the glue that throws', function () {
    const b = L.core.BACKSTOP;
    eq([b.status, b.headers['x-airs-kind'], b.headers['x-airs-blocked'], b.contentType], [503, 'failure', 'true', 'application/json']);
    eq(JSON.parse(b.body).error.type, 'prisma_airs_unavailable');
});
test('Every comment and text in the core is plain ASCII (no emoji)', function () { ok(!/[^\x00-\x7F]/.test(SOURCE), 'a character outside ASCII'); });
