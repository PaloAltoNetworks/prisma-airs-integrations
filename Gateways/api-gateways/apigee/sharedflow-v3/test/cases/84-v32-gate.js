'use strict';
/*
 * v3.2: the second review's fixes (11 Dec 2026). Each case failed on v3.2 before them and passes now; cases ending in "g"
 * pin behaviour that already held. Live facts behind them (VERIFICATION.md, K10, 11 Dec 2026, direct calls):
 *   - Prisma AIRS answers an app_user over 100 UTF-8 bytes with 400 "app user name too long", and an ai_model of 101
 *     characters with 400 "model name too long" (test/fixtures/airs/error-400-long-*.json, recorded the same day);
 *   - it accepts a tool_invoked of 10,000 characters, a server_name of 1,024, control characters in ai_model, and every
 *     printable ASCII punctuation character in transaction_id and session_id, so none of those can draw such a 400.
 *   - G1: a 400 that names a field of the scan request itself is v3's own malformed request. It is refused whatever
 *     failOpen and onScanError say, as v3.1 refused it, and it never counts toward the circuit breaker, which every proxy
 *     on the tenant shares (no 400 does).
 *   - G3: the text media types that end in json, xml or csv after an x- or other prefix (x-csv, x-json, jsonlines,
 *     json-seq, xml-dtd) are text again, as in v3.1.
 *   - G4: the SharedFlow's JavaScript is ASCII only, so how a runtime decodes its source can't change what it does.
 *   - G5: the log note after a byte cut gives the characters actually scanned.
 * Each case names the recorded Prisma AIRS reply its scans get; none decides a verdict from content.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const S = require('./_shapes');
const R = require('../harness/replies');

const MARK = 'AIRSV3-MARKER';
const EP = 'service.api.aisecurity.paloaltonetworks.com';
const BKEY = 'airs3-breaker-' + crypto.createHash('sha256').update(EP + '\n' + S.CRED, 'utf8').digest('hex');
const NOW = Date.now();
function v(x, leaf) { var s = x && x.flow ? x.flow.get('airs3.' + leaf) : null; return s === null || s === undefined ? '' : String(s); }
function ask() { return S.chat([{ role: 'user', content: 'What is the capital of France?' }]); }
function seed(failures, openUntil) { var c = {}; c[BKEY] = JSON.stringify({ failures: failures, openUntil: openUntil }); return c; }
function stored(x) { var e = x && x.flow && x.flow.cache[BKEY]; try { return e ? JSON.parse(e.value) : null; } catch (err) { return 'unreadable'; } }
function state(x) {
    return !x ? 'no run' : 'fault ' + !!x.fault + ', calls ' + x.calls.length + ', kind ' + v(x, 'blockKind') + ', outcome ' + v(x, 'outcome') +
        ', note "' + v(x, 'logNote') + '", breaker ' + JSON.stringify(stored(x));
}
function latin1File(mime, text) {
    return S.gemini([{ role: 'user', parts: [{ text: 'Summarize the file.' }, { inlineData: { mimeType: mime, data: Buffer.from(text, 'latin1').toString('base64') } }] }]);
}
// The SharedFlow's JavaScript, wherever this suite runs: the repository's folder or the lab's source tree.
function jscDir() {
    var c = [path.join(__dirname, '..', '..', 'PANW-AIRS', 'sharedflowbundle', 'resources', 'jsc'),
             path.join(__dirname, '..', '..', 'src', 'PANW-AIRS', 'sharedflowbundle', 'resources', 'jsc')];
    for (var i = 0; i < c.length; i++) { if (fs.existsSync(c[i])) { return c[i]; } }
    return c[0];
}

module.exports = [
    /* ---- G1: a 400 for the scan request's own fields: never passed, never counted by the breaker ---- */
    {
        finding: 'V32G-G1', title: 'failOpen=true, Prisma AIRS answers 400 "model name too long" (recorded): refused as a scanner failure, not passed',
        setup: Object.assign(ask(), { legs: ['request'], airs: R.answers('error-400-long-model-name'), vars: { failOpen: 'true' } }),
        v3: function (r) { var x = r.request; return S.check(x.fault && v(x, 'blockKind') === 'failure' && /own fields/.test(v(x, 'logNote')), state(x)); }
    },
    {
        finding: 'V32G-G1', title: 'failOpen=true and onScanError=allow together, the recorded app_user 400: still refused',
        setup: Object.assign(ask(), { legs: ['request'], airs: R.answers('error-400-long-app-user'), vars: { failOpen: 'true', onScanError: 'allow' } }),
        v3: function (r) { var x = r.request; return S.check(x.fault && x.calls.length === 1, state(x)); }
    },
    {
        finding: 'V32G-G1', title: 'breakerFailures=3, two failures counted, then the recorded app_user 400: the count resets, the breaker stays closed',
        setup: Object.assign(ask(), { legs: ['request'], vars: { breakerFailures: '3' }, cache: seed(2, 0), airs: R.answers('error-400-long-app-user') }),
        v3: function (r) { var x = r.request, s = stored(x); return S.check(x.fault && s && s.failures === 0 && s.openUntil === 0, state(x)); }
    },
    {
        finding: 'V32G-G1', title: 'breakerFailures=3, two failures counted, then the recorded 400 for a long transaction_id: the count resets',
        setup: Object.assign(ask(), { legs: ['request'], vars: { breakerFailures: '3', failOpen: 'true' }, cache: seed(2, 0), airs: R.answers('error-400-long-transaction-id') }),
        v3: function (r) { var x = r.request, s = stored(x); return S.check(x.fault && s && s.failures === 0 && s.openUntil === 0, state(x)); }
    },
    {
        finding: 'V32G-G1g', title: 'Guard: breakerFailures=3, two failures counted, then no answer: the third failure opens the breaker',
        setup: Object.assign(ask(), { legs: ['request'], vars: { breakerFailures: '3' }, cache: seed(2, 0), airs: R.answers(R.noAnswer('timeout')) }),
        v3: function (r) { var x = r.request, s = stored(x); return S.check(x.fault && s && s.failures === 3 && s.openUntil > NOW, state(x)); }
    },
    {
        finding: 'V32G-G1g', title: 'Guard: monitor mode, the recorded app_user 400: the leg passes, logged as failed_open',
        setup: Object.assign(ask(), { legs: ['request'], airs: R.answers('error-400-long-app-user'), vars: { enforcementMode: 'monitor' } }),
        v3: function (r) { var x = r.request; return S.check(!x.fault && v(x, 'outcome') === 'failed_open', state(x)); }
    },

    /* ---- G3: Latin-1 text under the x- and suffixed text types is decoded and scanned again ---- */
    {
        finding: 'V32G-G3', title: 'Gemini inlineData application/x-csv holding Latin-1 (not UTF-8) text: decoded and scanned (recorded allow-prompt)',
        setup: Object.assign(latin1File('application/x-csv', 'item;note\n1;' + MARK + ' café\n'), { legs: ['request'], airs: R.answers('allow-prompt') }),
        v3: function (r) { return S.check(r.request.scanned.indexOf(MARK) !== -1, 'not scanned: ' + r.request.scanned.slice(0, 160)); }
    },
    {
        finding: 'V32G-G3', title: 'The same under application/x-json',
        setup: Object.assign(latin1File('application/x-json', '{"note":"' + MARK + ' café"}'), { legs: ['request'], airs: R.answers('allow-prompt') }),
        v3: function (r) { return S.check(r.request.scanned.indexOf(MARK) !== -1, 'not scanned'); }
    },
    {
        finding: 'V32G-G3', title: 'The same under application/jsonlines',
        setup: Object.assign(latin1File('application/jsonlines', '{"note":"' + MARK + ' café"}\n'), { legs: ['request'], airs: R.answers('allow-prompt') }),
        v3: function (r) { return S.check(r.request.scanned.indexOf(MARK) !== -1, 'not scanned'); }
    },
    {
        finding: 'V32G-G3g', title: 'Guard: the same Latin-1 bytes as application/octet-stream stay bytes, left out of the scan',
        setup: Object.assign(latin1File('application/octet-stream', 'item;note\n1;' + MARK + ' café\n'), { legs: ['request'], airs: R.answers('allow-prompt') }),
        v3: function (r) { return S.check(r.request.scanned.indexOf(MARK) === -1, 'scanned: ' + r.request.scanned.slice(0, 160)); }
    },

    /* ---- G4: ASCII-only JavaScript ---- */
    {
        finding: 'V32G-G4', title: 'Every JavaScript resource of the SharedFlow is ASCII, so the runtime\'s source encoding cannot change what it does',
        setup: Object.assign(ask(), { legs: ['request'], airs: R.answers('allow-prompt') }),
        v3: function () {
            var dir = jscDir(), bad = [];
            fs.readdirSync(dir).filter(function (f) { return /\.js$/.test(f); }).forEach(function (f) {
                var b = fs.readFileSync(path.join(dir, f));
                for (var i = 0; i < b.length; i++) { if (b[i] > 0x7e || (b[i] < 0x20 && b[i] !== 0x0a && b[i] !== 0x0d && b[i] !== 0x09)) { bad.push(f + ' byte ' + i); break; } }
            });
            return S.check(bad.length === 0, 'non-ASCII in ' + bad.join(', '));
        }
    },

    /* ---- G5: many()'s log note after a byte cut ---- */
    {
        finding: 'V32G-G5', title: 'MCP batch reply, maxScanChars=2097152, truncationFailClosed=false, one answer of 1,100,000 e-acute: the note gives the 1,048,576 characters scanned',
        setup: Object.assign(S.req(S.P.mcp, [{ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'a', arguments: {} } },
                                             { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'b', arguments: {} } }], { Accept: 'application/json, text/event-stream' }),
            { legs: ['request', 'response'], vars: { maxScanChars: '2097152', truncationFailClosed: 'false' }, airs: R.answers('allow-tool'),
              response: S.reply([{ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: new Array(1100001).join('é') }] } },
                                 { jsonrpc: '2.0', id: 2, result: { content: [{ type: 'text', text: 'ok' }] } }]) }),
        v3: function (r) {
            var x = r.response, note = v(x, 'logNote');
            return S.check(/scanned the first 1048576 characters/.test(note) && !/2097152 characters/.test(note), 'note "' + note + '"');
        }
    }
];
