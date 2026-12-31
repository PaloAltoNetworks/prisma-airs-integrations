'use strict';
/*
 * The log line (one per step, JSON, no content, no key, no profile, no session id; ids from session.globalTransactionID),
 * the settings (airs-settings.js under the policy's properties: a property wins, a blank one leaves the file's value; the
 * glue's SETTING_NAMES is the core's), and what the glue's code may use on this platform.
 */
const fs = require('fs');
const L = require('./_lib');
const { t, ok, eq, has, hasNot, run, CARD, MARK } = L;

const hi = function (headers) { return L.chat([{ role: 'user', content: 'Hi ' + MARK }], {}, headers); };
const FIELDS = ['v', 'leg', 'mode', 'format', 'route', 'stream', 'outcome', 'kind', 'detections', 'scan_id', 'airs_status', 'transaction_id', 'dp_transaction_id', 'chars', 'scans', 'masked', 'ms', 'note'];
function settingNames(src, where) {
    const m = /const SETTING_NAMES = \[([\s\S]*?)\];/.exec(src);
    ok(m, 'no SETTING_NAMES list in ' + where);
    return m[1].split(',').map(function (s) { return s.trim(); }).filter(Boolean).map(function (s) {
        const q = /^'([A-Za-z]+)'$/.exec(s); ok(q, where + ': not a plain name: ' + s); return q[1];
    });
}
// The code without its comments and its string and template text (the glue's regular expressions hold neither).
function codeOf(src) {
    let out = '', i = 0;
    while (i < src.length) {
        const c = src.charAt(i), d = src.charAt(i + 1);
        if (c === '/' && d === '/') { while (i < src.length && src.charAt(i) !== '\n') { i++; } continue; }
        if (c === '/' && d === '*') { const e = src.indexOf('*/', i + 2); i = e < 0 ? src.length : e + 2; out += ' '; continue; }
        if (c === "'" || c === '"' || c === '`') {
            let j = i + 1;
            while (j < src.length && src.charAt(j) !== c) { j += src.charAt(j) === '\\' ? 2 : 1; }
            out += c + c; i = j + 1; continue;
        }
        out += c; i++;
    }
    return out;
}
const profile = function (r) { return r.calls[0].json.ai_profile; };

module.exports = [
    t('one log line per step, JSON, the documented fields, at info for an allow; the ids are session.globalTransactionID', async function () {
        const r = await run({ request: hi(), airs: ['allow-prompt', 'allow-prompt-response'], backend: L.chatReply('Paris.') });
        eq(r.logs.length, 2);
        ['request', 'response'].forEach(function (leg) {
            const line = L.line(r, leg);
            eq(Object.keys(line), FIELDS); eq([line.v, line.leg, line.outcome, line.scan_id, line.scans], ['panw-airs-dp1', leg, 'allow', 'SCAN_ID', '1']);
            eq([line.transaction_id, line.dp_transaction_id], [L.H.GTID, L.H.GTID]);
            ok(typeof line.ms === 'number' && line.ms >= 0, 'ms'); eq(L.lines(r, leg)[0].level, 'info');
        });
        eq(r.calls[0].json.transaction_id, L.H.GTID, 'the scan\'s transaction_id');
    }),
    t('a client\'s x-request-id becomes transaction_id; the gateway\'s id stays in dp_transaction_id, on both steps', async function () {
        const r = await run({ request: hi({ 'x-request-id': 'client-chosen-id-42' }), airs: ['allow-prompt', 'allow-prompt-response'], backend: L.chatReply('Paris.') });
        ['request', 'response'].forEach(function (leg) { const line = L.line(r, leg); eq([line.transaction_id, line.dp_transaction_id], ['client-chosen-id-42', L.H.GTID]); });
    }),
    t('a refusal logs one line at warn, with the kind, the detections and the scan id; a glue failure one line too', async function () {
        let r = await run({ request: L.chat([{ role: 'user', content: L.STORE_CARD }]), airs: ['block-dlp-prompt-masked'] });
        const ls = L.lines(r, 'request');
        eq(ls.length, 1); eq(ls[0].level, 'warn');
        eq([ls[0].json.outcome, ls[0].json.kind, ls[0].json.detections, ls[0].json.scan_id], ['block', 'block', 'prompt.dlp', 'SCAN_ID']);
        r = await run({ request: hi(), airs: [], modules: L.throwing('airs-core', ['requestLeg']) });
        eq(L.lines(r).length, 1); eq(L.lines(r)[0].level, 'warn');
    }),
    t('no log line carries the prompt, the reply, the key, the profile, the session id or a header value', async function () {
        const secretHeaders = { 'x-session-id': 'sess-secret-1', 'x-user-id': 'lab-user-9', Authorization: 'Bearer lab-made-up-bearer-secret' };
        const runs = [
            await run({ request: L.chat([{ role: 'user', content: L.STORE_CARD }], {}, secretHeaders), airs: ['allow-prompt', 'block-dlp-response-masked'], backend: L.chatReply(L.REPLY_CARD + ' ' + MARK) }),
            await run({ request: L.mcpReq(L.call(3, 'Card ' + CARD), { 'Mcp-Session-Id': 'sess-secret-2' }), api: { root: 'tools' }, airs: ['block-tool-input'] }),
            await run({ request: L.chat([{ role: 'user', content: 'Hi ' + MARK }], {}, secretHeaders), airs: [{ timeout: true }] }),
            await run({ request: L.chat([{ role: 'user', content: L.STORE_CARD }], {}, secretHeaders), airs: ['block-dlp-prompt-masked', 'allow-prompt-response'], params: { applyDlpMasking: 'true' }, backend: L.chatReply('Fine. ' + MARK) })
        ];
        runs.forEach(function (r, i) {
            ok(r.logs.length >= 1, 'run ' + i + ' logged nothing');
            r.logs.forEach(function (l) {
                [CARD, MARK, 'Please store', 'The card on file', 'sess-secret', 'lab-user-9', 'lab-made-up-bearer', L.H.PROFILE, L.H.KEY].forEach(function (x) { hasNot(l.text, x, 'run ' + i + ' ' + l.leg); });
            });
        });
    }),
    t('the glue\'s SETTING_NAMES equals airs-core.js\'s SETTING_NAMES (both sources parsed)', async function () {
        const glue = settingNames(L.GLUE, 'airs-apic.js'), core = settingNames(fs.readFileSync(L.H.CORE_FILE, 'utf8'), 'airs-core.js');
        eq(glue, core);
        ok(glue.length === 20, 'the list has ' + glue.length + ' names');
    }),
    t('allowDocumentReferences: refused by default; true as a policy property or in airs-settings.js lets the reference go on, scanned', async function () {
        const fileRef = function () { return L.chat([{ role: 'user', content: [{ type: 'text', text: 'Summarise ' + MARK }, { type: 'file', file: { file_id: 'file-AbC123' } }] }]); };
        let r = await run({ request: fileRef(), airs: [], legs: ['request'] });
        L.rejectedOnce(r); L.refused(r, 'refused'); eq(r.calls.length, 0); eq(r.backend, null);
        has(L.said(L.json(r)), 'it gives a document by reference: a file id');
        for (const spec of [{ params: { allowDocumentReferences: 'true' } }, { settings: { allowDocumentReferences: true } }]) {
            r = await run(Object.assign({ request: fileRef(), airs: ['allow-prompt'], legs: ['request'] }, spec));
            L.noReject(r); eq(r.calls.length, 1); has(JSON.stringify(r.calls[0].json.contents), 'file-AbC123'); has(JSON.stringify(r.calls[0].json.contents), MARK);
        }
        // onScanError=allow and failOpen=true don't open it
        r = await run({ request: fileRef(), airs: ['allow-prompt'], legs: ['request'], settings: { onScanError: 'allow', failOpen: true } });
        L.rejectedOnce(r); L.refused(r, 'refused'); eq(r.calls.length, 0); eq(r.backend, null);
        has(L.said(L.json(r)), 'it gives a document by reference: a file id');
    }),
    t('the policy declares allowDocumentReferences: a property in prisma-airs.yaml and export.xml, false in the shipped airs-settings.js', async function () {
        // the source tree keeps the policy's files in src/apic/udp/, the package in policy/ beside src/
        const path = require('path'), apic = path.dirname(L.H.SETTINGS_FILE);
        const policy = function (name) { const a = path.join(apic, 'udp', name); return fs.existsSync(a) ? a : path.join(apic, '..', '..', 'policy', name); };
        const yaml = fs.readFileSync(policy('prisma-airs.yaml'), 'utf8'), xml = fs.readFileSync(policy('export.xml'), 'utf8');
        ok(/\n    allowDocumentReferences:\n      label: /.test(yaml), 'prisma-airs.yaml has no allowDocumentReferences property');
        ok(xml.indexOf('<Name>allowDocumentReferences</Name>') > 0, 'export.xml has no allowDocumentReferences parameter');
        const shipped = fs.readFileSync(L.H.SETTINGS_FILE, 'utf8');
        ok(/\n    allowDocumentReferences: false,?\n/.test(shipped), 'airs-settings.js does not ship allowDocumentReferences: false');
    }),
    t('settings: the file\'s values reach the core (the profile, appName as DataPower-<appName>)', async function () {
        const r = await run({ request: hi(), airs: ['allow-prompt'], legs: ['request'], settings: { currentProfile: 'file-profile', appName: 'Orders' } });
        eq(profile(r), { profile_name: 'file-profile' }); eq(r.calls[0].json.metadata.app_name, 'DataPower-Orders');
    }),
    t('settings: a policy property wins over airs-settings.js', async function () {
        let r = await run({ request: hi(), airs: ['allow-prompt'], legs: ['request'], settings: { appName: 'Orders' }, params: { currentProfile: 'property-profile', appName: 'Billing' } });
        eq(profile(r), { profile_name: 'property-profile' }); eq(r.calls[0].json.metadata.app_name, 'DataPower-Billing');
        r = await run({ request: L.chat([{ role: 'user', content: L.STORE_CARD }]), airs: ['block-dlp-prompt-masked'], params: { enforcementMode: 'monitor' }, legs: ['request'] });
        L.untouched(r, 'request'); eq(L.line(r, 'request').mode, 'monitor');
    }),
    t('settings: a blank property leaves the file\'s value', async function () {
        for (const blank of ['', '   ']) {
            let r = await run({ request: hi(), airs: ['allow-prompt'], legs: ['request'], params: { currentProfile: blank } });
            eq(profile(r), { profile_name: L.H.PROFILE });
            r = await run({ request: L.chat([{ role: 'user', content: L.STORE_CARD }]), airs: ['block-dlp-prompt-masked'], settings: { enforcementMode: 'enforce' }, params: { enforcementMode: blank } });
            L.rejectedOnce(r); eq(L.line(r, 'request').mode, 'enforce');
        }
    }),
    t('settings: a value that can\'t be read refuses every request, naming the setting', async function () {
        const r = await run({ request: L.withClientHeaders(hi()), airs: [], params: { enforcementMode: 'loud' } });
        L.rejectedOnce(r); L.refused(r, 'config'); eq(r.calls.length, 0);
        eq(L.said(L.json(r)), 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: enforcementMode.');
        L.noClientHeaders(r.client.headers);
    }),
    t('settings: the shipped airs-settings.js as it is (no profile yet) refuses every request, naming currentProfile', async function () {
        const r = await run({ request: hi(), airs: [], settingsSource: 'shipped' });
        L.rejectedOnce(r); L.refused(r, 'config'); has(L.said(L.json(r)), 'Check the setting: currentProfile.');
    }),
    t('SETTINGS-LOAD: a settings module that does not load (a typo when it was edited, or none uploaded) refuses as config; no exception leaves the step', async function () {
        for (const spec of [{ settingsSource: "'use strict';\nmodule.exports = { currentProfile: 'PROFILE_NAME',, };\n" }, { settingsSource: "'use strict';\nmodule.exports = { currentProfile: PROFILE_NAME };\n" }, { settings: null }]) {
            const r = await run(Object.assign({ request: L.withClientHeaders(hi()), airs: [] }, spec));
            eq(r.uncaught, null); L.rejectedOnce(r); L.refused(r, 'config'); eq(r.calls.length, 0); eq(r.backend, null);
            has(L.said(L.json(r)), 'Check the setting: the settings file.'); L.noClientHeaders(r.client.headers);
        }
    }),
    t('the glue\'s code names nothing this platform lacks: no __dirname, __filename, module, exports, process, globalThis, eval, new Function, fs', async function () {
        const code = codeOf(L.GLUE);
        ['__dirname', '__filename', 'module', 'exports', 'process', 'globalThis', 'eval', 'setTimeout'].forEach(function (w) {
            ok(!new RegExp('(^|[^A-Za-z0-9_$.])' + w + '([^A-Za-z0-9_$]|$)').test(code), 'the glue names ' + w);
        });
        ok(!/new\s+Function/.test(code), 'new Function');
        const req = (L.GLUE.match(/require\('[^']*'\)/g) || []).sort();
        eq(req, ["require('./airs-core.js')", "require('./airs-settings.js')", "require('./airs-streams.js')", "require('urlopen')"]);
        ok(/^'use strict';/.test(L.GLUE), 'not strict');
    })
];
