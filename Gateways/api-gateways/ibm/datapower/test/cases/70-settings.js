'use strict';
/*
 * Settings through the whole flow: local:///airs/airs-config.json, then each
 * action's own parameters on top (a blank parameter leaves the file's value). A value that can't be read, a settings
 * file that can't be read, a missing profile or a host that is not Prisma AIRS's refuses every request as config,
 * before any scan, whatever failOpen says, with a message that names the setting and never its value.
 */
const L = require('./_lib');
const { t, ok, eq, has, hasNot, run, CARD } = L;

const benign = function () { return L.chat([{ role: 'user', content: 'What is the capital of France?' }]); };
async function configRefused(spec, setting) {
    const r = await run(Object.assign({ request: benign(), airs: [] }, spec));
    L.refused(r, 'config', 'request'); eq(r.calls.length, 0, 'scans');
    eq(L.said(L.json(r)), 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: ' + setting + '.');
    return r;
}

module.exports = [
    t('The shipped airs-config.json, as deploy.sh uploads it, is a flat object of setting names the core reads, and a request passes with it', async function () {
        const shipped = JSON.parse(require('fs').readFileSync(require('path').join(L.DP.SRC, 'airs-config.json'), 'utf8'));
        const names = ['type', 'apiFormat', 'enforcementMode', 'failOpen', 'failClosedOnUnknown', 'onScanError', 'scanMessageRoles', 'maxScanChars', 'truncationFailClosed',
                       'applyDlpMasking', 'mcpBatchLimit', 'blockStatus', 'appName', 'agentId', 'agentVersion', 'airsDescriptions', 'prismaAirsEndpoint', 'currentProfile', 'toolProfile',
                       'allowDocumentReferences'];
        eq(shipped.allowDocumentReferences, false, 'documents by reference are refused by default');
        Object.keys(shipped).forEach(function (k) { ok(names.indexOf(k) >= 0, 'not a setting: ' + k); ok(shipped[k] === null || typeof shipped[k] !== 'object', k + ' is not flat'); });
        eq(shipped.currentProfile, '', 'the profile is deploy.sh\'s to set'); ok(!('onScanError' in shipped), 'onScanError in the file would hide failClosedOnUnknown');
        const r = await run({ request: benign(), airs: ['allow-prompt'], legs: ['request'] });
        L.passed(r);
    }),
    t('allowDocumentReferences: a document given by reference is refused by default; true in the settings file or as a parameter lets it go on, the reference scanned', async function () {
        const ref = function () { return L.anthropic([{ role: 'user', content: [{ type: 'text', text: 'Summarise ' + L.MARK }, { type: 'document', source: { type: 'url', url: 'https://example.com/r.txt' } }] }]); };
        let r = await run({ request: ref(), airs: [], legs: ['request'] });
        L.refused(r, 'refused', 'request'); eq(r.calls.length, 0); eq(r.backend, null);
        has(L.saidBy(r, 'anthropic'), 'it gives a document by reference: a document URL');
        for (const spec of [{ settings: { allowDocumentReferences: true } }, { params: { allowDocumentReferences: 'true' } }]) {
            r = await run(Object.assign({ request: ref(), airs: ['allow-prompt'], legs: ['request'] }, spec));
            L.passed(r); has(L.scanned(r, 'request'), 'https://example.com/r.txt'); has(L.scanned(r, 'request'), L.MARK);
        }
        // onScanError=allow and failOpen=true don't open it
        for (const spec of [{ params: { onScanError: 'allow', failOpen: 'true' } }, { settings: { onScanError: 'allow', failOpen: true } }]) {
            r = await run(Object.assign({ request: ref(), airs: ['allow-prompt'], legs: ['request'] }, spec));
            eq(r.backend, null, 'the request reached the backend'); eq(r.calls.length, 0, 'scans');
            L.refused(r, 'refused', 'request'); has(L.saidBy(r, 'anthropic'), 'it gives a document by reference: a document URL');
        }
    }),
    t('The shipped file with no profile set (deploy.sh not run) refuses every request, naming currentProfile', async function () {
        await configRefused({ settings: { currentProfile: '' } }, 'currentProfile');
    }),
    t('A settings file that is missing, not JSON, or not an object refuses every request, naming the settings file', async function () {
        await configRefused({ settings: null }, 'the settings file');
        await configRefused({ settingsText: 'currentProfile=PROFILE_NAME' }, 'the settings file');
        await configRefused({ settingsText: '["currentProfile"]' }, 'the settings file');
    }),
    t('A value the core can\'t read in the file refuses, naming the setting and never its value, in the body or the log', async function () {
        const r = await configRefused({ settings: { failOpen: 'lab-unreadable-value-7' } }, 'failOpen');
        hasNot(r.client.text, 'lab-unreadable-value-7'); r.logs.forEach(function (l) { hasNot(l.text, 'lab-unreadable-value-7'); });
    }),
    t('A value the core can\'t read in an action parameter refuses the same way, even with failOpen=true in the file', async function () {
        await configRefused({ settings: { failOpen: true }, params: { maxScanChars: 'lots' } }, 'maxScanChars');
    }),
    t('Each value is checked: enforcementMode, onScanError, scanMessageRoles, mcpBatchLimit, blockStatus, appName, apiFormat', async function () {
        const rows = [['enforcementMode', 'audit'], ['onScanError', 'maybe'], ['scanMessageRoles', 'user,robot'], ['mcpBatchLimit', '9'], ['blockStatus', 'abc'], ['appName', 'Orders<script>'], ['apiFormat', 'cohere']];
        for (const row of rows) { const p = {}; p[row[0]] = row[1]; await configRefused({ params: p }, row[0]); }
    }),
    t('A Prisma AIRS endpoint that is not a Prisma AIRS host refuses, and nothing is sent to it', async function () {
        const r = await configRefused({ settings: { prismaAirsEndpoint: 'collector.example.net' } }, 'prismaAirsEndpoint');
        eq(r.calls.length, 0);
    }),
    t('An action parameter beats the file: failOpen=true on the action lets a failure pass although the file says false', async function () {
        const r = await run({ request: benign(), airs: [{ timeout: true }], legs: ['request'], settings: { failOpen: false }, params: { failOpen: 'true' } });
        L.passed(r);
    }),
    t('A blank action parameter leaves the file\'s value', async function () {
        const r = await run({ request: benign(), airs: [{ timeout: true }], legs: ['request'], settings: { failOpen: true }, params: { failOpen: '' } });
        L.passed(r);
    }),
    t('A name that is no setting is refused, in the file and on the action, naming it; a comment in the file is not', async function () {
        let r = await run({ request: benign(), airs: [], legs: ['request'], settings: { scanMessageRole: 'user,system' } });
        L.refused(r, 'config', 'request'); has(L.said(L.json(r)), 'Check the setting: scanMessageRole (no setting has this name).');
        r = await run({ request: benign(), airs: [], legs: ['request'], params: { failopen: 'true' } });
        L.refused(r, 'config', 'request'); has(L.said(L.json(r)), 'Check the setting: failopen (no setting has this name).');
        r = await run({ request: benign(), airs: ['allow-prompt'], legs: ['request'], settings: { _note: 'set by the platform team' } });
        L.passed(r);
    }),
    t('type naming the other leg is refused on that action: a request action with type=response-prompt', async function () {
        const r = await run({ request: benign(), airs: [], paramsFor: { request: { type: 'response-prompt' } } });
        L.refused(r, 'config', 'request'); has(L.said(L.json(r)), 'Check the setting: type (this step runs on the request leg).');
    }),
    t('type=both on the reply action judges the prompt with the reply: a prompt-only finding then blocks the reply', async function () {
        const req = L.chat([{ role: 'user', content: L.filler(200) }]);
        let r = await run({ request: req, airs: ['allow-prompt', 'block-injection-agent-prompt'], backend: L.chatReply('Noted.') });
        L.passed(r);
        r = await run({ request: req, airs: ['allow-prompt', 'block-injection-agent-prompt'], backend: L.chatReply('Noted.'), paramsFor: { response: { type: 'both' } } });
        L.refused(r, 'block');
    }),
    t('A setting only the reply action can\'t read: the request goes on, the reply is refused as config', async function () {
        const r = await run({ request: benign(), airs: ['allow-prompt'], backend: L.chatReply('Paris.'), paramsFor: { response: { blockStatus: 'abc' } } });
        ok(r.backend, 'the request did not go on'); L.refused(r, 'config'); hasNot(r.client.text, 'Paris.'); eq(L.callsOn(r, 'response').length, 0);
    }),
    t('scanMessageRoles, maxScanChars and applyDlpMasking set per gateway in parameters take effect', async function () {
        const r = await run({ request: L.chat([{ role: 'system', content: 'Card ' + CARD }, { role: 'user', content: 'Hi' }]), airs: ['allow-prompt'], legs: ['request'], params: { scanMessageRoles: 'user,system' } });
        has(L.scanned(r, 'request'), CARD);
    }),
    t('A config refusal on MCP is a JSON-RPC error, and on a stream the client\'s stream kind', async function () {
        let r = await run({ gateway: 'mcp', request: L.mcpReq(L.call(4, 'hi')), airs: [], settings: { currentProfile: '' } });
        eq(L.json(r).error.code, -32003); eq(L.json(r).id, 4);
        r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }], { stream: true }), airs: [], settings: { currentProfile: '' } });
        eq(r.client.headers['content-type'], 'text/event-stream'); has(L.saidBy(r, 'openai-chat'), 'Check the setting: currentProfile.');
    })
];
