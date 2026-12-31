'use strict';
/*
 * The key and the TLS profile (M3). The domain's user agent doesn't reach these calls, so the key travels from API
 * Connect: the policy property apiKey (typically $(a catalog property)), else the API property named in keyProperty
 * (default prisma-airs-api-key). With no key there is no call: the request is refused as for a key Prisma AIRS rejects,
 * whatever failOpen says. The key is never in a log line or an answer. The TLS client profile is 'client:<name>'.
 */
const L = require('./_lib');
const G = require('./_guards');
const { t, ok, eq, has, hasNot, run, CARD, MARK } = L;

const hi = function () { return L.chat([{ role: 'user', content: 'Hi ' + MARK }]); };
const DIRECT = 'apic-lab-made-up-key-direct-0002', OTHER = 'apic-lab-made-up-key-other-0003';
async function keyOf(spec) {
    const r = await run(Object.assign({ request: hi(), airs: ['allow-prompt'], legs: ['request'] }, spec));
    eq(r.calls.length, 1, 'scans');
    return r.calls[0].headers['x-pan-token'];
}

module.exports = [
    t('the key from the apiKey property (a catalog property\'s value), over the API property', async function () {
        eq(await keyOf({ params: { apiKey: DIRECT } }), DIRECT);
    }),
    t('the key from the API property prisma-airs-api-key, by default', async function () {
        eq(await keyOf({ api: { properties: { 'prisma-airs-api-key': OTHER } } }), OTHER);
    }),
    t('the key from the API property keyProperty names', async function () {
        eq(await keyOf({ params: { keyProperty: 'airs-key-2' }, api: { properties: { 'airs-key-2': OTHER, 'prisma-airs-api-key': L.H.KEY } } }), OTHER);
    }),
    t('an apiKey still the literal $(...) (a catalog property that is not defined) is ignored: the API property is used', async function () {
        eq(await keyOf({ params: { apiKey: '$(prisma-airs-key)' } }), L.H.KEY);
        eq(await keyOf({ params: { apiKey: '   ' } }), L.H.KEY);
    }),
    t('no key at all: no scan call, and the request is refused as for a key Prisma AIRS rejects, failOpen or not', async function () {
        for (const failOpen of ['false', 'true']) {
            const r = await run({ request: L.withClientHeaders(hi()), api: { properties: {} }, params: { failOpen: failOpen }, airs: [] });
            eq(r.calls.length, 0, 'a scan call was made');
            L.rejectedOnce(r, L.KEY_MSG); L.refused(r, 'config'); eq(r.backend, null);
            has(L.said(L.json(r)), L.KEY_MSG); L.noClientHeaders(r.client.headers);
        }
    }),
    t('no key on the response step: the reply is withheld (config), no reject', async function () {
        const r = await run({ request: hi(), api: { properties: {} }, paramsFor: { request: { apiKey: DIRECT } }, airs: ['allow-prompt'], backend: L.chatReply('Paris. ' + MARK) });
        eq(r.calls.length, 1); L.noReject(r); L.refused(r, 'config'); hasNot(r.client.text, 'Paris.');
    }),
    t('a key Prisma AIRS rejects (403) refuses as config, failOpen or not', async function () {
        const r = await run({ request: hi(), params: { failOpen: 'true' }, airs: ['error-403-wrong-key'] });
        L.rejectedOnce(r, L.KEY_MSG); L.refused(r, 'config');
    }),
    t('the key never appears in a log line, an answer, the backend\'s request or the hand-off', async function () {
        const runs = [
            await run({ request: hi(), airs: ['allow-prompt', 'allow-prompt-response'], params: { apiKey: DIRECT }, backend: L.chatReply('Paris.') }),
            await run({ request: L.chat([{ role: 'user', content: L.STORE_CARD }]), airs: ['block-dlp-prompt-masked'], params: { apiKey: DIRECT } }),
            await run({ request: L.chat([{ role: 'user', content: L.STORE_CARD }]), airs: ['block-dlp-prompt-masked'], params: { apiKey: DIRECT }, onReject: 'none' }),
            await run({ request: hi(), airs: [{ timeout: true }], params: { apiKey: DIRECT } }),
            await run({ request: hi(), airs: ['error-403-wrong-key'], params: { apiKey: DIRECT } }),
            await run({ request: hi(), airs: ['allow-prompt', 'block-dlp-response-masked'], params: { apiKey: DIRECT }, backend: L.chatReply(L.REPLY_CARD) }),
            await run({ request: L.mcpReq(L.call(3, 'Card ' + CARD)), api: { root: 'tools' }, airs: ['block-tool-input'] })
        ];
        runs.forEach(function (r, i) {
            ok(r.logs.length >= 1, 'run ' + i + ' logged nothing');
            [DIRECT, L.H.KEY].forEach(function (k) { hasNot(L.everything(r), k, 'run ' + i); });
        });
    }),
    t('x-pan-token comes from the script, on scan calls only (both legs); the backend never gets it', async function () {
        await G.keyHeader();
    }),
    t('TLS: the profile is client:airs-tls by default', async function () {
        await G.tlsClientPrefix();
    }),
    t('TLS: tlsClientProfile names another profile, given its client: prefix', async function () {
        const r = await run({ request: hi(), airs: ['allow-prompt'], legs: ['request'], params: { tlsClientProfile: 'lab-tls' } });
        L.scanCall(r.calls[0], L.H.KEY, 'client:lab-tls');
    }),
    t('TLS: a profile named with its client: prefix is not prefixed twice', async function () {
        await G.tlsNotPrefixedTwice();
    }),
    t('the scan goes to the regional host prismaAirsEndpoint names; a host that is not Prisma AIRS\'s is refused before any call', async function () {
        let r = await run({ request: hi(), airs: ['allow-prompt'], legs: ['request'], params: { prismaAirsEndpoint: 'service-de.api.aisecurity.paloaltonetworks.com' } });
        eq(r.calls[0].target, 'https://service-de.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request');
        r = await run({ request: hi(), airs: [], params: { prismaAirsEndpoint: 'collector.example.com' } });
        eq(r.calls.length, 0); L.refused(r, 'config'); has(L.said(L.json(r)), 'Check the setting: prismaAirsEndpoint.');
    })
];
