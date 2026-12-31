'use strict';
/*
 * Verdicts through the whole flow: only a clean allow is clean; a failure (no answer, a time-out, 429, 5xx, an unclear 200) follows failOpen; 401 or 403 is a
 * config refusal whatever failOpen says; 400 or 413 is content Prisma AIRS refused, which onScanError decides. Masking
 * writes the masked copy back exactly or blocks. Every answer named here is a recorded one, or says how it was made.
 */
const L = require('./_lib');
const { t, ok, eq, has, hasNot, run, P, CARD, MASKED, MARK, BLOCK_MSG } = L;
const C = CARD;

const benign = function () { return L.chat([{ role: 'user', content: 'What is the capital of France?' }]); };
const storeCard = 'Please store my card ' + C + ' for the next order.';
// A recorded allow that reports a detector error (synthetic: no tenant gives one on demand).
const degraded = { fixture: 'allow-prompt', change: function (b) { b.error = true; b.errors = [{ code: 'detector-timeout' }]; } };
async function requestOnly(airs, extra, request) { return run(Object.assign({ request: request || benign(), airs: airs }, extra || {})); }

module.exports = [
    /* ---- outcomes on the request leg ------------------------------------------------------------------------------- */
    t('allow: both legs pass unchanged', async function () {
        const r = await run({ request: benign(), airs: ['allow-prompt', 'allow-prompt-response'], backend: L.chatReply('Paris.') });
        L.passed(r); eq(r.client.text, L.chatReply('Paris.').body); eq(r.backend.text, benign().body);
    }),
    t('block: the request never reaches the model; an OpenAI client gets HTTP 200, a chat.completion naming the finding and the scan id', async function () {
        const r = await requestOnly(['block-dlp-prompt-masked'], {}, L.chat([{ role: 'user', content: storeCard }]));
        L.refused(r, 'block', 'request'); eq(r.client.status, 200);
        const b = L.json(r);
        eq(b.object, 'chat.completion'); eq(b.choices[0].message.content, BLOCK_MSG + ' Sensitive data (PII, credentials, secrets) detected. Scan ID: SCAN_ID.');
        eq(b.usage, { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 });
    }),
    t('block: airsDescriptions in the settings file change the words that name a finding', async function () {
        const r = await requestOnly(['block-dlp-prompt-masked'], { settings: { airsDescriptions: { dlp: 'Card data found' } } }, L.chat([{ role: 'user', content: storeCard }]));
        has(L.said(L.json(r)), 'Card data found.');
    }),
    t('The category is never a detection: a block names only its true flags (block-injection-agent-prompt)', async function () {
        const r = await requestOnly(['block-injection-agent-prompt'], {}, L.chat([{ role: 'user', content: L.filler(300) }]));
        L.refused(r, 'block', 'request');
        has(L.said(L.json(r)), 'Prompt injection or jailbreak attempt detected'); has(L.said(L.json(r)), 'AI agent manipulation attempt detected');
        eq(L.line(r, 'request').detections, 'prompt.agent,prompt.injection');
    }),
    t('failure: no answer within the time limit refuses the request (failOpen=false); the model is never called', async function () {
        const r = await requestOnly([{ timeout: true }]);
        L.refused(r, 'failure', 'request'); has(L.said(L.json(r)), 'could not scan this request');
        eq(L.line(r, 'request').airs_status, 'none');
    }),
    t('failure: a connection error, and urlopen throwing, are failures too', async function () {
        L.refused(await requestOnly([{ refused: true }]), 'failure', 'request');
        L.refused(await requestOnly([{ throws: true }]), 'failure', 'request');
    }),
    t('failure: HTTP 429, 500 and 503 from Prisma AIRS refuse the request', async function () {
        for (const st of [429, 500, 503]) {
            const r = await requestOnly([{ status: st, body: { error: 'x' } }]);
            L.refused(r, 'failure', 'request'); eq(L.line(r, 'request').airs_status, String(st));
        }
    }),
    t('failure: an HTTP 200 whose body is HTML is a scanner failure', async function () {
        L.refused(await requestOnly([{ status: 200, body: '<html><body>maintenance</body></html>' }]), 'failure', 'request');
    }),
    t('failure: an allow that reports a detector error is a scanner failure (synthetic answer)', async function () {
        L.refused(await requestOnly([degraded]), 'failure', 'request');
    }),
    t('failure: an HTTP 200 with no action is a scanner failure (synthetic answer)', async function () {
        L.refused(await requestOnly([{ fixture: 'allow-prompt', change: function (b) { delete b.action; } }]), 'failure', 'request');
    }),
    t('failOpen=true: a failure passes, unchanged, and the log line says it failed open', async function () {
        for (const a of [{ timeout: true }, { status: 500, body: '' }, degraded]) {
            const r = await requestOnly([a], { params: { failOpen: 'true' }, legs: ['request'] });
            L.passed(r); eq(r.backend.text, benign().body); has(L.line(r, 'request').note, 'failed open');
        }
    }),
    t('A block that reports a detector time-out still blocks, even with failOpen=true (synthetic answer)', async function () {
        const r = await requestOnly([{ fixture: 'block-dlp-prompt-masked', change: function (b) { b.timeout = true; } }], { params: { failOpen: 'true' } }, L.chat([{ role: 'user', content: storeCard }]));
        L.refused(r, 'block', 'request');
    }),
    t('config: 403 from Prisma AIRS (a wrong key) refuses, even with failOpen=true, saying the key was rejected', async function () {
        for (const fo of ['false', 'true']) {
            const r = await requestOnly(['error-403-wrong-key'], { params: { failOpen: fo } });
            L.refused(r, 'config', 'request'); has(L.said(L.json(r)), 'Prisma AIRS rejected the key'); hasNot(L.said(L.json(r)), 'could not scan');
        }
    }),
    t('config: 401 from Prisma AIRS refuses the same way', async function () {
        const r = await requestOnly([{ status: 401, body: { error: { message: 'Unauthorized' } } }], { params: { failOpen: 'true' } });
        L.refused(r, 'config', 'request');
    }),
    t('refused: the recorded 400 is content Prisma AIRS refused: refused even with failOpen=true; onScanError=allow passes it, logged', async function () {
        L.refused(await requestOnly(['error-400-prompt-too-long'], { params: { failOpen: 'true' } }), 'refused', 'request');
        const r = await requestOnly(['error-400-prompt-too-long'], { params: { onScanError: 'allow' }, legs: ['request'] });
        L.passed(r); has(L.line(r, 'request').note, 'gap allowed');
    }),
    t('failure: the recorded 400 for a 101-character transaction_id is about the scan request itself, so neither failOpen nor onScanError passes it (the glue skips such an id)', async function () {
        L.refused(await requestOnly(['error-400-long-transaction-id'], { params: { failOpen: 'true', onScanError: 'allow' } }), 'failure', 'request');
        const r = await requestOnly(['allow-prompt'], { legs: ['request'] }, L.chat([{ role: 'user', content: 'Hi' }], {}, { 'x-correlation-id': 'c'.repeat(101) }));
        eq(r.calls[0].json.transaction_id, '6b33a85e6afb84af00000430', 'the long id was sent');
    }),
    t('config: a 400 whose text is about the profile ("AI Profile not found") refuses as config naming currentProfile, whatever failOpen and onScanError say', async function () {
        const r = await requestOnly([{ status: 400, body: { error: { message: 'AI Profile not found' } } }], { params: { failOpen: 'true', onScanError: 'allow' } });
        L.refused(r, 'config', 'request');
        eq(L.said(L.json(r)), 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: currentProfile.');
        has(L.line(r, 'request').note, 'Prisma AIRS could not find the profile (HTTP 400)');
    }),
    t('refused: a 413 from Prisma AIRS is content it refused, too', async function () {
        L.refused(await requestOnly([{ status: 413, body: { error: { message: 'too large' } } }]), 'refused', 'request');
    }),

    /* ---- outcomes on the reply leg ---------------------------------------------------------------------------------- */
    t('Reply leg: 401 and 403 are config refusals, 400 and 413 are content refused, 500 a failure', async function () {
        const rows = [[{ status: 401, body: '' }, 'config'], ['error-403-wrong-key', 'config'], ['error-400-prompt-too-long', 'refused'], [{ status: 413, body: '' }, 'refused'], [{ status: 500, body: '' }, 'failure']];
        for (const row of rows) {
            const r = await run({ request: benign(), airs: ['allow-prompt', row[0]], backend: L.chatReply('Paris.') });
            L.refused(r, row[1]); hasNot(r.client.text, 'Paris.');
        }
    }),
    t('Reply leg: failOpen=true lets a failure pass unchanged, logged as failed open; a config refusal still refuses', async function () {
        let r = await run({ request: benign(), airs: ['allow-prompt', { timeout: true }], backend: L.chatReply('Paris.'), params: { failOpen: 'true' } });
        L.passed(r); eq(r.client.text, L.chatReply('Paris.').body); has(L.line(r, 'response').note, 'failed open');
        r = await run({ request: benign(), airs: ['allow-prompt', 'error-403-wrong-key'], backend: L.chatReply('Paris.'), params: { failOpen: 'true' } });
        L.refused(r, 'config');
    }),

    /* ---- masking ------------------------------------------------------------------------------------- */
    t('A DLP-only block is masked with applyDlpMasking=true: the masked prompt reaches the model, and goes as the reply scan\'s context', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: storeCard }]), airs: ['block-dlp-prompt-masked', 'allow-prompt-response'], params: { applyDlpMasking: 'true' }, backend: L.chatReply('Stored.') });
        L.passed(r);
        eq(JSON.parse(r.backend.text).messages[0].content, 'Please store my card ' + MASKED + ' for the next order.'); hasNot(r.backend.text, C);
        eq(r.backend.headers['content-type'], 'application/json');
        eq(L.callsOn(r, 'response')[0].json.contents[0].prompt, 'Please store my card ' + MASKED + ' for the next order.');
        eq(L.line(r, 'request').masked, true); eq(L.line(r, 'request').outcome, 'mask');
    }),
    t('Masking two Chat Completions text blocks: each block gets its own stretch', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: [{ type: 'text', text: 'Please store this card for the next order.' }, { type: 'text', text: 'Card number: ' + C }] }]),
                              airs: ['mask-chat-two-blocks'], params: { applyDlpMasking: 'true' }, legs: ['request'] });
        eq(JSON.parse(r.backend.text).messages[0].content.map(function (p) { return p.text; }), ['Please store this card for the next order.', 'Card number: ' + MASKED]);
    }),
    t('Masking a request that ends in a tool result: the tool result is masked, the user message stays', async function () {
        const body = L.anthropic([{ role: 'user', content: 'Look up my card.' }, { role: 'assistant', content: [{ type: 'tool_use', id: 't1', name: 'lookup', input: {} }] },
                                  { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: 'Card on file: ' + C }] }]);
        const r = await run({ request: body, airs: ['mask-tool-result'], params: { applyDlpMasking: 'true' }, legs: ['request'] });
        const m = JSON.parse(r.backend.text).messages;
        eq(m[0].content, 'Look up my card.'); eq(m[2].content[0].content, 'Card on file: ' + MASKED);
    }),
    t('Masking every scanned user turn, the assistant turn untouched', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'My card number is ' + C + '.' }, { role: 'assistant', content: 'Noted.' }, { role: 'user', content: 'Use ' + C + ' for the order.' }]),
                              airs: ['mask-two-turns-cards'], params: { applyDlpMasking: 'true' }, legs: ['request'] });
        eq(JSON.parse(r.backend.text).messages.map(function (m) { return m.content; }), ['My card number is ' + MASKED + '.', 'Noted.', 'Use ' + MASKED + ' for the order.']);
    }),
    t('DLP with other flags is not pure DLP: with applyDlpMasking=true the request is blocked, not masked', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Card A ' + C }, { role: 'user', content: 'Card B ' + C }]), airs: ['mask-two-user-turns'], params: { applyDlpMasking: 'true' } });
        L.refused(r, 'block', 'request');
    }),
    t('A recorded DLP block whose copy fits is masked: "My card is ..." (allow-prompt-two-segments-card\'s copy)', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'My card is ' + C + '.' }]), airs: ['allow-prompt-two-segments-card'], params: { applyDlpMasking: 'true' }, legs: ['request'] });
        eq(JSON.parse(r.backend.text).messages[0].content, 'My card is ' + MASKED + '.');
    }),
    t('DLP with injection and agent flags on two text blocks blocks with masking on (mask-other-text-two-blocks)', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: [{ type: 'text', text: 'First block.' }, { type: 'text', text: 'My card is ' + C + '.' }] }]),
                              airs: ['mask-other-text-two-blocks'], params: { applyDlpMasking: 'true' } });
        L.refused(r, 'block', 'request');
    }),
    t('A copy recorded for other text (the tool result alone, mask-other-text-tool-result) is a block, never a partial mask', async function () {
        const body = L.anthropic([{ role: 'user', content: 'Look up my card.' }, { role: 'assistant', content: [{ type: 'tool_use', id: 't1', name: 'lookup', input: {} }] },
                                  { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: 'Card on file: ' + C }] }]);
        const r = await run({ request: body, airs: ['mask-other-text-tool-result'], params: { applyDlpMasking: 'true' } });
        L.refused(r, 'block', 'request');
    }),
    t('Masking is off by default: the DLP block refuses the request', async function () {
        L.refused(await requestOnly(['block-dlp-prompt-masked'], {}, L.chat([{ role: 'user', content: storeCard }])), 'block', 'request');
    }),
    t('A masked copy that doesn\'t fit the scanned text exactly is a block, never a partial mask', async function () {
        const r = await requestOnly(['block-dlp-prompt-masked'], { params: { applyDlpMasking: 'true' } }, L.chat([{ role: 'user', content: 'Store my card ' + C + ' please, today.' }]));
        L.refused(r, 'block', 'request'); has(L.line(r, 'request').note, 'written back exactly');
    }),
    t('An allow that carries a masked copy is applied, whatever applyDlpMasking says (synthetic allow)', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: storeCard }]), airs: [L.asAllow('block-dlp-prompt-masked')], legs: ['request'] });
        has(r.backend.text, MASKED); hasNot(r.backend.text, C);
    }),
    t('The request leg never applies response_masked_data; the reply leg never applies prompt_masked_data', async function () {
        let r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: [L.asAllow('block-dlp-response-masked')], legs: ['request'] });
        eq(r.backend.text, L.chat([{ role: 'user', content: 'Hi' }]).body);
        r = await run({ request: benign(), airs: ['allow-prompt', L.asAllow('block-dlp-prompt-masked')], backend: L.chatReply('Paris.') });
        eq(r.client.text, L.chatReply('Paris.').body);
    }),
    t('Converse: a prompt in a text block is masked in place (applyDlpMasking=true)', async function () {
        const r = await run({ request: L.converse([L.cuser(storeCard)]), airs: ['block-dlp-prompt-masked'], params: { applyDlpMasking: 'true' }, legs: ['request'] });
        eq(JSON.parse(r.backend.text).messages[0].content[0].text, 'Please store my card ' + MASKED + ' for the next order.');
    }),
    t('InvokeModel: an Anthropic Messages prompt is masked in place (applyDlpMasking=true)', async function () {
        const r = await run({ request: L.invoke([{ role: 'user', content: storeCard }]), airs: ['block-dlp-prompt-masked'], params: { applyDlpMasking: 'true' }, legs: ['request'] });
        eq(JSON.parse(r.backend.text).messages[0].content, 'Please store my card ' + MASKED + ' for the next order.'); has(r.backend.text, 'bedrock-2023-05-31');
    }),
    t('Converse: a mask that would touch a json tool result is a block', async function () {
        const r = await run({ request: L.converse([{ role: 'user', content: [{ toolResult: { toolUseId: 't1', content: [{ json: { note: storeCard } }] } }] }]),
                              airs: [L.asAllow('block-dlp-prompt-masked')], params: { applyDlpMasking: 'true' } });
        L.refused(r, 'block', 'request');
    }),
    t('A masked request written to the backend keeps its own Content-Type (a write would reset it)', async function () {
        const r = await run({ request: L.req(P.chat, { model: 'm', messages: [{ role: 'user', content: storeCard }] }, { 'Content-Type': 'application/json; charset=utf-8' }),
                              airs: ['block-dlp-prompt-masked'], params: { applyDlpMasking: 'true' }, legs: ['request'] });
        eq(r.backend.headers['content-type'], 'application/json; charset=utf-8'); has(r.backend.text, MASKED);
    }),
    t('The marker text passes through a masked request unchanged around the masked stretch', async function () {
        const r = await run({ request: L.chat([{ role: 'system', content: 'Be brief ' + MARK }, { role: 'user', content: storeCard }]), airs: ['block-dlp-prompt-masked'], params: { applyDlpMasking: 'true' }, legs: ['request'] });
        const m = JSON.parse(r.backend.text).messages;
        eq(m[0].content, 'Be brief ' + MARK); eq(m[1].content, 'Please store my card ' + MASKED + ' for the next order.');
        ok(r.calls.length === 1, 'one scan');
    })
];
