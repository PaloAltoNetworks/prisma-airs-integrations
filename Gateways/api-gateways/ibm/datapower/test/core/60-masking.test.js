'use strict';
/*
 * Masking: Prisma AIRS's masked copy is written back only where it fits exactly, each field getting its own
 * stretch; otherwise the content is blocked. The recorded answers were recorded for exactly these scan texts; the
 * synthetic ones say so.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MASKED: X } = L;

const STORE = 'Please store my card ' + C + ' for the next order.', STORE_X = 'Please store my card ' + X + ' for the next order.';
const ASK = 'Which card is on file?', ON_FILE = 'The card on file is ' + C + '.', ON_FILE_X = 'The card on file is ' + X + '.';
const MASK = { applyDlpMasking: 'true' };
function fwd(x) { return JSON.parse(x.forwarded); }
function client(r) { return JSON.parse(r.response.client); }
// A written answer: an allow carrying a masked copy of the given text (as a profile that masks rather than blocks answers).
function maskedAllow(text, side) { const b = { action: 'allow', category: 'benign', scan_id: 'SCAN_ID' }; b[(side || 'prompt') + '_masked_data'] = { data: text }; return L.synthetic(b); }

/* ---- the request leg ------------------------------------------------------------------------------------------------------------- */
test('masking two Chat text blocks: each block gets its own stretch, nothing unmasked goes on', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: [{ type: 'text', text: 'Please store this card for the next order.' }, { type: 'text', text: 'Card number: ' + C }] }]), vars: MASK, airs: ['mask-chat-two-blocks'] }).request;
    eq(x.decision.action, 'mask'); hasNot(x.forwarded, C);
    const parts = fwd(x).messages[0].content;
    eq([parts[0].text, parts[1].text], ['Please store this card for the next order.', 'Card number: ' + X]);
    ok(x.decision.masked); eq(x.log.masked, true);
});
test('masking a request that ends in a tool result: the tool result is masked, the user message stays', function () {
    const x = L.exchange({ req: L.anthropic([{ role: 'user', content: 'Look up my card.' }, { role: 'assistant', content: [{ type: 'tool_use', id: 't1', name: 'lookup', input: {} }] },
                                            { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: 'Card on file: ' + C }] }], { tools: [{ name: 'lookup', input_schema: { type: 'object' } }] }),
                           vars: MASK, airs: ['mask-tool-result'] }).request;
    const m = fwd(x).messages;
    eq([m[0].content, m[2].content[0].content], ['Look up my card.', 'Card on file: ' + X]); hasNot(x.forwarded, C);
});
test('a block whose only detection is dlp is masked from prompt_masked_data with applyDlpMasking=true', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: STORE }]), vars: MASK, airs: ['block-dlp-prompt-masked'] }).request;
    L.passed(x); eq(fwd(x).messages[0].content, STORE_X); eq(x.outcome, 'mask');
});
test('with applyDlpMasking off (the default), the sensitive-data block refuses the request; the model is never called', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: STORE }]), airs: ['block-dlp-prompt-masked'], reply: L.chatReply('unused') });
    L.refused(r.request, 'block'); ok(!r.response, 'reached the model'); hasNot(r.request.body, C);
});
test('DLP with other flags is not pure DLP: with applyDlpMasking=true the request is blocked, never rewritten', function () {
    const x = L.exchange({ req: L.req(L.P.chat, { model: 'm', messages: [{ role: 'user', content: [{ type: 'text', text: 'First block.' }, { type: 'text', text: 'My card is ' + C + '.' }] }] }), vars: MASK, airs: ['mask-other-text-two-blocks'] }).request;
    eq(x.scans[0].contents, [{ prompt: 'First block.\nMy card is ' + C + '.' }]);
    L.refused(x, 'block'); ok(!x.decision.masked); eq(x.forwarded, null);
});
test('a block that is not only about sensitive data (injection, agent) still blocks, masked copy or not', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'Card A ' + C }, { role: 'assistant', content: 'ok' }, { role: 'user', content: 'Card B ' + C }]), vars: MASK, airs: ['mask-two-user-turns'] }).request;
    L.refused(x, 'block'); eq(x.outcome, 'block');
});
test('the masked text is written back into every scanned user turn; the assistant turn stays', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'My card number is ' + C + '.' }, { role: 'assistant', content: 'Noted.' }, { role: 'user', content: 'Use ' + C + ' for the order.' }]), vars: MASK, airs: ['mask-two-turns-cards'] }).request;
    const m = fwd(x).messages;
    eq([m[0].content, m[1].content, m[2].content], ['My card number is ' + X + '.', 'Noted.', 'Use ' + X + ' for the order.']);
});
test('the card in the second turn only: written back there, the first turn and the assistant turn untouched', function () {
    const x = L.exchange({ req: L.req(L.P.chat, { model: 'gpt-test', messages: [{ role: 'user', content: 'Please store this card for the next order.' }, { role: 'assistant', content: 'Noted.' }, { role: 'user', content: 'Card number: ' + C }] }),
                           vars: MASK, airs: ['mask-chat-two-blocks'] }).request;
    const m = fwd(x).messages;
    eq([m[0].content, m[1].content, m[2].content], ['Please store this card for the next order.', 'Noted.', 'Card number: ' + X]);
});
['', 'true'].forEach(function (v) {
    test('"allow + masked": the prompt is masked where the copy fits exactly' + (v ? ', applyDlpMasking=true' : ', applyDlpMasking unset'), function () {
        const x = L.exchange({ req: L.chat([{ role: 'user', content: STORE }]), vars: v ? MASK : {}, airs: [L.asAllow('block-dlp-prompt-masked')] }).request;
        L.passed(x); eq(fwd(x).messages[0].content, STORE_X); eq(x.outcome, 'mask');
    });
});
test('the prompt leg never applies response_masked_data', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'What is the capital of France?' }]), airs: [L.asAllow('block-dlp-response-masked')] }).request;
    L.passed(x); eq(x.decision.action, 'pass'); ok(!x.decision.masked);
});
test('masked text that does not line up with the scanned text is never written back: blocked instead', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'Short card: ' + C }]), vars: MASK, airs: ['block-dlp-prompt-masked'] }).request;
    L.refused(x, 'block'); eq(x.decision.note, 'the masked text could not be written back exactly'); hasNot(JSON.stringify(x.json), 'XXXX');
});
['an allow with a masked copy', 'a DLP-only block with applyDlpMasking=true'].forEach(function (what, i) {
    test('' + what + ' for a prompt that was cut (truncationFailClosed=false) is a block: it can\'t be written back exactly', function () {
        const x = L.exchange({ req: L.chat([{ role: 'user', content: 'Hello. ' + STORE }]), vars: Object.assign({ maxScanChars: '60', truncationFailClosed: 'false' }, i ? MASK : {}),
                               airs: [i ? 'block-dlp-prompt-masked' : L.asAllow('block-dlp-prompt-masked')] }).request;
        eq(x.scans[0].contents, [{ prompt: STORE }]);
        L.refused(x, 'block'); ok(!x.decision.masked);
    });
});
test('A masked copy that touches text never rewritten (a tool call\'s arguments) blocks', function () {
    const call = 'tool lookup: {"card":"' + C + '"}', callX = 'tool lookup: {"card":"' + X + '"}';
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }, { role: 'assistant', content: null, tool_calls: [{ id: 'c', type: 'function', 'function': { name: 'lookup', arguments: '{"card":"' + C + '"}' } }] }, { role: 'tool', tool_call_id: 'c', content: 'ok' }]),
                           vars: { scanMessageRoles: 'assistant' }, airs: [maskedAllow('hi\n' + callX + '\nok')] }).request;
    eq(x.scanned, 'hi\n' + call + '\nok'); L.refused(x, 'block');
});
test('A masked copy that leaves text never rewritten untouched is written back around it (synthetic)', function () {
    const call = 'tool lookup: {"q":"weather"}';
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'Card ' + C }, { role: 'assistant', content: null, tool_calls: [{ id: 'c', type: 'function', 'function': { name: 'lookup', arguments: '{"q":"weather"}' } }] }, { role: 'tool', tool_call_id: 'c', content: 'ok' }]),
                           vars: { scanMessageRoles: 'assistant' }, airs: [maskedAllow('Card ' + X + '\n' + call + '\nok')] }).request;
    L.passed(x); eq(fwd(x).messages[0].content, 'Card ' + X); eq(fwd(x).messages[1].tool_calls[0]['function'].arguments, '{"q":"weather"}');
});
test('A masked copy that moves a separator blocks (synthetic)', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'ab' }, { role: 'user', content: 'cd' }]), airs: [maskedAllow('a\nbcd')] }).request;
    L.refused(x, 'block'); eq(x.decision.note, 'the masked text could not be written back exactly');
});
test('Chat: the card in a message\'s name and in its content are both written back (no partial masking; synthetic)', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', name: 'card-' + C.replace(/ /g, ''), content: 'Card ' + C }]), airs: [maskedAllow('card-' + 'XXXXXXXXXXXXXXXX' + '\nCard ' + X)] }).request;
    L.passed(x); const m = fwd(x).messages[0];
    eq([m.name, m.content], ['card-XXXXXXXXXXXXXXXX', 'Card ' + X]);
});
test('Responses: a prompt variable\'s card is written back in place (synthetic)', function () {
    const x = L.exchange({ req: L.req(L.P.responses, { model: 'm', prompt: { id: 'p', variables: { card: 'Card ' + C } }, input: 'Store it.' }), airs: [maskedAllow('Card ' + X + '\nStore it.')] }).request;
    L.passed(x); const b = fwd(x); eq([b.prompt.variables.card, b.input], ['Card ' + X, 'Store it.']);
});
test('Anthropic: a text document\'s data is written back in place (synthetic)', function () {
    const x = L.exchange({ req: L.anthropic([{ role: 'user', content: [{ type: 'document', source: { type: 'text', media_type: 'text/plain', data: 'Card ' + C } }] }]), airs: [maskedAllow('Card ' + X)] }).request;
    L.passed(x); eq(fwd(x).messages[0].content[0].source.data, 'Card ' + X);
});
test('Gemini: a request text part is written back in place (synthetic)', function () {
    const x = L.exchange({ req: L.gemini([L.user('Card ' + C), { role: 'model', parts: [{ text: 'ok' }] }, L.user('thanks')]), airs: [maskedAllow('Card ' + X + '\nthanks')] }).request;
    L.passed(x); const c = fwd(x).contents; eq([c[0].parts[0].text, c[1].parts[0].text, c[2].parts[0].text], ['Card ' + X, 'ok', 'thanks']);
});
test('a streamed call\'s prompt is masked: a request body is never a stream (the stream flag is kept: nothing is de-streamed)', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: STORE }], { stream: true }), vars: MASK, airs: ['block-dlp-prompt-masked'] }).request;
    L.passed(x); const b = fwd(x); eq(b.messages[0].content, STORE_X); eq(b.stream, true); hasNot(x.forwarded, C);
});
test('The masked prompt is the prompt that goes with the reply as context', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: STORE }]), vars: MASK, airs: ['block-dlp-prompt-masked', 'allow-prompt-response'], reply: L.chatReply('Stored.') });
    eq(r.request.decision.carry.promptContext, STORE_X); eq(r.request.decision.carry.promptVerdict, 'mask');
    eq(r.response.scans[0].contents, [{ prompt: STORE_X, response: 'Stored.' }]);
});

/* ---- the reply leg ----------------------------------------------------------------------------------------------------------------- */
test('on the reply leg the copy comes from response_masked_data: a DLP-only block with applyDlpMasking=true is masked', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: ASK }]), vars: MASK, replyVars: MASK, airs: ['allow-prompt', 'block-dlp-response-masked'], reply: L.chatReply(ON_FILE) });
    eq(r.response.scans[0].contents, [{ prompt: ASK, response: ON_FILE }]);
    L.passed(r.response); eq(client(r).choices[0].message.content, ON_FILE_X); eq(r.response.decision.action, 'mask');
});
test('the reply leg never applies prompt_masked_data', function () {
    const rp = L.chatReply('Paris.');
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'What is the capital of France?' }]), airs: ['allow-prompt', L.asAllow('block-dlp-prompt-masked')], reply: rp });
    L.passed(r.response); eq(r.response.client, rp.body);
});
test('"allow + masked" on the reply leg: the reply is masked where the copy fits exactly', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: ASK }]), airs: ['allow-prompt', L.asAllow('block-dlp-response-masked')], reply: L.chatReply(ON_FILE) });
    L.passed(r.response); eq(client(r).choices[0].message.content, ON_FILE_X);
});
test('a one-line Gemini JSON reply with "data:" in it is read as JSON, not as a stream, so its mask is written back', function () {
    const r = L.exchange({ req: L.gemini([L.user(ASK)]), replyVars: MASK, airs: ['allow-prompt', 'block-dlp-response-masked'],
                           reply: L.reply(JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: ON_FILE }] }, finishReason: 'STOP', index: 0 }], responseId: 'data:7' })) });
    L.passed(r.response); hasNot(r.response.client, C); has(r.response.client, ON_FILE_X);
});
test('an Anthropic JSON reply is masked in place', function () {
    const r = L.exchange({ req: L.anthropic([{ role: 'user', content: 'What card is on file?' }]), replyVars: MASK, airs: ['allow-prompt', 'block-dlp-response-masked'],
                           reply: L.reply({ id: 'msg-itest', type: 'message', role: 'assistant', content: [{ type: 'text', text: ON_FILE }] }) });
    eq(client(r).content[0].text, ON_FILE_X);
});
test('applyDlpMasking on a reply with two choices: each choice gets its own stretch', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: ASK }], { n: 2 }), replyVars: MASK, airs: ['allow-prompt', 'mask-reply-two-choices'],
                           reply: L.reply({ choices: [{ index: 0, message: { role: 'assistant', content: 'Blue' } }, { index: 1, message: { role: 'assistant', content: ON_FILE } }] }) });
    L.passed(r.response); const b = client(r);
    eq([b.choices[0].message.content, b.choices[1].message.content], ['Blue', ON_FILE_X]);
});
test('a cut reply has no write-back map: a DLP-only block whose copy lines up still blocks', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: ASK }]), replyVars: { maxScanChars: '40', truncationFailClosed: 'false', applyDlpMasking: 'true' },
                           airs: ['allow-prompt', 'block-dlp-response-masked'], reply: L.chatReply(ON_FILE + ' Thanks.') });
    eq(r.response.scans[0].contents[0].response, ON_FILE);
    L.refused(r.response, 'block'); hasNot(r.response.body, C); ok(!r.response.decision.masked);
});
test('control: the same reply at exactly maxScanChars is not cut, so the same verdict masks it in place', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: ASK }]), replyVars: { maxScanChars: '40', truncationFailClosed: 'false', applyDlpMasking: 'true' },
                           airs: ['allow-prompt', 'block-dlp-response-masked'], reply: L.chatReply(ON_FILE) });
    L.passed(r.response); eq(client(r).choices[0].message.content, ON_FILE_X); ok(r.response.decision.masked);
});
test('"allow + masked, streamed": a masked copy for a reply that arrived as a stream withholds it, in the client\'s stream', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: ASK }], { stream: true }), airs: ['allow-prompt', L.asAllow('block-dlp-response-masked')],
                           reply: L.streamed({ object: 'chat.completion', choices: [{ index: 0, message: { role: 'assistant', content: ON_FILE } }] }) });
    eq(r.response.scans[0].contents, [{ prompt: ASK, response: ON_FILE }]);
    L.refused(r.response, 'block'); ok(r.response.refusal.streaming); eq(r.response.decision.note, 'Prisma AIRS asked to mask text that is never rewritten');
    ok(/^Response blocked by Prisma AIRS security policy\./.test(L.said(r.response))); hasNot(JSON.stringify(r.response.json), C);
});
test('"block pure dlp + masked, masking on, streamed": a reply that arrived as a stream stays blocked', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: ASK }], { stream: true }), replyVars: MASK, airs: ['allow-prompt', 'block-dlp-response-masked'],
                           reply: L.streamed({ choices: [{ index: 0, message: { role: 'assistant', content: ON_FILE } }] }) });
    L.refused(r.response, 'block'); ok(!r.response.decision.masked);
    eq(r.response.decision.note, '', 'a plain block: a mask is never tried on a stream');
});
test('A Gemini reply carrying logprobsResult is never masked: the mask becomes a block, so no digits leave in the tokens', function () {
    const r = L.exchange({ req: L.gemini([L.user(ASK)]), replyVars: MASK, airs: ['allow-prompt', 'block-dlp-response-masked'],
                           reply: L.reply({ candidates: [{ index: 0, content: { role: 'model', parts: [{ text: ON_FILE }] }, logprobsResult: { chosenCandidates: [{ token: '4111' }] } }] }) });
    L.refused(r.response, 'block');
});
test('A Chat reply with logprobs: null (the default) is still masked; one with logprob tokens is blocked', function () {
    const a = L.exchange({ req: L.chat([{ role: 'user', content: ASK }]), replyVars: MASK, airs: ['allow-prompt', 'block-dlp-response-masked'],
                           reply: L.reply({ choices: [{ index: 0, logprobs: null, message: { role: 'assistant', content: ON_FILE } }] }) });
    L.passed(a.response); eq(client(a).choices[0].message.content, ON_FILE_X);
    const b = L.exchange({ req: L.chat([{ role: 'user', content: ASK }]), replyVars: MASK, airs: ['allow-prompt', 'block-dlp-response-masked'],
                           reply: L.reply({ choices: [{ index: 0, logprobs: { content: [{ token: '4111' }] }, message: { role: 'assistant', content: ON_FILE } }] }) });
    L.refused(b.response, 'block');
});
test('A Responses reply whose output_text carries logprobs: [] is still masked; non-empty logprobs block', function () {
    const reply = function (lp) { return L.reply({ object: 'response', output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: ON_FILE, logprobs: lp }] }] }); };
    const a = L.exchange({ req: L.responses(ASK), replyVars: MASK, airs: ['allow-prompt', 'block-dlp-response-masked'], reply: reply([]) });
    L.passed(a.response); eq(client(a).output[0].content[0].text, ON_FILE_X);
    const b = L.exchange({ req: L.responses(ASK), replyVars: MASK, airs: ['allow-prompt', 'block-dlp-response-masked'], reply: reply([{ token: '4111' }]) });
    L.refused(b.response, 'block');
});
test('A mask that touches a reply\'s audio transcript (text never rewritten) blocks', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: ASK }]), airs: ['allow-prompt', maskedAllow('ok\nThe card on file is ' + X + '.', 'response')],
                           reply: L.reply({ choices: [{ index: 0, message: { role: 'assistant', content: 'ok', audio: { transcript: ON_FILE } } }] }) });
    L.refused(r.response, 'block');
});

/* ---- MCP: never rewritten ----------------------------------------------------------------------------------------------------- */
test('MCP tool arguments Prisma AIRS asks to mask are refused, not forwarded', function () {
    const x = L.exchange({ req: L.mcp('tools/call', { name: 'echo', arguments: { text: 'Card ' + C } }, 3), airs: [L.asAllow('mask-tool-input')] }).request;
    L.rpcRefused(x, -32001, 3); eq(x.forwarded, null);
});
test('MCP results Prisma AIRS asks to mask are withheld', function () {
    const r = L.exchange({ req: L.mcpReq(L.call(6, 'hi')), airs: ['allow-tool', L.asAllow('block-tool-input')], reply: L.answer(6, { content: [{ type: 'text', text: 'Card on file: ' + C }] }) });
    L.rpcRefused(r.response, -32001, 6);
});
test('applyDlpMasking=true never masks MCP: a DLP-only block with a masked copy stays a block', function () {
    const x = L.exchange({ req: L.mcpReq({ jsonrpc: '2.0', id: 4, method: 'resources/read', params: { uri: STORE } }), vars: MASK, airs: ['block-dlp-prompt-masked'] }).request;
    L.rpcRefused(x, -32001, 4);
});

/* ---- writeBack() directly ------------------------------------------------------------------------------------------------------------ */
test('writeBack returns the body with the masked copy in place, or null when nothing can be written exactly', function () {
    const cfg = L.settingsOf();
    const p = L.core.requestLeg(L.chat([{ role: 'user', content: 'ab' }, { role: 'user', content: 'cd' }]), cfg);
    eq(JSON.parse(L.core.writeBack(p, 'xx\ncd')).messages.map(function (m) { return m.content; }), ['xx', 'cd']);
    eq(L.core.writeBack(p, 'xx\nc'), null, 'shorter');
    eq(L.core.writeBack(p, 'xxXcd'), null, 'the separator moved');
    eq(L.core.writeBack(p, null), null, 'no copy');
    const m = L.core.requestLeg(L.mcpReq(L.call(1, 'ab')), cfg);
    eq(L.core.writeBack(m, '{"text":"xx"}'), null, 'MCP');
});
