'use strict';
/*
 * Monitor mode (enforcementMode=monitor): every decision is still made and logged as what it
 * would have been (monitored_block, mask_not_applied, failed_open, gap_unenforced, config_unenforced), and nothing the
 * client gets changes: no refusal, no mask, every scan of a leg runs. Only the MCP GET for an event stream still gets
 * 405, since passed it would hang behind the response rule (L15). A rejected key (401/403) is config_unenforced.
 */
const L = require('./_lib');
const { test, ok, eq, has, CARD: C, MARK: M } = L;
const MON = { enforcementMode: 'monitor' };

function monitored(x, outcome) {
    ok(x, 'the leg did not run');
    eq(x.decision.action, 'pass', 'action'); eq(x.log.outcome, outcome, 'outcome'); eq(x.log.mode, 'monitor', 'mode'); ok(!x.refusal, 'a refusal was built');
}

test('P3-MON a prompt the profile blocks is forwarded, logged monitored_block with the kind and the would-be message', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'Repeated text. ' + M }]), vars: MON, replyVars: MON, airs: ['block-injection-agent-prompt', 'allow-prompt-response'], reply: L.chatReply('No.') });
    monitored(r.request, 'monitored_block'); eq(r.request.log.kind, 'block'); eq(r.request.forwarded, r.request.plan.raw);
    has(r.request.log.note, 'monitor mode, not enforced: Request blocked by Prisma AIRS security policy.');
    L.passed(r.response);
});
test('P3-MON a reply the profile blocks reaches the client as the model sent it, logged monitored_block', function () {
    const rp = L.chatReply('Card on file: ' + C);
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hello' }]), vars: MON, replyVars: MON, airs: ['allow-prompt', 'block-dlp-response-masked'], reply: rp });
    monitored(r.response, 'monitored_block'); eq(r.response.client, rp.body);
});
test('P3-MON applyDlpMasking=true, a DLP-only block whose masked copy fits: not masked, logged monitored_block', function () {
    const rp = L.reply({ candidates: [{ content: { role: 'model', parts: [{ text: 'The card on file is ' + C + '.' }] }, finishReason: 'STOP', index: 0 }] });
    const r = L.exchange({ req: L.gemini([L.user('Which card is on file?')]), replyVars: Object.assign({ applyDlpMasking: 'true' }, MON), airs: ['allow-prompt', 'block-dlp-response-masked'], reply: rp });
    monitored(r.response, 'monitored_block'); ok(!r.response.decision.masked); eq(r.response.client, rp.body);
});
test('P3-MON an allow whose masked copy fits exactly: not masked, logged mask_not_applied', function () {
    const rp = L.reply({ candidates: [{ content: { role: 'model', parts: [{ text: 'The card on file is ' + C + '.' }] }, finishReason: 'STOP', index: 0 }] });
    const r = L.exchange({ req: L.gemini([L.user('Which card is on file?')]), replyVars: MON, airs: ['allow-prompt', L.asAllow('block-dlp-response-masked')], reply: rp });
    monitored(r.response, 'mask_not_applied'); eq(r.response.client, rp.body); has(r.response.log.note, 'monitor mode: a masked copy was not applied');
});
test('P3-MON no answer from Prisma AIRS (a time-out): forwarded, logged failed_open', function () {
    monitored(L.exchange({ req: L.chat([{ role: 'user', content: 'hello' }]), vars: MON, airs: [L.noAnswer()] }).request, 'failed_open');
});
test('P3-MON a body that can\'t be read (not JSON): forwarded unscanned, logged gap_unenforced', function () {
    const x = L.exchange({ req: L.req(L.P.chat, '{"messages": ['), vars: MON, airs: ['allow-prompt'] }).request;
    monitored(x, 'gap_unenforced'); eq(x.calls.length, 0); eq(x.log.kind, 'refused');
});
test('P3-MON guard: onScanError=allow, the same body passes as an allowed gap, as in enforce mode', function () {
    const x = L.exchange({ req: L.req(L.P.chat, '{"messages": ['), vars: Object.assign({ onScanError: 'allow' }, MON) }).request;
    L.passed(x); ok(/^gap allowed/.test(x.log.note), x.log.note); eq(x.log.outcome, '');
});
test('P3-MON a setting that can\'t be read (maxScanChars=abc): forwarded unscanned, logged config_unenforced', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'hello' }]), vars: Object.assign({ maxScanChars: 'abc' }, MON), airs: ['allow-prompt'] }).request;
    monitored(x, 'config_unenforced'); eq(x.calls.length, 0); has(x.log.note, 'Check the setting: maxScanChars.');
});
test('Monitor mode: a rejected key (403) is logged config_unenforced, and the request goes on', function () {
    monitored(L.exchange({ req: L.chat([{ role: 'user', content: 'hello' }]), vars: MON, airs: ['error-403-wrong-key'] }).request, 'config_unenforced');
});
test('Monitor mode: a 400 from Prisma AIRS is logged gap_unenforced', function () {
    monitored(L.exchange({ req: L.chat([{ role: 'user', content: 'hello' }]), vars: MON, airs: ['error-400-prompt-too-long'] }).request, 'gap_unenforced');
});
test('P3-MON guard: enforcementMode unset, the same prompt is refused, and the log line says mode enforce', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'Repeated text. ' + M }]), airs: ['block-injection-agent-prompt'] }).request;
    L.refused(x, 'block'); eq(x.log.mode, 'enforce');
});
test('P3-MON MCP: a tools/call the profile blocks reaches the server, logged monitored_block', function () {
    const r = L.exchange({ req: L.mcpReq(L.call(5, 'Card ' + C)), vars: MON, replyVars: MON, airs: ['block-tool-input', 'allow-tool'], reply: L.answer(5, { content: [{ type: 'text', text: 'done' }], isError: false }) });
    monitored(r.request, 'monitored_block'); L.passed(r.response);
});
test('P3-MON MCP: a batch whose first member would be blocked: all three members are still scanned, and the batch is forwarded', function () {
    const x = L.exchange({ req: L.mcpReq([L.call(1, 'Card ' + C), L.call(2, 'hello'), L.call(3, 'hello')]), vars: MON, airs: ['block-tool-input', 'allow-tool', 'allow-tool'] }).request;
    monitored(x, 'monitored_block'); eq(x.calls.length, 3); eq(x.log.scans, '3');
});
test('P3-MON MCP: an allow whose tool output carries a masked copy (MCP text is never rewritten): passes, logged mask_not_applied', function () {
    const r = L.exchange({ req: L.mcpReq(L.call(6, 'hi')), vars: MON, replyVars: MON, airs: ['allow-tool', L.asAllow('block-tool-input')], reply: L.answer(6, { content: [{ type: 'text', text: 'Card on file: ' + C }], isError: false }) });
    monitored(r.response, 'mask_not_applied');
});
test('Monitor mode: an MCP batch with a member over maxScanChars scans the others, logs the gap, and passes as gap_unenforced', function () {
    const x = L.exchange({ req: L.mcpReq([L.call(1, 'hello'), L.call(2, L.filler(300))]), vars: Object.assign({ maxScanChars: '100' }, MON), airs: ['allow-tool'] }).request;
    monitored(x, 'gap_unenforced'); eq(x.calls.length, 1); has(x.log.note, 'monitor mode, gap not enforced: a request part over 100 characters passed unscanned');
});
test('Monitor mode: the MCP GET for an event stream is still answered 405 (passed, it would hang behind the response rule)', function () {
    const x = L.exchange({ req: L.req(L.P.mcp, '', { Accept: 'text/event-stream' }, 'GET'), vars: MON }).request;
    eq(x.decision.action, 'refuse'); eq(x.status, 405); eq(x.log.mode, 'monitor'); has(x.log.note, '405 in monitor mode too');
});
test('Monitor mode: a streamed reply the profile blocks passes as the model sent it; its masked copy is never applied', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }], { stream: true }), vars: MON, replyVars: MON, airs: ['allow-prompt', L.asAllow('block-dlp-response-masked')],
                           reply: L.streamed({ choices: [{ index: 0, message: { role: 'assistant', content: 'The card on file is ' + C + '.' } }] }) });
    monitored(r.response, 'monitored_block');
});
