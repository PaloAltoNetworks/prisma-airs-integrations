'use strict';
/*
 * The verdict: judging a Prisma AIRS answer and deciding the leg: which answers are verdicts, the detections, the
 * decision with each setting, failures, and a block on the prompt's detections alone. HTTP 401 or 403 from Prisma AIRS
 * is a configuration problem (the scripts can't see the key), whatever failOpen says.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MARK: M } = L;
const core = L.core;

const BENIGN = 'What is the capital of France?', PARIS = 'Paris.';
const NOT_SCANNED = 'Prisma AIRS could not scan this request, so it was not forwarded.';
const REPLY_NOT_SCANNED = 'Prisma AIRS could not scan this response, so it was withheld.';
const KEY_REJECTED = 'Prisma AIRS is not configured correctly, so it refused this request. Prisma AIRS rejected the key.';
function chat(text) { return L.chat([{ role: 'user', content: text }]); }
function one(answer, vars) { return L.exchange({ req: chat(BENIGN), vars: vars, airs: [answer] }).request; }

/* ---- judge(): only a clean allow or block is a verdict --------------------------------------------------------------------- */
test('judge: HTTP 200 with action allow or block is a verdict; the body is kept', function () {
    const a = core.judge(L.recorded('allow-prompt')), b = core.judge(L.recorded('block-dlp-prompt-masked'));
    eq([a.status, a.outcome, a.note], [200, 'allow', '']); eq(a.body.scan_id, 'SCAN_ID');
    eq([b.outcome, b.body.category], ['block', 'malicious']);
});
test('judge: the answer body may come as text, a Buffer, or already parsed', function () {
    const fx = L.fixture('allow-prompt').body;
    eq(core.judge({ status: 200, body: Buffer.from(JSON.stringify(fx)) }).outcome, 'allow');
    eq(core.judge({ status: 200, body: fx }).outcome, 'allow');
    eq(core.judge({ status: '200', body: JSON.stringify(fx) }).outcome, 'allow');
});
test('judge: no answer (an error, no status, or a status that is not a number) is a failure', function () {
    [L.noAnswer(), {}, { status: null }, { status: 'abc' }, null, { error: true, status: 200, body: '{"action":"allow"}' }].forEach(function (a) {
        const j = core.judge(a); eq([j.status, j.outcome, j.note], [null, 'failure', 'no answer from Prisma AIRS'], JSON.stringify(a));
    });
});
test('judge: 400 and 413 are content Prisma AIRS refused; 401 and 403 a rejected key; any other status a failure', function () {
    eq(core.judge(L.recorded('error-400-prompt-too-long')).outcome, 'refused');
    eq(core.judge(L.status(413, '')).note, 'Prisma AIRS refused the content (HTTP 413)');
    eq(core.judge(L.recorded('error-403-wrong-key')).outcome, 'config');
    eq(core.judge(L.status(401, '{"error":{"message":"Invalid API Key"}}')).note, 'Prisma AIRS rejected the key (HTTP 401)');
    eq(core.judge(L.status(504, '')).note, 'Prisma AIRS answered HTTP 504');
    eq(core.judge(L.status(302, '')).outcome, 'failure');
});

/* ---- the verdict gate ----------------------------------------------------------------------------------------------- */
function failureCase(title, answer, vars) {
    test('' + title, function () {
        const x = one(answer, vars);
        L.refused(x, 'failure'); eq(x.outcome, 'failure');
        ok(L.said(x).indexOf(NOT_SCANNED) === 0, L.said(x));
    });
}
const MS_DEGRADED_ERROR = { action: 'allow', category: 'benign', error: true, timeout: false, errors: [{ content_type: 'prompt', feature: 'dlp', status: 'error' }], scan_id: 's', report_id: 'r' };
const MS_DEGRADED_CATEGORY = { action: 'allow', category: 'timeout', error: false, timeout: false, errors: [] };
failureCase('a 504 from Prisma AIRS is a scanner failure', L.status(504, ''));
failureCase('a 500 from Prisma AIRS is a scanner failure', L.status(500, { error: { message: 'internal error' } }));
failureCase('a 200 whose body is HTML is a scanner failure', L.status(200, '<html><body>maintenance</body></html>'));
failureCase('a 200 whose body is a JSON array is a scanner failure', L.status(200, '[1,2]'));
failureCase('a 200 with an empty body is a scanner failure', L.status(200, ''));
failureCase('action "maybe" is a scanner failure', L.status(200, '{"action":"maybe","category":"benign"}'));
failureCase('no action at all is a scanner failure', L.status(200, '{"category":"benign"}'));
failureCase('action "BLOCK" in capitals is not a verdict: a scanner failure', L.status(200, '{"action":"BLOCK","category":"malicious"}'));
failureCase('an allow with error:true is a scanner failure', L.synthetic(MS_DEGRADED_ERROR));
failureCase('an allow with category timeout is a scanner failure', L.synthetic(MS_DEGRADED_CATEGORY));
failureCase('an allow with timeout:true is a scanner failure', L.synthetic(Object.assign({}, MS_DEGRADED_CATEGORY, { category: 'benign', timeout: true })));
failureCase('an allow with category error is a scanner failure', L.synthetic({ action: 'allow', category: 'error' }));
failureCase('no answer within the time limit is a scanner failure', L.noAnswer());
test('the recorded allow, reporting a detector error, is a scanner failure (synthetic)', function () {
    const a = L.fixture('allow-prompt'); a.body.error = true; a.body.errors = [{ code: 'detector-timeout' }];
    L.refused(one(L.status(200, a.body)), 'failure');
});
test('a block that reports a detector time-out still blocks, even with failOpen=true', function () {
    const x = one(L.synthetic({ action: 'block', category: 'malicious', timeout: true, prompt_detected: { injection: true }, errors: [{ feature: 'url_cats', status: 'timeout' }] }), { failOpen: 'true' });
    L.refused(x, 'block'); eq(x.decision.detections, 'prompt.injection');
});
test('the recorded 400 is content Prisma AIRS refused, not an outage: refused even with failOpen=true', function () {
    const x = one('error-400-prompt-too-long', { failOpen: 'true' });
    L.refused(x, 'refused'); eq(L.said(x), 'Prisma AIRS could not inspect this request, so it was not forwarded.');
});
test('a 413 is content Prisma AIRS refused: refused even with failOpen=true', function () { L.refused(one(L.status(413, ''), { failOpen: 'true' }), 'refused'); });
test('a 400 from Prisma AIRS passes with onScanError=allow, logged as an allowed gap', function () {
    const x = one('error-400-prompt-too-long', { onScanError: 'allow' });
    L.passed(x); ok(/^gap allowed: Prisma AIRS refused the content \(HTTP 400\)$/.test(x.log.note), x.log.note);
});
test('failClosedOnUnknown=false does not open a 400: only onScanError=allow does', function () { L.refused(one('error-400-prompt-too-long', { failClosedOnUnknown: 'false' }), 'refused'); });

/* ---- the three outcomes: a verdict, a failure (failOpen), content that can't be inspected (onScanError) ------------------- */
test('a 429 from Prisma AIRS is a scanner failure: refused by default; failOpen=true passes it, logged; onScanError=allow does not', function () {
    const a = one(L.status(429, '{"error":"rate limited"}'));
    L.refused(a, 'failure'); eq([a.log.airs_status, a.log.note], ['429', 'Prisma AIRS answered HTTP 429']);
    const b = one(L.status(429, ''), { failOpen: 'true' });
    L.passed(b); ok(/^failed open: Prisma AIRS answered HTTP 429$/.test(b.log.note), b.log.note);
    L.refused(one(L.status(429, ''), { onScanError: 'allow' }), 'failure');
});
test('a 5xx, no answer, and an unclear 200 are failures that failOpen decides; none of them is content that can\'t be inspected', function () {
    [L.status(500, ''), L.status(502, '<html>bad gateway</html>'), L.status(503, ''), L.noAnswer(), L.status(200, '{"category":"benign"}')].forEach(function (a) {
        L.refused(one(a), 'failure'); L.passed(one(a, { failOpen: 'true' })); L.refused(one(a, { onScanError: 'allow' }), 'failure');
    });
});
test('400 and 413 are content Prisma AIRS refused: onScanError decides them, failOpen never does', function () {
    [L.recorded('error-400-prompt-too-long'), L.status(413, '')].forEach(function (a) {
        L.refused(one(a), 'refused'); L.refused(one(a, { failOpen: 'true' }), 'refused'); L.passed(one(a, { onScanError: 'allow' }));
        L.refused(one(a, { failClosedOnUnknown: 'false' }), 'refused');
    });
});
test('401 and 403 are a config refusal whatever failOpen and onScanError say, on both legs and on MCP', function () {
    [L.status(401, ''), L.recorded('error-403-wrong-key')].forEach(function (a) {
        L.refused(one(a, { failOpen: 'true', onScanError: 'allow' }), 'config');
        const r = L.exchange({ req: chat(BENIGN), vars: { failOpen: 'true' }, replyVars: { failOpen: 'true', onScanError: 'allow' }, airs: ['allow-prompt', a], reply: L.chatReply(PARIS) });
        L.refused(r.response, 'config');
        L.rpcRefused(L.exchange({ req: L.mcpReq(L.call(6, 'hello')), vars: { failOpen: 'true' }, airs: [a] }).request, -32003, 6);
    });
});
test('an answer given as bytes (readAsBuffer) is parsed by the core, a masked copy over 8 KB included, and written back exactly', function () {
    const long = L.filler(9000), prompt = long + ' Card ' + C + '.';
    const answer = { status: 200, body: Buffer.from(JSON.stringify({ action: 'allow', category: 'benign', scan_id: 'S', prompt_masked_data: { data: long + ' Card ' + L.MASKED + '.' } }), 'utf8') };
    ok(answer.body.length > 8192, 'the answer is over 8 KB');
    const x = L.exchange({ req: chat(prompt), airs: [answer] }).request;
    L.passed(x); eq(x.decision.action, 'mask'); eq(JSON.parse(x.forwarded).messages[0].content, long + ' Card ' + L.MASKED + '.');
    eq(core.judge({ status: 200, body: Buffer.from('{"action":"block","category":"malicious"}') }).outcome, 'block');
    eq(core.judge({ status: 200, body: Buffer.from('not json') }).outcome, 'failure');
});

/* ---- 401 and 403: a rejected key is a configuration problem (new) ---------------------------------------------------------------- */
test('The recorded 403 for a wrong key is a config refusal, "Prisma AIRS rejected the key", even with failOpen=true', function () {
    [{}, { failOpen: 'true' }, { onScanError: 'allow' }].forEach(function (vars) {
        const x = one('error-403-wrong-key', vars);
        L.refused(x, 'config'); eq(L.said(x), KEY_REJECTED, JSON.stringify(vars)); eq(x.outcome, 'config');
        eq(x.log.airs_status, '403'); eq(x.log.note, 'Prisma AIRS rejected the key (HTTP 403)');
    });
});
test('A 401 is a config refusal too; on the reply leg the message reads the same', function () {
    L.refused(one(L.status(401, '')), 'config');
    const r = L.exchange({ req: chat(BENIGN), airs: ['allow-prompt', L.status(401, '')], reply: L.chatReply(PARIS) });
    L.refused(r.response, 'config'); eq(L.said(r.response), KEY_REJECTED);
});
/* ---- a 400 about the profile is a configuration problem, as in the Nano and ContextForge ports ---------------------------------- */
// Measured on ContextForge's lab: 400 "AI Profile not found" when the key can't resolve the profile. failOpen and
// onScanError don't open it; monitor mode logs it and lets the call go on.
const PROFILE_MSG = 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: currentProfile.';
const PROFILE_400 = [L.status(400, '{"error":{"message":"AI Profile not found"}}'), L.status(400, 'AI Profile not found'),
                     { status: 400, body: Buffer.from('{"error":{"message":"AI Profile not found"}}') }, { status: 400, body: { message: 'No default AI profile available' } },
                     L.status('400', '{"error":{"message":"ai PROFILE not found"}}')];
test('judge: a 400 whose text is about the profile is config, not content Prisma AIRS refused; its text as JSON, plain, bytes or parsed', function () {
    PROFILE_400.forEach(function (a, i) {
        const j = core.judge(a);
        eq([j.status, j.outcome, j.note, j.message], [400, 'config', 'Prisma AIRS could not find the profile (HTTP 400)', PROFILE_MSG], 'answer ' + i);
    });
    // a 400 about the content or about the scan request's own fields is not about the profile, and a 413 never is
    eq(core.judge(L.recorded('error-400-prompt-too-long')).outcome, 'refused');
    eq(core.judge(L.recorded('error-400-long-transaction-id')).outcome, 'failure');
    eq(core.judge(L.status(413, '{"error":{"message":"AI Profile not found"}}')).outcome, 'refused');
    eq(core.judge(L.status(400, '')).outcome, 'refused');
});
test('A 400 about the profile refuses as config naming currentProfile, whatever failOpen and onScanError say, on both legs and on MCP', function () {
    [{}, { failOpen: 'true' }, { onScanError: 'allow' }, { failOpen: 'true', onScanError: 'allow' }].forEach(function (vars) {
        const x = one(PROFILE_400[0], vars);
        L.refused(x, 'config'); eq(L.said(x), PROFILE_MSG, JSON.stringify(vars)); eq(x.outcome, 'config');
        eq(x.log.airs_status, '400'); eq(x.log.note, 'Prisma AIRS could not find the profile (HTTP 400)');
    });
    const r = L.exchange({ req: chat(BENIGN), replyVars: { failOpen: 'true', onScanError: 'allow' }, airs: ['allow-prompt', PROFILE_400[1]], reply: L.chatReply(PARIS) });
    L.refused(r.response, 'config'); eq(L.said(r.response), PROFILE_MSG);
    const m = L.exchange({ req: L.mcpReq(L.call(7, 'hello')), vars: { onScanError: 'allow' }, airs: [PROFILE_400[0]] }).request;
    L.rpcRefused(m, -32003, 7); eq(m.headers['x-airs-kind'], 'config'); eq(m.json.error.message, PROFILE_MSG);
    // monitor mode logs it as config_unenforced and lets the request go on
    const mon = one(PROFILE_400[0], { enforcementMode: 'monitor' });
    L.passed(mon); eq(mon.outcome, 'config_unenforced'); has(mon.log.note, 'Check the setting: currentProfile.');
});
test('A 400 about the profile on an MCP tool event names toolProfile when it is set: that scan used it; currentProfile otherwise', function () {
    const TOOL_MSG = 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: toolProfile.';
    const TP = { toolProfile: 'TOOL_PROFILE' };
    // a tools/call is a tool event, scanned under toolProfile
    const a = L.exchange({ req: L.mcpReq(L.call(7, 'hello')), vars: TP, airs: [PROFILE_400[0]] }).request;
    eq(a.scans[0].ai_profile, { profile_name: 'TOOL_PROFILE' }); L.rpcRefused(a, -32003, 7); eq(a.json.error.message, TOOL_MSG);
    eq(a.log.note, 'Prisma AIRS could not find the profile (HTTP 400)');
    // toolProfile unset: the tool event used currentProfile, which the message names
    const b = L.exchange({ req: L.mcpReq(L.call(7, 'hello')), airs: [PROFILE_400[0]] }).request;
    eq(b.scans[0].ai_profile, { profile_name: 'PROFILE_NAME' }); eq(b.json.error.message, PROFILE_MSG);
    // a text scan (resources/read's params) uses currentProfile, toolProfile set or not
    const c = L.exchange({ req: L.mcp('resources/read', { uri: 'file:///notes.txt' }, 8), vars: TP, airs: [PROFILE_400[0]] }).request;
    eq(c.scans[0].ai_profile, { profile_name: 'PROFILE_NAME' }); L.rpcRefused(c, -32003, 8); eq(c.json.error.message, PROFILE_MSG);
    // the reply leg: a tools/call result is the tool event's output, under toolProfile; monitor mode's note names it
    const r = L.exchange({ req: L.mcpReq(L.call(9, 'hello')), vars: TP, replyVars: TP, airs: ['allow-tool', PROFILE_400[0]],
                           reply: L.answer(9, { content: [{ type: 'text', text: 'hi' }] }) }).response;
    L.rpcRefused(r, -32003, 9); eq(r.json.error.message, TOOL_MSG);
    const m = L.exchange({ req: L.mcpReq(L.call(7, 'hello')), vars: { toolProfile: 'TOOL_PROFILE', enforcementMode: 'monitor' }, airs: [PROFILE_400[0]] }).request;
    L.passed(m); eq(m.outcome, 'config_unenforced'); has(m.log.note, 'Check the setting: toolProfile.');
    // a batch: the scan that failed decides (a text scan first, then a tool event)
    const t2 = L.exchange({ req: L.mcpReq([L.rpc('resources/read', { uri: 'file:///a.txt' }, 1), L.call(2, 'hello')]), vars: TP, airs: ['allow-prompt', PROFILE_400[0]] }).request;
    L.batchRefused(t2, [1, 2], -32003); eq(t2.json[0].error.message, TOOL_MSG);
});
test('a 400 about the profile: its text never reaches the client, a header or the log line', function () {
    const x = one(L.status(400, '{"error":{"message":"AI Profile ' + M + ' not found"}}'));
    L.refused(x, 'config');
    hasNot([x.body, JSON.stringify(x.headers), JSON.stringify(x.log), x.decision.note, x.decision.message].join('|'), M);
});
test('MCP: a rejected key is -32003 with the request id', function () {
    const x = L.exchange({ req: L.mcpReq(L.call(5, 'hello')), airs: ['error-403-wrong-key'] }).request;
    L.rpcRefused(x, -32003, 5); eq(x.headers['x-airs-kind'], 'config');
});
test('A rejected key stops a batch at once: one scan, -32003 per id', function () {
    const x = L.exchange({ req: L.mcpReq([L.call(1, 'a'), L.call(2, 'b')]), vars: { failOpen: 'true' }, airs: ['error-403-wrong-key', 'allow-tool'] }).request;
    eq(x.calls.length, 1); L.batchRefused(x, [1, 2], -32003);
});

/* ---- each scan starts clean --------------------------------------------------------------------------------------------------- */
test('an unreadable answer on the reply leg is a scanner failure, never the prompt\'s verdict', function () {
    const r = L.exchange({ req: L.gemini([L.user(BENIGN)]), airs: ['allow-prompt', L.status(200, '<html>maintenance</html>')], reply: L.reply({ candidates: [{ content: { role: 'model', parts: [{ text: PARIS }] } }] }) });
    L.refused(r.response, 'failure'); eq(L.said(r.response), REPLY_NOT_SCANNED);
});
test('no answer on the reply leg withholds the reply, never reusing the prompt\'s verdict', function () {
    const r = L.exchange({ req: chat(BENIGN), airs: ['allow-prompt', L.noAnswer()], reply: L.chatReply(PARIS) });
    L.refused(r.response, 'failure'); eq(L.said(r.response), REPLY_NOT_SCANNED); eq(r.response.log.airs_status, 'none');
});
test('A leg whose scan never ran (no judgement given) is a failure, "a scan step did not run"', function () {
    const cfg = L.settingsOf();
    const p = core.requestLeg(chat(BENIGN), cfg);
    const d = core.decide(p, [], cfg);
    eq(d.action, 'refuse'); eq(d.kind, 'failure'); eq(d.note, 'a scan step did not run'); eq(d.scans, '0');
});
test('A batch whose second scan never ran is a failure, though the first passed', function () {
    const cfg = L.settingsOf();
    const p = core.requestLeg(L.mcpReq([L.call(1, 'a'), L.call(2, 'b')]), cfg);
    const d = core.decide(p, [L.recorded('allow-tool')], cfg);
    eq(d.kind, 'failure'); eq(d.note, 'a scan step did not run'); eq(d.scans, '1');
});
test('decide judges raw answers itself; passes() says whether the next scan may run', function () {
    const cfg = L.settingsOf();
    const p = core.requestLeg(L.mcpReq([L.call(1, 'a'), L.call(2, 'b')]), cfg);
    ok(core.passes(p, core.judge(L.recorded('allow-tool')), cfg), 'an allow stopped the leg');
    ok(!core.passes(p, core.judge(L.recorded('block-tool-input')), cfg), 'a block let the leg go on');
    ok(!core.passes(p, core.judge(L.noAnswer()), cfg), 'a failure let the leg go on');
    ok(core.passes(p, L.recorded('allow-tool'), cfg), 'a raw answer is judged by passes() too');
    eq(core.decide(p, [L.recorded('allow-tool'), L.recorded('allow-tool')], cfg).action, 'pass');
    const fo = L.settingsOf({ failOpen: 'true' });
    ok(core.passes(core.requestLeg(L.mcpReq([L.call(1, 'a'), L.call(2, 'b')]), fo), core.judge(L.noAnswer()), fo), 'failOpen did not let the leg go on');
});

/* ---- detections -------------------------------------------------------------------------------------------------------------------- */
test('the category is never a detection: a block reads only the true flags, and they are not pure DLP', function () {
    const x = L.exchange({ req: chat(L.filler(100000)), vars: { applyDlpMasking: 'true' }, airs: ['block-injection-agent-prompt'] }).request;
    L.refused(x, 'block'); eq(x.decision.detections, 'prompt.agent,prompt.injection');
    eq(x.decision.category, 'malicious'); eq(x.headers['x-airs-category'], 'malicious'); hasNot(L.said(x), 'malicious');
    has(L.said(x), 'Prompt injection or jailbreak attempt detected'); has(L.said(x), 'AI agent manipulation attempt detected');
});
test('prompt-side flags on a reply verdict are prompt.<flag>; when the request leg allowed the prompt, they let the reply through, logged', function () {
    const r = L.exchange({ req: chat(BENIGN), vars: { applyDlpMasking: 'true' }, replyVars: { applyDlpMasking: 'true' }, airs: ['allow-prompt', 'block-injection-agent-prompt'], reply: L.chatReply(PARIS) });
    L.passed(r.response); eq(r.response.decision.detections, 'prompt.agent,prompt.injection');
    eq(r.response.decision.note, 'only the prompt context was flagged; the reply itself was clean');
});
test('Prompt-only detections do not pass the reply when the request leg failed open', function () {
    const r = L.exchange({ req: chat(BENIGN), vars: { failOpen: 'true' }, airs: [L.noAnswer(), 'block-injection-agent-prompt'], reply: L.chatReply(PARIS) });
    L.passed(r.request); eq(r.request.decision.carry.promptVerdict, 'failed-open');
    L.refused(r.response, 'block');
});
test('type=both: the prompt\'s detections count on the reply leg, so they block the reply', function () {
    const r = L.exchange({ req: chat(BENIGN), replyVars: { type: 'both' }, airs: ['allow-prompt', 'block-injection-agent-prompt'], reply: L.chatReply(PARIS) });
    L.refused(r.response, 'block');
    eq(r.response.scans[0].contents, [{ prompt: BENIGN, response: PARIS }]);
});
test('A reply verdict with the reply\'s own dlp and the prompt context\'s injection is not prompt-only and not pure DLP: it blocks', function () {
    const r = L.exchange({ req: chat(L.filler(100000)), vars: { applyDlpMasking: 'true' }, replyVars: { applyDlpMasking: 'true' }, airs: ['allow-prompt', 'block-reply-mixed'],
                           reply: L.chatReply('The card on file is ' + C + '.') });
    L.refused(r.response, 'block'); has(r.response.decision.detections, 'response.dlp'); has(r.response.decision.detections, 'prompt.injection');
});
test('a tool-input verdict is read as tool_input.<flag>; a tool-output verdict as tool_output.<flag>', function () {
    const x = L.exchange({ req: L.mcpReq(L.call(5, 'Card ' + C)), airs: ['mask-tool-input'] }).request;
    eq(x.scans[0].contents[0].tool_event.input, '{"text":"Card ' + C + '"}');
    eq(x.decision.detections, 'tool_input.agent,tool_input.dlp,tool_input.injection'); L.rpcRefused(x, -32001, 5);
});
test('with no detection entries, the tool summary\'s flags are read as tool.<flag>', function () {
    const x = L.exchange({ req: L.mcpReq(L.call(2, 'hello')), airs: [L.synthetic({ action: 'block', category: 'malicious', scan_id: 's-1',
        tool_detected: { verdict: 'malicious', summary: { detections: { agent: false, injection: true }, threats: [] }, input_detected: { detection_entries: null }, output_detected: { detection_entries: null } } })] }).request;
    L.rpcRefused(x, -32001, 2); eq(x.decision.detections, 'tool.injection'); eq(x.decision.scanId, 's-1');
});
test('a degraded allow on a tool event is a scanner failure: -32003', function () {
    const x = L.exchange({ req: L.mcpReq(L.call(3, 'hello')), airs: [L.synthetic({ action: 'allow', category: 'benign', error: true, errors: [{ feature: 'agent', status: 'timeout' }], tool_detected: {} })] }).request;
    L.rpcRefused(x, -32003, 3); eq(x.headers['x-airs-kind'], 'failure');
});
test('a block with no detections is not pure DLP: with applyDlpMasking=true it stays a block', function () {
    const x = one(L.status(200, '{"action":"block","category":"malicious"}'), { applyDlpMasking: 'true' });
    L.refused(x, 'block'); eq(x.decision.detections, ''); eq(L.said(x), 'Request blocked by Prisma AIRS security policy.');
});
test('airsDescriptions changes the words that name a detection; unknown names and non-string values change nothing', function () {
    const x = one('block-dlp-prompt-masked', { airsDescriptions: '{"dlp":"Card data found","zzz":"x","injection":5}' });
    eq(L.said(x), 'Request blocked by Prisma AIRS security policy. Card data found. Scan ID: SCAN_ID.');
    const y = L.exchange({ req: chat(BENIGN), domain: { airsDescriptions: { dlp: 'From the file' } }, airs: ['block-dlp-prompt-masked'] }).request;
    has(L.said(y), 'From the file.');
});

/* ---- Prisma AIRS's reply body never leaks ------------------------------------------------------------------------------------------ */
[[L.status(500, M + ' upstream text'), M], ['error-400-prompt-too-long', 'prompt length exceeds'], ['error-403-wrong-key', 'Invalid API Key'], [L.status(200, '<html>' + M + '</html>'), M]].forEach(function (t) {
    test('Prisma AIRS\'s reply body never reaches the client, a header or the log line: ' + JSON.stringify(t[1]), function () {
        const x = one(t[0]);
        ok(x.refused, 'not refused');
        const seen = [x.body, JSON.stringify(x.headers), JSON.stringify(x.log), x.decision.note, x.decision.message].join('|');
        hasNot(seen, t[1]);
    });
});

/* ---- failOpen and onScanError: logged passes --------------------------------------------------------------------------------------- */
test('failOpen=true: a scanner failure passes, and the log line says it failed open', function () {
    const x = one(L.status(500, ''), { failOpen: 'true' });
    L.passed(x); ok(/^failed open: Prisma AIRS answered HTTP 500$/.test(x.log.note), x.log.note); eq(x.log.outcome, 'allow'); eq(x.log.airs_status, '500');
});
test('failOpen=true on the reply leg: the reply passes unchanged, logged as failed open', function () {
    const rp = L.chatReply(PARIS);
    const r = L.exchange({ req: chat(BENIGN), vars: { failOpen: 'true' }, replyVars: { failOpen: 'true' }, airs: ['allow-prompt', L.status(500, '')], reply: rp });
    L.passed(r.response); eq(r.response.client, rp.body); ok(/^failed open/.test(r.response.log.note));
});
test('failOpen=true: the exchange passes and the request leg\'s log line records failed open, with the transaction id', function () {
    const rq = chat('hello'); rq.headers['x-correlation-id'] = 'itest-failopen';
    const r = L.exchange({ req: rq, vars: { failOpen: 'true' }, airs: [L.status(500, { error: { message: 'internal error' } }), 'allow-prompt-response'], reply: L.chatReply('Hello!') });
    L.passed(r.request); L.passed(r.response);
    const l = r.request.log;
    eq([l.leg, l.outcome, l.airs_status, l.transaction_id], ['request', 'allow', '500', 'itest-failopen']); ok(/^failed open/.test(l.note));
});
test('"gap, onScanError allow": a prompt over maxScanChars passes unscanned, logged', function () {
    const x = L.exchange({ req: chat(L.filler(150)), vars: { maxScanChars: '100', onScanError: 'allow' }, airs: ['allow-prompt'] }).request;
    L.passed(x); eq(x.calls.length, 0); ok(/^gap allowed/.test(x.log.note), x.log.note);
});
test('"allow": both legs pass, unchanged', function () {
    const rq = chat(BENIGN), rp = L.chatReply(PARIS);
    const r = L.exchange({ req: rq, airs: ['allow-prompt', 'allow-prompt-response'], reply: rp });
    eq(r.request.decision.action, 'pass'); eq(r.request.forwarded, rq.body); eq(r.response.decision.action, 'pass'); eq(r.response.client, rp.body);
    eq(r.request.decision.carry.promptVerdict, 'allow');
});
test('Several scans: when all pass, the one reported is the first that passed only by failOpen, else the last', function () {
    const x = L.exchange({ req: L.mcpReq([L.call(1, 'a'), L.call(2, 'b'), L.call(3, 'c')]), vars: { failOpen: 'true' }, airs: ['allow-tool', L.status(503, ''), 'allow-tool'] }).request;
    L.passed(x); eq(x.calls.length, 3); eq(x.log.airs_status, '503'); eq(x.log.scans, '3'); ok(/^failed open/.test(x.log.note));
    const y = L.exchange({ req: L.mcpReq([L.call(1, 'a'), L.call(2, 'b')]), airs: ['allow-tool', 'allow-tool'] }).request;
    eq(y.log.airs_status, '200'); eq(y.log.note, 'a batch of 2 messages');
});
