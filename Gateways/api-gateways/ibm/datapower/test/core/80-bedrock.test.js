'use strict';
/*
 * Amazon Bedrock: Converse and ConverseStream ("bedrock-converse"), InvokeModel and InvokeModelWithResponseStream
 * with an Anthropic Messages body ("bedrock-invoke"). Requests and JSON replies are real bodies captured through a
 * DataPower gateway (test/fixtures/bedrock); the paths keep the model id URL-encoded (%3A), as serviceMetadata.URI does. A
 * streamed reply reaches the reader assembled into the JSON shape by airs-streams.js (streamed: 'eventstream').
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MARK: M, MASKED: X, MODEL_ID, MODEL_ENC } = L;

const fx = function (n) { return L.bedrockFixture(n); };
function meta(n) { return JSON.parse(fx(n + '.meta.json')); }
// A captured exchange: the request as captured, at its captured path, and its captured JSON reply.
function captured(n, airs, extra) {
    const m = meta(n);
    return L.exchange(Object.assign({ req: L.req(m.path, fx(n + '.req.json')), airs: airs || ['allow-prompt', 'allow-prompt-response'],
                                      reply: L.reply(fx(n + '.bin'), m.contentType, m.status) }, extra || {}));
}
function scanOf(x, i) { return x.scans[i || 0]; }
function reqText(r, vars) { return L.exchange({ req: r, vars: vars, airs: ['allow-prompt'] }).request; }
function refusedFor(r, reason, vars) {
    const x = L.exchange({ req: r, vars: vars, airs: ['allow-prompt'] }).request;
    L.refused(x, 'refused', true);
    eq(x.decision.message, 'Prisma AIRS could not inspect this request (' + reason + '), so it was not forwarded.');
    return x;
}

/* ---- the captured bodies ------------------------------------------------------------------------------------------------------- */
test('Converse (captured): the user text is scanned, the model id is decoded from %3A, the reply\'s text is scanned, and both legs pass', function () {
    const r = captured('converse-text');
    eq(r.request.plan.format, 'bedrock-converse'); eq(r.request.plan.stream, 'none');
    eq(scanOf(r.request).contents, [{ prompt: 'Reply with exactly: AIRSIBM-MARKER ready' }]);
    eq(scanOf(r.request).metadata.ai_model, MODEL_ID);
    eq(scanOf(r.response).contents, [{ prompt: 'Reply with exactly: AIRSIBM-MARKER ready', response: 'AIRSIBM-MARKER ready' }]);
    eq(scanOf(r.response).metadata.ai_model, MODEL_ID);
    L.passed(r.request); L.passed(r.response); eq(r.response.client, fx('converse-text.bin'));
});
test('Converse with a tool (captured): the tool definition is not scanned; the reply\'s toolUse is scanned as a tool call', function () {
    const r = captured('converse-tool');
    eq(r.request.scanned, 'Use the order_status tool for order AIRSIBM-1234, then stop.'); hasNot(r.request.scanned, 'Look up an order');
    eq(scanOf(r.response).contents[0].response, 'tool order_status: {}');
});
test('InvokeModel (captured): an Anthropic Messages body with anthropic_version is read as Anthropic; its reply is an Anthropic message', function () {
    const r = captured('invoke-text');
    eq(r.request.plan.format, 'bedrock-invoke');
    eq(scanOf(r.request).contents, [{ prompt: 'Reply with exactly: AIRSIBM-MARKER ready' }]);
    eq(scanOf(r.response).contents[0].response, 'AIRSIBM-MARKER ready'); L.passed(r.response);
});
test('InvokeModel with a tool (captured): the tools list is not scanned; the reply\'s tool_use is scanned as a tool call', function () {
    const r = captured('invoke-tool');
    hasNot(r.request.scanned, 'Look up an order'); eq(scanOf(r.response).contents[0].response, 'tool order_status: {}');
});
['converse-stream-text', 'converse-stream-tool', 'invoke-stream-text', 'invoke-stream-tool'].forEach(function (n) {
    test('The streaming operation (' + n + ', captured request): the stream kind is bedrock-stream, and the request is read as its operation\'s body', function () {
        const m = meta(n);
        const x = L.exchange({ req: L.req(m.path, fx(n + '.req.json')), airs: ['allow-prompt'] }).request;
        eq(x.plan.stream, 'bedrock-stream'); eq(x.plan.format, /converse/.test(n) ? 'bedrock-converse' : 'bedrock-invoke');
        has(x.scanned, 'AIRSIBM'); L.passed(x); eq(x.log.stream, 'bedrock-stream');
    });
});
test('A blocked Converse prompt: a Converse response whose text is the refusal, stopReason end_turn, usage zeros, HTTP 200', function () {
    const x = L.exchange({ req: L.converse([L.cuser('Please store my card ' + C + ' for the next order.')]), airs: ['block-dlp-prompt-masked'] }).request;
    L.refused(x, 'block');
    eq(x.json, { output: { message: { role: 'assistant', content: [{ text: 'Request blocked by Prisma AIRS security policy. Sensitive data (PII, credentials, secrets) detected. Scan ID: SCAN_ID.' }] } },
                 stopReason: 'end_turn', usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 }, metrics: { latencyMs: 0 } });
    eq([x.status, x.refusal.contentType, x.refusal.streaming], [200, 'application/json', false]);
});
test('A blocked InvokeModel prompt: an Anthropic message whose model is the path\'s model id', function () {
    const x = L.exchange({ req: L.invoke([{ role: 'user', content: 'Card ' + C }]), airs: ['block-dlp-prompt-masked'] }).request;
    L.refused(x, 'block'); eq([x.json.type, x.json.model, x.json.stop_reason, x.json.content[0].type], ['message', MODEL_ID, 'end_turn', 'text']);
});
test('A blocked ConverseStream or InvokeModelWithResponseStream prompt is an AWS event stream for airs-streams.js, with the JSON it frames', function () {
    const a = L.exchange({ req: L.converse([L.cuser('Card ' + C)], {}, {}, L.P.converseStream), vars: { blockStatus: '403' }, airs: ['block-dlp-prompt-masked'] }).request;
    eq([a.status, a.refusal.streaming, a.refusal.stream, a.refusal.contentType, a.body], [200, true, 'eventstream', 'application/vnd.amazon.eventstream', null]);
    ok(a.refusal.json.output.message.content[0].text.indexOf('Request blocked') === 0);
    const b = L.exchange({ req: L.invoke([{ role: 'user', content: 'Card ' + C }], {}, {}, L.P.invokeStream), airs: ['block-dlp-prompt-masked'] }).request;
    eq([b.refusal.stream, b.refusal.json.type], ['eventstream', 'message']);
});
test('blockStatus=403 applies to a Converse client that doesn\'t stream', function () {
    eq(L.exchange({ req: L.converse([L.cuser('Card ' + C)]), vars: { blockStatus: '403' }, airs: ['block-dlp-prompt-masked'] }).request.status, 403);
});
test('A blocked Converse reply: the refusal replaces it, "Response blocked"', function () {
    const r = captured('converse-text', ['allow-prompt', 'block-dlp-response-masked']);
    L.refused(r.response, 'block'); ok(/^Response blocked/.test(L.said(r.response))); eq(r.response.json.stopReason, 'end_turn');
});
test('A ConverseStream reply assembled by airs-streams.js is read; a block is answered in an event stream; a masked copy turns into a block', function () {
    const asm = { output: { message: { role: 'assistant', content: [{ text: 'The card on file is ' + C + '.' }] } }, stopReason: 'end_turn' };
    const r = L.exchange({ req: L.converse([L.cuser('Which card is on file?')], {}, {}, L.P.converseStream), replyVars: { applyDlpMasking: 'true' }, airs: ['allow-prompt', 'block-dlp-response-masked'], reply: L.streamed(asm, 'eventstream') });
    eq(scanOf(r.response).contents[0].response, 'The card on file is ' + C + '.');
    L.refused(r.response, 'block'); eq([r.response.refusal.stream, r.response.log.stream], ['eventstream', 'eventstream-reply']); ok(!r.response.decision.masked);
    const ok2 = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, L.P.converseStream), airs: ['allow-prompt', 'allow-prompt-response'],
                             reply: L.streamed({ output: { message: { role: 'assistant', content: [{ text: M + ' ready' }] } }, stopReason: 'end_turn' }, 'eventstream') });
    L.passed(ok2.response); eq(ok2.response.decision.action, 'pass');
});
test('An InvokeModelWithResponseStream reply assembled into an Anthropic message is read', function () {
    const r = L.exchange({ req: L.invoke([{ role: 'user', content: 'hi' }], {}, {}, L.P.invokeStream), airs: ['allow-prompt', 'allow-prompt-response'],
                           reply: L.streamed({ type: 'message', role: 'assistant', content: [{ type: 'text', text: M + ' ready' }] }, 'eventstream') });
    eq(scanOf(r.response).contents[0].response, M + ' ready'); L.passed(r.response);
});
test('A Bedrock error reply (4xx or 5xx) passes unscanned, as any LLM error does', function () {
    const r = L.exchange({ req: L.converse([L.cuser('hi')]), airs: ['allow-prompt'], reply: L.reply({ message: 'Invalid API Key format: Base64 decoding failed' }, 'application/json', 403) });
    L.passed(r.response); eq(r.response.calls.length, 0); eq(r.response.decision.note, 'a non-2xx reply is not scanned');
});

/* ---- InvokeModel: Anthropic Messages bodies only ---------------------------------------------------------------------------------- */
test('An InvokeModel body that is not Anthropic Messages (no anthropic_version) can\'t be read: refused, unless onScanError lets it pass', function () {
    refusedFor(L.req(L.P.invoke, { inputText: 'Card ' + C, textGenerationConfig: { maxTokenCount: 10 } }), 'the body is not an Anthropic Messages request');
    refusedFor(L.req(L.P.invoke, { schemaVersion: 'messages-v1', messages: [{ role: 'user', content: [{ text: 'hi' }] }] }), 'the body is not an Anthropic Messages request');
    const x = L.exchange({ req: L.req(L.P.invoke, { prompt: 'hi' }), vars: { onScanError: 'allow' } }).request;
    L.passed(x); ok(/^gap allowed/.test(x.decision.note));
});
test('InvokeModel reads the Anthropic body as Anthropic: system by role, every user turn, tool results, documents', function () {
    const x = reqText(L.invoke([{ role: 'user', content: M + ' one' }, { role: 'assistant', content: [{ type: 'tool_use', id: 't', name: 'f', input: {} }] },
                                { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't', content: M + ' tool' }, { type: 'document', source: { type: 'text', media_type: 'text/plain', data: M + ' doc' } }] }],
                               { system: 'You are terse.' }));
    eq(x.scanned, M + ' one\n' + M + ' tool\n' + M + ' doc');
});

/* ---- Converse request blocks -------------------------------------------------------------------------------------------------------- */
test('Converse: every user turn is read; system text only with scanMessageRoles=system; assistant text only with assistant', function () {
    const r = L.converse([L.cuser(M + ' one'), { role: 'assistant', content: [{ text: 'a reply' }] }, L.cuser(M + ' two')], { system: [{ text: 'You are terse.' }, { cachePoint: { type: 'default' } }] });
    eq(reqText(r).scanned, M + ' one\n' + M + ' two');
    eq(reqText(r, { scanMessageRoles: 'system,assistant' }).scanned, 'You are terse.\n' + M + ' one\na reply\n' + M + ' two');
});
test('Converse: a toolResult\'s text and json content are tool results, read by default, keys too; a toolUse is assistant text', function () {
    const k = {}; k[M + ' key'] = 'v';
    const r = L.converse([L.cuser('Look it up.'), { role: 'assistant', content: [{ toolUse: { toolUseId: 't1', name: 'lookup', input: { q: 'x' } } }] },
                          { role: 'user', content: [{ toolResult: { toolUseId: 't1', content: [{ text: M + ' text result' }, { json: { found: M + ' json', nested: k } }], status: 'success' } }] }]);
    const x = reqText(r);
    has(x.scanned, M + ' text result'); has(x.scanned, M + ' json'); has(x.scanned, M + ' key'); hasNot(x.scanned, 'tool lookup');
    has(reqText(r, { scanMessageRoles: 'assistant' }).scanned, 'tool lookup: {"q":"x"}');
});
// The bytes rule: binary bytes are left out, the text around them is scanned, and the leg goes on.
const PNG_B64 = Buffer.concat([Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]), Buffer.alloc(40, 0xA5)]).toString('base64');
test('Converse: an image block\'s binary bytes are left out: its format is scanned, the text around it too, and the request passes', function () {
    const r = L.converse([{ role: 'user', content: [{ text: M + ' what is in this picture?' }, { image: { format: 'png', source: { bytes: PNG_B64 } } }] }]);
    const x = reqText(r);
    L.passed(x); has(x.scanned, M + ' what is in this picture?'); has(x.scanned, '"format":"png"');
    has(x.scanned, '<binary, ' + PNG_B64.length + ' characters>'); hasNot(x.scanned, PNG_B64.slice(0, 16));
    eq(x.forwarded, r.body, 'the request goes to Bedrock as it came');
});
test('Converse: image bytes that are UTF-8 text are scanned as that text, never left out', function () {
    const r = L.converse([{ role: 'user', content: [{ image: { format: 'png', source: { bytes: L.b64(M + ' text dressed as an image') } } }] }]);
    const x = reqText(r);
    L.passed(x); has(x.scanned, M + ' text dressed as an image'); has(x.scanned, '<text, read above>');
});
test('Converse: video and audio bytes, and an image in a tool result or a guard block, follow the same rule: left out, the leg goes on', function () {
    const v = reqText(L.converse([{ role: 'user', content: [{ video: { format: 'mp4', source: { bytes: PNG_B64 } } }, { text: 'Describe the clip.' }] }]));
    L.passed(v); has(v.scanned, '"video"'); has(v.scanned, '"format":"mp4"'); has(v.scanned, 'Describe the clip.');
    const a = reqText(L.converse([{ role: 'user', content: [{ audio: { format: 'wav', source: { bytes: Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(30, 0x80)]).toString('base64') } } }, { text: 'hi' }] }]));
    L.passed(a); has(a.scanned, '"audio"');
    const t = reqText(L.converse([{ role: 'user', content: [{ toolResult: { toolUseId: 't', content: [{ text: M + ' result' }, { image: { format: 'png', source: { bytes: PNG_B64 } } }] } }] }]));
    L.passed(t); has(t.scanned, M + ' result'); has(t.scanned, '<binary, ');
    const g = reqText(L.converse([{ role: 'user', content: [{ guardContent: { image: { format: 'png', source: { bytes: PNG_B64 } } } }, { text: M + ' around' }] }]));
    L.passed(g); has(g.scanned, M + ' around'); hasNot(g.scanned, PNG_B64.slice(0, 16));
});
test('Converse: an image in Amazon S3 (s3Location) can\'t be inspected: refused, unless onScanError lets it pass; a video or audio in S3 is a file given by reference', function () {
    refusedFor(L.converse([{ role: 'user', content: [{ video: { format: 'mp4', source: { s3Location: { uri: 's3://b/v.mp4' } } } }] }]), 'it gives a document by reference: an Amazon S3 location');
    refusedFor(L.converse([{ role: 'user', content: [{ image: { format: 'png', source: { s3Location: { uri: 's3://b/i.png', bucketOwner: '123456789012' } } } }] }]), 'it carries an image stored in Amazon S3');
    refusedFor(L.converse([{ role: 'user', content: [{ audio: { format: 'wav', source: { s3Location: { uri: 's3://b/a.wav' } } } }] }]), 'it gives a document by reference: an Amazon S3 location');
    has(reqText(L.converse([{ role: 'user', content: [{ video: { format: 'mp4', source: { s3Location: { uri: 's3://b/v.mp4' } } } }] }]), { allowDocumentReferences: 'true' }).scanned, 's3://b/v.mp4');
    refusedFor(L.converse([{ role: 'user', content: [{ toolResult: { toolUseId: 't', content: [{ image: { format: 'png', source: { s3Location: { uri: 's3://b/i.png' } } } }] } }] }]), 'it carries an image stored in Amazon S3');
    const r = L.converse([{ role: 'user', content: [{ image: { format: 'png', source: { s3Location: { uri: 's3://b/i.png' } } } }] }]);
    const x = L.exchange({ req: r, vars: { onScanError: 'allow' } }).request;
    L.passed(x); eq(x.calls.length, 0); ok(/^gap allowed/.test(x.decision.note), x.decision.note);
});
test('Converse: a document that holds only text is read: a text source, content blocks, or bytes of a text format', function () {
    const x = reqText(L.converse([{ role: 'user', content: [
        { document: { format: 'txt', name: 'notes-' + M, source: { text: M + ' text source' } } },
        { document: { format: 'md', name: 'n2', source: { content: [{ text: M + ' content one' }, { text: M + ' content two' }] } } },
        { document: { format: 'csv', name: 'n3', source: { bytes: L.b64('a,b\n' + M + ' csv,1\n') } } },
        { text: 'Summarise them.' }] }]));
    L.passed(x);
    ['notes-' + M, M + ' text source', M + ' content one', M + ' content two', M + ' csv', 'Summarise them.'].forEach(function (p) { has(x.scanned, p); });
});
test('Converse: a document of UTF-8 bytes under a binary format is text; binary bytes are left out and the leg goes on; a document in S3 is a reference', function () {
    has(reqText(L.converse([{ role: 'user', content: [{ document: { format: 'pdf', name: 'p', source: { bytes: L.b64('%PDF-1.4 plain ' + M) } } }] }])).scanned, M);
    const pdf = Buffer.concat([Buffer.from('%PDF-1.7\n%'), Buffer.from([0xE2, 0xE3, 0xCF, 0xD3]), Buffer.from('\n1 0 obj')]).toString('base64');
    const x = reqText(L.converse([{ role: 'user', content: [{ document: { format: 'pdf', name: 'report-' + M, source: { bytes: pdf } } }, { text: 'Summarise it.' }] }]));
    L.passed(x); has(x.scanned, 'report-' + M); has(x.scanned, '"format":"pdf"'); has(x.scanned, 'Summarise it.'); hasNot(x.scanned, pdf.slice(0, 12));
    // in S3: a document given by reference, refused unless allowDocumentReferences (then only the reference is scanned)
    refusedFor(L.converse([{ role: 'user', content: [{ document: { format: 'pdf', name: 'p', source: { s3Location: { uri: 's3://b/p.pdf' } } } }] }]), 'it gives a document by reference: an Amazon S3 location');
    refusedFor(L.converse([{ role: 'user', content: [{ toolResult: { toolUseId: 't', content: [{ document: { format: 'pdf', name: 'p', source: { s3Location: { uri: 's3://b/p.pdf' } } } }] } }] }]), 'it gives a document by reference: an Amazon S3 location');
    has(reqText(L.converse([{ role: 'user', content: [{ document: { format: 'pdf', name: 'p', source: { s3Location: { uri: 's3://b/p.pdf' } } } }] }]), { allowDocumentReferences: 'true' }).scanned, 's3://b/p.pdf');
    refusedFor(L.converse([{ role: 'user', content: [{ document: { format: 'txt', name: 'p' } }] }]), 'it carries a document with no source');
});
test('Converse: a mask can never touch decoded document bytes or a left-out image: it blocks (synthetic)', function () {
    const r = L.converse([{ role: 'user', content: [{ document: { format: 'txt', name: 'n', source: { bytes: L.b64('Card ' + C) } } }] }]);
    L.refused(L.exchange({ req: r, airs: [maskedAllow('n\nCard ' + X)] }).request, 'block');
});
test('Converse: guardContent text, reasoningContent (assistant), citationsContent and searchResult are read; redacted reasoning is left out', function () {
    const r = L.converse([{ role: 'user', content: [{ guardContent: { text: { text: M + ' guarded', qualifiers: ['guard_content'] } } }, { searchResult: { source: 'https://example.com/s', title: M + ' title', content: [{ text: M + ' found' }] } }] },
                          { role: 'assistant', content: [{ reasoningContent: { reasoningText: { text: M + ' thinking', signature: 'sig' } } }, { reasoningContent: { redactedContent: 'ZW5jcnlwdGVk' } },
                                                         { citationsContent: { content: [{ text: M + ' cited answer' }], citations: [{ title: 'Doc', sourceContent: [{ text: M + ' source text' }] }] } }] },
                          L.cuser('thanks')]);
    const a = reqText(r);
    has(a.scanned, M + ' guarded'); has(a.scanned, 'https://example.com/s'); has(a.scanned, M + ' found'); hasNot(a.scanned, M + ' thinking'); hasNot(a.scanned, M + ' cited answer');
    const b = reqText(r, { scanMessageRoles: 'assistant' });
    has(b.scanned, M + ' thinking'); has(b.scanned, M + ' cited answer'); has(b.scanned, M + ' source text'); hasNot(b.scanned, 'ZW5jcnlwdGVk');
});
test('Converse: a member the reader doesn\'t know is scanned as its JSON; a cachePoint adds nothing', function () {
    const x = reqText(L.converse([{ role: 'user', content: [{ text: 'hi' }, { futureBlock: { note: M + ' future' } }, { cachePoint: { type: 'default' } }] }]));
    has(x.scanned, M + ' future'); hasNot(x.scanned, 'cachePoint');
    has(reqText(L.converse([{ role: 'user', content: [{ text: 'hi' }, { cachePoint: { type: 'default', note: M + ' extra' } }] }])).scanned, M + ' extra');
});
test('Converse: promptVariables (Prompt management) are the caller\'s text, read with or without messages', function () {
    const x = reqText(L.req('/model/arn%3Aaws%3Abedrock%3Aus-west-2%3A123456789012%3Aprompt%2FPROMPT12345%3A1/converse', { promptVariables: { genre: { text: M + ' pop' } } }));
    L.passed(x); eq(x.scanned, M + ' pop');
    eq(x.scans[0].metadata.ai_model, 'arn:aws:bedrock:us-west-2:123456789012:prompt/PROMPT12345:1');
});
test('Converse: every string in additionalModelRequestFields is the caller\'s text, scanned by default, keys too', function () {
    const k = {}; k[M + ' key'] = 1;
    const r = L.converse([L.cuser('hi')], { additionalModelRequestFields: { top_k: 50, extra: { note: M + ' value', list: [M + ' in a list'] }, k: k } });
    const x = reqText(r);
    L.passed(x); has(x.scanned, M + ' value'); has(x.scanned, M + ' in a list'); has(x.scanned, M + ' key'); has(x.scanned, 'hi');
    has(L.exchange({ req: L.converse([], { additionalModelRequestFields: { prompt: M + ' alone' } }), airs: ['allow-prompt'] }).request.scanned, M + ' alone');
    eq(reqText(L.converse([L.cuser('hi')], { additionalModelRequestFields: {} })).scanned, 'hi', 'an empty object adds nothing');
    eq(reqText(L.converse([L.cuser('hi')], { additionalModelRequestFields: null })).scanned, 'hi', 'null adds nothing');
});
test('Converse: additionalModelRequestFields are never rewritten: a mask that touches them blocks; a duplicate key in them is refused', function () {
    const r = L.converse([L.cuser('Card ' + C)], { additionalModelRequestFields: { note: 'Card ' + C } });
    L.refused(L.exchange({ req: r, airs: [maskedAllow('{"note":"Card ' + X + '"}\nCard ' + X)] }).request, 'block');
    const ok2 = L.exchange({ req: r, airs: [maskedAllow('{"note":"Card ' + C + '"}\nCard ' + X)] }).request;
    L.passed(ok2); eq(JSON.parse(ok2.forwarded).additionalModelRequestFields.note, 'Card ' + C);
    L.refused(L.exchange({ req: L.req(L.P.converse, '{"messages":[{"role":"user","content":[{"text":"hi"}]}],"additionalModelRequestFields":{"system":"a","system":"' + M + '"}}') }).request, 'refused', true);
});
test('Converse: every toolResult member is read: text, json keys and values, a document, a searchResult (source, title, content), an image, a video', function () {
    const pdf = Buffer.concat([Buffer.from('%PDF-1.7\n%'), Buffer.from([0xE2, 0xE3, 0xCF, 0xD3])]).toString('base64');
    const r = L.converse([{ role: 'user', content: [{ toolResult: { toolUseId: 't', status: 'success', content: [
        { text: M + ' text' }, { json: { k: M + ' json' } },
        { document: { format: 'txt', name: 'doc-' + M, source: { text: M + ' doc text' } } }, { document: { format: 'pdf', name: 'pdf-' + M, source: { bytes: pdf } } },
        { searchResult: { source: 'https://example.com/' + M, title: M + ' title', content: [{ text: M + ' found' }] } },
        { image: { format: 'png', source: { bytes: PNG_B64 } } }, { video: { format: 'mp4', source: { bytes: PNG_B64 } } }] } }] }]);
    const x = reqText(r);
    L.passed(x);
    [M + ' text', M + ' json', 'doc-' + M, M + ' doc text', 'pdf-' + M, 'https://example.com/' + M, M + ' title', M + ' found', '"image"', '"video"'].forEach(function (p) { has(x.scanned, p); });
    hasNot(x.scanned, PNG_B64.slice(0, 16)); hasNot(x.scanned, pdf.slice(0, 12));
});
test('Converse reply fields: text, a toolUse (name and input), reasoningText and citations text are read; redacted reasoning is left out', function () {
    const r = L.exchange({ req: L.converse([L.cuser('hi')]), replyVars: { scanMessageRoles: 'user' }, airs: ['allow-prompt', 'allow-prompt-response'],
        reply: L.reply({ output: { message: { role: 'assistant', content: [{ reasoningContent: { redactedContent: 'ZW5jcnlwdGVk' } }, { reasoningContent: { reasoningText: { text: M + ' why', signature: 's' } } },
            { text: M + ' answer' }, { toolUse: { toolUseId: 't', name: 'lookup', input: { order: M } } }, { citationsContent: { content: [{ text: M + ' cited' }] } }] } }, stopReason: 'tool_use' }) });
    const t = scanOf(r.response).contents[0].response;
    [M + ' why', M + ' answer', 'tool lookup: {"order":"' + M + '"}', M + ' cited'].forEach(function (p) { has(t, p); }); hasNot(t, 'ZW5jcnlwdGVk');
});
test('Converse reply: a mask on a toolUse input or reasoning (never rewritten) blocks; one on a text block is written back', function () {
    const body = { output: { message: { role: 'assistant', content: [{ text: 'Card ' + C }, { toolUse: { toolUseId: 't', name: 'save', input: { card: C } } }] } }, stopReason: 'tool_use' };
    const mk = function (masked) { return L.exchange({ req: L.converse([L.cuser('hi')]), airs: ['allow-prompt', maskedAllow(masked, 'response')], reply: L.reply(body) }).response; };
    L.refused(mk('Card ' + X + '\ntool save: {"card":"' + X + '"}'), 'block');
    const w = mk('Card ' + X + '\ntool save: {"card":"' + C + '"}');
    L.passed(w); const b = JSON.parse(w.client); eq([b.output.message.content[0].text, b.output.message.content[1].toolUse.input.card], ['Card ' + X, C]);
});
test('Converse: shapes the reader can\'t read are refused, the reason named', function () {
    refusedFor(L.req(L.P.converse, { messages: 'hi' }), 'messages is not a list');
    refusedFor(L.req(L.P.converse, { messages: [{ role: 'user', content: 'hi' }] }), 'a content is not a list');
    refusedFor(L.req(L.P.converse, { messages: [{ role: 'user', content: ['hi'] }] }), 'a content block is not an object');
    refusedFor(L.req(L.P.converse, { messages: [L.cuser('hi')], system: 'be terse' }), 'system is not a list');
    refusedFor(L.req(L.P.converse, { promptVariables: ['x'] }), 'promptVariables is not an object');
    refusedFor(L.req(L.P.converse, { messages: [{ role: 'user', content: [{ toolResult: { toolUseId: 't', content: 'text' } }] }] }), 'a tool result content is not a list');
});
test('Converse: a request with nothing to read (no messages, no variables) is refused', function () {
    const x = L.exchange({ req: L.req(L.P.converse, { inferenceConfig: { maxTokens: 10 } }) }).request;
    L.refused(x, 'refused', true); has(x.decision.message, 'found nothing it could inspect');
});
test('Converse: a request over maxScanChars is refused; with truncationFailClosed=false its newest part is scanned', function () {
    const r = L.converse([L.cuser(L.filler(300)), L.cuser('NEWEST ' + M)]);
    L.refused(L.exchange({ req: r, vars: { maxScanChars: '100' } }).request, 'refused', true);
    const x = L.exchange({ req: r, vars: { maxScanChars: '100', truncationFailClosed: 'false' }, airs: ['allow-prompt'] }).request;
    eq(x.scanned.length, 100); has(x.scanned, 'NEWEST ' + M);
});

/* ---- Converse masking ----------------------------------------------------------------------------------------------------------- */
function maskedAllow(text, side) { const b = { action: 'allow', category: 'benign', scan_id: 'SCAN_ID' }; b[(side || 'prompt') + '_masked_data'] = { data: text }; return L.synthetic(b); }
test('Converse: a DLP-only block with applyDlpMasking=true masks the text block in place (the recorded answer)', function () {
    const STORE = 'Please store my card ' + C + ' for the next order.';
    const x = L.exchange({ req: L.converse([L.cuser(STORE)]), vars: { applyDlpMasking: 'true' }, airs: ['block-dlp-prompt-masked'] }).request;
    L.passed(x); eq(JSON.parse(x.forwarded).messages[0].content[0].text, 'Please store my card ' + X + ' for the next order.');
});
test('Converse: a tool result\'s text and a system text are written back in place (synthetic)', function () {
    const r = L.converse([{ role: 'user', content: [{ toolResult: { toolUseId: 't', content: [{ text: 'Card ' + C }] } }, { text: 'Thanks.' }] }], { system: [{ text: 'Sys ' + C }] });
    const x = L.exchange({ req: r, vars: { scanMessageRoles: 'system' }, airs: [maskedAllow('Sys ' + X + '\nCard ' + X + '\nThanks.')] }).request;
    L.passed(x); const b = JSON.parse(x.forwarded);
    eq([b.system[0].text, b.messages[0].content[0].toolResult.content[0].text, b.messages[0].content[1].text], ['Sys ' + X, 'Card ' + X, 'Thanks.']);
});
test('Converse: guarded text is scanned but never rewritten: a mask that touches it blocks; a mask beside it leaves it as sent', function () {
    const r = L.converse([{ role: 'user', content: [{ text: 'Card ' + C }, { guardContent: { text: { text: 'Again ' + C, qualifiers: ['guard_content'] } } }] }]);
    L.refused(L.exchange({ req: r, airs: [maskedAllow('Card ' + X + '\nAgain ' + X)] }).request, 'block');
    const ok2 = L.exchange({ req: r, airs: [maskedAllow('Card ' + X + '\nAgain ' + C)] }).request;
    L.passed(ok2); const b = JSON.parse(ok2.forwarded);
    eq([b.messages[0].content[0].text, b.messages[0].content[1].guardContent.text.text], ['Card ' + X, 'Again ' + C]);
});
test('Converse: a mask that touches a tool result\'s json (never rewritten) blocks (synthetic)', function () {
    const r = L.converse([{ role: 'user', content: [{ toolResult: { toolUseId: 't', content: [{ json: { card: C } }] } }] }]);
    const x = L.exchange({ req: r, airs: [maskedAllow('{"card":"' + X + '"}')] }).request;
    L.refused(x, 'block');
});
test('Converse reply: a DLP-only block with applyDlpMasking=true masks output.message.content[].text in place', function () {
    const ON_FILE = 'The card on file is ' + C + '.';
    const r = L.exchange({ req: L.converse([L.cuser('Which card is on file?')]), replyVars: { applyDlpMasking: 'true' }, airs: ['allow-prompt', 'block-dlp-response-masked'],
                           reply: L.reply({ output: { message: { role: 'assistant', content: [{ text: ON_FILE }] } }, stopReason: 'end_turn', usage: { inputTokens: 5, outputTokens: 9, totalTokens: 14 } }) });
    L.passed(r.response); const b = JSON.parse(r.response.client);
    eq(b.output.message.content[0].text, 'The card on file is ' + X + '.'); eq(b.usage.totalTokens, 14);
});

/* ---- Converse replies ------------------------------------------------------------------------------------------------------------ */
test('Converse reply: text, toolUse, reasoning and citations are all scanned', function () {
    const r = L.exchange({ req: L.converse([L.cuser('hi')]), airs: ['allow-prompt', 'allow-prompt-response'],
        reply: L.reply({ output: { message: { role: 'assistant', content: [{ reasoningContent: { reasoningText: { text: M + ' reasoning' } } }, { text: M + ' answer' },
            { citationsContent: { content: [{ text: M + ' cited' }], citations: [{ title: M + ' doc' }] } }, { toolUse: { toolUseId: 't', name: 'lookup', input: { q: M } } }] } }, stopReason: 'tool_use' }) });
    const t = scanOf(r.response).contents[0].response;
    [M + ' reasoning', M + ' answer', M + ' cited', M + ' doc', 'tool lookup: {"q":"' + M + '"}'].forEach(function (p) { has(t, p); });
});
test('Converse reply: no output message, or no content list, is withheld', function () {
    const w = function (body) { const r = L.exchange({ req: L.converse([L.cuser('hi')]), airs: ['allow-prompt'], reply: L.reply(body) }); L.refused(r.response, 'refused', true); return r.response; };
    eq(w({ output: {} }).decision.message, 'Prisma AIRS could not inspect this response (the reply has no output message), so it was withheld.');
    eq(w({ output: { message: { role: 'assistant' } } }).decision.message, 'Prisma AIRS could not inspect this response (the reply message has no content list), so it was withheld.');
});
test('Converse reply: an image in the reply follows the bytes rule as the request does: its bytes left out, the text beside it scanned, the reply passes', function () {
    const body = { output: { message: { role: 'assistant', content: [{ text: M + ' here it is' }, { image: { format: 'png', source: { bytes: PNG_B64 } } }] } }, stopReason: 'end_turn' };
    const r = L.exchange({ req: L.converse([L.cuser('Draw it.')]), airs: ['allow-prompt', 'allow-prompt-response'], reply: L.reply(body) });
    L.passed(r.response); const t = scanOf(r.response).contents[0].response;
    has(t, M + ' here it is'); has(t, '<binary, '); hasNot(t, PNG_B64.slice(0, 16)); eq(r.response.client, JSON.stringify(body));
    const s3 = L.exchange({ req: L.converse([L.cuser('Draw it.')]), airs: ['allow-prompt'],
                            reply: L.reply({ output: { message: { role: 'assistant', content: [{ image: { format: 'png', source: { s3Location: { uri: 's3://b/out.png' } } } }] } } }) });
    L.refused(s3.response, 'refused', true); has(s3.response.decision.message, 'it carries an image stored in Amazon S3');
});
test('Converse reply with empty content passes with no scan', function () {
    const r = L.exchange({ req: L.converse([L.cuser('hi')]), airs: ['allow-prompt'], reply: L.reply({ output: { message: { role: 'assistant', content: [] } }, stopReason: 'end_turn' }) });
    L.passed(r.response); eq(r.response.calls.length, 0); eq(r.response.decision.note, 'an empty reply passes');
});

/* ---- paths and model ids ------------------------------------------------------------------------------------------------------- */
test('A model ARN with %2F inside the model id is one segment: read, and ai_model is the decoded ARN, cut to 100 characters', function () {
    const arn = 'arn:aws:bedrock:us-west-2:123456789012:inference-profile/us.anthropic.claude-haiku-4-5-20251001-v1:0';
    const x = reqText(L.converse([L.cuser('hi')], {}, {}, '/model/' + encodeURIComponent(arn) + '/converse'));
    L.passed(x); eq(x.plan.format, 'bedrock-converse'); eq(x.scans[0].metadata.ai_model, arn.slice(0, 100)); eq(x.plan.model, arn);
});
test('A model id that decodes to a dot segment, a backslash or a control character is an ambiguous path: refused', function () {
    ['/model/%2E%2E/converse', '/model/..%2Fx/converse', '/model/a%5Cb/converse', '/model/a%00b/converse', '/model/a%zzb/converse'].forEach(function (u) {
        const x = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, u) }).request;
        L.refused(x, 'refused', true); eq(x.decision.message, 'Prisma AIRS could not inspect this request (its path is ambiguous), so it was not forwarded.', u);
    });
});
test('Outside the model id, encoded separators and dot segments are still refused on a Bedrock path', function () {
    ['/x%2F/model/' + MODEL_ENC + '/converse', '/a/../model/' + MODEL_ENC + '/converse', '/model/' + MODEL_ENC + '/%63onverse'].forEach(function (u, i) {
        const x = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, u), airs: ['allow-prompt'] }).request;
        if (i < 2) { L.refused(x, 'refused', true); has(x.decision.message, 'ambiguous', u); }
        else { eq(x.plan.format, 'bedrock-converse', 'an encoded letter in the operation decodes as the provider reads it'); }
    });
});
test('Other Bedrock endpoints are endpoints the readers don\'t read: refused by default, HTTP 403 (async-invoke, a guardrail, a bidirectional stream)', function () {
    ['/async-invoke', '/guardrail/gr-1/version/1/apply', '/model/' + MODEL_ENC + '/invoke-with-bidirectional-stream'].forEach(function (u) {
        const x = L.exchange({ req: L.req(u, { messages: [L.cuser('hi')] }) }).request;
        L.refused(x, 'refused', true); eq(x.status, 403, u); eq(x.plan.format, 'unknown', u);
        has(x.decision.message, 'an endpoint it does not read', u);
    });
});
test('Bedrock CountTokens (/model/{id}/count-tokens) passes, logged; its reply too', function () {
    const r = L.exchange({ req: L.req('/model/' + MODEL_ENC + '/count-tokens', { input: { converse: { messages: [L.cuser('Card ' + C)] } } }), airs: [],
                           reply: L.reply({ inputTokens: 12 }) });
    L.passed(r.request); eq(r.request.calls.length, 0); eq([r.request.plan.format, r.request.decision.note], ['count-tokens', 'a count-tokens call passes']);
    L.passed(r.response); eq(r.response.calls.length, 0); eq(r.response.decision.note, 'a count-tokens reply passes');
    eq(r.request.log.note, 'a count-tokens call passes');
    L.passed(L.exchange({ req: L.req('/model/' + MODEL_ENC + '/count-tokens', '') }).request, 'an empty count-tokens POST');
});
test('A count-tokens path keeps the model id rules: an ambiguous id is refused before the pass', function () {
    const x = L.exchange({ req: L.req('/model/a%252Fb/count-tokens', { input: {} }) }).request;
    L.refused(x, 'refused', true); has(x.decision.message, 'ambiguous');
});
test('A query string doesn\'t change the reader; a prefix before /model/ or a trailing slash is an extra raw segment: ambiguous, refused', function () {
    eq(reqText(L.converse([L.cuser('hi')], {}, {}, '/model/' + MODEL_ENC + '/converse?trace=1')).plan.format, 'bedrock-converse');
    ['/bedrock/model/' + MODEL_ENC + '/converse', '//model/' + MODEL_ENC + '/converse', '/model/' + MODEL_ENC + '/converse/', '/model/' + MODEL_ENC + '/converse//'].forEach(function (u) {
        const x = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, u) }).request;
        L.refused(x, 'refused', true); eq(x.decision.message, 'Prisma AIRS could not inspect this request (its path is ambiguous), so it was not forwarded.', u);
    });
    const y = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, '/bedrock/model/' + MODEL_ENC + '/converse'), vars: { failClosedOnUnknown: 'false' } }).request;
    L.refused(y, 'refused', true);
});
test('A Converse request with stream: true in its body is not a streaming client: Bedrock streams by the operation only', function () {
    eq(reqText(L.converse([L.cuser('hi')], { stream: true })).plan.stream, 'none');
});
test('apiFormat=bedrock-converse reads a Converse body at a path that names no API', function () {
    const x = L.exchange({ req: L.req('/llm/run', { messages: [L.cuser(M)] }), vars: { apiFormat: 'bedrock-converse' }, airs: ['allow-prompt'] }).request;
    eq(x.plan.format, 'bedrock-converse'); has(x.scanned, M);
});
test('The Converse body\'s duplicate keys among the keys the reader reads are refused', function () {
    L.refused(L.exchange({ req: L.req(L.P.converse, '{"messages":[{"role":"user","content":[{"text":"a","text":"' + M + '"}]}]}') }).request, 'refused', true);
});
test('Converse: names that differ only by case (or fold the same) are duplicate keys too: the request is refused, the reply withheld', function () {
    const bad = M + ' card ' + C;
    ['{"messages":[{"role":"user","content":[{"text":"hello","Text":"' + bad + '"}]}]}',
     '{"messages":[{"role":"user","content":[{"text":"hello"}]}],"Messages":[{"role":"user","content":[{"text":"' + bad + '"}]}]}',
     '{"messages":[{"role":"user","content":[{"text":"hello"}]}],"system":[{"text":"Be brief."}],"\u017Fystem":[{"text":"' + bad + '"}]}',
     '{"messages":[{"role":"user","content":[{"text":"hello"},{"toolResult":{"toolUseId":"t","content":[{"json":{"note":"a","NOTE":"' + bad + '"}}]}}]}]}',
     '{"messages":[{"role":"user","content":[{"text":"hi"}]}],"additionalModelRequestFields":{"system":"a","System":"' + bad + '"}}'].forEach(function (b) {
        const x = L.exchange({ req: L.req(L.P.converse, b), airs: ['allow-prompt'] }).request;
        L.refused(x, 'refused', true);
        eq(x.decision.message, 'Prisma AIRS could not inspect this request (it has duplicate JSON keys), so it was not forwarded.', b);
        has(L.said(x), 'it has duplicate JSON keys', 'the refusal in Converse\'s shape');
    });
    const r = L.exchange({ req: L.converse([L.cuser('hi')]), airs: ['allow-prompt', 'allow-prompt-response'],
                           reply: L.reply('{"output":{"message":{"role":"assistant","content":[{"text":"ok","Text":"' + bad + '"}]}},"stopReason":"end_turn"}') });
    L.refused(r.response, 'refused', true);
    eq(r.response.decision.message, 'Prisma AIRS could not inspect this response (it has duplicate JSON keys), so it was withheld.');
});
test('The Bedrock carry holds the decoded model and the stream kind for the reply leg', function () {
    const r = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, L.P.converseStream), airs: ['allow-prompt'] });
    const c = r.request.decision.carry;
    eq([c.format, c.stream, c.model, c.reqBody], ['bedrock-converse', 'bedrock-stream', MODEL_ID, '']);
});
