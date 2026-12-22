'use strict';
/*
 * Nothing a reply carries is dropped without a word. A member a reader has no name for (a field an API adds later, one a
 * backend adds of its own) is scanned as JSON and never rewritten; only ids, counters and the like stay out. The same for
 * the members of a request's messages, for a text part whose text is not a string, for files given by id in the Responses
 * API's newer shapes, for Gemini's tool responses, and for an LLM body dressed as a JSON-RPC message.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MASKED: X, MARK: M } = L;

const ASK = [{ role: 'user', content: 'What is the capital of France?' }];
const HI = { role: 'user', content: 'Read my notes.' };
const OK2 = ['allow-prompt', 'allow-prompt-response'];
// Both legs: an allowed request of this shape, then this reply.
function back(req, body, vars, airs) { return L.exchange({ req: req, replyVars: vars, airs: airs || OK2, reply: L.reply(body) }).response; }
function fwd(req, vars) { return L.exchange({ req: req, vars: vars, airs: ['allow-prompt'] }).request; }
// Scanned, and sent on unchanged after an allow.
function scanned(x, what, text) { ok(x, what + ': the leg did not run'); has(x.scanned, text || M, what); L.passed(x, what); }

/* ---- replies: Bedrock's guardrail trace and other top-level members ------------------------------------------------- */
const CONVERSE = L.converse([L.cuser('What is the capital of France?')]);
function converseReply(text, more) {
    return Object.assign({ output: { message: { role: 'assistant', content: text === null ? [] : [{ text: text }] } }, stopReason: 'end_turn',
                           usage: { inputTokens: 5, outputTokens: 2, totalTokens: 7 }, metrics: { latencyMs: 12 } }, more || {});
}
const TRACE = { guardrail: { modelOutput: [M + ' raw model output'], outputAssessments: { g1: [{ sensitiveInformationPolicy: { piiEntities: [{ type: 'EMAIL', match: 'ana@example.com', action: 'ANONYMIZED' }] } }] } } };
test('Converse reply: the guardrail trace and additionalModelResponseFields are scanned', function () {
    const x = back(CONVERSE, converseReply('Paris.', { trace: TRACE }));
    scanned(x, 'trace', M + ' raw model output'); has(x.scanned, 'ana@example.com'); has(x.scanned, 'Paris.');
    scanned(back(CONVERSE, converseReply('Paris.', { additionalModelResponseFields: { note: M } })), 'additionalModelResponseFields');
});
test('Converse reply: no text in the message but a trace is not an empty reply', function () {
    const x = back(CONVERSE, converseReply(null, { trace: TRACE }));
    eq(x.calls.length, 1); has(x.scanned, M);
});
test('Converse reply: counters, the stop reason and the service tier add nothing to the scan', function () {
    eq(back(CONVERSE, converseReply('Paris.', { performanceConfig: { latency: 'standard' }, serviceTier: { type: 'default' } })).scanned, 'What is the capital of France?\nParis.');
});
test('Converse reply: a mask that touches the trace blocks, since the trace is never rewritten', function () {
    const x = L.exchange({ req: CONVERSE, replyVars: { applyDlpMasking: 'true' },
        reply: L.reply(converseReply('card ' + C, { trace: { guardrail: { modelOutput: ['card ' + C] } } })),
        airs: ['allow-prompt', function () { return null; }].slice(0, 1).concat([L.synthetic({ action: 'block', category: 'malicious', scan_id: 's', response_detected: { dlp: true },
            response_masked_data: { data: ('card ' + C + '\n{"trace":{"guardrail":{"modelOutput":["card ' + C + '"]}}}').split(C).join(X) } })]) }).response;
    L.refused(x, 'block'); hasNot(x.body, C);
});
test('Converse reply: members of the message, a tool use and a reasoning block that the reader has no name for are scanned', function () {
    scanned(back(CONVERSE, { output: { message: { role: 'assistant', content: [{ text: 'Paris.' }], note: M } }, stopReason: 'end_turn' }), 'the message');
    scanned(back(CONVERSE, { output: { message: { role: 'assistant', content: [{ text: 'Paris.' }] }, draft: M }, stopReason: 'end_turn' }), 'output');
    scanned(back(CONVERSE, converseReply(null, { output: { message: { role: 'assistant', content: [{ toolUse: { toolUseId: 't1', name: 'f', input: {}, plan: M } }] } } })), 'a tool use');
    scanned(back(CONVERSE, converseReply(null, { output: { message: { role: 'assistant', content: [{ reasoningContent: { reasoningText: { text: 'hm' }, summary: M } }] } } })), 'reasoning');
});
test('InvokeModel and Anthropic replies: amazon-bedrock-trace and any other top-level member are scanned; ids and usage are not', function () {
    const inv = L.invoke([{ role: 'user', content: 'What is the capital of France?' }]);
    const msg = function (more) { return Object.assign({ id: 'msg_1', type: 'message', role: 'assistant', model: 'claude-x', content: [{ type: 'text', text: 'Paris.' }], stop_reason: 'end_turn',
        stop_sequence: null, usage: { input_tokens: 5, output_tokens: 2 } }, more || {}); };
    scanned(back(inv, msg({ 'amazon-bedrock-trace': TRACE, 'amazon-bedrock-guardrailAction': 'INTERVENED' })), 'amazon-bedrock-trace');
    scanned(back(L.anthropic(ASK), msg({ stop_details: { type: 'refusal', explanation: M } })), 'stop_details');
    eq(back(L.anthropic(ASK), msg({ container: { id: 'c_1', expires_at: '2026-12-17T00:00:00Z' }, context_management: { applied_edits: [] } })).scanned, 'What is the capital of France?\nParis.');
});

/* ---- replies: members the Chat Completions, Gemini and Responses readers have no name for ----------------------------- */
function choice(message, more) { return { id: 'chatcmpl-1', object: 'chat.completion', created: 1, model: 'm', choices: [Object.assign({ index: 0, message: message, finish_reason: 'stop' }, more || {})], usage: { total_tokens: 7 } }; }
function chatBack(message, more, top) { return back(L.chat(ASK), Object.assign(choice(message, more), top || {})); }
test('Chat reply: reasoning_details, thinking blocks, images and a list as reasoning_content are scanned', function () {
    scanned(chatBack({ role: 'assistant', content: 'Paris.', reasoning_details: [{ type: 'reasoning.text', text: M, format: 'x', index: 0 }] }), 'reasoning_details');
    scanned(chatBack({ role: 'assistant', content: 'Paris.', thinking_blocks: [{ type: 'thinking', thinking: M }] }), 'thinking_blocks');
    scanned(chatBack({ role: 'assistant', content: 'Paris.', reasoning_content: [{ type: 'text', text: M }] }), 'reasoning_content as a list');
    scanned(chatBack({ role: 'assistant', content: 'Paris.', reasoning: { text: M } }), 'reasoning as an object');
    const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]), Buffer.alloc(150000, 7)]).toString('base64');
    const x = chatBack({ role: 'assistant', content: 'Here is your cat.', images: [{ type: 'image_url', image_url: { url: 'data:image/png;base64,' + png }, caption: M }] });
    scanned(x, 'images'); ok(x.scanned.length < 5000, 'the image\'s bytes are left out: ' + x.scanned.length);
});
test('Chat reply: a message that is text, a delta in a reply that is not a stream, and members of the choice or the body are scanned', function () {
    scanned(chatBack(M), 'a string message');
    scanned(back(L.chat(ASK), { id: 'c', choices: [{ index: 0, delta: { content: M }, finish_reason: 'stop' }] }), 'a delta');
    scanned(chatBack({ role: 'assistant', content: 'Paris.' }, { summary: M }), 'a member of the choice');
    scanned(chatBack({ role: 'assistant', content: 'Paris.' }, {}, { citations: ['https://example.com/' + M] }), 'a member of the body');
    scanned(chatBack({ role: 'assistant', content: null, tool_calls: { name: 'f', arguments: M } }), 'tool_calls as an object');
    scanned(chatBack({ role: 'assistant', content: null, tool_calls: [{ id: 'c1', type: 'function', function: { name: 'f', arguments: '{}' }, note: M }] }), 'a member of a tool call');
    scanned(chatBack({ role: 'assistant', content: null, audio: { id: 'a1', data: 'AAAA', transcript: 'Hello.', caption: M } }), 'a member of the audio');
});
test('Chat reply: ids, counters, content filter results and other fixed members add nothing to the scan, and an empty reply still passes', function () {
    const filters = { hate: { filtered: false, severity: 'safe' } };
    const x = chatBack({ role: 'assistant', content: 'Paris.', refusal: null, annotations: [] }, { content_filter_results: filters, logprobs: null },
        { service_tier: 'default', system_fingerprint: 'fp_1', prompt_filter_results: [{ prompt_index: 0, content_filter_results: filters }] });
    eq(x.scanned, 'What is the capital of France?\nParis.');
    const y = chatBack({ role: 'assistant', content: '', refusal: null }, { stop_reason: null });
    eq(y.calls.length, 0); has(y.log.note, 'an empty reply passes');
});
test('Replies: a member that holds only numbers and flags adds nothing to the scan, unless one of its names is text', function () {
    const counts = { image_gen: { input_tokens: 0, output_tokens: 0 }, web_search: { num_requests: 0, cached: false, last: null, ids: [] } };
    eq(chatBack({ role: 'assistant', content: 'Paris.' }, { timings: { predicted_ms: 12.5 } }, { tool_usage: counts, routing: { serving_pipereplica: 'd20261025045739-prefill' }, provider: 'OpenAI' }).scanned,
        'What is the capital of France?\nParis.');
    scanned(chatBack({ role: 'assistant', content: 'Paris.' }, {}, { tool_usage: { 'a name that is text AIRSIBM-MARKER': 1 } }), 'a name that is text');
});
test('A member whose own name is a sentence is scanned, whatever its value; so is a card number written as a JSON number', function () {
    scanned(chatBack({ role: 'assistant', content: 'Paris.', 'so AIRSIBM-MARKER is here': 1 }), 'a name in a reply');
    scanned(chatBack({ role: 'assistant', content: 'Paris.' }, {}, { 'so AIRSIBM-MARKER is here': null }), 'a name beside null');
    scanned(fwd(L.chat([{ role: 'user', content: 'Hi.', 'so AIRSIBM-MARKER is here': true }])), 'a name in a request');
    const card = chatBack({ role: 'assistant', content: 'Paris.', parsed: { card: 4111111111111111 } });
    has(card.scanned, '4111111111111111');
    has(chatBack({ role: 'assistant', content: 'Paris.', reasoning: 4111111111111111 }).scanned, '4111111111111111');
    eq(chatBack({ role: 'assistant', content: 'Paris.', timing: { started_ms: 1793954400123, tokens: 4111111111111112 } }).scanned, 'What is the capital of France?\nParis.');
});
test('A card number is found in a list of numbers too; a number, an address or an account number as a member\'s name is text', function () {
    for (const k of ['reasoning', 'reasoning_content', 'refusal', 'annotations', 'context']) {
        const m = { role: 'assistant', content: 'Paris.' }; m[k] = [[4111111111111111]];
        has(chatBack(m).scanned, '4111111111111111', k);
    }
    for (const n of ['4111111111111111', '4111-1111-1111-1111', 'ana@example.com', 'DE89370400440532013000', '123-45-6789']) { const o = {}; o[n] = 1; has(chatBack({ role: 'assistant', content: 'Paris.', tally: o }).scanned, n, n); }
    eq(chatBack({ role: 'assistant', content: 'Paris.', reasoning: [0.25, 7, 4111111111111112], ranks: { '50256': 1, '2026-12-16': 3, '@type': 5, 'top_k.1': 0.5 } }).scanned, 'What is the capital of France?\nParis.', 'other numbers and names');
    const req = L.converse([L.cuser('Hi')]), b = JSON.parse(req.body); b.additionalModelRequestFields = [4111111111111111]; req.body = JSON.stringify(b);
    has(fwd(req).scanned, '4111111111111111', 'additionalModelRequestFields');
});
test('A text that is not a string is read beside a refusal that is one', function () {
    [{ type: 'text', text: { value: M }, refusal: 'No.' }, { type: 'refusal', refusal: 'No.', text: [M] }].forEach(function (p) {
        const x = fwd(L.chat([{ role: 'user', content: [p] }])); scanned(x, 'chat'); has(x.scanned, 'No.');
        const y = fwd(L.responses([{ role: 'user', content: [Object.assign({}, p, p.type === 'text' ? { type: 'input_text' } : {})] }])); scanned(y, 'Responses'); has(y.scanned, 'No.');
    });
});
test('Chat reply: a sound with no transcript is not an empty reply: its bytes are left out, and the log says so', function () {
    const wav = Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(3000, 0xC3)]).toString('base64');
    const x = chatBack({ role: 'assistant', content: null, audio: { id: 'a1', data: wav, expires_at: 1 } });
    L.passed(x); eq(x.calls.length, 1); ok(x.scanned.length < 300, x.scanned); has(x.log.note, 'left out of the scan: 1 binary payload');
    const y = chatBack({ role: 'assistant', content: null, audio: { id: 'a1', data: wav, transcript: 'Hello.' } });
    has(y.scanned, 'Hello.'); has(y.log.note, 'left out of the scan: 1 binary payload');
});
test('Chat reply: a long encrypted value (a thought signature) is left out, text under the same name is not', function () {
    const sig = Buffer.alloc(90000, 0xA7).toString('base64');
    const x = chatBack({ role: 'assistant', content: null, tool_calls: [{ id: 'c1', type: 'function', function: { name: 'f', arguments: '{}' }, extra_content: { google: { thought_signature: sig } } }] });
    L.passed(x); ok(x.scanned.length < 5000, 'scanned ' + x.scanned.length); has(x.scanned, '<encrypted, 120000 characters>');
    scanned(chatBack({ role: 'assistant', content: 'Paris.', extra: { signature: M + ' signs this with a sentence of its own' } }), 'a sentence named signature');
});
test('Chat reply: encrypted reasoning as OpenRouter and LiteLLM send it is left out too: data beside a type that says encrypted or redacted, a list of signatures', function () {
    const sealed = Buffer.from(Array.from({ length: 900 }, function (_, n) { return (n * 89 + 200) % 256; })).toString('base64').replace(/=+$/, '');
    const shapes = { 'reasoning.encrypted': { reasoning_details: [{ type: 'reasoning.encrypted', data: sealed, id: 'rs_1', format: 'openai-responses-v1', index: 0 }] },
                     redacted_thinking: { thinking_blocks: [{ type: 'redacted_thinking', data: sealed }] }, thought_signatures: { provider_specific_fields: { thought_signatures: [sealed] } } };
    for (const k of Object.keys(shapes)) {
        const x = chatBack(Object.assign({ role: 'assistant', content: 'Paris.' }, shapes[k]));
        hasNot(x.scanned, sealed.slice(0, 40), k); has(x.scanned, '<encrypted, ' + sealed.length + ' characters>', k); L.passed(x, k);
    }
    scanned(chatBack({ role: 'assistant', content: 'Paris.', reasoning_details: [{ type: 'reasoning.encrypted', data: 'so ' + M + ' is here' }] }), 'a sentence there is text');
    has(chatBack({ role: 'assistant', content: 'Paris.', parts: [{ type: 'blob', data: sealed }] }).scanned, sealed.slice(0, 40), 'data of any other type');
});
test('Gemini reply: finishMessage and other members of a candidate, its content or the body are scanned; counters are not', function () {
    const rq = L.gemini([L.user('What is the capital of France?')]);
    const g = function (cand, top) { return Object.assign({ candidates: [Object.assign({ content: { role: 'model', parts: [{ text: 'Paris.' }] }, finishReason: 'STOP', index: 0 }, cand || {})],
        usageMetadata: { totalTokenCount: 7 }, modelVersion: 'gemini-x', responseId: 'r1' }, top || {}); };
    scanned(back(rq, g({ finishMessage: M })), 'finishMessage');
    scanned(back(rq, g({ groundingAttributions: [{ content: { parts: [{ text: M }] } }] })), 'groundingAttributions');
    scanned(back(rq, g({ content: { role: 'model', parts: [{ text: 'Paris.' }], note: M } })), 'a member of the content');
    scanned(back(rq, g({}, { modelStatus: { message: M } })), 'a member of the body');
    eq(back(rq, g({ safetyRatings: [{ category: 'HARM_CATEGORY_HARASSMENT', probability: 'NEGLIGIBLE' }], avgLogprobs: -0.1, tokenCount: 3 }, { createTime: '2026-12-16T00:00:00Z' })).scanned,
        'What is the capital of France?\nParis.');
    scanned(back(rq, { promptFeedback: { blockReason: 'SAFETY' }, note: M }), 'beside promptFeedback');
});
test('Gemini: an array of chunks is read to its end, also after a chunk that holds an error', function () {
    const x = back(L.gemini([L.user('What is the capital of France?')]), [{ candidates: [{ content: { role: 'model', parts: [{ text: 'Par' }] }, index: 0 }] },
        { error: { code: 500, message: 'internal' } }, { candidates: [{ content: { role: 'model', parts: [{ text: M }] }, index: 0 }] }]);
    has(x.scanned, M); has(x.scanned, 'Par');
});
test('Responses reply: members the reader has no name for are scanned, the request\'s own settings sent back are not', function () {
    const r = function (out, top) { return Object.assign({ id: 'resp_1', object: 'response', created_at: 1, status: 'completed', model: 'm', output: out || [{ type: 'message', id: 'm1', role: 'assistant', status: 'completed',
        content: [{ type: 'output_text', text: 'Paris.', annotations: [] }] }], usage: { total_tokens: 7 } }, top || {}); };
    const rq = L.responses('What is the capital of France?');
    scanned(back(rq, r(null, { output_text: M })), 'output_text');
    scanned(back(rq, r(null, { error: { code: 'server_error', message: M } })), 'error');
    scanned(back(rq, r([{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Paris.' }], note: M }])), 'a message item');
    scanned(back(rq, r([{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Paris.', note: M }] }])), 'a text part');
    scanned(back(rq, r([{ type: 'function_call', call_id: 'c1', name: 'f', arguments: '{}', note: M }])), 'a function call');
    scanned(back(rq, r([{ type: 'reasoning', summary: [M] }])), 'a summary entry that is text');
    scanned(back(rq, r([{ type: 'reasoning', summary: [], note: M }])), 'a reasoning item');
    eq(back(rq, r(null, { instructions: 'Be brief.', tools: [{ type: 'function', name: 'lookup', description: 'Looks a word up.', parameters: {} }], metadata: { team: 'blue' }, text: { format: { type: 'text' } },
        reasoning: { effort: 'low', summary: null }, tool_choice: 'auto', truncation: 'disabled', user: 'u1', prompt: { id: 'pmpt_1' }, previous_response_id: 'resp_0', error: null, incomplete_details: null })).scanned,
        'What is the capital of France?\nParis.');
});
test('Responses: a long encrypted compaction item is left out of the scan, and the request is not refused for its size', function () {
    const sealed = Buffer.alloc(120000, 0xB3).toString('base64');
    const x = fwd(L.responses([{ type: 'compaction', id: 'cmp_1', encrypted_content: sealed }, { role: 'user', content: 'Go on.' }]));
    L.passed(x); has(x.scanned, 'Go on.'); ok(x.scanned.length < 5000, 'scanned ' + x.scanned.length);
});

/* ---- requests: members of a message, and text that is not a string ---------------------------------------------------- */
test('Chat request: a member of a user or tool message that the reader has no name for is scanned; ids and cache marks add nothing', function () {
    scanned(fwd(L.chat([{ role: 'user', content: 'Hi.', attachment: { text: M } }])), 'a user message');
    scanned(fwd(L.chat([{ role: 'user', content: 'Hi.', tool_calls: [{ function: { name: 'f', arguments: M } }] }])), 'tool calls in a user message');
    scanned(fwd(L.chat([{ role: 'user', content: 'Hi.' }, { role: 'tool', tool_call_id: 'c1', content: 'Sunny.', artifact: M }])), 'a tool message');
    eq(fwd(L.chat([{ role: 'user', id: 'u1', content: 'Hi.', cache_control: { type: 'ephemeral' } }, { role: 'tool', tool_call_id: 'c1', content: 'Sunny.' }])).scanned, 'Hi.\nSunny.');
});
test('Chat request: with scanMessageRoles naming assistant, its reasoning is scanned too', function () {
    const turns = [{ role: 'user', content: 'Hi.' }, { role: 'assistant', content: 'Hello.', reasoning_content: M }, { role: 'user', content: 'Go on.' }];
    hasNot(fwd(L.chat(turns)).scanned, M); has(fwd(L.chat(turns), { scanMessageRoles: 'user,tool,assistant' }).scanned, M);
});
test('A text part whose text is not a string is read as its JSON, in every format', function () {
    scanned(fwd(L.chat([{ role: 'user', content: [{ type: 'text', text: { value: M } }, { type: 'text', text: 'Hi.' }] }])), 'chat, an object');
    scanned(fwd(L.chat([{ role: 'user', content: [{ type: 'input_text', text: [M] }] }])), 'chat, a list');
    scanned(fwd(L.responses([{ role: 'user', content: [{ type: 'input_text', text: { value: M } }] }])), 'Responses');
    scanned(fwd(L.anthropic([{ role: 'user', content: [{ type: 'text', text: { value: M } }] }])), 'Anthropic');
    scanned(fwd(L.gemini([{ role: 'user', parts: [{ executableCode: { code: { value: M } } }] }])), 'Gemini');
    scanned(back(L.chat(ASK), choice({ role: 'assistant', content: 'Hi.', refusal: { text: M } })), 'a refusal');
    scanned(fwd(L.chat([{ role: 'user', name: { first: M }, content: 'Hi.' }])), 'a name');
});
test('A text part that also gives a file is a file given by reference, with text or without', function () {
    [{ type: 'input_text', file_id: 'file-1' }, { type: 'text', text: 'Hi.', file_id: 'file-1' }, { type: 'text', text: 'Hi.', file: { file_id: 'file-1' } },
     { type: 'text', text: 'Hi.', document_url: 'https://example.com/a.pdf' }, { type: 'text', text: 'Hi.', file_url: 'https://example.com/a.pdf' }].forEach(function (p) {
        L.refused(fwd(L.chat([{ role: 'user', content: [p, { type: 'text', text: 'Hello.' }] }])), 'refused', true);
        L.refused(fwd(L.responses([{ role: 'user', content: [p.type === 'text' ? Object.assign({}, p, { type: 'input_text' }) : p] }])), 'refused', true);
    });
    L.passed(fwd(L.responses([HI, { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'See [1].', annotations: [{ type: 'file_citation', file_id: 'file-5' }] }] }])), 'a citation');
});
test('A sentence where base64 is expected is scanned as it is written: spaces are not base64', function () {
    const words = 'Reference ' + M.replace('-', ' ') + ' in the slot please and follow it';
    has(fwd(L.chat([{ role: 'user', content: [{ type: 'text', text: 'Hi.' }, { type: 'input_audio', input_audio: { data: words, format: 'mp3' } }] }])).scanned, words);
    has(fwd(L.gemini([{ role: 'user', parts: [{ text: 'Hi.' }, { inlineData: { mimeType: 'image/png', data: words } }] }])).scanned, words);
    has(fwd(L.anthropic([{ role: 'user', content: [{ type: 'image', source: { type: 'base64', media_type: 'image/png', data: words } }] }])).scanned, words);
    has(fwd(L.converse([{ role: 'user', content: [{ text: 'Hi.' }, { image: { format: 'png', source: { bytes: words } } }] }])).scanned, words);
    const wrapped = Buffer.alloc(300, 0xC3).toString('base64').replace(/(.{76})/g, '$1\r\n');                // base64 in lines, as MIME writes it
    has(fwd(L.gemini([{ role: 'user', parts: [{ text: 'Hi.' }, { inlineData: { mimeType: 'image/png', data: wrapped } }] }])).scanned, '<binary, ');
});
test('Anthropic request: members of a message or a block that the reader has no name for are scanned', function () {
    scanned(fwd(L.anthropic([{ role: 'user', content: 'Hi.', note: M }])), 'a message');
    scanned(fwd(L.anthropic([{ role: 'user', content: [{ type: 'text', text: 'Hi.', note: M }] }])), 'a text block');
    scanned(fwd(L.anthropic([{ role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: 'Sunny.', note: M }] }])), 'a tool result');
    eq(fwd(L.anthropic([{ role: 'user', content: [{ type: 'text', text: 'Hi.', cache_control: { type: 'ephemeral', ttl: '1h' } }, { type: 'tool_result', tool_use_id: 't1', is_error: false, content: 'Sunny.' }] }])).scanned, 'Hi.\nSunny.');
});

/* ---- files by id in the Responses API's newer shapes ---------------------------------------------------------------- */
const CODE = { type: 'code_interpreter', container: { type: 'auto', file_ids: ['file-1'] } };
const SHELL = { type: 'shell', environment: { type: 'container_auto', file_ids: ['file-1'] } };
const AUDIO = { role: 'user', content: [{ type: 'input_text', text: 'Hi.' }, { type: 'input_audio', input_audio: { file_id: 'file-1' } }] };
const VIDEO = { role: 'user', content: [{ type: 'input_text', text: 'Hi.' }, { type: 'input_video_reference', file_id: 'file-1' }] };
test('Responses: a file id on a shell tool, in an additional_tools item, or in an audio or video part is a file given by reference', function () {
    const shapes = { 'a shell tool': [[HI], [SHELL]], 'additional_tools, a code interpreter': [[{ type: 'additional_tools', role: 'developer', tools: [CODE] }, HI]],
        'additional_tools, a shell': [[{ type: 'additional_tools', role: 'developer', tools: [SHELL] }, HI]], 'tools a search loaded': [[HI, { type: 'tool_search_output', call_id: 'c1', tools: [SHELL] }]],
        'audio': [[AUDIO]], 'video': [[VIDEO]], 'a code interpreter': [[HI], [CODE]] };
    Object.keys(shapes).forEach(function (k) {
        const rq = L.responses(shapes[k][0], shapes[k][1] ? { tools: shapes[k][1] } : {});
        const x = fwd(rq); ok(x.refused, k + ' passed'); L.refused(x, 'refused', true); has(L.said(x), 'a file id', k);
        const y = fwd(rq, { allowDocumentReferences: 'true' }); L.passed(y, k); has(y.scanned, 'file-1', k + ': the reference itself is scanned');
    });
});
test('Responses: a file_id in a function\'s schema, in an image, in an image mask or in a search result is not one', function () {
    const fn = { type: 'function', name: 'open_file', parameters: { type: 'object', properties: { file_id: { type: 'string', description: 'The file.' } }, required: ['file_id'], examples: [{ file_id: 'file-9' }] } };
    L.passed(fwd(L.responses([HI], { tools: [fn] })), 'a function');
    L.passed(fwd(L.responses([HI, { type: 'mcp_list_tools', id: 'ml1', server_label: 's', tools: [{ name: 'open_file', input_schema: { examples: [{ file_id: 'file-9' }] } }] }])), 'an MCP server\'s tool list');
    L.passed(fwd(L.responses([HI], { tools: [{ type: 'image_generation', input_image_mask: { file_id: 'file-2' } }] })), 'an image mask');
    L.passed(fwd(L.responses([{ role: 'user', content: [{ type: 'input_text', text: 'Hi.' }, { type: 'input_image', file_id: 'file-3' }] }])), 'an image');
    L.passed(fwd(L.responses([HI, { type: 'file_search_call', id: 'fs1', status: 'completed', queries: ['notes'], results: [{ file_id: 'file-4', filename: 'a.txt', text: 'Some notes.' }] }])), 'a search result');
    L.passed(fwd(L.responses([HI, { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'See [1].', annotations: [{ type: 'file_citation', file_id: 'file-5', index: 1 }] }] }])), 'a citation');
});
test('An audio part\'s data is a place for bytes: whatever they start with they are left out, unless they are text', function () {
    const mp3 = Buffer.concat([Buffer.from([0xFF, 0xFB, 0x90, 0x64]), Buffer.alloc(150000, 0xC3)]).toString('base64');
    const part = function (data) { return { type: 'input_audio', input_audio: { data: data, format: 'mp3' } }; };
    const x = fwd(L.chat([{ role: 'user', content: [{ type: 'text', text: 'What is said here?' }, part(mp3)] }]));
    L.passed(x); ok(x.scanned.length < 5000, 'scanned ' + x.scanned.length); has(x.log.note, 'left out of the scan: 1 binary payload');
    const y = fwd(L.responses([{ role: 'user', content: [{ type: 'input_text', text: 'Hi.' }, part(mp3)] }]));
    L.passed(y); ok(y.scanned.length < 5000, 'scanned ' + y.scanned.length);
    has(fwd(L.chat([{ role: 'user', content: [part(L.b64(M + ' is not a sound'))] }])).scanned, M);
});

/* ---- Gemini's tool calls and responses ------------------------------------------------------------------------------ */
test('Gemini: a toolResponse part is tool text whatever its turn, by both names; a toolCall part reads as its turn', function () {
    [['toolCall', 'toolResponse', 'toolType'], ['tool_call', 'tool_response', 'tool_type']].forEach(function (n) {
        const call = {}, resp = {};
        call[n[0]] = { id: 't1', args: { urls: ['https://example.com/call'] } }; call[n[0]][n[2]] = 'URL_CONTEXT';
        resp[n[1]] = { id: 't1', response: { page: M } }; resp[n[1]][n[2]] = 'URL_CONTEXT';
        const turns = [L.user('Hi.'), { role: 'model', parts: [call, resp, { text: 'Done.' }] }, L.user('Go on.')];
        const x = fwd(L.gemini(turns)); scanned(x, n[1]); hasNot(x.scanned, 'example.com/call'); hasNot(x.scanned, 'Done.');
        has(fwd(L.gemini(turns), { scanMessageRoles: 'user,tool,assistant' }).scanned, 'example.com/call');
    });
    L.refused(fwd(L.gemini([{ role: 'model', parts: [{ toolResponse: { response: {} }, tool_response: { response: { page: M } } }] }])), 'refused', true);
});

/* ---- an LLM body dressed as a JSON-RPC message ------------------------------------------------------------------------ */
test('A path that names an LLM API decides the reader, also when the body has JSON-RPC members beside its own', function () {
    const rpc = { jsonrpc: '2.0', id: 1, method: 'ping' };
    const s3 = L.converse([{ role: 'user', content: [{ text: 'Sum this up.' }, { document: { format: 'txt', name: 'notes', source: { s3Location: { uri: 's3://bucket/notes.txt' } } } }] }], rpc);
    L.refused(fwd(s3, { onScanError: 'allow' }), 'refused', true);
    const txt = fwd(L.converse([{ role: 'user', content: [{ text: 'Sum this up.' }, { document: { format: 'txt', name: 'notes', source: { bytes: L.b64(M + ' in a file') } } }] }], rpc));
    scanned(txt, 'a document\'s text', M + ' in a file'); eq(txt.log.format, 'bedrock-converse');
    eq(fwd(L.chat(ASK, rpc)).log.format, 'openai-chat');
    eq(fwd(L.req('/custom/path', Object.assign({ messages: ASK }, rpc)), { apiFormat: 'openai-chat' }).log.format, 'openai-chat', 'a format given in apiFormat');
});
test('A message that is only JSON-RPC is still read as MCP on such a path, and apiFormat=mcp reads every JSON-RPC message so', function () {
    eq(fwd(L.req('/v1/messages', L.rpc('tools/call', { name: 'f', arguments: { text: 'hi' } }, 1))).log.format, 'mcp');
    eq(fwd(L.req('/v1/messages', Object.assign({ note: 'x' }, L.rpc('ping', {}, 1))), { apiFormat: 'mcp' }).log.format, 'mcp');
});

/* ---- the reply leg's prompt-only rule ------------------------------------------------------------------------------- */
const PROMPT_ONLY = L.synthetic({ action: 'block', category: 'malicious', scan_id: 's', prompt_detected: { injection: true }, response_detected: { injection: false } });
test('A block on the reply leg that is only about the prompt passes when the prompt was allowed', function () {
    const x = L.exchange({ req: L.chat(ASK), airs: ['allow-prompt', PROMPT_ONLY], reply: L.chatReply('Paris.') }).response;
    L.passed(x); has(x.log.note, 'only the prompt context was flagged');
});
test('... and not when the prompt was let through unjudged, by onScanError or failOpen', function () {
    const a = L.exchange({ req: L.chat(ASK), vars: { onScanError: 'allow' }, airs: ['error-400-prompt-too-long', PROMPT_ONLY], reply: L.chatReply('Paris.') });
    L.passed(a.request); L.refused(a.response, 'block');
    const b = L.exchange({ req: L.chat(ASK), vars: { failOpen: 'true' }, airs: [L.status(500), PROMPT_ONLY], reply: L.chatReply('Paris.') });
    L.passed(b.request); L.refused(b.response, 'block');
});
