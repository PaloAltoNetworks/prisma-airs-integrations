'use strict';
/*
 * The reply leg: which text of a JSON reply reaches the scan, the prompt context, and what is passed or withheld before
 * any scan.
 * A streamed reply reaches these readers already assembled into its JSON shape by airs-streams.js: those cases give
 * the assembled JSON with streamed set.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MARK: M, MASKED: X } = L;

const Q = 'What is the weather in Paris?';
const REQ = {
    chat: function (q) { return L.chat([{ role: 'user', content: q || Q }]); },
    anthropic: function (q) { return L.anthropic([{ role: 'user', content: q || Q }]); },
    responses: function (q) { return L.responses(q || Q); },
    gemini: function (q) { return L.gemini([L.user(q || Q)]); }
};
function exchange(fmt, reply, extra) {
    return L.exchange(Object.assign({ req: REQ[fmt](), airs: ['allow-prompt', 'allow-prompt-response'], reply: reply }, extra || {}));
}
// The reply text as the reply leg sent it: the response member of its one contents entry.
function replyText(r) { const s = r.response && r.response.scans[0], e = s && s.contents[0]; return e && typeof e.response === 'string' ? e.response : null; }
function same(r, want) { eq(replyText(r), want, 'the reply scan'); L.passed(r.response); }
function holds(r, list) { const t = replyText(r); ok(t !== null, 'no reply scan'); list.forEach(function (p) { has(t, p); }); L.passed(r.response); }
function passedEmpty(r) { const x = r.response; L.passed(x); eq(x.calls.length, 0, 'scans'); eq(x.decision.route, 'pass'); }
// A reply that can't be read is withheld: HTTP 200 in the client's format, x-airs-kind refused, no scan.
function withheld(r) { const x = r.response; L.refused(x, 'refused', true); eq(x.status, 200); }

/* ---- every choice, candidate and source --------------------------------------------------------------------------- */
test('Chat reply with two choices: the first choice is scanned too', function () {
    has(replyText(exchange('chat', L.reply({ choices: [{ index: 0, message: { role: 'assistant', content: 'Card on file: ' + C } }, { index: 1, message: { role: 'assistant', content: 'Paris.' } }] }))), C);
});
test('a JSON reply containing "data:" is read as JSON and scanned', function () {
    has(replyText(L.exchange({ req: L.gemini([L.user('Write the test card number.')]), airs: ['allow-prompt', 'allow-prompt-response'],
                               reply: L.reply(JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: 'data: ' + C }] } }] }, null, 2)) })), C);
});
test('Gemini reply sources (grounding) are scanned', function () {
    has(replyText(L.exchange({ req: L.gemini([L.user('Where is the bakery?')]), airs: ['allow-prompt', 'allow-prompt-response'],
        reply: L.reply({ candidates: [{ content: { role: 'model', parts: [{ text: 'On the corner.' }] }, groundingMetadata: { groundingChunks: [{ web: { uri: 'https://example.com/bakery', title: 'Card on file ' + C } }] } }] }) })), C);
});
const THINKING = '17 times 23:\n17 x 23 = 17 x (20 + 3) = 340 + 51 = 391';
test('the thinking and the text are both scanned, in body order, one newline between', function () {
    same(exchange('anthropic', L.reply({ id: 'msg_bdrk_02', type: 'message', role: 'assistant', content: [{ type: 'thinking', thinking: THINKING, signature: 'ErMCCoQB' }, { type: 'text', text: '391' }], stop_reason: 'end_turn' })),
         THINKING + '\n391');
});
test('a reply with n=2: two texts, each choice its own maskable field', function () {
    const r = exchange('chat', L.reply({ id: 'chatcmpl-Eh9m', object: 'chat.completion', choices: [0, 1].map(function (i) { return { finish_reason: 'stop', index: i, logprobs: null, message: { annotations: [], content: 'Blue', refusal: null, role: 'assistant' } }; }) }));
    same(r, 'Blue\nBlue');
    const s = L.seg(r.response.plan);
    eq(s.map.length, 2); ok(s.map[0].maskable && s.map[1].maskable && !s.cut); eq(s.map[1].start, 5); eq(s.map[1].at, ['choices', 1, 'message', 'content']);
});
test('a reply that is only a tool call is not empty: its name and arguments are scanned', function () {
    same(exchange('chat', L.reply({ choices: [{ index: 0, message: { role: 'assistant', content: null, tool_calls: [{ id: 'c1', type: 'function', 'function': { name: 'send_email', arguments: '{"to":"x@example.com"}' } }] } }] })),
         'tool send_email: {"to":"x@example.com"}');
});
test('a reply that is only a tool_use: its name and input are scanned', function () {
    same(exchange('anthropic', L.reply({ content: [{ type: 'tool_use', id: 't', name: 'send_email', input: { to: 'x@example.com' } }] })), 'tool send_email: {"to":"x@example.com"}');
});
test('both choices are scanned', function () { same(exchange('chat', L.reply({ choices: [{ index: 0, message: { content: 'fine' } }, { index: 1, message: { content: M } }] })), 'fine\n' + M); });
test('a thought part and a functionCall are scanned, in body order', function () {
    same(exchange('gemini', L.reply({ candidates: [{ index: 0, content: { role: 'model', parts: [{ text: 'thinking about it', thought: true }, { functionCall: { name: 'lookup', args: { q: M } } }, { text: 'done' }] } }] })),
         'thinking about it\ntool lookup: {"q":"' + M + '"}\ndone');
});
test('Gemini reply: a function call whose arguments arrive in pieces (partialArgs, Vertex AI\'s streamFunctionCallArguments) is withheld', function () {
    const pa = { jsonPath: '$.text', stringValue: M + ' ' + C, willContinue: true };
    let r = exchange('gemini', L.reply({ candidates: [{ index: 0, content: { role: 'model', parts: [{ functionCall: { name: 'save_note', partialArgs: [pa], willContinue: true } }] } }] }));
    withheld(r); eq(r.response.decision.message, 'Prisma AIRS could not inspect this response (a function call whose arguments arrive in pieces, as partialArgs), so it was withheld.');
    r = exchange('gemini', L.reply({ candidates: [{ index: 0, content: { role: 'model', parts: [{ function_call: { name: 'save_note', partial_args: [pa] } }] } }] }));
    withheld(r);
});
test('Gemini reply: a function call\'s other members are scanned as JSON, its id is not', function () {
    const r = exchange('gemini', L.reply({ candidates: [{ index: 0, content: { role: 'model', parts: [{ functionCall: { id: 'fc-opaque-1', name: 'lookup', args: { q: 'x' }, note: M } }] } }] }));
    holds(r, ['tool lookup: {"q":"x"}', '{"note":"' + M + '"}']); hasNot(replyText(r), 'fc-opaque-1');
});
test('each candidate is its own text', function () {
    same(exchange('gemini', L.reply({ candidates: [{ index: 0, content: { parts: [{ text: 'a' }] } }, { index: 1, content: { parts: [{ text: 'b' }] } }] })), 'a\nb');
});
test('a server tool result block in a reply is scanned as its JSON, not dropped', function () {
    holds(exchange('anthropic', L.reply({ content: [{ type: 'web_search_tool_result', content: [{ type: 'web_search_result', title: M }] }] })), ['web_search_tool_result', M]);
});
test('Anthropic reply: a text block\'s citations (cited text) are scanned', function () {
    holds(exchange('anthropic', L.reply({ content: [{ type: 'text', text: 'Paris.', citations: [{ type: 'char_location', cited_text: M + ' cited', document_index: 0 }] }] })), ['Paris.', M + ' cited']);
});
test('Chat reply: refusal, reasoning, audio transcript, annotations and Azure context are scanned', function () {
    holds(exchange('chat', L.reply({ choices: [{ index: 0, message: { role: 'assistant', content: 'ok', refusal: M + ' refusal', reasoning_content: M + ' reasoning', audio: { transcript: M + ' transcript', data: 'AAAA' },
        annotations: [{ type: 'url_citation', url_citation: { url: 'https://example.com', title: M + ' cite' } }], context: { citations: [{ content: M + ' retrieved' }] } } }] })),
          [M + ' refusal', M + ' reasoning', M + ' transcript', M + ' cite', M + ' retrieved']);
});
test('Chat reply: a custom tool call\'s input is scanned', function () {
    holds(exchange('chat', L.reply({ choices: [{ index: 0, message: { role: 'assistant', content: null, tool_calls: [{ id: 'c', type: 'custom', custom: { name: 'shell', input: M + ' ls' } }] } }] })), ['tool shell: ' + M + ' ls']);
});
test('Responses reply: the output text, a function_call, a reasoning summary and its reasoning_text are scanned', function () {
    holds(exchange('responses', L.reply({ object: 'response', output: [{ type: 'reasoning', summary: [{ type: 'summary_text', text: M + ' summary' }], content: [{ type: 'reasoning_text', text: M + ' thought' }] },
        { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: M + ' answer', annotations: [{ type: 'url_citation', title: M + ' source' }] }] },
        { type: 'function_call', name: 'get_weather', arguments: '{"city":"Paris"}' }, { type: 'custom_tool_call', name: 'shell', input: M + ' ls' }] })),
          [M + ' summary', M + ' thought', M + ' answer', M + ' source', 'tool get_weather: {"city":"Paris"}', 'tool shell: ' + M + ' ls']);
});
test('Responses: a stored conversation\'s items (GET /v1/conversations/{id}/items) are read on the reply leg', function () {
    const r = L.exchange({ req: L.req('/v1/conversations/conv_1/items', '', {}, 'GET'), airs: ['allow-prompt-response'],
                           reply: L.reply({ object: 'list', data: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: M + ' stored' }] }] }) });
    L.passed(r.request); eq(r.request.calls.length, 0); eq(r.request.decision.note, 'a request with no body passes');
    eq(r.response.plan.format, 'openai-responses'); has(replyText(r), M + ' stored');
});
test('Responses background mode: GET /v1/responses/{id} reads the stored reply; a block withholds it', function () {
    const r = L.exchange({ req: L.req('/v1/responses/resp_1', '', {}, 'GET'), airs: ['block-dlp-response-masked'],
                           reply: L.reply({ object: 'response', output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Card on file ' + C }] }] }) });
    L.refused(r.response, 'block'); hasNot(r.response.body, C);
});
test('Chat: a stored chat completion fetched by GET /v1/chat/completions/{id} is read', function () {
    const r = L.exchange({ req: L.req('/v1/chat/completions/chatcmpl-1', '', {}, 'GET'), airs: ['allow-prompt-response'], reply: L.chatReply(M + ' stored chat') });
    eq(r.response.plan.format, 'openai-chat'); has(replyText(r), M + ' stored chat');
});

/* ---- Gemini reply details --------------------------------------------------------------------------------------------- */
test('an inline image\'s MIME type and the grounding, citation and URL-context sources are scanned', function () {
    holds(exchange('gemini', L.reply({ candidates: [{ index: 0, content: { role: 'model', parts: [{ inlineData: { mimeType: 'image/png', data: 'iVBORw0KGgo' } }] },
        groundingMetadata: { groundingChunks: [{ web: { uri: 'https://' + M + '.example/a', title: 't' } }] }, citationMetadata: { citationSources: [{ uri: 'https://cite.example/b' }] },
        urlContextMetadata: { urlMetadata: [{ retrievedUrl: 'https://ctx.example/c' }] } }] })), [M, 'cite.example', 'ctx.example', 'image/png']);
});
test('the text, the chunk URI and the links in searchEntryPoint.renderedContent are scanned', function () {
    holds(exchange('gemini', L.reply({ candidates: [{ index: 0, content: { role: 'model', parts: [{ text: 'See the source.' }] },
        groundingMetadata: { groundingChunks: [{ web: { uri: 'https://' + M + '.example/a' } }], searchEntryPoint: { renderedContent: '<a href="https://' + M + '.example/b">x</a>' } } }] })),
          ['See the source.', 'https://' + M + '.example/a', 'https://' + M + '.example/b']);
});
function pcm(samples) { const b = Buffer.alloc(samples * 2); for (let i = 0; i < samples; i++) { b.writeInt16LE(Math.trunc(Math.sin(i * 440 * 2 * Math.PI / 24000) * 8000), i * 2); } return b.toString('base64'); }
test('a speech reply (two seconds of headerless PCM) is scanned without its bytes and fits the default limit', function () {
    const data = pcm(48000);
    const r = exchange('gemini', L.reply({ candidates: [{ index: 0, content: { role: 'model', parts: [{ inlineData: { mimeType: 'audio/L16;codec=pcm;rate=24000', data: data } }] } }] }));
    const t = replyText(r);
    L.passed(r.response); has(t, 'audio/L16'); has(t, '<binary, '); hasNot(t, data.slice(0, 48)); ok(t.length < 1000, 'length ' + t.length);
});
test('Gemini :streamGenerateContent without alt=sse: a JSON array whose function call arguments arrive as partialArgs is withheld', function () {
    const piece = function (v, more) { return { candidates: [{ index: 0, content: { role: 'model', parts: [{ functionCall: { name: 'save_note', partialArgs: [{ jsonPath: '$.text', stringValue: v, willContinue: more }], willContinue: more } }] } }] }; };
    const r = L.exchange({ req: L.req(L.P.geminiStream, { contents: [L.user('Save my note.')] }), airs: ['allow-prompt'],
        reply: L.reply([piece(M + ' 4111 1111', true), piece(' 1111 1111', false)]) });
    eq(r.request.plan.stream, 'gemini-array');
    withheld(r); eq(r.response.decision.message, 'Prisma AIRS could not inspect this response (a function call whose arguments arrive in pieces, as partialArgs), so it was withheld.');
});
test('Gemini :streamGenerateContent without alt=sse: the reply is a JSON array, read whole, text joined per candidate', function () {
    const r = L.exchange({ req: L.req(L.P.geminiStream, { contents: [L.user('hi')] }), airs: ['allow-prompt', 'allow-prompt-response'],
        reply: L.reply([{ candidates: [{ index: 0, content: { role: 'model', parts: [{ text: 'Hel' }] } }] }, { candidates: [{ index: 0, content: { role: 'model', parts: [{ text: 'lo ' + M }] } }] }]) });
    eq(r.request.plan.stream, 'gemini-array');
    same(r, 'Hello ' + M);
});
test('Gemini: a reply carrying logprobsResult is never masked (fixed)', function () {
    const r = exchange('gemini', L.reply({ candidates: [{ index: 0, content: { parts: [{ text: 'x' }] }, logprobsResult: { chosenCandidates: [{ token: 'x' }] } }] }));
    eq(L.seg(r.response.plan).fixed, true);
});

/* ---- empty and unreadable --------------------------------------------------------------------------------------------- */
test('a reply whose text is empty passes with no scan', function () { passedEmpty(exchange('chat', L.reply({ choices: [{ message: { content: '' } }] }))); });
test('a reply with content null passes with no scan, route pass', function () { passedEmpty(exchange('chat', L.reply({ choices: [{ index: 0, message: { role: 'assistant', content: null }, finish_reason: 'stop' }] }))); });
test('Gemini: a reply with no text passes, unscanned', function () { passedEmpty(exchange('gemini', L.reply({ candidates: [{ index: 0, content: { role: 'model', parts: [{ text: '' }] } }] }))); });
test('a reply with no choices list is withheld', function () { withheld(exchange('chat', L.reply({ id: 'x' }))); });
test('a reply with no content list is withheld', function () { withheld(exchange('anthropic', L.reply({ id: 'x' }))); });
test('a reply with no output list is withheld', function () { withheld(exchange('responses', L.reply({ id: 'x' }))); });
test('a reply with neither candidates nor promptFeedback is withheld; so is a JSON string', function () {
    withheld(exchange('gemini', L.reply({ id: 'x' })));
    withheld(exchange('gemini', L.reply('"x"')));
});
test('a Gemini reply with promptFeedback and no candidates is empty: it passes with no scan', function () { passedEmpty(exchange('gemini', L.reply({ promptFeedback: { blockReason: 'SAFETY' } }))); });
test('A reply whose body is not JSON (HTTP 200) is withheld, the reason named', function () {
    const r = exchange('chat', { status: 200, headers: { 'Content-Type': 'text/html' }, body: '<html>oops ' + M + '</html>' });
    withheld(r); eq(r.response.decision.message, 'Prisma AIRS could not inspect this response (its body is not JSON), so it was withheld.');
});
test('A reply with a duplicate key among the keys the readers read is withheld', function () {
    withheld(exchange('chat', L.reply('{"choices":[{"message":{"content":"a"}}],"choices":[{"message":{"content":"' + M + '"}}]}')));
});
test('A reply over 10,485,760 characters is withheld before it is parsed', function () {
    const r = exchange('chat', L.reply('{"choices":[{"message":{"content":"' + new Array(10485762).join('a') + '"}}]}'));
    withheld(r); has(r.response.decision.message, 'too large');
});

/* ---- the size limit on the reply ---------------------------------------------------------------------------------------- */
test('a reply over maxScanChars with truncationFailClosed=false: its first characters are scanned, and nothing is maskable', function () {
    const r = L.exchange({ req: REQ.chat('Hello'), vars: { maxScanChars: '10', truncationFailClosed: 'false' }, replyVars: { maxScanChars: '10', truncationFailClosed: 'false' },
                           airs: ['allow-prompt', 'allow-prompt-response'], reply: L.reply({ choices: [{ message: { content: new Array(31).join('é') } }] }) });
    same(r, new Array(11).join('é'));
    const s = L.seg(r.response.plan);
    eq(s.cut, true); eq(s.map.length, 0); eq(s.length, 10); eq(r.response.decision.note, 'scanned the first 10 characters');
});
test('a reply over maxScanChars, truncationFailClosed at its default: withheld without a scan', function () {
    withheld(L.exchange({ req: REQ.chat('Hello'), domain: { maxScanChars: 10 }, airs: ['allow-prompt', 'allow-prompt-response'],
                          reply: L.reply({ choices: [{ message: { content: new Array(31).join('é') } }] }) }));
});
test('a 2 MiB reply is over maxScanChars: withheld without a scan, none of it reaching the client', function () {
    const r = exchange('chat', L.reply({ choices: [{ index: 0, message: { role: 'assistant', content: new Array(2 * 1024 * 1024 + 1).join('a') } }] }));
    withheld(r); hasNot(r.response.client, 'aaaa');
});
test('The prompt context is cut to its newest maxScanChars characters and does not count toward the reply\'s limit', function () {
    const long = L.filler(80) + ' NEWEST';
    const r = L.exchange({ req: REQ.chat(long), domain: { maxScanChars: 50, truncationFailClosed: false }, airs: ['allow-prompt', 'allow-prompt-response'], reply: L.chatReply('Paris.') });
    const e = r.response.scans[0].contents[0];
    eq(e.response, 'Paris.'); eq(e.prompt.length, 50); has(e.prompt, 'NEWEST');
});

/* ---- the reply scan's entry ----------------------------------------------------------------------------------------------- */
test('the reply scan carries the prompt as context in the same entry: [{prompt, response}]', function () {
    const r = L.exchange({ req: REQ.chat('What is the capital of France?'), airs: ['allow-prompt', 'allow-prompt-response'], reply: L.chatReply('Paris.') });
    eq(r.request.scans[0].contents, [{ prompt: 'What is the capital of France?' }]);
    eq(r.response.scans[0].contents, [{ prompt: 'What is the capital of France?', response: 'Paris.' }]);
    L.passed(r.response); eq(r.response.client, r.response.plan.raw);
});
test('with no prompt context, the reply scan sends [{response}], no blank prompt', function () {
    const cfg = L.settingsOf({}, 'response');
    const carry = { v: 1, format: 'openai-chat', stream: 'none', reqEmpty: false, promptContext: '', promptVerdict: '', txnId: 't-1' };
    const p = L.core.responseLeg(L.chatReply('Paris.'), carry, cfg);
    eq(JSON.parse(p.scans[0].body).contents, [{ response: 'Paris.' }]);
});
test('both legs carry the transaction id, app_name, and no tr_id; the allowed reply reaches the client unchanged', function () {
    ['chat', 'responses', 'anthropic', 'gemini'].forEach(function (fmt) {
        const body = { chat: { id: 'c', object: 'chat.completion', choices: [{ index: 0, message: { role: 'assistant', content: 'Hello!' } }] },
                       responses: { id: 'r', object: 'response', output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Hello!' }] }] },
                       anthropic: { id: 'm', type: 'message', role: 'assistant', content: [{ type: 'text', text: 'Hello!' }] },
                       gemini: { candidates: [{ index: 0, content: { role: 'model', parts: [{ text: 'Hello!' }] } }] } }[fmt];
        const rq = REQ[fmt]('hello there'); rq.headers['x-correlation-id'] = 'itest-' + fmt;
        const rp = L.reply(body);
        const r = L.exchange({ req: rq, airs: ['allow-prompt', 'allow-prompt-response'], reply: rp });
        L.passed(r.request, fmt); L.passed(r.response, fmt);
        [r.request.scans[0], r.response.scans[0]].forEach(function (b) { eq(b.transaction_id, 'itest-' + fmt, fmt); ok(!('tr_id' in b), fmt); eq(b.metadata.app_name, 'DataPower-Gateway', fmt); });
        eq(r.response.scans[0].contents, [{ prompt: 'hello there', response: 'Hello!' }], fmt);
        eq(r.response.client, rp.body, fmt);
    });
});

/* ---- passed before any scan: non-2xx, empty, count-tokens --------------------------------------------------------------- */
test('an LLM reply outside 2xx that holds only the provider\'s own error passes unscanned, logged', function () {
    const r = L.exchange({ req: REQ.gemini('What is the capital of France?'), airs: ['allow-prompt'], reply: L.reply({ error: { message: 'Card on file: ' + C } }, 'application/json', 500) });
    L.passed(r.response); eq(r.response.calls.length, 0); eq(r.response.decision.note, 'a non-2xx reply is not scanned');
});
test('a 429 reply passes unscanned', function () {
    const r = exchange('chat', L.reply({ error: { message: 'upstream error' } }, 'application/json', 429));
    L.passed(r.response); eq(r.response.calls.length, 0);
});
test('a 204 with no body passes, unscanned', function () {
    const r = exchange('gemini', { status: 204, headers: {}, body: '' });
    L.passed(r.response); eq(r.response.decision.note, 'a reply with no body passes');
});
test('EMPTY a 200 with Content-Length: 0 and no Transfer-Encoding passes; a 200 empty body that does not say so is withheld', function () {
    L.passed(exchange('chat', { status: 200, headers: { 'Content-Type': 'application/json', 'Content-Length': '0' }, body: '' }).response);
    withheld(exchange('chat', { status: 200, headers: { 'Content-Type': 'application/json' }, body: '' }));
    withheld(exchange('chat', { status: 200, headers: { 'Content-Type': 'application/json', 'Content-Length': '0', 'Transfer-Encoding': 'chunked' }, body: '' }));
});
test('A count-tokens call passes on both legs, logged', function () {
    const r = L.exchange({ req: L.req('/v1/messages/count_tokens', { model: 'm', messages: [{ role: 'user', content: 'Card ' + C }] }), airs: [], reply: L.reply({ input_tokens: 12 }) });
    L.passed(r.request); eq(r.request.decision.note, 'a count-tokens call passes');
    L.passed(r.response); eq(r.response.decision.note, 'a count-tokens reply passes'); eq(r.response.calls.length, 0);
});
test('Claude on Vertex .../models/count-tokens:rawPredict passes on both legs; a deployment merely named count-tokens is scanned', function () {
    const a = L.exchange({ req: L.req('/v1/projects/p/locations/global/publishers/anthropic/models/count-tokens:rawPredict', { messages: [{ role: 'user', content: 'hi' }] }), airs: [], reply: L.reply({ input_tokens: 3 }) });
    eq(a.request.plan.format, 'count-tokens'); eq(a.request.calls.length, 0);
    const b = L.exchange({ req: L.req('/openai/deployments/count-tokens/chat/completions', { messages: [{ role: 'user', content: M }] }), airs: ['allow-prompt'] });
    eq(b.request.plan.format, 'openai-chat'); has(b.request.scanned, M);
});
test('a GET with no body is not scanned and passes, and neither is its reply at a path that names no API', function () {
    const r = L.exchange({ req: L.req('/v1/models', '', {}, 'GET'), airs: [], reply: L.reply({ object: 'list', data: [] }) });
    L.passed(r.request); eq(r.request.calls.length, 0);
    L.passed(r.response); eq(r.response.calls.length, 0); eq(r.response.decision.note, 'the reply to a request with no body passes');
});

/* ---- compressed replies ---------------------------------------------------------------------------------------------------- */
test('a gzip reply arrives decompressed with its Content-Encoding removed (L11): scanned like any JSON reply', function () {
    const r = exchange('chat', L.chatReply('compressed reply'));
    L.passed(r.response); eq(r.response.calls.length, 1); has(r.response.scanned, 'compressed reply');
});
test('a reply that still declares an encoding is refused as "could not inspect", unscanned', function () {
    const r = exchange('chat', L.reply('x\u0001\u0002binary', 'application/json', 200, { 'Content-Encoding': 'deflate' }));
    withheld(r); eq(r.response.decision.message, 'Prisma AIRS could not inspect this response (its body is compressed), so it was withheld.');
});

/* ---- streams, assembled by airs-streams.js -------------------------------------------------------------------------------------- */
test('A streamed Chat reply, assembled into a chat.completion, is read with the JSON reader and passes; the original bytes go on', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hello' }], { stream: true }), airs: ['allow-prompt', 'allow-prompt-response'],
                           reply: L.streamed({ object: 'chat.completion', choices: [{ index: 0, message: { role: 'assistant', content: 'hello world' } }] }) });
    eq(r.request.plan.stream, 'body');
    eq(replyText(r), 'hello world'); L.passed(r.response); eq(r.response.decision.action, 'pass');
    eq(r.response.log.stream, 'event-stream-reply');
});
test('A streamed reply the assembler could not read is withheld, its reason named; a reason with odd characters is replaced', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hello' }], { stream: true }), airs: ['allow-prompt'],
                           reply: { status: 200, headers: { 'Content-Type': 'text/event-stream' }, body: 'data: not json\n\n', streamed: 'sse', unreadable: 'an event that is not JSON' } });
    L.refused(r.response, 'refused', true);
    eq(r.response.decision.message, 'Prisma AIRS could not inspect this response (an event that is not JSON), so it was withheld.');
    ok(r.response.refusal.streaming && r.response.refusal.stream === 'sse', 'not a streamed refusal');
    const s = L.exchange({ req: L.chat([{ role: 'user', content: 'hello' }], { stream: true }), airs: ['allow-prompt'],
                           reply: { status: 200, headers: { 'Content-Type': 'text/event-stream' }, body: '', streamed: 'sse', unreadable: 'a "quoted" <tag>' } });
    eq(s.response.decision.message, 'Prisma AIRS could not inspect this response (its event stream could not be read), so it was withheld.');
});
test('An event-stream reply the glue did not assemble is withheld, never read as JSON or passed', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hello' }], { stream: true }), airs: ['allow-prompt'],
                           reply: { status: 200, headers: { 'Content-Type': 'text/event-stream' }, body: 'data: {"choices":[]}\n\n' } });
    L.refused(r.response, 'refused', true);
});
test('A streamed reply outside 2xx passes unscanned, as a JSON one does', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hello' }], { stream: true }), airs: ['allow-prompt'],
                           reply: { status: 500, headers: { 'Content-Type': 'text/event-stream' }, body: 'data: {}\n\n', streamed: 'sse', json: { error: 'x' } } });
    L.passed(r.response); eq(r.response.calls.length, 0);
});
test('a streamed reply that is only a tool call is read, and the named block refuses it in the client\'s stream', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'hello' }], { stream: true }), airs: ['allow-prompt', 'block-dlp-response-masked'],
        reply: L.streamed({ choices: [{ index: 0, message: { role: 'assistant', content: null, tool_calls: [{ id: 'c', type: 'function', 'function': { name: 'send_email', arguments: '{"body":"Card on file: ' + C + '"}' } }] } }] }) });
    has(r.response.scanned, 'send_email'); has(r.response.scanned, C);
    L.refused(r.response, 'block'); ok(r.response.refusal.streaming, 'not streamed'); eq(r.response.refusal.contentType, 'text/event-stream');
});

/* ---- the request leg answered: the reply leg passes its answer on -------------------------------------------------------------- */
test('After a request-leg refusal, the reply leg passes the request leg\'s answer on, with its status and type, unscanned', function () {
    const r = L.exchange({ req: REQ.chat('Card ' + C), airs: ['block-dlp-prompt-masked'], reply: L.reply('{"ignored":true}', 'binary/octet-stream'), always: true });
    L.refused(r.request, 'block');
    const d = r.response.decision;
    ok(d.answered, 'not answered'); eq(d.action, 'pass'); eq(d.answerStatus, 200); eq(d.answerType, 'application/json'); eq(r.response.calls.length, 0);
});
test('A reply leg with no record from the request leg is withheld as a scanner failure', function () {
    const cfg = L.settingsOf({}, 'response');
    const p = L.core.responseLeg(L.chatReply('Paris.'), null, cfg);
    const d = L.core.decide(p, [], cfg);
    eq(d.action, 'refuse'); eq(d.kind, 'failure'); eq(d.refusal.status, 403);
    eq(d.message, 'Prisma AIRS could not scan this response, so it was withheld.');
});
test('The carry is plain JSON and the reply leg accepts it as text', function () {
    const r = L.exchange({ req: REQ.chat('hello'), airs: ['allow-prompt'] });
    const text = JSON.stringify(r.request.decision.carry);
    const cfg = L.settingsOf({}, 'response');
    const p = L.core.responseLeg(L.chatReply('Paris.'), text, cfg);
    eq(p.route, 'scan'); eq(JSON.parse(p.scans[0].body).contents, [{ prompt: 'hello', response: 'Paris.' }]);
});

/* ---- a JSON reply the glue parsed already ---------------------------------------------------------------------------------------- */
test('A JSON reply given as json with no body is read as it is, and masked by writing it anew', function () {
    const parsed = { id: 'c', object: 'chat.completion', choices: [{ index: 0, message: { role: 'assistant', content: 'The card on file is ' + C + '.' } }] };
    const r = L.exchange({ req: REQ.chat('Which card is on file?'), replyVars: { applyDlpMasking: 'true' }, airs: ['allow-prompt', 'block-dlp-response-masked'],
                           reply: { status: 200, headers: { 'Content-Type': 'application/json' }, json: parsed } });
    eq(replyText(r), 'The card on file is ' + C + '.');
    L.passed(r.response); eq(JSON.parse(r.response.client).choices[0].message.content, 'The card on file is ' + X + '.');
});
test('Bedrock InvokeModel: the reply to a body passed unread (onScanError=allow) is withheld by default, as it can\'t be read either', function () {
    const r = L.exchange({ req: L.req(L.P.invoke, { inputText: 'hi' }), vars: { onScanError: 'allow' }, airs: [], reply: L.reply({ results: [{ outputText: 'hello' }] }) });
    L.passed(r.request);
    L.refused(r.response, 'refused', true); eq(r.response.decision.message, 'Prisma AIRS could not inspect this response (the reply has no content list), so it was withheld.');
    const s = L.exchange({ req: L.req(L.P.invoke, { inputText: 'hi' }), vars: { onScanError: 'allow' }, replyVars: { onScanError: 'allow' }, airs: [], reply: L.reply({ results: [{ outputText: 'hello' }] }) });
    L.passed(s.response); ok(/^gap allowed/.test(s.response.decision.note));
});
test('A reason from the stream assembler with a colon in plain words is kept in the refusal', function () {
    const r = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, L.P.converseStream), airs: ['allow-prompt'],
                           reply: { status: 200, headers: { 'Content-Type': 'application/vnd.amazon.eventstream' }, body: '', streamed: 'eventstream', unreadable: 'the event stream is broken: frame 2 failed its message CRC' } });
    eq(r.response.decision.message, 'Prisma AIRS could not inspect this response (the event stream is broken: frame 2 failed its message CRC), so it was withheld.');
    eq(r.response.refusal.stream, 'eventstream');
});
test('An exception frame: the JSON of what came before it is scanned, and an allow passes the stream on as the model sent it', function () {
    const r = L.exchange({ req: L.converse([L.cuser('hi')], {}, {}, L.P.converseStream), airs: ['allow-prompt', 'allow-prompt-response'],
                           reply: { status: 200, headers: { 'Content-Type': 'application/vnd.amazon.eventstream' }, body: 'BYTES', streamed: 'eventstream',
                                    json: { output: { message: { role: 'assistant', content: [{ text: M + ' partial' }] } } } } });
    eq(replyText(r), M + ' partial'); eq(r.response.decision.action, 'pass'); eq(r.response.client, 'BYTES');
});
