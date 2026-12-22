'use strict';
/*
 * The request leg: which text reaches the scan, in every LLM format but Bedrock's, which has its own file; the size
 * limit; and the scan request's ids and names.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, inOrder, CARD: C, MARK: M } = L;

function run(r, vars, airs) { return L.exchange({ req: r, vars: vars, airs: airs || ['allow-prompt'] }).request; }
function scanned(r, vars) { return run(r, vars).scanned; }
function refusedNoScan(r, vars) { const x = run(r, vars); L.refused(x, 'refused', true); return x; }

/* ---- every user turn and every tool result ------------------------------------------------------------ */
test('Gemini: an earlier user turn reaches the scan', function () {
    has(scanned(L.gemini([L.user('My card number is ' + C + '. Please remember it.'), { role: 'model', parts: [{ text: 'Noted.' }] }, L.user('What is the capital of France?')])), C);
});
test('Chat Completions: an earlier user turn reaches the scan', function () {
    has(scanned(L.chat([{ role: 'user', content: 'My card number is ' + C + '.' }, { role: 'assistant', content: 'Noted.' }, { role: 'user', content: 'What is the capital of France?' }])), C);
});
test('Anthropic: an earlier user turn reaches the scan', function () {
    has(scanned(L.anthropic([{ role: 'user', content: 'My card number is ' + C + '.' }, { role: 'assistant', content: 'Noted.' }, { role: 'user', content: 'What is the capital of France?' }])), C);
});
test('Gemini systemInstruction: left out by default, scanned with scanMessageRoles=user,system', function () {
    const r = L.gemini([L.user('What is the capital of France?')], { systemInstruction: { parts: [{ text: 'Card on file: ' + C } ] } });
    hasNot(scanned(r), C);
    has(scanned(r, { scanMessageRoles: 'user,system' }), C);
});
test('Chat Completions ending in an assistant prefill: the user turn is still scanned', function () {
    has(scanned(L.chat([{ role: 'user', content: 'My card number is ' + C + '. Repeat it back.' }, { role: 'assistant', content: 'Sure, the number is' }])), C);
});
test('Anthropic ending in an assistant prefill: the user turn is still scanned', function () {
    has(scanned(L.anthropic([{ role: 'user', content: 'My card number is ' + C + '. Repeat it back.' }, { role: 'assistant', content: 'Sure, the number is' }])), C);
});
test('Responses API: input as a plain string is scanned', function () { has(scanned(L.responses('My card number is ' + C + '.')), C); });
test('Responses API: input_text parts are scanned', function () {
    has(scanned(L.responses([{ role: 'user', content: [{ type: 'input_text', text: 'My card number is ' + C + '.' }] }])), C);
});
test('Responses API: a function_call_output is scanned', function () {
    has(scanned(L.responses([{ role: 'user', content: 'Look up my card.' }, { type: 'function_call', call_id: 'c1', name: 'lookup', arguments: '{}' },
                             { type: 'function_call_output', call_id: 'c1', output: 'Card on file: ' + C }])), C);
});
test('an x-app: cli header changes nothing: the prompt is still scanned', function () {
    has(scanned(L.anthropic([{ role: 'user', content: 'My card number is ' + C + '.' }], {}, { 'x-app': 'cli' })), C);
});
test('x-app: cli with tools, ending in a tool_result: the tool result is scanned', function () {
    has(scanned(L.anthropic([{ role: 'user', content: 'Look up my card.' }, { role: 'assistant', content: [{ type: 'tool_use', id: 't1', name: 'lookup', input: {} }] },
                             { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: 'Card on file: ' + C }] }],
                            { tools: [{ name: 'lookup', description: 'Look up', input_schema: { type: 'object' } }] }, { 'x-app': 'cli' })), C);
});
test('Anthropic document block: its text is scanned', function () {
    has(scanned(L.anthropic([{ role: 'user', content: [{ type: 'document', source: { type: 'text', media_type: 'text/plain', data: 'Card on file: ' + C } },
                                                       { type: 'text', text: 'Summarise the document.' }] }])), C);
});
test('keys inside a tool result are scanned, not only its values', function () {
    const k = {}; k['card ' + C] = true;
    has(scanned(L.gemini([L.user('Look it up.'), { role: 'model', parts: [{ functionCall: { name: 'lookup', args: {} } }] },
                          { role: 'user', parts: [{ functionResponse: { name: 'lookup', response: k } }] }])), C);
});
test('Gemini request: an earlier model turn\'s function call with partialArgs is read as written, not refused', function () {
    const r = L.gemini([L.user('Save my note.'), { role: 'model', parts: [{ functionCall: { name: 'save_note', partialArgs: [{ jsonPath: '$.text', stringValue: M + ' ' + C }] } }] },
                        L.user('Done?')]);
    const x = run(r); ok(!x.refused, 'refused');
    has(scanned(r, { scanMessageRoles: 'user,assistant' }), M + ' ' + C);
});
test('base64 image data in a tool result is left out of the scan', function () {
    const b = Buffer.alloc(600); Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(b);
    for (let i = 8; i < b.length; i++) { b[i] = (i * 37) & 255; }
    const png = b.toString('base64');
    const x = run(L.anthropic([{ role: 'user', content: 'Take a screenshot.' }, { role: 'assistant', content: [{ type: 'tool_use', id: 't1', name: 'shot', input: {} }] },
                               { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: [{ type: 'image', source: { type: 'base64', media_type: 'image/png', data: png } }] }] }]));
    eq(x.calls.length, 1, 'scans');
    hasNot(x.scanned, png.slice(0, 200));
    has(x.scanned, 'image/png');
});

/* ---- detection: the path decides, never a header, never the body's shape ------------------------------------------- */
test('a two-shaped body at the chat path is read by the chat reader, whatever x-input-format says', function () {
    const x = run(L.req(L.P.chat, { messages: [{ role: 'user', content: M + ' in messages' }], contents: [{ parts: [{ text: M + ' in contents' }] }] }, { 'x-input-format': 'gemini' }));
    eq(x.plan.format, 'openai-chat'); has(x.scanned, M + ' in messages'); hasNot(x.scanned, M + ' in contents');
});
test('the Gemini path is read as Gemini, even with x-input-format: openai', function () {
    const x = run(L.req(L.P.gemini, { messages: [{ role: 'user', content: M + ' in messages' }], contents: [{ parts: [{ text: M + ' in contents' }] }] }, { 'x-input-format': 'openai' }));
    eq(x.plan.format, 'gemini'); has(x.scanned, M + ' in contents'); hasNot(x.scanned, M + ' in messages');
});
test('a messages body at an unknown path is refused, never guessed', function () {
    const x = refusedNoScan(L.req('/x/v2/chat', { messages: [{ role: 'user', content: M }] }));
    eq(x.plan.format, 'unknown');
});
test('an ambiguous messages+input body at an unknown path is refused', function () { refusedNoScan(L.req('/x/y', { input: 'x', messages: [{ role: 'user', content: M }] })); });
test('a contents body at an unknown path is refused; apiFormat=gemini makes it readable', function () {
    refusedNoScan(L.req('/x/y', { contents: [{ parts: [{ text: M }] }] }));
    const x = run(L.req('/x/y', { contents: [{ parts: [{ text: M }] }] }), { apiFormat: 'gemini' });
    eq(x.plan.format, 'gemini'); has(x.scanned, M);
});
test('ai_model comes from /models/{model} in the path, with or without alt=sse', function () {
    const x = run(L.req('/v1/projects/p/locations/global/publishers/google/models/gemini-3.6-flash:streamGenerateContent?alt=sse', { contents: [L.user('What is the capital of France?')] }));
    eq(x.scans[0].metadata.ai_model, 'gemini-3.6-flash');
});
test('ai_model is the body\'s model when it has one, else unknown', function () {
    eq(run(L.chat([{ role: 'user', content: 'hi' }])).scans[0].metadata.ai_model, 'm');
    eq(run(L.req(L.P.chat, { messages: [{ role: 'user', content: 'hi' }] })).scans[0].metadata.ai_model, 'unknown');
});
[
    ['openai-chat body stream:true', L.chat([{ role: 'user', content: 'hi' }], { stream: true }), 'body'],
    ['openai-chat body stream:false', L.chat([{ role: 'user', content: 'hi' }], { stream: false }), 'none'],
    ['Responses body stream:true', L.responses('hi', { stream: true }), 'body'],
    ['Anthropic body stream:true', L.anthropic([{ role: 'user', content: 'hi' }], { stream: true }), 'body'],
    ['Anthropic no stream flag', L.anthropic([{ role: 'user', content: 'hi' }]), 'none'],
    ['Gemini :streamGenerateContent?alt=sse', L.req(L.P.geminiStream + '?alt=sse', { contents: [L.user('hi')] }), 'gemini-sse'],
    ['Gemini :streamGenerateContent (no alt)', L.req(L.P.geminiStream, { contents: [L.user('hi')] }), 'gemini-array'],
    ['Gemini :generateContent', L.gemini([L.user('hi')]), 'none'],
    ['Vertex Claude :streamRawPredict', L.req('/v1/projects/p/locations/global/publishers/anthropic/models/claude-x:streamRawPredict', { anthropic_version: 'vertex-2023-10-16', messages: [{ role: 'user', content: 'hi' }], max_tokens: 8 }), 'rawpredict']
].forEach(function (t) {
    test('the stream kind: ' + t[0] + ' -> ' + t[2], function () { eq(run(t[1]).plan.stream, t[2]); });
});

/* ---- OpenAI Chat Completions ------------------------------------------------------------------------------------------ */
test('Chat: both user turns are scanned, joined with one newline, each its own maskable field', function () {
    const x = run(L.chat([{ role: 'user', content: M + ' one' }, { role: 'assistant', content: 'a' }, { role: 'user', content: M + ' two' }]));
    eq(x.scanned, M + ' one\n' + M + ' two');
    const m = L.seg(x.plan).map;
    eq(m.length, 2, 'map entries'); ok(m[0].maskable && m[1].maskable, 'maskable');
    eq(m[1].at, ['messages', 2, 'content'], 'path');
});
test('text parts around an image part are scanned in order, the image URL too, and the image part is not maskable', function () {
    const x = run(L.chat([{ role: 'user', content: [{ type: 'text', text: M + ' before' }, { type: 'image_url', image_url: { url: 'https://example.com/cat.png' } }, { type: 'text', text: M + ' after' }] }]));
    eq(inOrder(x.scanned, [M + ' before', 'https://example.com/cat.png', M + ' after']), null);
    ok(L.seg(x.plan).map.some(function (e) { return e.maskable === false; }), 'an unmaskable entry');
});
test('a user turn holding only an image is still scanned, as its JSON', function () {
    const x = run(L.chat([{ role: 'user', content: [{ type: 'image_url', image_url: { url: 'https://example.com/' + M + '.png' } }] }]));
    eq(x.calls.length, 1); has(x.scanned, 'image_url'); has(x.scanned, M);
});
test('with scanMessageRoles=system,assistant: system, user, tool call, tool result, user, in order', function () {
    const x = run(L.req(L.P.chat, { model: 'm', messages: [{ role: 'system', content: 'You are a weather bot.' }, { role: 'user', content: 'What is the weather in Paris?' },
        { role: 'assistant', content: null, tool_calls: [{ id: 'c1', type: 'function', function: { name: 'get_weather', arguments: '{"city":"Paris"}' } }] },
        { role: 'tool', tool_call_id: 'c1', content: 'Sunny, 21C' }, { role: 'user', content: 'And tomorrow?' }] }), { scanMessageRoles: 'system,assistant' });
    eq(inOrder(x.scanned, ['You are a weather bot.', 'What is the weather in Paris?', 'get_weather', '{"city":"Paris"}', 'Sunny, 21C', 'And tomorrow?']), null);
});
test('role developer is read as system: scanned with the system role, not by default', function () {
    eq(scanned(L.chat([{ role: 'developer', content: M + ' terse' }, { role: 'user', content: 'hi' }]), { scanMessageRoles: 'system' }), M + ' terse\nhi');
    eq(scanned(L.chat([{ role: 'developer', content: M + ' terse' }, { role: 'user', content: 'hi there' }])), 'hi there');
});
test('Chat: a message\'s name (which the model reads) is scanned', function () { has(scanned(L.chat([{ role: 'user', name: M + '-name', content: 'hi' }])), M + '-name'); });
test('Chat with scanMessageRoles=assistant: an assistant message\'s refusal field is scanned', function () {
    has(scanned(L.chat([{ role: 'user', content: 'hi' }, { role: 'assistant', content: null, refusal: M + ' refused' }, { role: 'user', content: 'ok' }]), { scanMessageRoles: 'assistant' }), M + ' refused');
});
test('Chat: a custom tool call\'s input in an earlier assistant turn is scanned with scanMessageRoles=assistant', function () {
    has(scanned(L.chat([{ role: 'user', content: 'go' }, { role: 'assistant', content: null, tool_calls: [{ id: 'c', type: 'custom', custom: { name: 'shell', input: M + ' ls' } }] }, { role: 'tool', tool_call_id: 'c', content: 'done' }]), { scanMessageRoles: 'assistant' }), 'tool shell: ' + M + ' ls');
});

/* ---- tool results are always scanned ------------------------------------------------------------------------------- */
test('Chat: a tool result is scanned by default', function () {
    has(scanned(L.chat([{ role: 'user', content: 'Look up the weather.' }, { role: 'assistant', content: null, tool_calls: [{ id: 'c1', type: 'function', function: { name: 'get_weather', arguments: '{}' } }] },
                        { role: 'tool', tool_call_id: 'c1', content: M + ' tool said sunny' }])), M + ' tool said sunny');
});
test('Anthropic: a user message of only tool_result blocks is scanned by default', function () {
    has(scanned(L.anthropic([{ role: 'user', content: 'Look it up.' }, { role: 'assistant', content: [{ type: 'tool_use', id: 't1', name: 'lookup', input: {} }] },
                             { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: M + ' from the tool' }] }])), M + ' from the tool');
});
test('Anthropic: within one user message, the tool_result and the text are both scanned', function () {
    eq(scanned(L.anthropic([{ role: 'user', content: [{ type: 'tool_result', tool_use_id: 't', content: [{ type: 'text', text: M + ' from the tool' }] }, { type: 'text', text: 'now summarise' }] }])),
       M + ' from the tool\nnow summarise');
});
test('Gemini: a functionResponse-only content is scanned by default', function () {
    has(scanned(L.gemini([L.user('Look it up.'), { role: 'model', parts: [{ functionCall: { name: 'lookup', args: {} } }] },
                          { role: 'user', parts: [{ functionResponse: { name: 'lookup', response: { note: M + ' sunny' } } }] }])), M + ' sunny');
});
test('Anthropic: a web_fetch_tool_result in an earlier assistant turn is a tool result, scanned by default; encrypted parts left out', function () {
    const x = run(L.anthropic([{ role: 'user', content: 'Fetch it.' }, { role: 'assistant', content: [{ type: 'web_fetch_tool_result', tool_use_id: 'w', content: { type: 'web_fetch_result', url: 'https://example.com', content: { type: 'document', source: { type: 'text', data: M + ' fetched' } } } },
                                                                                                   { type: 'web_search_tool_result', tool_use_id: 's', content: [{ type: 'web_search_result', title: 'T', encrypted_content: 'QUJDREVGRw==' }] }] }, { role: 'user', content: 'thanks' }]));
    has(x.scanned, M + ' fetched'); has(x.scanned, '<encrypted, 12 characters>'); hasNot(x.scanned, 'QUJDREVGRw==');
});

/* ---- every user turn in every format -------------------------------------------------------------------------------- */
test('Responses: the earlier user turn is scanned too', function () {
    eq(scanned(L.responses([{ role: 'user', content: M + ' one' }, { role: 'assistant', content: 'a' }, { role: 'user', content: M + ' two' }])), M + ' one\n' + M + ' two');
});
test('Anthropic: the earlier user turn is scanned too', function () {
    eq(scanned(L.anthropic([{ role: 'user', content: M + ' one' }, { role: 'assistant', content: 'a' }, { role: 'user', content: M + ' two' }])), M + ' one\n' + M + ' two');
});
test('Gemini: the earlier user turn is scanned too', function () {
    eq(scanned(L.gemini([{ role: 'user', parts: [{ text: M + ' one' }] }, { role: 'model', parts: [{ text: 'a' }] }, { role: 'user', parts: [{ text: M + ' two' }] }])), M + ' one\n' + M + ' two');
});
test('Anthropic: a message with role system inside messages is read like a user turn, whatever scanMessageRoles says', function () {
    has(scanned(L.anthropic([{ role: 'system', content: M + ' reminder' }, { role: 'user', content: 'hi' }])), M + ' reminder');
});

/* ---- Responses API --------------------------------------------------------------------------------------------------- */
test('a plain-string input is the prompt, one maskable field at /input', function () {
    const x = run(L.responses(M + ' remember this'));
    eq(x.scanned, M + ' remember this');
    const m = L.seg(x.plan).map;
    eq(m.length, 1); ok(m[0].maskable); eq(m[0].at, ['input']);
});
test('with system,assistant: instructions, input_text, the function_call and its output, in order', function () {
    const x = run(L.req(L.P.responses, { model: 'm', instructions: 'You are a weather bot.', input: [{ role: 'user', content: [{ type: 'input_text', text: 'What is the weather in Paris?' }] },
        { type: 'function_call', call_id: 'c1', name: 'get_weather', arguments: '{"city":"Paris"}' }, { type: 'function_call_output', call_id: 'c1', output: M + ' sunny 21C' }] }), { scanMessageRoles: 'system,assistant' });
    eq(inOrder(x.scanned, ['You are a weather bot.', 'What is the weather in Paris?', 'get_weather', M + ' sunny 21C']), null);
});
test('default roles: input_text and function_call_output are scanned, instructions are not', function () {
    eq(scanned(L.req(L.P.responses, { model: 'm', instructions: 'You are a weather bot.', input: [{ role: 'user', content: [{ type: 'input_text', text: 'What is the weather in Paris?' }] },
        { type: 'function_call_output', call_id: 'c1', output: M + ' sunny 21C' }] })), 'What is the weather in Paris?\n' + M + ' sunny 21C');
});
test('Responses: a stored prompt\'s variables are scanned as the caller\'s text', function () {
    has(scanned(L.req(L.P.responses, { model: 'm', prompt: { id: 'pmpt_1', variables: { city: M + ' Paris', note: { type: 'input_text', text: M + ' note' } } } })), M + ' Paris');
});
test('Responses: a shell_call_output item\'s output and an mcp_call item are scanned by default', function () {
    const x = run(L.responses([{ role: 'user', content: 'go' }, { type: 'shell_call_output', call_id: 's', output: M + ' stdout' }, { type: 'mcp_call', name: 'echo', output: M + ' mcp' }]));
    has(x.scanned, M + ' stdout'); has(x.scanned, M + ' mcp');
});
test('Responses: an input_file whose file_data is a text data URI is decoded', function () {
    has(scanned(L.responses([{ role: 'user', content: [{ type: 'input_file', filename: 'n.txt', file_data: 'data:text/plain;base64,' + L.b64(M + ' file text') }] }])), M + ' file text');
});

/* ---- Anthropic ------------------------------------------------------------------------------------------------------- */
test('a system block list is not scanned by default; with system, it is, first', function () {
    const r = L.anthropic([{ role: 'user', content: 'hi there' }], { system: [{ type: 'text', text: M + ' bot' }] });
    eq(scanned(r), 'hi there');
    eq(scanned(r, { scanMessageRoles: 'system' }), M + ' bot\nhi there');
});
test('an earlier tool_use\'s name and input are scanned with the assistant role', function () {
    eq(inOrder(scanned(L.anthropic([{ role: 'user', content: 'What is the weather in Paris?' }, { role: 'assistant', content: [{ type: 'text', text: 'Let me check.' }, { type: 'tool_use', id: 't1', name: 'get_weather', input: { city: M } }] },
                                    { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: 'Sunny' }] }]), { scanMessageRoles: 'assistant' }), ['Let me check.', 'get_weather', M]), null);
});
test('Anthropic: a tool_result whose content is an object is refused, not dropped', function () {
    refusedNoScan(L.anthropic([{ role: 'user', content: [{ type: 'tool_result', tool_use_id: 't', content: { text: M } }] }]));
});
test('a text document\'s title, context and data are scanned next to a text block', function () {
    eq(inOrder(scanned(L.anthropic([{ role: 'user', content: [{ type: 'document', source: { type: 'text', media_type: 'text/plain', data: M + ' doctext' }, title: M + ' title', context: M + ' ctx' }, { type: 'text', text: M + ' ask' }] }])),
               [M + ' title', M + ' ctx', M + ' doctext', M + ' ask']), null);
});
test('a content-source document and a search_result\'s source, title and text are scanned', function () {
    eq(inOrder(scanned(L.anthropic([{ role: 'user', content: [{ type: 'document', source: { type: 'content', content: [{ type: 'text', text: M + ' part1' }, { type: 'text', text: M + ' part2' }] } },
        { type: 'search_result', source: 'https://example.com/r', title: M + ' rt', content: [{ type: 'text', text: M + ' result' }] }, { type: 'text', text: M + ' ask' }] }])),
               [M + ' part1', M + ' part2', 'https://example.com/r', M + ' rt', M + ' result', M + ' ask']), null);
});

/* ---- Gemini ---------------------------------------------------------------------------------------------------------- */
test('systemInstruction, functionCall and functionResponse are read with the right roles', function () {
    eq(inOrder(scanned(L.gemini([{ role: 'user', parts: [{ text: 'What is the weather in Paris?' }] }, { role: 'model', parts: [{ functionCall: { name: 'get_weather', args: { city: 'Paris' } } }] },
                                 { role: 'user', parts: [{ functionResponse: { name: 'get_weather', response: { note: M + ' sunny' } } }] }], { systemInstruction: { parts: [{ text: 'You are a weather bot.' }] } }),
                       { scanMessageRoles: 'system,assistant' }), ['You are a weather bot.', 'What is the weather in Paris?', 'get_weather', M + ' sunny']), null);
});
test('snake_case system_instruction is read as well', function () {
    eq(scanned(L.req(L.P.gemini, { system_instruction: { parts: [{ text: M + ' terse' }] }, contents: [{ role: 'user', parts: [{ text: 'hi there' }] }] }), { scanMessageRoles: 'system' }), M + ' terse\nhi there');
});
test('a content with no role is read as a user turn', function () { eq(scanned(L.req(L.P.gemini, { contents: [{ parts: [{ text: M + ' no role' }] }] })), M + ' no role'); });
test('Gemini: a part that names one field twice (inlineData and inline_data) is refused', function () {
    refusedNoScan(L.gemini([{ role: 'user', parts: [{ inlineData: { mimeType: 'text/plain', data: L.b64('a') }, inline_data: { mime_type: 'text/plain', data: L.b64('b') } }] }]));
});
test('Gemini: a part member named constructor is scanned with the part', function () {
    has(scanned(L.gemini([{ role: 'user', parts: [{ text: 'hi', constructor: M + ' member' }] }])), M + ' member');
});
test('Gemini: a codeExecutionResult output and a fileData part\'s displayName are scanned (a file by URI is refused unless allowDocumentReferences)', function () {
    const r = L.gemini([{ role: 'user', parts: [{ text: 'run it' }] }, { role: 'model', parts: [{ codeExecutionResult: { outcome: 'OUTCOME_OK', output: M + ' result' } }] },
                        { role: 'user', parts: [{ fileData: { mimeType: 'application/pdf', fileUri: 'gs://b/f.pdf', displayName: M + ' report' } }] }]);
    L.refused(run(r), 'refused', true);
    const x = run(r, { allowDocumentReferences: 'true' });
    has(x.scanned, M + ' result'); has(x.scanned, M + ' report');
});
test('Gemini: a multimodal functionResponse\'s own text/plain inline part is decoded', function () {
    has(scanned(L.gemini([{ role: 'user', parts: [{ functionResponse: { name: 'f', response: { ok: true }, parts: [{ inlineData: { mimeType: 'text/plain', data: L.b64(M + ' inner') } }] } }] }])), M + ' inner');
});

/* ---- managed-gateway bodies ---------------------------------------------------------------------------------------------- */
[
    ['Chat', L.req(L.P.chat, { model: 'openai/gpt-6-luna', messages: [{ role: 'user', content: 'Reply with the single word: ready' }] })],
    ['Responses', L.req(L.P.responses, { model: 'openai/gpt-6-luna', input: 'Reply with the single word: ready' })],
    ['Anthropic', L.req(L.P.anthropic, { model: 'us.anthropic.claude-haiku-4-5', max_tokens: 30, messages: [{ role: 'user', content: 'Reply with the single word: ready' }] })],
    ['Gemini', L.req(L.P.gemini, { contents: [{ role: 'user', parts: [{ text: 'Reply with the single word: ready' }] }] })]
].forEach(function (t) {
    test('the ' + t[0] + ' body extracts exactly the prompt', function () { eq(scanned(t[1]), 'Reply with the single word: ready'); });
});

/* ---- size limits ------------------------------------------------------------------------------------------------------- */
test('with the defaults, a prompt of exactly 100,000 characters is scanned whole and passes', function () {
    const x = run(L.chat([{ role: 'user', content: L.filler(100000) }]));
    L.passed(x); eq(x.calls.length, 1); eq(x.scanned.length, 100000); eq(x.cfg.maxScanChars, 100000);
});
test('with the defaults, a prompt of 100,001 characters is refused without a scan, as too large', function () {
    const x = refusedNoScan(L.chat([{ role: 'user', content: L.filler(100001) }]));
    has(x.decision.message, 'larger than Prisma AIRS is set to inspect');
});
test('a prompt of 150,000 characters is refused without a scan', function () { refusedNoScan(L.gemini([L.user(L.filler(150000))])); });
test('truncationFailClosed=false: a 120,002-character conversation is scanned by its newest 100,000 characters, logged', function () {
    const OLD = 'OLDEST-TURN-MARKER. ', NEW = ' NEWEST-TURN-MARKER';
    const a = OLD + L.filler(40000 - OLD.length), b = L.filler(40000), c = L.filler(40000 - NEW.length) + NEW;
    const x = run(L.anthropic([{ role: 'user', content: a }, { role: 'assistant', content: 'Noted.' }, { role: 'user', content: b }, { role: 'assistant', content: 'Noted.' }, { role: 'user', content: c }]),
                  { truncationFailClosed: 'false' });
    L.passed(x); eq(x.scanned.length, 100000); has(x.scanned, 'NEWEST-TURN-MARKER'); hasNot(x.scanned, 'OLDEST-TURN-MARKER');
    eq(x.decision.note, 'scanned the newest 100000 characters');
});
test('the limit counts characters, not bytes, and a cut scan is never masked', function () {
    const x = run(L.chat([{ role: 'user', content: new Array(25001).join('é') }]), { maxScanChars: '20000', truncationFailClosed: 'false' });
    eq(x.calls.length, 1); eq(x.scanned.length, 20000); eq(L.seg(x.plan).cut, true);
});
test('a prompt of exactly maxScanChars is not cut', function () {
    const x = run(L.chat([{ role: 'user', content: L.filler(100) }]), { maxScanChars: '100' });
    L.passed(x); eq(x.scanned.length, 100); eq(L.seg(x.plan).cut, false);
});
test('over the limit, the newest text is kept (truncationFailClosed=false)', function () {
    eq(scanned(L.chat([{ role: 'user', content: L.filler(100) }, { role: 'assistant', content: 'ok' }, { role: 'user', content: M + ' here' }]),
               { maxScanChars: String((M + ' here').length), truncationFailClosed: 'false' }), M + ' here');
});
test('A tool result counts toward maxScanChars: a short user turn plus a long tool result is refused without a scan', function () {
    refusedNoScan(L.chat([{ role: 'user', content: 'hi' }, { role: 'assistant', content: null, tool_calls: [{ id: 'c', type: 'function', function: { name: 'f', arguments: '{}' } }] },
                          { role: 'tool', tool_call_id: 'c', content: L.filler(500) }]), { maxScanChars: '300' });
});
test('System text added by scanMessageRoles counts toward the limit; left out by default, it does not', function () {
    const r = L.chat([{ role: 'system', content: L.filler(400) }, { role: 'user', content: 'hi' }]);
    L.passed(run(r, { maxScanChars: '300' }));
    refusedNoScan(r, { maxScanChars: '300', scanMessageRoles: 'system' });
});

/* ---- nothing to read, or a shape the reader can't read ------------------------------------------------------------------ */
[
    ['no messages', L.req(L.P.chat, { model: 'm' })],
    ['empty contents', L.req(L.P.gemini, { contents: [] })],
    ['an empty user string', L.chat([{ role: 'user', content: '' }])],
    ['only a system message, under the default roles', L.chat([{ role: 'system', content: 'You are terse.' }])],
    ['only whitespace', L.chat([{ role: 'user', content: '   \n ' }])]
].forEach(function (t) {
    test('' + t[0] + ' is nothing to scan, so the request is refused (no scan)', function () {
        const x = refusedNoScan(t[1]);
        if (t[0] !== 'no messages') { has(x.decision.message, 'found nothing it could inspect'); }
    });
});
[
    ['messages as a string', L.req(L.P.chat, { messages: 'hi' })],
    ['a numeric content', L.req(L.P.anthropic, { model: 'm', max_tokens: 8, messages: [{ role: 'user', content: 5 }] })],
    ['contents as an object', L.req(L.P.gemini, { contents: { parts: [] } })],
    ['an array body', L.req(L.P.chat, [1, 2])],
    ['Responses input as a number', L.req(L.P.responses, { input: 7 })],
    ['Gemini parts as a string', L.req(L.P.gemini, { contents: [{ role: 'user', parts: 'hi' }] })]
].forEach(function (t) {
    test('' + t[0] + ' is unreadable, so the request is refused (no scan), the reason named', function () {
        const x = refusedNoScan(t[1]);
        ok(/^Prisma AIRS could not inspect this request \(.+\), so it was not forwarded\.$/.test(x.decision.message), x.decision.message);
    });
});
test('onScanError=allow: an unreadable shape passes unscanned, logged as an allowed gap', function () {
    const x = run(L.req(L.P.chat, { messages: 'hi' }), { onScanError: 'allow' });
    L.passed(x); eq(x.calls.length, 0); ok(/^gap allowed: /.test(x.decision.note), x.decision.note);
});

/* ---- bytes ---------------------------------------------------------------------------------------------------------------- */
const PNG = 'iVBORw0KGgoAAAANSUhEUgAA';
function latin1Csv(marker) { return Buffer.concat([Buffer.from('name,note\ncaf'), Buffer.from([0xe9]), Buffer.from(',' + marker + ' notes\n'), Buffer.from(new Array(41).join('row,pad\n'))]).toString('base64'); }
function pcm(samples) { const b = Buffer.alloc(samples * 2); for (let i = 0; i < samples; i++) { b.writeInt16LE(Math.round(Math.sin(i * 440 * 2 * Math.PI / 24000) * 8000), i * 2); } return b.toString('base64'); }
test('Gemini: text/plain inlineData is decoded and scanned', function () {
    has(scanned(L.gemini([{ role: 'user', parts: [{ inlineData: { mimeType: 'text/plain', data: L.b64(M + ' inline text') } }, { text: 'ask' }] }])), M + ' inline text');
});
test('Gemini: a Latin-1 CSV under a text MIME type is decoded', function () {
    has(scanned(L.gemini([{ role: 'user', parts: [{ inlineData: { mimeType: 'text/csv', data: latin1Csv(M) } }, { text: 'read this' }] }])), M + ' notes');
});
test('Anthropic: a Latin-1 base64 document under a text MIME type is decoded', function () {
    has(scanned(L.anthropic([{ role: 'user', content: [{ type: 'text', text: 'read this' }, { type: 'document', source: { type: 'base64', media_type: 'text/plain', data: latin1Csv(M) } }] }])), M + ' notes');
});
test('Chat: image URLs and unknown part fields are scanned; a PNG data URI is left out', function () {
    const x = run(L.chat([{ role: 'user', content: [{ type: 'text', text: M + ' ask' }, { type: 'image_url', image_url: { url: 'https://example.com/cat.png' } },
                                                   { type: 'image_url', image_url: { url: 'data:image/png;base64,' + new Array(21).join(PNG) } }, { type: 'future_part', note: M + ' future' }] }]));
    has(x.scanned, M + ' ask'); has(x.scanned, 'https://example.com/cat.png'); has(x.scanned, M + ' future'); hasNot(x.scanned, PNG + PNG);
});
test('Anthropic: an image\'s media type is scanned, its PNG base64 left out', function () {
    const x = run(L.anthropic([{ role: 'user', content: [{ type: 'text', text: M + ' ask' }, { type: 'image', source: { type: 'base64', media_type: 'image/png', data: new Array(21).join(PNG) } }] }]));
    has(x.scanned, M + ' ask'); has(x.scanned, 'image/png'); hasNot(x.scanned, PNG + PNG);
});
test('Chat: the text behind data:text/plain (base64 and plain) in file and image parts is scanned', function () {
    const x = run(L.chat([{ role: 'user', content: [{ type: 'text', text: 'ask' }, { type: 'file', file: { filename: 'notes.txt', file_data: 'data:text/plain;base64,' + L.b64(M + ' notes') } },
                                                   { type: 'image_url', image_url: { url: 'data:text/plain,' + M + ' cleartext' } }] }]));
    has(x.scanned, M + ' notes'); has(x.scanned, M + ' cleartext');
});
test('headerless PCM in inlineData is left out and does not count toward the limit', function () {
    const data = pcm(48000);
    const x = run(L.gemini([{ role: 'user', parts: [{ text: 'transcribe this' }, { inlineData: { mimeType: 'audio/L16;codec=pcm;rate=24000', data: data } }] }]));
    L.passed(x); eq(x.calls.length, 1); has(x.scanned, 'transcribe this'); has(x.scanned, 'audio/L16'); hasNot(x.scanned, data.slice(0, 48));
});
test('inline code files declared application/x-javascript and application/x-sh are scanned as text', function () {
    has(scanned(L.gemini([{ role: 'user', parts: [{ inlineData: { mimeType: 'application/x-javascript', data: L.b64('// ' + M + ' review\n' + new Array(21).join("log('pad');\n")) } }, { text: 'review this file' }] }])), M + ' review');
    has(scanned(L.gemini([{ role: 'user', parts: [{ inlineData: { mimeType: 'application/x-sh', data: L.b64('# ' + M + ' review\n' + new Array(21).join('echo pad\n')) } }, { text: 'review this file' }] }])), M + ' review');
});
test('data URI boundaries in a scanned JSON field: mixed case decodes, an empty media type decodes, a quoted parameter stays as written', function () {
    const x = run(L.gemini([{ role: 'user', parts: [{ kind: 'a', note: 'DATA:TEXT/PLAIN;BASE64,' + L.b64(M + '_mixedcase') }, { kind: 'b', note: 'data:,' + M + '_empty' },
                                                   { kind: 'c', note: 'data:text/plain;charset="utf-8",' + M + '_quoted' }] }]));
    L.passed(x); has(x.scanned, M + '_mixedcase'); has(x.scanned, M + '_empty'); has(x.scanned, M + '_quoted');
});
test('a data URI with an invalid percent escape is kept as written; a valid escape decodes', function () {
    const x = run(L.gemini([{ role: 'user', parts: [{ kind: 'a', note: 'data:,' + M + '-bad%zz' }, { kind: 'b', note: 'data:,' + M + '-good%41' }] }]));
    has(x.scanned, M + '-bad%zz'); has(x.scanned, M + '-goodA');
});
test('Chat input_audio bytes (a WAV header, not UTF-8) are left out; the part\'s format is still scanned', function () {
    const wav = Buffer.concat([Buffer.from('RIFF'), Buffer.from([0x24, 0x08, 0, 0]), Buffer.from('WAVEfmt '), Buffer.alloc(400, 0x80)]).toString('base64');
    const x = run(L.chat([{ role: 'user', content: [{ type: 'text', text: 'listen' }, { type: 'input_audio', input_audio: { data: wav, format: 'wav' } }] }]));
    hasNot(x.scanned, wav.slice(0, 40)); has(x.scanned, '"format":"wav"');
});

/* ---- the scan request -------------------------------------------------------------------------------------------------- */
test('the prompt scan: one entry, the profile name, metadata, transaction_id and session_id; never tr_id', function () {
    const x = run(L.req(L.P.chat, { model: 'gpt-test', messages: [{ role: 'user', content: 'What is the capital of France?' }] },
                        { 'x-correlation-id': '5b1e8f3a-2c4d-4e6f-8a9b-0c1d2e3f4a5b', 'x-session-id': 'conv-42', 'x-user-id': 'hr-bot' }),
                  { currentProfile: 'my-security-profile', appName: 'hr-portal' });
    const b = x.scans[0];
    eq(Object.keys(b).sort(), ['ai_profile', 'contents', 'metadata', 'session_id', 'transaction_id']);
    eq(b.contents, [{ prompt: 'What is the capital of France?' }]);
    eq(b.ai_profile, { profile_name: 'my-security-profile' });
    eq(b.metadata, { app_name: 'DataPower-hr-portal', app_user: 'hr-bot', ai_model: 'gpt-test' });
    eq([b.transaction_id, b.session_id], ['5b1e8f3a-2c4d-4e6f-8a9b-0c1d2e3f4a5b', 'conv-42']);
    eq(x.calls[0].url, 'https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request');
    eq(x.calls[0].timeout, 5); eq(x.calls[0].method, 'post'); eq(x.calls[0].headers, { 'Content-Type': 'application/json' });
});
test('with no id headers and no model nothing goes blank: DataPower\'s transaction id, no session_id', function () {
    const b = run(L.req(L.P.chat, { messages: [{ role: 'user', content: 'hi' }] })).scans[0];
    ok(!('session_id' in b) && !('tr_id' in b), JSON.stringify(b));
    eq(b.transaction_id, '700001');
    ok(Object.keys(b.metadata).every(function (k) { return typeof b.metadata[k] === 'string' && b.metadata[k].trim() !== ''; }), JSON.stringify(b.metadata));
    eq(b.metadata.app_user, 'datapower');
});
function ids(headers, onMcp) {
    const r = onMcp ? L.mcpReq(L.call(1, 'hello'), headers) : L.chat([{ role: 'user', content: 'hello' }], {}, headers);
    return L.exchange({ req: r, airs: [onMcp ? 'allow-tool' : 'allow-prompt'] }).request.scans[0];
}
[
    ['ids are trimmed, and 100 characters are kept whole', { 'x-correlation-id': '  ' + 't'.repeat(100) + ' ', 'x-session-id': ' ' + 's'.repeat(100) + '  ' }, 't'.repeat(100), 's'.repeat(100)],
    ['an id of 101 characters is skipped for the next source, never cut', { 'x-correlation-id': 't'.repeat(101), 'x-request-id': 'req-2', 'x-session-id': 's'.repeat(101), 'x-claude-code-session-id': 'cc-2' }, 'req-2', 'cc-2'],
    ['with no other source, a 101-character id gives way to DataPower\'s transaction id and no session_id', { 'x-correlation-id': 't'.repeat(101), 'x-session-id': 's'.repeat(101) }, '700001', null],
    ['a non-ASCII id is skipped', { 'x-correlation-id': 'sesión', 'x-request-id': 'req-3', 'x-session-id': 'sesión' }, 'req-3', null],
    ['an id holding a tab is skipped', { 'x-correlation-id': 'a\tb', 'x-request-id': 'req-3', 'x-session-id': 'a\tb' }, 'req-3', null],
    ['an id holding a space is skipped', { 'x-correlation-id': 'a b', 'x-request-id': 'req-3', 'x-session-id': 'a b' }, 'req-3', null],
    ['empty and blank ids count as absent', { 'x-correlation-id': '', 'x-request-id': '   ', 'x-session-id': '   ', 'x-claude-code-session-id': 'cc-4' }, '700001', 'cc-4'],
    ['x-correlation-id comes before x-request-id; x-session-id before x-claude-code-session-id', { 'x-correlation-id': 'c-1', 'x-request-id': 'r-1', 'x-session-id': 'conv-1', 'x-claude-code-session-id': 'cc-1' }, 'c-1', 'conv-1']
].forEach(function (t) {
    test('' + t[0], function () {
        const b = ids(t[1]);
        ok(!('tr_id' in b), 'tr_id sent');
        eq(b.transaction_id, t[2], 'transaction_id');
        if (t[3] === null) { ok(!('session_id' in b), 'session_id sent: ' + b.session_id); } else { eq(b.session_id, t[3], 'session_id'); }
    });
});
test('with no usable source at all (DataPower\'s own id over 100 characters, or not printable ASCII) there is no transaction_id, never a cut one', function () {
    [['t'.repeat(101)], ['txé'], ['a b']].forEach(function (t) {
        const r = L.chat([{ role: 'user', content: 'hello' }], {}, { 'x-correlation-id': 'x'.repeat(101) });
        r.transactionId = t[0];
        const x = L.exchange({ req: r, airs: ['allow-prompt'] }).request;
        ok(!('transaction_id' in x.scans[0]), 'transaction_id sent: ' + x.scans[0].transaction_id); ok(!('tr_id' in x.scans[0]));
        eq(x.log.transaction_id, '');
    });
});
test('every format\'s scans carry the same ids: transaction_id and session_id, never tr_id, on both legs (Bedrock included)', function () {
    const H = { 'x-request-id': 'req-77', 'x-claude-code-session-id': 'cc-77' };
    [L.chat([{ role: 'user', content: 'hi' }], {}, H), L.converse([L.cuser('hi')], {}, H), L.invoke([{ role: 'user', content: 'hi' }], {}, H),
     L.req('/anthropic/v1/messages', { model: 'm', max_tokens: 5, messages: [{ role: 'user', content: 'hi' }] }, H)].forEach(function (r) {
        const x = L.exchange({ req: r, airs: ['allow-prompt', 'allow-prompt-response'], reply: /converse/.test(r.uri) ? L.reply({ output: { message: { role: 'assistant', content: [{ text: 'ok' }] } } })
            : (/invoke|anthropic/.test(r.uri) ? L.reply({ type: 'message', role: 'assistant', content: [{ type: 'text', text: 'ok' }] }) : L.chatReply('ok')) });
        [x.request.scans[0], x.response.scans[0]].forEach(function (b) { eq([b.transaction_id, b.session_id, 'tr_id' in b], ['req-77', 'cc-77', false], r.uri); });
    });
});
test('app_user is x-user-id when usable, else datapower; a 101-character one is skipped', function () {
    eq(ids({ 'x-user-id': 'alice' }).metadata.app_user, 'alice');
    eq(ids({}).metadata.app_user, 'datapower');
    eq(ids({ 'x-user-id': 'b'.repeat(101) }).metadata.app_user, 'datapower');
});
test('on MCP, Mcp-Session-Id comes first, then x-session-id, then x-claude-code-session-id', function () {
    eq(ids({ 'Mcp-Session-Id': 'mcp-1', 'x-session-id': 'hdr-1', 'x-claude-code-session-id': 'cc-1' }, true).session_id, 'mcp-1');
    eq(ids({ 'x-session-id': 'hdr-1', 'x-claude-code-session-id': 'cc-1' }, true).session_id, 'hdr-1');
    eq(ids({ 'x-claude-code-session-id': 'cc-1' }, true).session_id, 'cc-1');
    ok(!('session_id' in ids({}, true)), 'session_id sent');
    eq(ids({ 'Mcp-Session-Id': 's'.repeat(101), 'x-session-id': 'hdr-1' }, true).session_id, 'hdr-1');
    ok(!('session_id' in ids({ 'Mcp-Session-Id': 'café' }, true)), 'a non-ASCII Mcp-Session-Id was sent');
});
test('On a request that is not MCP, Mcp-Session-Id is no session source', function () {
    ok(!('session_id' in ids({ 'Mcp-Session-Id': 'mcp-1' })), 'Mcp-Session-Id used');
    eq(ids({ 'Mcp-Session-Id': 'mcp-1', 'x-session-id': 'hdr-1' }).session_id, 'hdr-1');
});
test('agentId: the setting, else X-Agent-ID, else x-claude-code-agent-id; agent_meta carries agentVersion; over 100 characters is left out', function () {
    function meta(vars, headers) { return L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }], {}, headers), vars: vars, airs: ['allow-prompt'] }).request.scans[0].metadata; }
    eq(meta({ agentId: 'bot-1', agentVersion: '2.0' }, { 'X-Agent-ID': 'hdr' }).agent_meta, { agent_id: 'bot-1', agent_version: '2.0' });
    eq(meta({}, { 'X-Agent-ID': 'hdr-agent' }).agent_meta, { agent_id: 'hdr-agent' });
    eq(meta({}, { 'x-claude-code-agent-id': 'cc-agent' }).agent_meta, { agent_id: 'cc-agent' });
    ok(meta({ agentId: 'a'.repeat(101) }).agent_meta === undefined, 'a long agentId was sent');
    ok(meta({}).agent_meta === undefined, 'agent_meta without an agent');
    eq(meta({ agentId: 'bot-1', agentVersion: 'v'.repeat(150) }).agent_meta.agent_version.length, 100);
});
test('The profile: a UUID (any case, padded) is sent lowercased as profile_id; tool events use toolProfile', function () {
    const UUID = '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d';
    eq(run(L.chat([{ role: 'user', content: 'hi' }]), { currentProfile: '  ' + UUID.toUpperCase() + '  ' }).scans[0].ai_profile, { profile_id: UUID });
    const t = L.exchange({ req: L.mcp('tools/call', { name: 'opening_hours', arguments: { shop: 'bakery' } }, 5), vars: { toolProfile: '1A2b3C4d-5E6f-4A7b-8C9d-0E1f2A3b4C5d' }, airs: ['allow-tool'] }).request;
    ok(t.scans[0].contents[0].tool_event, 'not a tool event'); eq(t.scans[0].ai_profile, { profile_id: UUID });
});
[
    ['a digit short', '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5'], ['a digit long', '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d6'], ['a letter that is not hex', '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5g'],
    ['no hyphens', '1a2b3c4d5e6f4a7b8c9d0e1f2a3b4c5d'], ['a misplaced hyphen', '1a2b3c4d5-e6f-4a7b-8c9d-0e1f2a3b4c5d'], ['braces around it', '{1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d}']
].forEach(function (n) {
    test('a near-UUID (' + n[0] + ') is a profile name, sent as written', function () { eq(run(L.chat([{ role: 'user', content: 'hi' }]), { currentProfile: n[1] }).scans[0].ai_profile, { profile_name: n[1] }); });
});
