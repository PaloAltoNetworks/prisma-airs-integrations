'use strict';
/*
 * A member the readers read, present only in another letter case. Go's encoding/json (Ollama, LocalAI, most Go gateways)
 * and ASP.NET's case-insensitive binding read {"role":"user","Content":"..."} as content, so a body whose field the
 * readers look up is absent while a member of the same object folds to it can't be inspected: refused before any scan,
 * in every format, on both legs and in streams. The fold is the duplicate-key rule's: ASCII letters to lower case, U+017F
 * to s, U+212A to k, U+0130 and U+0131 to i. Objects whose member names are the caller's own (tool and response schemas,
 * tool arguments and results, metadata, additionalModelRequestFields, prompt variable names) are never looked into by
 * name, so their names stay free.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, CARD: C, MARK: M } = L;
const core = L.core;

const B = M + ' card ' + C;                                    // the text a case-insensitive backend would read
function reqMsg(name) { return 'Prisma AIRS could not inspect this request (a member name differs only in letter case: ' + name + '), so it was not forwarded.'; }
function replyMsg(name) { return 'Prisma AIRS could not inspect this response (a member name differs only in letter case: ' + name + '), so it was withheld.'; }
function run(r, vars) { return L.exchange({ req: r, vars: vars, airs: ['allow-prompt'] }).request; }
function refusedAs(uri, body, name, vars) {
    const x = run(L.req(uri, body), vars);
    L.refused(x, 'refused', true);
    eq(x.decision.message, reqMsg(name), uri + ' ' + body.slice(0, 120));
    eq(x.forwarded, null, 'forwarded');
    return x;
}
function replyRefusedAs(r, reply, name, airs) {
    const x = L.exchange({ req: r, airs: airs || ['allow-prompt', 'allow-prompt-response'], reply: reply }).response;
    L.refused(x, 'refused', true);
    eq(x.decision.message, replyMsg(name), JSON.stringify(reply.json || reply.body).slice(0, 120));
    return x;
}

/* ---- the bypass itself: before, each of these reached the model with the marker never scanned --------------------------------- */
test('LC the lone Content beside other text (the bypass): refused before any scan, never forwarded, in every LLM format', function () {
    refusedAs(L.P.chat, '{"model":"m","messages":[{"role":"user","content":"hello"},{"role":"user","Content":"' + B + '"}]}', 'Content');
    refusedAs(L.P.responses, '{"model":"m","input":[{"role":"user","content":"hello"},{"role":"user","Content":"' + B + '"}]}', 'Content');
    refusedAs(L.P.anthropic, '{"model":"m","max_tokens":5,"messages":[{"role":"user","content":[{"type":"text","text":"hello"},{"type":"text","Text":"' + B + '"}]}]}', 'Text');
    refusedAs(L.P.gemini, '{"contents":[{"role":"user","parts":[{"text":"hello"}]},{"role":"user","Parts":[{"text":"' + B + '"}]}]}', 'Parts');
    refusedAs(L.P.converse, '{"messages":[{"role":"user","content":[{"text":"hello"},{"toolResult":{"toolUseId":"t","Content":[{"text":"' + B + '"}]}}]}]}', 'Content');
    refusedAs(L.P.invoke, '{"anthropic_version":"bedrock-2023-05-31","max_tokens":5,"messages":[{"role":"user","content":[{"type":"text","text":"hello"},{"type":"tool_result","tool_use_id":"t","Content":"' + B + '"}]}]}', 'Content');
});

/* ---- every reader: each place a reader looks a member up by name --------------------------------------------------------------- */
test('LC OpenAI Chat Completions: messages, role, name, content, a part\'s type and text, tool calls, model and stream', function () {
    const msg = function (m) { return '{"model":"m","messages":[{"role":"user","content":"hello"},' + m + ']}'; };
    refusedAs(L.P.chat, '{"model":"m","Messages":[{"role":"user","content":"' + B + '"}]}', 'Messages');
    refusedAs(L.P.chat, '{"model":"m","me\u017F\u017Fages":[{"role":"user","content":"' + B + '"}]}', 'me\\u017f\\u017fages');
    refusedAs(L.P.chat, msg('{"Role":"user","content":"' + B + '"}'), 'Role');
    refusedAs(L.P.chat, msg('{"role":"user","NAME":"' + B + '","content":"x"}'), 'NAME');
    refusedAs(L.P.chat, msg('{"role":"user","content":[{"type":"text","Text":"' + B + '"}]}'), 'Text');
    refusedAs(L.P.chat, msg('{"role":"user","content":[{"TYPE":"text","text":"' + B + '"}]}'), 'TYPE');
    refusedAs(L.P.chat, msg('{"role":"user","content":[{"type":"refusal","Refusal":"' + B + '"}]}'), 'Refusal');
    refusedAs(L.P.chat, msg('{"role":"assistant","Tool_calls":[{"type":"function","function":{"name":"f","arguments":"' + B + '"}}]}'), 'Tool_calls', { scanMessageRoles: 'assistant' });
    refusedAs(L.P.chat, msg('{"role":"assistant","tool_calls":[{"type":"function","Function":{"name":"f","arguments":"x"}}]}'), 'Function');
    refusedAs(L.P.chat, msg('{"role":"assistant","tool_calls":[{"type":"function","function":{"name":"f","Arguments":"x"}}]}'), 'Arguments');
    refusedAs(L.P.chat, msg('{"role":"assistant","function_call":{"Name":"f","arguments":"x"}}'), 'Name');
    refusedAs(L.P.chat, '{"Model":"m","messages":[{"role":"user","content":"' + B + '"}]}', 'Model');
    refusedAs(L.P.chat, '{"model":"m","Stream":true,"messages":[{"role":"user","content":"' + B + '"}]}', 'Stream');
});
test('LC OpenAI Responses: input, instructions, an item\'s type, role, content and output, a part\'s text, prompt variables', function () {
    refusedAs(L.P.responses, '{"model":"m","Input":"' + B + '"}', 'Input');
    refusedAs(L.P.responses, '{"model":"m","Instructions":"' + B + '","input":"hi"}', 'Instructions');
    refusedAs(L.P.responses, '{"model":"m","input":[{"Type":"function_call_output","call_id":"c","output":"' + B + '"}]}', 'Type');
    refusedAs(L.P.responses, '{"model":"m","input":[{"type":"function_call_output","call_id":"c","Output":"' + B + '"}]}', 'Output');
    refusedAs(L.P.responses, '{"model":"m","input":[{"type":"message","role":"user","content":[{"type":"input_text","Text":"' + B + '"}]}]}', 'Text');
    refusedAs(L.P.responses, '{"model":"m","input":[{"type":"message","ROLE":"user","content":"' + B + '"}]}', 'ROLE');
    refusedAs(L.P.responses, '{"model":"m","input":"hi","prompt":{"id":"p","Variables":{"x":"' + B + '"}}}', 'Variables');
    refusedAs(L.P.responses, '{"model":"m","input":[{"type":"function_call","call_id":"c","name":"f","Arguments":"' + B + '"}]}', 'Arguments');
});
test('LC Anthropic Messages: system, messages, content, a block\'s type, text and source, tool results, thinking (Kelvin sign)', function () {
    const user = function (blocks) { return '{"model":"m","max_tokens":5,"messages":[{"role":"user","content":' + blocks + '}]}'; };
    refusedAs(L.P.anthropic, '{"model":"m","max_tokens":5,"System":"' + B + '","messages":[{"role":"user","content":"hi"}]}', 'System');
    refusedAs(L.P.anthropic, '{"model":"m","max_tokens":5,"messages":[{"role":"user","content":"hi"},{"role":"user","Content":"' + B + '"}]}', 'Content');
    refusedAs(L.P.anthropic, user('[{"Type":"text","text":"' + B + '"}]'), 'Type');
    refusedAs(L.P.anthropic, user('[{"type":"tool_result","tool_use_id":"t","Content":[{"type":"text","text":"' + B + '"}]}]'), 'Content');
    refusedAs(L.P.anthropic, user('[{"type":"document","Source":{"type":"text","media_type":"text/plain","data":"' + B + '"}}]'), 'Source');
    refusedAs(L.P.anthropic, user('[{"type":"document","source":{"type":"base64","media_type":"text/plain","Data":"' + L.b64(B) + '"}}]'), 'Data');
    refusedAs(L.P.anthropic, user('[{"type":"image","source":{"type":"base64","media_type":"image/png","DATA":"' + L.b64(B) + '"}}]'), 'DATA');
    refusedAs(L.P.anthropic, '{"model":"m","max_tokens":5,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"thinking","thin\u212Aing":"' + B + '","signature":"s"}]}]}', 'thin\\u212aing');
    refusedAs(L.P.anthropic, user('[{"type":"web_fetch_tool_result","tool_use_id":"t","content":{"type":"web_fetch_result","url":"u","content":{"type":"document","source":{"type":"base64","media_type":"text/plain","Data":"' + L.b64(B) + '"}}}}]'), 'Data');
});
test('LC Gemini: contents, systemInstruction, role, parts, a part\'s text, function call and response, inline data', function () {
    const part = function (p) { return '{"contents":[{"role":"user","parts":[{"text":"hi"},' + p + ']}]}'; };
    refusedAs(L.P.gemini, '{"Contents":[{"role":"user","parts":[{"text":"' + B + '"}]}]}', 'Contents');
    refusedAs(L.P.gemini, '{"SystemInstruction":{"parts":[{"text":"' + B + '"}]},"contents":[{"role":"user","parts":[{"text":"hi"}]}]}', 'SystemInstruction');
    refusedAs(L.P.gemini, '{"contents":[{"Role":"user","parts":[{"text":"' + B + '"}]}]}', 'Role');
    refusedAs(L.P.gemini, part('{"Text":"' + B + '"}'), 'Text');
    refusedAs(L.P.gemini, part('{"FunctionResponse":{"name":"f","response":{"x":"' + B + '"}}}'), 'FunctionResponse');
    refusedAs(L.P.gemini, part('{"functionResponse":{"name":"f","Response":{"x":"' + B + '"}}}'), 'Response');
    refusedAs(L.P.gemini, part('{"functionCall":{"Name":"f","args":{"x":"' + B + '"}}}'), 'Name');
    refusedAs(L.P.gemini, part('{"inlineData":{"mimeType":"text/plain","Data":"' + L.b64(B) + '"}}'), 'Data');
    refusedAs(L.P.gemini, part('{"inline_data":{"mime_type":"text/plain","DATA":"' + L.b64(B) + '"}}'), 'DATA');
});
test('LC Bedrock Converse: system, messages, content, a block\'s members, tool results, documents, guard content, prompt variables', function () {
    const block = function (b) { return '{"messages":[{"role":"user","content":[{"text":"hi"},' + b + ']}]}'; };
    refusedAs(L.P.converse, '{"System":[{"text":"' + B + '"}],"messages":[{"role":"user","content":[{"text":"hi"}]}]}', 'System');
    refusedAs(L.P.converse, '{"messages":[{"role":"user","content":[{"text":"hi"}]},{"role":"user","Content":[{"text":"' + B + '"}]}]}', 'Content');
    refusedAs(L.P.converse, '{"messages":[{"role":"user","content":[{"text":"hi"}]},{"Role":"user","content":[{"text":"' + B + '"}]}]}', 'Role');
    refusedAs(L.P.converse, block('{"Text":"' + B + '"}'), 'Text');
    refusedAs(L.P.converse, block('{"toolResult":{"toolUseId":"t","content":[{"TEXT":"' + B + '"}]}}'), 'TEXT');
    refusedAs(L.P.converse, block('{"document":{"format":"txt","name":"n","Source":{"text":"' + B + '"}}}'), 'Source');
    refusedAs(L.P.converse, block('{"document":{"format":"txt","name":"n","source":{"Bytes":"' + L.b64(B) + '"}}}'), 'Bytes');
    refusedAs(L.P.converse, block('{"guardContent":{"text":{"Text":"' + B + '"}}}'), 'Text');
    refusedAs(L.P.converse, block('{"image":{"format":"png","source":{"BYTES":"' + L.b64(B) + '"}}}'), 'BYTES');
    refusedAs(L.P.converse, '{"PromptVariables":{"x":{"text":"' + B + '"}},"messages":[{"role":"user","content":[{"text":"hi"}]}]}', 'PromptVariables');
    refusedAs(L.P.converse, '{"promptVariables":{"x":{"Text":"' + B + '"}},"messages":[{"role":"user","content":[{"text":"hi"}]}]}', 'Text');
    refusedAs(L.P.converse, '{"AdditionalModelRequestFields":{"x":"' + B + '"},"messages":[{"role":"user","content":[{"text":"hi"}]}]}', 'AdditionalModelRequestFields');
});
test('LC Bedrock InvokeModel: anthropic_version and model, and the Anthropic body inside', function () {
    refusedAs(L.P.invoke, '{"Anthropic_version":"bedrock-2023-05-31","max_tokens":5,"messages":[{"role":"user","content":"' + B + '"}]}', 'Anthropic_version');
    refusedAs(L.P.invoke, '{"anthropic_version":"bedrock-2023-05-31","Model":"m","max_tokens":5,"messages":[{"role":"user","content":"' + B + '"}]}', 'Model');
    refusedAs(L.P.invoke, '{"anthropic_version":"bedrock-2023-05-31","max_tokens":5,"messages":[{"role":"user","content":"hi"},{"role":"user","CONTENT":"' + B + '"}]}', 'CONTENT');
});
test('LC MCP: the envelope (jsonrpc, id, method, params) and a tool call\'s name and arguments, on the MCP gateway', function () {
    const mcp = function (body) { return refusedAs(L.P.mcp, body, arguments[1], { apiFormat: 'mcp' }); };
    mcp('{"jsonrpc":"2.0","id":1,"Method":"tools/call","params":{"name":"echo","arguments":{"text":"' + B + '"}}}', 'Method');
    mcp('{"jsonrpc":"2.0","id":1,"method":"tools/call","Params":{"name":"echo","arguments":{"text":"' + B + '"}}}', 'Params');
    mcp('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","Arguments":{"text":"' + B + '"}}}', 'Arguments');
    mcp('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"NAME":"echo","arguments":{"text":"' + B + '"}}}', 'NAME');
    mcp('{"jsonrpc":"2.0","ID":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"' + B + '"}}}', 'ID');
    mcp('{"JSONRPC":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"' + B + '"}}}', 'JSONRPC');
    mcp('{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"u","_META":{"progressToken":1}}}', '_META');
    // a JSON-RPC refusal, -32001, with the id as sent
    const x = run(L.req(L.P.mcp, '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","Arguments":{"text":"' + B + '"}}}'), { apiFormat: 'mcp' });
    L.rpcRefused(x, -32001, 4);
});

/* ---- the reply leg ---------------------------------------------------------------------------------------------------------------- */
test('LC replies: a lone case variant where the reply readers look is withheld, in every format (before: the marker passed unscanned)', function () {
    replyRefusedAs(L.chat([{ role: 'user', content: 'hi' }]), L.reply('{"choices":[{"index":0,"message":{"role":"assistant","Content":"' + B + '"}}]}'), 'Content');
    replyRefusedAs(L.chat([{ role: 'user', content: 'hi' }]), L.reply('{"choices":[{"index":0,"Message":{"role":"assistant","content":"' + B + '"}}]}'), 'Message');
    replyRefusedAs(L.chat([{ role: 'user', content: 'hi' }]), L.reply('{"Choices":[{"index":0,"message":{"role":"assistant","content":"' + B + '"}}]}'), 'Choices');
    replyRefusedAs(L.chat([{ role: 'user', content: 'hi' }]), L.reply('{"choices":[{"index":0,"message":{"role":"assistant","content":"x"},"Logprobs":{"content":[{"token":"x"}]}}]}'), 'Logprobs');
    replyRefusedAs(L.chat([{ role: 'user', content: 'hi' }]), L.reply('{"choices":[{"index":0,"message":{"role":"assistant","content":"x","Tool_calls":[{"type":"function","function":{"name":"f","arguments":"' + B + '"}}]}}]}'), 'Tool_calls');
    replyRefusedAs(L.responses('hi'), L.reply('{"object":"response","output":[{"type":"message","role":"assistant","Content":[{"type":"output_text","text":"' + B + '"}]}]}'), 'Content');
    replyRefusedAs(L.responses('hi'), L.reply('{"object":"response","Output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"' + B + '"}]}]}'), 'Output');
    replyRefusedAs(L.anthropic([{ role: 'user', content: 'hi' }]), L.reply('{"type":"message","role":"assistant","content":[{"type":"text","text":"x"},{"type":"text","Text":"' + B + '"}]}'), 'Text');
    replyRefusedAs(L.gemini([L.user('hi')]), L.reply('{"candidates":[{"index":0,"Content":{"role":"model","parts":[{"text":"' + B + '"}]}}]}'), 'Content');
    replyRefusedAs(L.converse([L.cuser('hi')]), L.reply('{"output":{"Message":{"role":"assistant","content":[{"text":"' + B + '"}]}},"stopReason":"end_turn"}'), 'Message');
    replyRefusedAs(L.mcpReq(L.call(1, 'hi')), L.reply('{"jsonrpc":"2.0","id":1,"result":{"Content":[{"type":"text","text":"' + B + '"}]}}'), 'Content', ['allow-tool']);
    replyRefusedAs(L.mcpReq(L.call(1, 'hi')), L.reply('{"jsonrpc":"2.0","id":1,"Result":{"content":[{"type":"text","text":"' + B + '"}]}}'), 'Result', ['allow-tool']);
});
test('LC a chat reply holding only Content is withheld, never passed on as "an empty reply"', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), airs: ['allow-prompt', 'allow-prompt-response'],
                           reply: L.reply('{"choices":[{"index":0,"message":{"role":"assistant","Content":"' + B + '"}}]}') }).response;
    ok(x.refused, 'the reply went on'); hasNot(String(x.client), M);
});
test('LC streams: a reply assembled from a stream (or JSON the glue parsed) whose object holds two names that fold the same is withheld', function () {
    // the chat assembler's message holds content (from its template or an earlier event) and a later event's Content
    const chat = { id: 'c', object: 'chat.completion', model: 'm', choices: [{ index: 0, message: { role: 'assistant', content: 'hello', refusal: null, Content: B }, finish_reason: 'stop' }] };
    replyRefusedAs(L.chat([{ role: 'user', content: 'hi' }], { stream: true }), L.streamed(chat), 'Content');
    const conv = { output: { message: { role: 'assistant', content: [{ text: 'hello' }] } }, stopReason: 'end_turn', Output: { message: { role: 'assistant', content: [{ text: B }] } } };
    replyRefusedAs(L.converse([L.cuser('hi')], {}, {}, L.P.converseStream), L.streamed(conv, 'eventstream'), 'Output');
    // the lone variant in an assembled reply is read as in a JSON reply
    replyRefusedAs(L.chat([{ role: 'user', content: 'hi' }], { stream: true }),
                   L.streamed({ id: 'c', object: 'chat.completion', choices: [{ index: 0, Message: { role: 'assistant', content: B } }] }), 'Message');
    // JSON the glue parsed already, with no raw text: the same rule
    const parsed = { status: 200, headers: { 'Content-Type': 'application/json' }, body: '', json: JSON.parse('{"choices":[{"index":0,"message":{"role":"assistant","content":"x","CONTENT":"' + B + '"}}]}') };
    replyRefusedAs(L.chat([{ role: 'user', content: 'hi' }]), parsed, 'CONTENT');
});
test('LC type=both: the request judged on the reply leg is read by the same rule', function () {
    const cfg = L.settingsOf({ type: 'both' }, 'response');
    const carry = { v: 1, format: 'mcp', stream: 'none', mcpPath: true, mcpMethod: 'tools/call', mcpId: '1', path: '/mcp', model: '', reqEmpty: false,
                    reqBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","Arguments":{"text":"' + B + '"}}}' };
    const d = core.decide(core.responseLeg(L.answer(1, { content: [{ type: 'text', text: 'ok' }] }), carry, cfg), [], cfg);
    eq([d.action, d.kind], ['refuse', 'refused']);
    has(d.message, 'a member name differs only in letter case: Arguments');
});

/* ---- what stays free: member names the caller chooses ---------------------------------------------------------------------------------- */
test('LC guard: case variants inside schemas, tool arguments and results, metadata and prompt variable names pass, and the text is scanned', function () {
    const SCHEMA = { type: 'object', properties: { Name: { type: 'string' }, Type: { type: 'string' }, Content: { type: 'string' }, Text: { type: 'string' } } };
    const rows = [
        L.chat([{ role: 'user', content: 'hello ' + M }, { role: 'assistant', content: null, tool_calls: [{ id: 'c', type: 'function', function: { name: 'f', arguments: '{"Content":"x","Text":"y"}' } }] },
                { role: 'tool', tool_call_id: 'c', content: '{"Content":"tool says hi"}' }],
               { tools: [{ type: 'function', function: { name: 'f', description: 'd', parameters: SCHEMA } }],
                 response_format: { type: 'json_schema', json_schema: { name: 's', schema: SCHEMA } }, metadata: { Model: 'x', Content: 'y', Role: 'z' } }),
        L.responses([{ role: 'user', content: 'hello ' + M }, { type: 'function_call', call_id: 'c', name: 'f', arguments: '{"Text":"x"}' }],
                    { prompt: { id: 'p', variables: { Text: 'a', Content: 'b' } }, tools: [{ type: 'function', name: 'f', parameters: SCHEMA }],
                      text: { format: { type: 'json_schema', name: 's', schema: SCHEMA } }, metadata: { Input: 'x' } }),
        L.anthropic([{ role: 'user', content: 'hello ' + M }, { role: 'assistant', content: [{ type: 'tool_use', id: 't', name: 'f', input: { Text: 'x', Content: 'y', Type: 'z' } }] },
                     { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't', content: 'done' }] }],
                    { tools: [{ name: 'f', description: 'd', input_schema: SCHEMA }], metadata: { user_id: 'u' } }),
        L.gemini([{ role: 'user', parts: [{ text: 'hello ' + M }] }, { role: 'model', parts: [{ functionCall: { name: 'f', args: { Text: 'x', Parts: 1 } } }] },
                  { role: 'user', parts: [{ functionResponse: { name: 'f', response: { Content: 'y', Parts: [1], Text: 'z' } } }] }],
                 { tools: [{ functionDeclarations: [{ name: 'f', parameters: SCHEMA }] }], generationConfig: { responseSchema: SCHEMA }, labels: { Team: 'a' } }),
        L.converse([{ role: 'user', content: [{ text: 'hello ' + M }] }, { role: 'assistant', content: [{ toolUse: { toolUseId: 't', name: 'f', input: { Text: 'x' } } }] },
                    { role: 'user', content: [{ toolResult: { toolUseId: 't', content: [{ json: { Content: 'y', Text: 'z' } }] } }] }],
                   { toolConfig: { tools: [{ toolSpec: { name: 'f', inputSchema: { json: SCHEMA } } }] }, additionalModelRequestFields: { System: 'x', Text: 'y' },
                     promptVariables: { Text: { text: 'a variable named Text' } }, requestMetadata: { Content: 'x' } }),
        L.mcpReq(L.rpc('tools/call', { name: 'echo', arguments: { Text: 'hello ' + M, Content: 'y' }, _meta: { ProgressToken: 1 } }, 3))
    ];
    rows.forEach(function (r, i) {
        const x = run(r);
        L.passed(x, 'row ' + i); has(x.scanned, M, 'row ' + i);
    });
    // replies: a tool list's schemas, a tool result's structured content, a tool call's arguments in a chat reply
    const tl = L.exchange({ req: L.mcpReq(L.rpc('tools/list', {}, 2)), airs: ['allow-tool'],
                            reply: L.answer(2, { tools: [{ name: 'f', description: 'hello ' + M, inputSchema: SCHEMA, outputSchema: SCHEMA }] }) }).response;
    L.passed(tl); has(tl.scanned, M);
    const tc = L.exchange({ req: L.mcpReq(L.call(4, 'hi')), airs: ['allow-tool', 'allow-tool'],
                            reply: L.answer(4, { content: [{ type: 'text', text: 'hello ' + M }], structuredContent: { Content: 'x', Text: 'y' } }) }).response;
    L.passed(tc); has(tc.scanned, M);
    const cr = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), airs: ['allow-prompt', 'allow-prompt-response'],
                            reply: L.reply({ choices: [{ index: 0, message: { role: 'assistant', content: 'hello ' + M, tool_calls: [{ id: 'c', type: 'function', function: { name: 'f', arguments: '{"Content":"x"}' } }] } }] }) }).response;
    L.passed(cr); has(cr.scanned, M);
});
test('LC guard: the params of an MCP method other than tools/call are the caller\'s own: a Name there passes on both legs', function () {
    const r = L.exchange({ req: L.mcpReq(L.rpc('vendor/lookup', { Name: 'hello ' + M, Arguments: 1 }, 8)), airs: ['allow-prompt', 'allow-prompt'],
                           reply: L.answer(8, { found: 'hello ' + M }) });
    L.passed(r.request); has(r.request.scanned, M);
    L.passed(r.response); has(r.response.scanned, M);
});
test('LC guard: names that differ by more than letter case are other names (\u00E9/\u00C9, \u00DF/ss, contents/content), and a body that holds them passes', function () {
    L.passed(run(L.req(L.P.chat, '{"model":"m","messages":[{"role":"user","content":"' + M + ' hi","cont\u00E9nt":"x","\u00DFtream":1}]}')));
    L.passed(run(L.req(L.P.gemini, '{"contents":[{"role":"user","parts":[{"text":"' + M + '"}]}],"system_instruction_x":{"parts":[]}}')));
});

/* ---- the helper ----------------------------------------------------------------------------------------------------------------- */
test('LC caseTwin: the member that folds to a name the object lacks, or null', function () {
    const tw = core.lib.caseTwin;
    eq(tw({ Content: 1 }, 'content'), 'Content');
    eq(tw({ content: 1, Content: 2 }, 'content'), null, 'the name itself is there: a duplicate, the walker\'s');
    eq(tw({ 'me\u017F\u017Fages': 1 }, 'messages'), 'me\u017F\u017Fages');
    eq(tw({ 'thin\u212Aing': 1 }, 'thinking'), 'thin\u212Aing');
    eq(tw({ '\u0130nput': 1 }, 'input'), '\u0130nput');
    eq(tw({ '\u0131nput': 1 }, 'input'), '\u0131nput');
    eq(tw({ FUNCTIONCALL: 1 }, 'functionCall'), 'FUNCTIONCALL');
    eq(tw({ function_call: 1 }, 'functionCall'), null, 'snake case is another name');
    eq(tw({ 'cont\u00C9nt': 1, contents: 2, conten: 3 }, 'content'), null);
    eq(tw([{ Content: 1 }], 'content'), null, 'not an object');
    eq(tw('Content', 'content'), null);
});
