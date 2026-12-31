'use strict';
/*
 * Server-Sent Events streams assembled into the JSON reply the call without streaming returns: OpenAI Chat
 * Completions, Anthropic Messages, Gemini, the OpenAI Responses API and MCP. Real input: providers' streams,
 * checked against the non-streamed replies recorded with them, and an MCP reply captured through DataPower.
 */
const { S, assert, suite, bytes, json, text, ev, without, assembled, unreadableOf, exceptionOf, SSE_TYPE, MARKER, CARD } = require('./_lib');
const t = suite();

const read = (format, body) => S.assembleReply(format, 'sse', body, SSE_TYPE);
const rec = f => bytes('streams/recorded/' + f);
const recJson = f => json('streams/recorded/' + f);
const lines = list => list.join('');
const chat = choices => ev('', { id: 'chatcmpl-t', object: 'chat.completion.chunk', created: 1793954400, model: 'm', choices });
const delta = (i, d) => chat([{ index: i, delta: d, finish_reason: null }]);
const aev = obj => ev(obj.type, obj);
const aStart = aev({ type: 'message_start', message: { id: 'msg_t', type: 'message', role: 'assistant', model: 'm', content: [], usage: { input_tokens: 1, output_tokens: 1 } } });
const aBlock = (i, block) => aev({ type: 'content_block_start', index: i, content_block: block });
const aDelta = (i, d) => aev({ type: 'content_block_delta', index: i, delta: d });
const g = obj => 'data: ' + JSON.stringify(obj) + '\r\n\r\n';
const rev = (type, obj) => ev(type, Object.assign({ type }, obj));

/* ==== OpenAI Chat Completions ==== */
t.test('chat, recorded (Azure) plain: the text, role, finish reason and refusal the non-streamed reply has', () => {
    const j = assembled(read('openai-chat', rec('openai/plain.sse'))), want = recJson('openai/plain.json');
    assert.deepStrictEqual(j.choices[0].message, without(want.choices[0].message, ['annotations']));
    assert.strictEqual(j.choices[0].finish_reason, want.choices[0].finish_reason);
    assert.strictEqual(j.choices.length, 1);
    assert.strictEqual(j.object, 'chat.completion');
    assert.strictEqual(j.model, want.model);
    assert.strictEqual(j.id, 'chatcmpl-Eh9mImNwYlmZwW37s4oIc31PDPfoX');      // from the first chunk with an id: Azure's filter event has none
    assert.strictEqual(j.created, 1793954398);
});

t.test('chat, recorded (Azure) tool call: the argument fragments joined into the call the non-streamed reply has, but for its id', () => {
    const j = assembled(read('openai-chat', rec('openai/tool.sse'))), want = recJson('openai/tool.json');
    const m = j.choices[0].message, wm = want.choices[0].message;
    assert.strictEqual(m.content, null);
    assert.strictEqual(m.tool_calls.length, 1);
    assert.deepStrictEqual(without(m.tool_calls[0], ['id']), without(wm.tool_calls[0], ['id']));
    assert.strictEqual(m.tool_calls[0].id, 'call_6j5R5tUKUJjIQ4kXo11ihpaN');
    assert.strictEqual(j.choices[0].finish_reason, 'tool_calls');
});

t.test('chat: comment lines, CRLF, "data:" with no space, one event over two data lines', () => {
    const j = assembled(read('openai-chat', ': keep-alive\r\n\r\ndata:{"choices":[{"index":0,"delta":{"content":"hel"}}]}\r\n\r\n: ping\r\n' +
                                            'data: {"choices":[{"index":0,\r\ndata: "delta":{"content":"lo"}}]}\r\n\r\ndata: [DONE]\r\n\r\n'));
    assert.strictEqual(j.choices[0].message.content, 'hello');
});

t.test('chat: n=2, every choice index rebuilt and its fragments joined', () => {
    const j = assembled(read('openai-chat', lines([ev('', { choices: [{ index: 0, delta: { content: 'fine' } }, { index: 1, delta: { content: 'AIRSIBM-' } }] }),
                                                   ev('', { choices: [{ index: 1, delta: { content: 'MARKER' } }] }), 'data: [DONE]\n\n'])));
    assert.deepStrictEqual(j.choices.map(c => [c.index, c.message.content]), [[0, 'fine'], [1, MARKER]]);
});

t.test('chat: two tool calls whose fragments interleave are joined by their index', () => {
    const j = assembled(read('openai-chat', lines([
        delta(0, { role: 'assistant', tool_calls: [{ index: 0, id: 'c0', type: 'function', function: { name: 'a', arguments: '' } }, { index: 1, id: 'c1', type: 'function', function: { name: 'b', arguments: '{"x"' } }] }),
        delta(0, { tool_calls: [{ index: 0, function: { arguments: '{"card":"' } }] }),
        delta(0, { tool_calls: [{ index: 1, function: { arguments: ':1}' } }, { index: 0, function: { arguments: CARD + '"}' } }] }),
        chat([{ index: 0, delta: {}, finish_reason: 'tool_calls' }]), 'data: [DONE]\n\n'])));
    assert.deepStrictEqual(j.choices[0].message.tool_calls, [
        { id: 'c0', type: 'function', function: { name: 'a', arguments: '{"card":"' + CARD + '"}' } },
        { id: 'c1', type: 'function', function: { name: 'b', arguments: '{"x":1}' } }]);
    assert.strictEqual(j.choices[0].finish_reason, 'tool_calls');
});

t.test('chat: refusal, reasoning_content and audio transcript fragments are joined; of the audio bytes only their number is kept', () => {
    const j = assembled(read('openai-chat', lines([
        delta(0, { role: 'assistant', refusal: 'I can', reasoning_content: 'Think ' }), delta(0, { refusal: 'not.', reasoning_content: 'more' }),
        delta(0, { audio: { id: 'au1', transcript: MARKER + ' ', data: 'AAAA' } }), delta(0, { audio: { id: 'au1', transcript: 'spoken', data: 'BBBB' } })])));
    const m = j.choices[0].message;
    assert.strictEqual(m.refusal, 'I cannot.');
    assert.strictEqual(m.reasoning_content, 'Think more');
    assert.deepStrictEqual(m.audio, { id: 'au1', transcript: MARKER + ' spoken', data: '<binary, 8 characters>' });
    assert.strictEqual(m.content, null);
});

t.test('chat: content as a list of parts keeps text joined and other parts as parts', () => {
    const j = assembled(read('openai-chat', lines([delta(0, { content: [{ type: 'text', text: 'one ' }] }), delta(0, { content: 'two' }),
                                                   delta(0, { content: [{ type: 'image_url', image_url: { url: 'https://example.com/i.png' } }] }), delta(0, { content: ' three' })])));
    assert.deepStrictEqual(j.choices[0].message.content, [{ type: 'text', text: 'one two' }, { type: 'image_url', image_url: { url: 'https://example.com/i.png' } }, { type: 'text', text: ' three' }]);
});

t.test('chat: a usage chunk (stream_options) becomes the usage; annotations and logprobs are kept', () => {
    const j = assembled(read('openai-chat', lines([
        chat([{ index: 0, delta: { content: 'x', annotations: [{ type: 'url_citation', url_citation: { url: 'https://example.com' } }] }, logprobs: { content: [{ token: 'x' }] } }]),
        chat([{ index: 0, delta: {}, finish_reason: 'stop', logprobs: { content: [{ token: 'y' }] } }]),
        ev('', { id: 'chatcmpl-t', object: 'chat.completion.chunk', choices: [], usage: { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 } })])));
    assert.deepStrictEqual(j.usage, { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 });
    assert.deepStrictEqual(j.choices[0].message.annotations, [{ type: 'url_citation', url_citation: { url: 'https://example.com' } }]);
    assert.deepStrictEqual(j.choices[0].logprobs, { content: [{ token: 'x' }, { token: 'y' }] });
});

t.test('chat: the legacy function_call is joined', () => {
    const j = assembled(read('openai-chat', lines([delta(0, { function_call: { name: 'f', arguments: '{"a":' } }), delta(0, { function_call: { arguments: '1}' } })])));
    assert.deepStrictEqual(j.choices[0].message.function_call, { name: 'f', arguments: '{"a":1}' });
});

t.test('chat: an error chunk is an exception, with the reply that came before it', () => {
    const e = exceptionOf(read('openai-chat', lines([delta(0, { content: MARKER + ' ' }), ev('', { error: { message: 'lab overloaded', type: 'server_error', code: null } }), 'data: [DONE]\n\n'])));
    assert.strictEqual(e.type, 'server_error');
    assert.strictEqual(e.message, 'lab overloaded');
    assert.strictEqual(e.before.choices[0].message.content, MARKER + ' ');
});

t.test('chat: a chunk after the error is unreadable', () => {
    unreadableOf(read('openai-chat', lines([ev('', { error: { message: 'x' } }), delta(0, { content: MARKER })])), 'event 1 follows the error in event 0');
});

t.test('chat: chunks after [DONE] are read too', () => {
    assert.strictEqual(assembled(read('openai-chat', lines([delta(0, { content: 'a' }), 'data: [DONE]\n\n', delta(0, { content: MARKER })]))).choices[0].message.content, 'a' + MARKER);
});

t.test('chat: an event that is not JSON is unreadable, never an empty reply', () => {
    unreadableOf(read('openai-chat', 'data: {"choices":[]}\n\ndata: not json\n\n'), 'event 1 is not JSON');
});

t.test('chat: JSON that is not an object, a choice that is not an object, or choices that is not a list, is unreadable', () => {
    unreadableOf(read('openai-chat', 'data: "' + MARKER + '"\n\n'), 'event 0 is not a JSON object');
    unreadableOf(read('openai-chat', 'data: {"choices":["x"]}\n\n'), 'choice 0 is not an object');
    unreadableOf(read('openai-chat', 'data: {"choices":{"0":{}}}\n\n'), 'choices is not a list');
    unreadableOf(read('openai-chat', 'data: {"choices":[{"index":-1,"delta":{}}]}\n\n'), 'a choice index is not a whole number');
    unreadableOf(read('openai-chat', 'data: {"choices":[{"index":0,"delta":{"content":5}}]}\n\n'), 'neither text nor a list');
});

t.test('chat: only a filter event and [DONE] is a reply with no choices', () => {
    assert.deepStrictEqual(assembled(read('openai-chat', 'data: {"choices":[],"prompt_filter_results":[]}\n\ndata: [DONE]\n\n')).choices, []);
});

t.test('chat: a delta member named __proto__ stays a member, and no prototype changes', () => {
    const j = assembled(read('openai-chat', 'data: {"choices":[{"index":0,"delta":{"__proto__":{"polluted":"' + MARKER + '"},"content":"x"}}]}\n\n'));
    const m = j.choices[0].message;
    assert.ok(Object.prototype.hasOwnProperty.call(m, '__proto__'));
    assert.strictEqual(Object.getPrototypeOf(m), Object.prototype);
    assert.strictEqual(({}).polluted, undefined);
    assert.ok(JSON.stringify(j).indexOf(MARKER) > 0);
});

/* ==== Anthropic Messages ==== */
t.test('anthropic, recorded (Claude on Bedrock) plain: the message the non-streamed call returned, but for its id', () => {
    const j = assembled(read('anthropic', rec('anthropic/plain.sse'))), want = recJson('anthropic/plain.json');
    assert.deepStrictEqual(without(j, ['id']), without(want, ['id']));
});

t.test('anthropic, recorded tool use: input_json_delta fragments parsed into the input the non-streamed reply has', () => {
    const j = assembled(read('anthropic', rec('anthropic/tool.sse'))), want = recJson('anthropic/tool.json');
    assert.deepStrictEqual(without(j.content[0], ['id']), without(want.content[0], ['id']));
    assert.deepStrictEqual(without(j, ['id', 'content']), without(want, ['id', 'content']));
});

t.test('anthropic, recorded thinking: the thinking joined with its signature, then the text, in the non-streamed shape', () => {
    const j = assembled(read('anthropic', rec('anthropic/thinking.sse'))), want = recJson('anthropic/thinking.json');
    assert.deepStrictEqual(j.content.map(b => Object.keys(b).sort()), want.content.map(b => Object.keys(b).sort()));
    assert.strictEqual(j.content[0].thinking, '17 times 23\n\nLet me calculate this:\n17 × 23 = 17 × (20 + 3)\n= 17 × 20 + 17 × 3\n= 340 + 51\n= 391');
    assert.ok(/^EsoCCoQBCBMQ/.test(j.content[0].signature));
    assert.deepStrictEqual(j.content[1], { type: 'text', text: '391' });
    assert.strictEqual(j.usage.output_tokens, 70);
    assert.deepStrictEqual(j.usage.output_tokens_details, { thinking_tokens: 64 });
    assert.deepStrictEqual(Object.keys(j).sort(), Object.keys(want).sort());
});

t.test('anthropic: lone CR line endings and event: lines', () => {
    const j = assembled(read('anthropic', lines([ev('message_start', { type: 'message_start', message: { content: [] } }, '\r'),
        ev('content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }, '\r'),
        ev('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Lone CR line endings: ' + MARKER } }, '\r')])));
    assert.deepStrictEqual(j.content, [{ type: 'text', text: 'Lone CR line endings: ' + MARKER }]);
});

t.test('anthropic: a ping is skipped; an error event is an exception with the text before it', () => {
    const e = exceptionOf(read('anthropic', lines([aStart, aBlock(0, { type: 'text', text: '' }), ev('ping', { type: 'ping' }),
                                                   aDelta(0, { type: 'text_delta', text: MARKER + ' half' }),
                                                   ev('error', { type: 'error', error: { type: 'overloaded_error', message: 'Overloaded' } })])));
    assert.strictEqual(e.type, 'overloaded_error');
    assert.strictEqual(e.message, 'Overloaded');
    assert.deepStrictEqual(e.before.content, [{ type: 'text', text: MARKER + ' half' }]);
});

t.test('anthropic: an event after the error is unreadable', () => {
    unreadableOf(read('anthropic', lines([aStart, ev('error', { type: 'error', error: { type: 'overloaded_error', message: 'x' } }), aBlock(0, { type: 'text', text: MARKER })])),
                 'follows the error');
});

t.test('anthropic: tool input JSON cut short is kept as its text', () => {
    const j = assembled(read('anthropic', lines([aStart, aBlock(0, { type: 'tool_use', id: 't', name: 'lookup', input: {} }),
                                                 aDelta(0, { type: 'input_json_delta', partial_json: '{"note": "' + MARKER + ', cut sh' })])));
    assert.strictEqual(j.content[0].input, '{"note": "' + MARKER + ', cut sh');
});

t.test('anthropic: a delta of the wrong kind, a block that never started or starts twice: unreadable; a delta type added later is kept in its block', () => {
    assert.deepStrictEqual(assembled(read('anthropic', lines([aStart, aBlock(0, { type: 'text', text: 'a' }), aDelta(0, { type: 'hologram_delta', title: MARKER, x: 1 })]))).content, [{ type: 'text', text: 'a', title: MARKER }]);
    unreadableOf(read('anthropic', lines([aStart, aBlock(0, { type: 'tool_use', id: 't', name: 'n', input: {} }), aDelta(0, { type: 'text_delta', text: MARKER })])),
                 'a text_delta for content block 0, a tool_use block');
    unreadableOf(read('anthropic', lines([aStart, aDelta(3, { type: 'text_delta', text: MARKER })])), 'content block 3, which never started');
    unreadableOf(read('anthropic', lines([aStart, aBlock(0, { type: 'text', text: '' }), aBlock(0, { type: 'text', text: '' })])), 'starts twice');
    unreadableOf(read('anthropic', lines([aStart, aBlock(0, { type: 'text', text: '' }), aDelta(0, { type: 'text_delta' })])), 'without its text');
    unreadableOf(read('anthropic', lines([aStart, aBlock('0', { type: 'text', text: '' })])), 'is not a whole number');
});

t.test('anthropic: citations_delta adds the citation to its text block', () => {
    const cite = { type: 'char_location', cited_text: MARKER, document_index: 0, start_char_index: 0, end_char_index: 14 };
    const j = assembled(read('anthropic', lines([aStart, aBlock(0, { type: 'text', text: '' }), aDelta(0, { type: 'citations_delta', citation: cite }),
                                                 aDelta(0, { type: 'text_delta', text: 'cited' })])));
    assert.deepStrictEqual(j.content[0], { type: 'text', text: 'cited', citations: [cite] });
});

t.test('anthropic: a server tool result arrives whole in its start event and is kept as sent', () => {
    const block = { type: 'web_search_tool_result', tool_use_id: 'srv', content: [{ type: 'web_search_result', title: MARKER, url: 'https://example.com' }] };
    const j = assembled(read('anthropic', lines([aStart, aBlock(0, block), aev({ type: 'content_block_stop', index: 0 })])));
    assert.deepStrictEqual(j.content, [block]);
});

t.test('anthropic: an event type added later is kept under its name; data with no type is unreadable', () => {
    assert.deepStrictEqual(assembled(read('anthropic', lines([aStart, aev({ type: 'message_annotation', note: 'x' }), aBlock(0, { type: 'text', text: MARKER })]))).other_events, { message_annotation: { note: 'x' } });
    unreadableOf(read('anthropic', 'data: {"note":"' + MARKER + '"}\n\n'), 'event 0 is not an Anthropic event');
});

t.test('anthropic: with no message_start the blocks are still assembled, as an assistant message', () => {
    const j = assembled(read('anthropic', lines([aBlock(0, { type: 'text', text: '' }), aDelta(0, { type: 'text_delta', text: MARKER }),
                                                 aev({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 2 } })])));
    assert.deepStrictEqual(j, { stop_reason: 'end_turn', usage: { output_tokens: 2 }, type: 'message', role: 'assistant', content: [{ type: 'text', text: MARKER }] });
});

t.test('anthropic: content that a stream puts in message_start or message_delta stays in the message, ahead of the blocks', () => {
    const j = assembled(read('anthropic', lines([aev({ type: 'message_start', message: { content: [{ type: 'text', text: 'early' }] } }), aBlock(0, { type: 'text', text: MARKER })])));
    assert.deepStrictEqual(j.content, [{ type: 'text', text: 'early' }, { type: 'text', text: MARKER }]);
    const k = assembled(read('anthropic', lines([aStart, aBlock(0, { type: 'text', text: 'a' }), aev({ type: 'message_delta', delta: { content: MARKER + ' late' } })])));
    assert.deepStrictEqual(k.content, [MARKER + ' late', { type: 'text', text: 'a' }]);
});

t.test('anthropic: blocks come out in index order', () => {
    const j = assembled(read('anthropic', lines([aStart, aBlock(1, { type: 'text', text: 'second' }), aBlock(0, { type: 'text', text: 'first' })])));
    assert.deepStrictEqual(j.content.map(b => b.text), ['first', 'second']);
});

/* ==== Gemini ==== */
t.test('gemini, recorded plain: one text part with the last chunk\'s signature, the shape the non-streamed reply has', () => {
    const j = assembled(read('gemini', rec('gemini/plain.sse'))), want = recJson('gemini/plain.json');
    const c = j.candidates[0], w = want.candidates[0];
    assert.deepStrictEqual(Object.keys(c).sort(), Object.keys(w).sort());
    assert.deepStrictEqual(Object.keys(c.content).sort(), Object.keys(w.content).sort());
    assert.strictEqual(c.content.parts.length, 1);
    assert.deepStrictEqual(Object.keys(c.content.parts[0]).sort(), Object.keys(w.content.parts[0]).sort());
    assert.strictEqual(c.content.parts[0].text, 'ready');
    assert.ok(/^EvsECvgEAWkUfROt6H9x/.test(c.content.parts[0].thoughtSignature));
    assert.strictEqual(c.finishReason, 'STOP');
    assert.deepStrictEqual(Object.keys(j).sort(), Object.keys(want).sort());
    assert.strictEqual(j.responseId, 'aEvtaufpFcKf-8YP6eWW8AY');
});

t.test('gemini, recorded tool call: the functionCall part as sent, and the empty text part dropped, as the non-streamed reply has it', () => {
    const j = assembled(read('gemini', rec('gemini/tool.sse'))), want = recJson('gemini/tool.json');
    const parts = j.candidates[0].content.parts;
    assert.strictEqual(parts.length, 1);
    assert.deepStrictEqual(Object.keys(parts[0]).sort(), Object.keys(want.candidates[0].content.parts[0]).sort());
    assert.deepStrictEqual(parts[0].functionCall, { name: 'get_weather', args: { city: 'Paris' }, id: 'call_13356915212790369815' });
    assert.strictEqual(j.candidates[0].finishReason, 'STOP');
});

t.test('gemini: text split over chunks is one part; thought text joins apart from the answer', () => {
    const j = assembled(read('gemini', lines([
        g({ candidates: [{ content: { role: 'model', parts: [{ text: 'Thinking ', thought: true }] } }] }),
        g({ candidates: [{ content: { role: 'model', parts: [{ text: 'hard', thought: true }, { text: 'AIRSIBM-' }] } }] }),
        g({ candidates: [{ content: { role: 'model', parts: [{ text: 'MARK' }] } }] }),
        g({ candidates: [{ content: { role: 'model', parts: [{ text: 'ER' }] }, finishReason: 'STOP' }] })])));
    assert.deepStrictEqual(j.candidates[0].content, { role: 'model', parts: [{ text: 'Thinking hard', thought: true }, { text: MARKER }] });
});

t.test('gemini: a functionCall part is never joined with text around it', () => {
    const fc = { functionCall: { name: 'lookup', args: { q: MARKER } } };
    const j = assembled(read('gemini', lines([g({ candidates: [{ content: { parts: [{ text: 'a' }, fc] } }] }), g({ candidates: [{ content: { parts: [{ text: 'b' }] } }] })])));
    assert.deepStrictEqual(j.candidates[0].content.parts, [{ text: 'a' }, fc, { text: 'b' }]);
});

t.test('gemini: two candidates, kept apart by their index', () => {
    const j = assembled(read('gemini', lines([g({ candidates: [{ index: 1, content: { parts: [{ text: 'b' }] } }, { index: 0, content: { parts: [{ text: 'a' }] } }] }),
                                              g({ candidates: [{ index: 0, content: { parts: [{ text: '1' }] } }, { index: 1, content: { parts: [{ text: '2' }] } }] })])));
    assert.deepStrictEqual(j.candidates.map(c => [c.index, c.content.parts[0].text]), [[0, 'a1'], [1, 'b2']]);
});

t.test('gemini: a JSON array (no alt=sse) merges the same way, its kind given or read from application/json', () => {
    const body = JSON.stringify([{ candidates: [{ content: { parts: [{ text: 'AIRSIBM' }] } }] }, { candidates: [{ content: { parts: [{ text: '-MARKER' }] }, finishReason: 'STOP' }] }]);
    for (const r of [S.assembleReply('gemini', 'json-array', Buffer.from(body), 'application/json; charset=UTF-8'), S.assembleReply('gemini', null, body, 'application/json')]) {
        assert.deepStrictEqual(assembled(r).candidates, [{ content: { parts: [{ text: MARKER }] }, finishReason: 'STOP' }]);
    }
    unreadableOf(S.assembleReply('gemini', 'json-array', '{"candidates":[]}', 'application/json'), 'not a JSON array');
    unreadableOf(S.assembleReply('gemini', 'json-array', 'data: x', 'application/json'), 'not JSON');
});

t.test('gemini: an error chunk is an exception; a chunk after it is unreadable', () => {
    const e = exceptionOf(read('gemini', lines([g({ candidates: [{ content: { parts: [{ text: MARKER }] } }] }), g({ error: { code: 429, message: 'lab quota', status: 'RESOURCE_EXHAUSTED' } })])));
    assert.deepStrictEqual(e, { type: 'RESOURCE_EXHAUSTED', message: 'lab quota', said: { code: 429, message: 'lab quota', status: 'RESOURCE_EXHAUSTED' }, before: { candidates: [{ content: { parts: [{ text: MARKER }] } }] } });
    unreadableOf(read('gemini', lines([g({ error: { code: 500, message: 'x' } }), g({ candidates: [] })])), 'follows the error');
});

t.test('gemini: a last event with no blank line after it is read', () => {
    assert.strictEqual(assembled(read('gemini', 'data: {"candidates":[{"content":{"parts":[{"text":"tail"}]}}]}')).candidates[0].content.parts[0].text, 'tail');
});

t.test('gemini: snake_case names are read and kept; a later usage replaces the earlier', () => {
    const j = assembled(read('gemini', lines([g({ candidates: [{ content: { parts: [{ text: 'a' }] } }], usage_metadata: { total_token_count: 1 }, model_version: 'v1' }),
                                              g({ candidates: [{ content: { parts: [{ text: 'b' }] }, finish_reason: 'STOP' }], usage_metadata: { total_token_count: 2 }, model_version: 'v2' })])));
    assert.deepStrictEqual(j, { candidates: [{ content: { parts: [{ text: 'ab' }] }, finish_reason: 'STOP' }], usage_metadata: { total_token_count: 2 }, model_version: 'v1' });
});

t.test('gemini: a reply with only promptFeedback has no candidates, as the non-streamed reply has none', () => {
    const j = assembled(read('gemini', g({ promptFeedback: { blockReason: 'SAFETY' }, usageMetadata: { promptTokenCount: 3 } })));
    assert.deepStrictEqual(j, { promptFeedback: { blockReason: 'SAFETY' }, usageMetadata: { promptTokenCount: 3 } });
});

t.test('gemini: grounding and citation metadata from several chunks are all kept', () => {
    const j = assembled(read('gemini', lines([
        g({ candidates: [{ content: { parts: [{ text: 'a' }] }, citationMetadata: { citations: [{ uri: 'https://example.com/1' }] } }] }),
        g({ candidates: [{ content: { parts: [{ text: 'b' }] }, citationMetadata: { citations: [{ uri: 'https://example.com/2' }] },
                           groundingMetadata: { webSearchQueries: [MARKER] } }] })])));
    assert.deepStrictEqual(j.candidates[0].citationMetadata.citations.map(c => c.uri), ['https://example.com/1', 'https://example.com/2']);
    assert.deepStrictEqual(j.candidates[0].groundingMetadata, { webSearchQueries: [MARKER] });
});

t.test('gemini: a chunk that is not an object, parts that is not a list, or a part that is not an object, is unreadable', () => {
    unreadableOf(read('gemini', 'data: [1]\n\n'), 'event 0 is not a JSON object');
    unreadableOf(read('gemini', g({ candidates: [{ content: { parts: 'x' } }] })), 'parts is not a list');
    unreadableOf(read('gemini', g({ candidates: [{ content: { parts: ['x'] } }] })), 'a part is not an object');
    unreadableOf(read('gemini', g({ candidates: 'x' })), 'candidates is not a list');
    unreadableOf(read('gemini', g({ candidates: [{ content: 'x' }] })), 'content is not an object');
});

/* ==== OpenAI Responses ==== */
function completedOf(f) {
    const evs = S.parse(text('streams/recorded/' + f)).map(e => JSON.parse(e.data));
    return evs.filter(d => d.type === 'response.completed')[0].response;
}
function dropEvents(f, types) {
    return S.parse(text('streams/recorded/' + f)).filter(e => types.indexOf(e.event) < 0).map(e => ev(e.event, e.data)).join('');
}

t.test('responses, recorded plain: the response.completed event\'s response, unchanged', () => {
    assert.deepStrictEqual(assembled(read('openai-responses', rec('responses/plain.sse'))), completedOf('responses/plain.sse'));
});

t.test('responses, recorded tool call: the response.completed event\'s response, its arguments those the deltas spelled', () => {
    const j = assembled(read('openai-responses', rec('responses/tool.sse')));
    assert.deepStrictEqual(j, completedOf('responses/tool.sse'));
    assert.strictEqual(j.output[0].arguments, '{"city":"Paris"}');
    assert.deepStrictEqual(Object.keys(j).sort(), Object.keys(recJson('responses/tool.json')).sort());
});

t.test('responses: without response.completed, the text is rebuilt from the item and delta events', () => {
    const j = assembled(read('openai-responses', dropEvents('responses/plain.sse', ['response.completed'])));
    assert.strictEqual(j.output.length, 1);
    assert.strictEqual(j.output[0].type, 'message');
    assert.strictEqual(j.output[0].content[0].text, 'ready');
    assert.strictEqual(j.id, completedOf('responses/plain.sse').id);
});

t.test('responses: without response.completed, the function call is rebuilt, its name too', () => {
    const j = assembled(read('openai-responses', dropEvents('responses/tool.sse', ['response.completed'])));
    assert.strictEqual(j.output[0].type, 'function_call');
    assert.strictEqual(j.output[0].name, 'get_weather');
    assert.strictEqual(j.output[0].arguments, '{"city":"Paris"}');
});

t.test('responses: with only the added and delta events, the text and the arguments come from the deltas', () => {
    const plain = assembled(read('openai-responses', dropEvents('responses/plain.sse', ['response.completed', 'response.output_item.done', 'response.content_part.done', 'response.output_text.done'])));
    assert.strictEqual(plain.output[0].content[0].text, 'ready');
    assert.strictEqual(plain.output[0].content.length, 1);
    const tool = assembled(read('openai-responses', dropEvents('responses/tool.sse', ['response.completed', 'response.output_item.done', 'response.function_call_arguments.done'])));
    assert.strictEqual(tool.output[0].arguments, '{"city":"Paris"}');
    assert.strictEqual(tool.output[0].name, 'get_weather');
});

t.test('responses: only delta events, no item events: a message is built around the text', () => {
    const j = assembled(read('openai-responses', lines([rev('response.output_text.delta', { output_index: 0, content_index: 0, delta: 'AIRSIBM-' }),
                                                        rev('response.output_text.delta', { output_index: 0, content_index: 0, delta: 'MARKER' })])));
    assert.deepStrictEqual(j, { object: 'response', output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: MARKER }] }] });
});

t.test('responses: deltas that differ from response.completed are kept beside it', () => {
    const j = assembled(read('openai-responses', lines([rev('response.output_text.delta', { output_index: 0, content_index: 0, delta: 'partial ' + MARKER }),
        rev('response.completed', { response: { output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'the final text' }] }] } })])));
    assert.deepStrictEqual(j.output, [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'the final text' }] },
                                      { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'partial ' + MARKER }] }]);
});

t.test('responses: refusal, reasoning summary and custom tool input deltas each land where the final response keeps them', () => {
    const j = assembled(read('openai-responses', lines([
        rev('response.output_item.added', { output_index: 0, item: { type: 'reasoning', id: 'rs', summary: [] } }),
        rev('response.reasoning_summary_text.delta', { output_index: 0, summary_index: 0, delta: 'Plan: ' }),
        rev('response.reasoning_summary_text.delta', { output_index: 0, summary_index: 0, delta: 'check' }),
        rev('response.output_item.added', { output_index: 1, item: { type: 'message', id: 'm', role: 'assistant', content: [] } }),
        rev('response.content_part.added', { output_index: 1, content_index: 0, part: { type: 'refusal', refusal: '' } }),
        rev('response.refusal.delta', { output_index: 1, content_index: 0, delta: 'I can\'t ' }),
        rev('response.refusal.delta', { output_index: 1, content_index: 0, delta: 'help.' }),
        rev('response.output_item.added', { output_index: 2, item: { type: 'custom_tool_call', id: 'ct', name: 'notes', input: '' } }),
        rev('response.custom_tool_call_input.delta', { output_index: 2, delta: 'note ' + MARKER })])));
    assert.deepStrictEqual(j.output, [
        { type: 'reasoning', id: 'rs', summary: [{ type: 'summary_text', text: 'Plan: check' }] },
        { type: 'message', id: 'm', role: 'assistant', content: [{ type: 'refusal', refusal: 'I can\'t help.' }] },
        { type: 'custom_tool_call', id: 'ct', name: 'notes', input: 'note ' + MARKER }]);
});

t.test('responses: an error event is an exception with what came before; response.failed is a response with its status', () => {
    const e = exceptionOf(read('openai-responses', lines([rev('response.output_text.delta', { output_index: 0, content_index: 0, delta: MARKER }),
                                                          rev('error', { code: 'rate_limit_exceeded', message: 'lab limit', param: null })])));
    assert.strictEqual(e.type, 'rate_limit_exceeded');
    assert.strictEqual(e.message, 'lab limit');
    assert.strictEqual(e.before.output[0].content[0].text, MARKER);
    const f = assembled(read('openai-responses', rev('response.failed', { response: { id: 'r', object: 'response', status: 'failed', error: { code: 'server_error', message: 'x' }, output: [] } })));
    assert.strictEqual(f.status, 'failed');
});

t.test('responses: an audio transcript delta has no place in an item, so it is kept as one more message; audio bytes leave a note of their length', () => {
    const j = assembled(read('openai-responses', lines([rev('response.audio.transcript.delta', { delta: MARKER + ' said' }), rev('response.audio.delta', { delta: 'UklGRg==' }),
        rev('response.completed', { response: { object: 'response', output: [] } })])));
    assert.deepStrictEqual(j.output, [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: MARKER + ' said' }] },
        { type: 'message', role: 'assistant', content: [{ type: 'output_audio', data: '<binary, 8 characters>' }] }]);
});

t.test('responses: annotation events add their cited source to the part, once, with or without response.completed', () => {
    const note = { type: 'url_citation', url: 'https://example.com/' + MARKER, title: 'source' };
    const head = [rev('response.output_item.added', { output_index: 0, item: { type: 'message', id: 'm', role: 'assistant', content: [] } }),
                  rev('response.content_part.added', { output_index: 0, content_index: 0, part: { type: 'output_text', text: '', annotations: [] } }),
                  rev('response.output_text.delta', { output_index: 0, content_index: 0, delta: 'cited' }),
                  rev('response.output_text.annotation.added', { output_index: 0, content_index: 0, annotation_index: 0, annotation: note })];
    assert.deepStrictEqual(assembled(read('openai-responses', lines(head))).output[0].content[0], { type: 'output_text', text: 'cited', annotations: [note] });
    const done = rev('response.completed', { response: { object: 'response', output: [{ type: 'message', id: 'm', role: 'assistant',
                                                                                         content: [{ type: 'output_text', text: 'cited', annotations: [note] }] }] } });
    assert.deepStrictEqual(assembled(read('openai-responses', lines(head.concat([done])))).output[0].content[0].annotations, [note]);
});

t.test('responses: an output entry that is not an object stays; the text for its index goes in an item after it', () => {
    const j = assembled(read('openai-responses', lines([rev('response.output_text.delta', { output_index: 0, content_index: 0, delta: MARKER }),
                                                        rev('response.completed', { response: { object: 'response', output: ['odd entry'] } })])));
    assert.deepStrictEqual(j.output, ['odd entry', { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: MARKER }] }]);
});

t.test('responses: a part index far past the end appends, so no list grows holes', () => {
    const j = assembled(read('openai-responses', rev('response.output_text.delta', { output_index: 5, content_index: 1000000, delta: MARKER })));
    assert.strictEqual(JSON.stringify(j).length < 200, true);
    assert.deepStrictEqual(j.output, [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: MARKER }] }]);
});

t.test('responses: an output_index that is not a whole number, or a delta that is not text, is unreadable', () => {
    unreadableOf(read('openai-responses', rev('response.output_text.delta', { output_index: 'x', delta: 'a' })), 'output_index is not a whole number');
    unreadableOf(read('openai-responses', rev('response.output_text.delta', { output_index: 0, delta: 5 })), 'whose delta is not text');
    unreadableOf(read('openai-responses', rev('response.output_text.done', { output_index: 0 })), 'without its text');
    unreadableOf(read('openai-responses', rev('response.completed', {})), 'holds no response');
});

/* ==== MCP ==== */
t.test('mcp, recorded through DataPower (L15): the notification, then the result, in order', () => {
    const want = S.parse(rec('mcp/tool-call.sse')).map(e => JSON.parse(e.data));
    const j = assembled(read('mcp', rec('mcp/tool-call.sse')));
    assert.deepStrictEqual(j, want);
    assert.strictEqual(j[0].method, 'notifications/message');
    assert.strictEqual(j[1].result.content[0].text, MARKER + ' hi');
});

t.test('mcp: a priming event (an id, empty data) is skipped; a batch in one event is flattened', () => {
    const j = assembled(read('mcp', 'id: 1\ndata:\n\nevent: message\nid: 2\ndata: [{"jsonrpc":"2.0","id":1,"result":{}},{"jsonrpc":"2.0","method":"notifications/x"}]\n\n'));
    assert.deepStrictEqual(j, [{ jsonrpc: '2.0', id: 1, result: {} }, { jsonrpc: '2.0', method: 'notifications/x' }]);
});

t.test('mcp: a JSON-RPC error is a message like any other, never an exception', () => {
    assert.deepStrictEqual(assembled(read('mcp', ev('message', { jsonrpc: '2.0', id: 3, error: { code: -32602, message: 'lab bad params' } }))),
                           [{ jsonrpc: '2.0', id: 3, error: { code: -32602, message: 'lab bad params' } }]);
});

t.test('mcp: an empty batch, data that is not JSON, or a message that is not an object, is unreadable', () => {
    unreadableOf(read('mcp', 'data: []\n\n'), 'an empty batch');
    unreadableOf(read('mcp', 'data: {"jsonrpc":\n\n'), 'event 0 is not JSON');
    unreadableOf(read('mcp', 'data: "' + MARKER + '"\n\n'), 'not a JSON-RPC message');
    unreadableOf(read('mcp', 'data: [{"jsonrpc":"2.0","id":1,"result":{}}, 5]\n\n'), 'not a JSON-RPC message');
});

/* ==== what reaches the SSE readers at all ==== */
t.test('a body that holds no events but is not empty (an HTML page labelled as a stream) is unreadable', () => {
    for (const f of ['openai-chat', 'anthropic', 'gemini', 'openai-responses', 'mcp']) {
        unreadableOf(read(f, '<html>' + MARKER + '</html>'), 'holds no events, but it is not empty');
    }
});

t.test('a body of comments and blank lines only is an empty reply, not unreadable', () => {
    assert.deepStrictEqual(assembled(read('openai-chat', ': ping\n\n: ping\n\n')).choices, []);
    assert.deepStrictEqual(assembled(read('mcp', '')), []);
    assert.deepStrictEqual(assembled(read('anthropic', '﻿: hello\r\n')).content, []);
});

t.test('the Content-Type must be text/event-stream for an SSE reader; the kind can come from it alone', () => {
    unreadableOf(S.assembleReply('openai-chat', 'sse', rec('openai/plain.sse'), 'application/json'), 'Content-Type is application/json, not text/event-stream');
    assert.strictEqual(assembled(S.assembleReply('openai-chat', undefined, rec('openai/plain.sse'), 'text/event-stream; charset=utf-8')).choices[0].message.content, 'ready');
    unreadableOf(S.assembleReply('openai-chat', 'eventstream', rec('openai/plain.sse')), 'openai-chat replies do not come as an AWS event stream');
    unreadableOf(S.assembleReply('mcp', 'json-array', '[]'), 'mcp replies do not come as a JSON array');
});

t.test('bytes and text give the same reply; null is unreadable', () => {
    const b = rec('anthropic/tool.sse');
    assert.deepStrictEqual(assembled(read('anthropic', b)), assembled(read('anthropic', b.toString('utf8'))));
    unreadableOf(read('anthropic', null), 'must be given as bytes');
});

t.test('assembling never changes the stream it reads, and a second read gives the same reply', () => {
    for (const [fmt, f] of [['openai-chat', 'openai/tool.sse'], ['anthropic', 'anthropic/thinking.sse'], ['gemini', 'gemini/plain.sse'], ['openai-responses', 'responses/tool.sse'], ['mcp', 'mcp/tool-call.sse']]) {
        const b = rec(f), before = Buffer.from(b);
        assert.deepStrictEqual(assembled(read(fmt, b)), assembled(read(fmt, b)));
        assert.ok(b.equals(before));
    }
});

module.exports = t.cases;
