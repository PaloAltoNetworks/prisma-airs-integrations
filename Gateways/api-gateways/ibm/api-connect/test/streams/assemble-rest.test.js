'use strict';
/*
 * Nothing a stream carries is dropped from the JSON the core scans: an item or a part that the final response does not
 * repeat, a whole message beside a delta, content in the same chunk as an error, members and event types added later, and
 * deltas of a kind added later. What says nothing new (the same text again, ids, counters, padding) adds nothing. Then the
 * size limit for a stream, and the time long streams take: it grows with their length, not with its square.
 */
const { S, assert, suite, bytes, json, ev, esEvent, assembled, unreadableOf, exceptionOf, SSE_TYPE, ES_TYPE, MARKER, CARD } = require('./_lib');
const t = suite();

const read = (format, body) => S.assembleReply(format, 'sse', body, SSE_TYPE);
const chatEv = (choices, more) => ev('', Object.assign({ id: 'chatcmpl-t', object: 'chat.completion.chunk', created: 1, model: 'm', choices }, more || {}));
const delta = (d, more, top) => chatEv([Object.assign({ index: 0, delta: d, finish_reason: null }, more || {})], top);
const aev = obj => ev(obj.type, obj);
const aStart = aev({ type: 'message_start', message: { id: 'msg_t', type: 'message', role: 'assistant', model: 'm', content: [], stop_reason: null, usage: { input_tokens: 1, output_tokens: 1 } } });
const aBlock = (i, block) => aev({ type: 'content_block_start', index: i, content_block: block });
const aDelta = (i, d) => aev({ type: 'content_block_delta', index: i, delta: d });
const g = obj => 'data: ' + JSON.stringify(obj) + '\n\n';
const rev = (type, obj) => ev(type, Object.assign({ type }, obj));
const says = (j, text) => assert.ok(JSON.stringify(j).indexOf(text) >= 0, JSON.stringify(text) + ' is not in ' + JSON.stringify(j).slice(0, 500));
const saysNot = (j, text) => assert.ok(JSON.stringify(j).indexOf(text) < 0, JSON.stringify(text) + ' is in ' + JSON.stringify(j).slice(0, 500));
const times = (j, text) => JSON.stringify(j).split(text).length - 1;

/* ==== the OpenAI Responses API ==== */
const done = output => rev('response.completed', { response: { id: 'resp_t', object: 'response', status: 'completed', output } });
const message = text => ({ type: 'message', id: 'm1', status: 'completed', role: 'assistant', content: [{ type: 'output_text', text, annotations: [] }] });

t.test('responses: an item or a part that response.completed leaves out stays in the JSON', () => {
    const cases = {
        'a message': rev('response.output_item.done', { output_index: 0, item: message(MARKER) }),
        'a function call': rev('response.output_item.done', { output_index: 0, item: { type: 'function_call', id: 'fc1', call_id: 'c1', name: 'f', arguments: '{"q":"' + MARKER + '"}' } }),
        'an MCP result': rev('response.output_item.done', { output_index: 1, item: { type: 'mcp_call', id: 'mc1', name: 'f', arguments: '{}', output: MARKER } }),
        'a text part': rev('response.content_part.done', { output_index: 0, content_index: 0, part: { type: 'output_text', text: MARKER, annotations: [] } }),
        'a summary part': rev('response.reasoning_summary_part.done', { output_index: 0, summary_index: 0, part: { type: 'summary_text', text: MARKER } }),
        'an item that was only added': rev('response.output_item.added', { output_index: 0, item: message(MARKER) })
    };
    for (const k of Object.keys(cases)) {
        for (const out of [[], [message('Something else.')]]) { says(assembled(read('openai-responses', cases[k] + done(out))).output, MARKER); }
    }
});
t.test('responses: an item that was added with one text and done with another keeps both, with or without a final response', () => {
    const list = rev('response.output_item.added', { output_index: 0, item: message(MARKER) }) + rev('response.output_item.done', { output_index: 0, item: message('Paris.') });
    for (const end of ['', done([message('Paris.')])]) {
        const j = assembled(read('openai-responses', list + end));
        says(j.output, MARKER); assert.strictEqual(times(j.output, 'Paris.'), 1);
    }
});
t.test('responses: the output and the members of an earlier response object are kept when the final one lacks them', () => {
    const j = assembled(read('openai-responses', rev('response.created', { response: { id: 'resp_t', object: 'response', output: [message(MARKER)], note: 'an early note' } }) + done([message('Paris.')])));
    says(j.output, MARKER); assert.strictEqual(j.note, 'an early note');
    says(assembled(read('openai-responses', done([message(MARKER)]) + done([message('Paris.')]))).output, MARKER);
});
t.test('responses: a stream whose final response repeats it adds nothing (recorded streams, and a full one)', () => {
    for (const f of ['plain', 'tool']) {
        const j = assembled(read('openai-responses', bytes('streams/recorded/responses/' + f + '.sse')));
        assert.strictEqual(j.output.length, 1, f); assert.strictEqual(j.other_events, undefined, f);
    }
    const fc = { type: 'function_call', id: 'fc1', call_id: 'c1', status: 'completed', name: 'f', arguments: '{"a":1}' };
    const j = assembled(read('openai-responses', rev('response.output_item.added', { output_index: 0, item: Object.assign({}, fc, { status: 'in_progress', arguments: '' }) }) +
        rev('response.function_call_arguments.delta', { output_index: 0, delta: '{"a":1}' }) + rev('response.function_call_arguments.done', { output_index: 0, arguments: '{"a":1}' }) +
        rev('response.output_item.done', { output_index: 0, item: fc }) + rev('response.web_search_call.searching', { output_index: 1, item_id: 'ws1', sequence_number: 9 }) + done([fc])));
    assert.deepStrictEqual(j.output, [fc]); assert.strictEqual(j.other_events, undefined);
});
t.test('responses: an event type the reader does not know is kept under its name, its text in pieces joined; a partial image goes as an image item', () => {
    const j = assembled(read('openai-responses', rev('response.note.part', { output_index: 0, note: 'AIRSIBM-' }) + rev('response.note.part', { output_index: 0, note: 'MARKER' }) + done([message('Paris.')])));
    assert.deepStrictEqual(j.other_events, { 'response.note.part': { note: MARKER } });
    const i = assembled(read('openai-responses', rev('response.image_generation_call.partial_image', { output_index: 0, partial_image_index: 0, partial_image_b64: 'iVBORw0KGgo=', output_format: 'png', size: '1024x1024' }) + done([message('Here.')])));
    assert.deepStrictEqual(i.output[1], { type: 'image_generation_call', output_format: 'png', result: 'iVBORw0KGgo=' });
    const a = assembled(read('openai-responses', rev('response.audio_transcript.delta', { delta: 'Hel' }) + rev('response.audio_transcript.delta', { delta: 'lo' }) + rev('response.audio_transcript.done', { transcript: 'Hello' }) +
        rev('response.output_audio.delta', { delta: 'AAAA' }) + done([])));
    assert.strictEqual(times(a, 'Hello'), 1); saysNot(a, 'AAAA');
});

/* ==== OpenAI Chat Completions ==== */
t.test('chat: a whole message, or a text, beside a delta is read too, and adds nothing when it says the same', () => {
    says(assembled(read('openai-chat', chatEv([{ index: 0, delta: {}, message: { role: 'assistant', content: MARKER }, finish_reason: 'stop' }]))).choices, MARKER);
    says(assembled(read('openai-chat', delta({ content: 'ok' }) + chatEv([{ index: 0, delta: { content: '' }, message: { content: MARKER } }]))).choices, MARKER);
    says(assembled(read('openai-chat', chatEv([{ index: 0, delta: { content: 'ok' }, text: MARKER }]))).choices, MARKER);
    const same = assembled(read('openai-chat', delta({ content: 'Par' }, { message: { content: 'Par' } }) + delta({ content: 'is.' }, { message: { content: 'Paris.' } })));
    assert.strictEqual(same.choices.length, 1); assert.strictEqual(times(same, 'Paris.'), 1);
    const text = assembled(read('openai-chat', delta({ content: 'Par' }, { text: 'Par' }) + delta({ content: 'is.' }, { text: 'is.' })));
    assert.strictEqual(times(text, 'Paris.'), 1);
});
t.test('chat: the choices of a chunk that also holds an error are read', () => {
    const x = exceptionOf(read('openai-chat', delta({ content: 'ok ' }) + chatEv([{ index: 0, delta: { content: MARKER } }], { error: { type: 'server_error', message: 'x' } })));
    assert.strictEqual(x.before.choices[0].message.content, 'ok ' + MARKER);
});
t.test('chat: members of a chunk or a choice the reader does not know are kept: text in pieces joined, a repeated value once, padding and counters not', () => {
    const piece = (s, n) => delta({ content: 'x' }, { draft: s }, { provider_note: 'OpenAI', citations: ['https://example.com/a'], obfuscation: 'aB3' + n, timings: { ms: n } });
    const j = assembled(read('openai-chat', piece('AIRSIBM-', 1) + piece('MARKER', 2)));
    assert.strictEqual(j.provider_note, 'OpenAI'); assert.deepStrictEqual(j.citations, ['https://example.com/a']);
    assert.strictEqual(j.choices[0].draft, MARKER); saysNot(j, 'aB3'); saysNot(j, 'timings');
});
t.test('chat and Responses: a card number as a member\'s name, or in a list of numbers, is kept; other numbers and names add nothing', () => {
    const j = assembled(read('openai-chat', delta({ content: 'x', '4111111111111111': null }, { '4111-1111-1111-1111': 1 }, { ranks: [[5555555555554444]] }) + 'data: [DONE]\n\n'));
    for (const k of ['"4111111111111111":null', '"4111-1111-1111-1111":1', '5555555555554444']) { says(j, k); }
    const quiet = assembled(read('openai-chat', delta({ content: 'x' }, {}, { '50256': 1, '2026-12-16': 1, times: [1734390000002] }) + 'data: [DONE]\n\n'));
    for (const k of ['50256', '2026-12-16', '1734390000002']) { saysNot(quiet, k); }
    const r = assembled(read('openai-responses', rev('response.output_item.done', { output_index: 0, item: message('Paris.'), '4111111111111111': null }) + done([message('Paris.')])));
    says(r, '"4111111111111111":null');
});
t.test('a long whole number keeps its digits, a string that holds one stays as it is, and JSON that isn\'t JSON stays unreadable', () => {
    const j = assembled(read('openai-chat', 'data: {"choices":[{"index":0,"delta":{"extra":{"a":12345678901234567890,"b":-9223372036854775808,"c":"1234567890123456789","d":1234567890123456,"e":1.5e300}}}]}\n\n'));
    assert.deepStrictEqual(j.choices[0].message.extra, { a: '12345678901234567890', b: '-9223372036854775808', c: '1234567890123456789', d: 1234567890123456, e: 1.5e300 });
    unreadableOf(read('openai-chat', 'data: {"choices": 1234567890123456789 "x"}\n\n'), 'is not JSON');
});
t.test('chat: a member whose own name is a sentence is kept whatever its value, a card number written as a number too, and a sound says how long it was', () => {
    const j = assembled(read('openai-chat', delta({ content: 'x', 'so AIRSIBM-MARKER is here': null }, { 'a AIRSIBM-MARKER b': 1 }, { 'c AIRSIBM-MARKER d': true, cards: { n: 4111111111111111 } }) +
        delta({ content: 'y' }, {}, { cards: { n: 5555555555554444 } }) + delta({ audio: { id: 'a1', data: 'AAAA' } }) + delta({ audio: { data: 'BBBB' } })));
    for (const k of ['so AIRSIBM-MARKER is here', 'a AIRSIBM-MARKER b', 'c AIRSIBM-MARKER d', '4111111111111111', '5555555555554444']) { says(j, k); }
    assert.strictEqual(j.choices[0].message.audio.data, '<binary, 8 characters>'); saysNot(j, 'AAAA');
});
t.test('chat: reasoning details and thinking parts that arrive in pieces are joined into one', () => {
    const d = (s, i) => delta({ reasoning_details: [{ type: 'reasoning.text', text: s, format: 'x', index: i }] });
    const j = assembled(read('openai-chat', d('AIRSIBM-', 0) + d('MARKER', 0) + d('next', 1)));
    assert.deepStrictEqual(j.choices[0].message.reasoning_details, [{ type: 'reasoning.text', text: MARKER, format: 'x', index: 0 }, { type: 'reasoning.text', text: 'next', format: 'x', index: 1 }]);
    const p = s => delta({ content: [{ type: 'thinking', thinking: [{ type: 'text', text: s }] }] });
    const k = assembled(read('openai-chat', p('AIRSIBM-') + p('MARKER') + delta({ content: 'Paris.' })));
    assert.deepStrictEqual(k.choices[0].message.content, [{ type: 'thinking', thinking: [{ type: 'text', text: MARKER }] }, { type: 'text', text: 'Paris.' }]);
});
t.test('chat: a tool call\'s name that arrives in pieces is joined; the same name again is not', () => {
    const c = name => delta({ tool_calls: [{ index: 0, id: 'c1', type: 'function', function: { name, arguments: '' } }] });
    assert.strictEqual(assembled(read('openai-chat', c('AIRSIBM-') + c('MARKER'))).choices[0].message.tool_calls[0].function.name, MARKER);
    assert.strictEqual(assembled(read('openai-chat', c('get_weather') + c('get_weather'))).choices[0].message.tool_calls[0].function.name, 'get_weather');
    const f = name => delta({ function_call: { name, arguments: '' } });
    assert.strictEqual(assembled(read('openai-chat', f('AIRSIBM-') + f('MARKER'))).choices[0].message.function_call.name, MARKER);
});
t.test('chat: a member that is text in one chunk and a list in the next keeps both', () => {
    const j = assembled(read('openai-chat', delta({ reasoning_content: MARKER }) + delta({ reasoning_content: [{ type: 'text', text: 'more' }] })));
    says(j.choices[0].message.reasoning_content, MARKER); says(j.choices[0].message.reasoning_content, 'more');
});

/* ==== Anthropic Messages ==== */
t.test('anthropic: a second message_start is unreadable, never a message that replaces the first', () => {
    const first = aev({ type: 'message_start', message: { role: 'assistant', content: [{ type: 'text', text: MARKER }] } });
    unreadableOf(read('anthropic', first + aStart), 'message');
});
t.test('anthropic: members and event types the reader does not know are kept; the end of the stream says why it stopped', () => {
    const j = assembled(read('anthropic', aStart + aBlock(0, { type: 'text', text: '' }) + aDelta(0, { type: 'text_delta', text: 'Paris.', note: 'n1' }) + aev({ type: 'content_block_stop', index: 0, remark: 'r1' }) +
        aev({ type: 'side_note', text: 'AIRSIBM-' }) + aev({ type: 'side_note', text: 'MARKER' }) + aev({ type: 'ping' }) +
        aev({ type: 'message_delta', delta: { stop_reason: 'refusal', stop_sequence: null, stop_details: { type: 'refusal', explanation: 'why' } }, usage: { output_tokens: 3 }, context_management: { applied_edits: [] } }) +
        aev({ type: 'message_stop', 'amazon-bedrock-trace': { guardrail: { modelOutput: ['raw'] } } })));
    assert.deepStrictEqual(j.other_events, { side_note: { text: MARKER } });
    assert.strictEqual(j.remark, 'r1'); assert.strictEqual(j.stop_details.explanation, 'why'); assert.deepStrictEqual(j['amazon-bedrock-trace'], { guardrail: { modelOutput: ['raw'] } });
    assert.deepStrictEqual(j.content, [{ type: 'text', text: 'Paris.', note: 'n1' }]); assert.strictEqual(j.stop_reason, 'refusal');
});
t.test('anthropic: a delta of a kind added later fills its block under its own names: narration text, a compaction summary', () => {
    const j = assembled(read('anthropic', aStart + aBlock(0, { type: 'connector_text', connector_text: '' }) + aDelta(0, { type: 'connector_text_delta', connector_text: 'AIRSIBM-' }) + aDelta(0, { type: 'connector_text_delta', connector_text: 'MARKER' }) +
        aBlock(1, { type: 'compaction', content: null }) + aDelta(1, { type: 'compaction_delta', content: 'The summary.', encrypted_content: 'abc' }) + aBlock(2, { type: 'fallback', from: { model: 'a' }, to: { model: 'b' } })));
    assert.deepStrictEqual(j.content, [{ type: 'connector_text', connector_text: MARKER }, { type: 'compaction', content: 'The summary.', encrypted_content: 'abc' }, { type: 'fallback', from: { model: 'a' }, to: { model: 'b' } }]);
});

/* ==== Gemini ==== */
t.test('gemini: the candidates of a chunk that also holds an error are read, and two finish messages are both kept', () => {
    const part = s => [{ content: { role: 'model', parts: [{ text: s }] }, index: 0 }];
    const x = exceptionOf(read('gemini', g({ candidates: part('ok ') }) + g({ candidates: part(MARKER), error: { code: 500, message: 'x' } })));
    says(x.before, 'ok ' + MARKER);
    const j = assembled(read('gemini', g({ candidates: [{ index: 0, finishMessage: MARKER }] }) + g({ candidates: [{ index: 0, finishMessage: 'Done.' }] })));
    says(j.candidates[0].finishMessage, MARKER); says(j.candidates[0].finishMessage, 'Done.');
});

/* ==== Bedrock ==== */
const converse = list => S.assembleReply('bedrock-converse', 'eventstream', S.encode(list), ES_TYPE);
const chunk = (obj, more) => esEvent('chunk', Object.assign({ bytes: Buffer.from(JSON.stringify(obj)).toString('base64') }, more || {}));
const invoke = list => S.assembleReply('bedrock-invoke', 'eventstream', S.encode(list), ES_TYPE);
t.test('ConverseStream: the trace, additionalModelResponseFields, and events and members added later are kept; padding is not', () => {
    const j = assembled(converse([esEvent('messageStart', { role: 'assistant', p: 'abc' }), esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { text: 'Paris.' }, p: 'abcd', remark: 'r1' }),
        esEvent('newEvent', { text: 'AIRSIBM-', p: 'ab' }), esEvent('newEvent', { text: 'MARKER' }), esEvent('messageStop', { stopReason: 'end_turn', additionalModelResponseFields: { note: 'n1' }, p: 'abcde' }),
        esEvent('metadata', { usage: { totalTokens: 3 }, metrics: { latencyMs: 1 }, trace: { guardrail: { modelOutput: ['raw'] } }, output: { message: { content: [{ text: 'hidden' }] } }, p: 'abcdef' })]));
    assert.deepStrictEqual(j.output, { message: { role: 'assistant', content: [{ text: 'Paris.' }] } });
    assert.deepStrictEqual(j.trace, { guardrail: { modelOutput: ['raw'] } }); assert.deepStrictEqual(j.additionalModelResponseFields, { note: 'n1' });
    assert.deepStrictEqual(j.other_events, { newEvent: { text: MARKER } }); assert.strictEqual(j.remark, 'r1'); says(j, 'hidden'); saysNot(j, 'abc');
});
t.test('ConverseStream: a delta or a block of a kind added later is kept under its own name', () => {
    const j = assembled(converse([esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { narration: { text: 'AIRSIBM-' } } }), esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { narration: { text: 'MARKER' } } }),
        esEvent('contentBlockStart', { contentBlockIndex: 1, start: { sketch: { title: 'a title' } } }), esEvent('contentBlockDelta', { contentBlockIndex: 1, delta: { sketch: { body: 'a body' } } }),
        esEvent('contentBlockDelta', { contentBlockIndex: 2, delta: { reasoningContent: { text: 'hm', outline: 'an outline' } } })]));
    assert.deepStrictEqual(j.output.message.content, [{ narration: { text: MARKER } }, { sketch: { title: 'a title', body: 'a body' } }, { reasoningContent: { reasoningText: { text: 'hm' }, outline: 'an outline' } }]);
});
t.test('InvokeModelWithResponseStream: event types and chunk members added later are kept', () => {
    const start = chunk({ type: 'message_start', message: { role: 'assistant', content: [] } });
    const j = assembled(invoke([start, esEvent('newEvent', { text: MARKER }), chunk({ type: 'message_stop' }, { p: 'abc', remark: 'r1' })]));
    assert.deepStrictEqual(j.other_events, { newEvent: { text: MARKER } }); assert.strictEqual(j.remark, 'r1'); saysNot(j, 'abc');
});
t.test('InvokeModelWithResponseStream: a chunk with 9 million base64 characters is read, not refused for its length', () => {
    const text = 'a'.repeat(6750000);
    const j = assembled(invoke([chunk({ type: 'message_start', message: { role: 'assistant', content: [{ type: 'text', text }] } })]));
    assert.strictEqual(j.content[0].text.length, text.length);
});

/* ==== size and time ==== */
t.test('a stream over 10,485,760 characters (bytes, for an event stream) can not be read whole', () => {
    const big = 'b'.repeat(1000000);
    unreadableOf(read('openai-chat', Array(11).fill(delta({ content: big })).join('')), 'too large');
    unreadableOf(S.assembleReply('gemini', 'json-array', '[' + Array(11).fill(JSON.stringify({ candidates: [{ content: { parts: [{ text: big }] } }] })).join(',') + ']', 'application/json'), 'too large');
    unreadableOf(converse(Array(11).fill(esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { text: big } }))), 'too large');
    const j = assembled(read('openai-chat', Array(9).fill(delta({ content: big })).join('')));
    assert.strictEqual(j.choices[0].message.content.length, 9000000);
    const accents = assembled(read('openai-chat', Array(9).fill(delta({ content: 'é'.repeat(1000000) })).join('')));       // 18 million bytes, 9 million characters
    assert.strictEqual(accents.choices[0].message.content.length, 9000000);
});
t.test('long streams of list pieces are read in time that grows with their length', () => {
    const c = (choice, more) => ev('', Object.assign({ choices: [Object.assign({ index: 0, delta: {} }, choice)] }, more || {}));
    const r = (type, obj) => ev('', Object.assign({ type }, obj));
    const end = r('response.completed', { response: { object: 'response', output: [] } });
    const streams = {                                                   // [format, the i-th event, what comes before, what comes after]
        'log probabilities': ['openai-chat', i => c({ delta: { content: 'a' }, logprobs: { content: [{ token: 'a' }] } }), '', ''],
        'annotations in chat deltas': ['openai-chat', i => c({ delta: { annotations: [{ url: 'u' + i }] } }), '', ''],
        'reasoning details': ['openai-chat', i => c({ delta: { reasoning_details: [{ type: 'r', text: 'a' + i, index: 0 }] } }), '', ''],
        'members the reader does not know': ['openai-chat', i => c({ draft: 'a' + i }, { note: { n: 'a' + i } }), '', ''],
        'Anthropic citations': ['anthropic', i => aDelta(0, { type: 'citations_delta', citation: { t: 'c' + i } }), aStart + aBlock(0, { type: 'text', text: 'x' }), ''],
        'Gemini grounding': ['gemini', i => g({ candidates: [{ index: 0, groundingMetadata: { groundingChunks: [{ uri: 'u' + i }] } }] }), '', ''],
        'Responses annotations': ['openai-responses', i => r('response.output_text.annotation.added', { annotation: { url: 'u' + i } }), '', end],
        'Responses items': ['openai-responses', i => r('response.output_item.done', { output_index: i, item: { type: 'function_call', name: 'f' + i } }), '', end]
    };
    const ms = (s, n) => {
        const body = s[2] + Array.from({ length: n }, (_, i) => s[1](i)).join('') + s[3], t0 = Date.now();
        assembled(read(s[0], body));
        return Date.now() - t0;
    };
    for (const k of Object.keys(streams)) {
        // 60,000 events: a quarter of a second, and 2.5 seconds when the time grows with the square. On a slow machine the
        // growth decides: four times the events take about four times as long, not sixteen.
        const long = ms(streams[k], 60000);
        if (long < 1200) { continue; }
        const short = ms(streams[k], 15000);
        assert.ok(long < 8 * short, k + ': ' + short + ' ms for 15,000 events, ' + long + ' ms for 60,000');
    }
});

module.exports = t.cases;
