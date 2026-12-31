'use strict';
/*
 * A key named twice in one JSON object of a stream. JSON.parse keeps the last copy, so with the core's
 * duplicate-key walker passed in ({duplicateKey}), each SSE event, event-stream frame payload, InvokeModel chunk and
 * Gemini array is checked before it is read, and such a stream is unreadable. So is a tool input whose pieces, joined,
 * name a key twice (no single event does). Without the walker it reads as before.
 */
const path = require('path');
const { S, assert, suite, ES_TYPE, SSE_TYPE, MARKER, CARD, ROOT, esEvent, ev, assembled, unreadableOf } = require('./_lib');
const core = require(path.join(ROOT, 'src', 'gatewayscript', 'airs-core.js'));
const t = suite();
const DUP = { duplicateKey: core.lib.duplicateKey };
const raw = (type, payloadText) => ({ headers: { ':event-type': type, ':content-type': 'application/json', ':message-type': 'event' }, payload: payloadText });

const chatEvents = dupText =>
    ev('', { id: 'c1', object: 'chat.completion.chunk', model: 'm', choices: [{ index: 0, delta: { role: 'assistant', content: 'Hello ' } }] }) +
    ev('', dupText) +
    ev('', '[DONE]');
const DUP_CHUNK = '{"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"content":"' + MARKER + ' card ' + CARD + '","content":"fine"}}]}';

t.test('SSE: an event that names a key twice makes the stream unreadable, naming the event', () => {
    unreadableOf(S.assembleReply('openai-chat', 'sse', Buffer.from(chatEvents(DUP_CHUNK)), SSE_TYPE, DUP), 'event 1 has duplicate JSON keys');
});
t.test('SSE: without the walker the same stream reads, last copy kept (as before)', () => {
    const j = assembled(S.assembleReply('openai-chat', 'sse', Buffer.from(chatEvents(DUP_CHUNK)), SSE_TYPE));
    assert.strictEqual(j.choices[0].message.content, 'Hello fine');
});
t.test('SSE: a stream with no repeated key reads the same with the walker', () => {
    const ok = chatEvents('{"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"content":"world"}}]}');
    assert.strictEqual(assembled(S.assembleReply('openai-chat', 'sse', Buffer.from(ok), SSE_TYPE, DUP)).choices[0].message.content, 'Hello world');
});
t.test('Event stream: a frame payload that names a key twice is unreadable (ConverseStream)', () => {
    const b = S.encode([esEvent('messageStart', { role: 'assistant' }),
                        raw('contentBlockDelta', '{"contentBlockIndex":0,"delta":{"text":"' + MARKER + '","text":"fine"}}'),
                        esEvent('contentBlockStop', { contentBlockIndex: 0 }), esEvent('messageStop', { stopReason: 'end_turn' })]);
    unreadableOf(S.assembleReply('bedrock-converse', 'eventstream', b, ES_TYPE, DUP), 'the payload of frame 1 (contentBlockDelta) has duplicate JSON keys');
});
t.test('Event stream: an InvokeModel chunk whose bytes name a key twice is unreadable', () => {
    const start = { type: 'message_start', message: { id: 'msg_t', type: 'message', role: 'assistant', model: 'lab', content: [], usage: { input_tokens: 1, output_tokens: 1 } } };
    const chunk = text => esEvent('chunk', { bytes: Buffer.from(text).toString('base64') });
    const b = S.encode([chunk(JSON.stringify(start)),
                        chunk('{"type":"content_block_start","index":0,"index":1,"content_block":{"type":"text","text":""}}')]);
    unreadableOf(S.assembleReply('bedrock-invoke', 'eventstream', b, ES_TYPE, DUP), 'chunk frame 1: its bytes has duplicate JSON keys');
});
t.test('Gemini as a JSON array: a repeated key anywhere in it is unreadable', () => {
    const arr = '[{"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"' + MARKER + '","text":"fine"}]}}]}]';
    unreadableOf(S.assembleReply('gemini', 'json-array', Buffer.from(arr), 'application/json', DUP), 'the reply has duplicate JSON keys');
});
t.test('The walker is used for that one call only: the next call without it reads the stream', () => {
    unreadableOf(S.assembleReply('openai-chat', 'sse', Buffer.from(chatEvents(DUP_CHUNK)), SSE_TYPE, DUP), 'duplicate JSON keys');
    assembled(S.assembleReply('openai-chat', 'sse', Buffer.from(chatEvents(DUP_CHUNK)), SSE_TYPE));
});

// A tool input that arrives in pieces: no one event names the key twice, the joined input does.
const PIECES = ['{"path":"', MARKER + ' ' + CARD, '","path":"/tmp/notes.txt"}'];
const aev = obj => ev(obj.type, obj);
const anthropicTool = () =>
    aev({ type: 'message_start', message: { id: 'msg_t', type: 'message', role: 'assistant', model: 'm', content: [], usage: { input_tokens: 1, output_tokens: 1 } } }) +
    aev({ type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'tu1', name: 'read_file', input: {} } }) +
    PIECES.map(pj => aev({ type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: pj } })).join('') +
    aev({ type: 'content_block_stop', index: 0 }) + aev({ type: 'message_stop' });
t.test('Anthropic SSE: a tool input whose pieces, joined, name a key twice is unreadable', () => {
    unreadableOf(S.assembleReply('anthropic', 'sse', Buffer.from(anthropicTool()), SSE_TYPE, DUP), 'the tool input of content block 0 has duplicate JSON keys');
    // without the walker: the last copy, as before
    assert.deepStrictEqual(assembled(S.assembleReply('anthropic', 'sse', Buffer.from(anthropicTool()), SSE_TYPE)).content[0].input, { path: '/tmp/notes.txt' });
});
t.test('InvokeModel stream: the same tool input in chunk frames is unreadable', () => {
    const chunk = o => esEvent('chunk', { bytes: Buffer.from(JSON.stringify(o)).toString('base64') });
    const b = S.encode([chunk({ type: 'message_start', message: { id: 'msg_t', type: 'message', role: 'assistant', model: 'lab', content: [], usage: { input_tokens: 1, output_tokens: 1 } } }),
                        chunk({ type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'tu1', name: 'read_file', input: {} } })]
        .concat(PIECES.map(pj => chunk({ type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: pj } })))
        .concat([chunk({ type: 'content_block_stop', index: 0 }), chunk({ type: 'message_stop' })]));
    unreadableOf(S.assembleReply('bedrock-invoke', 'eventstream', b, ES_TYPE, DUP), 'the tool input of content block 0 has duplicate JSON keys');
});
t.test('ConverseStream: a toolUse input whose pieces, joined, name a key twice is unreadable', () => {
    const b = S.encode([esEvent('messageStart', { role: 'assistant' }),
                        esEvent('contentBlockStart', { contentBlockIndex: 0, start: { toolUse: { toolUseId: 'tu1', name: 'read_file' } } })]
        .concat(PIECES.map(pj => esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { toolUse: { input: pj } } })))
        .concat([esEvent('contentBlockStop', { contentBlockIndex: 0 }), esEvent('messageStop', { stopReason: 'tool_use' })]));
    unreadableOf(S.assembleReply('bedrock-converse', 'eventstream', b, ES_TYPE, DUP), 'the toolUse input of content block 0 has duplicate JSON keys');
    assert.deepStrictEqual(assembled(S.assembleReply('bedrock-converse', 'eventstream', b, ES_TYPE)).output.message.content[0].toolUse.input, { path: '/tmp/notes.txt' });
});

// Names that differ only by letter case are duplicates too: a Go or ASP.NET client matches member names without case and
// keeps the later member. They fold as such clients fold them: ASCII case, U+017F to s, U+212A to k, U+0131 and U+0130 to i.
const FOLD_CHUNK = '{"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"content":"hello","Content":"' + MARKER + ' card ' + CARD + '"}}]}';
t.test('SSE: an event whose names differ only by case (content, Content) is unreadable too', () => {
    unreadableOf(S.assembleReply('openai-chat', 'sse', Buffer.from(chatEvents(FOLD_CHUNK)), SSE_TYPE, DUP), 'event 1 has duplicate JSON keys');
    // without the walker it reads as before: the unknown member is kept beside content
    assert.strictEqual(assembled(S.assembleReply('openai-chat', 'sse', Buffer.from(chatEvents(FOLD_CHUNK)), SSE_TYPE)).choices[0].message.content, 'Hello hello');
});
t.test('Event stream: a ConverseStream frame payload naming delta and Delta (or text and Text) is unreadable', () => {
    const frames = payload => S.encode([esEvent('messageStart', { role: 'assistant' }), raw('contentBlockDelta', payload),
                                        esEvent('contentBlockStop', { contentBlockIndex: 0 }), esEvent('messageStop', { stopReason: 'end_turn' })]);
    const delta2 = frames('{"contentBlockIndex":0,"delta":{"text":"hello"},"Delta":{"text":"' + MARKER + '"}}');
    unreadableOf(S.assembleReply('bedrock-converse', 'eventstream', delta2, ES_TYPE, DUP), 'the payload of frame 1 (contentBlockDelta) has duplicate JSON keys');
    unreadableOf(S.assembleReply('bedrock-converse', 'eventstream', frames('{"contentBlockIndex":0,"delta":{"text":"hello","Text":"' + MARKER + '"}}'), ES_TYPE, DUP),
                 'the payload of frame 1 (contentBlockDelta) has duplicate JSON keys');
    // without the walker the reader keeps delta and never reads Delta
    assert.strictEqual(assembled(S.assembleReply('bedrock-converse', 'eventstream', delta2, ES_TYPE)).output.message.content[0].text, 'hello');
});
t.test('Event stream: an InvokeModel chunk naming index and \\u0130ndex (U+0130 folds to i) is unreadable', () => {
    const start = { type: 'message_start', message: { id: 'msg_t', type: 'message', role: 'assistant', model: 'lab', content: [], usage: { input_tokens: 1, output_tokens: 1 } } };
    const chunk = text => esEvent('chunk', { bytes: Buffer.from(text).toString('base64') });
    const b = S.encode([chunk(JSON.stringify(start)),
                        chunk('{"type":"content_block_start","index":0,"\u0130ndex":1,"content_block":{"type":"text","text":""}}')]);
    unreadableOf(S.assembleReply('bedrock-invoke', 'eventstream', b, ES_TYPE, DUP), 'chunk frame 1: its bytes has duplicate JSON keys');
});
t.test('Gemini as a JSON array: text and TEXT in one part is unreadable', () => {
    const arr = '[{"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"hello","TEXT":"' + MARKER + '"}]}}]}]';
    unreadableOf(S.assembleReply('gemini', 'json-array', Buffer.from(arr), 'application/json', DUP), 'the reply has duplicate JSON keys');
});
t.test('A tool input whose pieces, joined, name a key and its case variant is unreadable (Anthropic SSE path and Path; ConverseStream key and \\u212aey)', () => {
    const pieces = ['{"path":"/tmp/notes.txt","Pa', 'th":"', MARKER + ' ' + CARD + '"}'];
    const sse = aev({ type: 'message_start', message: { id: 'msg_t', type: 'message', role: 'assistant', model: 'm', content: [], usage: { input_tokens: 1, output_tokens: 1 } } }) +
        aev({ type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'tu1', name: 'read_file', input: {} } }) +
        pieces.map(pj => aev({ type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: pj } })).join('') +
        aev({ type: 'content_block_stop', index: 0 }) + aev({ type: 'message_stop' });
    unreadableOf(S.assembleReply('anthropic', 'sse', Buffer.from(sse), SSE_TYPE, DUP), 'the tool input of content block 0 has duplicate JSON keys');
    const kelvin = ['{"key":"a","\u212A', 'ey":"', MARKER + '"}'];
    const b = S.encode([esEvent('messageStart', { role: 'assistant' }),
                        esEvent('contentBlockStart', { contentBlockIndex: 0, start: { toolUse: { toolUseId: 'tu1', name: 'read_file' } } })]
        .concat(kelvin.map(pj => esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { toolUse: { input: pj } } })))
        .concat([esEvent('contentBlockStop', { contentBlockIndex: 0 }), esEvent('messageStop', { stopReason: 'tool_use' })]));
    unreadableOf(S.assembleReply('bedrock-converse', 'eventstream', b, ES_TYPE, DUP), 'the toolUse input of content block 0 has duplicate JSON keys');
});
t.test('Names that differ by more than ASCII case or those four letters stay distinct: the stream reads with the walker', () => {
    const ok = chatEvents('{"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"content":"world","\u00E9":"a","\u00C9":"b"}}]}');
    assert.strictEqual(assembled(S.assembleReply('openai-chat', 'sse', Buffer.from(ok), SSE_TYPE, DUP)).choices[0].message.content, 'Hello world');
});
t.test('A tool input cut short (not JSON) is kept as its text with the walker too', () => {
    const b = S.encode([esEvent('messageStart', { role: 'assistant' }),
                        esEvent('contentBlockStart', { contentBlockIndex: 0, start: { toolUse: { toolUseId: 'tu1', name: 'read_file' } } }),
                        esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { toolUse: { input: '{"path":"' + MARKER + ', cut sh' } } })]);
    assert.strictEqual(assembled(S.assembleReply('bedrock-converse', 'eventstream', b, ES_TYPE, DUP)).output.message.content[0].toolUse.input, '{"path":"' + MARKER + ', cut sh');
});

module.exports = t.cases;
