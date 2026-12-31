'use strict';
/*
 * A member the stream readers look up, present in an event only in another letter case. A client that matches names
 * without case (Go's encoding/json, ASP.NET's case-insensitive binding) reads Choices as choices and Delta as delta, so
 * such a stream is unreadable: the reason names the event and the member. The fold is airs-core.js's (ASCII letters to
 * lower case, U+017F to s, U+212A to k, U+0130 and U+0131 to i). It needs no walker passed in: the readers check the names
 * they read themselves. Names the readers don't look up (an unknown chunk member) are kept, as before.
 */
const path = require('path');
const { S, assert, suite, ES_TYPE, SSE_TYPE, MARKER, CARD, ROOT, esEvent, ev, assembled, unreadableOf } = require('./_lib');
const core = require(path.join(ROOT, 'src', 'gatewayscript', 'airs-core.js'));
const t = suite();
const DUP = { duplicateKey: core.lib.duplicateKey };
const B = MARKER + ' card ' + CARD;
const CASE = 'a member name differs only in letter case: ';
const raw = (type, payloadText) => ({ headers: { ':event-type': type, ':content-type': 'application/json', ':message-type': 'event' }, payload: payloadText });
// Both with the core's walker and without it: the letter-case rule is the stream readers' own.
function unreadableBoth(format, kind, bytes, ctype, part) {
    unreadableOf(S.assembleReply(format, kind, bytes, ctype, DUP), part);
    unreadableOf(S.assembleReply(format, kind, bytes, ctype), part);
}

/* ---- OpenAI Chat Completions ---------------------------------------------------------------------------------------- */
const chat = second => Buffer.from(
    ev('', { id: 'c1', object: 'chat.completion.chunk', model: 'm', choices: [{ index: 0, delta: { role: 'assistant', content: 'Hello ' } }] }) +
    ev('', second) + ev('', '[DONE]'));
t.test('Chat SSE: a chunk whose choices is spelled Choices is unreadable (before: the chunk was skipped, its text never read)', () => {
    unreadableBoth('openai-chat', 'sse', chat('{"id":"c1","object":"chat.completion.chunk","Choices":[{"index":0,"delta":{"content":"' + B + '"}}]}'), SSE_TYPE, 'event 1: ' + CASE + 'Choices');
});
t.test('Chat SSE: a choice whose delta is spelled Delta, and a delta whose content is spelled Content, are unreadable', () => {
    unreadableBoth('openai-chat', 'sse', chat('{"id":"c1","choices":[{"index":0,"Delta":{"content":"' + B + '"}}]}'), SSE_TYPE, 'event 1: ' + CASE + 'Delta');
    unreadableBoth('openai-chat', 'sse', chat('{"id":"c1","choices":[{"index":0,"delta":{"Content":"' + B + '"}}]}'), SSE_TYPE, 'event 1: ' + CASE + 'Content');
    unreadableBoth('openai-chat', 'sse', chat('{"id":"c1","choices":[{"INDEX":0,"delta":{"content":"x"}}]}'), SSE_TYPE, 'event 1: ' + CASE + 'INDEX');
    unreadableBoth('openai-chat', 'sse', chat('{"id":"c1","Error":{"message":"x"}}'), SSE_TYPE, 'event 1: ' + CASE + 'Error');
});
t.test('Chat SSE: tool call members (Function, a function\'s Name) and audio\'s Transcript are read by name too', () => {
    unreadableBoth('openai-chat', 'sse', chat('{"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"t","type":"function","Function":{"name":"f","arguments":"' + B + '"}}]}}]}'),
                   SSE_TYPE, 'event 1: ' + CASE + 'Function');
    unreadableBoth('openai-chat', 'sse', chat('{"id":"c1","choices":[{"index":0,"delta":{"function_call":{"NAME":"f","arguments":"x"}}}]}'), SSE_TYPE, 'event 1: ' + CASE + 'NAME');
    unreadableBoth('openai-chat', 'sse', chat('{"id":"c1","choices":[{"index":0,"delta":{"audio":{"id":"a","Transcript":"' + B + '"}}}]}'), SSE_TYPE, 'event 1: ' + CASE + 'Transcript');
});

/* ---- Anthropic Messages (SSE, and InvokeModel's chunk frames) ---------------------------------------------------------- */
const aev = obj => ev(obj.type || obj.Type, obj);
const START = { type: 'message_start', message: { id: 'msg_t', type: 'message', role: 'assistant', model: 'm', content: [], usage: { input_tokens: 1, output_tokens: 1 } } };
const anth = (...events) => Buffer.from(aev(START) + aev({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }) +
    events.map(e => (typeof e === 'string' ? ev('content_block_delta', e) : aev(e))).join('') + aev({ type: 'message_stop' }));
t.test('Anthropic SSE: a delta\'s Text, a citations_delta\'s Citation, a message_delta\'s Delta and an event\'s Type are unreadable', () => {
    unreadableBoth('anthropic', 'sse', anth('{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","Text":"' + B + '"}}'), SSE_TYPE, 'event 2: ' + CASE + 'Text');
    unreadableBoth('anthropic', 'sse', anth('{"type":"content_block_delta","index":0,"delta":{"type":"citations_delta","Citation":{"type":"char_location","cited_text":"' + B + '"}}}'),
                   SSE_TYPE, 'event 2: ' + CASE + 'Citation');
    unreadableBoth('anthropic', 'sse', anth({ type: 'message_delta', Delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 1 } }), SSE_TYPE, 'event 2: ' + CASE + 'Delta');
    unreadableBoth('anthropic', 'sse', anth('{"Type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"' + B + '"}}'), SSE_TYPE, 'event 2: ' + CASE + 'Type');
    unreadableBoth('anthropic', 'sse', anth('{"type":"content_block_delta","index":0,"DELTA":{"type":"text_delta","text":"' + B + '"}}'), SSE_TYPE, 'event 2: ' + CASE + 'DELTA');
});
t.test('Anthropic SSE: a thinking delta spelled with the Kelvin sign (U+212A folds to k) is unreadable', () => {
    const b = Buffer.from(aev(START) + aev({ type: 'content_block_start', index: 0, content_block: { type: 'thinking', thinking: '' } }) +
        ev('content_block_delta', '{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thin\u212Aing":"' + B + '"}}') + aev({ type: 'message_stop' }));
    const r = unreadableOf(S.assembleReply('anthropic', 'sse', b, SSE_TYPE, DUP), 'event 2: ' + CASE);
    assert.ok(r.indexOf('thin\\u212aing') > 0, r);
});
t.test('InvokeModel stream: a chunk whose bytes is spelled Bytes, and an Anthropic event inside with a Text delta, are unreadable', () => {
    const chunk = o => esEvent('chunk', { bytes: Buffer.from(JSON.stringify(o)).toString('base64') });
    const b1 = S.encode([chunk(START), { headers: { ':event-type': 'chunk', ':content-type': 'application/json', ':message-type': 'event' },
                                         payload: JSON.stringify({ Bytes: Buffer.from('{"type":"message_stop"}').toString('base64') }) }]);
    unreadableBoth('bedrock-invoke', 'eventstream', b1, ES_TYPE, 'chunk frame 1: ' + CASE + 'Bytes');
    const b2 = S.encode([chunk(START), chunk({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }),
                         chunk({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', Text: B } })]);
    unreadableBoth('bedrock-invoke', 'eventstream', b2, ES_TYPE, 'chunk frame 2: ' + CASE + 'Text');
});

/* ---- Gemini (SSE and the JSON array) -------------------------------------------------------------------------------- */
t.test('Gemini: a chunk\'s Candidates, a candidate\'s Content, a content\'s Parts (and part\u017F, U+017F) are unreadable, in SSE and in the JSON array', () => {
    const rows = [['{"Candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"' + B + '"}]}}]}', 'Candidates'],
                  ['{"candidates":[{"index":0,"Content":{"role":"model","parts":[{"text":"' + B + '"}]}}]}', 'Content'],
                  ['{"candidates":[{"index":0,"content":{"role":"model","Parts":[{"text":"' + B + '"}]}}]}', 'Parts'],
                  ['{"candidates":[{"index":0,"content":{"role":"model","parts":[{"Text":"' + B + '"}]}}]}', 'Text'],
                  ['{"candidates":[{"index":0,"content":{"role":"model","part\u017F":[{"text":"' + B + '"}]}}]}', 'part\\u017f']];
    const first = '{"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"Hello "}]}}]}';
    rows.forEach(([chunk, name]) => {
        const sse = Buffer.from('data: ' + first + '\n\ndata: ' + chunk + '\n\n');
        const r1 = unreadableOf(S.assembleReply('gemini', 'sse', sse, SSE_TYPE, DUP), CASE);
        assert.ok(r1.indexOf('event 1: ' + CASE + name) === 0, r1);
        const r2 = unreadableOf(S.assembleReply('gemini', 'json-array', Buffer.from('[' + first + ',' + chunk + ']'), 'application/json'), CASE);
        assert.ok(r2.indexOf('chunk 1: ' + CASE + name) === 0, r2);
    });
});

/* ---- OpenAI Responses ------------------------------------------------------------------------------------------------- */
t.test('Responses SSE: an event\'s Type, Delta, Annotation and output_\u0131ndex (U+0131 folds to i) are unreadable', () => {
    const resp = e => Buffer.from(ev('response.created', { type: 'response.created', response: { id: 'r', object: 'response', status: 'in_progress', output: [] } }) + ev(e[0], e[1]));
    unreadableBoth('openai-responses', 'sse', resp(['response.output_text.delta', '{"Type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"' + B + '"}']),
                   SSE_TYPE, 'event 1: ' + CASE + 'Type');
    unreadableBoth('openai-responses', 'sse', resp(['response.output_text.delta', '{"type":"response.output_text.delta","output_index":0,"content_index":0,"Delta":"' + B + '"}']),
                   SSE_TYPE, 'event 1: ' + CASE + 'Delta');
    unreadableBoth('openai-responses', 'sse', resp(['response.output_text.annotation.added', '{"type":"response.output_text.annotation.added","output_index":0,"content_index":0,"Annotation":{"type":"url_citation","title":"' + B + '"}}']),
                   SSE_TYPE, 'event 1: ' + CASE + 'Annotation');
    const r = unreadableOf(S.assembleReply('openai-responses', 'sse', resp(['response.output_text.delta', '{"type":"response.output_text.delta","output_\u0131ndex":3,"content_index":0,"delta":"' + B + '"}']), SSE_TYPE, DUP), CASE);
    assert.ok(r.indexOf('output_\\u0131ndex') > 0, r);
});

/* ---- Bedrock ConverseStream ------------------------------------------------------------------------------------------- */
const conv = (...frames) => S.encode([esEvent('messageStart', { role: 'assistant' })].concat(frames).concat([esEvent('messageStop', { stopReason: 'end_turn' })]));
t.test('ConverseStream: a delta\'s Text, a toolUse delta\'s Input, an image delta\'s Source, a frame\'s Delta and contentBlock\u0130ndex (U+0130) are unreadable', () => {
    unreadableBoth('bedrock-converse', 'eventstream', conv(raw('contentBlockDelta', '{"contentBlockIndex":0,"delta":{"Text":"' + B + '"}}')), ES_TYPE, 'frame 1 (contentBlockDelta): ' + CASE + 'Text');
    unreadableBoth('bedrock-converse', 'eventstream', conv(esEvent('contentBlockStart', { contentBlockIndex: 0, start: { toolUse: { toolUseId: 't', name: 'f' } } }),
                                                           raw('contentBlockDelta', '{"contentBlockIndex":0,"delta":{"toolUse":{"Input":"{\\"x\\":\\"' + B + '\\"}"}}}')),
                   ES_TYPE, 'frame 2 (contentBlockDelta): ' + CASE + 'Input');
    unreadableBoth('bedrock-converse', 'eventstream', conv(esEvent('contentBlockStart', { contentBlockIndex: 0, start: { image: { format: 'png' } } }),
                                                           raw('contentBlockDelta', '{"contentBlockIndex":0,"delta":{"image":{"Source":{"bytes":"' + Buffer.from(B).toString('base64') + '"}}}}')),
                   ES_TYPE, 'frame 2 (contentBlockDelta): ' + CASE + 'Source');
    unreadableBoth('bedrock-converse', 'eventstream', conv(raw('contentBlockDelta', '{"contentBlockIndex":0,"Delta":{"text":"' + B + '"}}')), ES_TYPE, 'frame 1 (contentBlockDelta): ' + CASE + 'Delta');
    const r = unreadableOf(S.assembleReply('bedrock-converse', 'eventstream', conv(raw('contentBlockDelta', '{"contentBlock\u0130ndex":0,"delta":{"text":"' + B + '"}}')), ES_TYPE, DUP), CASE);
    assert.ok(r.indexOf('contentBlock\\u0130ndex') > 0, r);
    unreadableBoth('bedrock-converse', 'eventstream', S.encode([raw('messageStart', '{"Role":"assistant"}')]), ES_TYPE, 'frame 0 (messageStart): ' + CASE + 'Role');
    unreadableBoth('bedrock-converse', 'eventstream', conv(raw('metadata', '{"usage":{"inputTokens":1},"Output":{"message":{"role":"assistant","content":[{"text":"' + B + '"}]}}}')),
                   ES_TYPE, 'frame 1 (metadata): ' + CASE + 'Output');
});

/* ---- what stays as it was ------------------------------------------------------------------------------------------------- */
t.test('Members the readers don\'t look up are kept as before; recorded-shape streams read the same', () => {
    const ok = chat('{"id":"c1","object":"chat.completion.chunk","obfuscation":"Xy","choices":[{"index":0,"delta":{"content":"world","reasoning":"r"},"finish_reason":"stop"}]}');
    const j = assembled(S.assembleReply('openai-chat', 'sse', ok, SSE_TYPE, DUP));
    assert.strictEqual(j.choices[0].message.content, 'Hello world');
    assert.strictEqual(j.choices[0].message.reasoning, 'r');
    const c = assembled(S.assembleReply('bedrock-converse', 'eventstream',
        conv(esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { text: 'hi' } }), esEvent('metadata', { usage: { inputTokens: 1 }, metrics: { latencyMs: 1 }, p: 'abc' })), ES_TYPE, DUP));
    assert.strictEqual(c.output.message.content[0].text, 'hi');
});
t.test('The stream codec folds names exactly as the core does, for every UTF-16 code unit', () => {
    const fs = S.foldName, fc = core.lib.foldName;
    assert.strictEqual(typeof fs, 'function', 'airs-streams.js exports foldName');
    for (let c = 0; c < 0x10000; c++) {
        const ch = String.fromCharCode(c);
        if (fs(ch) !== fc(ch)) { assert.fail('U+' + c.toString(16) + ': the codec folds it to ' + JSON.stringify(fs(ch)) + ', the core to ' + JSON.stringify(fc(ch))); }
    }
});

module.exports = t.cases;
