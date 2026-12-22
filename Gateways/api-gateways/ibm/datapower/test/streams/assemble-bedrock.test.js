'use strict';
/*
 * Bedrock streams assembled into the JSON reply the call without streaming returns: ConverseStream into a Converse
 * reply, InvokeModelWithResponseStream into an Anthropic message. Real streams captured through DataPower are checked
 * against the non-streamed replies captured the same way; the generated ones against index.json (written by make.py);
 * the rest builds frames here. An exception frame ends the stream and comes back with what came before it.
 */
const { S, assert, suite, bytes, json, generated, rawFrame, strHeader, esEvent, esException, without, assembled, unreadableOf, exceptionOf,
        ES_TYPE, MARKER, CARD } = require('./_lib');
const t = suite();

const converse = b => S.assembleReply('bedrock-converse', 'eventstream', b, ES_TYPE);
const invoke = b => S.assembleReply('bedrock-invoke', 'eventstream', b, ES_TYPE);
const real = name => bytes('bedrock/' + name + '.bin');
const replyOf = name => JSON.parse(real(name).toString('utf8'));
const frames = list => S.encode(list);
const start = esEvent('messageStart', { role: 'assistant' });
const textDelta = (i, s) => esEvent('contentBlockDelta', { contentBlockIndex: i, delta: { text: s } });
const chunk = ev => esEvent('chunk', { bytes: Buffer.from(JSON.stringify(ev)).toString('base64') });
const msgStart = { type: 'message_start', message: { id: 'msg_t', type: 'message', role: 'assistant', model: 'lab', content: [], usage: { input_tokens: 1, output_tokens: 1 } } };

/* ---- real streams against the real non-streamed replies ---- */
// Measured: the stream's metadata usage leaves out the four cache counters the non-streamed reply has (all 0 here);
// every member it has equals the non-streamed reply's.
function sameUsage(got, want) {
    for (const k of Object.keys(got)) { assert.deepStrictEqual(got[k], want[k], 'usage.' + k); }
    assert.deepStrictEqual(Object.keys(want).filter(k => !(k in got)).sort(),
                           ['cacheReadInputTokenCount', 'cacheReadInputTokens', 'cacheWriteInputTokenCount', 'cacheWriteInputTokens']);
}
t.test('real ConverseStream, text: the reply the non-streamed Converse call returned (output, stopReason, the usage counts it has)', () => {
    const j = assembled(converse(real('converse-stream-text'))), want = replyOf('converse-text');
    assert.deepStrictEqual(j.output, want.output);
    assert.strictEqual(j.stopReason, want.stopReason);
    sameUsage(j.usage, want.usage);
    assert.deepStrictEqual(Object.keys(j).sort(), Object.keys(want).sort());
    assert.ok(typeof j.metrics.latencyMs === 'number');
});

t.test('real ConverseStream, tool use: the toolUse block the non-streamed call returned, but for its id', () => {
    const j = assembled(converse(real('converse-stream-tool'))), want = replyOf('converse-tool');
    const tu = j.output.message.content[0].toolUse, wtu = want.output.message.content[0].toolUse;
    assert.ok(/^tooluse_/.test(tu.toolUseId));
    assert.deepStrictEqual(without(tu, ['toolUseId']), without(wtu, ['toolUseId']));
    assert.strictEqual(j.output.message.content.length, 1);
    assert.strictEqual(j.output.message.role, 'assistant');
    assert.strictEqual(j.stopReason, want.stopReason);
    sameUsage(j.usage, want.usage);
});

t.test('real InvokeModelWithResponseStream, text: the message the non-streamed InvokeModel call returned, but for its id', () => {
    const j = assembled(invoke(real('invoke-stream-text'))), want = replyOf('invoke-text');
    assert.ok(/^msg_bdrk_/.test(j.id));
    assert.deepStrictEqual(without(j, ['id']), without(want, ['id']));
});

t.test('real InvokeModelWithResponseStream, tool use: the message the non-streamed call returned, but for its ids', () => {
    const j = assembled(invoke(real('invoke-stream-tool'))), want = replyOf('invoke-tool');
    j.content[0].id = want.content[0].id = 'same';
    assert.deepStrictEqual(without(j, ['id']), without(want, ['id']));
    assert.deepStrictEqual(j.content[0].input, {});                       // the one input_json_delta was empty
});

t.test('real streams: Bedrock\'s padding member "p" never reaches the JSON', () => {
    for (const name of ['converse-stream-text', 'converse-stream-tool']) { assert.ok(!/"p":/.test(JSON.stringify(assembled(converse(real(name)))))); }
    for (const name of ['invoke-stream-text', 'invoke-stream-tool']) { assert.ok(!/"p":/.test(JSON.stringify(assembled(invoke(real(name)))))); }
});

/* ---- generated streams against index.json ---- */
const INDEX = generated().filter(c => c.format);
for (const c of INDEX) {
    const read = () => S.assembleReply(c.format, 'eventstream', bytes('streams/generated/' + c.file), ES_TYPE);
    if (c.json) {
        t.test('generated ' + c.file + ': assembled as index.json says', () => { assert.deepStrictEqual(assembled(read()), c.json); });
    } else if (c.exception) {
        t.test('generated ' + c.file + ': the ' + c.exception.type + ' comes back with what came before it', () => {
            assert.deepStrictEqual(exceptionOf(read()), c.exception);
        });
    } else if (c.unreadable) {
        t.test('generated ' + c.file + ': unreadable (' + c.unreadable + ')', () => { unreadableOf(read(), c.unreadable); });
    } else if (c.error) {
        t.test('generated ' + c.file + ': unreadable, with the decoder\'s ' + c.error.code + ' reason', () => {
            const why = unreadableOf(read(), 'the event stream is broken: frame ' + c.error.frame + ' at byte ');
            if (c.message) { assert.ok(why.indexOf(c.message) >= 0, why); }
        });
    }
}

/* ---- ConverseStream shapes, built here ---- */
t.test('ConverseStream: blocks come out in index order, whatever order their deltas arrive in', () => {
    const j = assembled(converse(frames([start, textDelta(1, 'second '), textDelta(0, 'first '), textDelta(1, 'part'), textDelta(0, 'part')])));
    assert.deepStrictEqual(j.output.message.content, [{ text: 'first part' }, { text: 'second part' }]);
});

t.test('ConverseStream: a tool input cut short is kept as its text', () => {
    const j = assembled(converse(frames([start,
        esEvent('contentBlockStart', { contentBlockIndex: 0, start: { toolUse: { toolUseId: 'tu1', name: 'lookup' } } }),
        esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { toolUse: { input: '{"card": "' + CARD } } }),
        esEvent('messageStop', { stopReason: 'max_tokens' })])));
    assert.deepStrictEqual(j.output.message.content, [{ toolUse: { toolUseId: 'tu1', name: 'lookup', input: '{"card": "' + CARD } }]);
});

t.test('ConverseStream: a tool use with no input deltas has input {}', () => {
    const j = assembled(converse(frames([start, esEvent('contentBlockStart', { contentBlockIndex: 0, start: { toolUse: { toolUseId: 'tu1', name: 'noargs' } } }),
                                         esEvent('contentBlockStop', { contentBlockIndex: 0 })])));
    assert.deepStrictEqual(j.output.message.content[0].toolUse.input, {});
});

t.test('ConverseStream: reasoning with redacted content only', () => {
    const j = assembled(converse(frames([start, esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { reasoningContent: { redactedContent: 'b3BhcXVl' } } })])));
    assert.deepStrictEqual(j.output.message.content, [{ reasoningContent: { redactedContent: 'b3BhcXVl' } }]);
});

t.test('ConverseStream: citations make a citationsContent block holding the text and the citations', () => {
    const cite = { title: 'doc', sourceContent: [{ text: MARKER + ' source' }], location: { documentChar: { documentIndex: 0, start: 0, end: 5 } } };
    const j = assembled(converse(frames([start, textDelta(0, 'The answer'), esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { citation: cite } })])));
    assert.deepStrictEqual(j.output.message.content, [{ citationsContent: { content: [{ text: 'The answer' }], citations: [cite] } }]);
});

t.test('ConverseStream: a tool result block (server tools) joins its text pieces and keeps its JSON pieces', () => {
    const j = assembled(converse(frames([start,
        esEvent('contentBlockStart', { contentBlockIndex: 0, start: { toolResult: { toolUseId: 'tu9', status: 'success' } } }),
        esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { toolResult: [{ text: MARKER + ' ' }] } }),
        esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { toolResult: [{ text: 'result' }, { json: { k: 1 } }] } })])));
    assert.deepStrictEqual(j.output.message.content, [{ toolResult: { toolUseId: 'tu9', status: 'success', content: [{ text: MARKER + ' result' }, { json: { k: 1 } }] } }]);
});

t.test('ConverseStream: a toolUse start that carries an input object keeps it when no delta comes', () => {
    const j = assembled(converse(frames([start, esEvent('contentBlockStart', { contentBlockIndex: 0, start: { toolUse: { toolUseId: 'tu', name: 'n', input: { a: MARKER } } } })])));
    assert.deepStrictEqual(j.output.message.content[0].toolUse, { toolUseId: 'tu', name: 'n', input: { a: MARKER } });
});

t.test('ConverseStream: messageStop and metadata members land at the top; a metadata "output" can\'t replace the message', () => {
    const j = assembled(converse(frames([start, textDelta(0, MARKER),
        esEvent('messageStop', { stopReason: 'end_turn', additionalModelResponseFields: { x: 1 } }),
        esEvent('metadata', { usage: { inputTokens: 1, outputTokens: 1, totalTokens: 2 }, metrics: { latencyMs: 3 }, trace: { guardrail: {} },
                              output: { message: { role: 'assistant', content: [] } } })])));
    assert.deepStrictEqual(j.output, { message: { role: 'assistant', content: [{ text: MARKER }] } });
    assert.deepStrictEqual(j.additionalModelResponseFields, { x: 1 });
    assert.deepStrictEqual(j.trace, { guardrail: {} });
    assert.strictEqual(j.stopReason, 'end_turn');
});

t.test('ConverseStream: no messageStart means the assistant role', () => {
    assert.strictEqual(assembled(converse(frames([textDelta(0, 'x')]))).output.message.role, 'assistant');
});

t.test('ConverseStream: a block that mixes text with a tool use is unreadable', () => {
    unreadableOf(converse(frames([start, esEvent('contentBlockStart', { contentBlockIndex: 0, start: { toolUse: { toolUseId: 'a', name: 'b' } } }), textDelta(0, 'x')])),
                 'mixes toolUse with text');
    unreadableOf(converse(frames([start, textDelta(0, 'x'), esEvent('contentBlockStart', { contentBlockIndex: 0, start: { toolUse: { toolUseId: 'a', name: 'b' } } })])),
                 'starts a second time');
});

t.test('ConverseStream: a contentBlockStart that names two kinds is unreadable; one of a kind added later is kept as it is', () => {
    assert.deepStrictEqual(assembled(converse(frames([start, esEvent('contentBlockStart', { contentBlockIndex: 0, start: { hologram: { title: MARKER } } })]))).output.message.content, [{ hologram: { title: MARKER } }]);
    unreadableOf(converse(frames([start, esEvent('contentBlockStart', { contentBlockIndex: 0, start: { toolUse: {}, image: {} } })])), 'does not name one kind');
});

t.test('ConverseStream: a text that is not text is unreadable; a reasoningContent member added later is kept beside the reasoning text', () => {
    assert.deepStrictEqual(assembled(converse(frames([start, esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { reasoningContent: { text: 'hm', summary: MARKER } } })]))).output.message.content,
                           [{ reasoningContent: { reasoningText: { text: 'hm' }, summary: MARKER } }]);
    unreadableOf(converse(frames([start, esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { reasoningContent: { summary: { a: 1 } } } })])), 'that is not text');
    unreadableOf(converse(frames([start, esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: { text: 5 } })])), 'not text');
    unreadableOf(converse(frames([start, esEvent('contentBlockDelta', { contentBlockIndex: 0, delta: 'x' })])), 'is not an object');
});

t.test('ConverseStream: a contentBlockIndex that is not a whole number is unreadable', () => {
    for (const bad of [-1, 1.5, '0', null]) {
        unreadableOf(converse(frames([start, esEvent('contentBlockDelta', { contentBlockIndex: bad, delta: { text: 'x' } })])), 'contentBlockIndex is not a whole number');
    }
});

t.test('ConverseStream: an event whose payload is a JSON list is unreadable', () => {
    unreadableOf(converse(frames([start, { headers: { ':event-type': 'contentBlockDelta', ':content-type': 'application/json', ':message-type': 'event' }, payload: '[1]' }])),
                 'is not a JSON object');
});

t.test('event streams: an exception first comes back with the empty reply as what came before', () => {
    const e = exceptionOf(converse(frames([esException('validationException', 'lab validation')])));
    assert.deepStrictEqual(e, { type: 'validationException', message: 'lab validation', said: { message: 'lab validation' }, before: { output: { message: { role: 'assistant', content: [] } } } });
});

t.test('event streams: an exception payload that is not JSON is its own message; a Message member is read too', () => {
    const raw = { headers: { ':exception-type': 'internalServerException', ':message-type': 'exception' }, payload: 'lab plain text' };
    assert.strictEqual(exceptionOf(converse(frames([start, raw]))).message, 'lab plain text');
    const cap = { headers: { ':exception-type': 'throttlingException', ':message-type': 'exception' }, payload: '{"Message":"lab capital"}' };
    assert.strictEqual(exceptionOf(invoke(frames([cap]))).message, 'lab capital');
    const none = { headers: { ':message-type': 'exception' }, payload: '{}' };
    assert.deepStrictEqual(exceptionOf(converse(frames([none]))).type, 'exception');
});

t.test('event streams: an unknown or missing :message-type, or one that is not text, is unreadable', () => {
    unreadableOf(converse(frames([{ headers: { ':message-type': 'notice', ':event-type': 'x' }, payload: '{}' }])), 'unknown :message-type');
    unreadableOf(invoke(frames([{ headers: { ':event-type': 'chunk' }, payload: '{}' }])), 'no :message-type');
    unreadableOf(converse(frames([{ headers: { ':message-type': Buffer.from('event'), ':event-type': 'messageStart' }, payload: '{}' }])), 'no :message-type');
});

t.test('event streams: an event frame with no :event-type is unreadable', () => {
    unreadableOf(converse(frames([{ headers: { ':message-type': 'event' }, payload: '{}' }])), 'no :event-type');
});

t.test('event streams: a frame after an error frame is unreadable', () => {
    const err = { headers: { ':message-type': 'error', ':error-code': 'InternalFailure', ':error-message': 'lab' }, payload: '' };
    unreadableOf(converse(frames([start, err, textDelta(0, MARKER)])), 'follows the InternalFailure');
});

/* ---- InvokeModelWithResponseStream shapes, built here ---- */
t.test('InvokeModel stream: chunk frames of other event types are skipped; the text is assembled', () => {
    const j = assembled(invoke(frames([chunk(msgStart), esEvent('futureKind', { bytes: 'eA==' }),
        chunk({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }),
        chunk({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: MARKER } })])));
    assert.deepStrictEqual(j.content, [{ type: 'text', text: MARKER }]);
});

t.test('InvokeModel stream: a delta for a block that never started is unreadable', () => {
    unreadableOf(invoke(frames([chunk(msgStart), chunk({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: MARKER } })])), 'never started');
});

t.test('InvokeModel stream: bytes that decode to text that is not JSON, or a chunk with no bytes, are unreadable', () => {
    unreadableOf(invoke(frames([esEvent('chunk', { bytes: Buffer.from('AIRSIBM-MARKER plain').toString('base64') })])), 'its bytes are not JSON');
    unreadableOf(invoke(frames([esEvent('chunk', { other: 'x' })])), 'its bytes are not base64');
    unreadableOf(invoke(frames([esEvent('chunk', { bytes: 'eyJ0eXBlIjoicGluZyJ9' + '=' })])), 'not base64');
});

t.test('InvokeModel stream: an error event after which a frame comes is unreadable', () => {
    unreadableOf(invoke(frames([chunk(msgStart), chunk({ type: 'error', error: { type: 'overloaded_error', message: 'x' } }), chunk(msgStart)])), 'follows the error event');
});

/* ---- what reaches the readers at all ---- */
t.test('the Content-Type decides: JSON or SSE labelled for an event-stream reader is unreadable', () => {
    unreadableOf(S.assembleReply('bedrock-converse', 'eventstream', real('converse-stream-text'), 'application/json'), 'Content-Type is application/json, not application/vnd.amazon.eventstream');
    unreadableOf(S.assembleReply('bedrock-invoke', 'eventstream', real('invoke-stream-text'), 'text/event-stream'), 'not application/vnd.amazon.eventstream');
});

t.test('the stream kind can come from the Content-Type alone, parameters and letter case aside', () => {
    const j = assembled(S.assembleReply('bedrock-converse', null, real('converse-stream-text'), 'Application/VND.Amazon.EventStream; charset=utf-8'));
    assert.strictEqual(j.output.message.content[0].text, MARKER + ' ready');
    assembled(S.assembleReply('bedrock-invoke', '', real('invoke-stream-text'), ES_TYPE));
    assembled(S.assembleReply('bedrock-invoke', 'eventstream', real('invoke-stream-text')));   // no Content-Type: the kind given decides
});

t.test('a Bedrock reader takes no other stream kind; no kind and no Content-Type is unreadable', () => {
    unreadableOf(S.assembleReply('bedrock-converse', 'sse', real('converse-stream-text'), ES_TYPE), 'bedrock-converse replies do not come as Server-Sent Events');
    unreadableOf(S.assembleReply('bedrock-converse', 'json-array', real('converse-stream-text')), 'do not come as a JSON array');
    unreadableOf(S.assembleReply('bedrock-converse', undefined, real('converse-stream-text')), 'no Content-Type that names its stream kind');
    unreadableOf(S.assembleReply('bedrock-converse', undefined, real('converse-stream-text'), 'application/json'), 'do not stream as application/json');
    unreadableOf(S.assembleReply('bedrock-converse', 'binary', real('converse-stream-text')), '"binary" is not a stream kind');
});

t.test('an unknown format is unreadable', () => {
    unreadableOf(S.assembleReply('bedrock-titan', 'eventstream', real('converse-stream-text'), ES_TYPE), 'no stream reader for the format "bedrock-titan"');
    unreadableOf(S.assembleReply(undefined, 'eventstream', real('converse-stream-text'), ES_TYPE), 'no stream reader');
});

t.test('an event stream given as text, or not at all, is unreadable', () => {
    unreadableOf(converse(real('converse-stream-text').toString('latin1')), 'must be given as bytes');
    unreadableOf(converse(null), 'must be given as bytes');
});

t.test('a large stream: 3000 text deltas, 1.5 MB, assembled whole', () => {
    const list = [start];
    for (let i = 0; i < 3000; i++) { list.push(textDelta(0, MARKER + ' ' + String(i).padStart(4, '0') + ' ' + 'x'.repeat(480) + '\n')); }
    list.push(esEvent('messageStop', { stopReason: 'end_turn' }));
    const b = frames(list);
    assert.ok(b.length > 1500000);
    const text = assembled(converse(b)).output.message.content[0].text;
    assert.strictEqual(text.split('\n').length, 3001);
    assert.ok(text.indexOf(MARKER + ' 2999 ') > 0);
});

module.exports = t.cases;
