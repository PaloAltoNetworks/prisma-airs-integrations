'use strict';
/*
 * Refusals written as the client's own stream. The SSE ones must match the expected bodies below byte for byte: the
 * events each API sends for a short reply, with a fixed message, model and clock. The Bedrock ones must be event streams Bedrock's clients read: frames with valid CRCs and Bedrock's headers.
 * Every refusal is read back with this module's own parser and assemblers, and must give the refusal text.
 */
const { S, assert, suite, bytes, json, ES_TYPE, SSE_TYPE, MARKER, CARD } = require('./_lib');
const t = suite();

const MSG = 'AIRSIBM-MARKER refused';
const META = { model: 'golden-model', created: 1793954400 };

/* The expected streams for MSG, the model golden-model and the clock fixed at 1793954400 s. */
const EXPECTED = {
    'openai-chat': 'data: {"id":"chatcmpl-prisma-airs","object":"chat.completion.chunk","created":1793954400,"model":"golden-model","choices":[{"index":0,"delta":{"role":"assistant","content":"AIRSIBM-MARKER refused"},"finish_reason":null}]}\n\n' +
        'data: {"id":"chatcmpl-prisma-airs","object":"chat.completion.chunk","created":1793954400,"model":"golden-model","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n',
    'anthropic': 'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_prisma_airs","type":"message","role":"assistant","model":"golden-model","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":0,"output_tokens":0}}}\n\n' +
        'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n' +
        'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"AIRSIBM-MARKER refused"}}\n\n' +
        'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n' +
        'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":0}}\n\n' +
        'event: message_stop\ndata: {"type":"message_stop"}\n\n',
    'gemini': 'data: {"candidates":[{"content":{"role":"model","parts":[{"text":"AIRSIBM-MARKER refused"}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":0,"candidatesTokenCount":0,"totalTokenCount":0},"modelVersion":"prisma-airs"}\r\n\r\n',
    'gemini-array': '[{"candidates":[{"content":{"role":"model","parts":[{"text":"AIRSIBM-MARKER refused"}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":0,"candidatesTokenCount":0,"totalTokenCount":0},"modelVersion":"prisma-airs"}]',
    'openai-responses': 'event: response.created\ndata: {"response":{"id":"resp_prisma_airs","object":"response","created_at":1793954400,"status":"in_progress","model":"golden-model","output":[],"usage":{"input_tokens":0,"output_tokens":0,"total_tokens":0}},"type":"response.created","sequence_number":0}\n\n' +
        'event: response.output_item.added\ndata: {"output_index":0,"item":{"type":"message","id":"msg_prisma_airs","status":"in_progress","role":"assistant","content":[]},"type":"response.output_item.added","sequence_number":1}\n\n' +
        'event: response.content_part.added\ndata: {"item_id":"msg_prisma_airs","output_index":0,"content_index":0,"part":{"type":"output_text","text":"","annotations":[]},"type":"response.content_part.added","sequence_number":2}\n\n' +
        'event: response.output_text.delta\ndata: {"item_id":"msg_prisma_airs","output_index":0,"content_index":0,"delta":"AIRSIBM-MARKER refused","type":"response.output_text.delta","sequence_number":3}\n\n' +
        'event: response.output_text.done\ndata: {"item_id":"msg_prisma_airs","output_index":0,"content_index":0,"text":"AIRSIBM-MARKER refused","type":"response.output_text.done","sequence_number":4}\n\n' +
        'event: response.content_part.done\ndata: {"item_id":"msg_prisma_airs","output_index":0,"content_index":0,"part":{"type":"output_text","text":"AIRSIBM-MARKER refused","annotations":[]},"type":"response.content_part.done","sequence_number":5}\n\n' +
        'event: response.output_item.done\ndata: {"output_index":0,"item":{"type":"message","id":"msg_prisma_airs","status":"completed","role":"assistant","content":[{"type":"output_text","text":"AIRSIBM-MARKER refused","annotations":[]}]},"type":"response.output_item.done","sequence_number":6}\n\n' +
        'event: response.completed\ndata: {"response":{"id":"resp_prisma_airs","object":"response","created_at":1793954400,"status":"completed","model":"golden-model","output":[{"type":"message","id":"msg_prisma_airs","status":"completed","role":"assistant","content":[{"type":"output_text","text":"AIRSIBM-MARKER refused","annotations":[]}]}],"usage":{"input_tokens":0,"output_tokens":0,"total_tokens":0}},"type":"response.completed","sequence_number":7}\n\n'
};

for (const f of ['openai-chat', 'anthropic', 'gemini', 'openai-responses']) {
    t.test(f + ': the refusal stream is the expected one, byte for byte, as text/event-stream', () => {
        const r = S.refusalStream(f, MSG, META);
        assert.strictEqual(r.contentType, SSE_TYPE);
        assert.ok(Buffer.isBuffer(r.body));
        assert.strictEqual(r.body.toString('utf8'), EXPECTED[f]);
    });
}
t.test('gemini without alt=sse: the refusal is a JSON array, as application/json', () => {
    const r = S.refusalStream('gemini', MSG, Object.assign({ streamKind: 'json-array' }, META));
    assert.strictEqual(r.contentType, 'application/json');
    assert.strictEqual(r.body.toString('utf8'), EXPECTED['gemini-array']);
});

/* ---- read back with this module ---- */
const TEXT_OF = {
    'openai-chat': j => j.choices[0].message.content,
    'anthropic': j => j.content[0].text,
    'gemini': j => j.candidates[0].content.parts[0].text,
    'openai-responses': j => j.output[0].content[0].text,
    'bedrock-converse': j => j.output.message.content[0].text,
    'bedrock-invoke': j => j.content[0].text
};
const KIND = { 'bedrock-converse': 'eventstream', 'bedrock-invoke': 'eventstream' };
function readBack(f, r) {
    const out = S.assembleReply(f, KIND[f] || 'sse', r.body, r.contentType);
    if (!out.json) { throw new assert.AssertionError({ message: f + ' read back as ' + JSON.stringify(out) }); }
    return out.json;
}

for (const f of Object.keys(TEXT_OF)) {
    t.test(f + ': the refusal reads back, through this module\'s parser and assembler, as one reply holding the refusal text', () => {
        const r = S.refusalStream(f, MSG, META), j = readBack(f, r);
        assert.strictEqual(TEXT_OF[f](j), MSG);
    });
    t.test(f + ': text with quotes, newlines, a backslash, non-ASCII and the test card survives the round trip', () => {
        const odd = MARKER + ' "quoted"\nline two\r\n\\ café 中文 \uD83D\uDE00 ' + CARD + ' data: [DONE]\n\nevent: x';
        assert.strictEqual(TEXT_OF[f](readBack(f, S.refusalStream(f, odd, META))), odd);
    });
}
t.test('gemini without alt=sse: the array reads back as one candidate holding the refusal text', () => {
    const r = S.refusalStream('gemini', MSG, { streamKind: 'json-array' });
    assert.strictEqual(TEXT_OF.gemini(S.assembleReply('gemini', null, r.body, r.contentType).json), MSG);
});

t.test('openai-chat: the reply read back is an assistant message that stopped, with the refusal\'s id and model', () => {
    const j = readBack('openai-chat', S.refusalStream('openai-chat', MSG, META));
    assert.deepStrictEqual(j, { id: 'chatcmpl-prisma-airs', object: 'chat.completion', created: 1793954400, model: 'golden-model',
                                choices: [{ index: 0, message: { role: 'assistant', content: MSG, refusal: null }, finish_reason: 'stop', logprobs: null }] });
});

t.test('anthropic: the message read back ends its turn, with no usage', () => {
    const j = readBack('anthropic', S.refusalStream('anthropic', MSG, META));
    assert.deepStrictEqual(j, { id: 'msg_prisma_airs', type: 'message', role: 'assistant', model: 'golden-model', content: [{ type: 'text', text: MSG }],
                                stop_reason: 'end_turn', stop_sequence: null, usage: { input_tokens: 0, output_tokens: 0 } });
});

t.test('openai-responses: the response read back is the completed one', () => {
    const j = readBack('openai-responses', S.refusalStream('openai-responses', MSG, META));
    assert.strictEqual(j.status, 'completed');
    assert.strictEqual(j.output.length, 1);
});

/* ---- Bedrock event streams ---- */
t.test('bedrock-converse: five frames, messageStart to metadata, each with Bedrock\'s three headers in Bedrock\'s order', () => {
    const r = S.refusalStream('bedrock-converse', MSG, META);
    assert.strictEqual(r.contentType, ES_TYPE);
    const frames = S.decode(r.body);
    assert.deepStrictEqual(frames.map(f => f.headers[':event-type']), ['messageStart', 'contentBlockDelta', 'contentBlockStop', 'messageStop', 'metadata']);
    const ref = S.decode(bytes('bedrock/converse-stream-text.bin'))[0];
    for (const f of frames) {
        assert.deepStrictEqual(Object.keys(f.headers), Object.keys(ref.headers));
        assert.deepStrictEqual(f.types, ref.types);
        assert.strictEqual(f.headers[':content-type'], 'application/json');
        assert.strictEqual(f.headers[':message-type'], 'event');
    }
    assert.deepStrictEqual(frames.map(f => JSON.parse(f.payload.toString())), [
        { role: 'assistant' }, { contentBlockIndex: 0, delta: { text: MSG } }, { contentBlockIndex: 0 }, { stopReason: 'end_turn' },
        { usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 }, metrics: { latencyMs: 0 } }]);
});

t.test('bedrock-converse: read back, it is the Converse reply a non-streamed refusal would be: the text, end_turn, usage zeros', () => {
    const j = readBack('bedrock-converse', S.refusalStream('bedrock-converse', MSG));
    assert.deepStrictEqual(j, { output: { message: { role: 'assistant', content: [{ text: MSG }] } }, stopReason: 'end_turn',
                                usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 }, metrics: { latencyMs: 0 } });
    assert.deepStrictEqual(Object.keys(j).sort(), Object.keys(json('bedrock/converse-text.bin')).sort());
});

t.test('bedrock-invoke: six chunk frames whose bytes are Anthropic\'s events, message_start to message_stop', () => {
    const r = S.refusalStream('bedrock-invoke', MSG, META);
    assert.strictEqual(r.contentType, ES_TYPE);
    const frames = S.decode(r.body), ref = S.decode(bytes('bedrock/invoke-stream-text.bin'))[0];
    assert.strictEqual(frames.length, 6);
    const events = frames.map(f => {
        assert.deepStrictEqual(f.headers, { ':event-type': 'chunk', ':content-type': 'application/json', ':message-type': 'event' });
        assert.deepStrictEqual(Object.keys(f.headers), Object.keys(ref.headers));
        const p = JSON.parse(f.payload.toString());
        assert.deepStrictEqual(Object.keys(p), ['bytes']);
        return JSON.parse(Buffer.from(p.bytes, 'base64').toString('utf8'));
    });
    assert.deepStrictEqual(events.map(e => e.type), ['message_start', 'content_block_start', 'content_block_delta', 'content_block_stop', 'message_delta', 'message_stop']);
    // the same events an Anthropic client gets, one per chunk
    const sse = S.parse(S.refusalStream('anthropic', MSG, META).body).map(e => JSON.parse(e.data));
    assert.deepStrictEqual(events, sse);
});

t.test('bedrock-invoke: read back, it is the Anthropic message: the text, end_turn, the model and id from meta', () => {
    const j = readBack('bedrock-invoke', S.refusalStream('bedrock-invoke', MSG, { model: 'anthropic.lab-model', id: 'msg_lab_refusal' }));
    assert.strictEqual(j.content[0].text, MSG);
    assert.strictEqual(j.stop_reason, 'end_turn');
    assert.strictEqual(j.model, 'anthropic.lab-model');
    assert.strictEqual(j.id, 'msg_lab_refusal');
});

t.test('Bedrock refusals carry valid CRCs: each frame\'s stored CRCs are zlib\'s CRC32 of its bytes', () => {
    const zlib = require('zlib');
    for (const f of ['bedrock-converse', 'bedrock-invoke']) {
        const b = S.refusalStream(f, MSG).body;
        let at = 0;
        while (at < b.length) {
            const total = b.readUInt32BE(at);
            assert.strictEqual(b.readUInt32BE(at + 8), zlib.crc32(b.slice(at, at + 8)));
            assert.strictEqual(b.readUInt32BE(at + total - 4), zlib.crc32(b.slice(at, at + total - 4)));
            at += total;
        }
        assert.strictEqual(at, b.length);
    }
});

/* ---- meta and defaults ---- */
t.test('meta: the model and id are used where the format carries them; Gemini\'s modelVersion stays prisma-airs', () => {
    const m = { model: 'lab-model', id: 'lab-id', created: 5 };
    assert.strictEqual(readBack('openai-chat', S.refusalStream('openai-chat', MSG, m)).id, 'lab-id');
    assert.strictEqual(readBack('openai-chat', S.refusalStream('openai-chat', MSG, m)).created, 5);
    assert.strictEqual(readBack('anthropic', S.refusalStream('anthropic', MSG, m)).model, 'lab-model');
    assert.strictEqual(readBack('openai-responses', S.refusalStream('openai-responses', MSG, m)).id, 'lab-id');
    assert.strictEqual(readBack('openai-responses', S.refusalStream('openai-responses', MSG, m)).created_at, 5);
    assert.strictEqual(readBack('gemini', S.refusalStream('gemini', MSG, m)).modelVersion, 'prisma-airs');
});

t.test('defaults: model prisma-airs, the fixed ids, and the time now', () => {
    const before = Math.floor(Date.now() / 1000);
    const c = readBack('openai-chat', S.refusalStream('openai-chat', MSG));
    assert.strictEqual(c.model, 'prisma-airs');
    assert.strictEqual(c.id, 'chatcmpl-prisma-airs');
    assert.ok(c.created >= before && c.created <= Math.floor(Date.now() / 1000));
    assert.strictEqual(readBack('anthropic', S.refusalStream('anthropic', MSG, null)).id, 'msg_prisma_airs');
    assert.strictEqual(readBack('openai-responses', S.refusalStream('openai-responses', MSG, 'not an object')).id, 'resp_prisma_airs');
});

t.test('a missing text is an empty refusal text, not "undefined"', () => {
    assert.strictEqual(TEXT_OF['openai-chat'](readBack('openai-chat', S.refusalStream('openai-chat'))), '');
    assert.strictEqual(TEXT_OF['bedrock-converse'](readBack('bedrock-converse', S.refusalStream('bedrock-converse', null))), '');
});

t.test('MCP and unknown formats have no stream refusal: null', () => {
    assert.strictEqual(S.refusalStream('mcp', MSG), null);
    assert.strictEqual(S.refusalStream('bedrock-titan', MSG), null);
    assert.strictEqual(S.refusalStream(undefined, MSG), null);
});

module.exports = t.cases;
