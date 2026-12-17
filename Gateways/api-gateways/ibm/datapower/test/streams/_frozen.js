'use strict';
/*
 * One battery of streams, run twice by strict.test.js: in the test process, and in a child process whose built-in
 * prototypes are frozen before the module loads, as GatewayScript's are. Every stream carries members named like
 * Object.prototype's (constructor, toString, ...), which a strict-mode assignment can't set on a frozen prototype's object.
 * Run as a script: node _frozen.js <airs-streams.js> prints the results as JSON, every prototype frozen.
 * Harmless content only: the marker AIRSIBM-MARKER.
 */
const M = 'AIRSIBM-MARKER';
const NAMES = ['constructor', 'toString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable', 'toLocaleString',
               '__defineGetter__', '__lookupGetter__'];
function def(o, k, v) { Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true }); return o; }
function odd(base) { const o = {}; NAMES.forEach(function (n) { def(o, n, M + ' ' + n); }); Object.keys(base || {}).forEach(function (k) { def(o, k, base[k]); }); return o; }
function sse(list) { return Buffer.from(list.map(function (e) { return (e[0] ? 'event: ' + e[0] + '\n' : '') + 'data: ' + (typeof e[1] === 'string' ? e[1] : JSON.stringify(e[1])) + '\n\n'; }).join(''), 'utf8'); }

function battery(S) {
    function es(type, obj) { return { headers: { ':event-type': type, ':content-type': 'application/json', ':message-type': 'event' }, payload: JSON.stringify(obj) }; }
    function chunk(ev) { return es('chunk', { bytes: Buffer.from(JSON.stringify(ev), 'utf8').toString('base64') }); }
    function run(name, fn) { try { return { name: name, value: fn() }; } catch (e) { return { name: name, threw: String(e && e.message || e) }; } }
    const SSE = 'text/event-stream', ES = 'application/vnd.amazon.eventstream';
    const anth = [['message_start', { type: 'message_start', message: odd({ id: 'm', type: 'message', role: 'assistant', content: [], usage: odd({ input_tokens: 1 }) }) }],
                  ['content_block_start', { type: 'content_block_start', index: 0, content_block: odd({ type: 'text', text: '' }) }],
                  ['content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: M + ' text' } }],
                  ['content_block_start', { type: 'content_block_start', index: 1, content_block: odd({ type: 'tool_use', id: 't', name: 'f', input: {} }) }],
                  ['content_block_delta', { type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: JSON.stringify(odd({ q: 1 })) } }],
                  ['message_delta', { type: 'message_delta', delta: odd({ stop_reason: 'end_turn' }), usage: odd({ output_tokens: 2 }) }],
                  ['message_stop', { type: 'message_stop' }]];
    return [
        run('chat: odd members in a chunk, a delta, a tool call, audio and logprobs', function () {
            return S.assembleReply('openai-chat', 'sse', sse([['', odd({ id: 'c', choices: [odd({ index: 0, delta: odd({ role: 'assistant', content: M, audio: odd({ transcript: 'x' }),
                tool_calls: [odd({ index: 0, id: 'call', type: 'function', function: odd({ name: 'f', arguments: '{}' }) })] }), logprobs: odd({ content: [] }) })] })], ['', '[DONE]']]), SSE);
        }),
        run('anthropic: odd members in the message, blocks, tool input and message_delta', function () { return S.assembleReply('anthropic', 'sse', sse(anth), SSE); }),
        run('gemini: odd members at the top, in a candidate, its content and a part', function () {
            return S.assembleReply('gemini', 'sse', sse([['', odd({ candidates: [odd({ index: 0, content: odd({ role: 'model', parts: [odd({ text: 'a' }), { text: M }] }) })], usageMetadata: odd({}) })]]), SSE);
        }),
        run('gemini array: the same chunks as a JSON array', function () {
            return S.assembleReply('gemini', 'json-array', Buffer.from(JSON.stringify([odd({ candidates: [odd({ content: odd({ parts: [{ text: M }] }) })] })])), 'application/json');
        }),
        run('responses: odd members in the response, an item and a part', function () {
            return S.assembleReply('openai-responses', 'sse', sse([['response.created', { type: 'response.created', response: odd({ id: 'r', object: 'response', output: [] }) }],
                ['response.output_item.added', { type: 'response.output_item.added', output_index: 0, item: odd({ type: 'message', role: 'assistant', content: [] }) }],
                ['response.content_part.added', { type: 'response.content_part.added', output_index: 0, content_index: 0, part: odd({ type: 'output_text', text: '' }) }],
                ['response.output_text.delta', { type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: M }]]), SSE);
        }),
        run('mcp: odd members in messages', function () { return S.assembleReply('mcp', 'sse', sse([['message', odd({ jsonrpc: '2.0', id: 1, result: odd({ content: [] }) })]]), SSE); }),
        run('converse: odd members in a toolUse start, a delta stop and metadata', function () {
            const bytes = S.encode([es('messageStart', { role: 'assistant' }), es('contentBlockDelta', { contentBlockIndex: 0, delta: { text: M } }),
                es('contentBlockStart', { contentBlockIndex: 1, start: { toolUse: odd({ toolUseId: 't', name: 'f' }) } }),
                es('contentBlockDelta', { contentBlockIndex: 1, delta: { toolUse: { input: JSON.stringify(odd({})) } } }),
                es('messageStop', odd({ stopReason: 'end_turn' })), es('metadata', odd({ usage: odd({ inputTokens: 1 }) }))]);
            return S.assembleReply('bedrock-converse', 'eventstream', bytes, ES);
        }),
        run('invoke: Anthropic events with odd members in chunk bytes', function () {
            return S.assembleReply('bedrock-invoke', 'eventstream', S.encode(anth.map(function (e) { return chunk(e[1]); })), ES);
        }),
        run('decode: header names like constructor and toString are own members', function () {
            const h = {}; def(h, 'constructor', 'c'); def(h, 'toString', 't'); def(h, ':message-type', 'event');
            const f = S.decode(S.encode([{ headers: h, payload: '{}' }]))[0];
            return { names: Object.keys(f.headers), types: f.types, payload: f.payload.toString('utf8') };
        }),
        run('refusal streams for every format', function () {
            return ['openai-chat', 'anthropic', 'gemini', 'openai-responses', 'bedrock-converse', 'bedrock-invoke'].map(function (f) {
                const r = S.refusalStream(f, M + ' refused', { model: 'lab', created: 1793954400 });
                return [r.contentType, r.body.toString('base64')];
            });
        })
    ];
}
module.exports = { battery: battery };

if (require.main === module) {
    // The child: freeze the built-in prototypes first, as GatewayScript has them, then load the module.
    [Object, Array, String, Function, Buffer, Number, Boolean, RegExp, Date, Error, TypeError, Map, Set, Uint8Array, Int32Array, Promise].forEach(function (c) { Object.freeze(c.prototype); });
    [Object, Array, JSON, Math].forEach(function (o) { Object.freeze(o); });
    const out = battery(require(process.argv[2]));
    process.stdout.write(JSON.stringify({ frozen: Object.isFrozen(Object.prototype) && Object.isFrozen(Array.prototype) && Object.isFrozen(Buffer.prototype), results: out }));
}
