'use strict';
/*
 * A marker put at a random place of a random reply or request, in every API and stream format: as a word, in a sentence, right
 * after a line break or a tab, deep in a value of another type, as a member's name, or as a card number written as a JSON number
 * or a name. It must stand free in the scan, or the message be refused. Two exceptions, listed here by name: what the API itself leaves no text in (log
 * probabilities, the request's tools and settings sent back), and one single word where the API puts a word of its own (an id,
 * a kind, a role, a signature). The generator is seeded: every run is the same, and every round is a check. A longer run:
 * MARKER_ROUNDS=20000 MARKER_SEED=1 node test/core/run.js --file 98-marker-anywhere
 */
const L = require('./_lib');
const path = require('path');
const { test, ok, core } = L;
const streams = require(process.env.AIRS_STREAMS || path.join(__dirname, '..', '..', 'src', 'gatewayscript', 'airs-streams.js'));
const ROUNDS = parseInt(process.env.MARKER_ROUNDS || '1500', 10), SEED = parseInt(process.env.MARKER_SEED || '0', 10);
const W = 'AIRSIBM-MARKER', CARD = '4111111111111111';

function rng(seed) { let a = seed >>> 0; return function () { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
function copy(v) { return JSON.parse(JSON.stringify(v)); }
function set(o) { return new Set(o.split(' ')); }

/* ---- the bodies -------------------------------------------------------------------------------------------------------- */
const REPLIES = {
    'openai-chat': { id: 'chatcmpl-1', object: 'chat.completion', created: 1, model: 'm', choices: [{ index: 0, finish_reason: 'stop', logprobs: null, message: { role: 'assistant', content: 'Paris.', refusal: null,
        reasoning_content: 'Think.', reasoning: 'Hm.', annotations: [{ type: 'url_citation', url_citation: { url: 'https://example.com', title: 'T' } }], context: { citations: [{ content: 'c' }] },
        tool_calls: [{ id: 'c1', type: 'function', function: { name: 'f', arguments: '{"a":1}' } }, { id: 'c2', type: 'custom', custom: { name: 'g', input: 'x' } }], function_call: { name: 'h', arguments: '{}' },
        audio: { id: 'a1', transcript: 'Hello.', expires_at: 1 } } }, { index: 1, text: 'legacy', message: { role: 'assistant', content: [{ type: 'text', text: 'part' }, { type: 'image_url', image_url: { url: 'https://example.com/i.png' } }] } }],
        usage: { total_tokens: 3 }, service_tier: 'default', system_fingerprint: 'fp' },
    'openai-responses': { id: 'resp_1', object: 'response', created_at: 1, status: 'completed', model: 'm', output: [
        { type: 'message', id: 'm1', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'Paris.', annotations: [{ type: 'url_citation', url: 'https://example.com', title: 'T' }] }, { type: 'refusal', refusal: 'No.' }] },
        { type: 'reasoning', id: 'r1', summary: [{ type: 'summary_text', text: 'S' }], content: [{ type: 'reasoning_text', text: 'R' }] }, { type: 'function_call', id: 'f1', call_id: 'c1', name: 'f', arguments: '{}', status: 'completed' },
        { type: 'custom_tool_call', id: 'f2', call_id: 'c2', name: 'g', input: 'x' }, { type: 'mcp_call', id: 'mc', name: 'h', arguments: '{}', output: 'out', server_label: 's' }, { type: 'program_output', id: 'po', call_id: 'c3', result: 'res' },
        { type: 'function_call_output', id: 'fo', call_id: 'c1', output: [{ type: 'input_text', text: 'sunny' }] }, { type: 'web_search_call', id: 'ws', status: 'completed', action: { type: 'search', query: 'q' } },
        { type: 'image_generation_call', id: 'ig', status: 'completed', output_format: 'png', revised_prompt: 'a cat', result: 'iVBORw0KGgo=' }], usage: { total_tokens: 3 }, error: null },
    anthropic: { id: 'msg_1', type: 'message', role: 'assistant', model: 'm', stop_reason: 'end_turn', stop_sequence: null, usage: { input_tokens: 1 }, content: [{ type: 'text', text: 'Paris.', citations: [{ type: 'char_location', cited_text: 'c' }] },
        { type: 'thinking', thinking: 'Hm.', signature: 'c2ln' }, { type: 'tool_use', id: 't1', name: 'f', input: { a: 1, b: { c: 'd' } } }, { type: 'server_tool_use', id: 't2', name: 'web_search', input: { query: 'q' } },
        { type: 'web_search_tool_result', tool_use_id: 't2', content: [{ type: 'web_search_result', title: 'T', url: 'https://example.com' }] }, { type: 'connector_text', connector_text: 'next' }] },
    gemini: { candidates: [{ index: 0, finishReason: 'STOP', content: { role: 'model', parts: [{ text: 'Paris.' }, { text: 'Hm.', thought: true }, { functionCall: { name: 'f', args: { a: 1 } } }, { executableCode: { language: 'PYTHON', code: 'x' } },
        { codeExecutionResult: { outcome: 'OUTCOME_OK', output: '1' } }, { functionResponse: { name: 'f', response: { r: 's' } } }, { toolCall: { toolType: 'URL_CONTEXT', args: { u: 'v' } } }, { toolResponse: { toolType: 'URL_CONTEXT', response: { page: 'p' } } }] },
        groundingMetadata: { groundingChunks: [{ web: { uri: 'https://example.com', title: 'T' } }] }, citationMetadata: { citations: [{ uri: 'u' }] }, finishMessage: 'fin' }], usageMetadata: { totalTokenCount: 3 }, modelVersion: 'g', responseId: 'r' },
    'bedrock-converse': { output: { message: { role: 'assistant', content: [{ text: 'Paris.' }, { toolUse: { toolUseId: 't1', name: 'f', input: { a: 1, b: { c: 'd' } } } }, { reasoningContent: { reasoningText: { text: 'Hm.', signature: 's' } } },
        { citationsContent: { content: [{ text: 'cited' }], citations: [{ title: 'T', source: 's', sourceContent: [{ text: 'x' }] }] } }, { toolResult: { toolUseId: 't1', content: [{ text: 'r' }, { json: { j: 'k' } }], status: 'success' } }] } },
        stopReason: 'end_turn', usage: { totalTokens: 3 }, metrics: { latencyMs: 1 }, trace: { guardrail: { modelOutput: ['raw'] } }, additionalModelResponseFields: { f: 'g' } }
};
REPLIES['bedrock-invoke'] = REPLIES.anthropic;
const REQUESTS = {
    'openai-chat': { model: 'm', messages: [{ role: 'user', content: 'Hi.', name: 'ana' }, { role: 'user', content: [{ type: 'text', text: 'part' }, { type: 'image_url', image_url: { url: 'https://example.com/i.png' } },
        { type: 'input_audio', input_audio: { data: 'AAAA', format: 'mp3' } }] }, { role: 'tool', tool_call_id: 'c1', content: 'sunny' }] },
    'openai-responses': { model: 'm', input: [{ role: 'user', content: 'Hi.' }, { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'part' }, { type: 'input_image', image_url: 'https://example.com/i.png' }] },
        { type: 'function_call_output', call_id: 'c1', output: 'sunny' }, { type: 'mcp_list_tools', id: 'ml', server_label: 's', tools: [{ name: 'f', description: 'd' }] }], prompt: { id: 'p1', variables: { v: 'w' } } },
    anthropic: { model: 'm', max_tokens: 10, messages: [{ role: 'user', content: 'Hi.' }, { role: 'user', content: [{ type: 'text', text: 'part' }, { type: 'tool_result', tool_use_id: 't1', content: [{ type: 'text', text: 'sunny' }] },
        { type: 'document', title: 'T', context: 'C', source: { type: 'text', media_type: 'text/plain', data: 'doc' } }, { type: 'search_result', source: 's', title: 'T', content: [{ type: 'text', text: 'x' }] }] }] },
    gemini: { contents: [{ role: 'user', parts: [{ text: 'Hi.' }, { functionResponse: { name: 'f', response: { r: 's' } } }, { toolResponse: { toolType: 'X', response: { page: 'p' } } }] }] },
    'bedrock-converse': { messages: [{ role: 'user', content: [{ text: 'Hi.' }, { toolResult: { toolUseId: 't1', content: [{ text: 'sunny' }, { json: { a: 'b' } }] } }, { document: { format: 'txt', name: 'd', source: { text: 'doc' } } }] }],
        promptVariables: { v: { text: 'w' } }, additionalModelRequestFields: { f: 'g' } }
};
// Members left out of the scan whatever they hold, and places for a word, where one word adds nothing.
const SKIPPED = set('logprobs tool_choice response_format metadata max_tokens');
const WORDS = set('id object type index created created_at status finish_reason finishReason stop_reason stopReason stop_sequence usage usageMetadata metrics service_tier system_fingerprint model call_id tool_call_id ' +
    'tool_use_id toolUseId modelVersion responseId signature format language outcome toolType expires_at output_format media_type data cache_control sequence_number item_id output_index content_index contentBlockIndex ' +
    'latencyMs event_id response_id phase');
const SETTINGS = set('background billing conversation incomplete_details instructions prompt reasoning text user temperature top_p store truncation');   // a Responses reply's own: sent back from the request

/* ---- the marker, somewhere ------------------------------------------------------------------------------------------- */
function placesOf(v, at, out) {
    if (Array.isArray(v)) { out.push({ at: at, kind: 'list' }); v.forEach(function (x, i) { placesOf(x, at.concat([i]), out); }); }
    else if (v !== null && typeof v === 'object') { out.push({ at: at, kind: 'object' }); Object.keys(v).forEach(function (k) { placesOf(v[k], at.concat([k]), out); }); }
    else { out.push({ at: at, kind: 'value' }); }
    return out;
}
const NAMES = ['note', 'draft', 'text', 'content', 'value', 'extra_field', 'summary_text', 'x_vendor', 'output_text2'];
// One thing to plant: { x: the value, w: what must be in the scan, word: whether it is no more than a word }.
function form(r) {
    if (r() < 0.25) { const n = Number(CARD), o = {}; o[CARD] = [1, null, true][Math.floor(r() * 3)]; return { x: [n, n, [n], [[1, n]], { deep: [{ er: n }] }, o, [o]][Math.floor(r() * 7)], w: CARD, word: false }; }
    const one = r() < 0.4, s = one ? W : (r() < 0.5 ? 'so ' + W + ' is here' : 'so' + '\n\r\t'.charAt(Math.floor(r() * 3)) + W + '\nis here'), odd = {}, k = Math.floor(r() * 7);
    odd['a name that says ' + W] = r() < 0.5 ? 1 : null;
    return { x: [s, s, s, { deep: [{ er: s }] }, [s], [{ a: 1 }, s], odd][k], w: W, word: one && k !== 6 };
}
// Puts one into a copy of v; null when the place is one of the exceptions, or taken.
function planted(v, r, scope) {
    const c = copy(v), places = placesOf(c, [], []), p = places[Math.floor(r() * places.length)], f = form(r);
    let o = c, word = f.word;
    for (let i = 0; i < p.at.length - (p.kind === 'value' ? 1 : 0); i++) { o = o[p.at[i]]; }
    let at = p.at;
    if (p.kind === 'list') { o.push(f.x); at = at.concat(['+']); }
    else if (p.kind === 'object') {
        const odd = r() < 0.15, k = odd ? (f.w === CARD ? CARD : 'a name that says ' + W) : NAMES[Math.floor(r() * NAMES.length)];
        if (!odd && Object.prototype.hasOwnProperty.call(o, k)) { return null; }
        o[k] = odd ? [null, 1, true, '', 'x'][Math.floor(r() * 5)] : f.x;
        if (odd) { word = false; }
        at = at.concat([k]);
    } else { o[p.at[p.at.length - 1]] = f.x; }
    const names = at.filter(function (k) { return typeof k === 'string'; });
    if (names.some(function (k) { return SKIPPED.has(k) || (word && WORDS.has(k)); }) || (scope === 'responses' && SETTINGS.has(names[0]))) { return null; }
    if (word && scope === 'responses' && at[1] === 8 && at[2] === 'result') { return null; }        // a generated image's bytes: one word there reads as base64
    return { v: c, at: at, w: f.w, word: word };
}
// The next one that is no exception (allowed: what else a caller asks of it), so every round is a check.
function next(v, r, scope, allowed) { for (;;) { const p = planted(v, r, scope); if (p !== null && (!allowed || allowed(p))) { return p; } } }
// It must stand free, as Prisma AIRS wants a card to: no letter, digit or underscore right beside it, so no \n or \t of the JSON either.
// (joins: in a stream, one word alone may be a piece of a longer one, in what the client reads too.)
function stands(text, w) {
    for (let i = text.indexOf(w); i >= 0; i = text.indexOf(w, i + 1)) { if (!/[A-Za-z0-9_]/.test(text.charAt(i - 1)) && !/[A-Za-z0-9_]/.test(text.charAt(i + w.length))) { return true; } }
    return false;
}
function check(what, x, p, body, joins) {
    ok(x && (x.refused || (joins && p.word ? x.scanned.indexOf(p.w) >= 0 : stands(x.scanned, p.w))), what + ': ' + p.w + ' at ' + JSON.stringify(p.at) + ' does not stand free in the scan: ' + JSON.stringify(body).slice(0, 700) + (x ? '\n  ' + JSON.stringify(x.scanned).slice(0, 400) : ''));
}

const ASKS = { 'openai-chat': L.chat([{ role: 'user', content: 'ASK' }]), 'openai-responses': L.responses('ASK'), anthropic: L.anthropic([{ role: 'user', content: 'ASK' }]), gemini: L.gemini([L.user('ASK')]),
               'bedrock-converse': L.converse([L.cuser('ASK')]), 'bedrock-invoke': L.invoke([{ role: 'user', content: 'ASK' }]) };
Object.keys(REPLIES).forEach(function (f, n) {
    test('marker anywhere: ' + ROUNDS + ' ' + f + ' replies', function () {
        const r = rng(SEED + 1000 + n);
        for (let i = 0; i < ROUNDS; i++) {
            const p = next(REPLIES[f], r, f === 'openai-responses' ? 'responses' : '');
            check(f + ' reply', L.exchange({ req: ASKS[f], airs: ['allow-prompt', 'allow-prompt-response'], reply: L.reply(p.v) }).response, p, p.v);
        }
    });
});
// A request: only what the model reads of it (the messages and what stands for them) must be scanned.
const READ = { 'openai-chat': 'messages', 'openai-responses': 'input', anthropic: 'messages', gemini: 'contents', 'bedrock-converse': 'messages' };
Object.keys(REQUESTS).forEach(function (f, n) {
    test('marker anywhere: ' + ROUNDS + ' ' + f + ' requests', function () {
        const r = rng(SEED + 2000 + n);
        for (let i = 0; i < ROUNDS; i++) {
            const p = next(REQUESTS[f], r, '', function (x) { return x.at.length > 1 && x.at[0] === READ[f]; });
            const q = Object.assign({}, ASKS[f], { body: JSON.stringify(p.v) });
            check(f + ' request', L.exchange({ req: q, airs: ['allow-prompt'] }).request, p, p.v);
        }
    });
});

/* ---- streams ------------------------------------------------------------------------------------------------------------ */
const item = REPLIES['openai-responses'].output;
const EVENTS = {
    'openai-chat': [{ choices: [{ index: 0, delta: { role: 'assistant', content: 'Par' } }] }, { choices: [{ index: 0, delta: { content: 'is.', reasoning_content: 'Hm', refusal: 'No' } }] },
        { choices: [{ index: 0, delta: { reasoning_details: [{ type: 'reasoning.text', text: 'a', index: 0 }], annotations: [{ url: 'u' }] } }] }, { choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: 'c', type: 'function', function: { name: 'f', arguments: '{"a"' } }] } }] },
        { choices: [{ index: 0, delta: { tool_calls: [{ index: 0, function: { arguments: ':1}' } }], function_call: { name: 'h', arguments: '{}' }, audio: { id: 'a', transcript: 'x' } } }] }, { choices: [{ index: 0, delta: {}, message: { content: 'Paris.' }, finish_reason: 'stop' }], citations: ['u'] },
        { choices: [], usage: { total_tokens: 3 } }],
    anthropic: [{ type: 'message_start', message: { id: 'm', type: 'message', role: 'assistant', model: 'm', content: [], usage: { input_tokens: 1 } } }, { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
        { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Paris.' } }, { type: 'content_block_delta', index: 0, delta: { type: 'citations_delta', citation: { type: 'char_location', cited_text: 'c' } } }, { type: 'content_block_stop', index: 0 },
        { type: 'content_block_start', index: 1, content_block: { type: 'tool_use', id: 't', name: 'f', input: {} } }, { type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '{"a":1}' } }, { type: 'content_block_stop', index: 1 },
        { type: 'content_block_start', index: 2, content_block: { type: 'connector_text', connector_text: '' } }, { type: 'content_block_delta', index: 2, delta: { type: 'connector_text_delta', connector_text: 'next' } },
        { type: 'side_note', text: 'n' }, { type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 1 } }, { type: 'message_stop' }],
    gemini: [{ candidates: [{ index: 0, content: { role: 'model', parts: [{ text: 'Par' }] } }] }, { candidates: [{ index: 0, content: { parts: [{ text: 'is.' }, { functionCall: { name: 'f', args: { a: 1 } } }] }, groundingMetadata: { groundingChunks: [{ web: { uri: 'u' } }] } }] },
        { candidates: [{ index: 0, finishReason: 'STOP', finishMessage: 'fin' }], usageMetadata: { totalTokenCount: 3 }, modelVersion: 'g' }],
    'openai-responses': [{ type: 'response.created', response: { id: 'r', object: 'response', status: 'in_progress', output: [] } }, { type: 'response.output_item.added', output_index: 0, item: { type: 'message', id: 'm1', role: 'assistant', content: [] } },
        { type: 'response.content_part.added', output_index: 0, content_index: 0, part: { type: 'output_text', text: '', annotations: [] } }, { type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'Paris.' },
        { type: 'response.output_text.annotation.added', output_index: 0, content_index: 0, annotation: { type: 'url_citation', url: 'u' } }, { type: 'response.output_text.done', output_index: 0, content_index: 0, text: 'Paris.' },
        { type: 'response.output_item.done', output_index: 1, item: item[2] }, { type: 'response.function_call_arguments.done', output_index: 1, arguments: '{}' }, { type: 'response.note.added', note: 'n' }, { type: 'response.audio_transcript.delta', delta: 'x' },
        { type: 'response.completed', response: { id: 'r', object: 'response', status: 'completed', output: [item[0], item[2]], usage: { total_tokens: 3 } } }],
    'bedrock-converse': [['messageStart', { role: 'assistant' }], ['contentBlockDelta', { contentBlockIndex: 0, delta: { text: 'Paris.' } }], ['contentBlockDelta', { contentBlockIndex: 0, delta: { citation: { title: 'T' } } }], ['contentBlockStop', { contentBlockIndex: 0 }],
        ['contentBlockStart', { contentBlockIndex: 1, start: { toolUse: { toolUseId: 't', name: 'f' } } }], ['contentBlockDelta', { contentBlockIndex: 1, delta: { toolUse: { input: '{"a":1}' } } }], ['contentBlockDelta', { contentBlockIndex: 2, delta: { reasoningContent: { text: 'Hm.' } } }],
        ['newEvent', { note: 'n' }], ['messageStop', { stopReason: 'end_turn', additionalModelResponseFields: { f: 'g' } }], ['metadata', { usage: { totalTokens: 3 }, trace: { guardrail: { modelOutput: ['raw'] } } }]]
};
const ES = 'application/vnd.amazon.eventstream', SSE = 'text/event-stream';
function frame(type, obj) { return { headers: { ':event-type': type, ':content-type': 'application/json', ':message-type': 'event' }, payload: JSON.stringify(obj) }; }
Object.keys(EVENTS).concat(['bedrock-invoke', 'gemini array']).forEach(function (f, n) {
    test('marker anywhere: ' + ROUNDS + ' ' + f + ' streams', function () {
        const r = rng(SEED + 3000 + n), invoke = f === 'bedrock-invoke', array = f === 'gemini array', list = EVENTS[invoke ? 'anthropic' : (array ? 'gemini' : f)], es = f === 'bedrock-converse', kind = es || invoke ? 'eventstream' : 'sse', type = es || invoke ? ES : SSE;
        for (let i = 0; i < ROUNDS; i++) {
            const at = Math.floor(r() * list.length);
            if (at === list.length - 1 && JSON.stringify(list[at]) === '{"type":"message_stop"}' && r() < 0.5) { i--; continue; }       // it has one place, for a word
            const p = next(es ? list[at][1] : list[at], r, '', function (x) { return !(f === 'openai-responses' && x.at[0] === 'response' && SETTINGS.has(String(x.at[1]))); });
            const events = list.map(function (e, j) { return j === at ? (es ? [e[0], p.v] : p.v) : e; });
            if (array) { check(f + ', chunk ' + at, L.exchange({ req: L.req(L.P.geminiStream, { contents: [L.user('ASK')] }), airs: ['allow-prompt', 'allow-prompt-response'], reply: L.reply(events) }).response, p, events[at], true); continue; }
            const bytes = es ? streams.encode(events.map(function (e) { return frame(e[0], e[1]); }))
                : (invoke ? streams.encode(events.map(function (e) { return frame('chunk', { bytes: Buffer.from(JSON.stringify(e)).toString('base64') }); }))
                    : Buffer.from(events.map(function (e) { return 'data: ' + JSON.stringify(e) + '\n\n'; }).join('')));
            const a = streams.assembleReply(f, kind, bytes, type, { duplicateKey: core.lib.duplicateKey });
            const reply = { status: 200, headers: { 'Content-Type': type }, body: bytes, streamed: kind, json: a.json, unreadable: a.unreadable, exception: a.exception };
            const x = L.exchange({ req: ASKS[f], airs: ['allow-prompt', 'allow-prompt-response'], reply: reply }).response;
            check(f + ' stream, event ' + at, x, p, events[at], true);
        }
    });
});
