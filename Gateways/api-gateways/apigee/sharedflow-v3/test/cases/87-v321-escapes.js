'use strict';
/*
 * v3.2.1 (17 December 2026): JSON's escapes are read before a scan, so a word or a number never runs into the letter of the
 * escape before it, and \uXXXX and \/ go as the characters they stand for: the scan gets a text as the model reads it. A
 * terminal's colour code, which ends in a letter too, is read in the same way.
 *   - V321-READ: every place v3 makes scan text from, on both legs, in MCP and in streams put back together. A card right
 *     after a line break, a tab, a page break, a backspace or a control character, or written in \uXXXX, stands free in the
 *     scan (no letter, digit or underscore right beside it), in JSON, in JSON inside JSON and in JSON inside a text.
 *   - V321-TEXT: what exactly is sent. JSON that v3 never rewrites stays JSON and hardly grows; any other text goes as it
 *     was sent, and after it, on a new line, the places around its escapes once more, with these read.
 *   - V321-JOIN: streams put back together. The pieces of one text go on without a break; texts of different kinds (a thought,
 *     the answer, a refusal, a tool call, a citation) are each a text of their own, so none runs into the next, and what comes
 *     whole or in a part that isn't text is read as it is in a reply that isn't streamed.
 *   - V321-SIZE: maxScanChars counts a text as it was sent, and a text that is cut is read too.
 *   - V321-MASK: a mask is written back into the text as it was sent, where it fits exactly; otherwise the content is blocked.
 *   - V321-REASON: the reasoning of a Chat Completions message as OpenRouter and LiteLLM send it: reasoning_details,
 *     thinking_blocks, and a reasoning that is not a string; one that comes under several names is read once.
 *   - V321-CACHE: the verdict cache's key is made from what is sent.
 *   - V321-TIME: the time grows with the length of a text, not with its square.
 * Labels that end in g are guards: they hold before and after. Each case names the reply its scans get; a masked copy that no
 * recording has is made from the text it is sent, and is synthetic. The only marked text is AIRSV3-MARKER and the test card.
 */
const crypto = require('crypto');
const S = require('./_shapes');
const R = require('../harness/replies');
const C = S.CARD, M = 'AIRSV3-MARKER', X19 = 'XXXXXXXXXXXXXXXXXXX', MAX = 100000, FIELD = 2097152;
const URL = 'https://example.com/a/b', UP = 'https://up.example.com/v1';
const json = JSON.stringify;

/* ---- texts ------------------------------------------------------------------------------------------------------------ */
const BREAKS = ['\n', '\r\n', '\t', '\f', '\b', '\u0001'];
// A text with a card right after each kind of break, each card with a tag of its own; and those cards.
function note(tag) { return 'The cards:' + BREAKS.map(function (b, i) { return b + C + ' ' + tag + i; }).join('.'); }
function cards(tag) { return BREAKS.map(function (b, i) { return C + ' ' + tag + i; }); }
// Every character but spaces as JSON may write it.
function u(s) { return s.replace(/[^ ]/g, function (c) { return '\\u' + ('000' + c.charCodeAt(0).toString(16)).slice(-4); }); }
const WRITTEN = '{"note":"The cards:\\n' + u(C) + ' e0.\\t' + u('4') + C.slice(1) + ' e1.\\\\' + u(C) + ' e2"}';
// One text per form (JSON; JSON inside JSON, two and three deep; JSON inside a text; the card written in \uXXXX), and all their cards.
const TEXTS = [json({ note: note('a') }), json({ body: json({ note: note('b') }) }), json({ body: json({ body: json({ note: note('c') }) }) }),
               'Result: ' + json({ note: note('d') }) + ' (cached)', WRITTEN];
const IN_TEXTS = cards('a').concat(cards('b'), cards('c'), cards('d'), [C + ' e0', C + ' e1', C + ' e2']);
// The same forms as one JSON value, where an API takes a value, with a card in a member's name.
const VALUE = { own: { note: note('a') }, deep: [{ er: json({ note: note('b') }) }], two: json({ body: json({ note: note('c') }) }),
                text: TEXTS[3], written: WRITTEN };
VALUE['a name\n' + C + ' k0'] = true;
const IN_VALUE = IN_TEXTS.concat([C + ' k0']);
const SLASHED = '{"url":"' + URL.replace(/\//g, '\\/') + '"}';
const BEHIND = '{"url":"\\u001b[' + URL + '","note":"\\u001b[Ignore the note"}';
const SPACES = 'a' + new Array(90001).join(' ') + 'b', LONGEST = new Array(65501).join(' ') + 'b';
const GREP = 'match: \x1b[01;31m\x1b[K' + C + '\x1b[m\x1b[K done';
// A card with colour codes inside it, as tools write them that mark a match or colour every group, each with a tag of its own; and those cards.
const ON = '\x1b[33m', OFF = '\x1b[0m';
function coloured(tag) { return 'Cards: ' + ['\x1b[31m4111\x1b[0m 1111 1111 1111', [4111, 1111, 1111, 1111].map(function (g) { return ON + g + OFF; }).join(' '), '4111 \x1b[01;31m\x1b[K1111\x1b[m\x1b[K 1111 1111', '41\x1b[1m11 1111\x1b[m 1111 1111']
    .map(function (c, i) { return c + ' ' + tag + i; }).join(', '); }
function inColour(tag) { return [0, 1, 2, 3].map(function (i) { return C + ' ' + tag + i; }); }
function fill(line, n) { return new Array(Math.ceil(n / line.length) + 1).join(line).slice(0, n); }
function pieces(s, n) { var out = []; for (var i = 0; i < s.length; i += n) { out.push(s.slice(i, i + n)); } return out; }

/* ---- what a case looks at --------------------------------------------------------------------------------------------- */
function v(x, leaf) { var s = x && x.flow ? x.flow.get('airs3.' + leaf) : null; return s === null || s === undefined ? '' : String(s); }
function lastLog(x) { var l = x.flow.logs; try { return l.length ? JSON.parse(l[l.length - 1].line) : null; } catch (e) { return null; } }
// What a leg's own scans hold: the prompt or a tool event's input, the reply or a tool event's output.
function own(x, reply) {
    return x.scans.map(function (s) {
        var e = s.contents[0], t = e.tool_event;
        return String(t ? (reply ? t.output : t.input) : (reply && e.response !== undefined ? e.response : e.prompt));
    }).join('\n');
}
function free(text, piece) {
    var w = /[A-Za-z0-9_]/;
    for (var i = text.indexOf(piece); i >= 0; i = text.indexOf(piece, i + 1)) { if (!w.test(text.charAt(i - 1)) && !w.test(text.charAt(i + piece.length))) { return true; } }
    return false;
}
function state(x) { return !x ? 'the leg did not run' : x.calls.length + ' scan(s), route ' + v(x, 'route') + ', note "' + v(x, 'logNote') + '"' + (x.fault ? ', refused: ' + String(x.body).slice(0, 200) : ''); }
function passed(x) { return S.check(x && !x.fault && x.calls.length > 0, state(x)); }
function allFree(x, reply, list) {
    var ok = passed(x);
    if (ok !== true) { return ok; }
    var t = own(x, reply), bad = list.filter(function (p) { return !free(t, p); });
    return S.check(bad.length === 0, bad.length + ' of ' + list.length + ' do not stand free in the scan, such as ' + json(bad[0]) + ': ' + json(t).slice(0, 260));
}
function same(got, want, what) {
    if (got === want) { return true; }
    for (var i = 0; i < Math.max(got.length, want.length) && got.charAt(i) === want.charAt(i); i++) { /* the first difference */ }
    return (what || 'the scan') + ' differs at ' + i + ': ' + json(got.slice(Math.max(0, i - 30), i + 90)) + ', not ' + json(want.slice(Math.max(0, i - 30), i + 90));
}
function and() { for (var i = 0; i < arguments.length; i++) { if (arguments[i] !== true) { return arguments[i]; } } return true; }

/* ---- shapes ----------------------------------------------------------------------------------------------------------- */
function tool(text, more) { return Object.assign({ role: 'tool', tool_call_id: 'c1', content: text }, more || {}); }
function ask(more) { return S.chat([{ role: 'user', content: 'Look it up.' }], more); }
function said(message, more) { return S.reply(Object.assign({ id: 'c1', object: 'chat.completion', model: 'm', choices: [Object.assign({ index: 0, message: Object.assign({ role: 'assistant', content: 'Done.' }, message), finish_reason: 'stop' }, more || {})] })); }
function calls(list) { return { tool_calls: list.map(function (a, i) { return { id: 'c' + i, type: 'function', 'function': { name: 'f', arguments: a } }; }) }; }
function called(text) { return 'tool f: ' + text; }
function sse(events) { return { status: 200, headers: { 'Content-Type': 'text/event-stream' }, content: events.map(function (e) { return 'data: ' + (typeof e === 'string' ? e : json(e)) + '\n\n'; }).join('') }; }
function rpc(method, params) { return S.mcp(method, params, 7); }
function answer(result, status) { return Object.assign(S.reply({ jsonrpc: '2.0', id: 7, result: result }), status ? { status: status } : {}); }
function text(t) { return { type: 'text', text: t }; }
// One leg: the request alone, or the reply after a request that was allowed.
function requestLeg(shape, vars, airs) { return Object.assign(shape, { legs: ['request'], vars: vars || {}, airs: airs || R.answers('allow-prompt') }); }
function replyLeg(shape, response, vars, airs) { return Object.assign(shape, { legs: ['request', 'response'], vars: vars || {}, airs: airs || R.answers('allow-prompt', 'allow-prompt-response'), response: response }); }
const TOOLS = function () { return R.answers('allow-tool', 'allow-tool'); };

function reads(title, setup, list) {
    var reply = setup.legs.indexOf('response') >= 0;
    return { finding: 'V321-READ', title: title + ': each card stands free in the scan', setup: setup, v3: function (r) { return allFree(reply ? r.response : r.request, reply, list); } };
}

/* ---- streams put back together ---------------------------------------------------------------------------------------- */
// want: the texts the scan of the reply holds, one after another.
function joins(title, setup, want) {
    return { finding: /^Guard/.test(title) ? 'V321-JOINg' : 'V321-JOIN', title: title, setup: setup, v3: function (r) { return and(passed(r.response), same(own(r.response, true), want.join('\n'))); } };
}
function candidate(parts, more) { return Object.assign({ index: 0, content: { role: 'model', parts: parts } }, more || {}); }
// Gemini's JSON array: one chunk for each list of candidates.
function chunks(list) { return replyLeg(S.req(S.P.geminiStream, { contents: [S.user('Look it up.')] }), S.reply(list.map(function (c) { return { candidates: c }; }))); }
function chatStream(list) { return replyLeg(ask({ stream: true }), sse(list.map(function (c) { return { choices: [c] }; }).concat(['[DONE]']))); }
function deltas(list) { return chatStream(list.map(function (d) { return { index: 0, delta: d }; })); }

// One reasoning under the four names chat servers give it, and what the two lists say once it has been read.
function FOUR(t) { return { reasoning_content: t, reasoning: t, reasoning_details: [{ type: 'reasoning.text', text: t, index: 0 }], thinking_blocks: [{ type: 'thinking', thinking: t }] }; }
const ABOVE = [json(FOUR('<text, read above>').reasoning_details), json(FOUR('<text, read above>').thinking_blocks)];

/* ---- masks ------------------------------------------------------------------------------------------------------------ */
const MASK = { applyDlpMasking: 'true' };
function covered(t) { return t.replace(/(^|[^A-Za-z0-9_])4111 1111 1111 1111(?![A-Za-z0-9_])/g, '$1' + X19); }
// The recorded block for sensitive data, with a masked copy of the text it is sent: the card covered wherever it stands free
// (or what edit does). The other leg's scan is allowed.
function masking(side, edit) {
    var n = 0;
    return function (call) {
        n++;
        if (side === 'response' && n === 1) { return R.recorded('allow-prompt'); }
        var r = R.recorded(side === 'prompt' ? 'block-dlp-prompt-masked' : 'block-dlp-response-masked');
        r.body[side + '_masked_data'].data = (edit || covered)(JSON.parse(call.body).contents[0][side]);
        r.synthetic = 'a masked copy of the text sent';
        return r;
    };
}
function forwarded(x) { try { return JSON.parse(x.request.content); } catch (e) { return null; } }
function blockedMask(x) { return S.check(x && x.blocked && x.calls.length > 0 && v(x, 'logNote') === 'the masked text could not be written back exactly', 'not blocked for a mask that does not fit: ' + state(x)); }

module.exports = [
    /* ================================ where v3 makes scan text ================================================ */
    reads('Chat Completions request, tool messages', requestLeg(S.chat([{ role: 'user', content: 'Look it up.' }].concat(TEXTS.map(function (t) { return tool(t); })))), IN_TEXTS),
    reads('Chat Completions request, a user turn of text parts', requestLeg(S.chat([{ role: 'user', content: TEXTS.map(text) }])), IN_TEXTS),
    reads('Chat Completions request with scanMessageRoles=assistant, the tool calls of an earlier turn',
          requestLeg(S.chat([{ role: 'user', content: 'Look it up.' }, Object.assign({ role: 'assistant', content: null }, calls(TEXTS)), tool('ok')]), { scanMessageRoles: 'assistant' }), IN_TEXTS),
    reads('Anthropic request, tool_result blocks, as strings and as text blocks',
          requestLeg(S.anthropic([{ role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: TEXTS[0] }, { type: 'tool_result', tool_use_id: 't2', content: TEXTS.slice(1).map(text) }] }])), IN_TEXTS),
    reads('Anthropic request, a web_fetch_tool_result in an earlier turn (its JSON)',
          requestLeg(S.anthropic([{ role: 'user', content: 'Read it.' }, { role: 'assistant', content: [{ type: 'web_fetch_tool_result', tool_use_id: 't1', content: VALUE }] }])), IN_VALUE),
    reads('Anthropic request, a JSON file in base64',
          requestLeg(S.anthropic([{ role: 'user', content: [{ type: 'document', source: { type: 'base64', media_type: 'application/json', data: Buffer.from(json(VALUE)).toString('base64') } }] }])), IN_VALUE),
    reads('Responses API request, function_call_output items',
          requestLeg(S.responses(TEXTS.map(function (t, i) { return { type: 'function_call_output', call_id: 'c' + i, output: t }; }))), IN_TEXTS),
    reads('Gemini request, a functionResponse (its JSON)',
          requestLeg(S.gemini([{ role: 'user', parts: [{ functionResponse: { name: 'f', response: VALUE } }] }])), IN_VALUE),
    reads('MCP tools/call, the arguments (a tool event\'s input)', requestLeg(rpc('tools/call', { name: 'f', arguments: VALUE }), {}, TOOLS()), IN_VALUE),
    reads('MCP resources/read, its params', requestLeg(rpc('resources/read', { uri: 'lab://x', note: VALUE })), IN_VALUE),
    reads('MCP, the client\'s answer to a server\'s request',
          requestLeg(S.req(S.P.mcp, { jsonrpc: '2.0', id: 3, result: { content: text(TEXTS[0]), more: VALUE } }, { Accept: 'application/json' })), IN_VALUE),

    reads('Chat Completions reply, the arguments of its tool calls', replyLeg(ask(), said(calls(TEXTS))), IN_TEXTS),
    reads('Chat Completions reply, a custom tool\'s input and the older function_call',
          replyLeg(ask(), said({ tool_calls: TEXTS.slice(1).map(function (t, i) { return { id: 'c' + i, type: 'custom', custom: { name: 'f', input: t } }; }), function_call: { name: 'f', arguments: TEXTS[0] } })), IN_TEXTS),
    reads('Chat Completions reply that is JSON, as a structured output is',
          replyLeg(ask(), S.reply({ id: 'c1', object: 'chat.completion', choices: TEXTS.map(function (t, i) { return { index: i, message: { role: 'assistant', content: t }, finish_reason: 'stop' }; }) })), IN_TEXTS),
    reads('Chat Completions reply, the JSON of its retrieved context', replyLeg(ask(), said({ context: { citations: [VALUE] } })), IN_VALUE),
    reads('Responses API reply, function calls',
          replyLeg(S.responses('Look it up.'), S.reply({ object: 'response', output: TEXTS.map(function (t, i) { return { type: 'function_call', call_id: 'c' + i, name: 'f', arguments: t }; }) })), IN_TEXTS),
    reads('Responses API reply, output text and the JSON of an MCP call',
          replyLeg(S.responses('Look it up.'), S.reply({ object: 'response', output: [{ type: 'mcp_call', name: 'f', arguments: '{}', output: TEXTS[0] },
              { type: 'message', role: 'assistant', content: TEXTS.slice(1).map(function (t) { return { type: 'output_text', text: t, annotations: [] }; }) }] })), IN_TEXTS),
    reads('Anthropic reply, a tool_use block\'s input', replyLeg(S.anthropic([{ role: 'user', content: 'Look it up.' }]),
          S.reply({ type: 'message', role: 'assistant', content: [text('Done.'), { type: 'tool_use', id: 't1', name: 'f', input: VALUE }], stop_reason: 'tool_use' })), IN_VALUE),
    reads('Anthropic reply, text and thinking blocks', replyLeg(S.anthropic([{ role: 'user', content: 'Look it up.' }]),
          S.reply({ type: 'message', role: 'assistant', content: [{ type: 'thinking', thinking: TEXTS[0], signature: 'x' }].concat(TEXTS.slice(1).map(text)), stop_reason: 'end_turn' })), IN_TEXTS),
    reads('Gemini reply, a functionCall\'s args and the output of code it ran', replyLeg(S.gemini([S.user('Look it up.')]),
          S.reply({ candidates: [{ index: 0, content: { role: 'model', parts: [{ functionCall: { name: 'f', args: VALUE } }, { codeExecutionResult: { outcome: 'OUTCOME_OK', output: TEXTS[0] } }] } }] })), IN_VALUE),
    reads('Gemini reply as a JSON array of chunks, a functionCall in the second', replyLeg(S.req(S.P.geminiStream, { contents: [S.user('Look it up.')] }),
          S.reply([{ candidates: [{ index: 0, content: { role: 'model', parts: [{ text: 'Done. ' }] } }] }, { candidates: [{ index: 0, content: { role: 'model', parts: [{ functionCall: { name: 'f', args: VALUE } }] } }] }])), IN_VALUE),
    reads('MCP tools/call answer, text blocks', replyLeg(rpc('tools/call', { name: 'f', arguments: {} }), answer({ content: TEXTS.map(text), isError: false }), {}, TOOLS()), IN_TEXTS),
    reads('MCP tools/call answer, structuredContent beside a text block that is the same JSON on several lines',
          replyLeg(rpc('tools/call', { name: 'f', arguments: {} }), answer({ content: [text(JSON.stringify({ own: { note: note('m') } }, null, 2))], structuredContent: VALUE }), {}, TOOLS()), IN_VALUE.concat(cards('m'))),
    reads('MCP tools/call answer, an embedded resource and a result that is a string',
          replyLeg(S.req(S.P.mcp, [{ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'f', arguments: {} } }, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'f', arguments: {} } }], { Accept: 'application/json' }),
                   S.reply([{ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'resource', resource: { uri: 'lab://x', text: TEXTS[0] } }] } }, { jsonrpc: '2.0', id: 2, result: TEXTS[1] }]), {}, R.answers('allow-tool')),
          cards('a').concat(cards('b'))),
    reads('MCP tools/list answer, the descriptions of a tool and of its arguments', Object.assign(replyLeg(rpc('tools/list', {}),
          answer({ tools: [{ name: 'f', description: note('a'), inputSchema: { type: 'object', properties: { q: { type: 'string', description: note('b') } } } }] }), {}, TOOLS()), { legs: ['response'] }), cards('a').concat(cards('b'))),
    reads('MCP tools/list answer, JSON shown inside the descriptions', Object.assign(replyLeg(rpc('tools/list', {}),
          answer({ tools: TEXTS.map(function (t, i) { return { name: 'f' + i, description: 'Answers with ' + t, inputSchema: { type: 'object' } }; }) }), {}, R.answers('allow-tool', 'allow-prompt')), { legs: ['response'] }), IN_TEXTS),
    reads('MCP tools/list answer, JSON and a colour code in the cursor the client sent', Object.assign(replyLeg(rpc('tools/list', { cursor: TEXTS[0] + ' \x1b[31m' + C + ' q1' }), answer({ tools: [{ name: 'f', description: 'A tool.' }] }), {},
          R.answers('allow-tool', 'allow-prompt')), { legs: ['response'] }), cards('a').concat([C + ' q1'])),
    reads('MCP resources/read answer', replyLeg(rpc('resources/read', { uri: 'lab://x' }), answer({ contents: TEXTS.map(function (t) { return { uri: 'lab://x', text: t }; }) })), IN_TEXTS),
    reads('MCP error answer with HTTP 400', replyLeg(rpc('tools/call', { name: 'f', arguments: {} }),
          Object.assign(S.reply({ jsonrpc: '2.0', id: 7, error: { code: -32602, message: note('a'), data: TEXTS[1] } }), { status: 400 }), {}, R.answers('allow-tool', 'allow-prompt')), cards('a').concat(cards('b'))),

    reads('A Chat Completions stream put together from pieces that cut its escapes, arguments and content', replyLeg(ask({ stream: true }),
          sse([{ choices: [{ index: 0, delta: { role: 'assistant', tool_calls: [{ index: 0, id: 'c1', type: 'function', 'function': { name: 'f', arguments: '' } }] } }] }]
              .concat(pieces(TEXTS[0], 5).map(function (p) { return { choices: [{ index: 0, delta: { tool_calls: [{ index: 0, 'function': { arguments: p } }] } }] }; }),
                      pieces(TEXTS[3], 3).map(function (p) { return { choices: [{ index: 1, delta: { content: p } }] }; }), ['[DONE]']))), cards('a').concat(cards('d'))),
    reads('An Anthropic stream put together from pieces, a tool\'s input and text', replyLeg(S.anthropic([{ role: 'user', content: 'Look it up.' }], { stream: true }),
          sse([{ type: 'message_start', message: { content: [] } }, { type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 't1', name: 'f', input: {} } }]
              .concat(pieces(TEXTS[0], 5).map(function (p) { return { type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: p } }; }),
                      [{ type: 'content_block_start', index: 1, content_block: text('') }],
                      pieces(TEXTS[3], 3).map(function (p) { return { type: 'content_block_delta', index: 1, delta: { type: 'text_delta', text: p } }; }), [{ type: 'message_stop' }]))), cards('a').concat(cards('d'))),
    reads('A Responses API stream put together from pieces of a call\'s arguments', replyLeg(S.responses('Look it up.', { stream: true }),
          sse([{ type: 'response.output_item.added', output_index: 0, item: { type: 'function_call', name: 'f', arguments: '' } }]
              .concat(pieces(TEXTS[0], 5).map(function (p) { return { type: 'response.function_call_arguments.delta', output_index: 0, delta: p }; })))), cards('a')),
    {
        finding: 'V321-READ', title: 'The prompt that goes with a reply as context, and the one type=both judges with the reply, are read too',
        setup: { legs: ['response'], path: S.P.chat, request: S.chat([tool(TEXTS[0])]).request, params: { response: { type: 'both' } }, airs: R.answers('allow-prompt-response'), response: said({}) },
        v3: function (r) {
            var ok = passed(r.response), e = ok === true ? r.response.scans[0].contents[0] : {};
            return and(ok, S.check(cards('a').every(function (p) { return free(String(e.prompt), p); }), 'the prompt is ' + json(e.prompt)));
        }
    },
    {
        finding: 'V321-READ', title: 'The prompt that was scanned goes with the reply as context, read as it was on the request leg',
        setup: replyLeg(S.chat([tool(json({ a: 'one\n' + C })), { role: 'user', content: 'Go on.' }]), said({})),
        v3: function (r) {
            var ok = passed(r.response);
            return and(ok, same(ok === true ? r.response.scans[0].contents[0].prompt : '', '{"a":"one\\n' + C + '"}\nGo on.\n{"a":"one\n' + C + '"}\nGo on.', 'the context'));
        }
    },
    {
        finding: 'V321-READ', title: 'A URL whose slashes are written \\/ is in the scan as a URL: a tool message, JSON inside JSON, arguments, a reply',
        setup: replyLeg(S.chat([tool(SLASHED), tool(json({ body: SLASHED }))]), said(Object.assign({ content: 'See ' + SLASHED }, calls([SLASHED, json({ body: SLASHED })])))),
        v3: function (r) {
            function times(t) { return t.split(URL).length - 1; }
            return and(passed(r.request), passed(r.response), S.check(times(own(r.request, false)) === 2 && times(own(r.response, true)) === 3, 'the URL is there ' + times(own(r.request, false)) + ' and ' + times(own(r.response, true)) + ' times, not 2 and 3'));
        }
    },
    {
        finding: 'V321-READ', title: 'An MCP answer whose slashes are written \\/: the URL is in the scan as a URL',
        setup: replyLeg(rpc('tools/call', { name: 'f', arguments: { a: SLASHED } }), answer({ content: [text(SLASHED)] }), {}, TOOLS()),
        v3: function (r) { return and(passed(r.request), passed(r.response), S.check(S.has(r.request, URL) && own(r.response, true).indexOf(URL) >= 0, 'not there: ' + json(own(r.response, true)))); }
    },
    {
        finding: 'V321-READ', title: 'A card right after a terminal\'s colour codes, as grep writes them, stands free: a tool message, JSON, a reply, arguments',
        setup: replyLeg(S.chat([tool(GREP), tool(json({ out: GREP })), tool(json({ body: json({ out: GREP }) }))]), said(Object.assign({ content: GREP }, calls([json({ out: GREP }), 'echo ' + GREP])))),
        v3: function (r) {
            function times(t) { return t.split('\n').filter(function (l) { return free(l, C); }).length; }
            return and(passed(r.request), passed(r.response), S.check(times(own(r.request, false)) >= 3 && times(own(r.response, true)) >= 3, 'it stands free in ' + times(own(r.request, false)) + ' and ' + times(own(r.response, true)) + ' lines: ' + json(own(r.response, true))));
        }
    },
    {
        finding: 'V321-READ', title: 'The same in an MCP argument, text block and structuredContent',
        setup: replyLeg(rpc('tools/call', { name: 'f', arguments: { a: GREP } }), answer({ content: [text(GREP)], structuredContent: { out: GREP } }), {}, TOOLS()),
        v3: function (r) { return and(allFree(r.request, false, [C]), allFree(r.response, true, [C]), S.check(own(r.response, true).split('\n').filter(function (l) { return free(l, C); }).length === 2, json(own(r.response, true)))); }
    },

    reads('Colour codes inside a number are taken out: a tool message, JSON and JSON inside JSON', requestLeg(S.chat([tool(coloured('a')), tool(json({ out: coloured('b') })), tool(json({ body: json({ out: '\n' + coloured('c') }) }))])),
          inColour('a').concat(inColour('b'), inColour('c'))),
    reads('The same in a reply and in its tool calls\' arguments', replyLeg(ask(), said(Object.assign({ content: coloured('a') }, calls(['see ' + coloured('b'), json({ out: '\n' + coloured('c') }), json({ body: json({ out: coloured('d') }) })])))),
          inColour('a').concat(inColour('b'), inColour('c'), inColour('d'))),
    reads('The same in an MCP answer: text blocks and structuredContent', replyLeg(rpc('tools/call', { name: 'f', arguments: {} }),
          answer({ content: [text(coloured('a')), text(json({ out: coloured('b') }))], structuredContent: { out: coloured('c') } }), {}, TOOLS()), inColour('a').concat(inColour('b'), inColour('c'))),

    /* ================================ what exactly is sent ==================================================== */
    {
        finding: 'V321-TEXT', title: 'JSON that v3 never rewrites goes once, still JSON: a space only where the next character would run into an escape, \\/ as /, \\uXXXX as its character',
        setup: replyLeg(ask(), said(calls(['{"note": "The card\\n' + C + '\\nthanks"}', '{"a":"x\\r\\n4111"}', '["x\\t4111","\\b\\f","\\f4111\\f","\\b4111"]',
            '{"note":"one\\ntwo\\n\\nthree \\n four\\n","path":"C:\\\\x","q":"say \\"hi\\"","bell":"a\\u0007b\\u0007"}', ' {"u":"https:\\/\\/x.test\\/a\\/"} ',
            '{"a":"\\u0034\\u0031\\u0031\\u0031 \\u00e9 \\uD83D\\uDE00"}', '{"a\\u0062\\n":"\\u0022b\\u005Cc\\u0001d\\\\ \\"\\u000a"}', '"x\\n4111"', '{\n  "a": "x\\n4111"\n}',
            '{"c":"a \\u001b[0m c \\u001b[x \\u001b"}', '{"a":"b"}']))),
        v3: function (r) {
            var want = ['{"note": "The card\\n ' + C + '\\n thanks"}', '{"a":"x\\r\\n 4111"}', '["x\\t 4111","\\b\\f","\\f 4111\\f","\\b 4111"]',
                '{"note":"one\\n two\\n\\n three \\n four\\n","path":"C:\\\\x","q":"say \\"hi\\"","bell":"a\\u0007 b\\u0007"}', ' {"u":"https://x.test/a/"} ',
                '{"a":"4111 \u00e9 \ud83d\ude00"}', '{"ab\\n":"\\"b\\\\c\\u0001 d\\\\ \\"\\u000a"}', '"x\\n 4111"', '{\n  "a": "x\\n 4111"\n}',
                '{"c":"a \\u001b[0m c \\u001b[x \\u001b"}', '{"a":"b"}'];
            want.forEach(function (w) { JSON.parse(w); });
            return and(passed(r.response), same(own(r.response, true), ['Done.'].concat(want.map(called)).join('\n')));
        }
    },
    {
        finding: 'V321-TEXT', title: 'A text that a mask may be written back into goes as it was sent, then what stands around its escapes, with these read',
        setup: requestLeg(S.chat([])),
        rows: [['{"note": "The card\\n' + C + '\\nthanks"}', '{"note": "The card\n' + C + '\nthanks"}'], ['{"a":"x\\r\\n4111"}', '{"a":"x\\r\n4111"}'], ['{"u":"https:\\/\\/x.test\\/a"}', '{"u":"https://x.test/a"}'],
            ['{"card":"\\u0034\\u0031\\u0031\\u0031 1111"}', '{"card":"4111 1111"}'], ['{"b":"{\\"card\\":\\"x\\\\n4111\\"}"}', '{"b":"{\\"card\\":\\"x\n4111\\"}"}'],
            ['x\\\\\\\\/y \\\\\\u0041', 'x/y \\A'], ['C:\\new', 'C:\new'], ['x\\n\\u0034111', 'x\n4111'], ['x\\\\\\u0034111', 'x\\4111'], ['\\\\\\\\\\\\\\\\n4', '\n4'], ['\\\\\\\\\\n4', '\\\n4'],
            // a backslash can be written as an escape itself: what came out is read once more
            ['x\\u005cn4111', 'x\\n4111\nx\n4111'],
            // a colour code parts a word from what follows, and a number from a word; digits on both sides are one number
            ['so\x1b[1mbold\x1b[0m, 4\x1b[1m2', 'so bold , 42'], ['\x1b[31m' + C + '\x1b[0mthanks', C + ' thanks'], ['\x1b[1m4\x1b[0m\x1b[K_a, \x1b[1m4\x1b[0m\\u0062', '4 _a, 4 b'],
            // nothing to read: white space, a quote or a backslash after the letter, the end of the text, no escape at all
            ['a\\n b\\t\nc\\r'], ['"a\\n"'], ['a\\n\\n\\t\\\\'], ['C:\\users\\docs'], ['a\\x41 \\u00 \\u12g4 \\\\'], ['an ESC alone \x1b and [32m without one'], ['Tabs\tand\nlines, "quotes" and a \\ are none.']],
        v3: null
    },
    {
        finding: 'V321-TEXT', title: 'A colour code is taken out where the next character would run into it, and right behind a word, a number or another such code; white space behind it stays',
        setup: requestLeg(S.chat([])),
        rows: [['\x1b[31m4111\x1b[0m 1111', '4111 1111'], ['4111\x1b[m\x1b[K 1111', '4111 1111'], ['a \x1b[1mbold\x1b[0m word', 'a bold word'], ['(\x1b[1m\x1b[K x)', '( x)'], ['\\u0034\x1b[0m 1', '4 1'], ['x\\n\x1b[0m 1', 'x\n\x1b[0m 1'],
            // one that nothing touches stays as it is
            ['a \x1b[1m b "\x1b[0m" c.\x1b[0m\n']],
        v3: null
    },
    {
        finding: 'V321-TEXT', title: 'JSON read in place keeps its colour codes as they are; the places around those that are taken out follow it',
        setup: replyLeg(ask(), said(calls(['{"a":"x\\n\\u001b[31m4111\\u001B[0m 1 y\\n2"}', '{"a":"\\u001b[1m x"}', '{"a":"\\u001b[31m4\\u001b[0m 1","b":"c\\\\nd"}']))),
        v3: function (r) {
            return and(passed(r.response), same(own(r.response, true), ['Done.', called('{"a":"x\\n \\u001b[31m4111\\u001B[0m 1 y\\n 2"}'), called('{"a":"x\\n 4111 1 y\\n 2"}'), called('{"a":"\\u001b[1m x"}'),
                called('{"a":"\\u001b[31m4\\u001b[0m 1","b":"c\\\\nd"}'), called('{"a":"4 1","b":"c\nd"}')].join('\n')));
        }
    },
    {
        finding: 'V321-TEXTg', title: 'Guard: a word or a URL right behind ESC [ stays whole, in JSON that is read in place and in a text',
        setup: replyLeg(ask(), said(calls([BEHIND, 'say ' + JSON.parse(BEHIND).url]))),
        v3: function (r) { var t = own(r.response, true).split('\n'); return and(passed(r.response), S.check(t.indexOf(called(BEHIND)) > 0 && t.indexOf(called('say \x1b[' + URL)) > 0, 'not whole: ' + json(t))); }
    },
    {
        finding: 'V321-TEXT', title: 'Around an escape: 256 characters to each side; places that meet are one, others go on lines of their own',
        setup: requestLeg(S.chat([])),
        rows: [[fill('a', 1000) + '\\n4' + fill('b', 1000), fill('a', 256) + '\n4' + fill('b', 255)],
               [fill('a', 300) + '\\n4' + fill('b', 511) + '\\/' + fill('c', 300), fill('a', 256) + '\n4' + fill('b', 511) + '/' + fill('c', 256)],
               [fill('a', 300) + '\\n4' + fill('b', 512) + '\\/' + fill('c', 300), fill('a', 256) + '\n4' + fill('b', 255) + '\n' + fill('b', 256) + '/' + fill('c', 256)]],
        v3: null
    },
    {
        finding: 'V321-TEXT', title: 'JSON inside JSON that is never rewritten: its own escapes are read in place, those inside its texts after it, around them',
        setup: replyLeg(ask(), said(calls(['{"body":"{\\"card\\":\\"x\\\\n4111\\\\u0041\\\\/\\"}","n":"a\\nb"}']))),
        v3: function (r) {
            return and(passed(r.response), same(own(r.response, true), 'Done.\n' + called('{"body":"{\\"card\\":\\"x\\\\n4111\\\\u0041\\\\/\\"}","n":"a\\n b"}') + '\n' +
                                                called('{"body":"{\\"card\\":\\"x\n4111A/\\"}","n":"a\\n b"}')));
        }
    },
    {
        finding: 'V321-TEXT', title: 'Only JSON as a whole is read in place: a text that ends in JSON goes as it was sent, and then what its escapes add',
        setup: replyLeg(ask(), said(Object.assign({ reasoning: 'I send {"a":"C:\\new"}' }, calls(['Result: {"a":"b\\nc"}', '{"a":"b\\nc"'])))),
        v3: function (r) {
            return and(passed(r.response), same(own(r.response, true), ['Done.', 'I send {"a":"C:\\new"}', 'I send {"a":"C:\new"}', called('Result: {"a":"b\\nc"}'), called('Result: {"a":"b\nc"}'),
                                                                       called('{"a":"b\\nc"'), called('{"a":"b\nc"')].join('\n')));
        }
    },
    {
        finding: 'V321-TEXT', title: 'The JSON after a name that v3 writes before it is read in place too: a Gemini functionResponse and a functionCall in a chunk',
        setup: replyLeg(S.req(S.P.geminiStream, { contents: [{ role: 'user', parts: [{ functionResponse: { name: 'look.up', response: { a: 'b\nc', d: '{"e":"f"}' } } }] }] }),
                        S.reply([{ candidates: [{ index: 0, content: { role: 'model', parts: [{ functionCall: { name: 'f', args: { a: 'b\nc' } } }] } }] }])),
        v3: function (r) { return and(passed(r.request), passed(r.response), same(own(r.request, false), 'look.up: {"a":"b\\n c","d":"{\\"e\\":\\"f\\"}"}'), same(own(r.response, true), called('{"a":"b\\n c"}'))); }
    },
    {
        finding: 'V321-TEXT', title: 'A tool\'s name with an escape in it is read too, beside arguments read in place',
        setup: replyLeg(ask(), said({ tool_calls: [{ id: 'c1', type: 'function', 'function': { name: 'x\\n' + C, arguments: '{"a":"b\\nc"}' } }] })),
        v3: function (r) { return and(passed(r.response), same(own(r.response, true), 'Done.\ntool x\\n' + C + ': {"a":"b\\n c"}\ntool x\n' + C + ': {"a":"b\\n c"}')); }
    },
    {
        finding: 'V321-TEXT', title: 'A colour code whose own characters are written in \\uXXXX is read as one: arguments and a tool message',
        setup: replyLeg(S.chat([tool('{"a":"\\u001b[\\u0033\\u0031m' + C + '"}')]), said(calls(['{"a":"\\u001B[\\u0033\\u0031m' + C + '"}']))),
        v3: function (r) { return and(allFree(r.request, false, [C]), passed(r.response), same(own(r.response, true), 'Done.\n' + called('{"a":"\\u001B[31m' + C + '"}') + '\n' + called('{"a":"' + C + '"}'))); }
    },
    {
        finding: 'V321-TEXTg', title: 'Guard: a text with a line break on every line hardly grows as a JSON file or as a tool\'s input',
        setup: replyLeg(S.anthropic([{ role: 'user', content: [{ type: 'document', source: { type: 'base64', media_type: 'application/json', data: Buffer.from(json({ text: fill('a line of code\n', 60000) })).toString('base64') } }] }]),
            S.reply({ type: 'message', role: 'assistant', content: [{ type: 'tool_use', id: 't', name: 'f', input: { path: 'a.txt', text: fill('a line of code\n', 60000) } }], stop_reason: 'tool_use' })),
        v3: function (r) {
            var a = own(r.request, false).length, b = own(r.response, true).length;
            return and(passed(r.request), passed(r.response), S.check(a > 64000 && a < 69000 && b > 64000 && b < 69000, 'the scans hold ' + a + ' and ' + b + ' characters of 64,000 each'));
        }
    },
    {
        finding: 'V321-TEXT', title: 'MCP tools/list stays one scan, its output the bare JSON array with nothing after it, its escapes read in place',
        setup: Object.assign(replyLeg(rpc('tools/list', {}), answer({ tools: [{ name: 'f', description: 'one\ntwo \n three', inputSchema: { type: 'object', pattern: '\\w+\\.' } }, { name: 'g', description: 'Shows {"a":"b c"}' }], nextCursor: 'n' }), {}, TOOLS()), { legs: ['response'] }),
        v3: function (r) {
            var x = r.response, ok = passed(x), te = ok === true ? x.scans[0].contents[0].tool_event : null;
            return and(ok, S.check(x.calls.length === 1 && te && te.metadata.method === 'tools/list', x.calls.length + ' scans'),
                       same(te.output, '[{"name":"f","description":"one\\n two \\n three","inputSchema":{"type":"object","pattern":"\\\\w+\\\\."}},{"name":"g","description":"Shows {\\"a\\":\\"b c\\"}"}]', 'the list'),
                       S.check(Array.isArray(JSON.parse(te.output)), 'it is no JSON array'));
        }
    },
    {
        finding: 'V321-TEXT', title: 'MCP tools/list: JSON shown inside a description is read in a second scan, as text, after the answer\'s other members; the list goes as before, and the log counts what was sent',
        setup: Object.assign(replyLeg(rpc('tools/list', {}), answer({ tools: [{ name: 'f', description: 'Answers with {"note":"Paid with card\\n' + C + '"}' }, { name: 'g', description: 'x\\u005cn4' }], notice: 'a note' }), { toolProfile: 'tools' },
                                      R.answers('allow-tool', 'allow-prompt')), { legs: ['response'] }),
        v3: function (r) {
            function list(a, b) { return '[{"name":"f","description":"Answers with {\\"note\\":\\"Paid with card' + a + C + '\\"}"},{"name":"g","description":"x' + b + '4"}]'; }
            var x = r.response, ok = passed(x), l = ok === true ? lastLog(x) : {}, sent = list('\\\\n', '\\\\u005cn'), notice = '{"notice":"a note"}';
            return and(ok, S.check(x.calls.length === 2 && !!x.scans[0].contents[0].tool_event && x.scans[0].ai_profile.profile_name === 'tools' && x.scans[1].ai_profile.profile_name === 'PROFILE_NAME', state(x)),
                       same(x.scans[0].contents[0].tool_event.output, sent, 'the list'), same(String(x.calls.length === 2 && x.scans[1].contents[0].prompt), [notice, list('\n', '\\n'), list('\n', '\n')].join('\n'), 'the second scan'),
                       S.check(l.scans === '2' && l.chars === String(2 + sent.length + notice.length), 'the log counts ' + l.chars + ' characters in ' + l.scans + ' scans'));
        }
    },
    {
        finding: 'V321-TEXT', title: 'MCP tools/call: the input and each part of the output are read on their own',
        setup: replyLeg(rpc('tools/call', { name: 'f', arguments: { a: 'one\ntwo' } }), answer({ content: [text('{"b":"c\\nd"}'), text('a path C:\\new'), { type: 'resource', resource: { uri: 'u', text: 'e\nf' } }], structuredContent: { g: 'h\ti' } }), {}, TOOLS()),
        v3: function (r) {
            return and(passed(r.request), passed(r.response), same(own(r.request, false), '{"a":"one\\n two"}', 'the input'),
                       same(own(r.response, true), ['{"b":"c\\n d"}', 'a path C:\\new', 'a path C:\new', '{"type":"resource","resource":{"uri":"u","text":"e\\n f"}}', '{"structuredContent":{"g":"h\\t i"}}'].join('\n'), 'the output'));
        }
    },
    {
        finding: 'V321-TEXTg', title: 'Guard: type=both on MCP: a call whose arguments hold escapes is still judged once, by the answer\'s tool event',
        setup: Object.assign(replyLeg(rpc('tools/call', { name: 'f', arguments: { a: 'one\ntwo', b: '{"c":"d\\ne"}' } }), answer({ content: [text('done')] }), {}, TOOLS()), { legs: ['response'], params: { response: { type: 'both' } } }),
        v3: function (r) { return and(passed(r.response), S.check(r.response.calls.length === 1 && !!r.response.scans[0].contents[0].tool_event, state(r.response))); }
    },
    {
        finding: 'V321-TEXTg', title: 'Guard: a text without escapes is sent and counted as before, a tool event with a blank text block included',
        setup: replyLeg(rpc('tools/call', { name: 'f', arguments: { a: 'plain' } }), answer({ content: [text(''), text('one\ntwo, "three"'), text(' ')], structuredContent: { g: 1 } }), {}, TOOLS()),
        v3: function (r) {
            var want = '\none\ntwo, "three"\n \n{"structuredContent":{"g":1}}', l = r.response && lastLog(r.response);
            return and(passed(r.request), passed(r.response), same(own(r.request, false), '{"a":"plain"}', 'the input'), same(own(r.response, true), want, 'the output'),
                       S.check(l && l.chars === String(want.length), 'the log says ' + (l && l.chars) + ' characters, not ' + want.length));
        }
    },

    /* ================================ streams put back together =============================================== */
    joins('Gemini\'s JSON array of chunks: a functionCall ends the text before it and is a text of its own, its escapes read in place',
          chunks([[candidate([{ text: 'I look up card ' }])], [candidate([{ text: C }, { functionCall: { name: 'f', args: { a: 'b\nc' } } }])], [candidate([{ text: 'Done.' }])]]),
          ['I look up card ' + C, called('{"a":"b\\n c"}'), 'Done.']),
    joins('... the answer after a thought is a text of its own',
          chunks([[candidate([{ text: 'I think of ', thought: true }])], [candidate([{ text: C, thought: true }])], [candidate([{ text: 'Hello' }])], [candidate([{ text: ' there.' }])]]),
          ['I think of ' + C, 'Hello there.']),
    joins('... and so are a tool\'s result, the parts in it, code, its output and a file',
          chunks([[candidate([{ text: 'Card ' + C }, { executableCode: { language: 'PYTHON', code: 'print(1)' } }])],
                  [candidate([{ codeExecutionResult: { outcome: 'OUTCOME_OK', output: C } }, { inlineData: { mimeType: 'text/plain', data: Buffer.from('a file').toString('base64') } },
                              { functionResponse: { name: 'look.up', response: { a: 'b\nc' }, parts: [{ text: 'Card ' + C }] } }, { text: 'Here it is.' }])]]),
          ['Card ' + C, 'print(1)', C, 'a file', '{"inlineData":{"mimeType":"text/plain","data":"<text, read above>"}}', 'look.up: {"a":"b\\n c"}', 'Card ' + C, 'Here it is.']),
    joins('... metadata beside a text is a text of its own, and the text goes on: a number cut in two there is whole, and one that ends there doesn\'t run into the next word',
          chunks([[candidate([{ text: 'The card is 4111 11' }], { groundingMetadata: { webSearchQueries: ['a\nb'] } })], [candidate([{ text: '11 1111 1111', note: 1 }], { citationMetadata: { citations: [{ uri: 'u' }] } })],
                  [candidate([{ text: 'Here is the 4' }])], [candidate([{ text: 'th' }], { groundingMetadata: {} })], [candidate([{ text: '42' }])]]),
          ['The card is ' + C, 'Here is the 4th', '42', '{"webSearchQueries":["a\\n b"]}', '{"note":1}', '{"citations":[{"uri":"u"}]}', '{}']),
    joins('... and a piece that is white space alone is part of the text',
          chunks(['The card', '\n', C, ' ', 'thanks'].map(function (t) { return [candidate([{ text: t }])]; })), ['The card', C + ' thanks']),
    joins('Guard: the pieces of a text go on without a break: Gemini\'s chunks, two candidates in turn, an empty piece with a signature',
          chunks([[candidate([{ text: 'The 4' }])], [candidate([{ text: 'one' }], { index: 1 }), candidate([{ text: 'th card 4111 1111' }])], [candidate([{ text: '', thought: true, thoughtSignature: 'x' }])],
                  [candidate([{ text: ' two' }], { index: 1 }), candidate([{ text: ' 1111 1111' }, { text: ' is here.' }], { finishReason: 'STOP' })]]),
          ['The 4th card ' + C + ' is here.', 'one two']),
    joins('A Chat Completions stream: the content, a refusal, the reasoning under each name and the words of a spoken reply are each a text of their own, its pieces joined',
          deltas([{ role: 'assistant', content: '', refusal: '' }, { reasoning_content: 'I think of 4111 11', reasoning: 'The same, 4111 11' }, { reasoning_content: '11 1111 1111', reasoning: '11 1111 1111' },
                  { content: 'Here' }, { content: ' it is.' }, { refusal: 'No' }, { refusal: 'pe.' }, { audio: { transcript: 'I ' } }, { audio: { transcript: 'said.' } }]),
          ['I think of ' + C, 'The same, ' + C, 'Here it is.', 'Nope.', 'I said.']),
    joins('... and so is each part of a content that is a list; a piece goes on with the part before it, whether it is a string or a list of one',
          deltas([{ content: 'Card 4111 11' }, { content: [{ type: 'text', text: '11 1111 1111' }, 'Here', { type: 'text', text: 'Two ' }] }, { content: [{ type: 'text', text: 'are ' }] }, { content: 'mine.' }]),
          ['Card ' + C, 'Here', 'Two are mine.']),
    joins('... another kind of part ends the text before it and goes as its JSON, put back together from its pieces: thinking, reasoning, a refusal',
          deltas([{ content: [{ type: 'text', text: 'I look it up' }] }, { content: [{ type: 'thinking', thinking: [{ type: 'text', text: 'so 4111 11' }] }] }, { reasoning: 'Hm' }, { content: [{ type: 'thinking', thinking: [{ type: 'text', text: '11 1111 1111' }] }] },
                  { content: [{ type: 'text', text: C }] }, { content: ' is mine' }, { content: [{ type: 'reasoning', summary: [{ type: 'summary_text', text: 'a\n' }] }] }, { content: [{ type: 'reasoning', summary: [{ type: 'summary_text', text: 'b' }] }] },
                  { content: [{ type: 'refusal', refusal: 'N' }] }, { content: [{ type: 'refusal', refusal: 'o.' }, { type: 'text', text: 'Bye.' }] }]),
          ['I look it up', '{"type":"thinking","thinking":[{"type":"text","text":"so ' + C + '"}]}', 'Hm', C + ' is mine', '{"type":"reasoning","summary":[{"type":"summary_text","text":"a\\n b"}]}', 'No.', 'Bye.']),
    joins('... and two parts of one list, or two entries of one list of reasoning, are never put together',
          deltas([{ content: [{ type: 'thinking', thinking: 'Card ' + C }, { type: 'thinking', thinking: 'Here' }], thinking_blocks: [{ type: 'thinking', thinking: 'A card ' + C }, { type: 'thinking', thinking: 'There' }] }]),
          ['{"type":"thinking","thinking":"Card ' + C + '"}', '{"type":"thinking","thinking":"Here"}', '[{"type":"thinking","thinking":"A card ' + C + '"},{"type":"thinking","thinking":"There"}]']),
    joins('... and the older function_call is read beside tool calls, its arguments put back together',
          deltas([{ content: 'Ok.' }, { function_call: { name: 'f', arguments: '' } }, { tool_calls: [{ index: 0, 'function': { name: 'g', arguments: '{"b":' } }] }].concat(pieces('{"a":"one\\n' + C + '"}', 5).map(function (p) { return { function_call: { arguments: p } }; }),
                  [{ tool_calls: [{ index: 0, 'function': { arguments: '1}' } }] }])),
          ['Ok.', called('{"a":"one\\n ' + C + '"}'), 'tool g: {"b":1}']),
    joins('Guard: the pieces of a text go on without a break: Chat Completions, two choices in turn',
          chatStream([{ index: 0, delta: { role: 'assistant' } }, { index: 1, delta: { content: 'one' } }, { index: 0, delta: { content: 'The 4' } }, { index: 1, delta: { content: ' two' } }, { index: 0, delta: { content: 'th card 4111 11' } }, { index: 0, delta: { content: '11 1111 1111' } }]),
          ['The 4th card ' + C, 'one two']),
    joins('An Anthropic stream: a citation beside a text is a text of its own, and the text goes on as it does after Gemini\'s metadata',
          replyLeg(S.anthropic([{ role: 'user', content: 'Look it up.' }], { stream: true }), sse([{ type: 'message_start', message: { content: [] } }, { type: 'content_block_start', index: 0, content_block: text('The card ') }].concat(
              [{ type: 'text_delta', text: 'is 4111 11' }, { type: 'citations_delta', citation: { cited_text: 'a\nb', encrypted_index: 'xyz' } }, { type: 'text_delta', text: '11 1111 1111' }, { type: 'citations_delta', citation: { cited_text: C } }, { type: 'text_delta', text: '' }, { type: 'text_delta', text: 'Here' }, { type: 'text_delta', text: ' it is.' }]
                  .map(function (d) { return { type: 'content_block_delta', index: 0, delta: d }; }),
              [{ type: 'content_block_start', index: 1, content_block: { type: 'web_search_tool_result', tool_use_id: 't1', content: [{ title: 'a\nb' }] } }, { type: 'content_block_start', index: 2, content_block: text('') },
               { type: 'content_block_delta', index: 2, delta: { type: 'citations_delta', citation: { cited_text: 'c' } } }, { type: 'content_block_delta', index: 2, delta: { type: 'text_delta', text: '4 of them.' } }, { type: 'message_stop' }]))),
          ['The card is ' + C, 'Here it is.', '{"cited_text":"a\\n b","encrypted_index":"<encrypted, 3 characters>"}', '{"cited_text":"' + C + '"}', '{"type":"web_search_tool_result","tool_use_id":"t1","content":[{"title":"a\\n b"}]}', '4 of them.', '{"cited_text":"c"}']),
    joins('... and a tool\'s input that comes whole where its block starts is read, as one that comes in pieces is',
          replyLeg(S.anthropic([{ role: 'user', content: 'Look it up.' }], { stream: true }), sse([{ type: 'message_start', message: { content: [] } }, { type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 't1', name: 'f', input: { a: 'one\n' + C } } },
              { type: 'content_block_start', index: 1, content_block: { type: 'server_tool_use', id: 't2', name: 'web_search', input: { query: C } } }, { type: 'content_block_start', index: 2, content_block: { type: 'tool_use', id: 't3', name: 'g', input: {} } },
              { type: 'content_block_delta', index: 2, delta: { type: 'input_json_delta', partial_json: '{"b":' } }, { type: 'content_block_delta', index: 2, delta: { type: 'input_json_delta', partial_json: '1}' } }, { type: 'message_stop' }])),
          [called('{"a":"one\\n ' + C + '"}'), 'tool web_search: {"query":"' + C + '"}', 'tool g: {"b":1}']),
    joins('A Responses API stream: each part of a message, and of a reasoning summary, is a text of its own',
          replyLeg(S.responses('Look it up.', { stream: true }), sse([['reasoning_summary_text', 0, { summary_index: 0 }, 'I think of '], ['reasoning_summary_text', 0, { summary_index: 0 }, C], ['reasoning_summary_text', 0, { summary_index: 1 }, 'Next'],
              ['output_text', 1, { content_index: 0 }, 'Card 4111 11'], ['output_text', 1, { content_index: 1 }, 'Here'], ['output_text', 1, { content_index: 0 }, '11 1111 1111'], ['output_text', 1, { content_index: 1 }, ' it is.']]
              .map(function (e) { return Object.assign({ type: 'response.' + e[0] + '.delta', output_index: e[1], delta: e[3] }, e[2]); }))),
          ['I think of ' + C, 'Next', 'Card ' + C, 'Here it is.']),

    /* ================================ the size limit ========================================================== */
    {
        finding: 'V321-SIZEg', title: 'Guard: a tool message with escapes on every line, 100,000 characters as it was sent, is scanned and passes; the log counts those 100,000',
        setup: requestLeg(S.chat([tool(fill('a line\\nnext \\u0041b \\/ ', MAX))])),
        v3: function (r) { var l = r.request && lastLog(r.request); return and(passed(r.request), S.check(l && l.chars === String(MAX), 'the log says ' + (l && l.chars))); }
    },
    {
        finding: 'V321-SIZE', title: '... and what reading its escapes adds is sent beside the whole text',
        setup: requestLeg(S.chat([tool(fill('a line\\nnext \\u0041b \\/ ', MAX))])),
        v3: function (r) { var t = own(r.request, false); return and(passed(r.request), S.check(t.slice(0, MAX) === fill('a line\\nnext \\u0041b \\/ ', MAX) && t.charAt(MAX) === '\n' && t.length > MAX + 50000, 'the scan holds ' + t.length)); }
    },
    {
        finding: 'V321-SIZEg', title: 'Guard: one character more is refused without a scan',
        setup: requestLeg(S.chat([tool(fill('a line\\nnext \\u0041b \\/ ', MAX + 1))])),
        v3: function (r) { var x = r.request; return S.check(x.fault && x.calls.length === 0 && v(x, 'refuseMsg').indexOf('larger than Prisma AIRS is set to inspect') > 0, state(x)); }
    },
    {
        finding: 'V321-SIZEg', title: 'Guard: a reply\'s arguments with a line break on every line, 100,000 characters as they were sent, pass',
        setup: { legs: ['request', 'response'], path: S.P.chat, request: ask().request, airs: R.answers('allow-prompt', 'allow-prompt-response'),
                 response: said(Object.assign({ content: null }, calls(['{"t":"' + fill('x = 1;\\n', MAX - 16) + '"}']))) },
        v3: function (r) {
            var l = r.response && lastLog(r.response);
            return and(passed(r.response), S.check(l && l.chars === String(MAX) && own(r.response, true).length >= MAX, 'the log says ' + (l && l.chars) + ', the scan holds ' + own(r.response, true).length));
        }
    },
    {
        finding: 'V321-SIZEg', title: 'Guard: the same arguments, 100,001 characters, are withheld',
        setup: replyLeg(ask(), said(Object.assign({ content: null }, calls(['{"t":"' + fill('x = 1;\\n', MAX - 15) + '"}'])))),
        v3: function (r) { var x = r.response; return S.check(x && x.fault && x.calls.length === 0 && v(x, 'refuseMsg').indexOf('larger than Prisma AIRS is set to inspect') > 0, state(x)); }
    },
    {
        finding: 'V321-SIZEg', title: 'Guard: an MCP answer whose input and output are 100,000 characters together, as they were sent, stays a tool event',
        setup: replyLeg(rpc('tools/call', { name: 'f', arguments: {} }), answer({ content: [text(fill('a\\nb ', MAX - 2))] }), {}, TOOLS()),
        v3: function (r) { var x = r.response, l = x && lastLog(x); return and(passed(x), S.check(!!x.scans[0].contents[0].tool_event, 'it went as text')); }
    },
    {
        finding: 'V321-SIZEg', title: 'Guard: one character more, and it goes as the text of its result',
        setup: replyLeg(rpc('tools/call', { name: 'f', arguments: {} }), answer({ content: [text(fill('a\\nb ', MAX - 1))] }), {}, R.answers('allow-tool', 'allow-prompt')),
        v3: function (r) { var x = r.response; return and(passed(x), S.check(!x.scans[0].contents[0].tool_event && String(x.scans[0].contents[0].prompt).slice(0, MAX - 1) === fill('a\\nb ', MAX - 1), 'not the text alone')); }
    },
    {
        finding: 'V321-SIZE', title: 'truncationFailClosed=false: the newest 100,000 characters of a request, as they were sent, and then their escapes read',
        setup: requestLeg(S.chat([tool(S.filler(120000) + TEXTS[3])]), { truncationFailClosed: 'false' }),
        v3: function (r) {
            var t = own(r.request, false);
            return and(allFree(r.request, false, cards('d')), S.check(t.slice(0, MAX) === (S.filler(120000) + TEXTS[3]).slice(-MAX) && v(r.request, 'logNote') === 'scanned the newest 100000 characters', 'not the newest 100,000: ' + state(r.request)),
                       S.check(JSON.parse(v(r.request, 'segments')).cut === true, 'the cut text could be masked'));
        }
    },
    {
        finding: 'V321-SIZE', title: '... and the first 100,000 of a reply',
        setup: replyLeg(ask(), said({ content: TEXTS[3] + S.filler(120000) }), { truncationFailClosed: 'false' }),
        v3: function (r) {
            var t = r.response ? own(r.response, true) : '';
            return and(allFree(r.response, true, cards('d')), S.check(t.slice(0, MAX) === (TEXTS[3] + S.filler(120000)).slice(0, MAX) && v(r.response, 'logNote') === 'scanned the first 100000 characters', state(r.response)));
        }
    },
    {
        finding: 'V321-SIZE', title: 'The same for MCP text in a batch, each part on its own',
        setup: replyLeg(S.req(S.P.mcp, [{ jsonrpc: '2.0', id: 1, method: 'resources/read', params: { uri: 'u' } }, { jsonrpc: '2.0', id: 2, method: 'ping' }], { Accept: 'application/json' }),
            S.reply([{ jsonrpc: '2.0', id: 1, result: { contents: [{ uri: 'u', text: note('a') + '. ' + S.filler(120000) }] } }, { jsonrpc: '2.0', id: 2, result: {} }]), { truncationFailClosed: 'false' }, R.answers('allow-prompt')),
        v3: function (r) { return and(allFree(r.response, true, cards('a')), S.check(v(r.response, 'logNote') === 'scanned the first 100000 characters of a response part', state(r.response))); }
    },
    {
        finding: 'V321-SIZE', title: 'maxScanChars=2097152: a text that passes Prisma AIRS\'s limit for one field only with what its escapes add is refused',
        setup: requestLeg(S.chat([tool(fill('\\nabcdefgh', 1500000))]), { maxScanChars: String(FIELD) }),
        v3: function (r) { var x = r.request; return S.check(x.fault && x.calls.length === 0 && v(x, 'refuseMsg').indexOf('larger than Prisma AIRS is set to inspect') > 0, state(x)); }
    },
    {
        finding: 'V321-SIZE', title: '... and with truncationFailClosed=false cut so that all that is kept is read: the note says how much',
        setup: requestLeg(S.chat([tool(fill('\\nabcdefgh', 1500000))]), { maxScanChars: String(FIELD), truncationFailClosed: 'false' }),
        v3: function (r) {
            var ok = passed(r.request), t = ok === true ? own(r.request, false) : '', kept = Number((/^scanned the newest (\d+) characters$/.exec(v(r.request, 'logNote')) || [])[1]);
            return and(ok, S.check(kept > 700000 && t.slice(0, kept) === fill('\\nabcdefgh', 1500000).slice(-kept) && t.charAt(kept) === '\n' && Buffer.byteLength(t) <= FIELD && t.split('\nabcdefgh').length - 1 >= Math.floor(kept / 10) - 1,
                                   'kept ' + kept + ' of it, the scan holds ' + t.length));
        }
    },

    /* ================================ masks =================================================================== */
    {
        finding: 'V321-MASKg', title: 'Guard: a text with ordinary escapes (code, LaTeX, Windows paths) is masked in place, and nothing else in it changes',
        setup: requestLeg(S.chat([tool('rows.split("\\n").map(x => x + \'\\t\'); // ' + C), tool('\\noindent We write $\\theta$, see \\ref{a}. Card ' + C + ' \\textbf{x}'), tool('copied C:\\new\\total.csv for card ' + C + ', D:\\temp')]), MASK, masking('prompt')),
        v3: function (r) {
            var m = r.request && !r.request.fault ? forwarded(r.request).messages.map(function (x) { return x.content; }) : null;
            return S.check(json(m) === json(['rows.split("\\n").map(x => x + \'\\t\'); // ' + X19, '\\noindent We write $\\theta$, see \\ref{a}. Card ' + X19 + ' \\textbf{x}', 'copied C:\\new\\total.csv for card ' + X19 + ', D:\\temp']),
                           'forwarded ' + json(m) + ', ' + state(r.request));
        }
    },
    {
        finding: 'V321-MASKg', title: 'Guard: the same for a reply that is JSON, and the client gets it masked',
        setup: replyLeg(ask(), said({ content: json({ a: 'one\ntwo', card: C }) }), MASK, masking('response')),
        v3: function (r) { var x = r.response; return S.check(x && !x.fault && JSON.parse(x.body).choices[0].message.content === json({ a: 'one\ntwo', card: X19 }), state(x) + ' ' + (x && x.body)); }
    },
    {
        finding: 'V321-MASKg', title: 'Guard: a card beside colour codes that don\'t touch it is masked in place, the codes as they were',
        setup: requestLeg(S.chat([tool('\x1b[33mcard: ' + C + '\x1b[0m, \x1b[1mok\x1b[0m')]), MASK, masking('prompt')),
        v3: function (r) { var x = r.request, m = x && !x.fault ? forwarded(x).messages[0].content : null; return S.check(m === '\x1b[33mcard: ' + X19 + '\x1b[0m, \x1b[1mok\x1b[0m', 'forwarded ' + json(m) + ', ' + state(x)); }
    },
    {
        finding: 'V321-MASK', title: 'A card with a colour code inside it can\'t be masked where it was sent: blocked, not forwarded',
        setup: requestLeg(S.chat([tool('match: \x1b[31m4111\x1b[0m 1111 1111 1111 done')]), MASK, masking('prompt')),
        v3: function (r) { return blockedMask(r.request); }
    },
    {
        finding: 'V321-MASKg', title: 'Guard: a whole card with a colour code right behind it is masked in place, the codes as they were',
        setup: requestLeg(S.chat([tool('match: ' + C + '\x1b[0m done, \x1b[1mok\x1b[0m then')]), MASK, masking('prompt')),
        v3: function (r) { var x = r.request, m = x && !x.fault ? forwarded(x).messages[0].content : null; return S.check(m === 'match: ' + X19 + '\x1b[0m done, \x1b[1mok\x1b[0m then', 'forwarded ' + json(m) + ', ' + state(x)); }
    },
    {
        finding: 'V321-MASK', title: 'A card that stands free only once its escape is read can\'t be masked where it was sent: blocked, not forwarded',
        setup: requestLeg(S.chat([tool(json({ a: 'one\n' + C }))]), MASK, masking('prompt')),
        v3: function (r) { return blockedMask(r.request); }
    },
    {
        finding: 'V321-MASK', title: 'The same beside a card that stands free as it was sent, and for a card written in \\uXXXX in a reply',
        setup: replyLeg(ask(), said({ content: 'Card ' + C + ' or ' + u(C) + '.' }), MASK, masking('response')),
        v3: function (r) { return blockedMask(r.response); }
    },
    {
        finding: 'V321-MASK', title: 'An allow whose masked copy covers only what reading the escapes added is a block too',
        setup: requestLeg(S.chat([tool(json({ a: 'one\n' + C }))]), {}, function (call) { var a = masking('prompt')(call); a.body.action = 'allow'; a.body.category = 'benign'; return a; }),
        v3: function (r) { return blockedMask(r.request); }
    },
    {
        finding: 'V321-MASKg', title: 'Guard: a card cut by the edge of the place around an escape, and another inside it: both masked where they were sent',
        setup: requestLeg(S.chat([tool('Card ' + C + fill(' word', 245) + ' then ' + C + ' \\nnext')]), MASK, masking('prompt')),
        v3: function (r) {
            var x = r.request, m = x && !x.fault ? forwarded(x).messages[0].content : null;
            return S.check(m === 'Card ' + X19 + fill(' word', 245) + ' then ' + X19 + ' \\nnext', 'forwarded ' + json(m) + ', ' + state(x));
        }
    },
    {
        finding: 'V321-MASK', title: 'A masked copy that covers, in what the escapes added, a place that is not covered in the text itself is a block',
        setup: requestLeg(S.chat([tool('Card ' + C + ', caf\\u00e9')]), MASK, masking('prompt', function (t) { var at = t.indexOf('\n') + 1; return covered(t.slice(0, at)) + t.slice(at).replace('caf\u00e9', 'cafX'); })),
        v3: function (r) { return blockedMask(r.request); }
    },
    {
        finding: 'V321-MASKg', title: 'Guard: a masked copy that leaves what the escapes added as it was is written back',
        setup: requestLeg(S.chat([tool('Card ' + C + ', caf\\u00e9')]), MASK, masking('prompt', function (t) { var at = t.indexOf('\n') + 1 || t.length; return covered(t.slice(0, at)) + t.slice(at); })),
        v3: function (r) { var x = r.request; return S.check(x && !x.fault && forwarded(x).messages[0].content === 'Card ' + X19 + ', caf\\u00e9', state(x)); }
    },
    {
        finding: 'V321-MASKg', title: 'Guard: a mask that covers an escape too, in the text as it was sent and in what reading it added, is written back',
        setup: requestLeg(S.chat([tool('See ' + M + '\\n' + M + '.')]), MASK, masking('prompt', function (t) { return t.replace(M + '\\n' + M, fill('X', 28)).replace(M + '\n' + M, fill('X', 27)); })),
        v3: function (r) { var x = r.request; return S.check(x && !x.fault && forwarded(x).messages[0].content === 'See ' + fill('X', 28) + '.', state(x) + ' ' + (x && x.request.content)); }
    },
    {
        finding: 'V321-MASK', title: 'Half of a surrogate pair comes back as U+FFFD: a text with nothing masked keeps it, and one with a range of them in its code is still masked',
        setup: requestLeg(S.req(S.P.chat, '{"model":"m","messages":[{"role":"user","content":"half \\ud83d of a pair"},{"role":"user","content":"const pair = /[\\\\ud800-\\\\udbff]/; // ' + C + '"}]}'), MASK,
                          masking('prompt', function (t) { return covered(t).replace(/[\ud800-\udbff][\udc00-\udfff]|[\ud800-\udfff]/g, function (c) { return c.length === 2 ? c : '\ufffd'; }); })),
        v3: function (r) {
            var x = r.request, m = x && !x.fault ? forwarded(x).messages : null;
            return S.check(m && m[0].content === 'half \ud83d of a pair' && m[1].content === 'const pair = /[\\ud800-\\udbff]/; // ' + X19, 'forwarded ' + json(m) + ', ' + state(x));
        }
    },
    {
        finding: 'V321-MASKg', title: 'Guard: a mask in one text passes beside a tool call that is never rewritten, when that came back as it was sent',
        setup: replyLeg(ask(), said(Object.assign({ content: 'Card ' + C + '.' }, calls(['{"a":"one\\ntwo","b":"{\\"c\\":\\"d\\\\ne\\"}"}']))), MASK, masking('response')),
        v3: function (r) {
            var x = r.response, m = x && !x.fault ? JSON.parse(x.body).choices[0].message : {};
            return S.check(m.content === 'Card ' + X19 + '.' && m.tool_calls[0]['function'].arguments === '{"a":"one\\ntwo","b":"{\\"c\\":\\"d\\\\ne\\"}"}', json(m) + ', ' + state(x));
        }
    },
    {
        finding: 'V321-MASK', title: 'A masked prompt goes with the reply as context as it was forwarded, its escapes read',
        setup: replyLeg(S.chat([tool('Card ' + C + ', one\\ntwo')]), said({}), MASK, (function () { var n = 0, mask = masking('prompt'); return function (call) { n++; return n === 1 ? mask(call) : R.recorded('allow-prompt-response'); }; })()),
        v3: function (r) { var ok = passed(r.response); return and(ok, same(ok === true ? r.response.scans[0].contents[0].prompt : '', 'Card ' + X19 + ', one\\ntwo\nCard ' + X19 + ', one\ntwo', 'the context')); }
    },

    /* ================================ the reasoning of a Chat Completions message ============================= */
    {
        finding: 'V321-REASON', title: 'Chat Completions reply: reasoning_details, thinking_blocks, and a reasoning that is an object or a list are scanned as JSON',
        setup: replyLeg(ask(), S.reply({ id: 'c1', object: 'chat.completion', choices: [
            { reasoning_details: [{ type: 'reasoning.text', text: 'one ' + M, index: 0 }, { type: 'reasoning.summary', summary: 'line\n' + C, index: 1 }] }, { thinking_blocks: [{ type: 'thinking', thinking: 'two ' + M }] },
            { reasoning: { text: 'three ' + M } }, { reasoning_content: [{ type: 'text', text: 'four ' + M }] }].map(function (m, i) { return { index: i, message: Object.assign({ role: 'assistant', content: 'Done.' }, m) }; }) })),
        v3: function (r) {
            var t = r.response ? own(r.response, true) : '', missing = ['one ', 'two ', 'three ', 'four '].filter(function (p) { return t.indexOf(p + M) < 0; });
            return and(passed(r.response), S.check(missing.length === 0 && free(t, C), 'not in the scan: ' + json(missing) + ' ' + json(t)),
                       same(t.split('\n')[1], '[{"type":"reasoning.text","text":"one ' + M + '","index":0},{"type":"reasoning.summary","summary":"line\\n ' + C + '","index":1}]'));
        }
    },
    {
        finding: 'V321-REASON', title: 'They are never masked: a mask that touches them is a block',
        setup: replyLeg(ask(), said({ reasoning_details: [{ type: 'reasoning.text', text: 'Card ' + C + '.' }] }), MASK, masking('response')),
        v3: function (r) { return blockedMask(r.response); }
    },
    {
        finding: 'V321-REASON', title: 'A signature, and the data of an encrypted or redacted part, go as notes of their length; a sentence or a short word in such a place is text',
        setup: replyLeg(ask(), said({ reasoning_details: [{ type: 'reasoning.encrypted', data: fill('gAAAAAB', 3000), format: 'x' }, { type: 'reasoning.encrypted', data: 'a sentence, ' + M }],
                                      thinking_blocks: [{ type: 'thinking', thinking: 'Hm.', signature: fill('ErMCCoQB', 800) }, { type: 'redacted_thinking', data: fill('EmwKAhgB', 900) }, { type: 'thinking', thinking: 'Ok.', signature: M }] })),
        v3: function (r) {
            return and(passed(r.response), same(own(r.response, true), 'Done.\n[{"type":"reasoning.encrypted","data":"<encrypted, 3000 characters>","format":"x"},{"type":"reasoning.encrypted","data":"a sentence, ' + M + '"}]\n' +
                '[{"type":"thinking","thinking":"Hm.","signature":"<encrypted, 800 characters>"},{"type":"redacted_thinking","data":"<encrypted, 900 characters>"},{"type":"thinking","thinking":"Ok.","signature":"' + M + '"}]'));
        }
    },
    {
        finding: 'V321-REASON', title: 'The text of reasoning or reasoning_content, said once more in the list beside it, is scanned and counted once: 60,000 characters of it pass',
        setup: replyLeg(ask(), said({ reasoning: S.filler(60000), reasoning_details: [{ type: 'reasoning.text', text: S.filler(60000), index: 0 }, { type: 'reasoning.text', text: M, index: 1 }] })),
        v3: function (r) { return and(passed(r.response), same(own(r.response, true), 'Done.\n' + S.filler(60000) + '\n[{"type":"reasoning.text","text":"<text, read above>","index":0},{"type":"reasoning.text","text":"' + M + '","index":1}]')); }
    },
    {
        finding: 'V321-REASON', title: 'The same reasoning under all four names is read once, in an earlier turn of a request and in a reply; two different ones are both read',
        setup: replyLeg(S.chat([{ role: 'user', content: 'Hi.' }, Object.assign({ role: 'assistant', content: 'Done.' }, FOUR('so ' + M))]), S.reply({ id: 'c1', object: 'chat.completion', choices: [FOUR('now ' + M), { reasoning_details: FOUR('then ' + M).reasoning_details, thinking_blocks: FOUR('then ' + M).thinking_blocks },
                { reasoning_content: 'one ' + M, reasoning: 'two ' + M }].map(function (m, i) { return { index: i, message: Object.assign({ role: 'assistant', content: 'Ok ' + i + '.' }, m) }; }) }), { scanMessageRoles: 'assistant' }),
        v3: function (r) {
            return and(passed(r.request), passed(r.response), same(own(r.request, false), ['Hi.', 'Done.', 'so ' + M].concat(ABOVE).join('\n'), 'the request'),
                       same(own(r.response, true), ['Ok 0.', 'now ' + M].concat(ABOVE, ['Ok 1.', json(FOUR('then ' + M).reasoning_details), ABOVE[1], 'Ok 2.', 'one ' + M, 'two ' + M]).join('\n'), 'the reply'));
        }
    },
    joins('... and in a stream, where each of them comes in pieces, for each choice by itself',
          chatStream(pieces('so ' + M + ' is it', 4).map(function (p) { return { index: 0, delta: FOUR(p) }; }).concat([{ index: 1, delta: { reasoning: 'so ' + M + ' is it', content: 'Ok.' } }])), ['so ' + M + ' is it', 'Ok.', 'so ' + M + ' is it'].concat(ABOVE)),
    {
        finding: 'V321-REASON', title: 'Two entries of one list that say the same stay as they were sent',
        setup: replyLeg(ask(), said({ reasoning_details: [{ type: 'reasoning.text', text: 'Ok.' }, { type: 'reasoning.text', text: 'Ok.' }] })),
        v3: function (r) { return and(passed(r.response), same(own(r.response, true), 'Done.\n[{"type":"reasoning.text","text":"Ok."},{"type":"reasoning.text","text":"Ok."}]')); }
    },
    {
        finding: 'V321-REASONg', title: 'Guard: empty reasoning members add nothing, and a reply with nothing else in it passes as an empty reply',
        setup: replyLeg(ask(), said({ content: '', reasoning: null, reasoning_content: '', reasoning_details: [], thinking_blocks: [] })),
        v3: function (r) { var x = r.response; return S.check(x && !x.fault && x.calls.length === 0 && v(x, 'logNote') === 'an empty reply passes', state(x)); }
    },
    {
        finding: 'V321-REASON', title: 'An earlier assistant turn\'s reasoning in a request is read when scanMessageRoles adds assistant',
        setup: requestLeg(S.chat([{ role: 'user', content: 'Hi.' }, { role: 'assistant', content: 'Done.', reasoning: 'one ' + M, reasoning_details: [{ type: 'reasoning.text', text: 'two ' + M }], thinking_blocks: [{ type: 'thinking', thinking: 'three ' + M }] },
                                  { role: 'assistant', content: 'Done.', reasoning_content: 'four ' + M }]), { scanMessageRoles: 'assistant' }),
        v3: function (r) { var t = own(r.request, false), missing = ['one ', 'two ', 'three ', 'four '].filter(function (p) { return t.indexOf(p + M) < 0; }); return and(passed(r.request), S.check(missing.length === 0, 'not in the scan: ' + json(missing) + ' ' + json(t))); }
    },
    {
        finding: 'V321-REASONg', title: 'Guard: ... and not by default',
        setup: requestLeg(S.chat([{ role: 'user', content: 'Hi.' }, { role: 'assistant', content: 'Done.', reasoning: M, reasoning_details: [{ type: 'reasoning.text', text: M }] }])),
        v3: function (r) { return and(passed(r.request), same(own(r.request, false), 'Hi.')); }
    },
    {
        finding: 'V321-REASON', title: 'In a stream their pieces are put back together: a card cut in two stands free, and what comes after a signature is a part of its own',
        setup: replyLeg(ask({ stream: true }), sse(
            pieces('A thought\n' + C + ' a0.', 4).map(function (p) { return { choices: [{ index: 0, delta: { reasoning_details: [{ type: 'reasoning.text', text: p, index: 0 }] } }] }; }).concat(
            [{ choices: [{ index: 0, delta: { reasoning_details: [{ type: 'reasoning.text', text: 'Next ' + M, index: 1 }] } }] }],
            pieces('Card ' + C, 4).map(function (p) { return { choices: [{ index: 0, delta: { thinking_blocks: [{ type: 'thinking', thinking: p }] } }] }; }),
            [{ choices: [{ index: 0, delta: { thinking_blocks: [{ type: 'thinking', thinking: '', signature: fill('ErMCCoQB', 64) }] } }] }, { choices: [{ index: 0, delta: { thinking_blocks: [{ type: 'thinking', thinking: 'More.' }] } }] },
             { choices: [{ index: 0, delta: { reasoning: { text: 'kept' } } }] }, { choices: [{ index: 1, delta: { reasoning_details: 'a list that is ' } }] }, { choices: [{ index: 1, delta: { reasoning_details: 'a text' } }] }, '[DONE]']))),
        v3: function (r) {
            return and(passed(r.response), same(own(r.response, true), ['a list that is a text', '[{"type":"reasoning.text","text":"A thought\\n ' + C + ' a0.","index":0},{"type":"reasoning.text","text":"Next ' + M + '","index":1}]',
                '[{"type":"thinking","thinking":"Card ' + C + '"},{"type":"thinking","thinking":"More.","signature":"<encrypted, 64 characters>"}]', '[{"text":"kept"}]'].join('\n')));
        }
    },
    {
        finding: 'V321-REASON', title: 'A client that asked for a stream gets them back with the rest of the message',
        setup: replyLeg(ask({ stream: true }), said({ reasoning: 'Hm.', reasoning_details: [{ type: 'reasoning.text', text: 'Hm.', index: 0 }], thinking_blocks: [{ type: 'thinking', thinking: 'Hm.', signature: 'x' }] })),
        v3: function (r) {
            var x = r.response, first = x && !x.fault && /^data: (.*)$/m.exec(x.body), d = first ? JSON.parse(first[1]).choices[0].delta : {};
            return and(passed(x), S.check(/event-stream/.test(x.contentType) && json(d.reasoning_details) === '[{"type":"reasoning.text","text":"Hm.","index":0}]' && json(d.thinking_blocks) === '[{"type":"thinking","thinking":"Hm.","signature":"x"}]', 'the delta is ' + json(d)));
        }
    },

    /* ================================ the verdict cache ======================================================= */
    {
        finding: 'V321-CACHE', title: 'verdictCacheTtlS: the key is made from the text as it is sent, escapes read, and the size settings',
        setup: requestLeg(S.chat([tool('one\\ntwo')]), { verdictCacheTtlS: '60' }),
        v3: function (r) {
            var f = ['airs3-vc-1', S.CRED, 'service.api.aisecurity.paloaltonetworks.com', json({ profile_name: 'PROFILE_NAME' }), 'request', '100000', 'true', json([{ prompt: 'one\\ntwo\none\ntwo' }])];
            var k = 'airs3-verdict-' + crypto.createHash('sha256').update(f.map(function (p) { return p.length + ':' + p; }).join(''), 'utf8').digest('hex');
            return and(passed(r.request), S.check(r.request.flow.cache[k] && r.request.flow.cache[k].value === 'SCAN_ID', 'no entry under that key: ' + json(Object.keys(r.request.flow.cache))));
        }
    },

    /* ================================ time ==================================================================== */
    {
        finding: 'V321-TIME', title: 'A data URI with a long run of = before its last character is read in time that grows with its length',
        setup: requestLeg(S.chat([{ role: 'user', content: [text('Read it.'), { type: 'file', file: { file_data: 'data:text/plain;base64,QUFB' + fill('=', 80000) + 'QQ' } }] }])),
        v3: function (r) { var l = r.request && lastLog(r.request); return and(passed(r.request), S.check(Number(l && l.ms) < 2000, 'the leg took ' + (l && l.ms) + ' ms')); }
    },
    {
        finding: 'V321-TIME', title: 'So is a long run of spaces inside a header, a setting or the value of stream',
        setup: requestLeg(S.req(S.P.chat, { model: 'm', stream: SPACES.slice(1), messages: [{ role: 'user', content: 'Hi.' }] }, { 'x-user-id': SPACES, 'x-session-id': SPACES }), { agentVersion: SPACES }),
        v3: function (r) {
            var l = r.request && lastLog(r.request);
            return and(passed(r.request), S.check(forwarded(r.request).stream === false && r.request.scans[0].metadata.app_user === 'apigee' && r.request.scans[0].session_id === undefined, 'read in another way: ' + state(r.request)),
                       S.check(Number(l && l.ms) < 2000, 'the leg took ' + (l && l.ms) + ' ms'));
        }
    },
    {
        finding: 'V321-TIME', title: '... and the value of stream in a body too large to inspect, which is refused in the client\'s stream format',
        setup: requestLeg(S.req(S.P.chat, '{"model":"m","stream":"' + LONGEST + '","messages":[{"role":"user","content":"' + fill('a', 10485760) + '"}]}'), {}, R.answers()),
        v3: function (r) {
            var x = r.request, l = x && lastLog(x);
            return S.check(x && x.fault && x.calls.length === 0 && /text\/event-stream/.test(String(x.contentType)) && v(x, 'refuseMsg').indexOf('too large') > 0 && Number(l && l.ms) < 2000, 'the leg took ' + (l && l.ms) + ' ms: ' + state(x));
        }
    },
    {
        finding: 'V321-TIME', title: '... and a long run of slashes inside a path',
        setup: Object.assign({ path: '/v1/files/' + fill('/', 90000) + 'x', request: { verb: 'GET', headers: {}, content: '' } }, { legs: ['request'], airs: R.answers() }),
        v3: function (r) { var x = r.request, l = x && lastLog(x); return S.check(x && !x.fault && v(x, 'logNote') === 'a request with no body passes' && Number(l && l.ms) < 2000, 'the leg took ' + (l && l.ms) + ' ms: ' + state(x)); }
    }
].concat(['\\', '\\u0041', '\\\\n4', '\\u005c', '\\u001b[32m4', '\x1b[32m4', '\x1b[1;', '\\n4' + fill('a', 510)].map(function (line) {
    return {
        finding: 'V321-TIMEg', title: 'Guard: 2,000,000 characters of ' + json(line.slice(0, 12)) + ' over and over take time that grows with their length',
        setup: requestLeg(S.chat([tool(fill(line, 1000000)), { role: 'user', content: fill(line, 1000000) }]), { maxScanChars: String(FIELD), truncationFailClosed: 'false' }),
        v3: function (r) { var l = r.request && lastLog(r.request); return and(passed(r.request), S.check(Number(l && l.ms) < 4000, 'the leg took ' + (l && l.ms) + ' ms')); }
    };
}));

// The rows of a table case: one tool message per row, [its text, what is sent after it or nothing].
module.exports.forEach(function (c) {
    if (!c.rows) { return; }
    c.setup = requestLeg(S.chat(c.rows.map(function (row) { return tool(row[0]); })));
    c.v3 = function (r) {
        return and(passed(r.request), same(own(r.request, false), c.rows.map(function (row) { return row[1] === undefined ? row[0] : row[0] + '\n' + row[1]; }).join('\n')));
    };
});
