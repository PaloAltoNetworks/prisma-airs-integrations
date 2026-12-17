/*
 * airs3-fmt-openai-chat.js: OpenAI Chat Completions, and Vertex's OpenAI-compatible endpoint.
 */
AIRS3_FMT['openai-chat'] = (function () {
    function roleOf(r) {
        if (r === 'system' || r === 'developer') { return 'system'; }
        if (r === 'assistant') { return 'assistant'; }
        if (r === 'tool' || r === 'function') { return 'tool'; }
        return 'user';
    }
    function isTextPart(p) { return p.type === 'text' || p.type === 'refusal' || (typeof p.type === 'string' && /_text$/.test(p.type)) || (p.type === undefined && (typeof p.text === 'string' || typeof p.refusal === 'string')); }
    function contentOf(c, role, at, out) {
        if (c === null || c === undefined) { return null; }
        if (typeof c === 'string') { AIRS3.seg(out, c, role, at); return null; }
        if (!AIRS3.isArray(c)) { return 'a content is neither a string nor a list'; }
        for (var j = 0; j < c.length; j++) {
            var p = c[j];
            if (typeof p === 'string') { AIRS3.seg(out, p, role, at.concat([j])); continue; }
            if (!AIRS3.isObject(p)) { return 'a content part is not an object'; }
            if (isTextPart(p)) {
                var k = typeof p.text === 'string' ? 'text' : 'refusal';
                AIRS3.seg(out, p[k], role, at.concat([j, k]));
                continue;
            }
            AIRS3.seg(out, AIRS3.jsonText(p), role);                          // images, audio, files: their JSON, bytes left out
        }
        return null;
    }
    function toolCalls(m, out) {
        if (AIRS3.isArray(m.tool_calls)) {
            for (var t = 0; t < m.tool_calls.length; t++) {
                var f = m.tool_calls[t] && m.tool_calls[t].function;
                if (f) { AIRS3.seg(out, AIRS3.toolCall(f.name, f.arguments), 'assistant'); }
                var cu = m.tool_calls[t] && m.tool_calls[t].custom;          // a custom tool's free-form input
                if (cu) { AIRS3.seg(out, AIRS3.toolCall(cu.name, cu.input), 'assistant'); }
            }
        }
        if (m.function_call) { AIRS3.seg(out, AIRS3.toolCall(m.function_call.name, m.function_call.arguments), 'assistant'); }
    }
    // A message's reasoning: a text under two names, and (v3.2.1) the lists OpenRouter and LiteLLM send beside it, or a
    // reasoning that is no string, as JSON. Never rewritten. One reasoning often comes under several of these names: it is read
    // once (heard: the texts read under the names before).
    var THOUGHTS = ['reasoning_content', 'reasoning', 'reasoning_details', 'thinking_blocks'];
    var GROWS = { text: 1, thinking: 1, summary: 1, content: 1, data: 1 };          // the members of a part that hold its text
    function holds(v) { return AIRS3.nonEmpty(v) || (AIRS3.isObject(v) && AIRS3.keys(v).length > 0); }
    function thought(v, heard, out) {
        var own = [];
        if (typeof v === 'string') { if (heard['$' + v] !== 1) { AIRS3.seg(out, v, 'assistant'); own.push(v); } }
        else if (holds(v)) { AIRS3.seg(out, AIRS3.jsonText(shown(v, '', heard, own)), 'assistant'); }
        for (var i = 0; i < own.length; i++) { heard['$' + own[i]] = 1; }
    }
    function thoughts(m, out) { var heard = {}; for (var i = 0; i < THOUGHTS.length; i++) { thought(m[THOUGHTS[i]], heard, out); } }
    // A copy of such a list without what only its provider reads (a signature, the data of an encrypted or redacted part: one
    // long run of base64, which goes as a note of its length) and without a text read above. own: the texts it holds itself.
    function shown(v, key, heard, own) {
        if (typeof v === 'string') {
            if (v !== '' && heard['$' + v] === 1) { return '<text, read above>'; }
            if (GROWS[key] === 1) { own.push(v); }
            return (key === 'signature' || key === 'encrypted data') && v.length >= 64 && !/[^A-Za-z0-9+\/_=\-]/.test(v) ? '<encrypted, ' + v.length + ' characters>' : v;
        }
        if (AIRS3.isArray(v)) { var a = []; for (var i = 0; i < v.length; i++) { a.push(shown(v[i], key, heard, own)); } return a; }
        if (!AIRS3.isObject(v)) { return v; }
        var o = {}, hidden = typeof v.type === 'string' && /encrypted|redacted/.test(v.type);
        for (var k in v) { if (Object.prototype.hasOwnProperty.call(v, k)) { AIRS3.put(o, k, shown(v[k], hidden && k === 'data' ? 'encrypted data' : k, heard, own)); } }
        return o;
    }
    // A streamed list put back together: an entry that repeats the last one but for its text, a string or a list of texts, goes
    // on with it; any other is an entry of its own, and so is all but the first entry of one piece.
    function goOn(list, p) {
        var last = list[list.length - 1], grow = [], k;
        if (AIRS3.isObject(last) && AIRS3.isObject(p)) {
            for (k in p) {
                if (!Object.prototype.hasOwnProperty.call(p, k)) { continue; }
                if (GROWS[k] === 1 && ((typeof p[k] === 'string' && typeof last[k] === 'string') || (AIRS3.isArray(p[k]) && AIRS3.isArray(last[k])))) { grow.push(k); }
                else if (JSON.stringify(p[k]) !== JSON.stringify(last[k])) { grow = []; break; }
            }
        }
        if (!grow.length) { list.push(p); return; }
        for (var g = 0; g < grow.length; g++) { k = grow[g]; if (typeof p[k] === 'string') { last[k] += p[k]; } else { goOnAll(last[k], p[k]); } }
    }
    function goOnAll(list, piece) { for (var i = 0; i < piece.length; i++) { if (i) { list.push(piece[i]); } else { goOn(list, piece[i]); } } }
    // What a stream says in one choice (said): its texts in the order they first come (all), each put together from its pieces,
    // and by name the one that goes on (open), so that the end of a thought never runs into the answer.
    function open(said, name, kind) { said.open[name] = { kind: kind, pieces: [] }; said.all.push(said.open[name]); }
    function add(said, name, piece) {
        if (typeof piece !== 'string' || piece === '') { return; }
        if (!said.open[name]) { open(said, name, name); }
        said.open[name].pieces.push(piece);
    }
    // A delta's content, a string or a list of parts, read as the JSON reader reads it: a piece goes on with the part before it
    // while it is of the same kind; another kind, or a further part of the same list, is one of its own. A part that isn't text
    // goes as its JSON.
    function addContent(said, c) {
        var list = AIRS3.isArray(c) ? c : [c], first = true;
        for (var i = 0; i < list.length; i++) {
            var p = list[i], kind = AIRS3.isObject(p) ? (!isTextPart(p) ? 'part' : (typeof p.text === 'string' ? 'text' : 'refusal')) : 'text';
            var piece = kind === 'part' || !AIRS3.isObject(p) ? p : p[kind];
            if (kind !== 'part' && (typeof piece !== 'string' || piece === '')) { continue; }
            if (!first || !said.open.content || said.open.content.kind !== kind) { open(said, 'content', kind); }
            if (kind === 'part') { goOn(said.open.content.pieces, piece); } else { said.open.content.pieces.push(piece); }
            first = false;
        }
    }
    // A choice's log probabilities, current shape (content and refusal lists) or the legacy one (tokens): see AIRS3.nonEmpty.
    function tokens(lp) { return AIRS3.isObject(lp) && (AIRS3.nonEmpty(lp.content) || AIRS3.nonEmpty(lp.refusal) || AIRS3.nonEmpty(lp.tokens)); }
    function completion(message, cx) {
        return { id: 'chatcmpl-prisma-airs', object: 'chat.completion', created: Math.floor(new Date().getTime() / 1000), model: cx.model || 'prisma-airs',
                 choices: [{ index: 0, message: { role: 'assistant', content: message }, finish_reason: 'stop' }],
                 usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 } };
    }
    function chunk(id, model, choice) { return { id: id, object: 'chat.completion.chunk', created: Math.floor(new Date().getTime() / 1000), model: model, choices: [choice] }; }

    return {
        request: function (body, cx) {
            if (!AIRS3.isObject(body)) { return { segments: [], unreadable: 'the body is not a JSON object' }; }
            if (!AIRS3.isArray(body.messages)) { return { segments: [], unreadable: 'messages is not a list' }; }
            var out = [];
            for (var i = 0; i < body.messages.length; i++) {
                var m = body.messages[i];
                if (!AIRS3.isObject(m)) { return { segments: [], unreadable: 'a message is not an object' }; }
                var role = roleOf(m.role);
                if (typeof m.name === 'string') { AIRS3.seg(out, m.name, role, ['messages', i, 'name']); }      // the model reads it
                var e = contentOf(m.content, role, ['messages', i, 'content'], out);
                if (e) { return { segments: [], unreadable: e }; }
                if (role === 'assistant') {
                    if (typeof m.refusal === 'string') { AIRS3.seg(out, m.refusal, 'assistant', ['messages', i, 'refusal']); }
                    thoughts(m, out);
                    toolCalls(m, out);
                }
            }
            return { segments: out, unreadable: null };
        },
        reply: function (body, cx) {
            if (!AIRS3.isObject(body) || !AIRS3.isArray(body.choices)) { return { segments: [], unreadable: 'the reply has no choices list' }; }
            var out = [];
            for (var i = 0; i < body.choices.length; i++) {
                var ch = body.choices[i];
                if (!AIRS3.isObject(ch)) { return { segments: [], unreadable: 'a choice is not an object' }; }
                if (typeof ch.text === 'string') { AIRS3.seg(out, ch.text, 'assistant', ['choices', i, 'text']); }
                var m = ch.message;
                if (!AIRS3.isObject(m)) { continue; }
                var e = contentOf(m.content, 'assistant', ['choices', i, 'message', 'content'], out);
                if (e) { return { segments: [], unreadable: e }; }
                if (typeof m.refusal === 'string') { AIRS3.seg(out, m.refusal, 'assistant', ['choices', i, 'message', 'refusal']); }
                thoughts(m, out);
                // An audio reply's text; never rewritten, because the audio says it too.
                if (AIRS3.isObject(m.audio) && typeof m.audio.transcript === 'string') { AIRS3.seg(out, m.audio.transcript, 'assistant'); }
                if (AIRS3.isArray(m.annotations) && m.annotations.length) { AIRS3.seg(out, AIRS3.jsonText(m.annotations), 'assistant'); }   // cited URLs
                // Azure OpenAI's On Your Data: the retrieved chunks' text and their sources.
                if (AIRS3.isObject(m.context)) { AIRS3.seg(out, AIRS3.jsonText(m.context), 'assistant'); }
                toolCalls(m, out);
            }
            var fixed = false;
            for (var l = 0; l < body.choices.length; l++) { if (tokens(body.choices[l].logprobs)) { fixed = true; } }
            return { segments: out, unreadable: null, fixed: fixed };
        },
        replyStream: function (text, cx) {
            var ev = AIRS3.sseEvents(text);
            if (ev === null) { return { segments: [], unreadable: 'an event that is not JSON' }; }
            var byChoice = {}, order = [], calls = {}, callOrder = [], out = [], extra = [], listOrder = [], said;
            for (var i = 0; i < ev.length; i++) {
                if (ev[i].data === '[DONE]') { continue; }
                var d = JSON.parse(ev[i].data);
                var cs = d && AIRS3.isArray(d.choices) ? d.choices : [];
                for (var j = 0; j < cs.length; j++) {
                    if (!AIRS3.isObject(cs[j])) { continue; }
                    var idx = cs[j].index !== undefined ? cs[j].index : j, dl = cs[j].delta || {};
                    if (byChoice[idx] === undefined) { byChoice[idx] = { all: [], open: {}, lists: {}, heard: {} }; order.push(idx); }
                    said = byChoice[idx];
                    addContent(said, dl.content);
                    add(said, 'refusal', dl.refusal);
                    for (var th = 0; th < THOUGHTS.length; th++) {
                        var tn = THOUGHTS[th], lv = dl[tn];
                        add(said, tn, lv);
                        if (!holds(lv)) { continue; }
                        if (!said.lists[tn]) { said.lists[tn] = []; listOrder.push([said, tn]); }
                        goOnAll(said.lists[tn], AIRS3.isArray(lv) ? lv : [lv]);
                    }
                    if (AIRS3.isObject(dl.audio)) { add(said, 'transcript', dl.audio.transcript); }
                    if (AIRS3.isArray(dl.annotations) && dl.annotations.length) { extra.push(AIRS3.jsonText(dl.annotations)); }
                    if (AIRS3.isObject(dl.context)) { extra.push(AIRS3.jsonText(dl.context)); }
                    var tc = AIRS3.isArray(dl.tool_calls) ? dl.tool_calls : [];
                    if (AIRS3.isObject(dl.function_call)) { tc = tc.concat([{ index: 'function_call', 'function': dl.function_call }]); }   // the older single call
                    for (var t = 0; t < tc.length; t++) {
                        var key = idx + ':' + (tc[t].index !== undefined ? tc[t].index : t);
                        if (!calls[key]) { calls[key] = { name: '', args: '' }; callOrder.push(key); }
                        var fn = tc[t]['function'] || tc[t].custom || {};
                        if (fn.name && !calls[key].name) { calls[key].name = fn.name; }
                        if (typeof fn.arguments === 'string') { calls[key].args += fn.arguments; }
                        if (typeof fn.input === 'string') { calls[key].args += fn.input; }
                    }
                }
            }
            for (var o = 0; o < order.length; o++) {
                said = byChoice[order[o]];
                for (var a = 0; a < said.all.length; a++) {
                    var one = said.all[a];
                    if (one.kind === 'part') { for (var pt = 0; pt < one.pieces.length; pt++) { AIRS3.seg(out, AIRS3.jsonText(one.pieces[pt]), 'assistant'); } }
                    else if (THOUGHTS.indexOf(one.kind) >= 0) { thought(one.pieces.join(''), said.heard, out); }
                    else { AIRS3.seg(out, one.pieces.join(''), 'assistant'); }
                }
            }
            for (var lo = 0; lo < listOrder.length; lo++) { said = listOrder[lo][0]; thought(said.lists[listOrder[lo][1]], said.heard, out); }
            for (var c = 0; c < callOrder.length; c++) { AIRS3.seg(out, AIRS3.toolCall(calls[callOrder[c]].name, calls[callOrder[c]].args), 'assistant'); }
            for (var p = 0; p < extra.length; p++) { AIRS3.seg(out, extra[p], 'assistant'); }
            return { segments: out, unreadable: null };
        },
        writeBack: function (body, cuts) { return AIRS3.writeCuts(body, cuts); },
        refusal: function (kind, message, cx) { return { code: 200, type: 'application/json', body: JSON.stringify(completion(message, cx)) }; },
        streamRefusal: function (kind, message, cx) {
            var m = cx.model || 'prisma-airs';
            return { code: 200, type: 'text/event-stream',
                     body: AIRS3.sse('', chunk('chatcmpl-prisma-airs', m, { index: 0, delta: { role: 'assistant', content: message }, finish_reason: null })) +
                           AIRS3.sse('', chunk('chatcmpl-prisma-airs', m, { index: 0, delta: {}, finish_reason: 'stop' })) + 'data: [DONE]\n\n' };
        },
        destream: function (body, path, query) {
            if (!AIRS3.wantsStream(body)) { return null; }                  // v3.2: "true", 1, ... read as a stream too
            var b = JSON.parse(JSON.stringify(body));
            b.stream = false;
            delete b.stream_options;
            return { body: b, path: path, query: query, kind: 'chat-sse' };
        },
        restream: function (reply, kind) {
            if (!AIRS3.isObject(reply) || !AIRS3.isArray(reply.choices)) { return null; }
            var id = reply.id || 'chatcmpl-prisma-airs', model = reply.model || '', s = '';
            for (var i = 0; i < reply.choices.length; i++) {
                var ch = reply.choices[i], m = ch.message || {}, delta = { role: 'assistant' };
                if (m.content !== undefined && m.content !== null) { delta.content = m.content; }
                if (m.refusal) { delta.refusal = m.refusal; }
                var copied = THOUGHTS.concat(['audio', 'annotations', 'context']);   // the rest of the message, as sent
                for (var k = 0; k < copied.length; k++) { if (m[copied[k]] !== undefined && m[copied[k]] !== null) { delta[copied[k]] = m[copied[k]]; } }
                if (AIRS3.isArray(m.tool_calls)) {
                    delta.tool_calls = [];
                    for (var t = 0; t < m.tool_calls.length; t++) {
                        var tc = m.tool_calls[t] || {}, dc = { index: t, id: tc.id, type: tc.type || 'function' };
                        if (tc.custom) { dc.custom = tc.custom; } else { dc['function'] = tc['function']; }
                        delta.tool_calls.push(dc);
                    }
                }
                s += AIRS3.sse('', chunk(id, model, { index: ch.index !== undefined ? ch.index : i, delta: delta, finish_reason: null }));
                // The tokens ride on the finish chunk: the SDK stream helpers copy an opening chunk's logprobs and then append
                // to them, so tokens there would count twice.
                var last = { index: ch.index !== undefined ? ch.index : i, delta: {}, finish_reason: ch.finish_reason || 'stop' };
                if (ch.logprobs !== undefined && ch.logprobs !== null) { last.logprobs = ch.logprobs; }
                s += AIRS3.sse('', chunk(id, model, last));
            }
            if (reply.usage) { s += AIRS3.sse('', { id: id, object: 'chat.completion.chunk', created: reply.created, model: model, choices: [], usage: reply.usage }); }
            return { type: 'text/event-stream', body: s + 'data: [DONE]\n\n' };
        }
    };
})();
