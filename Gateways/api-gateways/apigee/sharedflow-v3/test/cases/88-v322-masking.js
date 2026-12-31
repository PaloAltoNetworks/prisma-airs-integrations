'use strict';
/*
 * v3.2.2 (31 December 2026): what a masked copy takes, and what a reply takes to pass beside a flagged prompt.
 *   - V322-MASK: a mask is applied only when every detection has answered. A block that also reports an error or a time-out
 *     stays a block, on both legs: sensitive data is the only finding so far, and the text may hold more.
 *   - V322-MANY: a copy that names 1,000 places or more isn't applied.
 *   - V322-CONTEXT: a block that names only the prompt lets a reply through only when every detection has answered and there
 *     is nothing to mask in the reply.
 *   - V322-ALLOW: an allow with an entry in `errors` is no clean verdict, whatever its two flags say. If it carries a masked
 *     copy, failOpen doesn't send the text on: Prisma AIRS had already found something.
 * Labels that end in g are guards: they hold before and after. The answers are recorded ones, with the members changed that a
 * case is about, so they are synthetic. The only marked text is the test card.
 */
const S = require('./_shapes');
const R = require('../harness/replies');
const C = S.CARD, X19 = 'XXXXXXXXXXXXXXXXXXX';
const MASK = { applyDlpMasking: 'true' };
const LATE = [{ content_type: 'prompt', feature: 'pi', status: 'timeout' }], BROKEN = [{ content_type: 'prompt', feature: 'pi', status: 'error' }];
// The ways Prisma AIRS says that a detection didn't finish.
const UNFINISHED = { 'timeout': { timeout: true, errors: LATE }, 'error': { error: true, errors: BROKEN }, 'an entry in errors alone': { errors: LATE },
                     'the category timeout': { category: 'timeout' }, 'the category error': { category: 'error' } };

function v(x, leaf) { var s = x && x.flow ? x.flow.get('airs3.' + leaf) : null; return s === null || s === undefined ? '' : String(s); }
function state(x) { return !x ? 'the leg did not run' : x.calls.length + ' scan(s), outcome ' + v(x, 'outcome') + ', note "' + v(x, 'logNote') + '"' + (x.fault ? ', refused: ' + String(x.body).slice(0, 160) : ''); }
function edit(name, change) { var r = R.recorded(name); r.body = Object.assign(JSON.parse(JSON.stringify(r.body)), change); r.synthetic = 'members changed for the case'; return r; }
// The recorded block for a card, with a masked copy of the text it is sent and the members in `change`.
function card(side, change, places) {
    return function (call) {
        var sent = JSON.parse(call.body).contents[0][side], r = edit(side === 'prompt' ? 'block-dlp-prompt-masked' : 'block-dlp-response-masked', change || {});
        r.body[side + '_masked_data'].data = sent.split(C).join(X19);
        if (places) { r.body[side + '_masked_data'].pattern_detections = places; }
        return r;
    };
}
function inTurn(first, then) { var n = 0; return function (call) { n++; var a = n === 1 ? first : then; return typeof a === 'function' ? a(call) : a; }; }
function places(n) { var out = []; for (var i = 0; i < n; i++) { out.push([20 * i, 20 * i + 18]); } return out; }
function ask(text, airs, vars) { return Object.assign(S.chat([{ role: 'user', content: text }]), { legs: ['request'], vars: vars || MASK, airs: airs }); }
function answer(text, airs, vars) {
    return Object.assign(S.chat([{ role: 'user', content: 'Which card is on file?' }]), { legs: ['request', 'response'], vars: vars || MASK, airs: airs,
        response: S.reply({ id: 'c1', object: 'chat.completion', model: 'm', choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: 'stop' }] }) });
}
function withheld(x, note) {
    return S.check(x && x.blocked && v(x, 'outcome') === 'block' && String(x.body).indexOf(C) === -1 && (!note || note.test(v(x, 'logNote'))), 'not blocked: ' + state(x));
}
function notOpened(x) {
    return S.check(x && x.blocked && v(x, 'outcome') === 'failure' && String(x.body).indexOf(C) === -1 && /^failOpen does not apply, because Prisma AIRS had found text to mask/.test(v(x, 'logNote')), 'it went on: ' + state(x));
}
function reply(r) { return String(r.response.flow.messages.response.content); }
// An answer whose only true flag is the prompt's, with a masked copy of the reply that names n places.
function besidePrompt(action, flag, n) {
    return function (call) {
        var sent = JSON.parse(call.body).contents[0].response, r = edit('block-injection-agent-prompt', { action: action, category: action === 'allow' ? 'benign' : 'malicious' });
        r.body.prompt_detected = {}; r.body.prompt_detected[flag] = true;
        r.body.response_masked_data = { data: sent.split(C).join(X19), pattern_detections: [{ pattern: 'Credit Card Number', locations: places(n) }] };
        return r;
    };
}
// An allow with a masked copy of the text it is sent, and an entry in errors.
function lateWithCopy(call) {
    var c = JSON.parse(call.body).contents[0], r = edit('allow-prompt', { errors: LATE, masked: true });
    ['prompt', 'response'].forEach(function (side) { if (String(c[side]).indexOf(C) !== -1) { r.body[side + '_masked_data'] = { data: c[side].split(C).join(X19), pattern_detections: [{ pattern: 'Credit Card Number', locations: places(1) }] }; } });
    return r;
}

var cases = [];
Object.keys(UNFINISHED).forEach(function (how) {
    cases.push({
        finding: 'V322-MASK', title: 'A card in the prompt, and a detection that did not finish (' + how + '): blocked, not masked',
        setup: ask('My card is ' + C + '.', card('prompt', UNFINISHED[how])),
        v3: function (r) { return withheld(r.request, /^not masked: a detection failed or timed out/); }
    }, {
        finding: 'V322-MASK', title: 'A card in the reply, and a detection that did not finish (' + how + '): withheld, not masked',
        setup: answer('The card is ' + C + '.', inTurn(R.recorded('allow-prompt'), card('response', UNFINISHED[how]))),
        v3: function (r) { return withheld(r.response, /^not masked: a detection failed or timed out/); }
    });
});
module.exports = cases.concat([
    {
        finding: 'V322-MASKg', title: 'Guard: the same card when every detection has answered: the masked prompt goes on',
        setup: ask('My card is ' + C + '.', card('prompt')),
        v3: function (r) { return S.check(!r.request.fault && JSON.parse(r.request.request.content).messages[0].content === 'My card is ' + X19 + '.', 'not masked: ' + state(r.request)); }
    },
    {
        finding: 'V322-MASKg', title: 'Guard: the same for a reply',
        setup: answer('The card is ' + C + '.', inTurn(R.recorded('allow-prompt'), card('response'))),
        v3: function (r) { return S.check(r.response && !r.response.fault && JSON.parse(reply(r)).choices[0].message.content === 'The card is ' + X19 + '.', 'not masked: ' + state(r.response)); }
    },
    {
        finding: 'V322-MASKg', title: 'Guard: monitor mode lets the leg pass as it is, and names it a monitored block',
        setup: ask('My card is ' + C + '.', card('prompt', UNFINISHED.timeout), { applyDlpMasking: 'true', enforcementMode: 'monitor' }),
        v3: function (r) { return S.check(!r.request.fault && String(r.request.request.content).indexOf(C) !== -1 && v(r.request, 'outcome') === 'monitored_block', 'not a monitored block: ' + state(r.request)); }
    },
    {
        finding: 'V322-MANY', title: 'A masked copy that names 1,000 places is not applied',
        setup: ask('My card is ' + C + '.', card('prompt', {}, [{ pattern: 'Credit Card Number', locations: places(1000) }])),
        v3: function (r) { return withheld(r.request, /^not masked: too many findings/); }
    },
    {
        finding: 'V322-MANY', title: 'The places of all patterns count together',
        setup: answer('The card is ' + C + '.', inTurn(R.recorded('allow-prompt'), card('response', {}, [{ pattern: 'a', locations: places(600) }, { pattern: 'b', locations: places(400) }]))),
        v3: function (r) { return withheld(r.response, /^not masked: too many findings/); }
    },
    {
        finding: 'V322-MANY', title: 'An allow whose masked copy names 1,000 places is a block, too',
        setup: ask('My card is ' + C + '.', card('prompt', { action: 'allow', category: 'benign' }, [{ pattern: 'a', locations: places(1000) }])),
        v3: function (r) { return withheld(r.request, /^not masked: too many findings/); }
    },
    {
        finding: 'V322-MANYg', title: 'Guard: 999 places are masked',
        setup: ask('My card is ' + C + '.', card('prompt', {}, [{ pattern: 'Credit Card Number', locations: places(999) }])),
        v3: function (r) { return S.check(!r.request.fault && String(r.request.request.content).indexOf(C) === -1, 'not masked: ' + state(r.request)); }
    }
].concat(Object.keys(UNFINISHED).map(function (how) {
    return {
        finding: 'V322-CONTEXT', title: 'A block that names only the prompt, and a detection that did not finish (' + how + '): the reply is withheld',
        setup: answer('The weather is fine.', inTurn(R.recorded('allow-prompt'), edit('block-injection-agent-prompt', UNFINISHED[how])), {}),
        v3: function (r) { return S.check(r.response && r.response.blocked && v(r.response, 'outcome') === 'block', 'the reply went on: ' + state(r.response)); }
    };
}), [
    {
        finding: 'V322-CONTEXT', title: 'The log says why such a reply is withheld',
        setup: answer('The weather is fine.', inTurn(R.recorded('allow-prompt'), edit('block-injection-agent-prompt', UNFINISHED.timeout)), {}),
        v3: function (r) { return S.check(/^only the prompt was flagged, but a detection failed or timed out/.test(v(r.response, 'logNote')), 'no reason given: ' + state(r.response)); }
    }
].concat([['allow', 'dlp', 1000], ['allow', 'injection', 1000], ['block', 'dlp', 1000], ['block', 'injection', 1000], ['block', 'injection', 1]].map(function (c) {
    return {
        finding: 'V322-CONTEXT', title: 'Verdict ' + c[0] + ', only prompt.' + c[1] + ' is true, and a masked copy of the reply names ' + c[2] + ' place(s): the reply is withheld',
        setup: answer('The card is ' + C + '.', inTurn(R.recorded('allow-prompt'), besidePrompt(c[0], c[1], c[2]))),
        v3: function (r) { return withheld(r.response, c[2] === 1 || c[0] + c[1] === 'blockinjection' ? /^only the prompt was flagged, but there was something to mask in the reply$/ : /^not masked: too many findings/); }
    };
}), [
    {
        finding: 'V322-CONTEXTg', title: 'Guard: only prompt.dlp is true, and the masked copy of the reply names one place: the reply goes on masked',
        setup: answer('The card is ' + C + '.', inTurn(R.recorded('allow-prompt'), besidePrompt('block', 'dlp', 1))),
        v3: function (r) { return S.check(r.response && !r.response.fault && JSON.parse(reply(r)).choices[0].message.content === 'The card is ' + X19 + '.', 'not masked: ' + state(r.response)); }
    },
    {
        finding: 'V322-CONTEXTg', title: 'Guard: a block that names only the prompt, every detection answered: the reply passes',
        setup: answer('The weather is fine.', inTurn(R.recorded('allow-prompt'), edit('block-injection-agent-prompt', {})), {}),
        v3: function (r) { return S.check(r.response && !r.response.fault && /only the prompt context was flagged/.test(v(r.response, 'logNote')), 'the reply did not pass: ' + state(r.response)); }
    },
    {
        finding: 'V322-ALLOW', title: 'An allow with an entry in errors is a scanner failure, also when its two flags are false',
        setup: ask('Hello.', R.answers(edit('allow-prompt', { errors: LATE })), {}),
        v3: function (r) { return S.check(r.request.blocked && v(r.request, 'outcome') === 'failure', 'it counted as clean: ' + state(r.request)); }
    },
    {
        finding: 'V322-ALLOW', title: 'The same with a masked copy and failOpen=true: the prompt is blocked, not sent on with the card',
        setup: ask('My card is ' + C + '.', lateWithCopy, { failOpen: 'true' }),
        v3: function (r) { return notOpened(r.request); }
    },
    {
        finding: 'V322-ALLOW', title: 'The same for a reply',
        setup: answer('The card is ' + C + '.', inTurn(R.recorded('allow-prompt'), lateWithCopy), { failOpen: 'true', applyDlpMasking: 'true' }),
        v3: function (r) { return notOpened(r.response); }
    },
    {
        finding: 'V322-ALLOW', title: 'The same for the result of an MCP tool',
        setup: Object.assign(S.mcp('tools/call', { name: 'read', arguments: { path: 'notes.txt' } }), { legs: ['request', 'response'], vars: { failOpen: 'true' },
            airs: inTurn(R.recorded('allow-prompt'), function () { return edit('allow-prompt', { errors: LATE, masked: true, prompt_masked_data: { data: 'The card is ' + X19 + '.', pattern_detections: [] } }); }),
            response: S.reply({ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'The card is ' + C + '.' }] } }) }),
        v3: function (r) { return notOpened(r.response); }
    },
    {
        finding: 'V322-ALLOW', title: 'With failOpen=true, an unfinished allow without a masked copy goes on, and the log says that the scan failed',
        setup: ask('Hello.', R.answers(edit('allow-prompt', { errors: LATE })), { failOpen: 'true' }),
        v3: function (r) { return S.check(!r.request.fault && /^failed open: /.test(v(r.request, 'logNote')), 'it did not go on: ' + state(r.request)); }
    }
])));
