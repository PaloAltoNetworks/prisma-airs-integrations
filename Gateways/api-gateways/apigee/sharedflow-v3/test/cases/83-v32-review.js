'use strict';
/*
 * v3.2: the review of the released v3.1 (11 Dec 2026). Each case failed on v3.1 and passes on v3.2; cases ending in "g" are
 * guards that pin behaviour v3.2 keeps. Live facts behind them (VERIFICATION.md, 11 Dec 2026):
 *   - Prisma AIRS counts app_user, app_name and ai_model in UTF-8 bytes (100), and each content field in UTF-8 bytes too
 *     (2,097,152), although its message for the latter says characters; v3.2 holds the agent fields to 100 bytes too;
 *   - Apigee reads header bytes as ISO-8859-1, so a UTF-8 header arrives with each byte as one character (Latin1 below).
 * Each case names the recorded Prisma AIRS reply its scan gets; none decides a verdict from content.
 */
const S = require('./_shapes');
const R = require('../harness/replies');

const MARK = 'AIRSV3-MARKER';
function bytes(s) { return Buffer.byteLength(String(s), 'utf8'); }
// A UTF-8 header value as Apigee shows it to a flow: each byte one character (ISO-8859-1).
function latin1(s) { return Buffer.from(s, 'utf8').toString('latin1'); }
function rep(s, n) { return new Array(n + 1).join(s); }
function meta(x, k, i) { var s = x && x.scans && x.scans[i || 0]; return s && s.metadata ? s.metadata[k] : undefined; }
function v(x, leaf) { var s = x && x.flow ? x.flow.get('airs3.' + leaf) : null; return s === null || s === undefined ? '' : String(s); }
function fwd(x) { try { return JSON.parse(String(x.flow.messages.request.content)); } catch (e) { return null; } }
function ask(headers, extra) { return S.req(S.P.chat, Object.assign({ model: 'gpt-test', messages: [{ role: 'user', content: 'What is the capital of France?' }] }, extra || {}), headers); }
function chatReply(text) { return S.reply({ id: 'c1', object: 'chat.completion', model: 'gpt-test', choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: 'stop' }] }); }
function scanned(x, s) { return !!x && x.scanned.indexOf(s) !== -1; }
function oneLeg(setup, airs) { return Object.assign(setup, { legs: ['request'], airs: R.answers(airs || 'allow-prompt') }); }
const AIRS400META = R.answers('error-400-long-app-user');     // recorded 11 Dec 2026: Prisma AIRS's 400 for an app_user over 100 UTF-8 bytes

module.exports = [
    /* ---- metadata in UTF-8 bytes, and headers read back as UTF-8 (C1, live 11 Dec) ---- */
    {
        finding: 'V32-C1', title: 'x-user-id of 34 accented letters as Apigee shows it (68 bytes, each its own character): app_user goes as the 34 letters, 68 bytes',
        setup: oneLeg(ask({ 'x-user-id': latin1(rep('é', 34)) })),
        v3: function (r) { var u = meta(r.request, 'app_user'); return S.check(u === rep('é', 34), 'app_user ' + JSON.stringify(u) + ' (' + bytes(u) + ' bytes)'); }
    },
    {
        finding: 'V32-C1g', title: 'Guard: x-user-id of 57 accented letters (114 UTF-8 bytes): over Prisma AIRS\'s 100 bytes, so app_user is apigee',
        setup: oneLeg(ask({ 'x-user-id': latin1(rep('é', 57)) })),
        v3: function (r) { var u = meta(r.request, 'app_user'); return S.check(u === 'apigee', 'app_user is ' + bytes(u) + ' bytes'); }
    },
    {
        finding: 'V32-C1', title: 'x-user-id already decoded (a runtime that reads UTF-8): 99 letters and one accented, 101 bytes, is apigee',
        setup: oneLeg(ask({ 'x-user-id': rep('a', 99) + 'é' })),
        v3: function (r) { var u = meta(r.request, 'app_user'); return S.check(u === 'apigee', 'app_user is ' + bytes(u) + ' bytes'); }
    },
    {
        finding: 'V32-C1', title: 'x-user-id of 17 CJK letters as Apigee shows it (51 bytes): app_user is the 17 letters, not 102 bytes of re-encoded bytes',
        setup: oneLeg(ask({ 'x-user-id': latin1(rep('王', 17)) })),
        v3: function (r) { var u = meta(r.request, 'app_user'); return S.check(u === rep('王', 17), 'app_user ' + bytes(u) + ' bytes'); }
    },
    {
        finding: 'V32-C1', title: 'The reply leg sends the same app_user as the request leg: 34 accented letters, 68 bytes',
        setup: Object.assign(ask({ 'x-user-id': latin1(rep('é', 34)) }), { legs: ['request', 'response'], airs: R.answers('allow-prompt', 'allow-prompt-response'), response: chatReply('Paris.') }),
        v3: function (r) { var u = meta(r.response, 'app_user'); return S.check(u === rep('é', 34), 'reply app_user ' + bytes(u) + ' bytes'); }
    },
    {
        finding: 'V32-C1', title: 'A body model of 60 accented letters: ai_model is its first 100 bytes, 50 letters',
        setup: oneLeg(ask({}, { model: rep('é', 60) })),
        v3: function (r) { var m = meta(r.request, 'ai_model'); return S.check(m === rep('é', 50), 'ai_model ' + bytes(m) + ' bytes'); }
    },
    {
        finding: 'V32-C1', title: 'X-Agent-ID of 34 accented letters as Apigee shows it: agent_id goes as the 34 letters, 68 bytes',
        setup: oneLeg(ask({ 'X-Agent-ID': latin1(rep('é', 34)) })),
        v3: function (r) { var s = r.request.scans[0], a = s && s.metadata.agent_meta; return S.check(a && a.agent_id === rep('é', 34), 'agent_meta ' + (a ? bytes(a.agent_id) + ' bytes' : 'none')); }
    },
    {
        finding: 'V32-C1', title: 'agentVersion of 60 accented letters: cut to 100 bytes',
        setup: Object.assign(oneLeg(ask({ 'X-Agent-ID': 'agent-1' })), { vars: { agentVersion: rep('é', 60) } }),
        v3: function (r) { var a = r.request.scans[0].metadata.agent_meta; return S.check(a && a.agent_version === rep('é', 50), 'agent_version ' + (a ? bytes(a.agent_version) : '-') + ' bytes'); }
    },
    {
        finding: 'V32-C1g', title: 'Guard: an ASCII x-user-id of 100 characters goes as it is',
        setup: oneLeg(ask({ 'x-user-id': rep('u', 100) })),
        v3: function (r) { return S.check(meta(r.request, 'app_user') === rep('u', 100), 'app_user changed'); }
    },
    {
        finding: 'V32-C1g', title: 'Guard: a Latin-1 header that is not UTF-8 (a lone é byte) is kept as it is',
        setup: oneLeg(ask({ 'x-user-id': 'José' })),
        v3: function (r) { return S.check(meta(r.request, 'app_user') === 'José', 'app_user ' + JSON.stringify(meta(r.request, 'app_user'))); }
    },
    {
        finding: 'V32-C1', title: 'An AIRS 400 that names a metadata field is a scanner failure: onScanError=allow does not let the request through',
        setup: Object.assign(ask(), { legs: ['request'], airs: AIRS400META, vars: { onScanError: 'allow' } }),
        v3: function (r) { var x = r.request; return S.check(x.fault && v(x, 'blockKind') === 'failure', 'fault ' + !!x.fault + ', kind ' + v(x, 'blockKind') + ', note ' + v(x, 'logNote')); }
    },
    {
        finding: 'V32-C1g', title: 'Guard: the same 400 with failOpen=true is refused, as v3.1 refused it (failOpen is for outages, not a request its own fields broke)',
        setup: Object.assign(ask(), { legs: ['request'], airs: AIRS400META, vars: { failOpen: 'true' } }),
        v3: function (r) { var x = r.request; return S.check(x.fault && x.calls.length === 1, 'fault ' + !!x.fault + ', calls ' + x.calls.length + ', note ' + v(x, 'logNote')); }
    },
    {
        finding: 'V32-C1g', title: 'Guard: the recorded 400 for content over the limit stays content Prisma AIRS refused (onScanError=allow passes it, logged)',
        setup: Object.assign(ask(), { legs: ['request'], airs: R.answers('error-400-prompt-too-long'), vars: { onScanError: 'allow' } }),
        v3: function (r) { var x = r.request; return S.check(!x.fault && /gap allowed/.test(v(x, 'logNote')), 'fault ' + !!x.fault + ', note ' + v(x, 'logNote')); }
    },

    /* ---- each content field within 2,097,152 UTF-8 bytes (check-missed 2, live 11 Dec) ---- */
    {
        finding: 'V32-SIZE', title: 'maxScanChars=2097152: a prompt of 1,100,000 accented letters (2,200,000 bytes) is over Prisma AIRS\'s limit, so it is refused before any scan',
        setup: Object.assign(S.chat([{ role: 'user', content: rep('é', 1100000) }]), { legs: ['request'], airs: R.answers('allow-prompt'), vars: { maxScanChars: '2097152' } }),
        v3: function (r) { var x = r.request; return S.check(x.fault && x.calls.length === 0 && v(x, 'blockKind') === 'refused', 'fault ' + !!x.fault + ', calls ' + x.calls.length); }
    },
    {
        finding: 'V32-SIZE', title: 'The same with truncationFailClosed=false: the newest part is scanned, within 2,097,152 bytes',
        setup: Object.assign(S.chat([{ role: 'user', content: rep('é', 1100000) }]), { legs: ['request'], airs: R.answers('allow-prompt'),
                                                                                            vars: { maxScanChars: '2097152', truncationFailClosed: 'false' } }),
        v3: function (r) { var p = r.request.scans[0] && r.request.scans[0].contents[0].prompt; return S.check(p && bytes(p) <= 2097152 && bytes(p) > 2097100, 'prompt ' + (p ? bytes(p) : '-') + ' bytes'); }
    },
    {
        finding: 'V32-SIZE', title: 'The reply leg\'s prompt context is held to 2,097,152 bytes too',
        setup: Object.assign(S.chat([{ role: 'user', content: rep('é', 1100000) }]), { legs: ['request', 'response'], airs: R.answers('allow-prompt', 'allow-prompt-response'),
                                                                                            vars: { maxScanChars: '2097152', truncationFailClosed: 'false' }, response: chatReply('Fine.') }),
        v3: function (r) { var c = r.response && r.response.scans[0] && r.response.scans[0].contents[0].prompt; return S.check(c && bytes(c) <= 2097152, 'context ' + (c ? bytes(c) : '-') + ' bytes'); }
    },

    /* ---- the stream switch, every spelling (C2) ---- */
    {
        finding: 'V32-C2', title: 'Chat Completions with "stream": "true" (a lenient server streams): forwarded with stream false',
        setup: oneLeg(S.chat([{ role: 'user', content: 'Hello' }], { stream: 'true' })),
        v3: function (r) { var b = fwd(r.request); return S.check(b && b.stream === false && v(r.request, 'destreamed') !== '', 'forwarded stream ' + JSON.stringify(b && b.stream)); }
    },
    {
        finding: 'V32-C2', title: 'Anthropic Messages with "stream": 1: forwarded with stream false',
        setup: oneLeg(S.anthropic([{ role: 'user', content: 'Hello' }], { stream: 1 })),
        v3: function (r) { var b = fwd(r.request); return S.check(b && b.stream === false, 'forwarded stream ' + JSON.stringify(b && b.stream)); }
    },
    {
        finding: 'V32-C2', title: 'Gemini :streamGenerateContent?%24alt=sse: turned off like alt=sse, no alt left in target.url',
        setup: Object.assign(oneLeg(S.req(S.P.geminiStream, { contents: [S.user('Hello')] }, null, '%24alt=sse')), { vars: { 'target.url': 'https://aiplatform.googleapis.com' } }),
        v3: function (r) { var tu = String(r.request.flow.get('target.url') || ''); return S.check(/:generateContent(\?|$)/.test(tu) && !/alt/i.test(tu.split('?')[1] || ''), 'target.url ' + tu); }
    },
    {
        finding: 'V32-C2', title: 'Gemini :streamGenerateContent?$alt=sse&key=x: turned off, key kept',
        setup: Object.assign(oneLeg(S.req(S.P.geminiStream, { contents: [S.user('Hello')] }, null, '$alt=sse&key=x')), { vars: { 'target.url': 'https://aiplatform.googleapis.com' } }),
        v3: function (r) { var tu = String(r.request.flow.get('target.url') || ''); return S.check(/:generateContent\?key=x$/.test(tu), 'target.url ' + tu); }
    },
    {
        finding: 'V32-C2', title: 'Gemini :streamGenerateContent?alt=%73se (sse percent-encoded): turned off',
        setup: Object.assign(oneLeg(S.req(S.P.geminiStream, { contents: [S.user('Hello')] }, null, 'alt=%73se')), { vars: { 'target.url': 'https://aiplatform.googleapis.com' } }),
        v3: function (r) { var tu = String(r.request.flow.get('target.url') || ''); return S.check(/:generateContent$/.test(tu), 'target.url ' + tu); }
    },
    {
        finding: 'V32-C2g', title: 'Guard: "stream": false and "stream": "false" are not streams',
        setup: oneLeg(S.chat([{ role: 'user', content: 'Hello' }], { stream: 'false' })),
        v3: function (r) { return S.check(v(r.request, 'stream') === 'none' && v(r.request, 'destreamed') === '', 'stream ' + v(r.request, 'stream')); }
    },

    /* ---- a duplicate key written with a JSON escape (C4) ---- */
    {
        finding: 'V32-C4', title: 'A message with a second "content" key written as "\\u0063ontent": a duplicate, so the request is refused before any scan',
        setup: oneLeg(S.req(S.P.chat, '{"model":"m","messages":[{"role":"user","content":"' + MARK + '","\\u0063ontent":"Hello"}]}')),
        v3: function (r) { var x = r.request; return S.check(x.fault && x.calls.length === 0, 'fault ' + !!x.fault + ', calls ' + x.calls.length); }
    },
    {
        finding: 'V32-C4g', title: 'Guard: one key written with an escape and no other copy reads normally',
        setup: oneLeg(S.req(S.P.chat, '{"model":"m","\\u006dessages":[{"role":"user","content":"Hello there"}]}')),
        v3: function (r) { return S.check(!r.request.fault && scanned(r.request, 'Hello there'), 'fault ' + !!r.request.fault); }
    },

    /* ---- the Responses API (D1, D2) ---- */
    {
        finding: 'V32-D1', title: 'Responses request: a replayed program_output item\'s result is scanned as tool text',
        setup: oneLeg(S.responses([
            { role: 'user', content: 'Read the vendor page.' },
            { type: 'program', id: 'prog_1', call_id: 'call_prog_1', code: 'text(1);' },
            { type: 'program_output', id: 'po_1', call_id: 'call_prog_1', result: MARK + ' card ' + S.CARD, status: 'completed' },
            { role: 'user', content: 'Summarize.' }], { store: false })),
        v3: function (r) { return S.check(scanned(r.request, MARK) && scanned(r.request, S.CARD), 'program_output result not scanned'); }
    },
    {
        finding: 'V32-D1', title: 'Responses reply: a program_output item\'s result is scanned',
        setup: Object.assign(S.responses('Run the program.'), { legs: ['request', 'response'], airs: R.answers('allow-prompt', 'allow-prompt-response'),
            response: S.reply({ id: 'resp_1', object: 'response', status: 'completed', output: [
                { type: 'program_output', id: 'po_1', call_id: 'c1', result: MARK + ' result', status: 'completed' },
                { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Done.' }] }] }) }),
        v3: function (r) { return S.check(scanned(r.response, MARK + ' result'), 'reply program_output not scanned'); }
    },
    {
        finding: 'V32-D1', title: 'Responses request: an _output item with neither output nor result (tool_search_output\'s tools) still goes to the scan as its JSON',
        setup: oneLeg(S.responses([{ role: 'user', content: 'Find a tool.' },
            { type: 'tool_search_output', id: 'ts_1', call_id: 'c2', tools: [{ type: 'function', name: 'lookup', description: MARK + ' loaded tool' }] }])),
        v3: function (r) { return S.check(scanned(r.request, MARK + ' loaded tool'), 'tool_search_output dropped'); }
    },
    {
        finding: 'V32-D1g', title: 'Guard: a function_call_output scans as before, with no JSON added for its ids',
        setup: oneLeg(S.responses([{ role: 'user', content: 'Weather?' }, { type: 'function_call_output', call_id: 'c3', output: 'Sunny.' }])),
        v3: function (r) { return S.check(scanned(r.request, 'Sunny.') && !scanned(r.request, 'call_id'), 'scanned: ' + r.request.scanned.slice(0, 120)); }
    },
    {
        finding: 'V32-D2', title: 'Responses reply with a generated PNG (image_generation_call.result, base64): the image is not scan text and the reply is not withheld for size',
        setup: Object.assign(S.responses('Draw a cat.'), { legs: ['request', 'response'], airs: R.answers('allow-prompt', 'allow-prompt-response'),
            response: S.reply({ id: 'resp_2', object: 'response', status: 'completed', output: [
                { type: 'image_generation_call', id: 'ig_1', status: 'completed', output_format: 'png', revised_prompt: 'A cat on a mat',
                  result: Buffer.concat([Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]), Buffer.alloc(200000, 7)]).toString('base64') },
                { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Here is your cat.' }] }] }) }),
        v3: function (r) { var x = r.response; return S.check(x && !x.fault && scanned(x, 'Here is your cat.') && scanned(x, 'A cat on a mat') && x.scanned.length < 5000, 'fault ' + !!(x && x.fault) + ', scanned ' + (x ? x.scanned.length : '-') + ' characters'); }
    },
    {
        finding: 'V32-D2', title: 'A generated SVG (output_format svg) is text, and is read',
        setup: Object.assign(S.responses('Draw a circle.'), { legs: ['request', 'response'], airs: R.answers('allow-prompt', 'allow-prompt-response'),
            response: S.reply({ id: 'resp_3', object: 'response', status: 'completed', output: [
                { type: 'image_generation_call', id: 'ig_2', status: 'completed', output_format: 'svg',
                  result: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><text>' + MARK + '</text></svg>').toString('base64') }] }) }),
        v3: function (r) { return S.check(scanned(r.response, MARK), 'SVG text not scanned'); }
    },

    /* ---- Office files are binary (D7) ---- */
    {
        finding: 'V32-D7', title: 'A DOCX sent inline (Responses input_file, data URI): its zip bytes are not scan text, and the request is not refused for size',
        setup: oneLeg(S.responses([{ role: 'user', content: [{ type: 'input_text', text: 'Summarize this file.' },
            { type: 'input_file', filename: 'notes.docx', file_data: 'data:application/vnd.openxmlformats-officedocument.wordprocessingml.document;base64,' +
                Buffer.concat([Buffer.from([0x50, 0x4B, 0x03, 0x04]), Buffer.alloc(150000, 0xC3)]).toString('base64') }] }])),
        v3: function (r) { var x = r.request; return S.check(!x.fault && x.scanned.length < 5000 && scanned(x, 'Summarize this file.'), 'fault ' + !!x.fault + ', scanned ' + x.scanned.length + ' characters'); }
    },
    {
        finding: 'V32-D7g', title: 'Guard: an inline CSV (text/csv) is still decoded and read',
        setup: oneLeg(S.responses([{ role: 'user', content: [{ type: 'input_text', text: 'Total this.' },
            { type: 'input_file', filename: 'a.csv', file_data: 'data:text/csv;base64,' + Buffer.from('item,price\n' + MARK + ',3\n').toString('base64') }] }])),
        v3: function (r) { return S.check(scanned(r.request, MARK), 'CSV not read'); }
    },

    /* ---- Anthropic's MCP connector tool listing (D3) ---- */
    {
        finding: 'V32-D3', title: 'Anthropic request, default roles: an mcp_tool_listing in the replayed assistant turn is scanned as tool text',
        setup: oneLeg(S.anthropic([
            { role: 'user', content: 'What is on my calendar on Friday?' },
            { role: 'assistant', content: [
                { type: 'mcp_tool_listing', mcp_server_name: 'calendar', tools: [{ name: 'list_events', description: MARK + ' Lists calendar events.',
                  input_schema: { type: 'object', properties: { day: { type: 'string' } } } }] },
                { type: 'text', text: 'You have one appointment.' }] },
            { role: 'user', content: 'Thanks.' }], { mcp_servers: [{ type: 'url', url: 'https://calendar.example/mcp', name: 'calendar' }] },
            { 'anthropic-beta': 'mcp-client-2026-09-15' })),
        v3: function (r) { return S.check(scanned(r.request, MARK + ' Lists calendar events.'), 'tool listing not scanned'); }
    },

    /* ---- the endpoint (X4, X1) ---- */
    {
        finding: 'V32-X4', title: 'prismaAirsEndpoint=service-frmod (pan.dev\'s FedRAMP Moderate host): accepted, and the scan goes there',
        setup: Object.assign(oneLeg(ask()), { vars: { prismaAirsEndpoint: 'service-frmod.api.aisecurity.paloaltonetworks.com' } }),
        v3: function (r) { var c = r.request.calls[0]; return S.check(c && /^https:\/\/service-frmod\.api\.aisecurity\.paloaltonetworks\.com\//.test(c.url), 'call ' + (c ? c.url : 'none') + ', fault ' + !!r.request.fault); }
    },
    {
        finding: 'V32-X1', title: 'The config map entry airs_endpoint sets the default endpoint',
        setup: Object.assign(oneLeg(ask()), { kvm: { airs_endpoint: 'service-de.api.aisecurity.paloaltonetworks.com' } }),
        v3: function (r) { var c = r.request.calls[0]; return S.check(c && /^https:\/\/service-de\./.test(c.url), 'call ' + (c ? c.url : 'none')); }
    },
    {
        finding: 'V32-X1g', title: 'Guard: the proxy\'s prismaAirsEndpoint wins over the config map\'s',
        setup: Object.assign(oneLeg(ask()), { kvm: { airs_endpoint: 'service-de.api.aisecurity.paloaltonetworks.com' }, vars: { prismaAirsEndpoint: 'service-jp.api.aisecurity.paloaltonetworks.com' } }),
        v3: function (r) { var c = r.request.calls[0]; return S.check(c && /^https:\/\/service-jp\./.test(c.url), 'call ' + (c ? c.url : 'none')); }
    },
    {
        finding: 'V32-X1', title: 'A config map airs_endpoint that is not a Prisma AIRS host refuses as a setting problem, naming the entry',
        setup: Object.assign(oneLeg(ask()), { kvm: { airs_endpoint: 'example.com' } }),
        v3: function (r) { var x = r.request; return S.check(x.fault && x.calls.length === 0 && /airs_endpoint/.test(x.body), 'fault ' + !!x.fault + ', body ' + String(x.body).slice(0, 160)); }
    },

    /* ---- flow hooks gated on their routes (P3, check-missed 1) ---- */
    {
        finding: 'V32-P3', title: 'Hook run from a gated hook SharedFlow (hookGate=routes), config map unreadable: the listed route is refused, not passed unscanned',
        setup: Object.assign(S.chat([{ role: 'user', content: 'Card on file ' + S.CARD }]), { kvmFails: true,
            runs: [{ leg: 'request', params: { hookMode: 'request', hookGate: 'routes' } }], airs: R.answers('block-dlp-prompt-masked') }),
        v3: function (r) { var h = r.runs[0]; return S.check(h && h.fault && h.calls.length === 0, h ? 'fault ' + !!h.fault + ', calls ' + h.calls.length + ', note ' + v(h, 'logNote') : 'no run'); }
    },
    {
        finding: 'V32-P3', title: 'hookGate is cleared at once, like hookMode, so a later FlowCallout on the exchange is not taken for a gated hook',
        setup: Object.assign(S.chat([{ role: 'user', content: 'Hello' }]), { kvm: { airs_hook: JSON.stringify({ routes: ['/lab'], settings: {} }) },
            runs: [{ leg: 'request', params: { hookMode: 'request', hookGate: 'routes' } }], airs: R.answers('allow-prompt') }),
        v3: function (r) { var h = r.runs[0], g = h && h.flow.get('hookGate'); return S.check(h && !h.fault && (g === '' || g === null || g === undefined), 'hookGate left as ' + JSON.stringify(g)); }
    },
    {
        finding: 'V32-P3g', title: 'Guard: an ungated hook run (v3.1\'s hook SharedFlows) with an unreadable config map still passes, logged, as documented',
        setup: Object.assign(S.chat([{ role: 'user', content: 'Hello' }]), { kvmFails: true,
            runs: [{ leg: 'request', params: { hookMode: 'request' } }], airs: R.answers('allow-prompt') }),
        v3: function (r) { var h = r.runs[0]; return S.check(h && !h.fault && /no readable airs_hook/.test(v(h, 'logNote')), h ? 'fault ' + !!h.fault + ', note ' + v(h, 'logNote') : 'no run'); }
    },
    {
        finding: 'V32-X5', title: 'A misspelt name in airs_hook\'s settings is logged (settings_unknown), and takes no part',
        setup: Object.assign(S.chat([{ role: 'user', content: 'Hello' }]), { kvm: { airs_hook: JSON.stringify({ routes: ['/lab'], settings: { failOpn: true } }) },
            runs: [{ leg: 'request', params: { hookMode: 'request', hookGate: 'routes' } }], airs: R.answers('allow-prompt') }),
        v3: function (r) { var h = r.runs[0], l = h && h.lines.filter(Boolean)[0]; return S.check(l && l.settings_unknown === 'failOpn', 'log line ' + JSON.stringify(l)); }
    },

    /* ---- the refusal message for an LLM-mode proxy's <LLMResponse> (P2) ---- */
    {
        finding: 'V32-P2', title: 'A block sets airs3.blockMessage to the message the client reads, with the scan id',
        setup: oneLeg(S.chat([{ role: 'user', content: 'My card is ' + S.CARD }]), 'block-dlp-prompt-masked'),
        v3: function (r) { var m = v(r.request, 'blockMessage'); return S.check(r.request.fault && /^Request blocked by Prisma AIRS security policy\..*Scan ID: /.test(m), 'blockMessage ' + JSON.stringify(m)); }
    }
];
