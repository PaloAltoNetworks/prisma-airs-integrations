'use strict';
/*
 * Settings: the domain settings file with the action's parameters on top, every value read strictly. A value that can't
 * be read refuses every request ('config'), naming the setting and never its value. The settings come from a JSON object
 * (numbers, booleans and an object as written) and from parameters; type defaults to the leg the script runs on.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, MARK: M } = L;
const core = L.core;

function s(vars, leg, domain) { return core.settings(Object.assign({ currentProfile: 'PROFILE_NAME' }, domain || {}), vars || {}, leg || 'request'); }
function problem(vars, leg, domain) { return s(vars, leg, domain).problem; }
function refusesNaming(vars, name, leg) { eq(problem(vars, leg), name, JSON.stringify(vars)); }

/* ---- defaults, and blank means unset ------------------------------------------------------------------------------------------- */
test('null, empty and blank settings mean unset: every default applies, and the scan carries the defaults', function () {
    const cfg = s({ failOpen: '', failClosedOnUnknown: '   ', onScanError: null, scanMessageRoles: ' ', maxScanChars: '', truncationFailClosed: '\t', applyDlpMasking: null,
                    blockStatus: '', appName: ' ', agentId: '', agentVersion: ' ', airsDescriptions: '  ', prismaAirsEndpoint: ' ', toolProfile: '', apiFormat: '   ', type: ' ', enforcementMode: '', mcpBatchLimit: '' });
    eq(cfg.problem, null);
    eq([cfg.mode, cfg.phase, cfg.failOpen, cfg.onScanError, cfg.scanRoles, cfg.maxScanChars, cfg.truncFailClosed, cfg.applyMask, cfg.mcpBatchLimit, cfg.blockMode, cfg.appName, cfg.endpoint, cfg.profile, cfg.toolProfile, cfg.apiFormat],
       ['enforce', 'prompt', false, 'block', ['user'], 100000, true, false, 8, 'native', 'Gateway', 'service.api.aisecurity.paloaltonetworks.com', 'PROFILE_NAME', 'PROFILE_NAME', '']);
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'When does the bakery open?' }]), vars: { appName: ' ', currentProfile: '' }, airs: ['allow-prompt'] }).request;
    L.passed(x);
    eq([x.calls[0].url, x.scans[0].ai_profile.profile_name, x.scans[0].metadata.app_name], ['https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request', 'PROFILE_NAME', 'DataPower-Gateway']);
    ok(x.scans[0].metadata.agent_meta === undefined);
});
test('A blank apiFormat parameter means unset: the path decides and the prompt is scanned', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: M }]), vars: { apiFormat: '   ' }, airs: ['allow-prompt'] }).request;
    L.passed(x); has(x.scanned, M);
});
test('The action\'s parameters win over the settings file; a blank parameter leaves the file\'s value', function () {
    eq(s({ maxScanChars: '500' }, 'request', { maxScanChars: 300 }).maxScanChars, 500);
    eq(s({ maxScanChars: '  ' }, 'request', { maxScanChars: 300 }).maxScanChars, 300);
    eq(s({}, 'request', { currentProfile: 'from-file' }).profile, 'from-file');
    eq(s({ currentProfile: 'from-params' }, 'request', { currentProfile: 'from-file' }).profile, 'from-params');
});
test('Values in the settings file are JSON: booleans, numbers and an object as written', function () {
    const cfg = core.settings({ currentProfile: 'p', failOpen: true, truncationFailClosed: false, maxScanChars: 3000, mcpBatchLimit: 4, blockStatus: 403, airsDescriptions: { dlp: 'Card data' } }, {}, 'request');
    eq([cfg.problem, cfg.failOpen, cfg.truncFailClosed, cfg.maxScanChars, cfg.mcpBatchLimit, cfg.blockMode, cfg.descriptions], [null, true, false, 3000, 4, '403', { dlp: 'Card data' }]);
});
test('A JSON array is not a comma-separated list: scanMessageRoles as an array refuses', function () { eq(core.settings({ currentProfile: 'p', scanMessageRoles: ['user', 'system'] }, {}, 'request').problem, 'scanMessageRoles'); });
test('A name that is no setting refuses every request, naming it: a typo would leave the default in force unnoticed; a name that starts with _ is a comment', function () {
    function problem(file, params) { return core.settings(Object.assign({ currentProfile: 'p' }, file), params || {}, 'request').problem; }
    eq(problem({ scanMessageRole: 'user,system' }), 'scanMessageRole (no setting has this name)');
    eq(problem({ failopen: true }), 'failopen (no setting has this name)');
    eq(problem({}, { scanTools: 'false' }), 'scanTools (no setting has this name)');
    eq(problem({ 'so a sentence': 1 }), 'a name (no setting has this name)');
    eq(problem({ _comment: 'system text is scanned too', scanMessageRoles: 'user,system' }), null);
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'Hi.' }]), domain: { scanMessageRole: 'user,system' }, airs: ['allow-prompt'] }).request;
    L.refused(r, 'config'); eq(r.calls.length, 0); has(JSON.stringify(r.json), 'Check the setting: scanMessageRole (no setting has this name).');
});
test('A settings file that is not a JSON object refuses every request, naming the settings file; none at all is no settings', function () {
    eq(core.settings([1, 2], { currentProfile: 'p' }, 'request').problem, 'the settings file');
    eq(core.settings('text', { currentProfile: 'p' }, 'request').problem, 'the settings file');
    eq(core.settings(null, { currentProfile: 'p' }, 'request').problem, null);
    eq(core.settings(undefined, {}, 'request').problem, 'currentProfile');
});
test('No profile refuses every request, whatever failOpen says, naming currentProfile', function () {
    const cfg = core.settings({ failOpen: true }, {}, 'request');
    eq(cfg.problem, 'currentProfile');
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), domain: { currentProfile: '' }, vars: { failOpen: 'true' } }).request;
    L.refused(x, 'config', true); eq(L.said(x), 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: currentProfile.');
});

/* ---- booleans, integers and choices ----------------------------------------------------------------------------------------------- */
test('Booleans are true or false in any letter case; anything else refuses, naming the setting', function () {
    eq(s({ failOpen: 'TRUE' }).failOpen, true); eq(s({ applyDlpMasking: 'False' }).applyMask, false); eq(s({ truncationFailClosed: ' false ' }).truncFailClosed, false);
    [['failOpen', 'yes'], ['failOpen', '1'], ['truncationFailClosed', 'no'], ['applyDlpMasking', 'on'], ['failClosedOnUnknown', 'maybe']].forEach(function (t) { const v = {}; v[t[0]] = t[1]; refusesNaming(v, t[0]); });
});
test('maxScanChars " 3000 " is read: a 3,001-character prompt is refused as too large, without a scan', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: L.filler(3001) }]), vars: { maxScanChars: ' 3000 ' } }).request;
    L.refused(x, 'refused', true); eq(x.cfg.maxScanChars, 3000);
});
test('integers are decimal, whole and in range: 3000.5, 3000.0, -1, 0, 2097153 and abc refuse; 1 and 2097152 are read', function () {
    ['3000.5', '3000.0', '-1', '0', '2097153', 'abc', '1e5', '0x10'].forEach(function (v) { refusesNaming({ maxScanChars: v }, 'maxScanChars'); });
    eq(s({ maxScanChars: '1' }).maxScanChars, 1); eq(s({ maxScanChars: '2097152' }).maxScanChars, 2097152);
});
test('P2-SET-2 mcpBatchLimit above the 8 scans (9), 0 or not a number refuses; 1 to 8 are read', function () {
    ['9', '0', 'abc'].forEach(function (v) { refusesNaming({ mcpBatchLimit: v }, 'mcpBatchLimit'); });
    eq(s({ mcpBatchLimit: '1' }).mcpBatchLimit, 1); eq(s({ mcpBatchLimit: '8' }).mcpBatchLimit, 8);
    const x = L.exchange({ req: L.mcpReq(L.call(1, 'hello')), vars: { mcpBatchLimit: '9' }, airs: ['allow-tool'] }).request;
    L.rpcRefused(x, -32003, 1); has(x.json.error.message, 'mcpBatchLimit');
});
test('onScanError is block or allow, in any case; failClosedOnUnknown=false lets only unknown endpoints pass; onScanError wins', function () {
    eq(s({ onScanError: 'ALLOW' }).onScanError, 'allow'); eq(s({ onScanError: 'block' }).onScanError, 'block');
    refusesNaming({ onScanError: 'pass' }, 'onScanError');
    eq(s({ failClosedOnUnknown: 'false' }).onScanError, 'allow-unknown'); eq(s({ failClosedOnUnknown: 'true' }).onScanError, 'block');
    eq(s({ failClosedOnUnknown: 'false', onScanError: 'block' }).onScanError, 'block');
});
test('scanMessageRoles: user and tool are always read; system (or developer) and assistant are added; any other word refuses', function () {
    eq(s({ scanMessageRoles: 'tool' }).scanRoles, ['user']);
    eq(s({ scanMessageRoles: ' User , DEVELOPER ,assistant' }).scanRoles, ['user', 'system', 'assistant']);
    eq(s({ scanMessageRoles: 'system,system' }).scanRoles, ['user', 'system']);
    refusesNaming({ scanMessageRoles: 'user,moderator' }, 'scanMessageRoles');
    refusesNaming({ scanMessageRoles: 'user,,system' }, 'scanMessageRoles');
});
test('scanMessageRoles=tool still scans every user turn and the tool result, in order, joined with one newline', function () {
    const x = L.exchange({ req: L.chat([{ role: 'system', content: 'You answer questions about the bakery.' }, { role: 'user', content: M + ': when does the bakery open?' },
        { role: 'assistant', content: null, tool_calls: [{ id: 'c1', type: 'function', 'function': { name: 'opening_hours', arguments: '{"shop":"bakery"}' } }] },
        { role: 'tool', tool_call_id: 'c1', content: 'Opens at seven, closes at noon.' }, { role: 'assistant', content: 'It opens at seven.' }, { role: 'user', content: 'And when does it close?' }]),
        vars: { scanMessageRoles: 'tool' }, airs: ['allow-prompt'] }).request;
    eq(x.scans[0].contents, [{ prompt: [M + ': when does the bakery open?', 'Opens at seven, closes at noon.', 'And when does it close?'].join('\n') }]);
});
test('blockStatus is native (any case) or a status from 100 to 599; anything else refuses', function () {
    eq(s({ blockStatus: 'NATIVE' }).blockMode, 'native'); eq(s({ blockStatus: '403' }).blockMode, '403'); eq(s({ blockStatus: '100' }).blockMode, '100'); eq(s({ blockStatus: '599' }).blockMode, '599');
    ['600', '99', 'abc', '4O3', '403.0'].forEach(function (v) { refusesNaming({ blockStatus: v }, 'blockStatus'); });
});
test('appName is 1 to 64 letters, digits, spaces, dots, underscores or hyphens; app_name is DataPower-<appName>', function () {
    eq(s({ appName: 'hr portal_2.0-x' }).appName, 'hr portal_2.0-x'); eq(s({ appName: 'a'.repeat(64) }).appName.length, 64);
    refusesNaming({ appName: 'a'.repeat(65) }, 'appName'); refusesNaming({ appName: 'hr/portal' }, 'appName'); refusesNaming({ appName: 'hr<portal>' }, 'appName');
});
test('airsDescriptions must be a JSON object', function () {
    eq(s({ airsDescriptions: '{"dlp":"x"}' }).descriptions, { dlp: 'x' });
    ['not json', '[1,2]', '"text"', '5'].forEach(function (v) { refusesNaming({ airsDescriptions: v }, 'airsDescriptions'); });
});
test('prismaAirsEndpoint: a regional host (any case, padded) is read and the call goes to it over https', function () {
    const cfg = s({ prismaAirsEndpoint: ' SERVICE-DE.api.aisecurity.paloaltonetworks.com ' });
    eq([cfg.problem, cfg.endpoint, cfg.scanUrl], [null, 'service-de.api.aisecurity.paloaltonetworks.com', 'https://service-de.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request']);
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), vars: { prismaAirsEndpoint: 'service-de.api.aisecurity.paloaltonetworks.com' }, airs: ['allow-prompt'] }).request;
    eq(x.calls[0].url, 'https://service-de.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request');
});
test('Any other endpoint refuses, so the key can\'t be sent anywhere else', function () {
    ['service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request', 'https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request', 'http://service.api.aisecurity.paloaltonetworks.com',
     'service.api.aisecurity.paloaltonetworks.com.example.com', 'service-abc.api.aisecurity.paloaltonetworks.com', 'evil.example.com', 'service.api.aisecurity.paloaltonetworks.com:8443'].forEach(function (v) {
        refusesNaming({ prismaAirsEndpoint: v }, 'prismaAirsEndpoint');
    });
});
test('apiFormat: the formats the readers know, in any case; another value refuses, named after every other setting', function () {
    ['openai-chat', 'OpenAI-Responses', 'anthropic', 'gemini', 'mcp', 'bedrock-converse', 'bedrock-invoke'].forEach(function (v) { eq(s({ apiFormat: v }).apiFormat, v.toLowerCase()); });
    refusesNaming({ apiFormat: 'bedrock' }, 'apiFormat');
    refusesNaming({ apiFormat: 'gpt', failOpen: 'yes' }, 'failOpen');
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), vars: { apiFormat: 'gpt' } }).request;
    L.refused(x, 'config', true); eq(x.json.object, 'chat.completion'); has(L.said(x), 'apiFormat');
});
test('enforcementMode: enforce or monitor, any case (MONITOR is monitor); monitr refuses every request, naming it', function () {
    eq(s({ enforcementMode: 'MONITOR' }).mode, 'monitor'); eq(s({}).mode, 'enforce');
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'hello' }]), vars: { enforcementMode: 'monitr' }, airs: ['allow-prompt'] }).request;
    L.refused(x, 'config', true); has(L.said(x), 'enforcementMode'); eq(x.log.mode, 'enforce');
});
test('toolProfile defaults to currentProfile; agentVersion is cut to 100 characters; agentId comes from the setting', function () {
    const cfg = s({ currentProfile: 'main', agentId: 'bot-1', agentVersion: 'v'.repeat(150) });
    eq([cfg.toolProfile, cfg.agentId, cfg.agentVersion.length], ['main', 'bot-1', 100]);
    eq(s({ currentProfile: 'main', toolProfile: 'tools' }).toolProfile, 'tools');
});

/* ---- the leg ---------------------------------------------------------------------------------------------------------------------- */
test('type unset is the leg the script runs on: the request leg scans the prompt, the reply leg the reply', function () {
    eq([s({}, 'request').phase, s({}, 'response').phase], ['prompt', 'response']);
    eq([s({ type: 'user-prompt' }, 'request').phase, s({ type: 'response-prompt' }, 'response').phase, s({ type: 'both' }, 'response').phase], ['prompt', 'response', 'both']);
});
test('type=user-prompt on the reply leg refuses there as a setting problem: the reply is withheld, never passed unscanned', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'When does the bakery open?' }]), replyVars: { type: 'user-prompt' }, airs: ['allow-prompt'], reply: L.chatReply('MODEL-REPLY-TEXT') });
    L.passed(r.request); eq(r.request.calls.length, 1);
    L.refused(r.response, 'config', true); has(L.said(r.response), 'Check the setting: type (this step runs on the reply leg).'); hasNot(r.response.body, 'MODEL-REPLY-TEXT');
});
test('type=both, or response-prompt, on the request leg refuses there: the request is never forwarded unscanned', function () {
    ['both', 'response-prompt'].forEach(function (t) {
        const x = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), vars: { type: t }, airs: ['allow-prompt'] }).request;
        L.refused(x, 'config', true); has(L.said(x), 'Check the setting: type (this step runs on the request leg).');
    });
});
test('type is exact: User-Prompt or prompt refuse, naming type', function () {
    refusesNaming({ type: 'User-Prompt' }, 'type'); refusesNaming({ type: 'prompt' }, 'type'); refusesNaming({ type: 'response' }, 'type', 'response');
});
test('type=both on the reply leg scans the prompt and the reply together, and the reply passes', function () {
    const r = L.exchange({ req: L.chat([{ role: 'user', content: 'When does the bakery open?' }]), replyVars: { type: 'both' }, airs: ['allow-prompt', 'allow-prompt-response'], reply: L.chatReply('At seven.') });
    L.passed(r.response); eq(r.response.calls.length, 1);
    eq(r.response.scans[0].contents, [{ prompt: 'When does the bakery open?', response: 'At seven.' }]);
});

/* ---- how a problem is told ---------------------------------------------------------------------------------------------------------- */
test('two broken settings: the refusal and the log line name one setting, never a value', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), vars: { failOpen: M, maxScanChars: M + ' 12' }, airs: ['allow-prompt'] }).request;
    L.refused(x, 'config', true);
    const seen = [x.body, JSON.stringify(x.headers), JSON.stringify(x.log), x.decision.message].join('\n');
    hasNot(seen, M);
    eq(['failOpen', 'maxScanChars'].filter(function (n) { return x.body.indexOf(n) !== -1; }), ['failOpen']);
});
test('MCP: a rejected setting (an http:// endpoint) is a JSON-RPC error -32003 with the request id as sent, in HTTP 200', function () {
    const x = L.exchange({ req: L.mcp('tools/call', { name: 'opening_hours', arguments: { shop: 'bakery' } }, 'call-7'), vars: { prismaAirsEndpoint: 'http://service.api.aisecurity.paloaltonetworks.com' }, airs: ['allow-tool'] }).request;
    L.rpcRefused(x, -32003, 'call-7'); eq(x.headers['x-airs-kind'], 'config'); eq(x.calls.length, 0);
});
test('Chat: a rejected setting is answered in the client\'s own format (HTTP 200, x-airs-kind: config)', function () {
    const x = L.exchange({ req: L.chat([{ role: 'user', content: 'hi' }]), vars: { prismaAirsEndpoint: 'service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request' } }).request;
    L.refused(x, 'config', true); eq(x.status, 200); eq(x.json.object, 'chat.completion'); has(L.said(x), 'prismaAirsEndpoint');
});
test('A setting problem refuses the reply leg too, in the client\'s format, naming the setting', function () {
    const r = L.exchange({ req: L.gemini([L.user('hi')]), replyVars: { maxScanChars: 'lots' }, airs: ['allow-prompt'], reply: L.reply({ candidates: [{ content: { parts: [{ text: 'x' }] } }] }) });
    L.refused(r.response, 'config', true); ok(r.response.json.candidates); has(L.said(r.response), 'maxScanChars');
});
