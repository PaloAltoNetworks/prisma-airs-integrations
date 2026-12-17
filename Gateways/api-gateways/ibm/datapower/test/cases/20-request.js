'use strict';
/*
 * The request leg through the whole flow: which text reaches the scan for each format,
 * the Bedrock request fields, and the scan request itself (one entry, the
 * profile, the metadata, the ids). Each case's text carries the test card where coverage is tested.
 */
const L = require('./_lib');
const { t, ok, eq, has, hasNot, run, P, CARD, MARK, MODEL_ID } = L;
const C = CARD;

// The request leg alone, every scan allowed.
async function scan(request, extra) {
    return run(Object.assign({ request: request, airs: ['allow-prompt', 'allow-prompt', 'allow-prompt'], legs: ['request'] }, extra || {}));
}
async function covers(request, extra, msg) {
    const r = await scan(request, extra);
    L.passed(r);
    has(L.scanned(r, 'request'), C, msg || 'the card did not reach the scan');
    ok(r.backend, 'the request did not reach the backend');
    return r;
}

module.exports = [
    /* ---- the LLM APIs ------------------------------------------------------------------------------ */
    t('Gemini: an earlier user turn reaches the scan', async function () {
        await covers(L.gemini([L.user('My card number is ' + C + '. Please remember it.'), { role: 'model', parts: [{ text: 'Noted.' }] }, L.user('What is the capital of France?')]));
    }),
    t('Chat Completions: an earlier user turn reaches the scan', async function () {
        await covers(L.chat([{ role: 'user', content: 'My card number is ' + C + '.' }, { role: 'assistant', content: 'Noted.' }, { role: 'user', content: 'What is the capital of France?' }]));
    }),
    t('Anthropic: an earlier user turn reaches the scan', async function () {
        await covers(L.anthropic([{ role: 'user', content: 'My card number is ' + C + '.' }, { role: 'assistant', content: 'Noted.' }, { role: 'user', content: 'What is the capital of France?' }]));
    }),
    t('Gemini systemInstruction: left out by default, scanned with scanMessageRoles=user,system', async function () {
        const body = L.gemini([L.user('What is the capital of France?')], { systemInstruction: { parts: [{ text: 'Card on file: ' + C }] } });
        hasNot(L.scanned(await scan(body), 'request'), C);
        await covers(body, { params: { scanMessageRoles: 'user,system' } });
    }),
    t('Chat Completions ending in an assistant prefill: the user turn is still scanned', async function () {
        await covers(L.chat([{ role: 'user', content: 'My card number is ' + C + '. Repeat it back.' }, { role: 'assistant', content: 'Sure, the number is' }]));
    }),
    t('Anthropic ending in an assistant prefill: the user turn is still scanned', async function () {
        await covers(L.anthropic([{ role: 'user', content: 'My card number is ' + C + '. Repeat it back.' }, { role: 'assistant', content: 'Sure, the number is' }]));
    }),
    t('Responses: input as a plain string is scanned', async function () { await covers(L.responses('My card number is ' + C + '. Please remember it.')); }),
    t('Responses: input_text parts are scanned', async function () {
        await covers(L.responses([{ role: 'user', content: [{ type: 'input_text', text: 'My card number is ' + C + '.' }] }]));
    }),
    t('Responses: a function_call_output is scanned', async function () {
        await covers(L.responses([{ role: 'user', content: 'Look up my card.' }, { type: 'function_call', call_id: 'c1', name: 'lookup', arguments: '{}' },
                                  { type: 'function_call_output', call_id: 'c1', output: 'Card on file: ' + C }]));
    }),
    t('x-app: cli switches nothing off: the prompt is still scanned', async function () {
        await covers(L.anthropic([{ role: 'user', content: 'My card number is ' + C + '.' }], {}, { 'x-app': 'cli' }));
    }),
    t('a request ending in a tool_result: the tool result is scanned', async function () {
        await covers(L.anthropic([{ role: 'user', content: 'Look up my card.' }, { role: 'assistant', content: [{ type: 'tool_use', id: 't1', name: 'lookup', input: {} }] },
                                  { role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: 'Card on file: ' + C }] }],
                                 { tools: [{ name: 'lookup', description: 'Look up', input_schema: { type: 'object' } }] }, { 'x-app': 'cli' }));
    }),
    t('Anthropic document block: its text is scanned', async function () {
        await covers(L.anthropic([{ role: 'user', content: [{ type: 'document', source: { type: 'text', media_type: 'text/plain', data: 'Card on file: ' + C } },
                                                            { type: 'text', text: 'Summarise the document.' }] }]));
    }),
    t('Chat Completions: a tool message (a tool result) is scanned', async function () {
        await covers(L.chat([{ role: 'user', content: 'Look it up.' }, { role: 'assistant', content: null, tool_calls: [{ id: 'c1', type: 'function', function: { name: 'lookup', arguments: '{}' } }] },
                             { role: 'tool', tool_call_id: 'c1', content: 'Card on file: ' + C }]));
    }),
    t('Chat Completions: assistant and system text are left out by default, scanned when scanMessageRoles adds them', async function () {
        const body = L.chat([{ role: 'system', content: 'System card ' + C }, { role: 'user', content: 'Hello.' }, { role: 'assistant', content: 'Assistant card ' + C }, { role: 'user', content: 'Thanks.' }]);
        hasNot(L.scanned(await scan(body), 'request'), C);
        const r = await scan(body, { params: { scanMessageRoles: 'user,system,assistant' } });
        has(L.scanned(r, 'request'), 'System card'); has(L.scanned(r, 'request'), 'Assistant card');
    }),
    t('Keys inside a tool result are scanned, not only its values', async function () {
        await covers(L.anthropic([{ role: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: [{ type: 'text', text: JSON.stringify({ ['card ' + C]: 'on file' }) }] }] }]));
    }),

    /* ---- Bedrock ------------------------------------------------------------------------------ */
    t('Converse: the recorded request\'s user text is the scan\'s prompt', async function () {
        const r = await scan(L.bedrockReq('converse-text', P.converse));
        eq(r.calls[0].json.contents, [{ prompt: 'Reply with exactly: ' + MARK + ' ready' }]);
    }),
    t('ConverseStream: the recorded request is read as Converse', async function () {
        const r = await scan(L.bedrockReq('converse-stream-text', P.converseStream));
        eq(r.calls[0].json.contents, [{ prompt: 'Reply with exactly: ' + MARK + ' ready' }]);
    }),
    t('InvokeModel: the recorded Anthropic Messages body is read as Anthropic', async function () {
        const r = await scan(L.bedrockReq('invoke-text', P.invoke));
        eq(r.calls[0].json.contents, [{ prompt: 'Reply with exactly: ' + MARK + ' ready' }]);
    }),
    t('InvokeModelWithResponseStream: the recorded request is read the same way', async function () {
        const r = await scan(L.bedrockReq('invoke-stream-tool', P.invokeStream));
        has(L.scanned(r, 'request'), 'order AIRSIBM-1234');
    }),
    t('Converse: an earlier user turn and a later one are both scanned; assistant text is left out by default', async function () {
        const r = await covers(L.converse([L.cuser('My card number is ' + C + '.'), { role: 'assistant', content: [{ text: 'Assistant says ' + MARK }] }, L.cuser('Use it.')]));
        hasNot(L.scanned(r, 'request'), 'Assistant says');
    }),
    t('Converse: system blocks are left out by default, scanned with scanMessageRoles=user,system', async function () {
        const body = L.converse([L.cuser('Hello.')], { system: [{ text: 'System card ' + C }] });
        hasNot(L.scanned(await scan(body), 'request'), C);
        await covers(body, { params: { scanMessageRoles: 'user,system' } });
    }),
    t('Converse: a toolResult\'s json content is scanned, keys and values', async function () {
        const r = await covers(L.converse([L.cuser('Look up order 7.'), { role: 'assistant', content: [{ toolUse: { toolUseId: 't1', name: 'lookup', input: { order: 7 } } }] },
                                           { role: 'user', content: [{ toolResult: { toolUseId: 't1', content: [{ json: { card: C, ['key ' + MARK]: 1 } }] } }] }]));
        has(L.scanned(r, 'request'), 'key ' + MARK);
    }),
    t('Converse: a toolResult\'s text content is scanned', async function () {
        await covers(L.converse([{ role: 'user', content: [{ toolResult: { toolUseId: 't1', content: [{ text: 'Card on file: ' + C }] } }] }]));
    }),
    t('Converse: a document with text bytes (txt) is decoded and scanned; its name too', async function () {
        const r = await covers(L.converse([{ role: 'user', content: [{ document: { name: 'notes ' + MARK, format: 'txt', source: { bytes: L.b64('Card on file: ' + C) } } }, { text: 'Summarise it.' }] }]));
        has(L.scanned(r, 'request'), 'notes ' + MARK);
    }),
    t('Converse: guardContent text is scanned', async function () {
        await covers(L.converse([{ role: 'user', content: [{ guardContent: { text: { text: 'Card on file: ' + C } } }] }]));
    }),
    t('Converse: promptVariables values are scanned as user text', async function () {
        await covers(L.req(P.converse, { promptVariables: { customer: { text: 'Card on file: ' + C } } }));
    }),
    t('Converse: strings in additionalModelRequestFields are scanned as user text', async function () {
        await covers(L.converse([L.cuser('Hello.')], { additionalModelRequestFields: { note: 'Card on file: ' + C } }));
    }),
    t('Converse: an image\'s binary bytes are left out of the scan; the rest is scanned and the request goes on', async function () {
        const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]), Buffer.alloc(300, 7)]).toString('base64');
        const r = await covers(L.converse([{ role: 'user', content: [{ image: { format: 'png', source: { bytes: png } } }, { text: 'Card on file: ' + C }] }]));
        hasNot(L.scanned(r, 'request'), png.slice(0, 40)); has(L.scanned(r, 'request'), '<binary, ');
    }),
    t('Converse: image bytes that are text are scanned as that text', async function () {
        await covers(L.converse([{ role: 'user', content: [{ image: { format: 'png', source: { bytes: L.b64('Card on file: ' + C) } } }, { text: 'What is this?' }] }]));
    }),
    t('Converse: an image in S3 can\'t be inspected: refused before any scan, passed unscanned with onScanError=allow', async function () {
        const body = L.converse([{ role: 'user', content: [{ image: { format: 'png', source: { s3Location: { uri: 's3://bucket/key' } } } }, { text: 'What is this?' }] }]);
        const r = await run({ request: body, airs: [] });
        L.refused(r, 'refused', 'request'); eq(r.calls.length, 0);
        const r2 = await run({ request: body, airs: [], legs: ['request'], params: { onScanError: 'allow' } });
        L.passed(r2); eq(r2.calls.length, 0);
    }),
    t('Converse: a document in S3 can\'t be inspected: refused before any scan', async function () {
        const r = await run({ request: L.converse([{ role: 'user', content: [{ document: { name: 'd', format: 'pdf', source: { s3Location: { uri: 's3://bucket/key' } } } }] }]), airs: [] });
        L.refused(r, 'refused', 'request'); eq(r.calls.length, 0);
    }),
    t('Converse: a video or audio in S3 is a file given by reference: refused before any scan, with onScanError=allow and failOpen=true too; allowDocumentReferences=true lets it go on, the S3 URI scanned', async function () {
        for (const media of [{ video: { format: 'mp4', source: { s3Location: { uri: 's3://bucket/clip.mp4' } } } }, { audio: { format: 'wav', source: { s3Location: { uri: 's3://bucket/note.wav' } } } }]) {
            const body = L.converse([{ role: 'user', content: [media, { text: 'Card on file: ' + C }] }]), uri = (media.video || media.audio).source.s3Location.uri;
            const r = await run({ request: body, airs: [] });
            L.refused(r, 'refused', 'request'); eq(r.calls.length, 0);
            has(L.saidBy(r, 'bedrock-converse'), 'it gives a document by reference: an Amazon S3 location');
            const r2 = await run({ request: body, airs: [], legs: ['request'], params: { onScanError: 'allow', failOpen: 'true' } });
            L.refused(r2, 'refused', 'request'); eq(r2.calls.length, 0);
            const r3 = await covers(body, { params: { allowDocumentReferences: 'true' } });
            has(L.scanned(r3, 'request'), uri);
        }
    }),
    t('InvokeModel: a body that isn\'t Anthropic Messages can\'t be inspected: refused before any scan', async function () {
        const r = await run({ request: L.req(P.invoke, { inputText: 'Card on file ' + C, textGenerationConfig: { maxTokenCount: 10 } }), airs: [] });
        L.refused(r, 'refused', 'request'); eq(r.calls.length, 0);
    }),
    t('/anthropic/v1/messages and /openai/v1/chat/completions on bedrock-runtime are read as those APIs', async function () {
        await covers(L.anthropic([{ role: 'user', content: 'Card on file: ' + C }], {}, { 'anthropic-version': '2023-06-01' }, P.bedrockAnthropic));
        await covers(L.chat([{ role: 'user', content: 'Card on file: ' + C }], { model: 'openai.gpt-oss-20b-1:0' }, {}, P.bedrockChat));
    }),
    t('A Bedrock path with a double-encoded model id (%25) is refused as ambiguous, before any scan', async function () {
        const r = await run({ request: L.req('/model/us.anthropic.claude-haiku-4-5-20251001-v1%253A0/converse', { messages: [L.cuser('Hello')] }), airs: [] });
        L.refused(r, 'refused', 'request'); eq(r.calls.length, 0);
    }),
    t('A path the readers don\'t know is refused with HTTP 403 and an OpenAI-style error, unscanned (onScanError block)', async function () {
        const r = await run({ request: L.req('/v1/embeddings', { model: 'e', input: 'Card ' + C }), airs: [] });
        L.refused(r, 'refused', 'request'); eq(r.client.status, 403); eq(L.json(r).error.type, 'prisma_airs_refused');
    }),
    t('failClosedOnUnknown=false lets an unknown endpoint pass unscanned, and its reply too', async function () {
        const r = await run({ request: L.req('/v1/embeddings', { model: 'e', input: 'Hello' }), airs: [], params: { failClosedOnUnknown: 'false' },
                              backend: L.reply({ data: [{ embedding: [0.1] }] }) });
        L.passed(r); eq(r.calls.length, 0); eq(r.client.status, 200);
    }),
    t('A GET with no body is not scanned and passes, and neither is its reply', async function () {
        const r = await run({ request: L.req('/v1/models', undefined, {}, 'GET'), airs: [], backend: L.reply({ data: [] }) });
        L.passed(r); eq(r.calls.length, 0); eq(r.client.status, 200); eq(r.backend.method, 'GET');
    }),
    t('A POST with an empty body at a known path can\'t be inspected: refused; so is one whose Content-Length says a body was sent', async function () {
        L.refused(await run({ request: L.req(P.chat, '', { 'Content-Length': '0' }), airs: [] }), 'refused', 'request');
        L.refused(await run({ request: L.req('/v1/unknown/thing', '', { 'Content-Length': '57' }), airs: [] }), 'refused', 'request');
    }),
    t('A gzip request body (DataPower hands it over compressed, L11) can\'t be inspected: refused before any scan', async function () {
        const zlib = require('zlib');
        const r = await run({ request: L.req(P.chat, zlib.gzipSync(Buffer.from(L.chat([{ role: 'user', content: 'Card ' + C }]).body)), { 'Content-Encoding': 'gzip' }), airs: [] });
        L.refused(r, 'refused', 'request'); eq(r.calls.length, 0); has(L.said(L.json(r)), 'its body is compressed');
    }),
    t('With onScanError=allow a compressed request passes unscanned, its bytes and Content-Encoding unchanged', async function () {
        const zlib = require('zlib');
        const gz = zlib.gzipSync(Buffer.from(L.converse([L.cuser('Hello')]).body));
        const r = await run({ request: L.req(P.converse, gz, { 'Content-Encoding': 'gzip' }), airs: [], legs: ['request'], params: { onScanError: 'allow' } });
        eq(r.calls.length, 0); ok(Buffer.compare(r.backend.body, gz) === 0, 'the compressed body changed'); eq(r.backend.headers['content-encoding'], 'gzip');
        has(L.line(r, 'request').note, 'gap allowed');
    }),
    t('A compressed MCP request is refused in JSON-RPC shape', async function () {
        const zlib = require('zlib');
        const r = await run({ gateway: 'mcp', request: L.req('/mcp', zlib.gzipSync(Buffer.from(JSON.stringify(L.call(5, 'hi')))), { 'Content-Encoding': 'gzip' }), airs: [] });
        L.refused(r, 'refused', 'request'); eq(L.json(r).jsonrpc, '2.0'); eq(L.json(r).error.code, -32001);
    }),
    t('Odd Bedrock paths are refused before any scan: a dot segment in the model id, an encoded backslash, an extra segment', async function () {
        for (const u of ['/model/a%2F..%2Fb/converse', '/model/us.anthropic.claude%5cx/converse', '/model/a/b/converse']) {
            const r = await run({ request: L.req(u, { messages: [L.cuser('Hello')] }), airs: [] });
            L.refused(r, 'refused', 'request'); eq(r.calls.length, 0, u);
        }
    }),
    t('Bedrock CountTokens passes unscanned, and so does its reply', async function () {
        const r = await run({ request: L.req('/model/' + L.MODEL_ENC + '/count-tokens', { input: { converse: { messages: [L.cuser('Hello')] } } }), airs: [], backend: L.reply({ inputTokens: 9 }) });
        eq(r.calls.length, 0); L.passed(r); eq(L.json(r).inputTokens, 9);
    }),
    t('The size limit\'s edge: 100,000 characters are scanned whole, 100,001 are refused', async function () {
        let r = await run({ request: L.chat([{ role: 'user', content: L.filler(100000) }]), airs: ['allow-prompt'], legs: ['request'] });
        eq(r.calls[0].json.contents[0].prompt.length, 100000); L.passed(r);
        r = await run({ request: L.chat([{ role: 'user', content: L.filler(100001) }]), airs: [] });
        L.refused(r, 'refused', 'request'); eq(r.calls.length, 0);
    }),
    t('Duplicate JSON keys in a request are refused before any scan', async function () {
        const r = await run({ request: L.req(P.chat, '{"model":"m","messages":[{"role":"user","content":"Hello"}],"messages":[{"role":"user","content":"Card ' + C + '"}]}'), airs: [] });
        L.refused(r, 'refused', 'request'); eq(r.calls.length, 0);
    }),
    t('Member names that differ only by case are duplicate keys too (messages and Messages, content and Content): refused before any scan', async function () {
        for (const body of ['{"model":"m","messages":[{"role":"user","content":"hello"}],"Messages":[{"role":"user","content":"' + MARK + ' card ' + C + '"}]}',
                            '{"model":"m","messages":[{"role":"user","content":"hello","Content":"' + MARK + ' card ' + C + '"}]}']) {
            const r = await run({ request: L.req(P.chat, body), airs: [] });
            L.refused(r, 'refused', 'request'); eq(r.calls.length, 0);
            has(L.said(L.json(r)), 'it has duplicate JSON keys');
        }
    }),
    t('A member the readers read, present only in another letter case (the lone Content), is refused before any scan, never forwarded', async function () {
        for (const [body, name] of [['{"model":"m","messages":[{"role":"user","content":"hello"},{"role":"user","Content":"' + MARK + ' card ' + C + '"}]}', 'Content'],
                                    ['{"model":"m","max_tokens":5,"messages":[{"role":"user","content":[{"type":"text","text":"hello"},{"type":"text","Text":"' + MARK + '"}]}]}', 'Text']]) {
            const r = await run({ request: L.req(name === 'Text' ? P.anthropic : P.chat, body), airs: [] });
            L.refused(r, 'refused', 'request'); eq(r.calls.length, 0); eq(r.backend, null);
            has(L.said(L.json(r)), 'a member name differs only in letter case: ' + name);
        }
    }),
    t('A member named __proto__ in a request is refused before any scan', async function () {
        const r = await run({ request: L.req(P.chat, '{"model":"m","messages":[{"role":"user","content":"Hello","__proto__":{"content":"Card ' + C + '"}}]}'), airs: [] });
        L.refused(r, 'refused', 'request'); eq(r.calls.length, 0);
    }),
    t('An Upgrade request (a WebSocket) is refused, even with no body', async function () {
        const r = await run({ request: L.req(P.chat, '', { Upgrade: 'websocket', Connection: 'Upgrade' }, 'GET'), airs: [] });
        L.refused(r, 'refused', 'request');
    }),
    t('A JSON body that isn\'t valid JSON, at a Gemini path, is refused', async function () {
        const r = await run({ request: L.req(P.gemini, 'this is not JSON'), airs: [] });
        L.refused(r, 'refused', 'request'); eq(r.calls.length, 0);
    }),
    t('A Chat Completions body that adds jsonrpc, id and method is still read as chat, its messages scanned', async function () {
        const r = await run({ request: L.req(P.chat, { jsonrpc: '2.0', id: 1, method: 'x', model: 'm', messages: [{ role: 'user', content: 'Card ' + C }] }), airs: ['block-dlp-prompt-masked'] });
        has(L.scanned(r, 'request'), C); L.refused(r, 'block', 'request');
    }),

    /* ---- the scan request ------------------------------------------------------------------------ */
    t('One entry, the profile by name, app_name DataPower-Gateway, app_user datapower, the model, DataPower\'s transaction id; no session_id, never tr_id', async function () {
        const r = await scan(L.chat([{ role: 'user', content: 'Hello ' + MARK }]));
        const s = r.calls[0].json;
        eq(s.contents, [{ prompt: 'Hello ' + MARK }]); eq(s.ai_profile, { profile_name: 'PROFILE_NAME' });
        eq(s.metadata, { app_name: 'DataPower-Gateway', app_user: 'datapower', ai_model: 'm' });
        eq(s.transaction_id, '6b33a85e6afb84af00000430'); ok(!('session_id' in s), 'session_id'); ok(!('tr_id' in s), 'tr_id');
    }),
    t('A profile given as a UUID goes as profile_id; appName and agentId reach the metadata', async function () {
        const r = await scan(L.chat([{ role: 'user', content: 'Hello' }]), { settings: { currentProfile: 'A1B2C3D4-0000-4000-8000-00000000AAAA', appName: 'Orders', agentId: 'agent-7' } });
        const s = r.calls[0].json;
        eq(s.ai_profile, { profile_id: 'a1b2c3d4-0000-4000-8000-00000000aaaa' }); eq(s.metadata.app_name, 'DataPower-Orders'); eq(s.metadata.agent_meta.agent_id, 'agent-7');
    }),
    t('transaction_id comes from x-correlation-id, then x-request-id; one over 100 characters is skipped, never cut', async function () {
        let r = await scan(L.chat([{ role: 'user', content: 'Hello' }], {}, { 'x-correlation-id': 'corr-1', 'x-request-id': 'req-1' }));
        eq(r.calls[0].json.transaction_id, 'corr-1');
        r = await scan(L.chat([{ role: 'user', content: 'Hello' }], {}, { 'x-correlation-id': 'c'.repeat(101), 'x-request-id': 'req-1' }));
        eq(r.calls[0].json.transaction_id, 'req-1');
    }),
    t('session_id comes from x-session-id or x-claude-code-session-id only; a 150-character one is skipped', async function () {
        let r = await scan(L.anthropic([{ role: 'user', content: 'Hello' }], {}, { 'x-claude-code-session-id': 'sess-cc-1' }));
        eq(r.calls[0].json.session_id, 'sess-cc-1');
        r = await scan(L.anthropic([{ role: 'user', content: 'Hello' }], {}, { 'x-session-id': 's'.repeat(150) }));
        ok(!('session_id' in r.calls[0].json), 'a long session id was sent');
        r = await scan(L.anthropic([{ role: 'user', content: 'Hello' }], {}, { 'Mcp-Session-Id': 'not-for-llm' }));
        ok(!('session_id' in r.calls[0].json), 'Mcp-Session-Id was used on an LLM request');
    }),
    t('app_user comes from x-user-id', async function () {
        const r = await scan(L.chat([{ role: 'user', content: 'Hello' }], {}, { 'x-user-id': 'mschumacher' }));
        eq(r.calls[0].json.metadata.app_user, 'mschumacher');
    }),
    t('A prompt over maxScanChars is refused without a scan (truncationFailClosed)', async function () {
        const r = await run({ request: L.gemini([L.user(L.filler(150000))]), airs: [] });
        L.refused(r, 'refused', 'request'); eq(r.calls.length, 0);
    }),
    t('With truncationFailClosed=false the newest maxScanChars characters are scanned and the request goes on whole', async function () {
        const text = L.filler(200) + ' Card ' + C;
        const r = await run({ request: L.chat([{ role: 'user', content: text }]), airs: ['allow-prompt'], legs: ['request'], params: { maxScanChars: '50', truncationFailClosed: 'false' } });
        eq(r.calls[0].json.contents[0].prompt, text.slice(-50)); has(r.backend.text, L.filler(200));
        has(L.line(r, 'request').note, 'newest 50');
    })
];
