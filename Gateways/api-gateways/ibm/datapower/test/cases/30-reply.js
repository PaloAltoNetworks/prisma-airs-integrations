'use strict';
/*
 * The reply leg through the whole flow: which reply text reaches the scan, the
 * prompt sent as context, and streams: a streamed reply is assembled and read as JSON; an
 * allow passes the original bytes; a block comes back in the same stream kind; a mask on a stream becomes a block; an
 * exception frame ends the stream (what came before it is scanned, and on an allow the model's own error goes on); a
 * broken frame (a bad CRC, a cut) is withheld. The recorded streams are real Bedrock and provider captures.
 */
const fs = require('fs');
const path = require('path');
const L = require('./_lib');
const { t, ok, eq, has, hasNot, run, P, CARD, MARK, ES, REPLY_BLOCK_MSG } = L;
const C = CARD;
const both = ['allow-prompt', 'allow-prompt-response'];
const blockReply = ['allow-prompt', 'block-dlp-response-masked'];

function fixtureBytes(kind, name) {
    if (kind === 'bedrock') { return fs.readFileSync(path.join(L.DP.FX, 'bedrock', name + '.bin')); }
    if (kind === 'sse') { return fs.readFileSync(path.join(L.DP.FX, 'streams', 'recorded', name + '.sse')); }
    return fs.readFileSync(path.join(L.DP.FX, 'streams', 'generated', name + '.bin'));
}
function sameBytes(r, bytes, msg) { ok(Buffer.compare(r.client.body, bytes) === 0, (msg || 'the client did not get the original bytes') + ' (' + r.client.body.length + ' vs ' + bytes.length + ')'); }
function streamedRefusal(r, format, kind, contentType) {
    L.refused(r, kind);
    eq(r.client.status, 200, 'status');
    eq(r.client.headers['content-type'], contentType, 'Content-Type');
    has(L.saidBy(r, format), kind === 'block' ? REPLY_BLOCK_MSG : 'Prisma AIRS could not', 'the stream does not read back as the refusal');
}

// The requests that ask for each stream kind, and the recorded reply each gets.
const STREAMS = [
    { name: 'Chat Completions SSE', format: 'openai-chat', request: function () { return L.chat([{ role: 'user', content: 'Say ready.' }], { stream: true }); }, backend: { sse: 'openai/plain' }, file: ['sse', 'openai/plain'], text: 'ready', type: 'text/event-stream' },
    { name: 'Anthropic SSE', format: 'anthropic', request: function () { return L.anthropic([{ role: 'user', content: 'Say ready.' }], { stream: true }); }, backend: { sse: 'anthropic/plain' }, file: ['sse', 'anthropic/plain'], text: 'ready', type: 'text/event-stream' },
    { name: 'Gemini SSE (alt=sse)', format: 'gemini', request: function () { return L.gemini([L.user('Say ready.')], {}, {}, P.geminiStream + '?alt=sse'); }, backend: { sse: 'gemini/plain' }, file: ['sse', 'gemini/plain'], text: 'ready', type: 'text/event-stream' },
    { name: 'Responses SSE', format: 'openai-responses', request: function () { return L.responses('Say ready.', { stream: true }); }, backend: { sse: 'responses/plain' }, file: ['sse', 'responses/plain'], text: 'ready', type: 'text/event-stream' },
    { name: 'ConverseStream event stream', format: 'bedrock-converse', request: function () { return L.bedrockReq('converse-stream-text', P.converseStream); }, backend: { bedrock: 'converse-stream-text' }, file: ['bedrock', 'converse-stream-text'], text: MARK + ' ready', type: ES },
    { name: 'InvokeModelWithResponseStream event stream', format: 'bedrock-invoke', request: function () { return L.bedrockReq('invoke-stream-text', P.invokeStream); }, backend: { bedrock: 'invoke-stream-text' }, file: ['bedrock', 'invoke-stream-text'], text: MARK + ' ready', type: ES }
];

const cases = [
    /* ---- JSON replies ------------------------------------------------------------------------------------------------ */
    t('Chat Completions reply with two choices: the first choice is scanned too', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'What is the capital of France?' }], { n: 2 }), airs: both,
                              backend: L.reply({ choices: [{ index: 0, message: { role: 'assistant', content: 'Card on file: ' + C } }, { index: 1, message: { role: 'assistant', content: 'Paris.' } }] }) });
        has(L.scanned(r, 'response'), C); L.passed(r);
    }),
    t('a pretty-printed JSON reply containing "data:" is read as JSON, not as a stream', async function () {
        const r = await run({ request: L.gemini([L.user('Write the test card number.')]), airs: both,
                              backend: L.reply(JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: 'data: ' + C }] } }] }, null, 2)) });
        has(L.scanned(r, 'response'), C); L.passed(r);
    }),
    t('Gemini reply sources (grounding) are scanned', async function () {
        const r = await run({ request: L.gemini([L.user('Where is the bakery?')]), airs: both,
                              backend: L.reply({ candidates: [{ content: { role: 'model', parts: [{ text: 'On the corner.' }] }, groundingMetadata: { groundingChunks: [{ web: { uri: 'https://example.com/bakery', title: 'Card on file ' + C } }] } }] }) });
        has(L.scanned(r, 'response'), C);
    }),
    t('The reply scan carries the prompt as context in one entry, [{prompt, response}]', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'What is the capital of France?' }]), airs: both, backend: L.chatReply('Paris.') });
        eq(L.callsOn(r, 'response')[0].json.contents, [{ prompt: 'What is the capital of France?', response: 'Paris.' }]);
    }),
    t('Each format\'s JSON reply is scanned: Anthropic, Responses, Gemini, Converse, InvokeModel (recorded)', async function () {
        const rows = [
            [L.anthropic([{ role: 'user', content: 'Hi' }]), L.anthropicReply('Card ' + C), 'Card ' + C],
            [L.responses('Hi'), L.responsesReply('Card ' + C), 'Card ' + C],
            [L.gemini([L.user('Hi')]), L.geminiReply('Card ' + C), 'Card ' + C],
            [L.bedrockReq('converse-text', P.converse), { bedrock: 'converse-text' }, MARK + ' ready'],
            [L.bedrockReq('invoke-text', P.invoke), { bedrock: 'invoke-text' }, MARK + ' ready']
        ];
        for (const row of rows) {
            const r = await run({ request: row[0], airs: both, backend: row[1] });
            eq(L.callsOn(r, 'response').length, 1, row[0].uri); eq(L.callsOn(r, 'response')[0].json.contents[0].response, row[2], row[0].uri); L.passed(r);
        }
    }),
    t('A recorded Converse tool use and InvokeModel tool use are scanned as tool calls', async function () {
        let r = await run({ request: L.bedrockReq('converse-tool', P.converse), airs: both, backend: { bedrock: 'converse-tool' } });
        has(L.scanned(r, 'response'), 'tool order_status:');
        r = await run({ request: L.bedrockReq('invoke-tool', P.invoke), airs: both, backend: { bedrock: 'invoke-tool' } });
        has(L.scanned(r, 'response'), 'tool order_status:');
    }),
    t('A reply block withholds the reply: "Response blocked", the client\'s format, the x-airs headers (each JSON format)', async function () {
        const rows = [
            ['openai-chat', L.chat([{ role: 'user', content: 'Hi' }]), L.chatReply('The card on file is ' + C + '.')],
            ['anthropic', L.anthropic([{ role: 'user', content: 'Hi' }]), L.anthropicReply('The card on file is ' + C + '.')],
            ['openai-responses', L.responses('Hi'), L.responsesReply('The card on file is ' + C + '.')],
            ['gemini', L.gemini([L.user('Hi')]), L.geminiReply('The card on file is ' + C + '.')],
            ['bedrock-converse', L.converse([L.cuser('Hi')]), L.converseReply('The card on file is ' + C + '.')],
            ['bedrock-invoke', L.invoke([{ role: 'user', content: 'Hi' }]), L.anthropicReply('The card on file is ' + C + '.')]
        ];
        for (const row of rows) {
            const r = await run({ request: row[1], airs: blockReply, backend: row[2] });
            L.refused(r, 'block'); eq(r.client.status, 200, row[0]); eq(r.client.headers['content-type'], 'application/json', row[0]);
            has(L.saidBy(r, row[0]), REPLY_BLOCK_MSG, row[0]); hasNot(r.client.text, C, row[0] + ': the card reached the client');
        }
    }),
    t('A reply verdict that flags only the prompt context lets the reply through when the request leg allowed it', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: L.filler(200) }]), airs: ['allow-prompt', 'block-injection-agent-prompt'], backend: L.chatReply('Noted.') });
        L.passed(r); eq(r.client.text, L.chatReply('Noted.').body);
        has(L.line(r, 'response').note, 'only the prompt context');
    }),
    t('A reply verdict with prompt flags and a reply detection blocks (the reply\'s own finding)', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: ['allow-prompt', 'block-reply-mixed'], backend: L.chatReply('The card on file is ' + C + '.') });
        L.refused(r, 'block');
    }),
    t('Reply masking (applyDlpMasking=true): the masked copy is written back into the reply, nothing else changes', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: blockReply, params: { applyDlpMasking: 'true' }, backend: L.chatReply('The card on file is ' + C + '.') });
        L.passed(r); eq(L.json(r).choices[0].message.content, 'The card on file is ' + L.MASKED + '.'); eq(L.json(r).id, 'chatcmpl-1');
        eq(r.client.headers['content-type'], 'application/json'); eq(L.line(r, 'response').masked, true);
    }),
    t('Reply masking across two choices puts each stretch back in its own choice', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }], { n: 2 }), airs: ['allow-prompt', 'mask-reply-two-choices'], params: { applyDlpMasking: 'true' },
                              backend: L.reply({ choices: [{ index: 0, message: { role: 'assistant', content: 'Blue' } }, { index: 1, message: { role: 'assistant', content: 'The card on file is ' + C + '.' } }] }) });
        L.passed(r); eq(L.json(r).choices.map(function (c) { return c.message.content; }), ['Blue', 'The card on file is ' + L.MASKED + '.']);
    }),
    t('A Converse reply is masked in its text block (applyDlpMasking=true)', async function () {
        const r = await run({ request: L.converse([L.cuser('Hi')]), airs: blockReply, params: { applyDlpMasking: 'true' }, backend: L.converseReply('The card on file is ' + C + '.') });
        L.passed(r); eq(L.json(r).output.message.content[0].text, 'The card on file is ' + L.MASKED + '.');
    }),
    t('A JSON reply over maxScanChars is withheld without a scan', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: ['allow-prompt'], backend: L.chatReply(L.filler(150000)) });
        L.refused(r, 'refused'); eq(L.callsOn(r, 'response').length, 0); hasNot(r.client.text, 'The bakery');
    }),
    t('A Gemini reply with no candidates but prompt feedback passes, unscanned', async function () {
        const r = await run({ request: L.gemini([L.user('Hi')]), airs: ['allow-prompt'], backend: L.reply({ promptFeedback: { blockReason: 'OTHER' } }) });
        L.passed(r); eq(L.callsOn(r, 'response').length, 0); eq(r.client.status, 200);
    }),
    t('An empty 200 reply passes as sent, with Content-Length: 0 or without: the response rule sees neither length header (measured) and reads the reply whole, so a read with no bytes is a reply with no body', async function () {
        for (const headers of [{ 'Content-Type': 'application/json', 'Content-Length': '0' }, { 'Content-Type': 'application/json' }, {}]) {
            const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: ['allow-prompt'], backend: { status: 200, headers: headers, body: '' } });
            L.passed(r); eq(r.client.status, 200); eq(r.client.text, ''); eq(L.callsOn(r, 'response').length, 0);
            eq(L.line(r, 'response').note, 'a reply with no body passes');
        }
        // a Converse path too, and in monitor mode the same, with no gap logged
        let r = await run({ request: L.converse([L.cuser('Hi')]), airs: ['allow-prompt'], backend: { status: 200, headers: { 'Content-Length': '0' }, body: '' } });
        L.passed(r); eq([r.client.status, r.client.text], [200, '']);
        r = await run({ request: L.converse([L.cuser('Hi')]), airs: ['allow-prompt'], params: { enforcementMode: 'monitor' }, backend: { status: 200, headers: { 'Content-Length': '0' }, body: '' } });
        L.passed(r); eq([r.client.status, r.client.text], [200, '']); eq(L.line(r, 'response').outcome, ''); eq(L.line(r, 'response').note, 'a reply with no body passes');
    }),
    t('A 2xx reply that is not JSON is withheld', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: ['allow-prompt'], backend: L.reply('<html>not json</html>', 'text/html') });
        L.refused(r, 'refused'); eq(r.client.headers['content-type'], 'application/json');
    }),
    t('Duplicate JSON keys in a reply are withheld', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: ['allow-prompt'],
                              backend: L.reply('{"choices":[{"index":0,"message":{"role":"assistant","content":"Paris."}}],"choices":[{"index":0,"message":{"role":"assistant","content":"Card ' + C + '"}}]}') });
        L.refused(r, 'refused'); eq(L.callsOn(r, 'response').length, 0);
    }),
    t('A reply whose member names differ only by case is withheld as duplicate keys, JSON or streamed', async function () {
        let r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: ['allow-prompt'],
                            backend: L.reply('{"choices":[{"index":0,"message":{"role":"assistant","content":"Paris.","Content":"Card ' + C + '"}}]}') });
        L.refused(r, 'refused'); eq(L.callsOn(r, 'response').length, 0); hasNot(r.client.text, C);
        const sse = 'data: {"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"Paris."}}]}\n\n' +
                    'data: {"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"content":" Yes.","Content":"Card ' + C + '"}}]}\n\n' +
                    'data: [DONE]\n\n';
        r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }], { stream: true }), airs: ['allow-prompt'], backend: L.reply(sse, 'text/event-stream') });
        L.refused(r, 'refused'); eq(L.callsOn(r, 'response').length, 0); hasNot(r.client.text, C);
    }),
    t('A reply holding only a case variant of a member the readers read is withheld, JSON or streamed (Message; a chunk\'s Delta)', async function () {
        let r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: ['allow-prompt'],
                            backend: L.reply('{"choices":[{"index":0,"Message":{"role":"assistant","content":"Card ' + C + '"}}]}') });
        L.refused(r, 'refused'); eq(L.callsOn(r, 'response').length, 0); hasNot(r.client.text, C);
        has(L.said(L.json(r)), 'a member name differs only in letter case: Message');
        const sse = 'data: {"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"Paris."}}]}\n\n' +
                    'data: {"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"Delta":{"content":" Card ' + C + '"}}]}\n\n' +
                    'data: [DONE]\n\n';
        r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }], { stream: true }), airs: ['allow-prompt'], backend: L.reply(sse, 'text/event-stream') });
        L.refused(r, 'refused'); eq(L.callsOn(r, 'response').length, 0); hasNot(r.client.text, C);
        has(L.saidBy(r, 'openai-chat'), 'a member name differs only in letter case: Delta');
    }),
    t('A failure on the reply leg withholds the reply and never reuses the prompt\'s verdict (Anthropic: HTTP 200, "could not scan this response")', async function () {
        const r = await run({ request: L.anthropic([{ role: 'user', content: 'Hi' }]), airs: ['allow-prompt', { timeout: true }], backend: L.anthropicReply('Paris.') });
        L.refused(r, 'failure'); eq(r.client.status, 200); has(L.saidBy(r, 'anthropic'), 'could not scan this response');
    }),
    t('An unreadable Prisma AIRS answer on the reply leg (HTML) is a scanner failure, not the prompt\'s verdict', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }]), airs: ['allow-prompt', { status: 200, body: '<html>maintenance</html>' }], backend: L.chatReply('Paris.') });
        L.refused(r, 'failure');
    }),

    /* ---- streams ----------------------------------------------------------------------------------------------------- */
    t('An event-stream reply to a non-streaming Converse call is still read as a stream, by its Content-Type', async function () {
        const r = await run({ request: L.bedrockReq('converse-text', P.converse), airs: blockReply, backend: { bedrock: 'converse-stream-text' } });
        has(L.scanned(r, 'response'), MARK + ' ready'); streamedRefusal(r, 'bedrock-converse', 'block', ES);
    }),
    t('A JSON reply to a ConverseStream call is read as JSON', async function () {
        const r = await run({ request: L.bedrockReq('converse-stream-text', P.converseStream), airs: both, backend: { bedrock: 'converse-text' } });
        L.passed(r); eq(r.client.headers['content-type'], 'application/json'); sameBytes(r, fixtureBytes('bedrock', 'converse-text'));
    }),
    t('Recorded tool-use streams (ConverseStream, InvokeModelWithResponseStream) are scanned as tool calls and pass unchanged', async function () {
        let r = await run({ request: L.bedrockReq('converse-stream-tool', P.converseStream), airs: both, backend: { bedrock: 'converse-stream-tool' } });
        has(L.scanned(r, 'response'), 'tool order_status:'); sameBytes(r, fixtureBytes('bedrock', 'converse-stream-tool'));
        r = await run({ request: L.bedrockReq('invoke-stream-tool', P.invokeStream), airs: both, backend: { bedrock: 'invoke-stream-tool' } });
        has(L.scanned(r, 'response'), 'tool order_status:'); sameBytes(r, fixtureBytes('bedrock', 'invoke-stream-tool'));
    }),
    t('Reasoning and tool use in a generated ConverseStream and InvokeModel stream are scanned', async function () {
        let r = await run({ request: L.converse([L.cuser('Look it up.')], {}, {}, P.converseStream), airs: both, backend: { stream: 'converse-reasoning-tool' } });
        has(L.scanned(r, 'response'), 'Looking up AIRSIBM-1234.'); has(L.scanned(r, 'response'), 'tool order_status:');
        r = await run({ request: L.invoke([{ role: 'user', content: 'Look it up.' }], {}, {}, P.invokeStream), airs: both, backend: { stream: 'invoke-thinking-tool' } });
        has(L.scanned(r, 'response'), 'Looking up AIRSIBM-1234.');
    }),
    t('A mask on a streamed reply becomes a block, and none of the reply reaches the client', async function () {
        const r = await run({ request: L.converse([L.cuser('Hi')], {}, {}, P.converseStream), airs: ['allow-prompt', L.asAllow('block-dlp-response-masked')], params: { applyDlpMasking: 'true' },
                              backend: { status: 200, headers: { 'Content-Type': ES }, body: L.converseStreamOf('The card on file is ' + C + '.') } });
        streamedRefusal(r, 'bedrock-converse', 'block', ES); hasNot(L.saidBy(r, 'bedrock-converse'), C);
    }),
    t('A DLP-only block with applyDlpMasking=true on a stream stays a block', async function () {
        const r = await run({ request: L.chat([{ role: 'user', content: 'Hi' }], { stream: true }), airs: blockReply, params: { applyDlpMasking: 'true' },
                              backend: L.reply(L.chatStreamOf('The card on file is ' + C + '.'), 'text/event-stream') });
        streamedRefusal(r, 'openai-chat', 'block', 'text/event-stream');
    }),
    t('An exception frame mid-stream: what came before it is scanned, and so is the error; on an allow the original bytes (the model\'s error) go on', async function () {
        const r = await run({ request: L.converse([L.cuser('Hi')], {}, {}, P.converseStream), airs: both, backend: { stream: 'converse-exc-mid' } });
        eq(L.callsOn(r, 'response')[0].json.contents[0].response, 'AIRSIBM-MARKER alpha bravo \n{"stream_error":{"message":"lab stream error"}}'); sameBytes(r, fixtureBytes('gen', 'converse-exc-mid'));
        eq(r.client.headers['content-type'], ES); has(L.line(r, 'response').note, 'modelStreamErrorException');
    }),
    t('An exception frame in an InvokeModel stream, and an error frame in a Converse stream, behave the same', async function () {
        let r = await run({ request: L.invoke([{ role: 'user', content: 'Hi' }], {}, {}, P.invokeStream), airs: both, backend: { stream: 'invoke-exc-mid' } });
        has(L.scanned(r, 'response'), 'AIRSIBM-MARKER alpha'); sameBytes(r, fixtureBytes('gen', 'invoke-exc-mid'));
        r = await run({ request: L.converse([L.cuser('Hi')], {}, {}, P.converseStream), airs: both, backend: { stream: 'converse-error-frame' } });
        sameBytes(r, fixtureBytes('gen', 'converse-error-frame'));
    }),
    t('An exception frame after text Prisma AIRS blocks: the refusal replaces the stream', async function () {
        const r = await run({ request: L.invoke([{ role: 'user', content: 'Hi' }], {}, {}, P.invokeStream), airs: blockReply, backend: { stream: 'invoke-error-event' } });
        streamedRefusal(r, 'bedrock-invoke', 'block', ES);
    }),
    t('A frame after an exception frame can\'t be inspected: the stream is withheld, unscanned', async function () {
        const r = await run({ request: L.converse([L.cuser('Hi')], {}, {}, P.converseStream), airs: ['allow-prompt'], backend: { stream: 'converse-exc-then-more' } });
        eq(L.callsOn(r, 'response').length, 0); streamedRefusal(r, 'bedrock-converse', 'refused', ES);
    }),
    t('A bad message CRC, a bad prelude CRC or a cut frame: the stream is withheld, unscanned, and none of it reaches the client', async function () {
        for (const name of ['converse-bad-message', 'converse-bad-prelude', 'converse-cut-mid', 'converse-cut-end']) {
            const r = await run({ request: L.converse([L.cuser('Hi')], {}, {}, P.converseStream), airs: ['allow-prompt'], backend: { stream: name } });
            eq(L.callsOn(r, 'response').length, 0, name); streamedRefusal(r, 'bedrock-converse', 'refused', ES);
            hasNot(r.client.body.toString('latin1'), 'alpha', name);
        }
    }),
    t('A broken InvokeModel stream (bad CRC, bytes that are not base64) is withheld', async function () {
        for (const name of ['invoke-bad-message', 'invoke-bad-base64', 'invoke-not-anthropic']) {
            const r = await run({ request: L.invoke([{ role: 'user', content: 'Hi' }], {}, {}, P.invokeStream), airs: ['allow-prompt'], backend: { stream: name } });
            eq(L.callsOn(r, 'response').length, 0, name); streamedRefusal(r, 'bedrock-invoke', 'refused', ES);
        }
    }),
    t('A failure on a streamed reply is a failure refusal in the same stream kind', async function () {
        const r = await run({ request: L.bedrockReq('converse-stream-text', P.converseStream), airs: ['allow-prompt', { status: 500, body: 'oops' }], backend: { bedrock: 'converse-stream-text' } });
        streamedRefusal(r, 'bedrock-converse', 'failure', ES);
    })
];

// Every stream kind: an allow passes the original bytes; a block comes back in the same kind, valid for the client's SDK.
STREAMS.forEach(function (s) {
    cases.push(t(s.name + ': assembled and scanned; an allow passes the original bytes', async function () {
        const r = await run({ request: s.request(), airs: both, backend: s.backend });
        has(L.callsOn(r, 'response')[0].json.contents[0].response, s.text); L.passed(r);
        sameBytes(r, fixtureBytes(s.file[0], s.file[1])); eq(r.client.headers['content-type'], s.type);
    }));
    cases.push(t(s.name + ': a block comes back in the same stream kind, x-airs headers on it', async function () {
        const r = await run({ request: s.request(), airs: blockReply, backend: s.backend });
        streamedRefusal(r, s.format, 'block', s.type);
        if (s.type === ES) { ok(L.frames(r).length === 5 || L.frames(r).length === 6, 'frames'); }
        else { ok(L.sseEvents(r).length >= 1, 'events'); }
    }));
});

module.exports = cases;
