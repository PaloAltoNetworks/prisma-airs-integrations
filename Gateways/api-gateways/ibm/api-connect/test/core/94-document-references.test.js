'use strict';
/*
 * Documents and files given by reference instead of inline: an Amazon S3 location (a Converse document, video or
 * audio), a file id (a code interpreter's files too), a file or document URL, Gemini fileData with a fileUri, Gemini
 * cached content. The model reads content Prisma AIRS never sees, so such a request is refused before any scan,
 * whatever onScanError and failOpen say. Only allowDocumentReferences=true lets it go on, with the reference scanned.
 * Monitor mode scans the rest and logs the reference as what enforce mode would refuse. Images given by URL, file id or
 * S3 location are not in scope (images are not text-scanned in any case): they keep their behaviour, and a Converse
 * image in S3 stays a part that can't be read, which follows onScanError. Requests only.
 */
const L = require('./_lib');
const { test, ok, eq, has, hasNot, MARK: M } = L;
const core = L.core;

function why(what) { return 'Prisma AIRS could not inspect this request (it gives a document by reference: ' + what + '), so it was not forwarded.'; }
function run(r, vars) { return L.exchange({ req: r, vars: vars, airs: ['allow-prompt'] }).request; }
const ID = 'file-AbC123', URL_ = 'https://example.com/report.txt', S3 = 's3://example-bucket/report.txt', GS = 'gs://example-bucket/report.txt';
const CACHE = 'cachedContents/abc123';
const S3_VIDEO = 's3://example-bucket/clip.mp4', S3_AUDIO = 's3://example-bucket/note.wav', S3_IMAGE = 's3://example-bucket/chart.png';

// Converse video and audio in S3: files given by reference, as a Converse document in S3 is.
const S3_MEDIA = [
    ['converse video s3', L.converse([{ role: 'user', content: [{ text: M + ' describe the clip' }, { video: { format: 'mp4', source: { s3Location: { uri: S3_VIDEO } } } }] }]), 'an Amazon S3 location', S3_VIDEO],
    ['converse audio s3', L.converse([{ role: 'user', content: [{ text: M + ' transcribe it' }, { audio: { format: 'wav', source: { s3Location: { uri: S3_AUDIO } } } }] }]), 'an Amazon S3 location', S3_AUDIO],
    ['converse tool result video s3', L.converse([{ role: 'user', content: [{ text: M }, { toolResult: { toolUseId: 't', content: [{ video: { format: 'mp4', source: { s3Location: { uri: S3_VIDEO, bucketOwner: '111122223333' } } } }] } }] }]), 'an Amazon S3 location', S3_VIDEO]
];

// One request per format, each with the marker beside a document or file given by reference; what the refusal names.
const ROWS = [
    ['chat file_id', L.chat([{ role: 'user', content: [{ type: 'text', text: M + ' summarise it' }, { type: 'file', file: { file_id: ID } }] }]), 'a file id', ID],
    ['chat file_url', L.chat([{ role: 'user', content: [{ type: 'text', text: M + ' summarise it' }, { type: 'file', file: { file_url: URL_, filename: 'r.txt' } }] }]), 'a file URL', URL_],
    ['responses input_file file_id', L.responses([{ role: 'user', content: [{ type: 'input_text', text: M + ' summarise it' }, { type: 'input_file', file_id: ID }] }]), 'a file id', ID],
    ['responses input_file file_url', L.responses([{ role: 'user', content: [{ type: 'input_text', text: M }, { type: 'input_file', file_url: URL_ }] }]), 'a file URL', URL_],
    ['responses tool output input_file', L.responses([{ role: 'user', content: M }, { type: 'function_call_output', call_id: 'c', output: [{ type: 'input_file', file_id: ID }] }]), 'a file id', ID],
    ['anthropic document url', L.anthropic([{ role: 'user', content: [{ type: 'text', text: M }, { type: 'document', source: { type: 'url', url: URL_ } }] }]), 'a document URL', URL_],
    ['anthropic document file', L.anthropic([{ role: 'user', content: [{ type: 'text', text: M }, { type: 'document', source: { type: 'file', file_id: ID } }] }]), 'a file id', ID],
    ['anthropic tool_result document url', L.anthropic([{ role: 'user', content: [{ type: 'text', text: M }, { type: 'tool_result', tool_use_id: 't', content: [{ type: 'document', source: { type: 'url', url: URL_ } }] }] }]), 'a document URL', URL_],
    ['anthropic container_upload', L.anthropic([{ role: 'user', content: [{ type: 'text', text: M }, { type: 'container_upload', file_id: ID }] }]), 'a file id', ID],
    ['invoke document url', L.invoke([{ role: 'user', content: [{ type: 'text', text: M }, { type: 'document', source: { type: 'url', url: URL_ } }] }]), 'a document URL', URL_],
    ['gemini fileData', L.gemini([{ role: 'user', parts: [{ text: M }, { fileData: { mimeType: 'text/plain', fileUri: GS } }] }]), 'a file URI', GS],
    ['gemini file_data', L.gemini([{ role: 'user', parts: [{ text: M }, { file_data: { mime_type: 'application/pdf', file_uri: GS } }] }]), 'a file URI', GS],
    ['gemini fileData with no media type', L.gemini([{ role: 'user', parts: [{ text: M }, { fileData: { fileUri: GS } }] }]), 'a file URI', GS],
    ['gemini function response part', L.gemini([{ role: 'user', parts: [{ text: M }, { functionResponse: { name: 'f', response: { ok: true }, parts: [{ fileData: { mimeType: 'text/csv', fileUri: GS } }] } }] }]), 'a file URI', GS],
    ['converse document s3', L.converse([{ role: 'user', content: [{ text: M }, { document: { format: 'txt', name: 'report', source: { s3Location: { uri: S3 } } } }] }]), 'an Amazon S3 location', S3],
    ['converse tool result document s3', L.converse([{ role: 'user', content: [{ text: M }, { toolResult: { toolUseId: 't', content: [{ document: { format: 'pdf', name: 'report', source: { s3Location: { uri: S3, bucketOwner: '111122223333' } } } }] } }] }]), 'an Amazon S3 location', S3],
    ['responses prompt variable input_file file_id', L.responses(M + ' summarise the report', { prompt: { id: 'pmpt_1', variables: { report: { type: 'input_file', file_id: ID } } } }), 'a file id', ID],
    ['responses prompt variable input_file file_url', L.responses(M + ' summarise the report', { prompt: { id: 'pmpt_1', variables: { report: { type: 'input_file', file_url: URL_ } } } }), 'a file URL', URL_],
    ['responses code interpreter container file_ids', L.responses(M + ' plot it', { tools: [{ type: 'code_interpreter', container: { type: 'auto', file_ids: [ID] } }] }), 'a file id', ID],
    ['chat document_url part (Mistral)', L.chat([{ role: 'user', content: [{ type: 'text', text: M + ' summarise it' }, { type: 'document_url', document_url: URL_, document_name: 'report.txt' }] }]), 'a document URL', URL_],
    ['chat file part with its own file_id (Mistral)', L.chat([{ role: 'user', content: [{ type: 'text', text: M }, { type: 'file', file_id: ID }] }]), 'a file id', ID],
    ['chat cached content (Gemini through the OpenAI-compatible API)', L.chat([{ role: 'user', content: M }], { extra_body: { google: { cached_content: CACHE } } }), 'cached content', CACHE],
    ['gemini cachedContent', L.gemini([{ role: 'user', parts: [{ text: M }] }], { cachedContent: CACHE }), 'cached content', CACHE],
    ['gemini cached_content', L.gemini([{ role: 'user', parts: [{ text: M }] }], { cached_content: CACHE }), 'cached content', CACHE],
    ['chat file part with no type, by file_id (Mistral)', L.chat([{ role: 'user', content: [{ type: 'text', text: M + ' summarise it' }, { file_id: ID }] }]), 'a file id', ID],
    ['chat file part with no type, by file_url', L.chat([{ role: 'user', content: [{ type: 'text', text: M }, { file_url: 'https://x.test/a.pdf' }] }]), 'a file URL', 'https://x.test/a.pdf']
].concat(S3_MEDIA);

test('DR by default a document or file given by reference is refused before any scan, never forwarded, in every format', function () {
    ROWS.forEach(function (row) {
        const x = run(row[1]);
        L.refused(x, 'refused', true);
        eq(x.decision.message, why(row[2]), row[0]);
        eq(x.forwarded, null, row[0]);
    });
});
test('DR allowDocumentReferences=true: as before, the reference is scanned with the rest and the call goes on', function () {
    ROWS.forEach(function (row) {
        const x = run(row[1], { allowDocumentReferences: 'true' });
        L.passed(x, row[0]); has(x.scanned, M, row[0]); has(x.scanned, row[3], row[0] + ': the reference');
        eq(x.forwarded, row[1].body, row[0]);
    });
});
test('DR only allowDocumentReferences opens a reference: onScanError=allow and failOpen=true still refuse it before any scan', function () {
    [{ onScanError: 'allow' }, { failOpen: 'true' }, { onScanError: 'allow', failOpen: 'true' }].forEach(function (vars) {
        ROWS.forEach(function (row) {
            const x = run(row[1], vars), at = row[0] + ' ' + JSON.stringify(vars);
            L.refused(x, 'refused', true); eq(x.decision.message, why(row[2]), at); eq(x.forwarded, null, at);
        });
    });
});
test('DR monitor mode scans the rest, logs the reference as what enforce mode would refuse, and lets the call go on', function () {
    [{ enforcementMode: 'monitor' }, { enforcementMode: 'monitor', onScanError: 'allow', failOpen: 'true' }].forEach(function (vars) {
        const m = run(ROWS[14][1], vars), at = JSON.stringify(vars);
        L.passed(m, at); has(m.scanned, M); eq(m.outcome, 'gap_unenforced', at); eq(m.forwarded, ROWS[14][1].body, at);
        has(m.log.note, 'monitor mode, gap not enforced: ' + why('an Amazon S3 location'), at);
    });
    // monitor mode with a block: the block is what it logs
    const b = L.exchange({ req: ROWS[5][1], vars: { enforcementMode: 'monitor' }, airs: ['block-dlp-prompt-masked'] }).request;
    L.passed(b); eq(b.outcome, 'monitored_block');
});
test('DR Converse video and audio in S3 in monitor mode: the rest and the S3 URI are scanned, the reference is logged as what enforce mode would refuse, the call goes on', function () {
    S3_MEDIA.forEach(function (row) {
        [{ enforcementMode: 'monitor' }, { enforcementMode: 'monitor', onScanError: 'allow', failOpen: 'true' }].forEach(function (vars) {
            const m = run(row[1], vars), at = row[0] + ' ' + JSON.stringify(vars);
            L.passed(m, at); has(m.scanned, M, at); has(m.scanned, row[3], at + ': the reference');
            eq(m.outcome, 'gap_unenforced', at); eq(m.forwarded, row[1].body, at);
            has(m.log.note, 'monitor mode, gap not enforced: ' + why('an Amazon S3 location'), at);
        });
    });
});
test('DR the setting is read strictly: yes refuses as config naming it, TRUE reads true, unset and false refuse the reference', function () {
    const bad = run(ROWS[0][1], { allowDocumentReferences: 'yes' });
    L.refused(bad, 'config', true); has(bad.decision.message, 'Check the setting: allowDocumentReferences.');
    L.refused(run(ROWS[0][1], { allowDocumentReferences: 'false' }), 'refused', true);
    eq(L.settingsOf({ allowDocumentReferences: 'TRUE' }).allowDocRefs, true);
    eq(L.settingsOf({}).allowDocRefs, false);
});
test('DR images given by URL or file id keep their behaviour: the reference is scanned and the call goes on', function () {
    [L.chat([{ role: 'user', content: [{ type: 'text', text: M }, { type: 'image_url', image_url: { url: 'https://example.com/cat.png' } }] }]),
     L.responses([{ role: 'user', content: [{ type: 'input_text', text: M }, { type: 'input_image', file_id: ID }, { type: 'input_image', image_url: 'https://example.com/cat.png' }] }]),
     L.anthropic([{ role: 'user', content: [{ type: 'text', text: M }, { type: 'image', source: { type: 'url', url: 'https://example.com/cat.png' } }, { type: 'image', source: { type: 'file', file_id: ID } }] }]),
     L.gemini([{ role: 'user', parts: [{ text: M }, { fileData: { mimeType: 'image/png', fileUri: GS } }, { file_data: { mime_type: 'IMAGE/JPEG', file_uri: GS } }] }])].forEach(function (r, i) {
        const x = run(r);
        L.passed(x, 'image row ' + i); has(x.scanned, M);
    });
});
test('DR not references: a code interpreter with no file ids or a container named by its id, prompt variables holding an image or text, an empty cachedContent', function () {
    [L.responses(M, { tools: [{ type: 'code_interpreter', container: { type: 'auto' } }] }),
     L.responses(M, { tools: [{ type: 'code_interpreter', container: { type: 'auto', file_ids: [] } }] }),
     L.responses(M, { tools: [{ type: 'code_interpreter', container: 'cntr_abc123' }, { type: 'function', name: 'f', parameters: { type: 'object' } }] }),
     L.responses(M, { prompt: { id: 'pmpt_1', variables: { pic: { type: 'input_image', file_id: ID }, note: { type: 'input_text', text: 'hello' } } } }),
     L.gemini([{ role: 'user', parts: [{ text: M }] }], { cachedContent: '' })].forEach(function (r, i) {
        const x = run(r);
        L.passed(x, 'row ' + i); has(x.scanned, M);
    });
});
test('DR a Converse image in S3 keeps its handling, a part that can\'t be read: refused whatever allowDocumentReferences and failOpen say, passed unscanned with onScanError=allow or in monitor mode; documents inline still read', function () {
    const gap = 'Prisma AIRS could not inspect this request (it carries an image stored in Amazon S3), so it was not forwarded.';
    const image = { format: 'png', source: { s3Location: { uri: S3_IMAGE } } };
    [L.converse([{ role: 'user', content: [{ text: M }, { image: image }] }]),
     L.converse([{ role: 'user', content: [{ text: M }, { toolResult: { toolUseId: 't', content: [{ image: image }] } }] }]),
     L.converse([{ role: 'user', content: [{ text: M }, { guardContent: { image: image } }] }])].forEach(function (r, i) {
        [{}, { allowDocumentReferences: 'true' }, { failOpen: 'true' }].forEach(function (vars) {
            const x = run(r, vars), at = 'image row ' + i + ' ' + JSON.stringify(vars);
            L.refused(x, 'refused', true); eq(x.decision.message, gap, at); eq(x.forwarded, null, at);
        });
        [{ onScanError: 'allow' }, { onScanError: 'allow', allowDocumentReferences: 'true' }].forEach(function (vars) {
            const x = run(r, vars), at = 'image row ' + i + ' ' + JSON.stringify(vars);
            L.passed(x, at); eq(x.calls.length, 0, at + ': scans'); eq(x.decision.note, 'gap allowed: ' + gap, at); eq(x.forwarded, r.body, at);
        });
        const m = run(r, { enforcementMode: 'monitor' }), at = 'image row ' + i + ' monitor';
        L.passed(m, at); eq(m.calls.length, 0, at + ': scans'); eq(m.outcome, 'gap_unenforced', at); eq(m.forwarded, r.body, at);
    });
    const inline = [L.converse([{ role: 'user', content: [{ text: 'hi' }, { document: { format: 'txt', name: 'n', source: { bytes: L.b64(M + ' inline') } } }] }]),
                    L.chat([{ role: 'user', content: [{ type: 'text', text: 'hi' }, { type: 'file', file: { filename: 'n.txt', file_data: 'data:text/plain;base64,' + L.b64(M + ' inline') } }] }]),
                    L.anthropic([{ role: 'user', content: [{ type: 'document', source: { type: 'text', media_type: 'text/plain', data: M + ' inline' } }] }]),
                    L.gemini([{ role: 'user', parts: [{ inlineData: { mimeType: 'text/plain', data: L.b64(M + ' inline') } }] }])];
    inline.forEach(function (r, i) { const x = run(r); L.passed(x, 'inline row ' + i); has(x.scanned, M + ' inline'); });
});
test('DR a reference beside a part that can\'t be read follows that part: refused for it by default, passed unscanned with onScanError=allow', function () {
    const r = L.converse([{ role: 'user', content: [{ text: M }, { video: { format: 'mp4', source: { s3Location: { uri: S3_VIDEO } } } },
                                                    { image: { format: 'png', source: { s3Location: { uri: S3_IMAGE } } } }] }]);
    const gap = 'Prisma AIRS could not inspect this request (it carries an image stored in Amazon S3), so it was not forwarded.';
    [{}, { allowDocumentReferences: 'true' }].forEach(function (vars) {
        const x = run(r, vars), at = JSON.stringify(vars);
        L.refused(x, 'refused', true); eq(x.decision.message, gap, at);
    });
    [{ onScanError: 'allow' }, { onScanError: 'allow', failOpen: 'true' }].forEach(function (vars) {
        const x = run(r, vars), at = JSON.stringify(vars);
        L.passed(x, at); eq(x.calls.length, 0, at + ': scans'); eq(x.decision.note, 'gap allowed: ' + gap, at); eq(x.forwarded, r.body, at);
    });
});
test('DR replies keep their behaviour (requests only): a document by URL in a reply is scanned as its reference; a Converse reply\'s S3 document or video is refused as before', function () {
    const a = L.exchange({ req: L.anthropic([{ role: 'user', content: 'hi' }]), airs: ['allow-prompt', 'allow-prompt-response'],
                           reply: L.reply({ type: 'message', role: 'assistant', content: [{ type: 'text', text: M }, { type: 'document', source: { type: 'url', url: URL_ } }] }) }).response;
    L.passed(a); has(a.scanned, URL_);
    const c = L.exchange({ req: L.converse([L.cuser('hi')]), airs: ['allow-prompt', 'allow-prompt-response'],
                           reply: L.reply({ output: { message: { role: 'assistant', content: [{ text: 'ok' }, { document: { format: 'txt', name: 'n', source: { s3Location: { uri: S3 } } } }] } }, stopReason: 'end_turn' }) }).response;
    L.refused(c, 'refused', true); has(c.decision.message, 'it carries a document stored in Amazon S3');
    const v = L.exchange({ req: L.converse([L.cuser('hi')]), airs: ['allow-prompt', 'allow-prompt-response'],
                           reply: L.reply({ output: { message: { role: 'assistant', content: [{ text: 'ok' }, { video: { format: 'mp4', source: { s3Location: { uri: S3_VIDEO } } } }] } }, stopReason: 'end_turn' }) }).response;
    L.refused(v, 'refused', true); has(v.decision.message, 'it carries a video stored in Amazon S3');
});
test('DR the reference members are read by name too: a lone case variant of file_id, fileUri or s3Location is refused as one', function () {
    const x = run(L.chat([{ role: 'user', content: [{ type: 'text', text: M }, { type: 'file', file: { File_id: ID } }] }]));
    L.refused(x, 'refused', true); has(x.decision.message, 'a member name differs only in letter case: File_id');
    const g = run(L.gemini([{ role: 'user', parts: [{ text: M }, { fileData: { mimeType: 'text/plain', FileUri: GS } }] }]));
    L.refused(g, 'refused', true); has(g.decision.message, 'a member name differs only in letter case: FileUri');
    const c = run(L.converse([{ role: 'user', content: [{ text: M }, { document: { format: 'txt', name: 'n', source: { S3Location: { uri: S3 } } } }] }]));
    L.refused(c, 'refused', true); has(c.decision.message, 'a member name differs only in letter case: S3Location');
    [[L.chat([{ role: 'user', content: [{ type: 'text', text: M }, { type: 'document_url', Document_url: URL_ }] }]), 'Document_url'],
     [L.chat([{ role: 'user', content: [{ type: 'text', text: M }, { File_id: ID }] }]), 'File_id'],
     [L.responses(M, { tools: [{ type: 'code_interpreter', container: { type: 'auto', File_ids: [ID] } }] }), 'File_ids'],
     [L.gemini([{ role: 'user', parts: [{ text: M }] }], { CachedContent: CACHE }), 'CachedContent'],
     [L.chat([{ role: 'user', content: M }], { extra_body: { google: { Cached_content: CACHE } } }), 'Cached_content']].forEach(function (row) {
        const v = run(row[0]);
        L.refused(v, 'refused', true); has(v.decision.message, 'a member name differs only in letter case: ' + row[1]);
    });
});
