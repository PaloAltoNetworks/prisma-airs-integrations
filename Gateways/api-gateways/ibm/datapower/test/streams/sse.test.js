'use strict';
/*
 * The Server-Sent Events parser: the HTML spec's rules that matter here (line endings, comments, fields, data lines
 * joined with "\n", event names, ids, a leading byte order mark), the one rule kept differently (a final event without
 * a blank line is read), and the real streams: providers' recordings and an MCP reply captured through DataPower.
 */
const { S, assert, suite, bytes, text, MARKER } = require('./_lib');
const t = suite();

const p = s => S.parse(s);
const datas = s => p(s).map(e => e.data);

t.test('LF line endings', () => {
    assert.deepStrictEqual(p('data: a\n\ndata: b\n\n'), [{ event: 'message', data: 'a', id: '' }, { event: 'message', data: 'b', id: '' }]);
});

t.test('CRLF line endings', () => {
    assert.deepStrictEqual(datas('data: a\r\n\r\ndata: b\r\n\r\n'), ['a', 'b']);
});

t.test('lone CR line endings', () => {
    assert.deepStrictEqual(p('event: x\rdata: a\r\rdata: b\r\r'), [{ event: 'x', data: 'a', id: '' }, { event: 'message', data: 'b', id: '' }]);
});

t.test('mixed line endings in one stream', () => {
    assert.deepStrictEqual(datas('data: a\r\n\ndata: b\r\rdata: c\n\r\n'), ['a', 'b', 'c']);
});

t.test('an event\'s data lines join with "\\n"', () => {
    assert.deepStrictEqual(datas('data: {"a":\ndata: 1}\n\n'), ['{"a":\n1}']);
    assert.deepStrictEqual(datas('data: one\r\ndata:\r\ndata: three\r\n\r\n'), ['one\n\nthree']);
});

t.test('one space after the colon goes; a second one stays; no space is fine', () => {
    assert.deepStrictEqual(datas('data:  two\n\ndata:none\n\ndata: one\n\n'), [' two', 'none', 'one']);
});

t.test('a value keeps every colon after the first', () => {
    assert.deepStrictEqual(datas('data: {"url":"https://example.com:8443/x"}\n\n'), ['{"url":"https://example.com:8443/x"}']);
});

t.test('a field with no colon is that field with an empty value', () => {
    assert.deepStrictEqual(p('data\n\n'), [{ event: 'message', data: '', id: '' }]);
    assert.deepStrictEqual(p('event\ndata: x\n\n'), [{ event: 'message', data: 'x', id: '' }]);
});

t.test('comment lines are skipped, also in the middle of an event', () => {
    assert.deepStrictEqual(datas(': keep-alive\n\ndata: a\n: ping\ndata: b\n\n:\n\n'), ['a\nb']);
});

t.test('an event with no data line is not dispatched', () => {
    assert.deepStrictEqual(p('event: x\n\nid: 5\n\nretry: 10\n\n'), []);
});

t.test('"data:" with nothing after it dispatches an event whose data is empty', () => {
    assert.deepStrictEqual(p('id: 1\ndata:\n\n'), [{ event: 'message', data: '', id: '1' }]);
});

t.test('blank lines in a row dispatch nothing more', () => {
    assert.deepStrictEqual(datas('\n\n\ndata: a\n\n\n\n\ndata: b\n\n\n'), ['a', 'b']);
});

t.test('event names; an event with no name is "message"; the name doesn\'t carry over', () => {
    assert.deepStrictEqual(p('event: first\ndata: 1\n\ndata: 2\n\nevent: message\ndata: 3\n\n').map(e => e.event), ['first', 'message', 'message']);
});

t.test('the last event id carries over; an empty id resets it; an id holding NUL is ignored', () => {
    const ev = p('id: 7\ndata: a\n\ndata: b\n\nid: x\u0000y\ndata: c\n\nid\ndata: d\n\nid: 9\ndata: e\n\n');
    assert.deepStrictEqual(ev.map(e => e.id), ['7', '7', '7', '', '9']);
});

t.test('retry and unknown fields are ignored; field names are case-sensitive', () => {
    assert.deepStrictEqual(p('retry: 3000\nfoo: bar\nData: no\ndata: yes\n\n'), [{ event: 'message', data: 'yes', id: '' }]);
});

t.test('a final event with no blank line after it is read (the spec drops it)', () => {
    assert.deepStrictEqual(datas('data: a\n\ndata: tail\n'), ['a', 'tail']);
    assert.deepStrictEqual(datas('data: a\n\ndata: tail'), ['a', 'tail']);
    assert.deepStrictEqual(datas('data: a\r\n\r\ndata: tail\r'), ['a', 'tail']);
});

t.test('one leading byte order mark is dropped; a second one is data', () => {
    assert.deepStrictEqual(datas('\uFEFFdata: a\n\n'), ['a']);
    assert.deepStrictEqual(p('\uFEFF\uFEFFdata: a\n\n'), []);              // the line's field is now "\uFEFFdata"
    assert.deepStrictEqual(datas('data: \uFEFFa\n\n'), ['\uFEFFa']);
});

t.test('bytes are read as UTF-8, characters split over no boundary', () => {
    const s = 'data: ' + MARKER + ' caf\u00e9 \u00d7 \u4e2d\u6587 \ud83d\ude00\n\n';
    assert.deepStrictEqual(datas(Buffer.from(s, 'utf8')), [MARKER + ' caf\u00e9 \u00d7 \u4e2d\u6587 \ud83d\ude00']);
    assert.deepStrictEqual(datas(new Uint8Array(Buffer.from('data: x\n\n'))), ['x']);
});

t.test('no input: no events', () => {
    assert.deepStrictEqual(p(''), []);
    assert.deepStrictEqual(p(Buffer.alloc(0)), []);
});

t.test('anything but text or bytes is refused with code input', () => {
    for (const bad of [null, undefined, 5, {}]) { assert.throws(() => S.parse(bad), e => e.code === 'input'); }
});

/* ---- real streams ---- */
const RECORDED = {
    'openai/plain.sse': 5, 'openai/tool.sse': 9, 'anthropic/plain.sse': 6, 'anthropic/tool.sse': 9, 'anthropic/thinking.sse': 20,
    'gemini/plain.sse': 2, 'gemini/tool.sse': 2, 'responses/plain.sse': 9, 'responses/tool.sse': 11, 'mcp/tool-call.sse': 2
};
for (const f of Object.keys(RECORDED)) {
    t.test('recorded ' + f + ': ' + RECORDED[f] + ' events, one per data line, each JSON or [DONE]', () => {
        const s = text('streams/recorded/' + f), ev = p(s);
        assert.strictEqual(ev.length, RECORDED[f]);
        assert.strictEqual((s.match(/^data:/mg) || []).length, ev.length);
        for (const e of ev) { if (e.data !== '[DONE]') { JSON.parse(e.data); } }
    });
}

t.test('recorded: Anthropic\'s event names match the type in each event\'s data', () => {
    for (const f of ['anthropic/plain.sse', 'anthropic/tool.sse', 'anthropic/thinking.sse', 'responses/plain.sse', 'responses/tool.sse']) {
        for (const e of p(text('streams/recorded/' + f))) { assert.strictEqual(JSON.parse(e.data).type, e.event, f); }
    }
});

t.test('recorded: Gemini\'s CRLF lines and OpenAI\'s LF lines give the same kind of events', () => {
    assert.ok(text('streams/recorded/gemini/plain.sse').indexOf('\r\n\r\n') > 0);
    assert.strictEqual(text('streams/recorded/openai/plain.sse').indexOf('\r'), -1);
    assert.deepStrictEqual(p(text('streams/recorded/gemini/plain.sse')).map(e => e.event), ['message', 'message']);
});

t.test('recorded through DataPower (L15): the MCP reply is the 322 bytes the script saw, CRLF lines, two message events', () => {
    const b = bytes('streams/recorded/mcp/tool-call.sse');
    assert.strictEqual(b.length, 322);
    assert.strictEqual(b.slice(0, 16).toString('hex'), '6576656e743a206d6573736167650d0a');
    const ev = p(b);
    assert.deepStrictEqual(ev.map(e => e.event), ['message', 'message']);
    assert.strictEqual(JSON.parse(ev[0].data).method, 'notifications/message');
    assert.strictEqual(JSON.parse(ev[1].data).id, 4);
});

module.exports = t.cases;
