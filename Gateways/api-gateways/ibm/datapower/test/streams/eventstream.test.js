'use strict';
/*
 * The AWS event stream codec: real Bedrock streams captured through DataPower, the generated fixtures (written
 * by an encoder of their own, apart from this code), round trips, every header value
 * type, and the errors: a cut frame, a bad prelude or message CRC, a bad length, a bad header.
 */
const { S, assert, suite, bytes, json, generated, decodeError, rawFrame, strHeader, ES_TYPE, MARKER } = require('./_lib');
const t = suite();

const REAL = {
    'converse-stream-text': ['messageStart', 'contentBlockDelta', 'contentBlockStop', 'messageStop', 'metadata'],
    'converse-stream-tool': ['messageStart', 'contentBlockStart', 'contentBlockDelta', 'contentBlockStop', 'messageStop', 'metadata'],
    'invoke-stream-text': ['chunk', 'chunk', 'chunk', 'chunk', 'chunk', 'chunk'],
    'invoke-stream-tool': ['chunk', 'chunk', 'chunk', 'chunk', 'chunk']
};
const CODES = ['cut', 'prelude-crc', 'message-crc', 'length', 'header'];

/* ---- real Bedrock streams ---- */
for (const name of Object.keys(REAL)) {
    t.test('real ' + name + ': ' + REAL[name].length + ' frames, each an event with Bedrock\'s three string headers and a JSON payload', () => {
        assert.strictEqual(json('bedrock/' + name + '.meta.json').contentType, ES_TYPE);
        const frames = S.decode(bytes('bedrock/' + name + '.bin'));
        assert.deepStrictEqual(frames.map(f => f.headers[':event-type']), REAL[name]);
        for (const f of frames) {
            assert.deepStrictEqual(Object.keys(f.headers), [':event-type', ':content-type', ':message-type']);
            assert.deepStrictEqual(f.types, { ':event-type': 7, ':content-type': 7, ':message-type': 7 });
            assert.strictEqual(f.headers[':content-type'], 'application/json');
            assert.strictEqual(f.headers[':message-type'], 'event');
            assert.ok(Buffer.isBuffer(f.payload));
            JSON.parse(f.payload.toString('utf8'));
        }
    });
    t.test('real ' + name + ': encode(decode(bytes)) gives back the same bytes', () => {
        const b = bytes('bedrock/' + name + '.bin');
        assert.ok(S.encode(S.decode(b)).equals(b));
    });
}

t.test('real: a non-streamed Bedrock reply (JSON) is never taken for an event stream', () => {
    for (const name of ['converse-text', 'converse-tool', 'invoke-text', 'invoke-tool']) {
        assert.strictEqual(json('bedrock/' + name + '.meta.json').contentType, 'application/json');
        const e = decodeError(bytes('bedrock/' + name + '.bin'));
        assert.ok(CODES.indexOf(e.code) >= 0, name + ': ' + e.code);
    }
});

t.test('real: every single-bit flip in the first frame of converse-stream-text is caught', () => {
    const b = bytes('bedrock/converse-stream-text.bin'), first = b.readUInt32BE(0);
    let caught = 0;
    for (let i = 0; i < first; i++) {
        for (let bit = 0; bit < 8; bit++) {
            const c = Buffer.from(b);
            c[i] ^= 1 << bit;
            const e = decodeError(c);
            assert.ok(CODES.indexOf(e.code) >= 0, 'byte ' + i + ' bit ' + bit + ': ' + e.message);
            caught++;
        }
    }
    assert.strictEqual(caught, first * 8);
});

t.test('real: a flipped byte in the prelude is a prelude CRC error; in the payload, a message CRC error', () => {
    const b = bytes('bedrock/converse-stream-text.bin');
    const p = Buffer.from(b); p[2] ^= 0x10;                              // the total length
    assert.strictEqual(decodeError(p).code, 'prelude-crc');
    const q = Buffer.from(b); q[9] ^= 0x01;                              // the stored prelude CRC
    assert.strictEqual(decodeError(q).code, 'prelude-crc');
    const m = Buffer.from(b); m[100] ^= 0x01;                            // inside the first payload
    assert.strictEqual(decodeError(m).code, 'message-crc');
    const s = Buffer.from(b); s[b.readUInt32BE(0) - 1] ^= 0x01;          // the stored message CRC
    assert.strictEqual(decodeError(s).code, 'message-crc');
});

t.test('real: a stream cut at any byte is a cut frame, unless the cut falls between frames', () => {
    const b = bytes('bedrock/converse-stream-text.bin'), ends = new Map();
    let at = 0, n = 0;
    while (at < b.length) { at += b.readUInt32BE(at); n++; ends.set(at, n); }
    for (let len = 1; len < b.length; len++) {
        const part = b.slice(0, len);
        if (ends.has(len)) { assert.strictEqual(S.decode(part).length, ends.get(len), 'cut at ' + len); }
        else { assert.strictEqual(decodeError(part).code, 'cut', 'cut at ' + len); }
    }
});

t.test('a cut frame names the frame, its offset, and how many bytes arrived', () => {
    const b = bytes('bedrock/converse-stream-text.bin'), first = b.readUInt32BE(0);
    const e = decodeError(b.slice(0, first + 40));
    assert.strictEqual(e.code, 'cut');
    assert.strictEqual(e.frame, 1);
    assert.strictEqual(e.offset, first);
    assert.ok(e.message.indexOf('frame 1 at byte ' + first) === 0, e.message);
    assert.ok(/40 of \d+ bytes/.test(e.message), e.message);
    const p = decodeError(b.slice(0, first + 5));
    assert.ok(p.message.indexOf('inside the prelude (5 of 12 bytes)') > 0, p.message);
});

/* ---- generated fixtures (index.json says what each holds) ---- */
const INDEX = generated();

t.test('generated: index.json lists the fixtures make.py wrote, at their sizes', () => {
    assert.ok(INDEX.length >= 40);
    for (const c of INDEX) { assert.strictEqual(bytes('streams/generated/' + c.file).length, c.size, c.file); }
});

for (const c of INDEX.filter(x => x.frames !== undefined)) {
    t.test('generated ' + c.file + ': ' + c.frames + ' frames, and encode(decode()) gives back its bytes', () => {
        const b = bytes('streams/generated/' + c.file), frames = S.decode(b);
        assert.strictEqual(frames.length, c.frames);
        assert.ok(S.encode(frames).equals(b));
    });
}

for (const c of INDEX.filter(x => x.error)) {
    t.test('generated ' + c.file + ': ' + c.error.code + ' in frame ' + c.error.frame, () => {
        const e = decodeError(bytes('streams/generated/' + c.file));
        assert.strictEqual(e.code, c.error.code, e.message);
        assert.strictEqual(e.frame, c.error.frame, e.message);
        assert.ok(e.message.indexOf('frame ' + c.error.frame + ' at byte ' + e.offset + ': ') === 0, e.message);
        if (c.message) { assert.ok(e.message.indexOf(c.message) >= 0, e.message); }
    });
}

/* ---- every header value type ---- */
function wantValue(h) {
    if (h.bigint !== undefined) { return BigInt(h.bigint); }
    if (h.hex !== undefined) { return Buffer.from(h.hex, 'hex'); }
    if (h.type === 8) { return new Date(h.value); }
    return h.value;
}
for (const file of ['headers-all-types.bin', 'headers-extremes.bin']) {
    const c = INDEX.filter(x => x.file === file)[0];
    t.test('generated ' + file + ': every header decodes to its type and exact value (written by Python, apart from this code)', () => {
        const f = S.decode(bytes('streams/generated/' + file))[0];
        assert.deepStrictEqual(Object.keys(f.headers), c.headers.map(h => h.name));
        for (const h of c.headers) {
            assert.strictEqual(f.types[h.name], h.type, h.name);
            const got = f.headers[h.name], want = wantValue(h);
            if (h.type === 8) { assert.ok(got instanceof Date && got.getTime() === want.getTime(), h.name); }
            else if (h.type === 6) { assert.ok(Buffer.isBuffer(got) && got.equals(want), h.name); }
            else { assert.strictEqual(got, want, h.name + ': ' + String(got)); }
        }
        assert.strictEqual(f.payload.toString('utf8'), c.payload);
    });
    t.test('generated ' + file + ': the module\'s encoder writes the same bytes from the same headers', () => {
        const headers = {}, types = {};
        for (const h of c.headers) { headers[h.name] = wantValue(h); types[h.name] = h.type; }
        assert.ok(S.encode([{ headers, types, payload: c.payload }]).equals(bytes('streams/generated/' + file)));
    });
}

t.test('round trip: frames of every header type, built here, decode to what was encoded', () => {
    const frames = [
        { headers: { ':message-type': 'event', yes: true, no: false, b: -1, s: 1234, i: -123456789, l: 1234567890123, big: BigInt('-9000000000000000000'),
                     raw: Buffer.from([0, 255, 10]), txt: MARKER + ' \u00fc\u00e9', when: new Date(1793954398123), id: '00112233-4455-6677-8899-aabbccddeeff' },
          types: { yes: 0, no: 1, b: 2, s: 3, i: 4, l: 5, big: 5, raw: 6, txt: 7, when: 8, id: 9 }, payload: Buffer.from([1, 2, 3]) },
        { headers: {}, payload: '' },
        { headers: { only: 'one' }, payload: { text: MARKER } }
    ];
    const back = S.decode(S.encode(frames));
    assert.strictEqual(back.length, 3);
    const h = back[0].headers;
    assert.strictEqual(h.yes, true); assert.strictEqual(h.no, false); assert.strictEqual(h.b, -1); assert.strictEqual(h.s, 1234);
    assert.strictEqual(h.i, -123456789); assert.strictEqual(h.l, 1234567890123); assert.strictEqual(h.big, BigInt('-9000000000000000000'));
    assert.ok(h.raw.equals(Buffer.from([0, 255, 10]))); assert.strictEqual(h.txt, MARKER + ' \u00fc\u00e9');
    assert.strictEqual(h.when.getTime(), 1793954398123); assert.strictEqual(h.id, '00112233-4455-6677-8899-aabbccddeeff');
    assert.deepStrictEqual(back[0].types, { ':message-type': 7, yes: 0, no: 1, b: 2, s: 3, i: 4, l: 5, big: 5, raw: 6, txt: 7, when: 8, id: 9 });
    assert.ok(back[0].payload.equals(Buffer.from([1, 2, 3])));
    assert.deepStrictEqual(back[1].headers, {});
    assert.strictEqual(back[1].payload.length, 0);
    assert.deepStrictEqual(JSON.parse(back[2].payload.toString()), { text: MARKER });
    // and the decoded frames encode to the same bytes again
    assert.ok(S.encode(back).equals(S.encode(frames)));
});

t.test('types a frame doesn\'t name are inferred: boolean, string, bytes, Date, int32, long, BigInt', () => {
    const f = S.decode(S.encode([{ headers: { a: true, b: false, c: 'x', d: Buffer.from('y'), e: new Date(0), f: 7, g: -2147483648, h: 2147483648, k: BigInt(5) } }]))[0];
    assert.deepStrictEqual(f.types, { a: 0, b: 1, c: 7, d: 6, e: 8, f: 4, g: 4, h: 5, k: 5 });
    assert.strictEqual(f.headers.h, 2147483648);
    assert.strictEqual(f.headers.k, 5);                                  // a small long reads back as a number
});

t.test('type names work as well as codes; a UUID may be written as 32 hex digits or 16 bytes', () => {
    const id = Buffer.from('a1b2c3d4e5f647898abcdef012345678', 'hex');
    const f = S.decode(S.encode([{ headers: { u1: 'a1b2c3d4e5f647898abcdef012345678', u2: id, n: 3, t: 1000, s: 'z', y: true },
                                    types: { u1: 'uuid', u2: 'uuid', n: 'short', t: 'timestamp', s: 'string', y: 'boolean' } }]))[0];
    assert.strictEqual(f.headers.u1, 'a1b2c3d4-e5f6-4789-8abc-def012345678');
    assert.strictEqual(f.headers.u2, f.headers.u1);
    assert.deepStrictEqual(f.types, { u1: 9, u2: 9, n: 3, t: 8, s: 7, y: 0 });
});

t.test('header order on the wire is kept in both directions', () => {
    const names = ['zeta', ':message-type', 'alpha', ':event-type', 'mid'];
    const headers = {};
    for (const n of names) { headers[n] = 'v-' + n; }
    const b = S.encode([{ headers, payload: '' }]);
    assert.deepStrictEqual(Object.keys(S.decode(b)[0].headers), names);
});

t.test('the payload is exactly the bytes between the headers and the message CRC', () => {
    const hb = strHeader(':message-type', 'event'), payload = Buffer.from('{"text":"' + MARKER + '"}');
    const f = S.decode(rawFrame(hb, payload))[0];
    assert.ok(f.payload.equals(payload));
});

t.test('a header named __proto__ is an own member and leaves the prototype alone', () => {
    const f = S.decode(rawFrame(Buffer.concat([strHeader('__proto__', 'x'), strHeader(':message-type', 'event')]), ''))[0];
    assert.ok(Object.prototype.hasOwnProperty.call(f.headers, '__proto__'));
    assert.strictEqual(Object.getOwnPropertyDescriptor(f.headers, '__proto__').value, 'x');
    assert.strictEqual(Object.getPrototypeOf(f.headers), Object.prototype);
    assert.strictEqual(Object.getOwnPropertyDescriptor(f.types, '__proto__').value, 7);
    assert.strictEqual(({}).x, undefined);
    // and it encodes back to the same bytes
    assert.ok(S.encode([f]).equals(rawFrame(Buffer.concat([strHeader('__proto__', 'x'), strHeader(':message-type', 'event')]), '')));
});

t.test('a timestamp outside the Date range is a header error', () => {
    const v = Buffer.alloc(8); v.writeBigInt64BE(BigInt('4000000000000000000'), 0);
    const hb = Buffer.concat([Buffer.from([2]), Buffer.from('ts'), Buffer.from([8]), v]);
    const e = decodeError(rawFrame(hb, ''));
    assert.strictEqual(e.code, 'header');
    assert.ok(e.message.indexOf('timestamp is out of range') > 0, e.message);
});

t.test('a header name with bytes that are not UTF-8 is a header error', () => {
    const e = decodeError(rawFrame(Buffer.from([2, 0xC3, 0x28, 0]), ''));
    assert.strictEqual(e.code, 'header');
    assert.ok(e.message.indexOf('name is not UTF-8') > 0, e.message);
});

t.test('no bytes: no frames', () => {
    assert.deepStrictEqual(S.decode(Buffer.alloc(0)), []);
});

t.test('a Uint8Array view decodes like the Buffer', () => {
    const b = bytes('bedrock/converse-stream-tool.bin');
    const pad = new Uint8Array(b.length + 7);
    pad.set(b, 3);
    const frames = S.decode(new Uint8Array(pad.buffer, 3, b.length));
    assert.strictEqual(frames.length, 6);
    assert.ok(S.encode(frames).equals(b));
});

t.test('decode refuses text and other non-bytes with code input', () => {
    for (const bad of ['text', null, undefined, 12, {}, []]) {
        assert.throws(() => S.decode(bad), e => e.code === 'input', JSON.stringify(bad));
    }
});

t.test('encode refuses what no frame can hold, with a message that names the frame and the header', () => {
    const cases = [
        [[{ headers: { '': 'x' } }], /a name is 1 to 255 bytes/],
        [[{ headers: { ['n'.repeat(256)]: 'x' } }], /a name is 1 to 255 bytes/],
        [[{ headers: { s: 'x'.repeat(65536) } }], /at most 65535 bytes/],
        [[{ headers: { b: 128 }, types: { b: 2 } }], /from -128 to 127/],
        [[{ headers: { b: 1.5 }, types: { b: 2 } }], /from -128 to 127/],
        [[{ headers: { s: -32769 }, types: { s: 3 } }], /from -32768 to 32767/],
        [[{ headers: { i: 2147483648 }, types: { i: 4 } }], /from -2147483648 to 2147483647/],
        [[{ headers: { l: 2 ** 60 }, types: { l: 5 } }], /a long needs a whole number/],
        [[{ headers: { l: BigInt(2) ** BigInt(63) } }], /a long holds 64 bits/],
        [[{ headers: { u: 'not-a-uuid' }, types: { u: 9 } }], /a UUID needs 16 bytes or 32 hex digits/],
        [[{ headers: { t: 1.5 }, types: { t: 8 } }], /a timestamp is a Date or whole milliseconds/],
        [[{ headers: { t: new Date(NaN) }, types: { t: 8 } }], /a timestamp is a Date or whole milliseconds/],
        [[{ headers: { x: true }, types: { x: 1 } }], /type 1 does not hold true/],
        [[{ headers: { x: 'yes' }, types: { x: 0 } }], /a boolean header holds true or false/],
        [[{ headers: { x: 'y' }, types: { x: 'float' } }], /unknown type float/],
        [[{ headers: { x: 'y' }, types: { x: 10 } }], /unknown type 10/],
        [[{ headers: { x: 1.5 } }], /no header type holds this value/],
        [[{ headers: { x: {} } }], /no header type holds this value/],
        [[{ headers: { x: 'text' }, types: { x: 6 } }], /a byte array header holds bytes/],
        [[{ headers: { x: 5 }, types: { x: 7 } }], /a string header holds text/],
        [[{ headers: {}, payload: 42 }], /a payload is bytes, text or a JSON value/],
        [['not a frame'], /frame 0 is not an object/],
        ['not a list', /encode takes a list of frames/]
    ];
    for (const [arg, re] of cases) { assert.throws(() => S.encode(arg), re, String(re)); }
    assert.throws(() => S.encode([{ headers: {} }, { headers: { b: 300 }, types: { b: 2 } }]), /^Error: frame 1, header b:/);
});

t.test('a 16 MiB payload is above the limit for one frame; just below it encodes and decodes', () => {
    assert.throws(() => S.encode([{ headers: {}, payload: Buffer.alloc(16 * 1024 * 1024) }]), /above the 16 MiB limit/);
    const big = Buffer.alloc(16 * 1024 * 1024 - 16, 0x41);
    const frames = S.decode(S.encode([{ headers: {}, payload: big }]));
    assert.strictEqual(frames[0].payload.length, big.length);
});

module.exports = t.cases;
