'use strict';
/* CRC32: the module's own (IEEE polynomial, reflected, as zlib) against zlib.crc32 and the standard check value. */
const { S, assert, zlib, suite, bytes, rng } = require('./_lib');
const t = suite();

t.test('the check value: CRC32 of "123456789" is 0xCBF43926', () => {
    assert.strictEqual(S.crc32(Buffer.from('123456789', 'ascii')), 0xCBF43926);
});

t.test('no bytes: 0', () => {
    assert.strictEqual(S.crc32(Buffer.alloc(0)), 0);
});

t.test('every single byte value matches zlib.crc32', () => {
    for (let v = 0; v < 256; v++) { assert.strictEqual(S.crc32(Buffer.from([v])), zlib.crc32(Buffer.from([v])), 'byte ' + v); }
});

t.test('400 seeded random buffers of 0 to 5000 bytes match zlib.crc32', () => {
    const r = rng(7);
    for (let i = 0; i < 400; i++) {
        const b = Buffer.alloc(Math.floor(r() * 5001));
        for (let j = 0; j < b.length; j++) { b[j] = Math.floor(r() * 256); }
        assert.strictEqual(S.crc32(b), zlib.crc32(b), 'buffer ' + i + ' of ' + b.length + ' bytes');
    }
});

t.test('the result is an unsigned 32-bit number, also when its top bit is set', () => {
    const b = Buffer.from('AIRSIBM-MARKER');
    const c = S.crc32(b);
    assert.ok(Number.isInteger(c) && c >= 0 && c <= 0xFFFFFFFF);
    // find a buffer whose CRC has the top bit set, so the >>> 0 step is exercised
    let n = 0, hit = null;
    while (hit === null) { const x = Buffer.from('AIRSIBM-MARKER ' + n++); if (zlib.crc32(x) >= 0x80000000) { hit = x; } }
    assert.strictEqual(S.crc32(hit), zlib.crc32(hit));
});

t.test('a range (start, end) is the CRC32 of that slice', () => {
    const b = Buffer.from('AIRSIBM-MARKER and the test card 4111 1111 1111 1111');
    assert.strictEqual(S.crc32(b, 8, 30), zlib.crc32(b.slice(8, 30)));
    assert.strictEqual(S.crc32(b, 0, 0), 0);
    assert.strictEqual(S.crc32(b, 5), zlib.crc32(b.slice(5)));
});

t.test('a string is read as its UTF-8 bytes, as zlib.crc32 reads it', () => {
    const s = 'AIRSIBM-MARKER café × 中文';
    assert.strictEqual(S.crc32(s), zlib.crc32(s));
    assert.strictEqual(S.crc32(s), zlib.crc32(Buffer.from(s, 'utf8')));
});

t.test('a Uint8Array that is not a Buffer is read as its bytes, view offsets included', () => {
    const big = new Uint8Array([9, 9, 1, 2, 3, 4, 5, 9]);
    const view = new Uint8Array(big.buffer, 2, 5);
    assert.strictEqual(S.crc32(view), zlib.crc32(Buffer.from([1, 2, 3, 4, 5])));
});

t.test('a 4 MiB buffer matches zlib.crc32', () => {
    const b = Buffer.alloc(4 * 1024 * 1024);
    for (let i = 0; i < b.length; i++) { b[i] = (i * 31 + 7) & 255; }
    assert.strictEqual(S.crc32(b), zlib.crc32(b));
});

t.test('the CRCs stored in every real Bedrock frame are the CRC32 of its bytes', () => {
    for (const f of ['converse-stream-text', 'converse-stream-tool', 'invoke-stream-text', 'invoke-stream-tool']) {
        const b = bytes('bedrock/' + f + '.bin');
        let at = 0, frames = 0;
        while (at < b.length) {
            const total = b.readUInt32BE(at);
            assert.strictEqual(b.readUInt32BE(at + 8), S.crc32(b, at, at + 8), f + ' frame ' + frames + ' prelude');
            assert.strictEqual(b.readUInt32BE(at + total - 4), S.crc32(b.slice(at, at + total - 4)), f + ' frame ' + frames + ' message');
            at += total;
            frames++;
        }
        assert.strictEqual(at, b.length);
    }
});

t.test('anything but bytes or text is refused with code input', () => {
    for (const bad of [123, null, undefined, {}, [1, 2]]) {
        assert.throws(() => S.crc32(bad), e => e.code === 'input', JSON.stringify(bad));
    }
});

module.exports = t.cases;
