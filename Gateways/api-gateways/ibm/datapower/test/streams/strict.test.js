'use strict';
/*
 * Strict mode and frozen built-in prototypes. The module begins with 'use strict'; uses no
 * eval, no new Function and no globalThis; and gives the same results with GatewayScript's frozen prototypes as without:
 * a battery of streams whose members are named like Object.prototype's runs here and in a child process that freezes
 * the prototypes before loading the module.
 */
const childProcess = require('child_process');
const { S, assert, fs, path, ROOT, suite } = require('./_lib');
const F = require('./_frozen');
const t = suite();

const FILE = process.env.AIRS_STREAMS || path.join(ROOT, 'src', 'gatewayscript', 'airs-streams.js');
const SOURCE = fs.readFileSync(FILE, 'utf8');
// The source without comments and string literals, so a word in a comment or a message doesn't count.
const CODE = SOURCE.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '').replace(/'(?:[^'\\\n]|\\.)*'/g, "''").replace(/"(?:[^"\\\n]|\\.)*"/g, '""');

t.test('the first line is \'use strict\'; (the directive comes before anything else)', () => {
    assert.strictEqual(SOURCE.indexOf("'use strict';"), 0, 'the file starts with ' + JSON.stringify(SOURCE.slice(0, 30)));
});
t.test('no eval, no new Function, no Function constructor call, no globalThis', () => {
    for (const re of [/\beval\s*\(/, /\bnew\s+Function\b/, /(^|[^.\w$])Function\s*\(/, /\bglobalThis\b/, /\bwith\s*\(/]) { assert.ok(!re.test(CODE), 'the code matches ' + re); }
});
t.test('the module requires nothing and names no Node-only module', () => {
    assert.ok(!/\brequire\s*\(/.test(CODE), 'the code calls require');
    assert.ok(!/\b(zlib|process|__dirname)\b/.test(CODE), 'the code names a Node-only module or global');
});

const here = F.battery(S);
t.test('the battery reads members named like Object.prototype\'s as ordinary members (in this process)', () => {
    for (const r of here) { assert.ok(!r.threw, r.name + ' threw: ' + r.threw); }
    const chat = here[0].value.json;
    assert.strictEqual(chat.choices[0].message.constructor, 'AIRSIBM-MARKER constructor');
    assert.ok(Object.prototype.hasOwnProperty.call(chat.choices[0].message.tool_calls[0], 'toString'));
    assert.strictEqual(here[1].value.json.content[1].input.constructor, 'AIRSIBM-MARKER constructor');
    assert.deepStrictEqual(here[8].value.names, ['constructor', 'toString', ':message-type']);
});
t.test('with every built-in prototype frozen (a child process), the battery gives the same results, and nothing throws', () => {
    const run = childProcess.spawnSync(process.execPath, [path.join(__dirname, '_frozen.js'), FILE], { encoding: 'utf8', timeout: 60000 });
    assert.strictEqual(run.status, 0, 'the child process exited with ' + run.status + ': ' + String(run.stderr).slice(0, 400));
    const out = JSON.parse(run.stdout);
    assert.strictEqual(out.frozen, true);
    assert.strictEqual(out.results.length, here.length);
    out.results.forEach((r, i) => {
        assert.ok(!r.threw, r.name + ' threw with frozen prototypes: ' + r.threw);
        assert.deepStrictEqual(r, here[i], r.name);
    });
});

module.exports = t.cases;
