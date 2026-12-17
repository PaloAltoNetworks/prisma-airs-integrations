'use strict';
/*
 * Strict mode and frozen built-in prototypes. The core begins with 'use strict'; uses no eval,
 * no new Function and no globalThis; and reads the same with GatewayScript's frozen prototypes as without: a battery of
 * bodies whose members are named like Object.prototype's (constructor, toString, ...) runs in this process and in a child
 * process that freezes the prototypes before loading the core, and both runs must give the same results.
 */
const fs = require('fs');
const path = require('path');
const childProcess = require('child_process');
const L = require('./_lib');
const { test, ok, eq, has } = L;
const F = require('./_frozen');

const FILE = process.env.AIRS_CORE_PATH || path.join(__dirname, '..', '..', 'src', 'gatewayscript', 'airs-core.js');
const SOURCE = fs.readFileSync(FILE, 'utf8');
// The source without its comments and string literals, so a word in a comment or a message doesn't count.
const CODE = SOURCE.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '').replace(/'(?:[^'\\\n]|\\.)*'/g, "''").replace(/"(?:[^"\\\n]|\\.)*"/g, '""');

test('the core\'s first line is \'use strict\'; (the directive comes before anything else)', function () {
    ok(SOURCE.indexOf("'use strict';") === 0, 'the file starts with ' + JSON.stringify(SOURCE.slice(0, 30)));
});
test('the core holds no eval, no new Function, no Function constructor call and no globalThis', function () {
    [/\beval\s*\(/, /\bnew\s+Function\b/, /(^|[^.\w$])Function\s*\(/, /\bglobalThis\b/, /\bwith\s*\(/].forEach(function (re) { ok(!re.test(CODE), 'the code matches ' + re); });
});
test('the core runs in strict mode: a function in it has no this when called plainly', function () {
    const vm = require('vm');
    const sandbox = { module: { exports: {} }, Buffer: Buffer };
    sandbox.exports = sandbox.module.exports;
    vm.runInNewContext(SOURCE + '\n;module.exports.__strictProbe = (function () { return this === undefined; })();', sandbox);
    eq(sandbox.module.exports.__strictProbe, true);
});

const here = F.battery(L.core);
test('The battery reads members named like Object.prototype\'s as ordinary members (in this process)', function () {
    here.forEach(function (r) { ok(!r.threw, r.name + ' threw: ' + r.threw); });
    const byName = function (n) { return here.filter(function (r) { return r.name.indexOf(n) === 0; })[0]; };
    has(byName('chat: odd').request.scans[0], 'AIRSIBM-MARKER constructor');
    has(byName('chat: a card').request.message, 'Card data');
    eq(JSON.parse(byName('gemini:').response.scans[0]).contents[0].response, 'a\nb');
    eq(byName('a body with a member named __proto__').request.kind, 'refused');
    eq(byName('a duplicate key').request.kind, 'refused');
    eq(byName('a key named twice by letter case').request.kind, 'refused');
    eq(byName('a lone case variant').request.kind, 'refused');
    has(byName('a lone case variant').request.message, 'a member name differs only in letter case: Content');
    eq(byName('a reply holding a lone case variant').response.kind, 'refused');
    has(byName('a reply holding a lone case variant').response.message, 'a member name differs only in letter case: Content');
    eq(JSON.parse(byName('invoke: a masked').request.masked).messages[0].content, 'Card XXXXXXXXXXXXXXXXXXX');
});
test('with every built-in prototype frozen (a child process), the battery gives the same results, and nothing throws', function () {
    const run = childProcess.spawnSync(process.execPath, [path.join(__dirname, '_frozen.js'), FILE], { encoding: 'utf8', timeout: 60000 });
    eq(run.status, 0, 'the child process exited with ' + run.status + ': ' + L.clip(run.stderr));
    const out = JSON.parse(run.stdout);
    eq(out.frozen, true, 'the prototypes were frozen');
    out.results.forEach(function (r, i) {
        ok(!r.threw, r.name + ' threw with frozen prototypes: ' + r.threw);
        eq(r, here[i], r.name);
    });
    eq(out.results.length, here.length);
});
