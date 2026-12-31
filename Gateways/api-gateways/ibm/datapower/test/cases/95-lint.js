'use strict';
/*
 * Static checks of every script in src/gatewayscript (strict mode, L2): 'use strict' first; no eval, no
 * new Function, no globalThis; nothing past ES2020 (L2 measured up to ?. and ??); the glue's module paths as constants
 * at the top; one session.output.write call site per glue script; no session.reject, no var://context/ name, and no
 * script that names the key's header. Comments and string contents are left out before the code is checked.
 */
const fs = require('fs');
const path = require('path');
const L = require('./_lib');
const { t, ok, eq } = L;

const SCRIPTS = ['airs-core.js', 'airs-streams.js', 'airs-request.js', 'airs-response.js', 'airs-error.js'];
const GLUE = ['airs-request.js', 'airs-response.js', 'airs-error.js'];
function source(name) { return fs.readFileSync(path.join(L.DP.SRC, name), 'utf8'); }

/* The code with comments, strings, template text and regular expressions blanked out, and the strings apart. */
function split(src) {
    let code = '', i = 0, last = '';
    const strings = [];
    const n = src.length;
    // A slash starts a regular expression where an expression may start.
    function regexAllowed() {
        const tail = code.replace(/\s+$/, '');
        if (tail === '') { return true; }
        const ch = tail.charAt(tail.length - 1);
        if ('(,=:[!&|?{};+-*%<>~^'.indexOf(ch) >= 0) { return true; }
        return /(^|[^A-Za-z0-9_$])(return|typeof|case|in|of|new|delete|void|throw|else|do)$/.test(tail);
    }
    while (i < n) {
        const c = src.charAt(i), d = src.charAt(i + 1);
        if (c === '/' && d === '/') { while (i < n && src.charAt(i) !== '\n') { i++; } code += ' '; continue; }
        if (c === '/' && d === '*') { const e = src.indexOf('*/', i + 2); i = e < 0 ? n : e + 2; code += ' '; continue; }
        if (c === '"' || c === "'") {
            let j = i + 1, s = '';
            while (j < n && src.charAt(j) !== c) { if (src.charAt(j) === '\\') { s += src.charAt(j) + src.charAt(j + 1); j += 2; continue; } s += src.charAt(j); j++; }
            strings.push(s); code += '""'; i = j + 1; continue;
        }
        if (c === '`') {
            // Template text is blanked; the code inside ${...} is kept.
            let j = i + 1, s = '';
            code += '`';
            while (j < n && src.charAt(j) !== '`') {
                if (src.charAt(j) === '\\') { j += 2; continue; }
                if (src.charAt(j) === '$' && src.charAt(j + 1) === '{') {
                    let depth = 1, k = j + 2;
                    while (k < n && depth) { if (src.charAt(k) === '{') { depth++; } else if (src.charAt(k) === '}') { depth--; } k++; }
                    code += ' ' + split(src.slice(j + 2, k - 1)).code + ' ';
                    j = k; continue;
                }
                s += src.charAt(j); j++;
            }
            strings.push(s); code += '`'; i = j + 1; continue;
        }
        if (c === '/' && regexAllowed()) {
            let j = i + 1, inClass = false;
            while (j < n) {
                const x = src.charAt(j);
                if (x === '\\') { j += 2; continue; }
                if (x === '[') { inClass = true; } else if (x === ']') { inClass = false; } else if (x === '/' && !inClass) { break; } else if (x === '\n') { break; }
                j++;
            }
            j++;
            while (j < n && /[a-z]/.test(src.charAt(j))) { j++; }
            code += ' /re/ '; i = j; continue;
        }
        code += c; last = c; i++;
    }
    return { code: code, strings: strings, last: last };
}
const parts = {};
SCRIPTS.forEach(function (s) { parts[s] = split(source(s)); });
function each(names, fn) { names.forEach(function (n) { fn(n, parts[n], source(n)); }); }

const cases = [
    t('Every script\'s first statement is \'use strict\'', async function () {
        each(SCRIPTS, function (n, p, src) {
            const head = src.replace(/^(\s+|\/\/[^\n]*\n|\/\*[\s\S]*?\*\/)*/, '');
            ok(/^'use strict';/.test(head), n + ' does not begin with \'use strict\'');
        });
    }),
    t('No script uses eval, new Function or globalThis', async function () {
        each(SCRIPTS, function (n, p) {
            ok(!/\beval\s*\(/.test(p.code), n + ': eval');
            ok(!/\bnew\s+Function\b/.test(p.code) && !/(^|[^.\w$])Function\s*\(/.test(p.code), n + ': new Function');
            ok(!/\bglobalThis\b/.test(p.code), n + ': globalThis');
        });
    }),
    t('The lint itself sees code, not comments or strings: a planted eval is caught, a quoted one is not', async function () {
        ok(/\beval\s*\(/.test(split("const x = 1; eval('1');").code), 'a planted eval was missed');
        ok(!/\beval\s*\(/.test(split("// eval(1)\nconst s = 'eval(1)'; /* eval(2) */ const r = /eval\\(/;").code), 'a comment, string or regex was read as code');
        ok(/\bglobalThis\b/.test(split('const g = `${globalThis.x}`;').code), 'code inside a template was missed');
    }),
    t('What the checks read is real code: each script, comments and strings blanked, still compiles', async function () {
        const vm = require('vm');
        each(SCRIPTS, function (n, p) {
            let error = null;
            try { new vm.Script('(function (session, require, console, module, exports, Buffer) {' + p.code + '\n})'); } catch (e) { error = e.message; }
            eq(error, null, n);
        });
    }),
    t('Nothing past ES2020 (L2): no logical assignment, numeric separators, optional catch binding, .at(), Object.hasOwn, replaceAll, private fields', async function () {
        each(SCRIPTS, function (n, p) {
            [[/\?\?=|\|\|=|&&=/, 'logical assignment'], [/\b\d+_\d+/, 'a numeric separator'], [/\bcatch\s*\{/, 'catch with no binding'], [/\.at\s*\(/, '.at()'],
             [/\bObject\.hasOwn\s*\(/, 'Object.hasOwn'], [/\.replaceAll\s*\(/, 'replaceAll'], [/(^|[^\w$])#[A-Za-z_]/, 'a private field'], [/\bstatic\s*\{/, 'a static block']].forEach(function (rule) {
                ok(!rule[0].test(p.code), n + ': ' + rule[1]);
            });
        });
    }),
    t('The glue loads its modules through path constants at the top: local:///airs/airs-core.js and local:///airs/airs-streams.js', async function () {
        each(GLUE, function (n, p, src) {
            const coreAt = src.indexOf("const CORE_PATH = 'local:///airs/airs-core.js';"), streamsAt = src.indexOf("const STREAMS_PATH = 'local:///airs/airs-streams.js';");
            ok(coreAt > 0 && streamsAt > 0, n + ': the path constants');
            ok(coreAt < src.indexOf('require(') && streamsAt < src.indexOf('require('), n + ': the constants come after a require');
            ok(/require\(CORE_PATH\)/.test(src) && /require\(STREAMS_PATH\)/.test(src), n + ': the constants are not what it requires');
            eq(p.strings.filter(function (s) { return /^local:\/\/\/airs\/airs-(core|streams)\.js$/.test(s); }).length, 2, n + ': a module path written twice');
        });
    }),
    t('Each glue script calls session.output.write in one place (one write per leg), and never session.reject', async function () {
        each(GLUE, function (n, p) {
            eq((p.code.match(/session\.output\.write\s*\(/g) || []).length, 1, n + ': write call sites');
            ok(!/session\.reject\b/.test(p.code), n + ': session.reject');
        });
    }),
    t('No script names a var://context/ variable (L7: not available here) or the key\'s header', async function () {
        each(SCRIPTS, function (n, p) {
            ok(!p.strings.some(function (s) { return /^var:\/\/context\//.test(s); }), n + ': var://context/');
            ok(!p.strings.some(function (s) { return /x-pan-token/i.test(s); }) && !/x-pan-token/i.test(p.code), n + ': the key\'s header');
        });
    }),
    t('The glue requires only GatewayScript\'s modules and its own local:///airs/ ones; the core and streams require nothing', async function () {
        each(GLUE, function (n, p, src) {
            const reqs = (src.match(/require\(([^)]*)\)/g) || []).map(function (x) { return x.slice(8, -1); });
            reqs.forEach(function (r) { ok(["'header-metadata'", "'service-metadata'", "'urlopen'", "'fs'", 'CORE_PATH', 'STREAMS_PATH'].indexOf(r) >= 0, n + ': requires ' + r); });
        });
        ['airs-core.js', 'airs-streams.js'].forEach(function (n) { ok(!/\brequire\s*\(/.test(parts[n].code), n + ' requires a module'); });
    }),
    t('The service variables the glue reads: the measured ones (L7), and two with a fallback (global-transaction-id, error-code)', async function () {
        const measured = ['var://service/URI', 'var://service/protocol-method', 'var://service/transaction-id', 'var://service/processor-name'];
        // error-protocol-reason-phrase: set in a try, so DataPower's own phrase stays if the name is refused
        const withFallback = ['var://service/global-transaction-id', 'var://service/error-code', 'var://service/error-protocol-response',
                              'var://service/error-protocol-reason-phrase'];
        each(GLUE, function (n, p) {
            p.strings.filter(function (s) { return /^var:\/\//.test(s); }).forEach(function (v) { ok(measured.indexOf(v) >= 0 || withFallback.indexOf(v) >= 0, n + ': ' + v); });
        });
    })
];

// The splitter, for a look at what the checks read (node -e "require('./test/cases/95-lint.js').split(...)").
Object.defineProperty(cases, 'split', { value: split });
module.exports = cases;
