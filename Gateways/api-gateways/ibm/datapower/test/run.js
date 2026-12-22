#!/usr/bin/env node
'use strict';
/*
 * The offline suite: the core's unit cases (test/core), the stream cases (test/streams) and the glue cases
 * (test/cases/*.js, run through test/harness/datapower.js). Plain Node, no packages, no network.
 *   node test/run.js                  every suite, each in its own process; one line per suite, then the total
 *   node test/run.js --suite glue     the glue cases only, in this process (the harness freezes the built-in prototypes)
 *   node test/run.js --suite glue --grep words    the glue cases whose file or name holds these words
 *   node test/run.js --suite glue --verbose       also names each glue case that passes
 * Each suite prints "<suite>: N pass, M fail" as its last line; the exit code is 1 when any case fails.
 */
const path = require('path');
const fs = require('fs');

const args = process.argv.slice(2);
function arg(name) { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; }

/* ---- the glue cases, in this process ------------------------------------------------------------------------------ */
async function glue() {
    require('./harness/datapower');                                  // first: it freezes the prototypes before any script loads
    const grep = arg('--grep'), verbose = args.indexOf('--verbose') >= 0;
    const dir = path.join(__dirname, 'cases');
    const files = fs.readdirSync(dir).filter(function (f) { return /\.js$/.test(f) && f.charAt(0) !== '_'; }).sort();
    let pass = 0, fail = 0;
    for (const f of files) {
        let cases;
        try { cases = require(path.join(dir, f)); } catch (e) {
            fail++;
            console.log('FAIL ' + f + ': the file does not load\n       ' + String(e && e.stack || e).split('\n').slice(0, 4).join('\n       '));
            continue;
        }
        for (const c of cases) {
            if (grep && (f + ' ' + c.name).indexOf(grep) < 0) { continue; }
            try {
                await c.fn();
                pass++;
                if (verbose) { console.log('PASS ' + f + '  ' + c.name); }
            } catch (e) {
                fail++;
                const msg = e && e.name === 'CaseFailure' ? e.message : String(e && e.stack || e).split('\n').slice(0, 6).join('\n       ');
                console.log('FAIL ' + f + '  ' + c.name + '\n       ' + msg);
            }
        }
    }
    console.log('glue: ' + pass + ' pass, ' + fail + ' fail');
    return fail;
}

/* ---- every suite, each in its own process ------------------------------------------------------------------------- */
function all() {
    const child = require('child_process');
    const suites = [
        { name: 'core', argv: [path.join(__dirname, 'core', 'run.js')] },
        { name: 'streams', argv: [path.join(__dirname, 'streams', 'run.js')] },
        { name: 'glue', argv: [path.join(__dirname, 'run.js'), '--suite', 'glue'] }
    ];
    let pass = 0, fail = 0;
    const lines = [];
    suites.forEach(function (s) {
        const r = child.spawnSync(process.execPath, s.argv, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
        const out = String(r.stdout || '') + String(r.stderr || '');
        const m = /(\w+): (\d+) pass, (\d+) fail\s*$/.exec(out.trim());
        if (!m) {
            fail++;
            lines.push(s.name + ': did not finish (exit ' + r.status + ')');
            console.log(out.split('\n').slice(-20).join('\n'));
            return;
        }
        pass += parseInt(m[2], 10); fail += parseInt(m[3], 10);
        if (parseInt(m[3], 10) > 0 || r.status !== 0) {
            out.split('\n').filter(function (l) { return /^FAIL /.test(l) || /^ {5,}/.test(l); }).forEach(function (l) { console.log(l); });
        }
        lines.push(s.name + ': ' + m[2] + ' pass, ' + m[3] + ' fail');
    });
    lines.forEach(function (l) { console.log(l); });
    console.log('total: ' + pass + ' pass, ' + fail + ' fail');
    return fail;
}

if (arg('--suite') === 'glue') {
    glue().then(function (f) { process.exitCode = f ? 1 : 0; }, function (e) { console.log('glue: the runner failed: ' + (e && e.stack || e)); process.exitCode = 1; });
} else if (arg('--suite')) {
    console.log('unknown suite: ' + arg('--suite') + ' (core and streams run with node test/core/run.js and node test/streams/run.js)');
    process.exitCode = 2;
} else {
    process.exitCode = all() ? 1 : 0;
}
