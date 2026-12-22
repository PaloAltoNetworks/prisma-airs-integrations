#!/usr/bin/env node
'use strict';
/*
 * The stream suite: runs every *.test.js beside this file, in name order, and prints "streams: N pass, M fail".
 *   node test/streams/run.js            every case
 *   node test/streams/run.js <text>     only the cases whose file name or title holds <text>
 *   node test/streams/run.js -v         also names each case that passes
 * Plain Node, no packages. The exit code is 1 when a case fails.
 */
const fs = require('fs');
const path = require('path');

const args = process.argv.slice(2);
const verbose = args.indexOf('-v') >= 0;
const filter = args.filter(a => a !== '-v')[0] || '';
let pass = 0, fail = 0;

for (const file of fs.readdirSync(__dirname).filter(f => f.endsWith('.test.js')).sort()) {
    let cases;
    try { cases = require(path.join(__dirname, file)); } catch (e) {
        fail++;
        console.log('FAIL ' + file + ': the file does not load\n     ' + String(e && e.stack || e).split('\n').join('\n     '));
        continue;
    }
    for (const c of cases) {
        if (filter && (file + ' ' + c.name).indexOf(filter) < 0) { continue; }
        try {
            c.fn();
            pass++;
            if (verbose) { console.log('pass ' + file + ': ' + c.name); }
        } catch (e) {
            fail++;
            console.log('FAIL ' + file + ': ' + c.name + '\n     ' + String(e && e.message || e).split('\n').join('\n     '));
        }
    }
}
console.log('streams: ' + pass + ' pass, ' + fail + ' fail');
process.exitCode = fail ? 1 : 0;
