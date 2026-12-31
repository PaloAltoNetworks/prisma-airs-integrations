#!/usr/bin/env node
'use strict';
/*
 * The airs-core unit suite: runs every *.test.js in this folder, with plain Node (no packages, no network).
 *   node test/core/run.js              every case
 *   node test/core/run.js --file x     the cases of x.test.js only
 *   node test/core/run.js --grep words the cases whose name holds these words
 * The last line reads "core: N pass, M fail".
 */
const fs = require('fs');
const path = require('path');
const lib = require('./_lib');

const args = process.argv.slice(2);
const onlyFile = args.indexOf('--file') >= 0 ? args[args.indexOf('--file') + 1] : null;
const grep = args.indexOf('--grep') >= 0 ? args[args.indexOf('--grep') + 1] : null;
const verbose = args.indexOf('--verbose') >= 0;

const files = fs.readdirSync(__dirname).filter(function (f) { return /\.test\.js$/.test(f); }).sort()
    .filter(function (f) { return !onlyFile || f === onlyFile || f === onlyFile + '.test.js'; });
files.forEach(function (f) { lib.setFile(f); require(path.join(__dirname, f)); });

let pass = 0, fail = 0;
lib.tests.forEach(function (t) {
    if (grep && t.name.indexOf(grep) === -1) { return; }
    let error = null;
    try { t.fn(); } catch (e) { error = e; }
    if (error === null) { pass++; if (verbose) { console.log('PASS ' + t.file + '  ' + t.name); } return; }
    fail++;
    console.log('FAIL ' + t.file + '  ' + t.name + '\n       ' + (error instanceof lib.Failure ? error.message : 'error: ' + (error && error.stack || error)));
});
console.log('\ncore: ' + pass + ' pass, ' + fail + ' fail');
process.exit(fail ? 1 : 0);
