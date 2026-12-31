'use strict';
/*
 * v3.2: the caller's API key in the two example proxies. JS-AirsClientKey takes it from x-api-key, x-goog-api-key or
 * Authorization: Bearer and hands it to VA-AirsClientKey, Apigee's key check. Apigee's Debug view leaves out a variable whose
 * name begins with private. and shows any other, so the example's own copy of the key has such a name, and the script writes
 * nothing else (V32S-S1). The key is also in the header it came in, and Apigee's VerifyAPIKey keeps it under three names and
 * the app's secret under one, none of them private. (VERIFICATION.md, L31): the README's Debug mask must list exactly those,
 * wherever the script looks for a key (V32S-S2). V32S-S1g pins what the script did before: the order of the headers, the
 * header removed, and nothing but an empty text for VA-AirsClientKey to refuse without a key.
 * Each case reads the examples' own files and runs their script on a stand-in for Apigee's context. Like V32G-G4, each case
 * also runs one allowed request leg through the SharedFlow, which the runner expects of every case.
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const S = require('./_shapes');
const R = require('../harness/replies');
const X = require('../harness/xml');

const ROOT = path.join(__dirname, '..', '..');
const KEY = 'made-up-key-for-unit-tests', OTHER = 'another-made-up-key';
const HEADER = 'request.header.';

// Two layouts: the published folder, and the lab's working copy.
function first(paths) { for (var i = 0; i < paths.length; i++) { if (fs.existsSync(paths[i])) { return paths[i]; } } return paths[0]; }
function exampleDir(name) { return first([path.join(ROOT, 'examples', name, 'apiproxy'), path.join(ROOT, 'src', 'examples', name, 'apiproxy')]); }
function policy(example, name) { return X.parse(fs.readFileSync(path.join(exampleDir(example), 'policies', name + '.xml'), 'utf8')); }
function script(example) {
    var url = X.text(X.kid(policy(example, 'JS-AirsClientKey'), 'ResourceURL'));
    return fs.readFileSync(path.join(exampleDir(example), 'resources', 'jsc', url.replace('jsc://', '')), 'utf8');
}
function keyRef(example) { return X.kid(policy(example, 'VA-AirsClientKey'), 'APIKey').attrs.ref; }

/* Runs the example's script on a request with these headers. Returns what it wrote, the headers it left, and the names it
   asked for. Apigee finds a header whatever its letter case, and an absent one reads null. */
function run(example, headers) {
    var h = {}, set = {}, asked = [];
    Object.keys(headers).forEach(function (k) { h[k.toLowerCase()] = headers[k]; });
    function header(n) { return n.indexOf(HEADER) === 0 ? n.slice(HEADER.length).toLowerCase() : null; }
    vm.runInNewContext(script(example), { context: {
        getVariable: function (n) {
            var k = header(n), from = k === null ? set : h, name = k === null ? n : k;
            if (asked.indexOf(n) < 0) { asked.push(n); }
            return Object.prototype.hasOwnProperty.call(from, name) ? from[name] : null;
        },
        setVariable: function (n, v) { var k = header(n); if (k === null) { set[n] = v; } else { h[k] = v; } },
        removeVariable: function (n) { var k = header(n); if (k === null) { delete set[n]; } else { delete h[k]; } }
    } });
    return { set: set, left: Object.keys(h).sort(), asked: asked };
}

/* The names the script wrote this text to, whole or inside something longer. */
function holders(set, text) { return Object.keys(set).filter(function (n) { return String(set[n]).indexOf(text) >= 0; }); }

/* Every variable the script looks for a key in: what it asks for on a call that carries none. */
function keySources(example) { return run(example, {}).asked; }

/* The names in the README's Debug mask: the one {"variables": [...]} in it. */
function maskNames() {
    var t = fs.readFileSync(first([path.join(ROOT, 'README.md'), path.join(ROOT, 'package', 'README.md')]), 'utf8');
    var all = t.match(/\{"variables": \[[^\]]*\]\}/g) || [];
    if (all.length !== 1) { throw new Error('the README must hold one Debug mask, {"variables": [...]}; it holds ' + all.length); }
    return JSON.parse(all[0]).variables;
}

function leg() {
    return Object.assign(S.chat([{ role: 'user', content: 'What is the capital of France?' }]), { legs: ['request'], airs: R.answers('allow-prompt') });
}

function privateCopy(example) {
    var ref = keyRef(example), bad = [];
    [{ 'x-api-key': KEY }, { 'x-goog-api-key': KEY }, { Authorization: 'Bearer ' + KEY }].forEach(function (headers) {
        var set = run(example, headers).set, held = holders(set, KEY), others = Object.keys(set).filter(function (n) { return n !== ref; });
        if (others.length) { bad.push(Object.keys(headers)[0] + ': the script also writes ' + others.join(', ')); }
        if (held.length !== 1 || held[0] !== ref || !/^private\.[A-Za-z0-9_]+$/.test(ref)) {
            bad.push(Object.keys(headers)[0] + ': the script writes the key to ' + (held.join(', ') || 'nothing') + ', VA-AirsClientKey reads ' + ref);
        }
    });
    return S.check(bad.length === 0, bad.join('; '));
}

function asBefore(example) {
    var ref = keyRef(example), va = policy(example, 'VA-AirsClientKey'), bad = [];
    function expect(what, headers, key, left) {
        var r = run(example, headers);
        if (r.set[ref] !== key || r.left.join(',') !== left) { bad.push(what + ': the key check gets ' + JSON.stringify(r.set[ref]) + ', headers left: ' + (r.left.join(',') || 'none')); }
    }
    expect('x-api-key first', { 'x-api-key': KEY, 'x-goog-api-key': OTHER, Authorization: 'Bearer ' + OTHER }, KEY, 'authorization,x-goog-api-key');
    expect('then x-goog-api-key', { 'x-goog-api-key': KEY, Authorization: 'Bearer ' + OTHER }, KEY, 'authorization');
    expect('then Authorization: Bearer, in any letter case', { Authorization: 'bearer ' + KEY }, KEY, '');
    expect('an Authorization of another kind is no key', { Authorization: 'Basic ' + OTHER }, '', 'authorization');
    expect('no key', { 'x-user-id': 'someone' }, '', 'x-user-id');
    expect('an empty header', { 'x-api-key': '' }, '', 'x-api-key');
    var px = X.parse(fs.readFileSync(path.join(exampleDir(example), 'proxies', 'default.xml'), 'utf8'));
    var steps = X.kids(X.path(px, ['PreFlow', 'Request']), 'Step').slice(0, 2);
    var names = steps.map(function (s) { return X.text(X.kid(s, 'Name')) + (X.kid(s, 'Condition') ? ' with a condition' : ''); });
    if (names.join(', ') !== 'JS-AirsClientKey, VA-AirsClientKey') { bad.push('the first two steps are ' + names.join(', ')); }
    var js = policy(example, 'JS-AirsClientKey');
    if (js.name !== 'Javascript' || (js.attrs.enabled || 'true') !== 'true' || (js.attrs.continueOnError || 'false') !== 'false') {
        bad.push('JS-AirsClientKey must be an enabled Javascript policy that stops the call: ' + js.name + ' ' + JSON.stringify(js.attrs));
    }
    if (va.name !== 'VerifyAPIKey' || (va.attrs.enabled || 'true') !== 'true' || (va.attrs.continueOnError || 'false') !== 'false') {
        bad.push('VA-AirsClientKey must be an enabled VerifyAPIKey that stops the call: ' + va.name + ' ' + JSON.stringify(va.attrs));
    }
    return S.check(bad.length === 0, bad.join('; '));
}

const EXAMPLES = [['airs-llm-guard', 'the LLM example'], ['airs-mcp-guard', 'the MCP example']];
module.exports = EXAMPLES.map(function (e) {
    return {
        finding: 'V32S-S1', title: 'In ' + e[1] + ' the script writes the caller\'s key to one private. name and nothing else, and VerifyAPIKey reads that name',
        setup: leg(), v3: function () { return privateCopy(e[0]); }
    };
}).concat(EXAMPLES.map(function (e) {
    return {
        finding: 'V32S-S1g', title: 'Guard: in ' + e[1] + ' the key comes from the same headers in the same order, its header is removed, and a call without one is refused',
        setup: leg(), v3: function () { return asBefore(e[0]); }
    };
})).concat([
    {
        finding: 'V32S-S2', title: 'The README\'s Debug mask lists every header the examples read the key from, and every name VerifyAPIKey writes the key or the app\'s secret to',
        setup: leg(),
        v3: function () {
            var mask = maskNames(), bad = [];
            EXAMPLES.forEach(function (e) {
                var va = 'verifyapikey.' + policy(e[0], 'VA-AirsClientKey').attrs.name;
                var read = keySources(e[0]), want = read.concat(['client_id', 'apigee.client_id', va + '.client_id', va + '.client_secret']);
                if (read.length !== 3) { bad.push(e[0] + ': the script looks for a key in ' + read.join(', ')); }
                want.forEach(function (n) { if (mask.indexOf(n) < 0) { bad.push(e[0] + ': not on the mask: ' + n); } });
                mask.forEach(function (n) { if (want.indexOf(n) < 0) { bad.push(e[0] + ': on the mask, but never written: ' + n); } });
            });
            return S.check(bad.length === 0, bad.join('; '));
        }
    }
]);
