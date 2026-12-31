'use strict';
/*
 * test/harness/datapower.js: an offline DataPower Gateway for the Prisma AIRS GatewayScript actions.
 *
 * It runs the real src/gatewayscript/airs-request.js, airs-response.js and airs-error.js the way a Multi-Protocol
 * Gateway runs them (measured on DataPower Gateway for Developers 11.0.0.2sr2; VERIFICATION.md), with
 * stand-ins for what GatewayScript gives a script:
 *   session           input.readAsBuffer / readAsJSON, output.write, parameters, createContext / name, reject
 *   header-metadata   current.get / set / remove / headers; response.get / set / remove / headers / statusCode / reasonPhrase
 *   service-metadata  getVar / setVar for the measured names, the same values as properties (URI, protocolMethod,
 *                     transactionId, globalTransactionId, processorName), mpgw.skipBackside
 *   urlopen           open(options, cb): each scan gets the answer the test names; time-outs and errors carry
 *                     errorMessage, errorCode, errorDescription and errorSuggestion, as measured (L3, L4)
 *   fs                readAsJSON / readFile / exists from a file map; cert:/// throws, as measured (L6)
 *   console           every line kept, with its level
 * and the traps measured there:
 *   - writing a body resets Content-Type to binary/octet-stream unless the action set it (both legs);
 *   - on the reply leg the client gets 200 unless the action set response.statusCode (L14);
 *   - skipBackside: no backend call; the client gets response.statusCode, the headers set on response (not those on
 *     current, but Content-Type) and the body; DataPower adds X-Backside-Transport: FAIL FAIL. The response rule's
 *     script doesn't run on that answer (N5); afterSkip: 'response-rule' or 'empty-input' tries what it would do there;
 *   - contexts belong to one transaction; var://context/ names are "Incorrect variable name" (L7);
 *   - urlopen to an https target without sslClientProfile throws (L3); the user agent adds x-pan-token to calls to
 *     https://<the Prisma AIRS host>/* only, after the script handed the call over (L6);
 *   - a gzip reply reaches the response rule decompressed, its Content-Encoding removed; a gzip request doesn't (L11);
 *   - the response rule sees no Content-Length and no Transfer-Encoding on any reply, whatever the backend sent: neither
 *     is in its current headers or its original ones (measured 19 Nov 2026);
 *   - an exception that leaves an action, a back side that times out, or a body over the size cap runs the error rule;
 *     an error rule that fails or writes nothing gives DataPower's SOAP fault (L5).
 * Stricter than measured, so the glue stays on the measured path: a second session.output.write throws, a context
 * holds text only, createContext on a name that exists throws, and module instances are not shared between actions
 * (the script cache is off in containers).
 * A test names the answer each scan gets and the backend's reply; the harness decides nothing.
 * Before any script loads, the Object, Array, String, Function and Buffer prototypes are frozen.
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const zlib = require('zlib');

const ROOT = path.join(__dirname, '..', '..');
const SRC = path.join(ROOT, 'src', 'gatewayscript');
const FX = path.join(ROOT, 'test', 'fixtures');
const DEFAULT_HOST = 'service.api.aisecurity.paloaltonetworks.com';
// The value the user agent adds: made up, and never given to a script.
const LAB_KEY = 'lab-made-up-key-from-the-user-agent-0001';
const SOAP_FAULT = '<?xml version="1.0" encoding="UTF-8"?>\n<env:Envelope xmlns:env="http://schemas.xmlsoap.org/soap/envelope/"><env:Body><env:Fault>' +
                   '<faultcode>env:Client</faultcode><faultstring>Internal Error (from client)</faultstring></env:Fault></env:Body></env:Envelope>';
const SCRIPTS = { request: 'airs-request.js', response: 'airs-response.js', error: 'airs-error.js' };

// GatewayScript's built-ins can't be changed; the harness holds the scripts to that.
[Object.prototype, Array.prototype, String.prototype, Function.prototype, Buffer.prototype].forEach(function (p) { Object.freeze(p); });

/* ---- small helpers ------------------------------------------------------------------------------------------------ */

// A test's own mistake (a scan with no named answer, say): reported as such, never mistaken for the glue's behaviour.
class HarnessError extends Error {}
function harnessFault(txn, message) { const e = new HarnessError(message); if (!txn.harnessError) { txn.harnessError = e; } return e; }
function define(o, k, v) { Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true }); return o; }
function bytes(x) {
    if (Buffer.isBuffer(x)) { return Buffer.from(x); }
    if (x === undefined || x === null) { return Buffer.from('', 'utf8'); }
    if (typeof x === 'object') { return Buffer.from(JSON.stringify(x), 'utf8'); }
    return Buffer.from(String(x), 'utf8');
}
function copyHeaders(h) { const o = {}; Object.keys(h || {}).forEach(function (k) { define(o, k, String(h[k])); }); return o; }
function readJson(file) { return JSON.parse(fs.readFileSync(file, 'utf8')); }

/* Headers: names in any letter case, kept as first given. */
class HeaderStore {
    constructor(init) { this.items = []; const h = init || {}; for (const k of Object.keys(h)) { this.set(k, h[k]); } }
    at(name) { const n = String(name).toLowerCase(); for (let i = 0; i < this.items.length; i++) { if (this.items[i].lower === n) { return i; } } return -1; }
    get(name) { const i = this.at(name); return i < 0 ? undefined : this.items[i].value; }
    has(name) { return this.at(name) >= 0; }
    set(name, value) {
        const e = { name: String(name), lower: String(name).toLowerCase(), value: String(value) };
        const i = this.at(name);
        if (i < 0) { this.items.push(e); } else { this.items[i] = e; }
    }
    remove(name) { const i = this.at(name); if (i >= 0) { this.items.splice(i, 1); } }
    object() { const o = {}; for (const e of this.items) { define(o, e.name, e.value); } return o; }
    lower() { const o = {}; for (const e of this.items) { define(o, e.lower, e.value); } return o; }
    clone() { const c = new HeaderStore(); c.items = this.items.map(function (e) { return { name: e.name, lower: e.lower, value: e.value }; }); return c; }
}

/* A named context: one transaction's, text only (JSON text goes in and comes back). */
class Context {
    constructor(txn) { this.txn = txn; this.vars = new Map(); }
    setVariable(name, value) {
        if (typeof value !== 'string') { throw new TypeError('the harness keeps text only in a context variable (L18 measured JSON text)'); }
        this.vars.set(String(name), value);
        const a = this.txn.current;
        this.txn.contextWrites.push({ leg: a ? a.leg : '', name: String(name), length: value.length });
    }
    getVariable(name) { return this.vars.has(String(name)) ? this.vars.get(String(name)) : undefined; }
}

/* ---- scripts and modules ------------------------------------------------------------------------------------------ */

const compiled = new Map();
function compileText(key, src) {
    if (!compiled.has(key)) {
        compiled.set(key, new vm.Script('(function (session, require, console, module, exports, Buffer) {' + src + '\n})', { filename: key.split('\n')[0] }));
    }
    return compiled.get(key);
}
// local:///airs/<name> is src/gatewayscript/<name>, unless the test maps it elsewhere: a file, { source } (a stand-in
// script's text), or null (not there). The compiled script, or null.
function scriptFor(txn, name) {
    let entry;
    if (Object.prototype.hasOwnProperty.call(txn.modules, name)) { entry = txn.modules[name]; }
    else {
        const m = /^local:\/\/\/airs\/([A-Za-z0-9._-]+)$/.exec(name);
        entry = m ? path.join(SRC, m[1]) : null;
    }
    if (entry && typeof entry === 'object' && typeof entry.source === 'string') { return compileText('stand-in:' + name + '\n' + entry.source, entry.source); }
    if (typeof entry !== 'string' || !fs.existsSync(entry)) { return null; }
    return compileText(entry, fs.readFileSync(entry, 'utf8'));
}
function makeRequire(action) {
    const loaded = new Map();
    function req(name) {
        name = String(name);
        if (name === 'header-metadata') { return action.hm; }
        if (name === 'service-metadata') { return action.sm; }
        if (name === 'urlopen') { return action.urlopen; }
        if (name === 'fs') { return action.fsm; }
        if (/^local:\/\//.test(name)) {
            if (!loaded.has(name)) {
                const script = scriptFor(action.txn, name);
                if (!script) { throw new Error("Cannot find module '" + name + "'"); }
                const mod = { exports: {} };
                loaded.set(name, mod);
                script.runInThisContext().call(undefined, action.session, req, action.console, mod, mod.exports, Buffer);
            }
            return loaded.get(name).exports;
        }
        // GatewayScript has no zlib (L11b), and the scripts need no other module.
        throw new Error("Cannot find module '" + name + "'");
    }
    return req;
}

/* ---- the stand-ins, per action ------------------------------------------------------------------------------------ */

// An asynchronous callback, as the platform calls them. An exception that leaves it fails the action.
function later(action, fn) {
    action.pending++;
    setImmediate(function () {
        try { fn(); } catch (e) { fail(action, e); } finally { action.pending--; }
    });
}
function fail(action, e) {
    if (e instanceof HarnessError) { if (!action.txn.harnessError) { action.txn.harnessError = e; } return; }
    if (!action.error) { action.error = e; }
}
function settle(action) {
    return new Promise(function (resolve) {
        (function check() {
            if (action.pending === 0) { setImmediate(function () { if (action.pending === 0) { resolve(); } else { check(); } }); }
            else { setImmediate(check); }
        })();
    });
}

function makeSession(action) {
    const txn = action.txn;
    const params = {};
    Object.keys(action.params).forEach(function (k) { define(params, k, String(action.params[k])); });
    return {
        input: {
            readAsBuffer: function (cb) {
                later(action, function () {
                    if (action.faults.indexOf('readAsBuffer') >= 0) { cb(new Error('readAsBuffer: a stand-in fault'), null); return; }
                    cb(null, Buffer.from(action.input));
                });
            },
            readAsJSON: function (cb) {
                later(action, function () {
                    let v;
                    try { v = JSON.parse(action.input.toString('utf8')); } catch (e) { cb(e, null); return; }
                    cb(null, v);
                });
            }
        },
        output: {
            write: function (x) {
                if (action.faults.indexOf('write') >= 0) { throw new Error('session.output.write: a stand-in fault'); }
                if (action.writes > 0) { throw new Error('session.output.write: this action wrote its output already'); }
                action.writes++;
                action.output = bytes(x);
            }
        },
        parameters: params,
        createContext: function (name) {
            if (txn.contexts.has(name)) { throw new Error('createContext: a context named ' + name + ' exists'); }
            const c = new Context(txn);
            txn.contexts.set(name, c);
            return c;
        },
        name: function (name) { return txn.contexts.get(name); },
        reject: function (why) { action.rejected = String(why); }
    };
}

function makeHeaderMetadata(action) {
    function ctNote(name, where) { if (String(name).toLowerCase() === 'content-type') { action.ctypeSet[where] = true; } }
    const current = {
        get: function (n) { return action.current.get(n); },
        set: function (n, v) { action.current.set(n, v); ctNote(n, 'current'); },
        remove: function (n) { action.current.remove(n); },
        get headers() { return action.current.object(); }
    };
    const response = {
        get: function (n) { return action.response.get(n); },
        set: function (n, v) { action.response.set(n, v); ctNote(n, 'response'); },
        remove: function (n) { action.response.remove(n); },
        get headers() { return action.response.object(); },
        get statusCode() { return action.statusSet !== undefined ? action.statusSet : action.statusIn; },
        set statusCode(v) {
            const n = parseInt(v, 10);
            if (!(n >= 100 && n <= 599)) { throw new Error('response.statusCode: not an HTTP status: ' + v); }
            action.statusSet = n;
        },
        // DataPower answers with its own reason phrase: a phrase set here is kept for the record only.
        get reasonPhrase() { return action.reasonSet !== undefined ? action.reasonSet : 'OK'; },
        set reasonPhrase(v) { action.reasonSet = String(v); }
    };
    return { current: current, response: response };
}

function makeServiceMetadata(action) {
    const txn = action.txn;
    function vars() {
        const v = new Map([
            ['var://service/URI', txn.uri], ['var://service/URL-in', txn.frontUrl + txn.uri], ['var://service/protocol-method', txn.method],
            ['var://service/transaction-id', txn.ids.local], ['var://service/processor-name', txn.ids.processor], ['var://service/domain-name', 'airs'],
            ['var://service/routing-url', txn.backendUrl + txn.uri], ['var://service/client-service-address', '127.0.0.1:50123']
        ]);
        if (txn.ids.global !== null) { v.set('var://service/global-transaction-id', txn.ids.global); }
        if (action.leg === 'error') {
            v.set('var://service/error-code', txn.errorInfo.code); v.set('var://service/error-subcode', txn.errorInfo.subcode);
            v.set('var://service/error-message', txn.errorInfo.message);
            if (txn.errorProtocolResponse !== undefined) { v.set('var://service/error-protocol-response', txn.errorProtocolResponse); }
        }
        return v;
    }
    const mpgw = {
        get skipBackside() { return txn.skip; },
        set skipBackside(v) { if (action.leg === 'request') { txn.skip = !!v; } else { txn.skipSetLate = true; } },
        backendTimeout: 300, requestSize: 0, responseSize: 0
    };
    // The same values as service-metadata properties (GatewayScript's documented form; only getVar was measured).
    function prop(name) { return function () { const v = vars(); return v.has(name) ? v.get(name) : undefined; }; }
    const out = {
        getVar: function (name) {
            const v = vars();
            if (txn.serviceVars === 'properties' || !v.has(name)) { throw new Error("Incorrect variable name: '" + name + "'"); }
            return v.get(name);
        },
        setVar: function (name, value) {
            if (name === 'var://service/error-protocol-response') { txn.errorProtocolResponse = String(value); return; }
            if (name === 'var://service/error-protocol-reason-phrase') { txn.errorReasonSet = String(value); return; }
            throw new Error("Incorrect variable name: '" + name + "'");
        },
        mpgw: mpgw
    };
    [['URI', 'var://service/URI'], ['protocolMethod', 'var://service/protocol-method'], ['transactionId', 'var://service/transaction-id'],
     ['globalTransactionId', 'var://service/global-transaction-id'], ['processorName', 'var://service/processor-name'],
     ['errorCode', 'var://service/error-code']].forEach(function (x) { Object.defineProperty(out, x[0], { get: prop(x[1]), enumerable: true }); });
    return out;
}

function urlError(kind, target) {
    const e = new Error(kind === 'timeout' ? "Send data to URL '" + target + "' timed out"
                                           : "URL open: A URL open error occurred when sending the request to the target '" + target + "', status code: 5. ");
    // As L3 and L4 printed them; the code, description and suggestion of a time-out were not printed, so the send
    // failure's are used for both.
    e.errorMessage = e.message;
    e.errorCode = '0x85800046';
    e.errorDescription = 'Data cannot be sent to the URL target.';
    e.errorSuggestion = 'This error can be caused by an external entity (a remote server experiencing problems) or an internal issue.';
    return e;
}
function airsAnswer(a) {
    if (typeof a === 'string') { return recorded(a); }
    if (a && a.fixture) {
        const r = recorded(a.fixture);
        if (typeof a.change === 'function') { const b = JSON.parse(r.body); a.change(b); r.body = JSON.stringify(b); }
        return r;
    }
    return a;
}
function recorded(name) {
    const file = path.join(FX, 'airs', name + '.json');
    if (!fs.existsSync(file)) { throw new HarnessError('no recorded Prisma AIRS answer named ' + name); }
    const fx = readJson(file);
    return { status: fx.status, body: typeof fx.body === 'string' ? fx.body : JSON.stringify(fx.body), fixture: name };
}
function makeUrlopen(action) {
    const txn = action.txn;
    return {
        open: function (options, cb) {
            if (!options || typeof options !== 'object') { throw new Error('urlopen.open: no options'); }
            const target = String(options.target || '');
            if (/^https:/i.test(target) && !options.sslClientProfile) { throw new Error('urlopen.open: an https target with no SSL client profile (L3)'); }
            if (typeof cb !== 'function') { throw new Error('urlopen.open: no callback'); }
            const headers = copyHeaders(options.headers);
            const call = { leg: action.leg, target: target, method: String(options.method || ''), headers: headers, wire: copyHeaders(headers),
                           data: Buffer.isBuffer(options.data) ? options.data.toString('utf8') : String(options.data === undefined ? '' : options.data),
                           timeout: options.timeout, sslClientProfile: options.sslClientProfile, json: null, answer: null };
            try { call.json = JSON.parse(call.data); } catch (e) { call.json = null; }
            // The user agent's add-header-policy: https://<host>/* only; the script never sees the value.
            if (target.indexOf('https://' + txn.uaHost + '/') === 0) { define(call.wire, 'x-pan-token', LAB_KEY); }
            txn.calls.push(call);
            const n = txn.calls.length;
            // A test's mistake is kept even when the script catches the exception (it treats the call as unanswered).
            if (n > txn.airs.length) {
                throw harnessFault(txn, 'scan ' + n + ' (' + action.leg + ' leg) has no Prisma AIRS answer named by the test');
            }
            const raw = txn.airs[n - 1];
            let a;
            try { a = airsAnswer(typeof raw === 'function' ? raw(call) : raw); } catch (e) { throw harnessFault(txn, e.message); }
            call.answer = a && a.fixture ? a.fixture : a;
            if (a && a.throws) { throw new Error('urlopen.open: the call could not be made (a stand-in fault)'); }
            later(action, function () {
                if (a && a.timeout) { cb(urlError('timeout', target), null); return; }
                if (!a || a.refused) { cb(urlError('send', target), null); return; }
                const body = bytes(a.body);
                cb(null, {
                    statusCode: a.status, reasonPhrase: '', headers: { 'content-type': 'application/json' },
                    readAsBuffer: function (cb2) { later(action, function () { if (a.bodyFails) { cb2(new Error('read failed'), null); return; } cb2(null, Buffer.from(body)); }); },
                    readAsJSON: function (cb2) {
                        txn.airsReadAsJSON = true;
                        later(action, function () { let v; try { v = JSON.parse(body.toString('utf8')); } catch (e) { cb2(e, null); return; } cb2(null, v); });
                    }
                });
            });
        }
    };
}

function makeFs(action) {
    const txn = action.txn;
    function where(p) {
        p = String(p);
        if (!/^local:\/\/\//.test(p)) { throw new Error('Invalid or non-existent location access attempted: Location: ' + p); }
        return p;
    }
    return {
        readAsJSON: function (p, cb) {
            where(p);
            later(action, function () {
                if (!txn.files.has(p)) { cb(new Error('Unable to open ' + p), null); return; }
                let v;
                try { v = JSON.parse(txn.files.get(p).toString('utf8')); } catch (e) { cb(e, null); return; }
                cb(null, v);
            });
        },
        readFile: function (p, cb) {
            where(p);
            later(action, function () { if (!txn.files.has(p)) { cb(new Error('Unable to open ' + p), null); return; } cb(null, Buffer.from(txn.files.get(p))); });
        },
        exists: function (p, cb) { where(p); later(action, function () { cb(txn.files.has(p)); }); }
    };
}

function makeConsole(action) {
    const out = {};
    ['log', 'info', 'debug', 'notice', 'warn', 'error', 'alert', 'critical', 'trace'].forEach(function (level) {
        define(out, level, function () {
            const text = Array.prototype.map.call(arguments, function (x) { return typeof x === 'string' ? x : JSON.stringify(x); }).join(' ');
            let json = null;
            try { json = JSON.parse(text); } catch (e) { json = null; }
            action.txn.logs.push({ leg: action.leg, level: level, text: text, json: json });
        });
    });
    return out;
}

/* ---- one action --------------------------------------------------------------------------------------------------- */

async function runAction(txn, leg, init) {
    const action = { txn: txn, leg: leg, pending: 0, error: null, rejected: null, writes: 0, output: null, input: bytes(init.input),
                     current: init.current, response: init.response, statusIn: init.status, statusSet: undefined, reasonSet: undefined,
                     ctypeSet: { current: false, response: false }, params: txn.paramsFor(leg), faults: txn.faults[leg] || [] };
    action.session = makeSession(action);
    action.hm = makeHeaderMetadata(action);
    action.sm = makeServiceMetadata(action);
    action.urlopen = makeUrlopen(action);
    action.fsm = makeFs(action);
    action.console = makeConsole(action);
    txn.current = action;
    txn.actions[leg] = action;
    try {
        const script = scriptFor(txn, 'local:///airs/' + SCRIPTS[leg]);
        if (!script) { throw new Error('Cannot find script local:///airs/' + SCRIPTS[leg]); }
        script.runInThisContext().call(undefined, action.session, makeRequire(action), action.console, { exports: {} }, {}, Buffer);
    } catch (e) {
        fail(action, e);
    }
    await settle(action);
    txn.current = null;
    return action;
}
// The Content-Type a write leaves: binary/octet-stream unless the action set it (L5, L8b).
function typeAfter(action, store, setHere) {
    if (action.writes > 0 && !setHere) { store.set('Content-Type', 'binary/octet-stream'); }
}

/* ---- a transaction ------------------------------------------------------------------------------------------------ */

function settingsFile(spec) {
    if (spec.settingsText !== undefined) { return spec.settingsText === null ? null : String(spec.settingsText); }
    if (spec.settings === null) { return null; }
    // As deploy.sh uploads it: the shipped file with this domain's Prisma AIRS host and profile set.
    const base = readJson(path.join(SRC, 'airs-config.json'));
    base.prismaAirsEndpoint = DEFAULT_HOST;
    base.currentProfile = 'PROFILE_NAME';
    const extra = spec.settings || {};
    Object.keys(extra).forEach(function (k) { if (extra[k] === undefined) { delete base[k]; } else { define(base, k, extra[k]); } });
    return JSON.stringify(base);
}
function newTxn(spec) {
    const rq = spec.request || {};
    const mcp = spec.gateway === 'mcp';
    const files = new Map();
    const text = settingsFile(spec);
    if (text !== null) { files.set('local:///airs/airs-config.json', Buffer.from(text, 'utf8')); }
    Object.keys(spec.files || {}).forEach(function (k) { if (spec.files[k] === null) { files.delete(k); } else { files.set(k, bytes(spec.files[k])); } });
    let host = DEFAULT_HOST;
    try { const s = JSON.parse(text); if (s && typeof s.prismaAirsEndpoint === 'string' && s.prismaAirsEndpoint) { host = s.prismaAirsEndpoint.toLowerCase(); } } catch (e) { host = DEFAULT_HOST; }
    const ids = Object.assign({ global: '6b33a85e6afb84af00000430', local: '1072', processor: mcp ? 'airs-mcp' : 'airs-llm' }, spec.ids || {});
    const txn = {
        method: String(rq.method || 'POST').toUpperCase(), uri: String(rq.uri || '/'), ids: ids,
        frontUrl: 'https://127.0.0.1:' + (mcp ? '8001' : '8000'), backendUrl: mcp ? 'http://airs-mcp:8080' : 'https://bedrock-runtime.us-west-2.amazonaws.com',
        files: files, uaHost: spec.uaHost || host, airs: spec.airs || [], calls: [], logs: [], contexts: new Map(), contextWrites: [],
        actions: {}, skip: false, skipSetLate: false, current: null, harnessError: null, airsReadAsJSON: false,
        errorProtocolResponse: undefined, errorReasonSet: undefined, errorInfo: { code: '0x01d30001', subcode: '0x01d30001', message: 'a stand-in error' },
        modules: spec.modules || {}, faults: spec.faults || {}, serviceVars: spec.serviceVars || 'getVar',
        paramsFor: function (leg) {
            const p = {};
            if (mcp) { p.apiFormat = 'mcp'; }                               // airs.cfg puts it on every MCP action
            Object.keys(spec.params || {}).forEach(function (k) { define(p, k, spec.params[k]); });
            const own = (spec.paramsFor || {})[leg] || {};
            Object.keys(own).forEach(function (k) { define(p, k, own[k]); });
            return p;
        }
    };
    if (spec.state !== undefined) { const c = new Context(txn); c.vars.set('state', spec.state); txn.contexts.set('airs', c); }
    return txn;
}

// A backend reply the test names: { status, headers, body }, a recorded Bedrock answer { bedrock: name }, a recorded
// SSE stream { sse: 'anthropic/plain' }, a generated event stream { stream: name }, or { timeout: true }.
function backendReply(r) {
    if (!r) { throw new HarnessError('the backend was called, and the test named no reply'); }
    if (r.timeout) { return { timeout: true }; }
    if (r.bedrock) {
        const meta = readJson(path.join(FX, 'bedrock', r.bedrock + '.meta.json'));
        return { status: meta.status, headers: Object.assign({ 'Content-Type': meta.contentType }, r.headers || {}), body: fs.readFileSync(path.join(FX, 'bedrock', r.bedrock + '.bin')) };
    }
    if (r.sse) {
        return { status: r.status || 200, headers: Object.assign({ 'Content-Type': 'text/event-stream' }, r.headers || {}),
                 body: fs.readFileSync(path.join(FX, 'streams', 'recorded', r.sse + '.sse')) };
    }
    if (r.stream) {
        return { status: r.status || 200, headers: Object.assign({ 'Content-Type': 'application/vnd.amazon.eventstream' }, r.headers || {}),
                 body: fs.readFileSync(path.join(FX, 'streams', 'generated', r.stream + '.bin')) };
    }
    return { status: r.status === undefined ? 200 : r.status, headers: Object.assign({}, r.headers || {}), body: bytes(r.body) };
}

function clientView(status, store, body) {
    const b = body ? Buffer.from(body) : Buffer.from('', 'utf8');
    return { status: status, headers: store.lower(), body: b, text: b.toString('utf8') };
}
async function errorRule(txn, why) {
    txn.errorRule = why;
    const store = new HeaderStore();
    const a = await runAction(txn, 'error', { current: store, response: store, input: '', status: 500 });
    if (a.error || a.rejected || a.writes === 0) {
        const s = new HeaderStore({ 'Content-Type': 'text/xml' });
        return clientView(500, s, SOAP_FAULT);
    }
    typeAfter(a, store, a.ctypeSet.current || a.ctypeSet.response);
    const st = txn.errorProtocolResponse !== undefined ? parseInt(txn.errorProtocolResponse, 10) : (a.statusSet !== undefined ? a.statusSet : 500);
    return clientView(st, store, a.output);
}
async function responseRule(txn, store, status, input) {
    const a = await runAction(txn, 'response', { current: store, response: store, input: input, status: status });
    if (a.error || a.rejected) { return errorRule(txn, 'the response rule failed'); }
    typeAfter(a, store, a.ctypeSet.current || a.ctypeSet.response);
    return clientView(a.statusSet !== undefined ? a.statusSet : 200, store, a.writes ? a.output : Buffer.from('', 'utf8'));
}

/*
 * run(spec): one transaction through the MPGW. spec:
 *   request    { method, uri (as sent: a Bedrock model id stays encoded), headers, body (text, bytes or a JSON value) }
 *   airs       the answer each scan gets, in order: a recorded answer's name, { fixture, change(body) }, { status, body },
 *              { timeout: true }, { refused: true }, { throws: true }, or a function of the call returning one of these
 *   backend    the backend's reply (see backendReply), or a function of what the backend received
 *   legs       ['request'] stops after the request rule; the default runs the whole transaction
 *   gateway    'mcp' for the MCP gateway (every action carries apiFormat=mcp); the default is the LLM gateway
 *   settings   values over the deployed airs-config.json (undefined removes one); null: no settings file;
 *   settingsText  the file's raw text instead; params / paramsFor { request, response, error }: action parameters
 *   afterSkip  'none' (default, as measured), 'response-rule' or 'empty-input': what follows a request rule that skipped
 *              the backend
 *   maxMessageSize  bytes: a body over it, on either side, runs the error rule
 *   rules      { request: false }: the request rule doesn't run (no hand-off); state: the 'airs' context's text before it
 *   faults     { request: ['write' | 'readAsBuffer'], response: [...] }: stand-in faults
 *   modules    { 'local:///airs/x.js': a file, { source: a stand-in script's text }, or null (not there) }
 *   ids        { global (null: no such variable), local, processor }; uaHost: the user agent's Prisma AIRS host
 *   serviceVars 'properties': getVar knows no name, only the service-metadata properties answer (URI, protocolMethod, ...)
 */
async function run(spec) {
    spec = spec || {};
    const txn = newTxn(spec);
    const rq = spec.request || {};
    const reqStore = new HeaderStore(rq.headers || {});
    const reqBody = bytes(rq.body);
    const out = { txn: txn, client: null, backend: null, skipped: false, errorRule: null };
    function done(client) {
        if (txn.harnessError) { throw txn.harnessError; }
        out.client = client;
        out.calls = txn.calls;
        out.scans = txn.calls.map(function (c) { return c.json; });
        out.logs = txn.logs;
        out.actions = txn.actions;
        out.errorRule = txn.errorRule || null;
        out.skipped = txn.skip;
        out.contextWrites = txn.contextWrites;
        out.airsReadAsJSON = txn.airsReadAsJSON;
        const ctx = txn.contexts.get('airs');
        out.stateText = ctx ? ctx.getVariable('state') : undefined;
        try { out.state = out.stateText === undefined ? undefined : JSON.parse(out.stateText); } catch (e) { out.state = undefined; }
        return out;
    }
    if (spec.maxMessageSize && reqBody.length > spec.maxMessageSize) { return done(await errorRule(txn, 'the request is over the size cap')); }
    let forwarded = { headers: reqStore, body: reqBody };
    if (!spec.rules || spec.rules.request !== false) {
        const reqResponse = new HeaderStore();
        const a = await runAction(txn, 'request', { current: reqStore, response: reqResponse, input: reqBody, status: undefined });
        out.stateAfterRequest = txn.contexts.get('airs') ? txn.contexts.get('airs').getVariable('state') : undefined;
        if (a.error || a.rejected) { return done(await errorRule(txn, 'the request rule failed')); }
        if (txn.skip) {
            // The request rule answered: its status, the headers it set on response, its body.
            const answer = reqResponse.clone();
            if (a.writes > 0 && !a.ctypeSet.response) {
                if (a.ctypeSet.current) { answer.set('Content-Type', reqStore.get('Content-Type')); } else { answer.set('Content-Type', 'binary/octet-stream'); }
            }
            answer.set('X-Backside-Transport', 'FAIL FAIL');
            const st = a.statusSet !== undefined ? a.statusSet : 200;
            const body = a.writes ? a.output : Buffer.from('', 'utf8');
            const after = spec.afterSkip || 'none';
            if (after === 'none') { return done(clientView(st, answer, body)); }
            return done(await responseRule(txn, answer, st, after === 'empty-input' ? '' : body));
        }
        typeAfter(a, reqStore, a.ctypeSet.current);
        forwarded = { headers: reqStore, body: a.writes ? a.output : Buffer.from('', 'utf8') };
    }
    out.backend = { method: txn.method, uri: txn.uri, headers: forwarded.headers.lower(), body: forwarded.body, text: forwarded.body.toString('utf8') };
    if (spec.legs && spec.legs.indexOf('response') < 0) { return done(null); }
    const r0 = typeof spec.backend === 'function' ? spec.backend(out.backend) : spec.backend;
    const r = backendReply(r0);
    if (r.timeout) { return done(await errorRule(txn, 'the back side timed out')); }
    const rs = new HeaderStore(r.headers);
    let body = r.body;
    // L11: a gzip reply is decompressed before the response rule, and its Content-Encoding removed.
    if (String(rs.get('Content-Encoding') || '').toLowerCase() === 'gzip') { body = zlib.gunzipSync(body); rs.remove('Content-Encoding'); }
    // Measured (19 Nov 2026): the response rule never sees the reply's Content-Length or Transfer-Encoding.
    rs.remove('Content-Length'); rs.remove('Transfer-Encoding');
    if (spec.maxMessageSize && body.length > spec.maxMessageSize) { return done(await errorRule(txn, 'the reply is over the size cap')); }
    rs.set('X-Backside-Transport', 'OK OK');
    return done(await responseRule(txn, rs, r.status, body));
}

module.exports = { run: run, HarnessError: HarnessError, HeaderStore: HeaderStore, LAB_KEY: LAB_KEY, DEFAULT_HOST: DEFAULT_HOST, SRC: SRC, FX: FX, recorded: recorded };
