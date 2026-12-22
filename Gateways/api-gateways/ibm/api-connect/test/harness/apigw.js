'use strict';
/*
 * test/harness/apigw.js: an offline DataPower API Gateway assembly for the Prisma AIRS policy (src/apic/airs-apic.js).
 *
 * It runs the real src/apic/airs-apic.js as a GatewayScript step of an API's assembly (a request step before the invoke,
 * a response step after it, or the same steps in a global pre-flow and post-flow), with the same core and stream codec
 * and the policy's settings module beside it, as the package installs them: require('./airs-core.js') and
 * require('./airs-streams.js') load src/gatewayscript/, require('./airs-settings.js') loads src/apic/.
 * The stand-ins model only what was measured on DataPower Gateway for Developers 11.0.0.2sr2, API Gateway service,
 * 17 and 19 Nov 2026 (VERIFICATION.md, G1 to G22):
 *   context.get      request.verb, request.path (the API base path included, the routing prefix not; raw: a model id stays
 *                    percent-encoded), request.search ('?...' or ''), request.uri, request.headers (as sent), api.root
 *                    (the base path without its leading slash; '' for '/'), api.name, api.properties and
 *                    api.properties.<name>, api.operation.path, local.parameter.<name> (undefined when not passed),
 *                    message.status.code (undefined before the invoke, then the backend's status, or the one a step set),
 *                    session.globalTransactionID, and any name a script set. Any other name under request., api.,
 *                    message., session. or local. is not modelled: the harness reports it as the test's problem.
 *   context.set      any name; message.body writes the message's body (a message with no body object gets one)
 *   context.message  headers (an object, names as sent), header.get / set / remove (any letter case), statusCode (a
 *                    number on read; a script sets 'code reason' or a number), reasonPhrase, body.readAsBuffer(cb) and
 *                    body.write(bytes or text): a write KEEPS Content-Type (unlike a Multi-Protocol Gateway's). A request with no
 *                    body has NO body object (body is null: .readAsBuffer and .write throw TypeError); the option
 *                    nullBody: 'text' gives the request one that reads as the four bytes null, as measured for a GET.
 *                    A reply always has one (M16): it reads the reply's bytes (an empty buffer when there are none;
 *                    a HEAD's reply reads as nothing at all, null), and the reply's headers hold no Content-Length or
 *                    Transfer-Encoding, except a HEAD's Content-Length as the backend sent it.
 *   context.request  body.readAsBuffer(cb): the client's request as sent
 *   context.reject   (name, message): recorded; the step ends; what the client then gets is the assembly's (onReject)
 *   urlopen          open(options, cb): sslClientProfile must be 'client:<name>' (a plain name, or none on an https
 *                    target, throws "URL open: Cannot create connection to '<url>', status code: 7"). The domain's user
 *                    agent adds nothing: a call carries only the headers the script gave it. Each call gets the answer
 *                    the test names (a status and body, a time-out, a connection error).
 *   fs               absolute URLs only (a relative one throws "Invalid or non-existent location access attempted")
 *   console          every line kept, with its level
 *   require          urlopen, fs, and the package's modules by relative name, with or without .js
 * __dirname, __filename and module are undefined in the step's script. Before any script loads, the Object, Array,
 * String, Function and Buffer prototypes are frozen.
 *
 * The flow: until the invoke, context.message IS the client's request (its headers are the client's, Authorization
 * included). Unless the request step rejected or threw, the invoke sends the message as it stands to the backend, and
 * the backend's reply becomes the message (a gzip reply arrives inflated, without Content-Encoding; a gzip request is
 * sent compressed); then the response step runs on it.
 *   A reject (onReject): 'catch' (an assembly catch for that name, any handler, even empty: the default): the client
 *   gets the message exactly as the step wrote it; 'none': the message's status, reason and headers, and IBM's error
 *   JSON as the body; 'preflow-catch' (the step ran in a global pre-flow whose assembly catches the name itself): the
 *   API runs anyway and the backend gets the message as written. afterBlock: 'postflow' runs the response step (as a
 *   global post-flow) on the answer an assembly catch gave; with handler, on the reply that the catch's own steps
 *   (another invoke, say) left in the message instead.
 *   An exception that leaves a step's script: HTTP 500 Internal Server Error, IBM's error JSON, and the message's
 *   headers as they were (before the invoke, the client's own, Authorization included).
 * A test names the answer each scan gets and the backend's reply; the harness decides nothing.
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const zlib = require('zlib');

const ROOT = path.join(__dirname, '..', '..');
const APIC = path.join(ROOT, 'src', 'apic');
const GS = path.join(ROOT, 'src', 'gatewayscript');
const FX = path.join(ROOT, 'test', 'fixtures');
const GLUE_FILE = path.join(APIC, 'airs-apic.js');
const SETTINGS_FILE = path.join(APIC, 'airs-settings.js');
const MODULE_FILES = { 'airs-core': path.join(GS, 'airs-core.js'), 'airs-streams': path.join(GS, 'airs-streams.js') };
const BLOCK_ERROR = 'PrismaAIRSBlock';
// Made up: the key a test's catalog property holds, the id of the transaction, and the routing prefix (organisation
// and catalog) that request.uri carries and request.path doesn't (measured: the prefix is in request.uri only).
const KEY = 'apic-lab-made-up-key-0001';
const GTID = '6b33a85e6afb84af00000431';
const FRONT = 'https://gateway.example.com:8443/acme/sandbox';
const PROFILE = 'PROFILE_NAME';
const REASONS = { 200: 'OK', 201: 'Created', 202: 'Accepted', 204: 'No Content', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden',
                  404: 'Not Found', 405: 'Method Not Allowed', 429: 'Too Many Requests', 500: 'Internal Server Error', 502: 'Bad Gateway',
                  503: 'Service Unavailable', 504: 'Gateway Timeout' };
const IBM_500 = JSON.stringify({ httpCode: '500', httpMessage: 'Internal Server Error', moreInformation: 'Internal Error' });

// GatewayScript's built-ins can't be changed; the harness holds the scripts to that.
[Object.prototype, Array.prototype, String.prototype, Function.prototype, Buffer.prototype].forEach(function (p) { Object.freeze(p); });

/* ---- small helpers ------------------------------------------------------------------------------------------------ */

// A test's own mistake (a scan with no named answer, a name the harness doesn't model): reported as such, never
// mistaken for the glue's behaviour, even when the script catches the exception.
class HarnessError extends Error {}
function harnessFault(txn, message) { const e = new HarnessError(message); if (!txn.harnessError) { txn.harnessError = e; } return e; }
function own(o, k) { return o !== null && o !== undefined && Object.prototype.hasOwnProperty.call(o, k); }
function define(o, k, v) { Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true }); return o; }
function bytes(x) {
    if (Buffer.isBuffer(x)) { return Buffer.from(x); }
    if (x === undefined || x === null) { return Buffer.from('', 'utf8'); }
    if (typeof x === 'object') { return Buffer.from(JSON.stringify(x), 'utf8'); }
    return Buffer.from(String(x), 'utf8');
}
function copyHeaders(h) { const o = {}; Object.keys(h || {}).forEach(function (k) { define(o, k, String(h[k])); }); return o; }
function readJson(file) { return JSON.parse(fs.readFileSync(file, 'utf8')); }
function ibmError(code, reason, more) { return JSON.stringify({ httpCode: String(code), httpMessage: String(reason), moreInformation: String(more) }); }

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

/* A message: the client's request until the invoke, then the backend's reply. body null: no body object. */
function newMessage(headers, body, status, reason) {
    return { headers: headers, body: body, nullText: false, status: status, reason: reason };
}

/* ---- scripts and modules ------------------------------------------------------------------------------------------ */

const compiled = new Map();
const WRAP = '(function (context, require, console, Buffer, __dirname, __filename, module, exports) {';
function compile(key, src) {
    if (!compiled.has(key)) { compiled.set(key, new vm.Script(WRAP + src + '\n})', { filename: key.split('\n')[0] })); }
    return compiled.get(key);
}
function fileScript(file) { return compile(file, fs.readFileSync(file, 'utf8')); }
// The policy's script: the real file, or a test's copy of it (a mutant, in memory).
function glueScript(txn) { return txn.glueSource === null ? fileScript(GLUE_FILE) : compile('airs-apic.js (a test copy)\n' + txn.glueSource, txn.glueSource); }
// A module of the package by its name (airs-core, airs-streams, airs-settings, or one a test adds): a file, a stand-in
// { source }, or null (not there). The compiled script, or null.
function moduleScript(txn, key) {
    const entry = own(txn.modules, key) ? txn.modules[key] : null;
    if (entry && typeof entry === 'object' && typeof entry.source === 'string') { return compile('module ' + key + '.js (a stand-in)\n' + entry.source, entry.source); }
    if (typeof entry !== 'string' || !fs.existsSync(entry)) { return null; }
    return fileScript(entry);
}
function makeRequire(step) {
    const loaded = new Map();
    function req(name) {
        name = String(name);
        if (name === 'urlopen') { return step.urlopen; }
        if (name === 'fs') { return step.fsm; }
        const m = /^\.\/([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*?)(\.js)?$/.exec(name);
        if (m) {
            const key = m[1];
            if (!loaded.has(key)) {
                const script = moduleScript(step.txn, key);
                if (!script) { throw new Error("Cannot find module '" + name + "'"); }
                const mod = { exports: {} };
                loaded.set(key, mod);
                script.runInThisContext().call(undefined, step.context, req, step.console, Buffer, undefined, undefined, mod, mod.exports);
            }
            return loaded.get(key).exports;
        }
        // The script needs no other module (GatewayScript has no zlib, and no Node module).
        throw new Error("Cannot find module '" + name + "'");
    }
    return req;
}
// The settings module as the package ships it, with this lab's profile set (the file says to edit it before upload),
// or as a test names it: settings (values over it; undefined removes one) or settingsSource (the module's text;
// 'shipped' for the file unchanged).
function settingsModule(spec) {
    if (spec.settingsSource === 'shipped') { return SETTINGS_FILE; }
    if (typeof spec.settingsSource === 'string') { return { source: spec.settingsSource }; }
    if (spec.settings === null) { return null; }
    const mod = { exports: {} };
    fileScript(SETTINGS_FILE).runInThisContext().call(undefined, undefined, function () { throw new Error('the settings module requires nothing'); }, console, Buffer, undefined, undefined, mod, mod.exports);
    const base = JSON.parse(JSON.stringify(mod.exports));
    base.currentProfile = PROFILE;
    const extra = spec.settings || {};
    Object.keys(extra).forEach(function (k) { if (extra[k] === undefined) { delete base[k]; } else { define(base, k, extra[k]); } });
    return { source: "'use strict';\nmodule.exports = " + JSON.stringify(base, null, 1) + ';\n' };
}

/* ---- the stand-ins, per step -------------------------------------------------------------------------------------- */

// An asynchronous callback, as the platform calls them. An exception that leaves it leaves the step's script.
function later(step, fn) {
    step.pending++;
    setImmediate(function () {
        try { fn(); } catch (e) { fail(step, e); } finally { step.pending--; }
    });
}
function fail(step, e) {
    if (e instanceof HarnessError) { if (!step.txn.harnessError) { step.txn.harnessError = e; } return; }
    if (!step.error) { step.error = e; }
}
function settle(step) {
    return new Promise(function (resolve) {
        (function check() {
            if (step.pending === 0) { setImmediate(function () { if (step.pending === 0) { resolve(); } else { check(); } }); }
            else { setImmediate(check); }
        })();
    });
}
function faulty(step, what) { return step.faults.indexOf(what) >= 0; }

// A message's body object: null for a message with no body (unless the platform's text null is asked for). A HEAD's
// reply reads as nothing at all (null, no error: measured, M16), until a step writes a body.
function bodyOf(step, m, writable) {
    if (m.body === null && !m.nullText) { return null; }
    const b = {
        readAsBuffer: function (cb) {
            if (typeof cb !== 'function') { throw new TypeError('readAsBuffer: no callback'); }
            later(step, function () {
                if (faulty(step, 'readAsBuffer')) { cb(new Error('readAsBuffer: a stand-in fault'), null); return; }
                if (faulty(step, 'read-nothing') || m.headRead) { cb(null, null); return; }
                cb(null, m.body === null ? Buffer.from('null', 'utf8') : Buffer.from(m.body));
            });
        }
    };
    if (writable) {
        b.write = function (x) {
            if (faulty(step, 'write')) { throw new Error('body.write: a stand-in fault'); }
            m.body = bytes(x); m.nullText = false; m.headRead = false;  // Content-Type stays as it was (measured)
            step.ops.push({ op: 'write', length: m.body.length });
        };
    }
    return b;
}
function setStatus(step, v) {
    const m = step.txn.message;
    if (typeof v === 'number') {
        if (!(v >= 100 && v <= 599)) { throw new TypeError('statusCode: not an HTTP status: ' + v); }
        m.status = v;
    } else {
        const s = String(v).trim(), mm = /^([1-5][0-9][0-9])(?:\s+(.*))?$/.exec(s);
        if (!mm) { throw new TypeError('statusCode: not an HTTP status: ' + s); }
        m.status = parseInt(mm[1], 10);
        if (mm[2] !== undefined) { m.reason = mm[2]; }
    }
    step.ops.push({ op: 'status', value: String(v) });
}
const READ_ONLY = /^(request|api|message|session|local)\./;
function getVar(step, name) {
    const txn = step.txn, rq = txn.request;
    name = String(name);
    if (txn.vars.has(name)) { return txn.vars.get(name); }
    switch (name) {
        case 'request.verb': return rq.method;
        case 'request.path': return rq.path;
        case 'request.search': return rq.search;
        case 'request.uri': return FRONT + rq.path + rq.search;
        case 'request.headers': return rq.headers.object();
        case 'api.root': return txn.api.root;
        case 'api.name': return txn.api.name;
        case 'api.properties': return copyHeaders(txn.api.properties);
        case 'api.operation.path': return txn.api.operationPath;
        case 'message.status.code': return txn.message.status;
        case 'session.globalTransactionID': return txn.ids.global === null ? undefined : txn.ids.global;
        default: break;
    }
    let m = /^api\.properties\.(.+)$/.exec(name);
    if (m) { return own(txn.api.properties, m[1]) ? txn.api.properties[m[1]] : undefined; }
    m = /^local\.parameter\.(.+)$/.exec(name);
    if (m) { return own(step.params, m[1]) ? step.params[m[1]] : undefined; }
    if (READ_ONLY.test(name)) { harnessFault(txn, "context.get('" + name + "') is not modelled by the harness"); }
    return undefined;
}
function setVar(step, name, value) {
    const txn = step.txn;
    name = String(name);
    if (name === 'message.body') {
        if (faulty(step, 'set-body')) { throw new Error("context.set('message.body'): a stand-in fault"); }
        txn.message.body = bytes(value); txn.message.nullText = false; txn.message.headRead = false;
        step.ops.push({ op: 'set-body', length: txn.message.body.length });
        return;
    }
    if (READ_ONLY.test(name)) { harnessFault(txn, "context.set('" + name + "') is not modelled by the harness"); return; }
    txn.vars.set(name, value);
    txn.varWrites.push({ leg: step.leg, name: name, value: value });
}
function makeContext(step) {
    const txn = step.txn;
    const header = {
        get: function (n) { return txn.message.headers.get(n); },
        set: function (n, v) {
            if (faulty(step, 'header.set')) { throw new Error('header.set: a stand-in fault'); }
            txn.message.headers.set(n, v); step.ops.push({ op: 'header.set', name: String(n), value: String(v) });
        },
        remove: function (n) { txn.message.headers.remove(n); step.ops.push({ op: 'header.remove', name: String(n) }); }
    };
    const message = {};
    Object.defineProperty(message, 'headers', { enumerable: true, get: function () { return txn.message.headers.object(); } });
    Object.defineProperty(message, 'header', { enumerable: true, value: header });
    Object.defineProperty(message, 'statusCode', { enumerable: true, get: function () { return txn.message.status; }, set: function (v) { setStatus(step, v); } });
    Object.defineProperty(message, 'reasonPhrase', { enumerable: true, get: function () { return txn.message.reason; },
                                                     set: function (v) { txn.message.reason = String(v); step.ops.push({ op: 'reason', value: String(v) }); } });
    Object.defineProperty(message, 'body', { enumerable: true, get: function () { return bodyOf(step, txn.message, true); } });
    const request = {};
    Object.defineProperty(request, 'body', { enumerable: true, get: function () { return bodyOf(step, txn.original, false); } });
    return {
        get: function (name) { return getVar(step, name); },
        set: function (name, value) { setVar(step, name, value); },
        message: message,
        request: request,
        reject: function (name, why) {
            const r = { leg: step.leg, name: String(name), message: why === undefined || why === null ? '' : String(why) };
            step.rejects.push(r); txn.rejects.push(r); step.ops.push({ op: 'reject', name: r.name });
        }
    };
}

function urlError(kind, target) {
    // As measured on DataPower (L3, L4 in the DataPower integration's VERIFICATION.md); the glue only checks that there was an error.
    const e = new Error(kind === 'timeout' ? "Send data to URL '" + target + "' timed out"
                                           : "URL open: A URL open error occurred when sending the request to the target '" + target + "', status code: 5. ");
    e.errorMessage = e.message;
    e.errorCode = '0x85800046';
    return e;
}
function recorded(name) {
    const file = path.join(FX, 'airs', name + '.json');
    if (!fs.existsSync(file)) { throw new HarnessError('no recorded Prisma AIRS answer named ' + name); }
    const fx = readJson(file);
    return { status: fx.status, body: typeof fx.body === 'string' ? fx.body : JSON.stringify(fx.body), fixture: name };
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
function makeUrlopen(step) {
    const txn = step.txn;
    return {
        open: function (options, cb) {
            if (!options || typeof options !== 'object') { throw new Error('urlopen.open: no options'); }
            const target = String(options.target || '');
            const prof = options.sslClientProfile;
            // Measured: the profile is named 'client:<name>'; a plain name has no credentials here, and an https target
            // needs one.
            const named = typeof prof === 'string' && prof !== '';
            if ((named && prof.indexOf('client:') !== 0) || (!named && /^https:/i.test(target))) {
                throw new Error("URL open: Cannot create connection to '" + target + "', status code: 7");
            }
            if (typeof cb !== 'function') { throw new Error('urlopen.open: no callback'); }
            const call = { leg: step.leg, target: target, method: String(options.method || ''), headers: copyHeaders(options.headers),
                           data: Buffer.isBuffer(options.data) ? options.data.toString('utf8') : String(options.data === undefined ? '' : options.data),
                           timeout: options.timeout, sslClientProfile: prof, json: null, answer: null };
            try { call.json = JSON.parse(call.data); } catch (e) { call.json = null; }
            txn.calls.push(call);
            const n = txn.calls.length;
            if (n > txn.airs.length) { throw harnessFault(txn, 'scan ' + n + ' (' + step.leg + ' step) has no Prisma AIRS answer named by the test'); }
            const raw = txn.airs[n - 1];
            let a;
            try { a = airsAnswer(typeof raw === 'function' ? raw(call) : raw); } catch (e) { throw harnessFault(txn, e.message); }
            call.answer = a && a.fixture ? a.fixture : a;
            if (a && a.throws) { throw new Error('urlopen.open: the call could not be made (a stand-in fault)'); }
            later(step, function () {
                if (a && a.timeout) { cb(urlError('timeout', target), null); return; }
                if (!a || a.refused) { cb(urlError('send', target), null); return; }
                const body = bytes(a.body);
                cb(null, {
                    statusCode: a.status, reasonPhrase: REASONS[a.status] || '', headers: { 'content-type': 'application/json' },
                    readAsBuffer: function (cb2) { later(step, function () { if (a.bodyFails) { cb2(new Error('read failed'), null); return; } cb2(null, Buffer.from(body)); }); },
                    readAsJSON: function (cb2) { later(step, function () { let v; try { v = JSON.parse(body.toString('utf8')); } catch (e) { cb2(e, null); return; } cb2(null, v); }); }
                });
            });
        }
    };
}
function makeFs(step) {
    const txn = step.txn;
    function where(p) {
        p = String(p);
        if (!/^[a-z]+:\/\/\//.test(p)) { throw new Error('Invalid or non-existent location access attempted: Location: ' + p); }
        return p;
    }
    return {
        readFile: function (p, cb) { where(p); later(step, function () { if (!own(txn.files, p)) { cb(new Error('Unable to open ' + p), null); return; } cb(null, bytes(txn.files[p])); }); },
        readAsJSON: function (p, cb) {
            where(p);
            later(step, function () {
                if (!own(txn.files, p)) { cb(new Error('Unable to open ' + p), null); return; }
                let v; try { v = JSON.parse(bytes(txn.files[p]).toString('utf8')); } catch (e) { cb(e, null); return; } cb(null, v);
            });
        },
        exists: function (p, cb) { where(p); later(step, function () { cb(own(txn.files, p)); }); }
    };
}
function makeConsole(step) {
    const out = {};
    ['log', 'info', 'debug', 'notice', 'warn', 'error', 'alert', 'critical', 'trace'].forEach(function (level) {
        define(out, level, function () {
            const text = Array.prototype.map.call(arguments, function (x) { return typeof x === 'string' ? x : JSON.stringify(x); }).join(' ');
            let json = null;
            try { json = JSON.parse(text); } catch (e) { json = null; }
            step.txn.logs.push({ leg: step.leg, level: level, text: text, json: json });
        });
    });
    return out;
}

/* ---- one step ----------------------------------------------------------------------------------------------------- */

async function runStep(txn, leg) {
    const step = { txn: txn, leg: leg, pending: 0, error: null, rejects: [], ops: [], params: txn.paramsFor(leg), faults: txn.faults[leg] || [],
                   noBodyObject: txn.message.body === null && !txn.message.nullText };
    step.urlopen = makeUrlopen(step);
    step.fsm = makeFs(step);
    step.console = makeConsole(step);
    step.context = makeContext(step);
    txn.steps[leg] = step;
    try {
        glueScript(txn).runInThisContext().call(undefined, step.context, makeRequire(step), step.console, Buffer, undefined, undefined, undefined, undefined);
    } catch (e) {
        fail(step, e);
    }
    await settle(step);
    if (step.error) { step.error.leg = leg; }
    return step;
}

/* ---- what the client gets ----------------------------------------------------------------------------------------- */

function view(status, reason, store, body) {
    const b = body ? Buffer.from(body) : Buffer.from('', 'utf8');
    return { status: status, reason: reason === undefined ? '' : reason, headers: store.lower(), headersAsSent: store.object(), body: b, text: b.toString('utf8') };
}
function asSent(m) { return view(m.status, m.reason, m.headers, m.body); }
// An exception left the step: HTTP 500, IBM's JSON, the message's headers as they were.
function crashed(m) { return view(500, 'Internal Server Error', m.headers, IBM_500); }
/* What the client gets after a step rejected (the decision helper). how: 'catch' (an assembly catch for the name): the
 * message as written; 'none' (no catch): its status, reason and headers, with IBM's error JSON as the body. A message with
 * no status (not measured; the glue always sets one) is taken as 500. */
function afterReject(m, rejection, how) {
    if (how === 'catch') { return asSent(m); }
    if (how === 'none') {
        const st = m.status === undefined ? 500 : m.status, reason = m.reason === undefined ? 'Internal Server Error' : m.reason;
        return view(st, reason, m.headers, ibmError(st, reason, rejection.message));
    }
    throw new HarnessError('afterReject: ' + how + ' is not a client answer (preflow-catch runs the API)');
}

/* ---- a transaction ------------------------------------------------------------------------------------------------ */

// The API base path and the request's path as the gateway reads them: request.uri (API-relative, with its query) under
// '/' + api.root, unless the test names request.path and request.search itself.
function requestOf(spec, api) {
    const rq = spec.request || {};
    let p = rq.path, search = rq.search;
    if (p === undefined) {
        const u = String(rq.uri || '/'), q = u.indexOf('?');
        const rel = q >= 0 ? u.slice(0, q) : u;
        search = q >= 0 ? u.slice(q) : '';
        p = (api.root === '' ? '' : '/' + api.root) + rel;
    }
    const method = String(rq.method || 'POST').toUpperCase();
    const b = rq.body === undefined || rq.body === null ? Buffer.from('', 'utf8') : bytes(rq.body);
    const headers = new HeaderStore(rq.headers || {});
    // An HTTP/1.1 client declares a body it sends (Content-Length, or Transfer-Encoding), and the gateway hands the
    // script the headers as sent; exactHeaders: true sends only the headers the test names.
    if (b.length && !rq.exactHeaders && !headers.has('Content-Length') && !headers.has('Transfer-Encoding')) { headers.set('Content-Length', String(b.length)); }
    return { method: method, path: String(p), search: search === undefined ? '' : String(search), headers: headers, body: b };
}
function newTxn(spec) {
    const a = spec.api || {};
    const api = { root: a.root === undefined ? 'llm' : String(a.root).replace(/^\/+/, ''), name: a.name === undefined ? 'airs-llm' : a.name,
                  properties: a.properties === undefined ? { 'prisma-airs-api-key': KEY } : a.properties, operationPath: a.operationPath };
    const request = requestOf(spec, api);
    if (api.operationPath === undefined) { api.operationPath = api.root === '' ? request.path : request.path.slice(api.root.length + 1) || '/'; }
    const txn = {
        api: api, request: request, ids: Object.assign({ global: GTID }, spec.ids || {}), airs: spec.airs || [], calls: [], logs: [], rejects: [],
        vars: new Map(), varWrites: [], steps: {}, message: null, original: null, harnessError: null, files: spec.files || {},
        glueSource: typeof spec.glueSource === 'string' ? spec.glueSource : null, faults: spec.faults || {},
        modules: Object.assign({ 'airs-core': MODULE_FILES['airs-core'], 'airs-streams': MODULE_FILES['airs-streams'], 'airs-settings': settingsModule(spec) }, spec.modules || {}),
        paramsFor: function (leg) {
            // Each step names its leg, as the policy requires and every shipped assembly does, unless the test names it.
            const p = {};
            if (spec.legParam !== false) { define(p, 'leg', leg); }
            Object.keys(spec.params || {}).forEach(function (k) { define(p, k, spec.params[k]); });
            const mine = (spec.paramsFor || {})[leg] || {};
            Object.keys(mine).forEach(function (k) { define(p, k, mine[k]); });
            return p;
        }
    };
    Object.keys(spec.vars || {}).forEach(function (k) { txn.vars.set(k, spec.vars[k]); });
    // The client's request: a message with no body bytes has no body object.
    const body = request.body.length ? Buffer.from(request.body) : null;
    txn.original = newMessage(request.headers.clone(), body, undefined, undefined);
    txn.original.nullText = body === null && spec.nullBody === 'text';
    return txn;
}

// The backend's reply: { status, reason, headers, body }, a recorded Bedrock answer { bedrock: name }, a recorded SSE stream
// { sse: 'anthropic/plain' }, or a generated event stream { stream: name }.
function backendReply(r) {
    if (!r) { throw new HarnessError('the backend was called, and the test named no reply'); }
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
    return { status: r.status === undefined ? 200 : r.status, reason: r.reason, headers: Object.assign({}, r.headers || {}), body: bytes(r.body) };
}

/*
 * run(spec): one API call through the assembly. spec:
 *   request    { method, uri (API-relative path and query, as sent: a model id stays encoded), headers, body }, or
 *              { method, path (the base path included), search, headers, body }; a body comes with Content-Length,
 *              as an HTTP/1.1 client sends it, unless the headers name one or Transfer-Encoding, or exactHeaders: true
 *   api        { root (default 'llm'; '' for an API at '/'), name, properties (default: prisma-airs-api-key = KEY), operationPath }
 *   params / paramsFor { request, response }: the policy's properties (local.parameter.<name>)
 *   settings   values over the shipped airs-settings.js (whose currentProfile is set to PROFILE_NAME); null: no module;
 *              settingsSource: the module's text, or 'shipped' for the file unchanged
 *   airs       the answer each scan gets, in order: a recorded answer's name, { fixture, change(body) }, { status, body },
 *              { timeout: true }, { refused: true } (no connection), { throws: true }, or a function of the call
 *   backend    the backend's reply (see backendReply), or a function of what the backend received
 *   legs       ['request'] stops before the backend's reply; ['response'] runs the response step alone (the hand-off from
 *              vars); the default runs both
 *   onReject   'catch' (default), 'none' or 'preflow-catch' (see the header); afterBlock: 'postflow'; handler: a reply
 *   invokeOutput  the name of the variable an invoke writes its reply to (its Output): the response step then finds the
 *              message as the client's request, its body empty and no status (measured, M15)
 *   legParam   false: the steps get no leg property unless the test names one (by default each step names its own)
 *   vars       context variables before the first step (a hand-off for a response step run alone)
 *   nullBody   'text': a request with no body gets a body object that reads as the text null
 *   faults     { request: ['readAsBuffer' | 'read-nothing' | 'write' | 'set-body' | 'header.set'], response: [...] }:
 *              stand-in faults ('read-nothing': a read that gives no error and nothing at all, not even an empty buffer)
 *   modules    { 'airs-core': a file, { source }, or null; any other name a stand-in requires }; glueSource: the policy's text
 *   ids        { global (null: no such variable) }
 * The result: client (status, reason, headers by lower-case name, headersAsSent, body, text) or null when the run
 * stopped before the client's answer; backend (method, path, search, uri, headers, body, text) or null when the invoke
 * was skipped; calls (each urlopen call), logs, rejects, ops ({ request, response }: what each step changed), varWrites,
 * state (airs.state, parsed), stateAfterRequest, noBodyObject ({ request, response }), uncaught (an exception that left a
 * step, with its leg) and trap (true when a pre-flow's own catch let the API run).
 */
async function run(spec) {
    spec = spec || {};
    const txn = newTxn(spec);
    const legs = spec.legs || ['request', 'response'];
    const out = { txn: txn, client: null, backend: null, uncaught: null, trap: false, stateAfterRequest: undefined };
    function done(client) {
        if (txn.harnessError) { throw txn.harnessError; }
        out.client = client;
        out.calls = txn.calls;
        out.scans = txn.calls.map(function (c) { return c.json; });
        out.logs = txn.logs;
        out.rejects = txn.rejects;
        out.varWrites = txn.varWrites;
        out.ops = { request: txn.steps.request ? txn.steps.request.ops : null, response: txn.steps.response ? txn.steps.response.ops : null };
        out.noBodyObject = { request: txn.steps.request ? txn.steps.request.noBodyObject : null, response: txn.steps.response ? txn.steps.response.noBodyObject : null };
        out.stateText = txn.vars.get('airs.state');
        try { out.state = typeof out.stateText === 'string' ? JSON.parse(out.stateText) : undefined; } catch (e) { out.state = undefined; }
        return out;
    }
    function stepCrashed(step) { out.uncaught = step.error; return done(crashed(txn.message)); }
    // Until the invoke, the message is the client's request.
    txn.message = newMessage(txn.original.headers.clone(), txn.original.body === null ? null : Buffer.from(txn.original.body), undefined, undefined);
    txn.message.nullText = txn.original.nullText;
    if (legs.indexOf('request') >= 0) {
        const s = await runStep(txn, 'request');
        out.stateAfterRequest = txn.vars.get('airs.state');
        if (s.error) { return stepCrashed(s); }
        if (s.rejects.length) {
            const how = spec.onReject || 'catch';
            if (how !== 'preflow-catch') {
                const answer = afterReject(txn.message, s.rejects[0], how);
                if (how !== 'catch' || spec.afterBlock !== 'postflow') { return done(answer); }
                // A global post-flow runs on the answer the API's catch gave, or on what the catch's own steps left.
                if (spec.handler) { const h = backendReply(spec.handler); txn.message = newMessage(new HeaderStore(h.headers), Buffer.from(h.body), h.status, h.reason || REASONS[h.status] || ''); }
                const p = await runStep(txn, 'response');
                if (p.error) { return stepCrashed(p); }
                if (p.rejects.length) { return done(afterReject(txn.message, p.rejects[0], 'none')); }
                return done(asSent(txn.message));
            }
            out.trap = true;                                         // the pre-flow caught its own block: the API runs
        }
    }
    const m = txn.message;
    const sent = m.body === null ? Buffer.from('', 'utf8') : Buffer.from(m.body);
    out.backend = { method: txn.request.method, path: txn.request.path, search: txn.request.search, uri: txn.request.path + txn.request.search,
                    headers: m.headers.lower(), headersAsSent: m.headers.object(), body: sent, text: sent.toString('utf8') };
    if (legs.indexOf('response') < 0) { return done(null); }
    const r = backendReply(typeof spec.backend === 'function' ? spec.backend(out.backend) : spec.backend);
    if (spec.invokeOutput) {
        // Measured (M15): an invoke whose Output is a variable puts the reply there (status.code, headers, body) and leaves
        // the message as the client's request: its headers as they were, its body read empty, no status.
        txn.vars.set(spec.invokeOutput + '.status.code', r.status);
        txn.vars.set(spec.invokeOutput + '.headers', Object.assign({}, r.headers));
        txn.vars.set(spec.invokeOutput + '.body', Buffer.from(r.body));
        txn.message = newMessage(m.headers.clone(), Buffer.from('', 'utf8'), undefined, undefined);
        const s3 = await runStep(txn, 'response');
        if (s3.error) { return stepCrashed(s3); }
        if (s3.rejects.length) { return done(afterReject(txn.message, s3.rejects[0], spec.onReject === 'none' ? 'none' : 'catch')); }
        return done(asSent(txn.message));
    }
    const rs = new HeaderStore(r.headers);
    let body = r.body;
    // Measured (M9): a gzip reply arrives inflated, its Content-Encoding removed.
    if (String(rs.get('Content-Encoding') || '').toLowerCase() === 'gzip') { body = zlib.gunzipSync(body); rs.remove('Content-Encoding'); }
    // Measured (M16, 19 Nov): the step after the invoke sees no Content-Length or Transfer-Encoding on a reply, with a body
    // or without (the gateway frames the client's answer itself), except a HEAD's Content-Length, as the backend sent it.
    // Every reply has a body object: it reads the reply's bytes (an empty buffer when there are none), and a HEAD's reads
    // as nothing at all.
    const head = txn.request.method === 'HEAD';
    if (!head) { rs.remove('Content-Length'); rs.remove('Transfer-Encoding'); }
    txn.message = newMessage(rs, Buffer.from(body), r.status, r.reason === undefined ? (REASONS[r.status] || '') : r.reason);
    txn.message.headRead = head;
    const s2 = await runStep(txn, 'response');
    if (s2.error) { return stepCrashed(s2); }
    // Measured (M15): a response step's reject with a catch for its name gives the client the message as written; without
    // one, the message's status (the reply's, unless the step set one), reason and headers with IBM's error JSON.
    if (s2.rejects.length) { return done(afterReject(txn.message, s2.rejects[0], spec.onReject === 'none' ? 'none' : 'catch')); }
    return done(asSent(txn.message));
}

module.exports = {
    run: run, afterReject: afterReject, ibmError: ibmError, HarnessError: HarnessError, HeaderStore: HeaderStore,
    KEY: KEY, GTID: GTID, PROFILE: PROFILE, BLOCK_ERROR: BLOCK_ERROR, IBM_500: IBM_500, FRONT: FRONT,
    GLUE_FILE: GLUE_FILE, SETTINGS_FILE: SETTINGS_FILE, CORE_FILE: MODULE_FILES['airs-core'], STREAMS_FILE: MODULE_FILES['airs-streams'],
    APIC: APIC, GS: GS, FX: FX, recorded: recorded
};
