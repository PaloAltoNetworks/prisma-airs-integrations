'use strict';
/*
 * airs-apic.js: Prisma AIRS for IBM API Connect, as one GatewayScript for the DataPower API Gateway (both legs).
 *
 * API Connect runs it as the user-defined policy prisma-airs: in an API's assembly (a request step before the invoke,
 * a response step after it), or from a global pre-flow and post-flow. It reads the message whole, asks airs-core.js
 * what to scan, sends each scan to Prisma AIRS in turn, and then lets the message go on (as it was, or masked) or
 * answers the client itself, in the client's own format. The request step leaves one hand-off for the response step and
 * each step writes one log line.
 *
 * The platform rules it keeps were measured on DataPower Gateway for Developers 11.0.0.2sr2, API Gateway service
 * (VERIFICATION.md):
 *   - the message: context.message.body.readAsBuffer and .write (a write keeps Content-Type), context.message.header,
 *     context.message.statusCode = 'code reason'; the request's facts from context.get('request.*'); reading a body
 *     doesn't consume it, so a message that passes is left untouched, but for a request's Accept-Encoding and its offer of
 *     HTTP/2, which don't go on;
 *   - until the invoke, the message IS the client's request, its headers included: an answer removes every header
 *     first, or an error answer would echo them back (Authorization included);
 *   - a body is read as it is, whatever the headers say: the gateway drops Transfer-Encoding from the message's headers
 *     (a chunked request), and a body an earlier step wrote comes with no length or a stale one. Only a request whose
 *     headers declare no body and that reads as the text null has none: a GET's absent body reads so;
 *   - after the invoke the message's headers hold no Content-Length or Transfer-Encoding (a HEAD's Content-Length only),
 *     and every reply has a body object: a reply read whole that gave no bytes has no body (a HEAD's reads as nothing);
 *   - the request step answers by writing the answer and then context.reject(BLOCK_ERROR): the invoke is skipped. An
 *     assembly catch for BLOCK_ERROR (any handler, even an empty one) gives the client exactly that answer; without one,
 *     the client gets its status, reason and headers inside IBM's error JSON. In a global pre-flow the block must never
 *     be caught: a pre-flow that catches its own error lets the API run;
 *   - the response step answers by replacing the reply (no reject): nothing of the reply is left, and the client gets
 *     the answer as written, from an API assembly and from a global post-flow alike. It needs the reply in the message:
 *     an invoke whose output is a variable leaves the message as the client's request, with no status;
 *   - the leg property is required. A step that can't tell its leg, or a response step with no reply in the message,
 *     answers and rejects: on either side of the invoke a reject ends the assembly (a catch for BLOCK_ERROR gives the
 *     client the answer as written; without one, IBM's error JSON replaces the message);
 *   - it never throws, but for one case: an exception gives a 500 that echoes the message's headers, so every failure is
 *     answered here. The case: a reply the step could not replace (both ways of writing a body failed), with its headers
 *     already removed. An exception there replaces the reply with IBM's error JSON, and nothing of the reply goes on;
 *   - each scan: urlopen with the TLS client profile named 'client:<name>' (the plain name has no credentials here) and
 *     a time limit. The domain's user agent doesn't reach these calls, so the key travels from API Connect: the policy
 *     property apiKey (typically $(a catalog property)), else the API property named in keyProperty;
 *   - the hand-off: the context variable airs.state (JSON text);
 *   - the core, the stream codec and the settings load with relative require: they sit beside this file, wherever
 *     the policy is installed (__dirname doesn't exist here, and fs needs an absolute URL).
 * The log line holds no content, no key, no profile and no session id.
 */

const BLOCK_ERROR = 'PrismaAIRSBlock';      // the error name a request step rejects with (an assembly catch names it)
const STATE_VAR = 'airs.state';             // the hand-off from the request step to the response step, as JSON text
const DEFAULT_KEY_PROPERTY = 'prisma-airs-api-key';
const DEFAULT_TLS_PROFILE = 'airs-tls';
// The core's settings, as airs-core.js names them (SETTING_NAMES there; a test keeps the two lists the same), and the
// policy's own properties.
const SETTING_NAMES = ['type', 'apiFormat', 'enforcementMode', 'failOpen', 'failClosedOnUnknown', 'onScanError', 'scanMessageRoles', 'maxScanChars', 'truncationFailClosed', 'applyDlpMasking', 'mcpBatchLimit', 'blockStatus', 'appName', 'agentId', 'agentVersion', 'airsDescriptions', 'prismaAirsEndpoint', 'currentProfile', 'toolProfile', 'allowDocumentReferences'];
const OWN_PARAMS = ['leg', 'apiKey', 'keyProperty', 'tlsClientProfile', 'blockAnswer'];

// The platform's module and the policy's other files. One that doesn't load (a partial install: DataPower's own export
// of the policy holds only this file) must not end the step with an exception, which would echo the client's headers:
// the step then answers with a fixed refusal of its own (installRefusal).
let urlopen = null, core = null, streams = null, missing = '';
try { urlopen = require('urlopen'); } catch (e) { missing = 'urlopen'; }
try { core = require('./airs-core.js'); } catch (e) { missing = missing || 'airs-core.js'; }
try { streams = require('./airs-streams.js'); } catch (e) { missing = missing || 'airs-streams.js'; }
// A file that loads but is empty or cut short is as good as missing: each must have what this script calls.
const CORE_NAMES = ['settings', 'detect', 'requestLeg', 'responseLeg', 'judge', 'passes', 'decide', 'refusal', 'logLine'], STREAM_NAMES = ['assembleReply', 'refusalStream'];
function has(m, names) { return m !== null && m !== undefined && names.every(function (n) { return typeof m[n] === 'function'; }); }
if (!missing && !(has(core, CORE_NAMES) && has(core.lib, ['duplicateKey', 'parseUri', 'formatByPath', 'trimEnd']) && core.BACKSTOP && Array.isArray(core.FORMATS))) { missing = 'airs-core.js'; }
if (!missing && !has(streams, STREAM_NAMES)) { missing = 'airs-streams.js'; }
// The settings: the one file edited before the upload. One that doesn't load (a typo) is a settings file the core can't
// read, so every request is refused as config, rather than an exception leaving the script here.
let defaults;
try { defaults = require('./airs-settings.js'); } catch (e) { defaults = 'unreadable'; }

const t0 = Date.now();
// What this step knows so far, for the answer when a step fails.
const leg = { name: '', cfg: null, plan: null, carry: undefined, body: null, status: null, ctype: '', answered: false, rejected: false, logged: false,
              mustReject: false, replaced: false, another: false };

/* ---- small helpers ------------------------------------------------------------------------------------------------ */

function get(name) {
    let v;
    try { v = context.get(name); } catch (e) { v = undefined; }
    return v;
}
function text(v) { return v === undefined || v === null ? '' : String(v); }
function asBuffer(x) {
    if (Buffer.isBuffer(x)) { return x; }
    return Buffer.from(x === undefined || x === null ? '' : String(x), 'utf8');
}
function parsed(t) {
    if (typeof t !== 'string' || t === '') { return undefined; }
    try { return JSON.parse(t); } catch (e) { return undefined; }
}
function headerOf(headers, name) {
    const n = name.toLowerCase();
    for (const k in headers || {}) { if (Object.prototype.hasOwnProperty.call(headers, k) && k.toLowerCase() === n) { return text(headers[k]); } }
    return '';
}
function failureMessage() {
    try { return JSON.parse(core.BACKSTOP.body).error.message; } catch (e) { return 'Prisma AIRS could not complete its check, so this was not passed on.'; }
}
// The stream kind a Content-Type names: 'sse', 'eventstream', or '' for anything else.
function streamKind(ctype) {
    const mt = text(ctype).split(';')[0].trim().toLowerCase();
    if (mt === 'text/event-stream') { return 'sse'; }
    if (mt === 'application/vnd.amazon.eventstream') { return 'eventstream'; }
    return '';
}
// The policy's properties: the core's settings and the policy's own, as API Connect passes them (local.parameter.*).
function params() {
    const p = {};
    SETTING_NAMES.concat(OWN_PARAMS).forEach(function (n) {
        const v = get('local.parameter.' + n);
        if (v !== undefined && v !== null && text(v).trim() !== '') { p[n] = v; }
    });
    return p;
}
// Which leg this step is: the leg property, required ('invalid' when it is blank or names no leg). A status in the
// message is not a leg: an earlier step can set one before the invoke, and an invoke whose output is a variable leaves
// none after it (measured).
function whichLeg(p) {
    const named = text(p.leg).trim().toLowerCase();
    return named === 'request' || named === 'response' ? named : 'invalid';
}
// Whether the message holds a reply: a status, which the invoke sets (or a step that wrote one).
function hasReply() {
    const st = get('message.status.code');
    return !(st === undefined || st === null || st === '');
}
// The core's settings without this policy's own properties (they aren't the core's, which refuses a name it doesn't know).
function coreParams(p) {
    const out = {};
    Object.keys(p).forEach(function (k) { if (OWN_PARAMS.indexOf(k) < 0) { out[k] = p[k]; } });
    return out;
}
// Whether the core reads this path as an API of its own (a Bedrock path read one way only, or a path whose end names
// an API).
function namesApi(path) {
    const u = core.lib.parseUri(path);
    if (u.odd) { return false; }
    const f = core.lib.formatByPath(core.lib.trimEnd(u.path, '/'));
    return f !== null && f !== 'unknown';
}
// The request as the core reads it: the path the backend gets, kept as sent (a model id stays encoded), and the query as
// sent. request.path holds the API's base path, and an invoke to $(request.path) sends it whole: so the whole path when
// it names an API (a base path /model in front of Bedrock's /model/<id>/converse), else the path without the base path
// (/bedrock/model/<id>/converse reads as Bedrock's own: the Bedrock paths are anchored at /model/).
function requestInfo() {
    let path = text(get('request.path'));
    const root = text(get('api.root')).replace(/^\/+|\/+$/g, '');
    if (root !== '' && (path === '/' + root || path.indexOf('/' + root + '/') === 0) && !namesApi(path)) { path = path.slice(root.length + 1) || '/'; }
    return {
        method: text(get('request.verb')) || 'POST',
        uri: path + text(get('request.search')),
        transactionId: text(get('session.globalTransactionID')),
        serverName: text(get('api.name'))
    };
}
function messageHeaders() {
    try { return context.message.headers || {}; } catch (e) { return {}; }
}
// The message's body, read whole. A message with no body (a GET, measured) has no body object: that is an empty body. A
// body object that can't be read is an error (the step refuses), never an empty body.
function readBody(cb) {
    let b = null;
    try { b = context.message.body; } catch (e) { b = null; }
    if (!b) { cb(null, Buffer.from('', 'utf8')); return; }
    if (typeof b.readAsBuffer !== 'function') { cb(new Error('the body can not be read'), null); return; }
    b.readAsBuffer(cb);
}
// Writes the message's body; a message with no body object (a GET) gets one through context.set, as IBM's samples write,
// and so does a message whose body object refuses the write (else the message would go on as it came).
function writeBody(buf) {
    let b = null;
    try { b = context.message.body; } catch (e) { b = null; }
    if (b && typeof b.write === 'function') {
        try { b.write(buf); return; } catch (e) { /* context.set below */ }
    }
    context.set('message.body', buf);
}

/* ---- the key and the scans ---------------------------------------------------------------------------------------- */

// The key: the apiKey property (API Connect puts a catalog property's value there), else the API property named in
// keyProperty. '' when neither is set: the core then refuses as for a key Prisma AIRS rejects.
function apiKey(p) {
    const direct = text(p.apiKey).trim();
    if (direct !== '' && direct.indexOf('$(') !== 0) { return direct; }
    const name = text(p.keyProperty).trim() || DEFAULT_KEY_PROPERTY;
    return text(get('api.properties.' + name)).trim();
}
function tlsProfile(p) {
    const name = text(p.tlsClientProfile).trim() || DEFAULT_TLS_PROFILE;
    return name.indexOf('client:') === 0 ? name : 'client:' + name;
}
// One scan: { status, body } read with readAsBuffer, or { error } when there was none. With no key there is no call:
// the answer is the one Prisma AIRS gives an unknown key (401), so the core refuses whatever failOpen says.
function scan(item, key, profile, done) {
    let called = false;
    function once(a) { if (!called) { called = true; done(a); } }
    if (key === '') { once({ status: 401, body: '' }); return; }
    const headers = {};
    Object.keys(item.headers || {}).forEach(function (k) { headers[k] = item.headers[k]; });
    headers['x-pan-token'] = key;
    const options = { target: item.url, method: item.method || 'post', headers: headers, data: item.body,
                      timeout: item.timeout, sslClientProfile: profile };
    try {
        urlopen.open(options, function (err, res) {
            if (err || !res) { once({ error: 'no answer' }); return; }
            const status = res.statusCode;
            try {
                res.readAsBuffer(function (e2, buf) { once({ status: status, body: e2 || !buf ? '' : buf }); });
            } catch (e3) {
                if (called) { throw e3; }                              // it came from the steps after the read
                once({ status: status, body: '' });
            }
        });
    } catch (e) {
        if (called) { throw e; }
        once({ error: 'the call could not be made' });
    }
}
// The plan's scans in order; the next runs only while the core says the leg may go on.
function runScans(plan, cfg, p, done) {
    const list = plan.route === 'scan' && plan.scans ? plan.scans : [], judged = [];
    if (!list.length) { done(judged); return; }
    const key = apiKey(p), profile = tlsProfile(p);
    (function next(i) {
        scan(list[i], key, profile, safe(function (answer) {
            const j = core.judge(answer);
            judged.push(j);
            if (i + 1 >= list.length || !core.passes(plan, j, cfg)) { done(judged); return; }
            next(i + 1);
        }));
    })(0);
}

/* ---- the hand-off ------------------------------------------------------------------------------------------------- */

function store(state) {
    try { context.set(STATE_VAR, JSON.stringify(state)); } catch (e) { /* the response step then finds none and refuses */ }
}
// What a response step needs to answer in the client's format; pending until the request step has decided.
function early(p, isPending) {
    return { v: 1, pending: !!isPending, format: p.format, stream: p.stream, mcpPath: !!p.mcpPath, mcpMethod: p.mcpMethod || '', mcpId: p.mcpId || '',
             path: p.path || '', model: p.model || '', bodyModel: p.bodyModel || '', reqBody: p.format === 'mcp' ? (p.raw || '') : '',
             txnId: p.txnId || '', dpTxnId: p.dpTxnId || '' };
}
// The request step's object, or undefined: none, not a JSON object, or pending (the request step stopped before its
// decision). The core then refuses the reply (failure).
function readState() {
    let raw = get(STATE_VAR);
    if (Buffer.isBuffer(raw)) { raw = raw.toString('utf8'); }
    const s = parsed(raw);
    if (s === null || typeof s !== 'object' || Array.isArray(s) || s.pending === true) { return undefined; }
    return s;
}
// The hand-off of a request step that answered the client: the response step passes that answer on as it is.
function answeredState(base, ans) {
    const s = base || {};
    s.answered = true;
    s.answerStatus = ans.status;
    s.answerType = ans.contentType;
    s.answerHeaders = ans.headers;
    s.answerBody = ans.body.toString('base64');
    return s;
}

/* ---- answers ------------------------------------------------------------------------------------------------------ */

// A refusal from the core as bytes: a streamed refusal is written by airs-streams.js in the client's stream kind.
function answerOf(r) {
    let body = null, type = r.contentType || 'application/json';
    if (r.streaming) {
        const s = streams.refusalStream(r.format, r.message, { model: r.model });
        if (s && s.body) { body = s.body; type = s.contentType; }
    }
    if (body === null) {
        body = r.body !== null && r.body !== undefined ? r.body : JSON.stringify(r.json);
        if (r.streaming) { type = 'application/json'; }
    }
    const headers = {};
    Object.keys(r.headers || {}).forEach(function (k) { if (k.toLowerCase() !== 'content-type') { headers[k] = text(r.headers[k]); } });
    return { status: r.status, reason: r.reason || '', headers: headers, contentType: type, body: asBuffer(body), message: text(r.message) };
}
// The core's fixed answer: HTTP 503, plain JSON, kind failure.
function backstop() {
    const headers = {};
    Object.keys(core.BACKSTOP.headers).forEach(function (k) { if (k.toLowerCase() !== 'content-type') { headers[k] = core.BACKSTOP.headers[k]; } });
    return { status: core.BACKSTOP.status, reason: core.BACKSTOP.reason, headers: headers, contentType: core.BACKSTOP.contentType,
             body: asBuffer(core.BACKSTOP.body), message: failureMessage() };
}
const REASONS = { 200: 'OK', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed',
                  413: 'Payload Too Large', 415: 'Unsupported Media Type', 422: 'Unprocessable Entity', 429: 'Too Many Requests',
                  500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout' };
function statusLine(status, reason) {
    const n = parseInt(status, 10);
    const code = n >= 100 && n <= 599 ? n : 503;
    return code + ' ' + (text(reason).trim() || REASONS[code] || 'Error');
}
// The last answer, when even the core's own can't be had: the same words, written out here.
const FIXED = '{"error":{"message":"Prisma AIRS could not complete its check, so this was not passed on.","type":"prisma_airs_unavailable","code":"prisma_airs_unavailable"}}';
function lastAnswer() {
    try { return backstop(); } catch (e) {
        return { status: 503, reason: 'Service Unavailable', headers: { 'x-airs-blocked': 'true', 'x-airs-kind': 'failure' }, contentType: 'application/json',
                 body: asBuffer(FIXED), message: JSON.parse(FIXED).error.message };
    }
}
// The message becomes the answer: every header the message held is removed first (before the invoke they are the
// client's own), then the answer's body (next, so a call that fails after it can't leave the message's own body), its
// headers, type and status.
function writeAnswer(ans) {
    Object.keys(messageHeaders()).forEach(function (k) { try { context.message.header.remove(k); } catch (e) { /* gone */ } });
    writeBody(ans.body);
    leg.replaced = true;
    Object.keys(ans.headers).forEach(function (k) { context.message.header.set(k, ans.headers[k]); });
    context.message.header.set('Content-Type', ans.contentType);
    context.message.statusCode = statusLine(ans.status, ans.reason);
    leg.answered = true;
}
// The request step answers the client itself: the answer, then the reject that skips the invoke. blockAnswer=error is for
// a global pre-flow, which must not catch the block: there the gateway's error JSON replaces the body, so the answer
// takes an error status (a refusal that is a 2xx in the client's own format would read as a success): 503 for a failure
// or a setting it can't read, 403 for the rest; a status that is already an error stays. A blockAnswer that names neither
// form (a typo, refused as config) takes the error status too: in a pre-flow a 2xx would read as a success.
function refuseRequest(ans) {
    const form = text(leg.params && leg.params.blockAnswer).trim().toLowerCase();
    if (form !== '' && form !== 'client' && !(ans.status >= 400)) {
        const kind = text(ans.headers['x-airs-kind']);
        ans.status = kind === 'failure' || kind === 'config' ? 503 : 403;
        ans.reason = '';
    }
    // The reject skips the invoke even when the answer could not be written whole: the request never goes on. Once.
    try { writeAnswer(ans); } finally {
        if (!leg.rejected) { leg.rejected = true; context.reject(BLOCK_ERROR, ans.message || 'Prisma AIRS refused this request.'); }
    }
}
// What a request that goes on leaves behind: Accept-Encoding, so the reply comes back uncompressed (the gateway undoes gzip,
// and a reply in br or zstd couldn't be read), and an offer of HTTP/2 (plan.h2c), which the backend would take up.
function dropHeaders(plan) {
    (plan && plan.h2c ? ['Accept-Encoding', 'Upgrade', 'HTTP2-Settings'] : ['Accept-Encoding']).forEach(function (n) {
        try { context.message.header.remove(n); } catch (e) { /* not there, or it stays: the gateway undoes a gzip reply */ }
    });
}
// A masked body goes on: its own Content-Type set again (a request that came without one gets application/json, the type
// Bedrock assumes).
function rewrite(buf) {
    if (leg.ctype) { context.message.header.set('Content-Type', leg.ctype); }
    else if (leg.name === 'request' && leg.plan && leg.plan.format && leg.plan.format !== 'unknown') { context.message.header.set('Content-Type', 'application/json'); }
    writeBody(buf);
}

/* ---- the log line ------------------------------------------------------------------------------------------------- */

function log(line, refused) {
    if (leg.logged) { return; }
    leg.logged = true;
    const t = JSON.stringify(line);
    if (refused) { console.warn(t); } else { console.info(t); }
}
function shouldWarn(d) { return d.action === 'refuse' || (d.outcome !== '' && d.outcome !== 'allow' && d.outcome !== 'mask'); }

/* ---- a step that fails ---------------------------------------------------------------------------------------------
 * Nothing goes on unchecked and the client never gets the platform's 500 (which echoes its headers): the answer is a
 * failure refusal in the client's format (the core's fixed 503 JSON when the format is unknown). In monitor mode a
 * message already read goes on unchanged, logged. */
function planFor(cfg) {
    if (leg.plan) { return Object.assign({}, leg.plan, { route: 'refuse' }); }
    const info = requestInfo();
    let headers = {};
    try { headers = get('request.headers') || {}; } catch (e) { headers = {}; }
    const p = core.detect({ method: info.method, uri: info.uri, headers: headers, body: '', transactionId: info.transactionId, serverName: info.serverName }, cfg);
    const c = leg.carry;
    if (leg.name === 'response' && c) {
        p.format = typeof c.format === 'string' ? c.format : 'unknown';
        p.stream = typeof c.stream === 'string' ? c.stream : 'none';
        p.mcpPath = !!c.mcpPath; p.mcpId = typeof c.mcpId === 'string' ? c.mcpId : '';
        p.model = typeof c.model === 'string' ? c.model : ''; p.bodyModel = typeof c.bodyModel === 'string' ? c.bodyModel : '';
        p.reqBody = parsed(c.reqBody);
        if (typeof c.txnId === 'string' && c.txnId !== '') { p.txnId = c.txnId; }
    }
    p.leg = leg.name === 'response' ? 'response' : 'request';
    p.route = 'refuse';
    return p;
}
function fail(e) {
    try {
        const cfg = leg.cfg || core.settings(defaults, {}, leg.name === 'response' ? 'response' : 'request');
        const p = planFor(cfg);
        const name = e && e.name ? text(e.name).replace(/[^A-Za-z]/g, '').slice(0, 40) : 'Error';
        const d = { mode: cfg.mode, route: 'refuse', stream: p.stream, outcome: 'failure', kind: 'failure', detections: '', scanId: '', airsStatus: '',
                    chars: '', scans: '', masked: false, note: 'the ' + (leg.name || 'request') + ' step stopped (' + name + ')' };
        if (leg.answered) { d.note += ' after its answer'; log(core.logLine(p, d, Date.now() - t0), true); return; }
        if (cfg.mode === 'monitor' && leg.body !== null) {
            d.outcome = 'failed_open'; d.kind = ''; d.route = 'pass';
            d.note += '; monitor mode, not enforced';
            if (leg.name === 'request') { store(early(p, false)); dropHeaders(p); }
            log(core.logLine(p, d, Date.now() - t0), true);
            return;                                                    // the message's body was never changed: it goes on as it came
        }
        let ans = null;
        if (core.FORMATS.indexOf(p.format) >= 0) {
            ans = answerOf(core.refusal(p, { kind: 'failure', message: failureMessage(), category: '', scanId: '' }, cfg));
        }
        if (!ans) { ans = backstop(); }
        log(core.logLine(p, d, Date.now() - t0), true);
        if (leg.name === 'response' && !leg.mustReject) { writeAnswer(ans); return; }
        store(answeredState(early(p, false), ans));
        refuseRequest(ans);
    } catch (e3) {
        // The fixed answer, written as plainly as possible. A request is rejected whatever happens (refuseRequest rejects
        // in its finally). A reply whose body could not be replaced must not go on: the step ends with this exception, and
        // the gateway's error JSON replaces the reply (measured, on the response leg); writeAnswer removed its headers
        // first. A reply whose body was replaced (a header that failed after it) has nothing of the reply left.
        if (leg.answered || leg.rejected) { return; }
        if (leg.name === 'response' && !leg.mustReject) {
            try { writeAnswer(lastAnswer()); return; } catch (e4) { if (!leg.replaced) { throw e3; } }
            return;
        }
        try { refuseRequest(lastAnswer()); } catch (e4) { /* the reject ran in refuseRequest's finally */ }
    }
}
// A callback for the platform: an exception in it ends the step with the failure answer.
function safe(fn) {
    return function () {
        try { return fn.apply(null, arguments); } catch (e) { fail(e); return undefined; }
    };
}

/* ---- the request step --------------------------------------------------------------------------------------------- */

function finishRequest(plan, d, p) {
    if (d.action === 'refuse') {
        const ans = answerOf(d.refusal);
        store(answeredState(d.carry, ans));
        log(core.logLine(plan, d, Date.now() - t0), shouldWarn(d));
        refuseRequest(ans);
        return;
    }
    store(d.carry);
    dropHeaders(plan);
    if (d.action === 'mask') { rewrite(asBuffer(d.body)); }
    log(core.logLine(plan, d, Date.now() - t0), shouldWarn(d));
}
function requestStep(p) {
    readBody(safe(function (err, buf) {
        const headers = messageHeaders();
        leg.ctype = headerOf(headers, 'Content-Type');
        if (err) { throw new Error('the request body could not be read'); }
        const declared = parseInt(headerOf(headers, 'Content-Length'), 10) > 0 || headerOf(headers, 'Transfer-Encoding') !== '';
        const raw = buf === undefined || buf === null ? Buffer.from('', 'utf8') : asBuffer(buf);
        // The body as read, whatever the headers say (a chunked request's Transfer-Encoding is gone from them, and a body an
        // earlier step wrote has no length: measured). Only the text null with no body declared is none: a GET's absent body.
        const body = !declared && raw.length === 4 && raw.toString('utf8') === 'null' ? Buffer.from('', 'utf8') : raw;
        leg.body = body;
        const info = requestInfo();
        const req = { method: info.method, uri: info.uri, headers: headers, body: body, transactionId: info.transactionId, serverName: info.serverName };
        const plan = core.requestLeg(req, leg.cfg);
        leg.plan = plan;
        store(early(plan, true));
        runScans(plan, leg.cfg, p, safe(function (judged) {
            finishRequest(plan, core.decide(plan, judged, leg.cfg), p);
        }));
    }));
}

/* ---- the response step -------------------------------------------------------------------------------------------- */

// A streamed reply in a format the stream readers know: its JSON shape for the core.
function assemble(reply, carry) {
    const kind = streamKind(leg.ctype);
    if (!kind || !carry || core.FORMATS.indexOf(carry.format) < 0) { return; }
    const r = streams.assembleReply(carry.format, kind, reply.body, leg.ctype, { duplicateKey: core.lib.duplicateKey });
    reply.streamed = kind;
    if (r && r.json !== undefined) { reply.json = r.json; }
    else if (r && r.exception) { reply.exception = r.exception; }
    else { reply.unreadable = r && typeof r.unreadable === 'string' ? r.unreadable : 'its stream could not be read'; }
}
// The reply's headers as the core reads them. The step after the invoke sees no Content-Length or Transfer-Encoding on a
// reply (measured: the gateway frames the client's answer itself; only a HEAD's Content-Length shows), so the core's rule
// that Content-Length: 0 means no body can't see one. A reply read whole that gave an empty buffer, or nothing at all for
// a HEAD (whose reply never has a body, and reads so), has no body: the core gets Content-Length: 0. Any other read keeps
// the headers as seen: an allow leaves the message as it is, so a read that gave nothing must not pass a reply unscanned.
function replyHeaders(seen, buf, err) {
    const none = !err && (Buffer.isBuffer(buf) ? buf.length === 0 : (buf === undefined || buf === null) && text(get('request.verb')).toUpperCase() === 'HEAD');
    if (!none) { return seen; }
    const out = {};
    Object.keys(seen || {}).forEach(function (k) {
        const n = k.toLowerCase();
        if (n !== 'content-length' && n !== 'transfer-encoding') { Object.defineProperty(out, k, { value: seen[k], enumerable: true, writable: true, configurable: true }); }
    });
    Object.defineProperty(out, 'Content-Length', { value: '0', enumerable: true, writable: true, configurable: true });
    return out;
}
function finishResponse(plan, d) {
    const c = leg.carry;
    if (leg.another) { d.note = 'the request leg answered, and the message holds another reply' + (d.note ? '; ' + d.note : ''); }
    if (d.answered && c) {
        // The request step answered the client itself (a global post-flow sees that answer): it goes on as it is. When the
        // message couldn't be read, the stored answer is written over whatever it holds.
        log(core.logLine(plan, d, Date.now() - t0), shouldWarn(d));
        if (leg.body === null) {
            writeAnswer({ status: c.answerStatus, reason: '', headers: c.answerHeaders || {}, contentType: text(c.answerType) || 'application/json', body: Buffer.from(text(c.answerBody), 'base64') });
        }
        return;
    }
    if (d.action === 'refuse') {
        log(core.logLine(plan, d, Date.now() - t0), shouldWarn(d));
        if (leg.mustReject) { refuseRequest(answerOf(d.refusal)); return; }
        writeAnswer(answerOf(d.refusal));
        return;
    }
    if (d.action === 'mask') {
        try { context.message.header.remove('Content-Encoding'); } catch (e) { /* none */ }
        rewrite(asBuffer(d.body));
    }
    log(core.logLine(plan, d, Date.now() - t0), shouldWarn(d));
}
function responseStep() {
    leg.carry = readState();
    readBody(safe(function (err, buf) {
        // null when it can't be read: the core scans such a reply as a 2xx one, so it never passes as an error reply
        let st = NaN;
        try { st = parseInt(context.message.statusCode, 10); } catch (e) { st = NaN; }
        leg.status = st >= 100 && st <= 599 ? st : null;
        const headers = messageHeaders();
        leg.ctype = headerOf(headers, 'Content-Type');
        // A reply that can't be read is refused, never read as an empty reply (which would pass), unless the request step
        // answered the client itself: that answer then goes on (finishResponse writes it again).
        if (err && !(leg.carry && leg.carry.answered)) { throw new Error('the reply could not be read'); }
        leg.body = err ? null : (buf === undefined || buf === null ? Buffer.from('', 'utf8') : asBuffer(buf));
        // Only the answer itself passes as the request step's answer. A message that holds anything else (a catch that called
        // another model) is a reply nobody has judged: it is read and scanned as one, without the refused prompt as context.
        if (leg.carry && leg.carry.answered && leg.body !== null && leg.body.toString('base64') !== text(leg.carry.answerBody)) {
            const c = {};
            Object.keys(leg.carry).forEach(function (k) { if (k.indexOf('answer') !== 0) { c[k] = leg.carry[k]; } });
            c.promptContext = ''; c.promptVerdict = '';
            leg.carry = c;
            leg.another = true;
        }
        const reply = { status: leg.status, headers: replyHeaders(headers, buf, err), body: leg.body || Buffer.from('', 'utf8') };
        if (leg.carry && !leg.carry.answered) { assemble(reply, leg.carry); }
        const plan = core.responseLeg(reply, leg.carry, leg.cfg);
        leg.plan = plan;
        runScans(plan, leg.cfg, leg.params, safe(function (judged) {
            finishResponse(plan, core.decide(plan, judged, leg.cfg));
        }));
    }));
}

/* ---- the step ----------------------------------------------------------------------------------------------------- */

// A policy file that didn't load: no core to shape an answer, so a fixed one (plain JSON, kind config, HTTP 503) and the
// reject, which ends the assembly on either side of the invoke. The log line names the file.
function installRefusal(p) {
    const message = 'Prisma AIRS is not installed correctly, so it refused this request.';
    try {
        console.warn(JSON.stringify({ v: 'panw-airs-dp1', leg: text(p.leg).trim().toLowerCase(), route: 'refuse', outcome: 'config', kind: 'config',
                                      dp_transaction_id: text(get('session.globalTransactionID')), note: 'the policy file ' + missing + ' did not load' }));
    } catch (e) { /* the answer still goes */ }
    refuseRequest({ status: 503, reason: 'Service Unavailable', headers: { 'x-airs-blocked': 'true', 'x-airs-kind': 'config' }, contentType: 'application/json',
                    body: asBuffer(JSON.stringify({ error: { message: message, type: 'prisma_airs_config', code: 'prisma_airs_config' } })), message: message });
}

function main() {
    const p = params();
    leg.params = p;
    if (missing) { installRefusal(p); return; }
    const named = whichLeg(p), reply = hasReply();
    leg.name = named === 'invalid' ? (reply ? 'response' : 'request') : named;
    leg.cfg = core.settings(defaults, coreParams(p), leg.name);
    // A step that can't tell its leg, a response step with no reply in the message (an invoke whose output is a
    // variable), or a blockAnswer that names neither form: refused as the core refuses any setting it can't read, naming
    // the setting, and answered with a reject. A step whose leg is unsure can't trust where it stands, and a response step
    // with no reply has nothing to replace: a reply moved into the message after it would go on unscanned.
    const form = text(p.blockAnswer).trim().toLowerCase();
    const problem = named === 'invalid' || (named === 'response' && !reply) ? 'leg'
                  : (form !== '' && form !== 'client' && form !== 'error' ? 'blockAnswer' : '');
    if (problem) {
        leg.cfg.problem = problem;
        leg.cfg.message = 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: ' + problem + '.';
        leg.cfg.ok = false;
        leg.mustReject = true;
    }
    if (leg.name === 'request') { requestStep(p); } else { responseStep(); }
}

try { main(); } catch (e) { fail(e); }
