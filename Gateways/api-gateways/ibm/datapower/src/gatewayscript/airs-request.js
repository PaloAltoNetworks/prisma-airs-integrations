'use strict';
/*
 * airs-request.js: the request rule's GatewayScript action for Prisma AIRS on IBM DataPower Gateway.
 *
 * It reads the request whole, asks airs-core.js what to scan, sends each scan to Prisma AIRS in turn, and then either
 * forwards the request (as received, or masked) or answers the client itself, in the client's own format. It leaves one
 * hand-off object in the 'airs' context for the reply leg (airs-response.js) and writes one log line.
 *
 * The platform rules it keeps were measured on DataPower Gateway for Developers 11.0.0.2sr2
 * (VERIFICATION.md):
 *   - the body comes from session.input.readAsBuffer and leaves with one session.output.write;
 *   - a write resets Content-Type to binary/octet-stream, so the script always sets it;
 *   - to answer the client itself: serviceMetadata.mpgw.skipBackside, then the status and headers on
 *     headerMetadata.response (headers on current don't reach the client); never session.reject (a SOAP fault);
 *   - the settings: local:///airs/airs-config.json, then this action's parameters on top;
 *   - each scan: urlopen with the SSL client profile airs-tls and a time limit. The script never holds the key: the user
 *     agent's header policy adds it to calls to the Prisma AIRS host only;
 *   - the reply leg reads the hand-off from session.name('airs'); var://context/ variables don't work here.
 * The log line holds no content, no key, no profile and no session id.
 */

// Where the modules and settings live in the domain. The offline harness maps these paths to the source tree.
const CORE_PATH = 'local:///airs/airs-core.js';
const STREAMS_PATH = 'local:///airs/airs-streams.js';
const SETTINGS_PATH = 'local:///airs/airs-config.json';
const TLS_PROFILE = 'airs-tls';           // the SSL client profile for Prisma AIRS (airs.cfg); without one urlopen throws
const CONTEXT_NAME = 'airs';              // the named context that carries the hand-off to the reply leg
const STATE_NAME = 'state';               // its one variable: the hand-off object, as JSON text

const hm = require('header-metadata');
const sm = require('service-metadata');
const urlopen = require('urlopen');
const fs = require('fs');
const core = require(CORE_PATH);
const streams = require(STREAMS_PATH);

const t0 = Date.now();
// What this leg knows so far, for the answer when a step fails.
const leg = { cfg: null, plan: null, body: null, ctype: '', written: false, logged: false };

/* ---- small helpers ------------------------------------------------------------------------------------------------ */

// A service variable by its var://service/ name (measured, L7), else by the service-metadata property of the same
// meaning, else the fallback (getVar throws for a name DataPower doesn't know).
function serviceVar(name, prop, fallback) {
    let v;
    try { v = sm.getVar(name); } catch (e) { v = undefined; }
    if (v === undefined || v === null || v === '') { try { v = sm[prop]; } catch (e2) { v = undefined; } }
    return v === undefined || v === null || v === '' ? fallback : String(v);
}
function requestInfo() {
    return {
        method: serviceVar('var://service/protocol-method', 'protocolMethod', 'POST'),
        uri: serviceVar('var://service/URI', 'URI', ''),                       // the path as sent: a Bedrock model id stays encoded
        transactionId: serviceVar('var://service/global-transaction-id', 'globalTransactionId', serviceVar('var://service/transaction-id', 'transactionId', '')),
        serverName: serviceVar('var://service/processor-name', 'processorName', '')      // the gateway's name: server_name of MCP tool events
    };
}
function asBuffer(x) {
    if (Buffer.isBuffer(x)) { return x; }
    return Buffer.from(x === undefined || x === null ? '' : String(x), 'utf8');
}
// Whether the headers say a body was sent (a read that fails on such a request is not an empty body).
function declaresBody(headers) {
    let declared = false;
    Object.keys(headers || {}).forEach(function (k) {
        const n = k.toLowerCase(), v = String(headers[k]).trim();
        if ((n === 'content-length' && /^[0-9]+$/.test(v) && parseInt(v, 10) > 0) || (n === 'transfer-encoding' && v !== '')) { declared = true; }
    });
    return declared;
}
// The message of every failure the glue answers itself (the same words as the core's fixed 503 answer).
function failureMessage() {
    try { return JSON.parse(core.BACKSTOP.body).error.message; } catch (e) { return 'Prisma AIRS could not complete its check, so this was not passed on.'; }
}

/* ---- the hand-off ------------------------------------------------------------------------------------------------- */

// One JSON object in one context variable (contract item 7). The request leg writes it; the reply leg only reads it.
function store(state) {
    let ctx = session.name(CONTEXT_NAME);
    if (!ctx) { ctx = session.createContext(CONTEXT_NAME); }
    ctx.setVariable(STATE_NAME, JSON.stringify(state));
}
// What the error rule needs to answer in the client's format. Written as soon as the request is read (pending: true),
// so the error rule can answer that way if this leg stops early; the reply leg treats a pending object as no hand-off.
function early(p, isPending) {
    return { v: 1, pending: !!isPending, format: p.format, stream: p.stream, mcpPath: !!p.mcpPath, mcpMethod: p.mcpMethod || '', mcpId: p.mcpId || '',
             path: p.path || '', model: p.model || '', bodyModel: p.bodyModel || '', reqBody: p.format === 'mcp' ? (p.raw || '') : '',
             txnId: p.txnId || '', dpTxnId: p.dpTxnId || '' };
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
    Object.keys(r.headers || {}).forEach(function (k) { if (k.toLowerCase() !== 'content-type') { headers[k] = String(r.headers[k]); } });
    return { status: r.status, headers: headers, contentType: type, body: asBuffer(body) };
}
// The core's fixed answer: HTTP 503, plain JSON, kind failure.
function backstop() {
    const headers = {};
    Object.keys(core.BACKSTOP.headers).forEach(function (k) { if (k.toLowerCase() !== 'content-type') { headers[k] = core.BACKSTOP.headers[k]; } });
    return { status: core.BACKSTOP.status, headers: headers, contentType: core.BACKSTOP.contentType, body: asBuffer(core.BACKSTOP.body) };
}
function write(buf) {
    if (leg.written) { return; }                                       // one write per leg
    session.output.write(buf);
    leg.written = true;
}
// The request leg answers the client itself: the backend is skipped; the status and headers go on the response.
function answerClient(ans) {
    sm.mpgw.skipBackside = true;
    hm.response.statusCode = ans.status;
    Object.keys(ans.headers).forEach(function (k) { hm.response.set(k, ans.headers[k]); });
    hm.response.set('Content-Type', ans.contentType);
    hm.current.set('Content-Type', ans.contentType);
    write(ans.body);
}
// The request goes on to the backend: its own Content-Type set again (a write resets it), no Accept-Encoding, so a reply
// comes back uncompressed, and no offer of HTTP/2 (plan.h2c), which the backend would take up.
function forward(buf) {
    if (leg.ctype) { hm.current.set('Content-Type', leg.ctype); }
    try { hm.current.remove('Accept-Encoding'); } catch (e) { /* the header stays; DataPower decompresses a gzip reply (L11) */ }
    if (leg.plan && leg.plan.h2c) { ['Upgrade', 'HTTP2-Settings'].forEach(function (n) { try { hm.current.remove(n); } catch (e) { /* not there */ } }); }
    // A request that came without a Content-Type: the write would give it binary/octet-stream, which Bedrock's InvokeModel
    // refuses ("The provided Content Type is invalid"), and removing it after the write doesn't stick (both measured; boto3's
    // invoke_model sends no Content-Type). A body read as one of the JSON formats goes on as application/json, the type
    // Bedrock assumes when none is given; any other body keeps what DataPower sets.
    if (!leg.ctype && leg.plan && leg.plan.format && leg.plan.format !== 'unknown') { hm.current.set('Content-Type', 'application/json'); }
    write(buf);
}
// The hand-off of a leg that answered the client: what to set again on the reply leg, the answer itself included.
function answered(base, ans) {
    const s = base || {};
    s.answered = true;
    s.answerStatus = ans.status;
    s.answerType = ans.contentType;
    s.answerHeaders = ans.headers;
    s.answerBody = ans.body.toString('base64');
    return s;
}

/* ---- the log line ------------------------------------------------------------------------------------------------- */

function log(line, refused) {
    if (leg.logged) { return; }
    leg.logged = true;
    const text = JSON.stringify(line);
    if (refused) { console.warn(text); } else { console.info(text); }
}
function shouldWarn(d) { return d.action === 'refuse' || (d.outcome !== '' && d.outcome !== 'allow' && d.outcome !== 'mask'); }

/* ---- a step that fails ---------------------------------------------------------------------------------------------
 * Nothing reaches the backend unchecked and the client never gets DataPower's SOAP fault: the answer is a failure
 * refusal in the client's format (the core's fixed 503 JSON when the format is unknown). In monitor mode a request
 * already read goes on unchanged, logged. */
function fail(e) {
    try {
        const cfg = leg.cfg || core.settings({}, {}, 'request');
        const info = requestInfo();
        let p = leg.plan;
        if (!p) {
            // The client's headers when they can be read, so the line carries the client's ids, as the plan's would
            let headers = {};
            try { headers = hm.current.headers || {}; } catch (e4) { headers = {}; }
            p = core.detect({ method: info.method, uri: info.uri, headers: headers, body: '', transactionId: info.transactionId, serverName: info.serverName }, cfg);
        }
        const name = e && e.name ? String(e.name).replace(/[^A-Za-z]/g, '').slice(0, 40) : 'Error';
        const d = { mode: cfg.mode, route: 'refuse', stream: p.stream, outcome: 'failure', kind: 'failure', detections: '', scanId: '', airsStatus: '',
                    chars: '', scans: '', masked: false, note: 'the request script stopped (' + name + ')' };
        if (leg.written) { d.note += ' after its answer'; log(core.logLine(p, d, Date.now() - t0), true); return; }
        if (cfg.mode === 'monitor' && leg.body !== null) {
            d.outcome = 'failed_open'; d.kind = ''; d.route = 'pass';
            d.note += '; monitor mode, not enforced';
            forward(leg.body);
            log(core.logLine(p, d, Date.now() - t0), true);
            return;
        }
        let ans = null;
        if (core.FORMATS.indexOf(p.format) >= 0) {
            ans = answerOf(core.refusal(Object.assign({}, p, { route: 'refuse' }), { kind: 'failure', message: failureMessage(), category: '', scanId: '' }, cfg));
        }
        if (!ans) { ans = backstop(); }
        try { store(answered(early(p, false), ans)); } catch (e2) { /* the reply leg then finds no hand-off and refuses */ }
        answerClient(ans);
        log(core.logLine(p, d, Date.now() - t0), true);
    } catch (e3) {
        // The fixed answer; when even that can't be written, the exception leaves the action and DataPower's error rule
        // (airs-error.js) answers instead.
        if (!leg.written) { answerClient(backstop()); }
    }
}
// A callback for the platform: an exception in it ends the leg with the failure answer.
function safe(fn) {
    return function () {
        try { return fn.apply(null, arguments); } catch (e) { fail(e); return undefined; }
    };
}

/* ---- settings and scans ------------------------------------------------------------------------------------------- */

// The domain's settings file; false when it can't be read (the core then refuses, naming the settings file).
function readSettings(done) {
    let called = false;
    function once(v) { if (!called) { called = true; done(v); } }
    try {
        fs.readAsJSON(SETTINGS_PATH, function (err, obj) { once(err ? false : obj); });
    } catch (e) {
        if (called) { throw e; }                                       // it came from the steps after the read
        once(false);
    }
}
// One scan: the answer is { status, body } read with readAsBuffer, or { error } when there was none.
function scan(item, done) {
    let called = false;
    function once(a) { if (!called) { called = true; done(a); } }
    const options = { target: item.url, method: item.method || 'post', headers: item.headers, data: item.body,
                      timeout: item.timeout, sslClientProfile: TLS_PROFILE };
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
function runScans(plan, cfg, done) {
    const list = plan.route === 'scan' && plan.scans ? plan.scans : [], judged = [];
    if (!list.length) { done(judged); return; }
    (function next(i) {
        scan(list[i], safe(function (answer) {
            const j = core.judge(answer);
            judged.push(j);
            if (i + 1 >= list.length || !core.passes(plan, j, cfg)) { done(judged); return; }
            next(i + 1);
        }));
    })(0);
}

/* ---- the leg ------------------------------------------------------------------------------------------------------ */

function finish(plan, d, body) {
    if (d.action === 'refuse') {
        const ans = answerOf(d.refusal);
        store(answered(d.carry, ans));
        answerClient(ans);
    } else {
        store(d.carry);
        forward(d.action === 'mask' ? asBuffer(d.body) : body);
    }
    log(core.logLine(plan, d, Date.now() - t0), shouldWarn(d));
}

function main() {
    readSettings(safe(function (domain) {
        leg.cfg = core.settings(domain, session.parameters || {}, 'request');
        session.input.readAsBuffer(safe(function (err, buf) {
            const headers = hm.current.headers || {};
            if (err && declaresBody(headers)) { throw new Error('the request body could not be read'); }
            const body = err || buf === undefined || buf === null ? Buffer.from('', 'utf8') : asBuffer(buf);
            leg.ctype = hm.current.get('Content-Type') || '';
            leg.body = body;
            const info = requestInfo();
            const req = { method: info.method, uri: info.uri, headers: headers, body: body, transactionId: info.transactionId, serverName: info.serverName };
            const plan = core.requestLeg(req, leg.cfg);
            leg.plan = plan;
            store(early(plan, true));
            runScans(plan, leg.cfg, safe(function (judged) {
                finish(plan, core.decide(plan, judged, leg.cfg), body);
            }));
        }));
    }));
}

try { main(); } catch (e) { fail(e); }
