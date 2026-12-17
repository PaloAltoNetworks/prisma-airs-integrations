'use strict';
/*
 * airs-response.js: the response rule's GatewayScript action for Prisma AIRS on IBM DataPower Gateway.
 *
 * It reads the reply whole, takes the request leg's hand-off from the 'airs' context, asks airs-core.js what to scan,
 * sends each scan to Prisma AIRS in turn, and then passes the reply on (its original bytes, or masked) or replaces it
 * with a refusal in the client's own format. A streamed reply (Server-Sent Events, or Bedrock's AWS event stream) is
 * assembled into its JSON shape by airs-streams.js and read as JSON; an allow passes the original bytes unchanged, and a
 * refusal is written in the same stream kind. When the request leg answered the client itself, its answer goes on.
 *
 * The platform rules it keeps were measured on DataPower Gateway for Developers 11.0.0.2sr2
 * (VERIFICATION.md):
 *   - a reply reaches the script whole, streams included (L8), from session.input.readAsBuffer; one session.output.write;
 *   - a write resets Content-Type to binary/octet-stream, and the client gets 200 unless the script sets
 *     headerMetadata.response.statusCode (L14): the script sets both on every path;
 *   - a gzip reply arrives decompressed (L11); one that still declares an encoding can't be read;
 *   - the hand-off is read with session.name('airs').getVariable('state') and never written here (contract item 7);
 *   - each scan: urlopen with the SSL client profile airs-tls and a time limit; the user agent adds the key.
 * The log line holds no content, no key, no profile and no session id.
 */

// Where the modules and settings live in the domain. The offline harness maps these paths to the source tree.
const CORE_PATH = 'local:///airs/airs-core.js';
const STREAMS_PATH = 'local:///airs/airs-streams.js';
const SETTINGS_PATH = 'local:///airs/airs-config.json';
const TLS_PROFILE = 'airs-tls';           // the SSL client profile for Prisma AIRS (airs.cfg); without one urlopen throws
const CONTEXT_NAME = 'airs';              // the named context the request leg left
const STATE_NAME = 'state';               // its one variable: the hand-off object, as JSON text

const hm = require('header-metadata');
const sm = require('service-metadata');
const urlopen = require('urlopen');
const fs = require('fs');
const core = require(CORE_PATH);
const streams = require(STREAMS_PATH);

const t0 = Date.now();
// What this leg knows so far, for the answer when a step fails.
const leg = { cfg: null, carry: undefined, plan: null, body: null, status: 0, ctype: '', written: false, logged: false };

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
        uri: serviceVar('var://service/URI', 'URI', ''),
        transactionId: serviceVar('var://service/global-transaction-id', 'globalTransactionId', serviceVar('var://service/transaction-id', 'transactionId', '')),
        serverName: serviceVar('var://service/processor-name', 'processorName', '')
    };
}
function asBuffer(x) {
    if (Buffer.isBuffer(x)) { return x; }
    return Buffer.from(x === undefined || x === null ? '' : String(x), 'utf8');
}
function parsed(text) {
    if (typeof text !== 'string' || text === '') { return undefined; }
    try { return JSON.parse(text); } catch (e) { return undefined; }
}
function failureMessage() {
    try { return JSON.parse(core.BACKSTOP.body).error.message; } catch (e) { return 'Prisma AIRS could not complete its check, so this was not passed on.'; }
}
// The reply's headers for the core. DataPower shows the response rule no Content-Length or Transfer-Encoding on any reply
// (measured on DataPower 11.0.0.2sr2, 19 Nov 2026) and hands it the whole reply (L8), so a read that gives no bytes is a reply with no
// body (a 200 with Content-Length: 0, a HEAD's reply): the core is told so by the header it looks for. A read that failed
// never gets here (it is refused). Members are defined, not assigned: a header named like a built-in can't throw.
function replyHeaders(seen, body) {
    if (!body || body.length !== 0) { return seen; }
    const out = {};
    Object.keys(seen).forEach(function (k) {
        const n = k.toLowerCase();
        if (n !== 'content-length' && n !== 'transfer-encoding') { Object.defineProperty(out, k, { value: seen[k], enumerable: true, writable: true, configurable: true }); }
    });
    Object.defineProperty(out, 'Content-Length', { value: '0', enumerable: true, writable: true, configurable: true });
    return out;
}
// The stream kind a Content-Type names: 'sse', 'eventstream', or '' for anything else.
function streamKind(ctype) {
    const mt = String(ctype || '').split(';')[0].trim().toLowerCase();
    if (mt === 'text/event-stream') { return 'sse'; }
    if (mt === 'application/vnd.amazon.eventstream') { return 'eventstream'; }
    return '';
}

/* ---- the hand-off (read only) ------------------------------------------------------------------------------------- */

// The request leg's object, or undefined when there is none: no context, no variable, text that isn't a JSON object,
// or a pending object (the request leg stopped before its decision). The core then refuses the reply (failure).
function readState() {
    let raw;
    try {
        const ctx = session.name(CONTEXT_NAME);
        raw = ctx ? ctx.getVariable(STATE_NAME) : undefined;
    } catch (e) {
        return undefined;
    }
    if (Buffer.isBuffer(raw)) { raw = raw.toString('utf8'); }
    const s = parsed(raw);
    if (s === null || typeof s !== 'object' || Array.isArray(s) || s.pending === true) { return undefined; }
    return s;
}

/* ---- answers ------------------------------------------------------------------------------------------------------ */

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
function setStatus(n) {
    const v = parseInt(n, 10);
    if (v >= 100 && v <= 599) { hm.response.statusCode = v; }
}
// The reply as it came (or masked): the backend's status and Content-Type set again, which a write would otherwise lose.
function passOn(buf) {
    setStatus(leg.status);
    if (leg.ctype) { hm.current.set('Content-Type', leg.ctype); }
    write(buf);
}
// A refusal replaces the reply: its status, x-airs-* headers and Content-Type; an encoding the backend declared no
// longer describes the body.
function replaceWith(ans) {
    setStatus(ans.status);
    try { hm.current.remove('Content-Encoding'); } catch (e) { /* nothing to remove */ }
    Object.keys(ans.headers).forEach(function (k) { hm.current.set(k, ans.headers[k]); });
    hm.current.set('Content-Type', ans.contentType);
    write(ans.body);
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
 * The client never gets DataPower's SOAP fault or a reply nobody checked: the answer is a failure refusal in the
 * client's format (the core's fixed 503 JSON when the format is unknown). In monitor mode a reply already read goes on
 * unchanged, logged. */
function planFor(cfg) {
    if (leg.plan) { return Object.assign({}, leg.plan, { route: 'refuse' }); }
    const info = requestInfo(), c = leg.carry;
    const p = core.detect({ method: info.method, uri: info.uri, headers: {}, body: '', transactionId: info.transactionId, serverName: info.serverName }, cfg);
    if (c) {
        p.format = typeof c.format === 'string' ? c.format : 'unknown';
        p.stream = typeof c.stream === 'string' ? c.stream : 'none';
        p.mcpPath = !!c.mcpPath; p.mcpId = typeof c.mcpId === 'string' ? c.mcpId : '';
        p.model = typeof c.model === 'string' ? c.model : ''; p.bodyModel = typeof c.bodyModel === 'string' ? c.bodyModel : '';
        p.reqBody = parsed(c.reqBody);
        if (typeof c.txnId === 'string' && c.txnId !== '') { p.txnId = c.txnId; }     // the id the request leg sent and logged
        if (typeof c.dpTxnId === 'string' && c.dpTxnId !== '') { p.dpTxnId = c.dpTxnId; }
    }
    p.leg = 'response';
    p.route = 'refuse';
    return p;
}
function fail(e) {
    try {
        const cfg = leg.cfg || core.settings({}, {}, 'response');
        const p = planFor(cfg);
        const name = e && e.name ? String(e.name).replace(/[^A-Za-z]/g, '').slice(0, 40) : 'Error';
        const d = { mode: cfg.mode, route: 'refuse', stream: p.stream, outcome: 'failure', kind: 'failure', detections: '', scanId: '', airsStatus: '',
                    chars: '', scans: '', masked: false, note: 'the response script stopped (' + name + ')' };
        if (leg.written) { d.note += ' after its answer'; log(core.logLine(p, d, Date.now() - t0), true); return; }
        if (cfg.mode === 'monitor' && leg.body !== null) {
            d.outcome = 'failed_open'; d.kind = ''; d.route = 'pass';
            d.note += '; monitor mode, not enforced';
            passOn(leg.body);
            log(core.logLine(p, d, Date.now() - t0), true);
            return;
        }
        let ans = null;
        if (core.FORMATS.indexOf(p.format) >= 0) {
            ans = answerOf(core.refusal(p, { kind: 'failure', message: failureMessage(), category: '', scanId: '' }, cfg));
        }
        replaceWith(ans || backstop());
        log(core.logLine(p, d, Date.now() - t0), true);
    } catch (e3) {
        // The fixed answer; when even that can't be written, the exception leaves the action and DataPower's error rule
        // (airs-error.js) answers instead.
        if (!leg.written) { replaceWith(backstop()); }
    }
}
function safe(fn) {
    return function () {
        try { return fn.apply(null, arguments); } catch (e) { fail(e); return undefined; }
    };
}

/* ---- settings and scans ------------------------------------------------------------------------------------------- */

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

/* ---- streams ------------------------------------------------------------------------------------------------------ */

// A streamed reply in a format the stream readers know: its JSON shape for the core. An exception or error frame ends
// the stream: what came before it is read, and on an allow the original bytes (the model's own error) go on.
function assemble(reply, carry) {
    const kind = streamKind(leg.ctype);
    if (!kind || !carry || core.FORMATS.indexOf(carry.format) < 0) { return; }
    const r = streams.assembleReply(carry.format, kind, reply.body, leg.ctype, { duplicateKey: core.lib.duplicateKey });
    reply.streamed = kind;
    if (r && r.json !== undefined) { reply.json = r.json; }
    else if (r && r.exception) { reply.exception = r.exception; }
    else { reply.unreadable = r && typeof r.unreadable === 'string' ? r.unreadable : 'its stream could not be read'; }
}

/* ---- the leg ------------------------------------------------------------------------------------------------------ */

function finish(plan, d) {
    const c = leg.carry;
    if (d.answered && c) {
        // The request leg answered the client itself: that answer goes on as it was sent.
        const body = typeof c.answerBody === 'string' && c.answerBody !== '' ? Buffer.from(c.answerBody, 'base64') : (leg.body || Buffer.from('', 'utf8'));
        setStatus(d.answerStatus || c.answerStatus);
        const hs = c.answerHeaders && typeof c.answerHeaders === 'object' ? c.answerHeaders : {};
        Object.keys(hs).forEach(function (k) { hm.current.set(k, String(hs[k])); });
        const type = d.answerType || c.answerType;
        if (type) { hm.current.set('Content-Type', type); }
        write(body);
    } else if (d.action === 'refuse') {
        replaceWith(answerOf(d.refusal));
    } else if (d.action === 'mask') {
        passOn(asBuffer(d.body));
    } else {
        passOn(leg.body);
    }
    log(core.logLine(plan, d, Date.now() - t0), shouldWarn(d));
}

function main() {
    readSettings(safe(function (domain) {
        leg.cfg = core.settings(domain, session.parameters || {}, 'response');
        leg.carry = readState();
        session.input.readAsBuffer(safe(function (err, buf) {
            // null when it can't be read: the core scans such a reply as a 2xx one, so it never passes as an error reply
            const st = parseInt(hm.response.statusCode, 10);
            leg.status = st >= 100 && st <= 599 ? st : null;
            leg.ctype = hm.current.get('Content-Type') || '';
            // A reply that can't be read is refused (a failure, in monitor mode too: nothing of it was read), never read
            // as an empty reply, which passes. When the request leg answered the client itself, its answer (kept in the
            // hand-off) goes on instead: nothing here needs the reply.
            if (err && !(leg.carry && leg.carry.answered)) { throw new Error('the reply could not be read'); }
            leg.body = err ? null : (buf === undefined || buf === null ? Buffer.from('', 'utf8') : asBuffer(buf));
            const reply = { status: leg.status, headers: replyHeaders(hm.current.headers || {}, leg.body), body: leg.body || Buffer.from('', 'utf8') };
            if (leg.carry && !leg.carry.answered) { assemble(reply, leg.carry); }
            const plan = core.responseLeg(reply, leg.carry, leg.cfg);
            leg.plan = plan;
            runScans(plan, leg.cfg, safe(function (judged) {
                finish(plan, core.decide(plan, judged, leg.cfg));
            }));
        }));
    }));
}

try { main(); } catch (e) { fail(e); }
