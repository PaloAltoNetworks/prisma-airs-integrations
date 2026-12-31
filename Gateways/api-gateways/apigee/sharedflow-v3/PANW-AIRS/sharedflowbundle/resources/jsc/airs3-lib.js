/*
 * airs3-lib.js: helpers every v3 step includes (ES5, Rhino 1.7.13).
 * Names: every flow variable v3 sets is airs3.<leaf> with no further dot, or private.airs3_<leaf>, so no name ever
 * extends another (Apigee drops such a set silently: L6). The README lists the steps and variables.
 */
var AIRS3 = AIRS3 || {};
var AIRS3_FMT = AIRS3_FMT || {};

AIRS3.raw = function (name) {
    var v = context.getVariable(name);
    return (v === null || v === undefined) ? null : v;
};
AIRS3.str = function (name) { var v = AIRS3.raw(name); return v === null ? '' : String(v); };
AIRS3.get = function (leaf) { return AIRS3.str('airs3.' + leaf); };
AIRS3.set = function (leaf, value) {
    if (String(leaf).indexOf('.') !== -1) { throw new Error('airs3 leaf names have no dot: ' + leaf); }
    context.setVariable('airs3.' + leaf, (value === null || value === undefined) ? '' : String(value));
};
AIRS3.done = function (step) { context.setVariable('airs3.done' + step, 'true'); };

AIRS3.isArray = function (x) { return Object.prototype.toString.call(x) === '[object Array]'; };
AIRS3.isObject = function (x) { return x !== null && typeof x === 'object' && !AIRS3.isArray(x); };
AIRS3.parse = function (s) {
    if (s === null || s === undefined) { return undefined; }
    try { return JSON.parse(String(s)); } catch (e) { return undefined; }
};
/* s without the run of c at its end, in one pass: a pattern such as /c+$/ starts again at every c of a run inside s. */
AIRS3.trimEnd = function (s, c) { var n = s.length; while (n > 0 && s.charAt(n - 1) === c) { n--; } return s.slice(0, n); };
AIRS3.keys = function (o) { var out = []; for (var k in o) { if (Object.prototype.hasOwnProperty.call(o, k)) { out.push(k); } } return out; };
/* Sets member k of a new object. A member named __proto__ (JSON.parse makes it an own member) is defined, not assigned:
 * assigning it would set the object's prototype instead, and the member would drop out of the scan text. */
AIRS3.put = function (o, k, v) {
    if (k === '__proto__') { Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true }); }
    else { o[k] = v; }
};
/* Whether a parsed body holds an object or array whose prototype is not the plain one: a runtime whose JSON.parse turned a
 * __proto__ member into a prototype, which hides that member from every reader. Such a body can't be inspected. */
AIRS3.oddProto = function (v) {
    if (AIRS3.isArray(v)) {
        if (Object.getPrototypeOf(v) !== Array.prototype) { return true; }
        for (var i = 0; i < v.length; i++) { if (AIRS3.oddProto(v[i])) { return true; } }
        return false;
    }
    if (v === null || typeof v !== 'object') { return false; }
    if (Object.getPrototypeOf(v) !== Object.prototype) { return true; }
    for (var k in v) { if (Object.prototype.hasOwnProperty.call(v, k) && AIRS3.oddProto(v[k])) { return true; } }
    return false;
};

/* Scan slots. Slot 1 is SC-Airs3Scan, answering into airs3ScanResponse; slots 2 to 8 are SC-Airs3Scan<k>, answering into
 * airs3ScanResponse<k>. Only MCP uses more than one: a batch's members, and an answer that needs a second scan. */
AIRS3.SLOTS = 8;
/* One slot's answer, judged (A14 to A16): only HTTP 200 with a JSON object whose action is exactly allow or block is a
 * verdict; an allow that reports an error or a time-out is a failure; 400 or 413 is content Prisma AIRS refused, except a
 * 400 that names a field of the scan request itself (v3.2), a failure no setting passes (own: true). */
/* Whether slot k was answered from the verdict cache on this leg: JS-Airs3CacheHits sets airs3.vcHit<k> only after this leg's
 * keys were all made and its own lookup hit with a scan id. AM-Airs3Reset sets it false on every leg, so a lookup that didn't
 * run or didn't finish is a miss, whatever the runtime's lookupcache variables still hold from the other leg (L6). */
AIRS3.cacheHit = function (k) { return AIRS3.get('vcHit' + k) === 'true'; };
/* v3.2.2: whether an answer reports a detection that failed or timed out. Then nobody knows whether the rest of the text is
 * clean, so nothing passes on such an answer: an allow is a scanner failure, and a block stays one, masked copy or not. */
AIRS3.incomplete = function (body) {
    return body.error === true || body.timeout === true || body.category === 'error' || body.category === 'timeout' || (AIRS3.isArray(body.errors) && body.errors.length > 0);
};
/* v3.2.2: the places a masked copy names, over all patterns. From this many on it isn't applied. */
AIRS3.MOST_PLACES = 1000;
AIRS3.places = function (copy) {
    var list = AIRS3.isArray(copy.pattern_detections) ? copy.pattern_detections : [], n = 0;
    for (var i = 0; i < list.length; i++) { if (AIRS3.isObject(list[i]) && AIRS3.isArray(list[i].locations)) { n += list[i].locations.length; } }
    return n;
};
AIRS3.judge = function (k) {
    var sfx = k > 1 ? String(k) : '';
    // A hit stands for the allow it was written from: only a clean allow is ever written (airs3-cache.js).
    if (AIRS3.cacheHit(k)) { return { status: 200, body: { action: 'allow', category: 'benign', scan_id: AIRS3.get('vcScan' + k) }, outcome: 'allow', note: '', cached: true }; }
    var sraw = AIRS3.str('airs3ScanResponse' + sfx + '.status.code');
    var status = sraw === '' ? null : parseInt(sraw, 10);
    // A failed call that shows a 2xx or 3xx got no answer: AM-Airs3ClearScan's new message has status 200 and no body on
    // Apigee (L14), and a call with no answer leaves it so, with its failed flag true. A 4xx or 5xx is a real answer.
    if (status !== null && status < 400 && AIRS3.str('servicecallout.SC-Airs3Scan' + sfx + '.failed') === 'true') { status = null; }
    var body = status === 200 ? AIRS3.parse(AIRS3.str('airs3ScanResponse' + sfx + '.content')) : undefined;
    var outcome, note = '', own = false;
    if (status === null) { outcome = 'failure'; note = 'no answer from Prisma AIRS'; }
    // v3.2: a 400 that names one of the scan's own fields (an id or a metadata value over its limit, or a malformed request)
    // is v3's failure, not content Prisma AIRS refused. Neither onScanError=allow nor failOpen=true lets it through (failOpen
    // is for an outage, and these fields come from the client), and the circuit breaker doesn't count it (airs3-breaker.js).
    // Prisma AIRS's text is only matched here, never shown or logged.
    else if (status === 400 && AIRS3.META_400.test(AIRS3.str('airs3ScanResponse' + sfx + '.content'))) {
        outcome = 'failure'; own = true; note = 'Prisma AIRS refused the scan request\'s own fields (HTTP 400)';
    }
    else if (status === 400 || status === 413) { outcome = 'refused'; note = 'Prisma AIRS refused the content (HTTP ' + status + ')'; }
    else if ((status === 401 || status === 403) && AIRS3.get('authMode') === 'bearer') {
        outcome = 'failure'; note = 'Prisma AIRS rejected the OAuth token (HTTP ' + status + '): it is wrong or expired, or its API key expired';
    }
    else if (status !== 200) { outcome = 'failure'; note = 'Prisma AIRS answered HTTP ' + status; }
    else if (!AIRS3.isObject(body)) { outcome = 'failure'; note = 'an answer that is not a JSON object'; }
    else if (body.action !== 'allow' && body.action !== 'block') { outcome = 'failure'; note = 'an answer with no action'; }
    else if (body.action === 'allow' && AIRS3.incomplete(body)) {
        outcome = 'failure'; note = 'an allow that reports an error or a time-out';
    } else { outcome = body.action; }
    return { status: status, body: body, outcome: outcome, note: note, own: own };
};
/* Whether an answer carries a masked copy, on either side or in a tool entry. */
AIRS3.hasMasked = function (body) {
    if (!AIRS3.isObject(body)) { return false; }
    function md(x) { return AIRS3.isObject(x) && typeof x.data === 'string'; }
    if (md(body.prompt_masked_data) || md(body.response_masked_data)) { return true; }
    var td = body.tool_detected, sides = ['input_detected', 'output_detected'];
    for (var s = 0; s < sides.length; s++) {
        var e = AIRS3.isObject(td) && td[sides[s]] && td[sides[s]].detection_entries;
        if (AIRS3.isArray(e)) { for (var i = 0; i < e.length; i++) { if (e[i] && md(e[i].masked_data)) { return true; } } }
    }
    return false;
};
/* The decision on one judged answer (j, from AIRS3.judge), as this leg takes it: its detections, masking, the reply leg's
 * prompt-only rule for LLM traffic, then failOpen and onScanError. It changes nothing, so JS-Airs3Slot<k> (the early stop)
 * and JS-Airs3Verdict judge every slot by the same rules. `passes`: the leg may go on; `via`: what let an answer that is
 * not a clean allow pass (failOpen, onScanError, or the prompt-only rule). */
AIRS3.decide = function (j) {
    var leg = AIRS3.get('leg'), format = AIRS3.get('format');
    var body = j.body, outcome = j.outcome, note = j.note, dets = [], masked = null, isTool = false, copy = null;
    var d = { status: j.status, body: body, category: '', scanId: '', maskedText: null, via: '' };
    function flags(obj, prefix) { if (!AIRS3.isObject(obj)) { return; } for (var k in obj) { if (obj[k] === true) { dets.push(prefix + k); } } }
    // Detections: this leg's side first, then the other side, then tool events; each a true flag. MCP text goes to Prisma
    // AIRS as a prompt on both legs (MuleSoft's rule), so its own side is the prompt's.
    if (AIRS3.isObject(body)) {
        var own = leg === 'request' || format === 'mcp' ? 'prompt' : 'response', other = own === 'prompt' ? 'response' : 'prompt';
        flags(body[own + '_detected'], own + '.');
        flags(body[other + '_detected'], other + '.');
        var td = body.tool_detected;
        var entries = 0;
        if (AIRS3.isObject(td) && (td.input_detected || td.output_detected)) {
            isTool = true;
            var sides = [['input_detected', 'tool_input.'], ['output_detected', 'tool_output.']];
            for (var s = 0; s < sides.length; s++) {
                var e = td[sides[s][0]] && td[sides[s][0]].detection_entries;
                if (AIRS3.isArray(e)) { for (var i = 0; i < e.length; i++) { entries++; flags(e[i] && e[i].detections, sides[s][1]); } }
            }
        }
        if (AIRS3.isObject(td) && entries === 0 && AIRS3.isObject(td.summary)) { flags(td.summary.detections, 'tool.'); }
        var md = leg === 'request' ? body.prompt_masked_data : body.response_masked_data;
        if (AIRS3.isObject(md) && typeof md.data === 'string') { masked = md.data; copy = md; }
        if (isTool) {
            var te = leg === 'request' ? td.input_detected : td.output_detected;
            var ent = te && AIRS3.isArray(te.detection_entries) ? te.detection_entries[0] : null;
            if (ent && AIRS3.isObject(ent.masked_data) && typeof ent.masked_data.data === 'string') { masked = ent.masked_data.data; copy = ent.masked_data; }
        }
        d.category = typeof body.category === 'string' ? body.category : '';
        d.scanId = typeof body.scan_id === 'string' ? body.scan_id : '';
    }

    // Masking. A request body is never a stream, so a prompt can always be masked; a reply seen as an event stream never
    // is. MCP text is never rewritten (A24): an allow that carries a masked copy of any of it, on either side or in any
    // tool entry, is refused as a block would be; arguments are not forwarded, results are withheld.
    var onlyDlp = dets.length > 0;
    for (var q = 0; q < dets.length; q++) { if (!/\.dlp$/.test(dets[q])) { onlyDlp = false; } }
    var streamSeen = AIRS3.get('stream') === 'event-stream-reply';
    if (format === 'mcp') {
        if (outcome === 'allow' && AIRS3.hasMasked(body)) { outcome = 'block'; note = 'Prisma AIRS asked to mask text that v3 never rewrites'; }
    } else if (masked !== null && outcome === 'block' && AIRS3.get('applyMask') === 'true' && onlyDlp && !streamSeen) {
        if (AIRS3.incomplete(body)) { note = 'not masked: a detection failed or timed out, so the text may hold more than sensitive data'; }
        else { outcome = 'mask'; }
    }
    else if (masked !== null && outcome === 'allow') {
        if (streamSeen) { outcome = 'block'; note = 'Prisma AIRS asked to mask text that v3 never rewrites'; }
        else { outcome = 'mask'; }
    }
    if (outcome === 'mask') {
        var seg = AIRS3.parse(AIRS3.get('segments')) || {};
        if (AIRS3.places(copy) >= AIRS3.MOST_PLACES) { outcome = 'block'; note = 'not masked: too many findings in one scan'; }
        else if (seg.cut || seg.fixed || masked.length !== seg.length) { outcome = 'block'; note = 'the masked text could not be written back exactly'; }
        else { d.maskedText = masked; }
    }

    // The reply leg judges the reply: on LLM traffic, a block whose detections are all the prompt's (sent as context) lets
    // it through. MCP scans carry no context, so their prompt.* detections are the reply's own. v3.2.2: only when every
    // detection has answered and there is nothing to mask in the reply; otherwise it isn't known to be clean.
    if (outcome === 'block' && leg === 'response' && format !== 'mcp' && AIRS3.get('phase') !== 'both' && dets.length) {
        var promptOnly = true;
        for (var p = 0; p < dets.length; p++) { if (dets[p].indexOf('prompt.') !== 0) { promptOnly = false; } }
        if (promptOnly && masked !== null) { note = note || 'only the prompt was flagged, but there was something to mask in the reply'; }
        else if (promptOnly && AIRS3.incomplete(body)) { note = 'only the prompt was flagged, but a detection failed or timed out, so the reply is not known to be clean'; }
        else if (promptOnly && (AIRS3.get('promptVerdict') === 'allow' || AIRS3.get('promptVerdict') === 'mask')) { outcome = 'allow'; note = 'only the prompt context was flagged; the reply itself was clean'; d.via = 'prompt-only'; }
    }
    // v3.2.2: an answer that carries a masked copy doesn't fail open. Prisma AIRS had found something before a detection failed
    // or timed out, and the text would go on as it is.
    if (outcome === 'failure' && AIRS3.get('failOpen') === 'true' && !j.own) {
        if (AIRS3.hasMasked(body)) { note = 'failOpen does not apply, because Prisma AIRS had found text to mask: ' + note; }
        else { outcome = 'allow'; note = 'failed open: ' + note; d.via = 'failOpen'; }
    }
    if (outcome === 'refused' && AIRS3.get('onScanError') === 'allow') { outcome = 'allow'; note = 'gap allowed: ' + note; d.via = 'onScanError'; }
    d.outcome = outcome; d.note = note; d.dets = dets;
    d.passes = outcome === 'allow' || outcome === 'mask';
    return d;
};
/* Whether slot k's answer lets the leg go on: the same decision JS-Airs3Verdict makes on it. In monitor mode every slot
 * runs, as MuleSoft scans on after a decision it doesn't enforce. */
AIRS3.slotPasses = function (k) { return AIRS3.get('mode') === 'monitor' || AIRS3.decide(AIRS3.judge(k)).passes; };

/* A leg that passes: streaming is turned off on the way to the model, so the reply can be read (L1), and the reply goes back in
 * the client's own stream format. Every pass on a leg v3 reads sets these, whatever decided it: the verdict, an open circuit
 * breaker with failOpen, a gap onScanError lets through, an empty reply, or monitor mode. A reply that is already an event
 * stream, or one outside 2xx (an error, which passes as it is: A31), stays as it is. True when either is needed. */
AIRS3.streamNeeds = function () {
    var leg = AIRS3.get('leg'), kind = AIRS3.get('stream');
    var d = leg === 'request' && (kind === 'body' || kind === 'gemini-sse' || kind === 'rawpredict');
    var r = leg === 'response' && AIRS3.get('destreamed') !== '' && kind !== 'event-stream-reply' && /^2[0-9][0-9]$/.test(AIRS3.str('response.status.code'));
    AIRS3.set('needDestream', d ? 'true' : 'false');
    AIRS3.set('needRestream', r ? 'true' : 'false');
    return d || r;
};

/* A refusal: kind is 'refused' (content that can't be inspected) or 'config'. The message holds no content, header or key,
 * and no setting's value but mcpBatchLimit's number, so the log line can carry it too. */
AIRS3.refuse = function (kind, message) {
    if (AIRS3.get('refuse') !== 'none' && AIRS3.get('refuse') !== '') { return; }          // the first reason stands
    AIRS3.set('refuse', kind);
    AIRS3.set('refuseMsg', message);
};

/*
 * The bytes rule (A28): is a string text to scan, or bytes to leave out?
 *   - a data: URI is decoded; text media types and valid UTF-8 are scanned as text;
 *   - long base64 is left out only when it is not valid UTF-8 AND starts with a known binary signature;
 *   - otherwise the string is scanned as written.
 * Returns { kind: 'text' | 'skip', text: <what to scan> }.
 */
AIRS3.B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
AIRS3.b64Bytes = function (s, maxBytes) {
    var t = AIRS3.trimEnd(String(s).replace(/[\r\n\s]/g, ''), '=').replace(/-/g, '+').replace(/_/g, '/'), out = [], buf = 0, bits = 0, i, c, v;
    for (i = 0; i < t.length; i++) {
        c = t.charAt(i); v = AIRS3.B64.indexOf(c);
        if (v < 0) { return null; }
        buf = (buf << 6) | v; bits += 6;
        if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); if (maxBytes && out.length >= maxBytes) { break; } }
    }
    return out;
};
AIRS3.utf8 = function (bytes) {
    var i = 0, n = bytes.length, out = [], b, need, cp, k;
    while (i < n) {
        b = bytes[i];
        if (b < 0x80) { out.push(String.fromCharCode(b)); i++; continue; }
        if ((b >> 5) === 6) { need = 1; cp = b & 31; } else if ((b >> 4) === 14) { need = 2; cp = b & 15; } else if ((b >> 3) === 30) { need = 3; cp = b & 7; } else { return null; }
        for (k = 1; k <= need; k++) { if (i + k >= n || (bytes[i + k] >> 6) !== 2) { return null; } cp = (cp << 6) | (bytes[i + k] & 63); }
        if (cp > 0xFFFF) { cp -= 0x10000; out.push(String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 1023))); } else { out.push(String.fromCharCode(cp)); }
        i += need + 1;
    }
    return out.join('');
};
AIRS3.SIGNATURES = [
    [0x89, 0x50, 0x4E, 0x47], [0xFF, 0xD8, 0xFF], [0x47, 0x49, 0x46, 0x38], [0x25, 0x50, 0x44, 0x46], [0x50, 0x4B, 0x03, 0x04],
    [0x52, 0x49, 0x46, 0x46], [0x49, 0x44, 0x33], [0x1F, 0x8B], [0x42, 0x4D], [0x00, 0x00, 0x00]
];
AIRS3.hasSignature = function (bytes) {
    for (var s = 0; s < AIRS3.SIGNATURES.length; s++) {
        var sig = AIRS3.SIGNATURES[s], ok = bytes.length >= sig.length;
        for (var i = 0; ok && i < sig.length; i++) { if (bytes[i] !== sig[i]) { ok = false; } }
        if (ok) { return true; }
    }
    return false;
};
// A text media type, judged on the whole subtype (v3.2): text/*, a +json, +xml, +yaml or +csv suffix, a JSON, XML, YAML,
// CSV, script or form subtype. Office files (application/vnd.openxmlformats-officedocument...) are zip archives, not text.
AIRS3.isTextType = function (mt) {
    mt = String(mt || '').toLowerCase().split(';')[0].replace(/\s+/g, '');
    if (mt.indexOf('text/') === 0) { return true; }
    var sub = mt.indexOf('/') >= 0 ? mt.slice(mt.indexOf('/') + 1) : mt;
    return /(^|\+)(json|xml|yaml|csv)$/.test(sub) || /^xml-(dtd|external-parsed-entity)$/.test(sub) || sub === 'svg' ||
           /^(x-)?(json|xml|yaml|csv|jsonl|jsonlines|ndjson|json-seq|javascript|ecmascript|sh|python|www-form-urlencoded|sql|graphql|toml)$/.test(sub);
};
AIRS3.latin1 = function (bytes) { var out = []; for (var i = 0; i < bytes.length; i++) { out.push(String.fromCharCode(bytes[i])); } return out.join(''); };
// A declared payload (Gemini inlineData, an Anthropic base64 source, an MCP image, audio or blob), read against its media
// type: a text type is decoded (leniently, so Latin-1 text keeps its ASCII); valid UTF-8 is text, whatever it starts with;
// anything else is left out.
AIRS3.slotText = function (data, mediaType) {
    var bytes = AIRS3.b64Bytes(String(data));
    if (bytes === null) { return { kind: 'text', text: String(data) }; }          // not base64: scanned as written
    var u = AIRS3.utf8(bytes);
    if (AIRS3.isTextType(mediaType)) { return { kind: 'text', text: u !== null ? u : AIRS3.latin1(bytes) }; }
    if (u !== null) { return { kind: 'text', text: u }; }
    return { kind: 'skip', text: '' };
};
// A data URI: 'data:', a media type (type/subtype, optional parameters, no spaces; at most 255 characters), ';base64'
// optionally, then a comma. 'data: some sentence' is not one.
AIRS3.DATA_URI = /^data:((?:[A-Za-z0-9!#$&^_.+\-]+\/[A-Za-z0-9!#$&^_.+\-]+)?(?:;[A-Za-z0-9!#$&^_.+\-]+=[^;,\s]*)*)(;base64)?,/i;
AIRS3.bytesRule = function (value, mediaType) {
    var s = String(value);
    var m = AIRS3.DATA_URI.exec(s);
    if (m && m[0].length <= 262) {
        var head = s.slice(0, m[0].length), payload = s.slice(m[0].length), mt = (m[1] || '').split(';')[0] || 'text/plain';
        if (!m[2]) { try { return { kind: 'text', text: head + decodeURIComponent(payload) }; } catch (e) { return { kind: 'text', text: s }; } }
        var bytes = AIRS3.b64Bytes(payload);
        if (bytes === null) { return { kind: 'text', text: s }; }
        var t = AIRS3.utf8(bytes);
        if (t !== null) { return { kind: 'text', text: head + t }; }                                // UTF-8 is always text
        if (AIRS3.isTextType(mt)) { return { kind: 'text', text: head + AIRS3.latin1(bytes) }; }
        if (AIRS3.hasSignature(bytes)) { return { kind: 'text', text: head + '<binary, ' + payload.length + ' characters>' }; }
        return { kind: 'text', text: s };
    }
    // Long base64 is left out only when it isn't UTF-8 AND starts with a known binary signature; anything else stays text.
    if (s.length >= 256 && /^[A-Za-z0-9+\/_\-\r\n]+={0,2}$/.test(s)) {
        var head2 = AIRS3.b64Bytes(s.slice(0, 64), 32);
        if (head2 !== null && AIRS3.hasSignature(head2)) {
            var all = AIRS3.b64Bytes(s);
            if (all !== null && AIRS3.utf8(all) === null) { return { kind: 'skip', text: '' }; }
        }
    }
    return { kind: 'text', text: s };
};

/*
 * Duplicate keys among the keys v3 reads (A20): a key that appears more often in the raw body than in the parsed tree
 * was duplicated somewhere, and JSON.parse kept only one copy. Cheaper than a character scan (L2).
 */
AIRS3.READ_KEYS = ['messages', 'contents', 'input', 'system', 'systemInstruction', 'system_instruction', 'instructions', 'parts', 'content',
                   'text', 'role', 'params', 'arguments', 'method', 'jsonrpc', 'result', 'choices', 'candidates', 'output', 'tool_calls',
                   'functionCall', 'functionResponse', 'response', 'data', 'structuredContent', 'resource', 'error', 'stream'];
AIRS3.duplicateKey = function (raw, parsed) {
    var counts = {};
    function walk(o) {
        if (AIRS3.isArray(o)) { for (var j = 0; j < o.length; j++) { walk(o[j]); } return; }
        if (!AIRS3.isObject(o)) { return; }
        for (var k in o) { if (Object.prototype.hasOwnProperty.call(o, k)) { counts[k] = (counts[k] || 0) + 1; walk(o[k]); } }
    }
    walk(parsed);
    for (var r = 0; r < AIRS3.READ_KEYS.length; r++) {
        var key = AIRS3.READ_KEYS[r];
        var re = new RegExp('"' + AIRS3.keyPattern(key) + '"\\s*:', 'g'), n = 0;
        while (re.exec(raw) !== null) { n++; }
        if (n > (counts[key] || 0)) { return key; }
    }
    return null;
};
/* A key as the raw body may write it (v3.2): each character as itself or as its \u escape, in either case of hex digits,
 * so "content" counts as a copy of content. */
AIRS3.keyPattern = function (key) {
    var out = '';
    for (var i = 0; i < key.length; i++) {
        var ch = key.charAt(i), hex = ('000' + key.charCodeAt(i).toString(16)).slice(-4), esc = '';
        for (var h = 0; h < 4; h++) { var d = hex.charAt(h); esc += /[a-f]/.test(d) ? '[' + d + d.toUpperCase() + ']' : d; }
        out += '(?:' + ch.replace(/[^A-Za-z0-9_]/g, '\\$&') + '|\\\\u' + esc + ')';
    }
    return out;
};

/* The JSON-RPC id as sent, kept as JSON text so a number stays a number and a string a string. */
AIRS3.idText = function (id) { return id === undefined ? '' : JSON.stringify(id); };
/* The first of these variables that holds an id Prisma AIRS accepts: never cut; one over 100 characters, or not printable
   ASCII, is skipped and the next source is used (L12). */
AIRS3.firstId = function (names) {
    for (var i = 0; i < names.length; i++) {
        var v = context.getVariable(names[i]);
        v = v === null || v === undefined ? '' : String(v).trim();
        if (v !== '' && v.length <= 100 && /^[\x21-\x7E]+$/.test(v)) { return v; }
    }
    return '';
};

/* ---- UTF-8 sizes (v3.2) ------------------------------------------------------------------------------------------ */
/* Prisma AIRS counts its limits in UTF-8 bytes (measured 11 Dec 2026): 100 for app_user, app_name, ai_model and the agent
 * fields, and 2,097,152 for each content field (prompt, response), although its message for the latter says characters.
 * A 400 that names a field of the scan request itself (AIRS3.judge) is a failure no setting passes, not refused content.
 * The agent fields are held to 100 bytes by v3 itself: Prisma AIRS accepted an agent_id of 101 characters (11 Dec 2026). */
AIRS3.MAX_FIELD_BYTES = 2097152;
AIRS3.META_BYTES = 100;
/* Prisma AIRS's API hosts (pan.dev, 11 Dec 2026): US service., then service-de, -in, -sg, -nl, -jp, -gb (two-letter
 * regions) and service-frmod (FedRAMP Moderate). */
AIRS3.AIRS_HOST = /^service(-[a-z]{2}|-frmod)?\.api\.aisecurity\.paloaltonetworks\.com$/;
AIRS3.META_400 = /transaction|session|app[ _]?user|app[ _]?name|model[ _]?name|ai_model|user[ _]?ip|agent|metadata|request format/i;
/* One UTF-16 unit's or surrogate pair's size: a lone surrogate counts 3, as the replacement character it becomes. */
AIRS3.unitBytes = function (s, i) {
    var c = s.charCodeAt(i);
    if (c < 0x80) { return 1; }
    if (c < 0x800) { return 2; }
    if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xFC00) === 0xDC00) { return 4; }
    return 3;
};
AIRS3.utf8Len = function (s) {
    s = String(s);
    var n = 0;
    for (var i = 0; i < s.length; i++) { var w = AIRS3.unitBytes(s, i); n += w; if (w === 4) { i++; } }
    return n;
};
/* Whether s is over max UTF-8 bytes, counting only when it could be: a UTF-16 unit is at most 3 bytes. */
AIRS3.overBytes = function (s, max) {
    s = String(s);
    if (s.length > max) { return true; }
    if (s.length * 3 <= max) { return false; }
    return AIRS3.utf8Len(s) > max;
};
/* The longest start of s (or its end, newest) within max UTF-8 bytes; a surrogate pair is never split. */
AIRS3.cutBytes = function (s, max, newest) {
    s = String(s);
    if (!AIRS3.overBytes(s, max)) { return s; }
    var n = 0, i, w;
    if (!newest) {
        for (i = 0; i < s.length; i++) { w = AIRS3.unitBytes(s, i); if (n + w > max) { break; } n += w; if (w === 4) { i++; } }
        return s.slice(0, i);
    }
    for (i = s.length - 1; i >= 0; i--) {
        var c = s.charCodeAt(i);
        w = ((c & 0xFC00) === 0xDC00 && i > 0 && (s.charCodeAt(i - 1) & 0xFC00) === 0xD800) ? 4 : AIRS3.unitBytes(s, i);
        if (n + w > max) { break; }
        n += w; if (w === 4) { i--; }
    }
    return s.slice(i + 1);
};
/* A request header as text. Apigee reads header bytes as ISO-8859-1 (measured 11 Dec 2026), so a UTF-8 value arrives with
 * each of its bytes as one character, and Prisma AIRS would get every non-ASCII byte as two. When every character is
 * below 256 and they form valid UTF-8 with at least one multi-byte sequence, they are read back as UTF-8. */
AIRS3.header = function (name) {
    var v = AIRS3.str(name);
    if (!/[\u0080-\u00ff]/.test(v) || /[^\u0000-\u00ff]/.test(v)) { return v; }
    var bytes = [];
    for (var i = 0; i < v.length; i++) { bytes.push(v.charCodeAt(i)); }
    var u = AIRS3.utf8(bytes);
    return u === null ? v : u;
};
/* A metadata value Prisma AIRS accepts as is: 1 to 100 UTF-8 bytes, no control characters; otherwise ''. */
AIRS3.metaText = function (v) {
    v = String(v === null || v === undefined ? '' : v).trim();
    return v !== '' && !/[\u0000-\u001f\u007f]/.test(v) && !AIRS3.overBytes(v, AIRS3.META_BYTES) ? v : '';
};
/* Whether a body asks to stream (v3.2): any stream value but false, null, 0 and the words a lenient server reads as false.
 * A value v3 can't read counts as a stream: turning it off is harmless, and the forwarded body then says false. */
AIRS3.wantsStream = function (body) {
    if (!AIRS3.isObject(body) || body.stream === undefined || body.stream === null || body.stream === false || body.stream === 0) { return false; }
    return !(typeof body.stream === 'string' && /^(false|0|no|off|f|n)?$/i.test(body.stream.trim()));
};
/* Gemini's stream switch in a query string (v3.2): alt or $alt (also written %24alt), its value sse in any case or
 * percent-encoding. noAlt drops every such parameter, whatever its value. */
AIRS3.queryParts = function (qs) {
    var out = [], ps = String(qs || '').split('&');
    for (var i = 0; i < ps.length; i++) {
        if (!ps[i]) { continue; }
        var eq = ps[i].indexOf('='), n = eq < 0 ? ps[i] : ps[i].slice(0, eq), v = eq < 0 ? '' : ps[i].slice(eq + 1);
        try { n = decodeURIComponent(n.replace(/\+/g, ' ')); } catch (e) { /* kept as written */ }
        try { v = decodeURIComponent(v.replace(/\+/g, ' ')); } catch (e2) { /* kept as written */ }
        out.push({ raw: ps[i], name: n, value: v });
    }
    return out;
};
AIRS3.isAltName = function (n) { return n === 'alt' || n === '$alt'; };
AIRS3.wantsSse = function (qs) {
    var ps = AIRS3.queryParts(qs);
    for (var i = 0; i < ps.length; i++) { if (AIRS3.isAltName(ps[i].name) && ps[i].value.toLowerCase() === 'sse') { return true; } }
    return false;
};
AIRS3.noAlt = function (qs) {
    var ps = AIRS3.queryParts(qs), out = [];
    for (var i = 0; i < ps.length; i++) { if (!AIRS3.isAltName(ps[i].name)) { out.push(ps[i].raw); } }
    return out;
};

/* ---- paths into a body, for exact write-back --------------------------------------------------------------------- */
AIRS3.getAt = function (o, at) { for (var i = 0; i < at.length; i++) { if (o === null || typeof o !== 'object') { return undefined; } o = o[at[i]]; } return o; };
AIRS3.setAt = function (o, at, v) {
    if (!at || !at.length) { return false; }
    for (var i = 0; i < at.length - 1; i++) { if (o === null || typeof o !== 'object') { return false; } o = o[at[i]]; }
    if (o === null || typeof o !== 'object' || typeof o[at[at.length - 1]] !== 'string') { return false; }
    o[at[at.length - 1]] = v;
    return true;
};
AIRS3.writeCuts = function (body, cuts) {
    for (var i = 0; i < cuts.length; i++) { if (!AIRS3.setAt(body, cuts[i].at, cuts[i].text)) { return null; } }
    return body;
};

/* ---- JSON's escapes (v3.2.1) --------------------------------------------------------------------------------------- */
/* JSON writes a line break or a tab as two characters, some writers a slash as \/ and any letter or digit as \uXXXX, and a
 * terminal's colour code ends in a letter. The scan gets what these stand for, as the model and the client read it, so that no
 * word or number runs into the letter of an escape: JSON that v3 never rewrites has them read in place (AIRS3.legible), and
 * any other text goes as it was sent, followed by what reading its escapes adds (AIRS3.unescaped). */
AIRS3.BREAKS = { n: '\n', r: '\r', t: '\t', f: '\f', b: '\b' };          // by the letter that ends the escape
AIRS3.COLOUR = /^(?:\x1b|\\u001[bB])\[[0-9;:?]{0,40}[A-Za-z]/;           // its ESC as it is, or as JSON writes it
AIRS3.NEAR = 256;                                                        // characters to each side of an escape, read once more
/* Whether what stands at s[at] would run into the letter of an escape right before it: anything but white space, a quote or
 * another escape, unless that one is a \uXXXX, which is read as its character. */
AIRS3.sticks = function (s, at) {
    var e = at;
    while (s.charCodeAt(e) === 92) { e++; }
    return e === at ? /[^\s"]/.test(s.charAt(at)) : s.charAt(e) === 'u';
};
/* JSON text with its escapes read in place, still JSON and hardly longer. First / for \/, and the character of every \uXXXX but
 * a control character's (a quote and a backslash stay escaped); then a space after a break or another control character where the
 * next character would run into it. A colour code stays as it is: what stands around it is read once more, without it
 * (AIRS3.readOnce). */
AIRS3.legible = function (json) {
    var out = [], from = 0, i, e, c, n;
    for (i = json.indexOf('\\'); i >= 0; i = json.indexOf('\\', e)) {
        c = json.charAt(i + 1); e = i + (c === 'u' ? 6 : 2);
        n = c === 'u' ? parseInt(json.slice(i + 2, e), 16) : 0;
        if (c !== '/' && n < 32) { continue; }
        out.push(json.slice(from, i), c === '/' ? c : (n === 34 || n === 92 ? '\\' : '') + String.fromCharCode(n));
        from = e;
    }
    json = out.join('') + json.slice(from);
    out = []; from = 0;
    for (i = json.indexOf('\\'); i >= 0; i = json.indexOf('\\', e)) {
        c = json.charAt(i + 1); e = i + (c === 'u' ? 6 : 2);
        if (c === 'u' ? AIRS3.COLOUR.test(json.substr(i, 48)) : AIRS3.BREAKS[c] === undefined) { continue; }
        if (AIRS3.sticks(json, e)) { out.push(json.slice(from, e), ' '); from = e; }
    }
    return out.join('') + json.slice(from);
};
// The character at s[at] as it reads: that of a \uXXXX, else the one there.
AIRS3.readAt = function (s, at) {
    var e = at;
    while (s.charCodeAt(e) === 92) { e++; }
    return e > at && s.charAt(e) === 'u' ? String.fromCharCode(parseInt(s.substr(e + 1, 4), 16)) : s.charAt(at);
};
// A place to cut s at: never between the halves of a surrogate pair.
AIRS3.edge = function (s, i) { return (s.charCodeAt(i) & 0xFC00) === 0xDC00 && (s.charCodeAt(i - 1) & 0xFC00) === 0xD800 ? i + 1 : i; };
/* The places around a text's escapes, AIRS3.NEAR characters to each side, with these read; null when there are none to read.
 * An escape is a run of backslashes (JSON in JSON doubles them) and uXXXX, a slash, or the letter of a break that what follows
 * would run into. A colour code is taken out where what follows would run into it, and right behind a word, a number or another
 * code that is taken out: there it stands inside what it colours. One pass: every run is walked once.
 *   deep:  s is JSON made legible, so only colour codes and the escapes inside its texts count, two backslashes or more;
 *   shown: s, or a masked copy of it: what is read is found in s and taken from shown. */
AIRS3.readOnce = function (s, deep, shown) {
    var mark = deep ? '\\\\' : '\\', next = s.indexOf(mark), CODE = /\\u001[bB]\[/g, esc = colour(0);
    // from: the end of the last escape read, and taken: that was a colour code; last: the last character out
    var out = [], from = -1, taken = false, last = '', whole = shown === s, i, e, c, run, read, code, glued;
    function colour(at) { if (!deep) { return s.indexOf('\x1b', at); } CODE.lastIndex = at; var m = CODE.exec(s); return m === null ? -1 : m.index; }
    function copy(a, b) { if (b > a) { out.push(shown.slice(a, b)); last = s.charAt(b - 1); } }
    while (next >= 0 || esc >= 0) {
        i = next < 0 || (esc >= 0 && esc < next) ? esc : next;
        e = i + 1; read = code = null;
        if (i === esc) {
            code = AIRS3.COLOUR.exec(s.substr(i, 48));
            if (code !== null) {
                e = i + code[0].length; glued = AIRS3.sticks(s, e);
                if (glued || (i === from && taken) || /[A-Za-z0-9_]/.test(i === from ? last : s.charAt(i - 1))) { read = ''; }
            }
        } else {
            while (s.charCodeAt(e) === 92) { e++; }
            run = e - i; c = s.charAt(e);
            if (c === 'u' && /^[0-9a-fA-F]{4}$/.test(s.substr(e + 1, 4))) { read = String.fromCharCode(parseInt(s.substr(e + 1, 4), 16)); e += 5; }
            else if (c === '/') { read = c; e++; }
            else if (AIRS3.BREAKS[c] !== undefined && AIRS3.sticks(s, e + 1)) { read = AIRS3.BREAKS[c]; e++; }
            // 1, 2, 4, 8 ... backslashes are one escape, at some depth of JSON in JSON; of any other number, one is the text's own
            if (read !== null && (run & (run - 1)) !== 0) { read = '\\' + read; }
        }
        if (read !== null) {
            if (from < 0) { copy(AIRS3.edge(s, Math.max(0, i - AIRS3.NEAR)), i); }
            else if (i - from <= 2 * AIRS3.NEAR) { copy(from, i); }
            else { copy(from, AIRS3.edge(s, from + AIRS3.NEAR)); out.push('\n'); copy(AIRS3.edge(s, i - AIRS3.NEAR), i); }
            // a colour code parts a word from what follows, and a number from a word; digits on both sides are one number
            if (read === '' && glued && (/[A-Za-z_]/.test(last) || (/[0-9]/.test(last) && /[A-Za-z_]/.test(AIRS3.readAt(s, e))))) { read = ' '; }
            if (read !== '') { out.push(whole || shown.slice(i, e) === s.slice(i, e) ? read : shown.substr(i, read.length)); last = read.slice(-1); }
            from = e; taken = code !== null;
        }
        if (next >= 0 && next < e) { next = s.indexOf(mark, e); }
        if (esc >= 0 && esc < e) { esc = colour(e); }
    }
    if (from < 0) { return null; }
    copy(from, AIRS3.edge(s, from + AIRS3.NEAR));
    return out.join('');
};
/* What reading a text's escapes adds to it, or null. A backslash can be written as an escape itself, so what came out is read
 * once more, a few times at most. */
AIRS3.unescaped = function (s, deep, shown) {
    var out = [], t = s, u = shown === undefined ? s : shown, first, next;
    while (out.length < 4) {
        first = deep && !out.length;
        next = AIRS3.readOnce(t, first, u);
        if (next === null) { break; }
        out.push(next);
        t = u === t ? next : AIRS3.readOnce(t, first, t);
        u = next;
    }
    return out.length ? out.join('\n') : null;
};
/* A text as the scan gets it: { text, more }, where more, or null, is what reading its escapes adds, for a line after it.
 * fixed: v3 never rewrites it, so when all of it is JSON, but for a head v3 wrote before it (head characters, or a tool call's
 * "tool f: "), its own escapes are read in place, but for its colour codes, which are read in more. */
AIRS3.asRead = function (s, fixed, head) {
    var text = s, deep = false, n, j;
    if (fixed && s.indexOf('\\') >= 0) {
        n = head || (/^tool [^\n]*?: /.exec(s) || [''])[0].length; j = s.slice(n);
        if (/^\s*[\[{"]/.test(j) && AIRS3.parse(j) !== undefined) {
            text = s.slice(0, n) + AIRS3.legible(j);
            deep = !/[\\\x1b]/.test(s.slice(0, n));
        }
    }
    return { text: text, more: AIRS3.unescaped(text, deep) };
};
/* Whether a stretch of a masked copy came back as it was sent. Half a surrogate pair doesn't: UTF-8 can't hold it, so any
 * character may stand there. again, when given: or masked just where that is. */
AIRS3.same = function (got, sent, again) {
    if (got === sent) { return true; }
    if (got.length !== sent.length) { return false; }
    for (var i = 0; i < got.length; i++) {
        var c = got.charCodeAt(i), w = sent.charCodeAt(i), h = w & 0xFC00;
        if (c === w || (again && c === again.charCodeAt(i))) { continue; }
        if (!(h === 0xD800 && (sent.charCodeAt(i + 1) & 0xFC00) !== 0xDC00) && !(h === 0xDC00 && (sent.charCodeAt(i - 1) & 0xFC00) !== 0xD800)) { return false; }
    }
    return true;
};

/* ---- segments ---------------------------------------------------------------------------------------------------- */
// One piece of text to scan. `at` is its JSON path when the text is one whole string field, so it can be masked;
// synthesized text (tool calls, JSON renderings, decoded payloads) has no path and is never rewritten. `head` is how many
// characters v3 wrote before a JSON rendering, other than a tool call's (AIRS3.asRead).
AIRS3.seg = function (out, text, role, at, head) {
    if (text === null || text === undefined) { return; }
    text = String(text);
    if (text.replace(/\s+/g, '') === '') { return; }
    out.push({ text: text, role: role, at: at || null, maskable: !!at, head: head });
};
// A text that comes in pieces, t: { pieces, end: its last character, parted: something stood beside it since the last piece }.
// A piece goes on without a break, but after what stood beside the text (metadata, a citation) on a new line where a number
// would run into a word.
AIRS3.addPiece = function (t, piece) {
    if (piece === '') { return; }
    if (t.parted && t.pieces.length && /[0-9][A-Za-z_]|[A-Za-z_][0-9]/.test(t.end + piece.charAt(0))) { t.pieces.push('\n'); }
    t.pieces.push(piece); t.end = piece.slice(-1); t.parted = false;
};
AIRS3.DATA_KEYS = { data: 1, file_data: 1, b64_json: 1, bytes: 1, image_data: 1, audio_data: 1, blob: 1 };
// A value as JSON text, with every string judged by the bytes rule: binary payloads become a placeholder, encoded text is
// shown decoded. Keys stay, so a key carrying text is scanned too (A11).
AIRS3.jsonText = function (value, mediaType) {
    function fix(v, key, mt) {
        if (typeof v === 'string') {
            if (/^data:/i.test(v) || (Object.prototype.hasOwnProperty.call(AIRS3.DATA_KEYS, key) && v.length >= 256)) {
                var r = AIRS3.bytesRule(v, mt);
                return r.kind === 'skip' ? '<binary, ' + v.length + ' characters>' : r.text;
            }
            return v;
        }
        if (AIRS3.isArray(v)) { var a = []; for (var i = 0; i < v.length; i++) { a.push(fix(v[i], key, mt)); } return a; }
        if (AIRS3.isObject(v)) {
            var o = {}, m = v.mimeType || v.mime_type || v.media_type || mt;
            for (var k in v) { if (Object.prototype.hasOwnProperty.call(v, k)) { AIRS3.put(o, k, fix(v[k], k, m)); } }
            return o;
        }
        return v;
    }
    return typeof value === 'string' ? value : JSON.stringify(fix(value, '', mediaType));
};
// Log probabilities repeat a reply's text token by token, in a form v3 never rewrites. They add nothing to the scan (the
// text is already read), but a body that carries them is never masked: a mask becomes a block.
// A format module reports such a body with `fixed: true`.
AIRS3.nonEmpty = function (v) { return AIRS3.isArray(v) && v.length > 0; };
// "tool <name>: <arguments>", the text of a tool call.
AIRS3.toolCall = function (name, args) {
    return 'tool ' + (name ? String(name) : 'unknown') + ': ' + (typeof args === 'string' ? args : (args === undefined ? '' : AIRS3.jsonText(args)));
};

/* ---- event streams (for a runtime that shows them; this one doesn't: L1) ------------------------------------ */
// Returns [{event, data}] with each event's data lines joined by "\n", or null when an event's data is neither JSON nor
// [DONE] (an unreadable stream). One leading byte order mark is removed.
AIRS3.sseEvents = function (text) {
    var s = String(text);
    if (s.charCodeAt(0) === 0xFEFF) { s = s.slice(1); }
    var lines = s.split(/\r\n|\r|\n/), events = [], cur = null, i, line, colon, field, val;
    function dispatch() {
        if (cur && cur.data !== null) {
            if (cur.data !== '[DONE]' && AIRS3.parse(cur.data) === undefined) { events = null; }
            if (events) { events.push(cur); }
        }
        cur = null;
    }
    for (i = 0; i < lines.length && events; i++) {
        line = lines[i];
        if (line === '') { dispatch(); continue; }
        if (line.charAt(0) === ':') { continue; }
        colon = line.indexOf(':');
        field = colon < 0 ? line : line.slice(0, colon);
        val = colon < 0 ? '' : line.slice(colon + 1);
        if (val.charAt(0) === ' ') { val = val.slice(1); }
        cur = cur || { event: '', data: null };
        if (field === 'data') { cur.data = cur.data === null ? val : cur.data + '\n' + val; }
        else if (field === 'event') { cur.event = val; }
    }
    if (events) { dispatch(); }
    return events;
};
// One event-stream event, as text.
AIRS3.sse = function (event, obj) { return (event ? 'event: ' + event + '\n' : '') + 'data: ' + (typeof obj === 'string' ? obj : JSON.stringify(obj)) + '\n\n'; };
