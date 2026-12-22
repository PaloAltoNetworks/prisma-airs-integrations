/*
 * airs3-mask.js: exact write-back (A22, A23). The masked copy has the scanned text's length, with every "\n"
 * separator in place; each segment gets its own stretch, written where the segment came from. Anything else blocks.
 * v3.2.1: what reading a text's escapes added after it is never written back. It may be masked only where the text itself is:
 * a mask that it alone has blocks. A text with nothing masked in it stays as it is.
 */
(function () {
    var leg = AIRS3.get('leg'), format = AIRS3.get('format'), mod = AIRS3_FMT[format];
    var seg = AIRS3.parse(AIRS3.get('segments')) || { map: [] }, masked = AIRS3.get('maskedText');
    var ok = !!(mod && mod.writeBack && seg.map && seg.map.length);
    var name = leg === 'request' ? 'request.content' : 'response.content';
    var body = ok ? AIRS3.parse(AIRS3.str(name)) : undefined;
    var cuts = [], own = [];
    for (var i = 0; ok && i < seg.map.length; i++) {
        var m = seg.map[i], src = m.from === undefined ? m : seg.map[m.from];
        var after = masked.charAt(m.start + m.len);
        if (i < seg.map.length - 1 && after !== '\n') { ok = false; break; }
        var stretch = masked.substr(m.start, m.len), sent = src.maskable ? AIRS3.getAt(body, src.at) : src.orig;
        if (typeof sent !== 'string') { ok = false; break; }
        if (src !== m) {
            var again = src.maskable ? AIRS3.unescaped(sent, false, masked.substr(src.start, src.len)) : null;
            if (!AIRS3.same(stretch, m.orig, again)) { ok = false; break; }
            continue;
        }
        own.push(stretch);
        if (AIRS3.same(stretch, sent)) { continue; }
        if (!m.maskable) { ok = false; break; }                                         // synthesized text: only if untouched
        cuts.push({ at: m.at, text: stretch });
    }
    var out = ok ? mod.writeBack(body, cuts) : null;
    if (out === null || out === undefined) {
        AIRS3.set('outcome', 'block');
        AIRS3.set('logNote', 'the masked text could not be written back exactly');
    } else {
        context.setVariable(name, JSON.stringify(out));
        AIRS3.set('masked', 'true');
        if (leg === 'request') { AIRS3.set('promptContext', own.join('\n')); }  // the prompt as forwarded
    }
    AIRS3.done('Mask');
})();
