'use strict';
/*
 * Each guard in _guards.js keeps one platform rule; here each one runs on a copy of the glue with that rule taken out
 * (in memory: src/apic/airs-apic.js is never changed), and must fail there as a case fails. A mutation whose text is no
 * longer in the glue fails too, so a rewrite of the glue can't silently retire a guard.
 */
const L = require('./_lib');
const G = require('./_guards');
const { t } = L;

const CLEAR = "    Object.keys(messageHeaders()).forEach(function (k) { try { context.message.header.remove(k); } catch (e) { /* gone */ } });\n";
const PREFIX = "    return name.indexOf('client:') === 0 ? name : 'client:' + name;";
const MUTATIONS = [
    { rule: 'header clearing: a block removes every header the message held first', guard: 'blockWithoutCatch', from: CLEAR, to: '' },
    { rule: 'header clearing (with an assembly catch)', guard: 'blockWithCatch', from: CLEAR, to: '' },
    { rule: 'no reject on the reply: the response step answers by replacing the reply', guard: 'replyBlockNoReject',
      from: '        writeAnswer(answerOf(d.refusal));\n', to: "        writeAnswer(answerOf(d.refusal));\n        context.reject(BLOCK_ERROR, 'the reply was refused');\n" },
    { rule: 'the GET body: a message with no body object is read as empty', guard: 'mcpGetNoBodyObject',
      from: "    if (!b) { cb(null, Buffer.from('', 'utf8')); return; }\n", to: '' },
    { rule: 'the GET body: a body object that reads as null, with no body declared, is empty', guard: 'mcpGetNullText',
      from: "        const body = !declared && raw.length === 4 && raw.toString('utf8') === 'null' ? Buffer.from('', 'utf8') : raw;",
      to: "        const body = raw;" },
    { rule: "the 'client:' prefix on the TLS client profile", guard: 'tlsClientPrefix', from: PREFIX, to: '    return name;' },
    { rule: "the 'client:' prefix, not doubled", guard: 'tlsNotPrefixedTwice', from: PREFIX, to: "    return 'client:' + name;" },
    { rule: 'the key header from the script (x-pan-token)', guard: 'keyHeader', from: "    headers['x-pan-token'] = key;\n", to: '' },
    { rule: 'never throws: the step\'s own catch', guard: 'neverThrows', from: 'try { main(); } catch (e) { fail(e); }', to: 'main();' },
    { rule: 'the API base path taken off the request path', guard: 'basePath',
      from: "    if (root !== '' && (path === '/' + root || path.indexOf('/' + root + '/') === 0) && !namesApi(path)) { path = path.slice(root.length + 1) || '/'; }\n", to: '' },
    { rule: 'Accept-Encoding removed from every request that goes on', guard: 'acceptEncoding', from: "    dropHeaders(plan);\n    if (d.action", to: "    if (d.action" },
    { rule: 'Accept-Encoding removed from a masked request', guard: 'maskDropsAcceptEncoding', from: "    dropHeaders(plan);\n    if (d.action", to: "    if (d.action" },
    { rule: 'an offer of HTTP/2 taken off the request', guard: 'h2cOffer', from: "plan && plan.h2c ? ['Accept-Encoding', 'Upgrade', 'HTTP2-Settings'] : ['Accept-Encoding']", to: "['Accept-Encoding']" },
    { rule: 'application/json for a masked body of a known format sent without a type', guard: 'maskSetsJsonType',
      from: "    else if (leg.name === 'request' && leg.plan && leg.plan.format && leg.plan.format !== 'unknown') { context.message.header.set('Content-Type', 'application/json'); }\n", to: '' },
    { rule: 'the reject that skips the invoke', guard: 'blockWithCatch',
      from: "        if (!leg.rejected) { leg.rejected = true; context.reject(BLOCK_ERROR, ans.message || 'Prisma AIRS refused this request.'); }\n", to: '' },
    { rule: 'blockAnswer=error gives a pre-flow\'s 2xx refusal an error status', guard: 'preflowBlockAnswerError',
      from: "        ans.status = kind === 'failure' || kind === 'config' ? 503 : 403;\n", to: '' }
    ,
    { rule: 'a body is read as it is: only an undeclared text null is no body (a chunked request declares nothing)', guard: 'undeclaredBody',
      from: "        const body = !declared && raw.length === 4 && raw.toString('utf8') === 'null' ? Buffer.from('', 'utf8') : raw;",
      to: "        const body = !declared ? Buffer.from('', 'utf8') : raw;" },
    { rule: 'a policy file that does not load is answered, never an exception', guard: 'installMissing',
      from: "try { core = require('./airs-core.js'); } catch (e) { missing = missing || 'airs-core.js'; }", to: "core = require('./airs-core.js');" },
    { rule: 'a reply whose body can not be replaced ends the step with an exception', guard: 'replyUnreplaceable',
      from: "            try { writeAnswer(lastAnswer()); return; } catch (e4) { if (!leg.replaced) { throw e3; } }\n",
      to: "            try { writeAnswer(lastAnswer()); return; } catch (e4) { /* swallowed */ }\n" },
    { rule: 'a policy file that loads but is empty or cut short is as good as missing', guard: 'installMissing',
      from: "if (!missing && !(has(core, CORE_NAMES)", to: "if (false && !(has(core, CORE_NAMES)" },
    { rule: 'after a block, only the stored answer passes unscanned', guard: 'anotherReplyScanned',
      from: "leg.body.toString('base64') !== text(leg.carry.answerBody)", to: 'false' },
    { rule: 'a reply that can not be read is refused', guard: 'replyReadError',
      from: "        if (err && !(leg.carry && leg.carry.answered)) { throw new Error('the reply could not be read'); }\n", to: '' },
    { rule: 'a response step with no reply in the message is refused and rejects', guard: 'responseNoReply',
      from: "    const problem = named === 'invalid' || (named === 'response' && !reply) ? 'leg'\n", to: "    const problem = named === 'invalid' ? 'leg'\n" },
    { rule: 'the leg is required (never inferred from a status)', guard: 'legRequired',
      from: "    return named === 'request' || named === 'response' ? named : 'invalid';\n",
      to: "    if (named === 'request' || named === 'response') { return named; }\n    if (named !== '') { return 'invalid'; }\n    return hasReply() ? 'response' : 'request';\n" },
    { rule: 'blockAnswer is checked', guard: 'blockAnswerChecked',
      from: "                  : (form !== '' && form !== 'client' && form !== 'error' ? 'blockAnswer' : '');\n", to: "                  : '';\n" },
    { rule: 'the whole request.path when it names an API', guard: 'basePathWhole',
      from: " && !namesApi(path)) { path = path.slice", to: ") { path = path.slice" },
    { rule: 'a reply read whole with no bytes is one with no body (the step sees no Content-Length on a reply)', guard: 'emptyReplyPasses',
      from: 'headers: replyHeaders(headers, buf, err)', to: 'headers: headers' },
    { rule: 'only an empty buffer, or nothing for a HEAD, is a reply with no body', guard: 'nothingReadRefused',
      from: "Buffer.isBuffer(buf) ? buf.length === 0 : (buf === undefined || buf === null) && text(get('request.verb')).toUpperCase() === 'HEAD'",
      to: '!buf || buf.length === 0' }
];

module.exports = MUTATIONS.map(function (m) {
    return t('MUTANT caught: ' + m.rule + ' (guard ' + m.guard + ')', async function () {
        await L.caught(G[m.guard], L.mutant(m.from, m.to));
    });
});
