'use strict';
/*
 * v3.2: the LLM example's path rule, the condition on RF-AirsNotFound in examples/airs-llm-guard/apiproxy/proxies/default.xml.
 * Live on 11 Dec 2026 (VERIFICATION.md, the section on Meta's Muse), the example answered the Responses API of Meta's Muse
 * and of OpenAI's models on Vertex AI, POST .../publishers/meta/v1/responses and .../publishers/openai/v1/responses, with
 * its own 404. Each case reads the condition from the example's XML, writes a project into it as deploy.sh does (the
 * first /v1/projects/YOUR_PROJECT/), and evaluates it for each request: the step runs, and the caller gets HTTP 404, when
 * the condition is true. Each case also checks that the step's policy, policies/RF-AirsNotFound.xml, is enabled, stops
 * the call (continueOnError false) and answers 404. Cases ending in "g" pin what the rule forwarded or refused before.
 * V32E-E2 (12 Dec 2026): the 404's message says POST and /v1/, and names every publisher, method and path the rule
 * forwards, each list in the message equal to the rule's, so a caller refused for, say, another publisher's responses
 * path or the Gen AI SDK's default v1beta1 can see why. The case rebuilds the whole rule from its four lists, so any
 * other change to the rule fails it until the case and the message are updated with it.
 * Like V32G-G4, each case also runs one allowed request leg through the SharedFlow, which the runner expects of every case.
 */
const fs = require('fs');
const path = require('path');
const S = require('./_shapes');
const R = require('../harness/replies');
const X = require('../harness/xml');

const PROJECT = 'lab-project-1';
function exampleDir() {
    var c = [path.join(__dirname, '..', '..', 'examples', 'airs-llm-guard', 'apiproxy'),
             path.join(__dirname, '..', '..', 'src', 'examples', 'airs-llm-guard', 'apiproxy')];
    for (var i = 0; i < c.length; i++) { if (fs.existsSync(c[i])) { return c[i]; } }
    return c[0];
}

// The one shape of condition these cases evaluate: POST, and the path suffix matched by a regular expression anchored at
// both ends, so that a whole-string match and a search give the same answer whichever one Apigee's ~~ runs.
const SHAPE = /^!\(\(request\.verb = "POST"\) and \(proxy\.pathsuffix ~~ "(\^[^"]*\$)"\)\)$/;
const SLOT = '/v1/projects/YOUR_PROJECT/';

/* The policy RF-AirsNotFound.xml, parsed. */
function policy() { return X.parse(fs.readFileSync(path.join(exampleDir(), 'policies', 'RF-AirsNotFound.xml'), 'utf8')); }

/* Returns refused(verb, pathSuffix): true when the example answers HTTP 404 (RF-AirsNotFound runs). */
function rule() {
    var re = new RegExp(pattern().replace(SLOT, '/v1/projects/' + PROJECT + '/'));
    return function refused(verb, suffix) { return !(verb === 'POST' && re.test(suffix)); };
}

/* The condition's regular expression as the example ships it (YOUR_PROJECT still in it), after checking the step and its policy. */
function pattern() {
    var px = X.parse(fs.readFileSync(path.join(exampleDir(), 'proxies', 'default.xml'), 'utf8'));
    var steps = X.kids(X.path(px, ['PreFlow', 'Request']), 'Step').filter(function (s) { return X.text(X.kid(s, 'Name')) === 'RF-AirsNotFound'; });
    if (steps.length !== 1) { throw new Error(steps.length + ' RF-AirsNotFound steps in the request PreFlow, not 1'); }
    var rf = policy();
    var status = X.text(X.path(rf, ['FaultResponse', 'Set', 'StatusCode']));
    if (rf.name !== 'RaiseFault' || rf.attrs.name !== 'RF-AirsNotFound' || (rf.attrs.enabled || 'true') !== 'true' ||
        (rf.attrs.continueOnError || 'false') !== 'false' || status !== '404') {
        throw new Error('RF-AirsNotFound.xml must be an enabled RaiseFault that stops the call with 404: ' + rf.name + ' ' +
                        JSON.stringify(rf.attrs) + ', status ' + status);
    }
    var cond = X.text(X.kid(steps[0], 'Condition')), m = SHAPE.exec(cond || '');
    if (!m) { throw new Error('RF-AirsNotFound\'s condition is not in the shape these cases read: ' + cond); }
    if (m[1].split(SLOT).length !== 2) { throw new Error('the condition must hold ' + SLOT + ' exactly once, for deploy.sh to fill in'); }
    return m[1];
}

// How the 404's message names each model publisher of the rule, and that publisher's methods on Vertex AI (Gemini's
// generateContent family, Claude's rawPredict family). A publisher or method added to the rule must be added here.
const MODEL_PUBLISHERS = {
    google: { label: 'Gemini', methods: ['generateContent', 'streamGenerateContent', 'countTokens'] },
    anthropic: { label: 'Claude on Vertex', methods: ['rawPredict', 'streamRawPredict'] }
};
const OPENAPI_LABEL = 'Vertex AI\'s OpenAI-compatible endpoint';
const RESPONSES_LABEL = 'the Responses API of Meta\'s Muse and OpenAI\'s models';

/* The rule's four lists: model publishers, model methods, Responses API publishers, OpenAI-compatible calls. The whole
   rule is rebuilt from them and must come out the same, so a new branch or any other change can't go unread. */
function ruleLists(src) {
    function group(re, what) {
        var g = re.exec(src);
        if (!g) { throw new Error('the rule has no ' + what + ' in the shape V32E-E2 reads: ' + src); }
        return g[1].split('|');
    }
    var l = { models: group(/publishers\/\(([a-z|]+)\)\/models\//, 'model publishers'), methods: group(/\+:\(([A-Za-z|]+)\)/, 'model methods'),
              responses: group(/publishers\/\(([a-z|]+)\)\/v1\/responses/, 'Responses API publishers'),
              openapi: group(/endpoints\/openapi\/\(([a-z\/|]+)\)/, 'OpenAI-compatible calls') };
    var rebuilt = '^' + SLOT + 'locations/[a-z0-9-]+/(publishers/(' + l.models.join('|') + ')/models/[A-Za-z0-9._@-]+:(' + l.methods.join('|') +
                  ')|publishers/(' + l.responses.join('|') + ')/v1/responses|endpoints/openapi/(' + l.openapi.join('|') + '))$';
    if (rebuilt !== src) { throw new Error('the rule is not in the shape V32E-E2 reads; update the case and the 404 message with it: ' + src); }
    return l;
}

/* The list in parentheses after a label in the message, or null. */
function listAfter(msg, label) {
    var i = msg.indexOf(label + ' (');
    if (i < 0) { return null; }
    var j = msg.indexOf(')', i);
    return j < 0 ? null : msg.slice(i + label.length + 2, j).split(', ');
}
function sameSet(a, b) { return !!a && !!b && a.length === b.length && a.slice().sort().join('|') === b.slice().sort().join('|'); }

/* Every way the message differs from the rule, as text; empty when they agree. */
function messageProblems(msg, l) {
    var out = [], described = [];
    if (msg.indexOf('This proxy forwards only model calls') !== 0) { out.push('it no longer starts with the words the README quotes'); }
    ['own project', 'POST', SLOT.replace('YOUR_PROJECT/', '')].forEach(function (w) { if (msg.indexOf(w) < 0) { out.push('it does not say ' + w); } });
    l.models.forEach(function (p) {
        var m = MODEL_PUBLISHERS[p];
        if (!m) { out.push('the rule names model publisher ' + p + ', which MODEL_PUBLISHERS does not'); return; }
        if (!sameSet(listAfter(msg, m.label), m.methods)) { out.push(m.label + ' (' + m.methods.join(', ') + ') is not in it as such'); }
        described = described.concat(m.methods);
    });
    if (!sameSet(described, l.methods)) { out.push('MODEL_PUBLISHERS\' methods (' + described.join(', ') + ') are not the rule\'s (' + l.methods.join(', ') + ')'); }
    if (!sameSet(listAfter(msg, OPENAPI_LABEL), l.openapi)) { out.push(OPENAPI_LABEL + ' (' + l.openapi.join(', ') + ') is not in it as such'); }
    var paths = l.responses.map(function (p) { return 'publishers/' + p + '/v1/responses'; });
    if (!sameSet(listAfter(msg, RESPONSES_LABEL), paths)) { out.push(RESPONSES_LABEL + ' (' + paths.join(', ') + ') is not in it as such'); }
    (msg.match(/publishers\/[a-z]+\/v1\/responses/g) || []).forEach(function (x) { if (paths.indexOf(x) < 0) { out.push('it names ' + x + ', which the rule refuses'); } });
    return out;
}

function base(project) { return '/v1/projects/' + (project || PROJECT) + '/locations/global/'; }
function leg() {
    return Object.assign(S.chat([{ role: 'user', content: 'What is the capital of France?' }]), { legs: ['request'], airs: R.answers('allow-prompt') });
}
function show(calls) { return calls.map(function (c) { return c[0] + ' ' + c[1]; }).join(', '); }
function forwarded(calls) {
    var refused = rule(), bad = calls.filter(function (c) { return refused(c[0], c[1]); });
    return S.check(bad.length === 0, 'refused with HTTP 404: ' + show(bad));
}
function refusedAll(calls) {
    var refused = rule(), bad = calls.filter(function (c) { return !refused(c[0], c[1]); });
    return S.check(bad.length === 0, 'forwarded: ' + show(bad));
}

module.exports = [
    {
        finding: 'V32E-E1', title: 'POST to Meta Muse\'s Responses API in the deployment\'s project (publishers/meta/v1/responses) is forwarded',
        setup: leg(),
        v3: function () { return forwarded([['POST', base() + 'publishers/meta/v1/responses']]); }
    },
    {
        finding: 'V32E-E1', title: 'POST to the Responses API of OpenAI\'s models on Vertex AI (publishers/openai/v1/responses) is forwarded',
        setup: leg(),
        v3: function () { return forwarded([['POST', base() + 'publishers/openai/v1/responses']]); }
    },
    {
        finding: 'V32E-E1g', title: 'Guard: the model calls the example forwarded before are still forwarded (Gemini, Claude on Vertex, the OpenAI-compatible endpoint)',
        setup: leg(),
        v3: function () {
            return forwarded([
                ['POST', base() + 'publishers/google/models/gemini-3.8-flash:generateContent'],
                ['POST', base() + 'publishers/google/models/gemini-3.8-flash:streamGenerateContent'],
                ['POST', base() + 'publishers/google/models/gemini-3.8-flash:countTokens'],
                ['POST', base() + 'publishers/anthropic/models/claude-haiku-5-5:rawPredict'],
                ['POST', base() + 'publishers/anthropic/models/claude-haiku-5-5:streamRawPredict'],
                ['POST', base() + 'endpoints/openapi/chat/completions'],
                ['POST', base() + 'endpoints/openapi/responses'],
                ['POST', '/v1/projects/' + PROJECT + '/locations/us-east5/publishers/anthropic/models/claude-haiku-5-5:rawPredict']
            ]);
        }
    },
    {
        finding: 'V32E-E1g', title: 'Guard: the Responses API paths of Muse and OpenAI\'s models are refused with HTTP 404 for any method but POST',
        setup: leg(),
        v3: function () {
            return refusedAll([['GET', base() + 'publishers/meta/v1/responses'], ['DELETE', base() + 'publishers/meta/v1/responses'],
                               ['GET', base() + 'publishers/openai/v1/responses'], ['PUT', base() + 'publishers/openai/v1/responses']]);
        }
    },
    {
        finding: 'V32E-E1g', title: 'Guard: the same paths in another project are refused with HTTP 404',
        setup: leg(),
        v3: function () {
            return refusedAll([['POST', base('another-project') + 'publishers/meta/v1/responses'],
                               ['POST', base('another-project') + 'publishers/openai/v1/responses']]);
        }
    },
    {
        finding: 'V32E-E1g', title: 'Guard: another publisher\'s responses path, another version or API under meta or openai, more path after responses, ' +
               'a location of two segments, or a Vertex AI management call is refused with HTTP 404',
        setup: leg(),
        v3: function () {
            return refusedAll([['POST', base() + 'publishers/xai/v1/responses'],
                               ['POST', base() + 'publishers/meta/v2/responses'],
                               ['POST', base() + 'publishers/openai/v1/chat/completions'],
                               ['POST', base() + 'publishers/openai/v1/embeddings'],
                               ['POST', '/v1/projects/' + PROJECT + '/locations/global/x/publishers/meta/v1/responses'],
                               ['POST', base() + 'publishers/meta/v1/responses/resp_1/cancel'],
                               ['POST', base() + 'publishers/openai/v1/responses/'],
                               ['POST', '/prefix' + base() + 'publishers/meta/v1/responses'],
                               ['POST', base() + 'endpoints'],
                               ['GET', base() + 'publishers/meta/models']]);
        }
    },
    {
        finding: 'V32E-E2', title: 'The 404 is JSON (code 404, NOT_FOUND) whose message says POST and /v1/ and names every publisher, method and path ' +
               'the rule forwards, each list equal to the rule\'s',
        setup: leg(),
        v3: function () {
            var payload = X.path(policy(), ['FaultResponse', 'Set', 'Payload']), text = X.text(payload) || '';
            if (!payload || payload.attrs.contentType !== 'application/json') { return 'the payload is not application/json'; }
            if (/[@#]/.test(text)) { return 'the payload holds @ or #, which this policy reads as variable markers: ' + text; }
            var body;
            try { body = JSON.parse(text); } catch (e) { return 'the payload is not JSON: ' + e.message; }
            var err = (body && body.error) || {}, msg = String(err.message || '');
            if (err.code !== 404 || err.status !== 'NOT_FOUND') { return 'code ' + err.code + ', status ' + err.status; }
            var problems = messageProblems(msg, ruleLists(pattern()));
            return S.check(problems.length === 0, 'the message disagrees with the rule: ' + problems.join('; ') + '. Message: ' + msg);
        }
    }
];
