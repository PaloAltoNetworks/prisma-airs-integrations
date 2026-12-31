#!/usr/bin/env python3
"""Check an IBM API Studio project: does every API run the Prisma AIRS steps, in order, around its call to the model?

    python3 tools/check_project.py <project folder>

The DataPower Nano Gateway has no global policies, so each API's policy sequence must list, in this order:
prisma-airs-key, prisma-airs-request-guard, prisma-airs-stop right after it, the call to the model,
prisma-airs-reply-guard (last). The steps themselves must be what tools/build.py writes, and no other step may end the
call early or send the model a message that was not scanned.

Prints one line per API: "protected", "protected (WARN ...)" for what it can't judge, or "FAIL ...". Exit 0 when every
API is protected, 1 when any is not or two resources have one name, 2 when a file can't be read or the folder holds no
API, MCPServer or LLMProxy ("no API found"). It does not read the settings built into the Lua steps.

Reads the block-style YAML API Studio writes; anything else (tabs, anchors, tags, non-empty flow mappings, multi-line
scalars outside | and >) is a file it can't read. An API's own description (OpenAPI) is not read: it holds no step.
Python 3 standard library only.
"""
import json
import os
import re
import sys

KEY, REQUEST_GUARD, STOP, REPLY_GUARD = 'prisma-airs-key', 'prisma-airs-request-guard', 'prisma-airs-stop', 'prisma-airs-reply-guard'
SCAN, BACKSTOP = 'prisma-airs-scan', 'prisma-airs-backstop'
MONITOR_STEP = 'prisma-airs-monitor-failed'              # a monitor build's catch: step failures let the call through
ORDER = [KEY, REQUEST_GUARD, STOP]
EXPECT = {KEY: 'Set', REQUEST_GUARD: 'Try', STOP: 'If', REPLY_GUARD: 'Try',
          'prisma-airs-request': 'LuaScript', 'prisma-airs-reply': 'LuaScript'}
EXPOSED = ('API', 'MCPServer', 'LLMProxy')
NO_STEP = EXPOSED + ('Product', 'Plan', 'Project', 'Environment', 'Test')    # kinds a policy sequence never runs
DESCRIPTIONS = ('openapi', 'swagger', 'asyncapi')        # an API's own description, which API Studio keeps beside it
AI_KINDS = re.compile(r'openai|gemini|watsonx|azure|llm', re.I)

# What tools/build.py writes, as the reader below gives it: every scalar is text. The condition tests one of the two marks
# the request step leaves, with any spaces between its parts and either kind of quotes.
CONDITION = re.compile(r'''\s*(\$header\(\s*(['"])response\2\s*,\s*(['"])x-airs-blocked\3\s*\)|\$variable\(\s*(['"])prismaAirsStop\4\s*\))'''
                       r'''\s*=\s*(['"])true\5\s*\Z''')
RETURN_SPEC = {'level': '-1'}
BACKSTOP_SPEC = {'error': {'CustomError': {'status': '503', 'messageType': 'plain', 'message':
                 '{"error":{"message":"Prisma AIRS could not complete its check, so this was not passed on.",'
                 '"type":"prisma_airs_unavailable","code":"prisma_airs_unavailable"}}'}}}
MONITOR_SPEC = {'variable': {'name': 'prismaAirsStepFailed', 'value': 'true'}, 'valueType': 'plain'}
PLACEHOLDER = 'REPLACE_WITH_PRISMA_AIRS_KEY'
SCAN_URL = re.compile(r'^https://service(-[a-z]{2}|-frmod)?\.api\.aisecurity\.paloaltonetworks\.com/v1/scan/sync/request\Z')
# The settings table and the last line of a Lua step, as the build writes them after this package's code.
LUA_END = r'(\{\}|\{\n(    [A-Za-z]+ = (true|false|-?[0-9][0-9.e+-]*|"([^"\\\n]|\\.)*"),\n)+\})\nsteps\.%s\(context, settings, core\)\Z'
LUA_FILES = [os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'prisma_airs', n) for n in ('core.lua', 'steps.lua')]
# Kinds that neither send the prompt out of the gateway nor matter before the scan; and, for a sequence's security and
# monitoring entries, which may run at any point of the call, those that change no message either.
QUIET_ENTRY = {'Authenticate', 'Authorize', 'AuthorizeUser', 'ExtractIdentity', 'IAM', 'Cors', 'Block', 'RateLimit', 'CountLimit', 'Quota', 'Log',
               'Telemetry', 'ValidateAPISpecification'}
QUIET_BEFORE = QUIET_ENTRY | {'Set', 'SetAuthorization', 'SetContextVariable', 'SetMediaType', 'LuaScript', 'Parse', 'Remove', 'Redact', 'Transform',
                              'If', 'Switch', 'OperationSwitch', 'Try', 'Or', 'Throw', 'Return'}


class YamlError(Exception):
    def __init__(self, line, message):
        Exception.__init__(self, 'line %d: %s' % (line, message))


# ---- a reader for the YAML subset API Studio writes ------------------------------------------------------------------
def _strip_comment(s):
    """s without a trailing ' #' comment outside quotes."""
    q = None
    for i, c in enumerate(s):
        if q:
            if c == q:
                q = None
        elif c in '"\'':
            q = c
        elif c == '#' and (i == 0 or s[i - 1] in ' \t'):
            return s[:i].rstrip()
    return s.rstrip()


def _split_key(s, lineno):
    """'key: rest' -> (key, rest); None when s is not a mapping entry."""
    if s[:1] in '"\'':
        q = s[0]
        i = 1
        while i < len(s):
            if s[i] == q:
                if q == "'" and s[i + 1:i + 2] == "'":
                    i += 2
                    continue
                if q == '"' and s[i - 1] == '\\':
                    i += 1
                    continue
                break
            i += 1
        rest = s[i + 1:]
        if not (rest.startswith(':') and (len(rest) == 1 or rest[1] == ' ')):
            return None
        return _scalar(s[:i + 1], lineno), rest[1:].strip()
    m = re.match(r'^([^\s:#\[\]{},&*!|>\'"%@`][^:#]*?|[^\s:#\[\]{},&*!|>\'"%@`]):(?: (.*))?$', s)
    if not m:
        return None
    return m.group(1).strip(), (m.group(2) or '').strip()


def _scalar(s, lineno):
    s = s.strip()
    if s == '' or s == '~' or s == 'null':
        return None
    if s[0] in '&*!?%@`':
        raise YamlError(lineno, 'anchors, aliases, tags and reserved marks are not read')
    if s[0] == '"':
        if not s.endswith('"') or len(s) < 2:
            raise YamlError(lineno, 'an unterminated quoted value')
        try:
            return json.loads(s)
        except ValueError:
            raise YamlError(lineno, 'a quoted value it cannot read')
    if s[0] == "'":
        if not s.endswith("'") or len(s) < 2:
            raise YamlError(lineno, 'an unterminated quoted value')
        return s[1:-1].replace("''", "'")
    if s == '[]':
        return []
    if s == '{}':
        return {}
    if s[0] == '{':
        raise YamlError(lineno, 'a flow mapping is not read')
    if s[0] == '[':
        if not s.endswith(']'):
            raise YamlError(lineno, 'an unterminated flow sequence')
        inner = s[1:-1]
        if any(c in inner for c in '[]{}'):
            raise YamlError(lineno, 'a nested flow collection is not read')
        return [_scalar(x, lineno) for x in inner.split(',')]
    if s[0] in '|>':
        raise YamlError(lineno, 'a block scalar where it cannot be read')
    return s


class _Lines(object):
    def __init__(self, text):
        self.raw = text.split('\n')
        self.i = 0

    def peek(self):
        """(index, indent, content) of the next line that is not blank or a comment, or None."""
        j = self.i
        while j < len(self.raw):
            line = self.raw[j]
            body = line.lstrip(' ')
            if '\t' in line[:len(line) - len(body)] or (body.startswith('\t')):
                raise YamlError(j + 1, 'a tab in the indentation')
            if body and not body.startswith('#'):
                return j, len(line) - len(body), _strip_comment(body)
            j += 1
        return None


def _block_scalar(lines, indicator, parent_indent, lineno):
    keep = indicator.endswith('+')
    strip = indicator.endswith('-')
    out, indent = [], None
    j = lines.i
    while j < len(lines.raw):
        line = lines.raw[j]
        if line.strip() == '':
            out.append('')
            j += 1
            continue
        ind = len(line) - len(line.lstrip(' '))
        if ind <= parent_indent:
            break
        if indent is None:
            indent = ind
        if ind < indent:
            break
        out.append(line[indent:])
        j += 1
    lines.i = j
    while out and out[-1] == '' and not keep:
        out.pop()
    text = '\n'.join(out)
    if indicator[0] == '>':
        text = re.sub(r'(?<!\n)\n(?!\n)', ' ', text)
    return text if strip else text + '\n'


def _value(lines, rest, indent, lineno):
    """The value after 'key:' or '- ': inline, a block scalar, or a nested block."""
    if rest[:1] in ('|', '>'):
        if not re.match(r'^[|>][+-]?$', rest):
            raise YamlError(lineno, 'a block scalar header it cannot read')
        return _block_scalar(lines, rest, indent, lineno)
    if rest != '':
        value = _scalar(rest, lineno)
        nxt = lines.peek()
        if nxt and nxt[1] > indent:
            raise YamlError(nxt[0] + 1, 'a value that continues on the next line')
        return value
    nxt = lines.peek()
    if nxt is None or nxt[1] < indent or (nxt[1] == indent and not nxt[2].startswith('-')):
        return None
    if nxt[1] == indent:
        return _sequence(lines, indent)                     # key:\n- item, at the key's indent
    return _block(lines, nxt[1])


def _sequence(lines, indent):
    out = []
    while True:
        nxt = lines.peek()
        if nxt is None or nxt[1] != indent or not (nxt[2] == '-' or nxt[2].startswith('- ')):
            return out
        j, _, content = nxt
        lines.i = j + 1
        rest = content[1:].strip()
        if _split_key(rest, j + 1) is not None:
            # '- key: value' starts a mapping whose keys sit two columns in.
            lines.raw[j] = ' ' * (indent + 2) + rest
            lines.i = j
            out.append(_mapping(lines, indent + 2))
        else:
            out.append(_value(lines, rest, indent, j + 1))


def _mapping(lines, indent):
    out = {}
    while True:
        nxt = lines.peek()
        if nxt is None or nxt[1] < indent:
            return out
        j, ind, content = nxt
        if ind > indent:
            raise YamlError(j + 1, 'unexpected indentation')
        if content.startswith('- ') or content == '-':
            return out
        kv = _split_key(content, j + 1)
        if kv is None:
            raise YamlError(j + 1, 'a line that is not "key: value"')
        key, rest = kv
        if key in out:
            raise YamlError(j + 1, 'a key named twice')
        lines.i = j + 1
        out[key] = _value(lines, rest, indent, j + 1)


def _block(lines, indent):
    nxt = lines.peek()
    if nxt is None:
        return None
    if nxt[2] == '-' or nxt[2].startswith('- '):
        return _sequence(lines, indent)
    return _mapping(lines, indent)


def read_yaml(text):
    """The documents in text, each a dict, list, string or None. Raises YamlError for anything outside the subset."""
    docs, current, start = [], [], 1
    for n, line in enumerate(text.split('\n'), 1):
        if re.match(r'^(---|\.\.\.)\s*$', line):
            docs.append((start, '\n'.join(current)))
            current, start = [], n + 1
        else:
            current.append(line)
    docs.append((start, '\n'.join(current)))
    out = []
    for start, body in docs:
        lines = _Lines(body)
        if lines.peek() is None:
            continue
        try:
            first = lines.peek()
            if first[1] != 0:
                raise YamlError(first[0] + 1, 'a document that does not start at column 1')
            value = _block(lines, 0)
            rest = lines.peek()
            if rest is not None:
                raise YamlError(rest[0] + 1, 'a line it cannot place')
        except YamlError as e:
            raise YamlError(start, str(e)) if start > 1 else e
        out.append(value)
    return out


# ---- the check ------------------------------------------------------------------------------------------------------
def ref_of(item):
    if isinstance(item, dict):
        r = item.get('$ref', item.get('ref'))
        if isinstance(r, str):
            return r
    return None


def only_ref(item):
    """The $ref of an item that holds nothing else, or None."""
    return ref_of(item) if isinstance(item, dict) and set(item) <= {'$ref', 'ref'} else None


def refs_of(items):
    """The refs of a list of steps, None for an item that is more or less than a $ref."""
    return [only_ref(x) for x in items] if isinstance(items, list) else ([] if items is None else [None])


def id_of(doc):
    md = doc.get('metadata') if isinstance(doc.get('metadata'), dict) else {}
    return '%s:%s:%s' % (md.get('namespace', ''), md.get('name', ''), md.get('version', ''))


def name_of(ref):
    parts = ref.split(':')
    return parts[1] if len(parts) == 3 else ref


def spec_of(doc):
    """A resource's spec, without the entries that hold nothing."""
    spec = (doc or {}).get('spec')
    return {k: v for k, v in spec.items() if v not in (None, '', [], {})} if isinstance(spec, dict) else {}


def part(value, *names):
    """value[name][name]... as a mapping, {} when any of them is missing."""
    for n in names:
        value = value.get(n) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def backend_kind(kind):
    """Whether a step of this kind calls something outside the gateway: an Invoke of any kind, an MCP call, an AI policy."""
    k = str(kind).lower()
    return k.startswith('invoke') or k in ('mcpinvoke', 'webmethodsisservice') or bool(AI_KINDS.search(k))


def refs_in(value):
    """Every $ref inside a resource's spec, at any depth: a container's steps, a catch, a LuaScript's actions."""
    out = []
    if isinstance(value, dict):
        r = ref_of(value)
        if r:
            out.append(r)
        for k, v in value.items():
            if k not in ('$ref', 'ref'):
                out += refs_in(v)
    elif isinstance(value, list):
        for v in value:
            out += refs_in(v)
    return out


def walk(ref, index, seen=None):
    """(ref, resource) for ref and everything it runs, at any depth; the resource is None when it is not in the project. A
    LuaScript runs only its actions: Lua has no HTTP client of its own."""
    seen = set() if seen is None else seen
    if ref in seen:
        return []
    seen.add(ref)
    doc = index.get(ref)
    out = [(ref, doc)]
    for r in refs_in((doc or {}).get('spec')):
        out += walk(r, index, seen)
    return out


def reaches_backend(ref, index):
    """The first step at or under ref that calls something outside the gateway, as 'ref (kind)', or None."""
    for r, doc in walk(ref, index):
        if doc is None:
            return '%s (not in the project)' % r
        if backend_kind(doc.get('kind')):
            return '%s (%s)' % (r, doc.get('kind'))
    return None


def only_throw_or_set(label, refs, index):
    """After an error, only a Throw or a Set may run: anything else could still reach the model, or answer the client."""
    problems = []
    for r in refs:
        doc = index.get(r) if r else None
        kind = doc.get('kind') if doc else None
        if kind not in ('Throw', 'Set'):
            problems.append('its %s runs %s (%s): only a Throw or a Set may run there' % (label, r, kind or 'not in the project'))
    return problems


def check_key(ref, index):
    """(problems, warnings) for the Set that holds the key."""
    var = part(spec_of(index.get(ref)), 'variable')
    if var.get('name') != 'prismaAirsApiKey':
        return ['%s must set the variable prismaAirsApiKey, where the steps read the key' % KEY], []
    if not var.get('value') or PLACEHOLDER in str(var.get('value')):
        return [], ['%s still holds the placeholder: every call is refused until you replace it with your key' % KEY]
    return [], []


def lua_code():
    """The Lua code of this package as tools/build.py puts it into a step, or None when its files are not there."""
    text = []
    for path in LUA_FILES:
        try:
            with open(path, encoding='utf-8') as f:
                text.append(f.read().rstrip('\n'))
        except (OSError, UnicodeDecodeError):
            return None
    return 'local core = (function()\n%s\nend)()\nlocal steps = (function()\n%s\nend)()\nlocal settings = ' % tuple(text)


def check_lua(ref, step, index):
    """(problems, warnings) for one Lua step: this package's code, with the Prisma AIRS Invoke as its only action."""
    name, spec, code = name_of(ref), spec_of(index.get(ref)), lua_code()
    problems, warnings = [], []
    actions = spec.get('actions')
    target = only_ref(actions.get(SCAN)) if isinstance(actions, dict) and set(actions) == {SCAN} else None
    scan = index.get(target) if target else None
    sspec, http = spec_of(scan), part(spec_of(scan), 'endpoint', 'http')
    if (scan is None or scan.get('kind') != 'Invoke' or set(sspec) != {'input', 'output', 'endpoint'} or
            sspec['input'] != 'prismaAirsScanRequest' or sspec['output'] != 'prismaAirsScanResponse' or http.get('verb') != 'POST' or
            not SCAN_URL.match(str(part(http, 'target').get('url')))):
        problems.append('%s must have one action, the Invoke %s as the build writes it: a POST to a Prisma AIRS API host' % (name, SCAN))
    source = str(spec.get('source') or '').strip('\n')
    before, found, after = source.partition(code) if code else ('', '', '')
    own = found and all(re.match(r'--(?!\[)', l) for l in before.split('\n') if l) and re.match(LUA_END % step, after)
    if not own or set(spec) != {'source', 'actions'}:
        warnings.append("%s holds Lua code that is not this package's: it was edited, or another version built it" % name)
    return problems, warnings


def check_guard(ref, lua_name, index):
    """(problems, warnings) for one guard: a Try that runs only its Lua step, with one catch, for every error, that runs
    only the backstop's Throw, so a failing step stops the call; a monitor build's catch runs the monitor step."""
    doc = index.get(ref)
    if doc is None or doc.get('kind') != 'Try':
        return [], []                                   # reported with the main list
    name, spec = name_of(ref), spec_of(doc)
    problems, warnings = [], []
    runs = refs_of(spec.get('execute'))
    if len(runs) != 1 or not runs[0] or name_of(runs[0]) != lua_name or (index.get(runs[0]) or {}).get('kind') != 'LuaScript':
        problems.append('%s must run only the LuaScript %s' % (name, lua_name))
    else:
        problems, warnings = check_lua(runs[0], lua_name.rsplit('-', 1)[1], index)
    catch = spec.get('catch') if isinstance(spec.get('catch'), list) else []
    stops = False
    if len(catch) == 1 and isinstance(catch[0], dict) and {k for k, v in catch[0].items() if v is not None} == {'execute'}:
        crefs = refs_of(catch[0]['execute'])
        if len(crefs) == 1 and crefs[0]:
            cdoc = index.get(crefs[0]) or {}
            if cdoc.get('kind') == 'Throw' and spec_of(cdoc) == BACKSTOP_SPEC:
                stops = True
            elif cdoc.get('kind') == 'Set' and name_of(crefs[0]) == MONITOR_STEP and spec_of(cdoc) == MONITOR_SPEC:
                stops = True
                warnings.append('monitor mode: step failures pass (%s)' % name)
    if not stops:
        problems.append('%s must have one catch, for every error, that runs only %s, the Throw the build writes (HTTP 503), so a '
                        'failing step stops the call' % (name, BACKSTOP))
    more = sorted(set(spec) - {'execute', 'catch'})
    if more:
        problems.append('%s holds what the build does not write: %s' % (name, ', '.join(more)))
    return problems, warnings


def check_stop(ref, index):
    """The stop step: an If that tests exactly the request step's mark and runs only a Return to the top."""
    doc = index.get(ref)
    if doc is None or doc.get('kind') != 'If':
        return []                                       # reported with the main list
    spec, problems = spec_of(doc), []
    if not CONDITION.match(str(spec.get('condition') or '')):
        problems.append("%s must test exactly the mark the request step leaves: $header('response', 'x-airs-blocked') = 'true', or "
                        "$variable('prismaAirsStop') = 'true'" % STOP)
    runs = refs_of(spec.get('execute'))
    target = index.get(runs[0]) if len(runs) == 1 and runs[0] else None
    if target is None or target.get('kind') != 'Return' or spec_of(target) != RETURN_SPEC:
        problems.append('%s must run only a Return with level -1, so a refused call ends there' % STOP)
    more = sorted(set(spec) - {'condition', 'execute'})
    if more:
        problems.append('%s holds what the build does not write: %s' % (STOP, ', '.join(more)))
    return problems


def check_model(refs, index):
    """(problems, warnings) for what runs between the stop step and the reply guard: it must call the model with the
    scanned request, leave its answer where the reply step reads it, and never end the call itself."""
    problems, warnings, calls = [], [], []
    for r in refs:
        for ref, doc in walk(r, index):
            kind = str((doc or {}).get('kind'))
            if doc is None:
                if ref != r:
                    problems.append('%s is not in the project' % ref)     # r itself is reported with the main list
            elif kind == 'Return':
                problems.append('%s can end the call before %s (it runs the Return %s), so the reply would go out unscanned' % (r, REPLY_GUARD, ref))
            elif kind == 'MCPInvoke':
                problems.append('%s is an MCPInvoke: MCP tool calls are not covered by these steps' % ref)
                calls.append(None)
            elif backend_kind(kind):
                spec = spec_of(doc)
                calls.append((ref, spec.get('input') or spec.get('inputMessage') or 'request', spec.get('output') or spec.get('outputMessage') or 'response'))
            if ref == r and doc is not None and kind not in ('Invoke', 'MCPInvoke', 'Return'):
                # No setting turns masking off (an allow that carries a masked copy rewrites request.body), and IBM doesn't
                # document whether an AI policy sends that body or a copy of its own.
                warnings.append('%s is %s: not tested with these steps' % (r, kind) + (
                    '; a masked prompt reaches the model only if this policy sends the rewritten request body' if AI_KINDS.search(kind) else ''))
    if not calls:
        return problems + ['no call to the model between %s and %s' % (STOP, REPLY_GUARD)], warnings
    calls = [c for c in calls if c]
    model = any(c[1] == 'request' and c[2] == 'response' for c in calls)
    for ref, takes, gives in calls:
        if gives == 'response' and takes != 'request':
            problems.append('%s sends the message %s, not the request the steps scanned (and masked)' % (ref, takes))
        elif gives != 'response':
            (warnings if model else problems).append("%s writes the message %s: the reply step reads only response, and this check can't tell where "
                                                     'the other goes' % (ref, gives))
    return problems, warnings


def check_sequence(seq, index, twice):
    """(problems, warnings) for one FreeFlowPolicySequence; twice holds the names two resources share."""
    spec = spec_of(seq)
    problems, warnings = [], []
    for name in sorted({r for r, _ in walk(id_of(seq), index)} & twice):
        problems.append('%s is the name of two resources' % name)
    main = spec.get('main') if isinstance(spec.get('main'), list) else []
    refs = [ref_of(x) for x in main]
    if None in refs:
        return problems + ['a step in its main list has no $ref'], warnings
    if None in refs_of(main):
        problems.append('a step in its main list holds more than a $ref')
    names = [name_of(r) for r in refs]
    for r in refs:
        if r not in index:
            problems.append('%s is not in the project' % r)
    missing = [n for n in ORDER + [REPLY_GUARD] if n not in names]
    if missing:
        problems.append('missing: ' + ', '.join(missing))
        return problems, warnings
    problems += ['%s is listed twice' % n for n in ORDER + [REPLY_GUARD] if names.count(n) > 1]
    pos = [names.index(n) for n in ORDER]
    if pos != sorted(pos):
        problems.append('out of order: %s must come before %s, then %s' % tuple(ORDER))
    if names[-1] != REPLY_GUARD:
        problems.append('%s must be the last step' % REPLY_GUARD)
    for n, r in zip(names, refs):
        want = EXPECT.get(n)
        doc = index.get(r)
        if want and doc is not None and doc.get('kind') != want:
            problems.append('%s is a %s, not a %s' % (r, doc.get('kind'), want))
    # The steps themselves: the key, what each guard runs and catches, and what the stop step tests and runs.
    for p, w in (check_key(refs[pos[0]], index), check_guard(refs[pos[1]], 'prisma-airs-request', index), (check_stop(refs[pos[2]], index), []),
                 check_guard(refs[names.index(REPLY_GUARD)], 'prisma-airs-reply', index)):
        problems += [x for x in p if x not in problems]
        warnings += [x for x in w if x not in warnings]
    # Nothing before the stop step may reach a backend: the prompt is not scanned yet, and a refusal is not yet final. And
    # nothing may stand between the request guard and the stop step: it could remove the mark, or change what was scanned.
    for i in range(pos[2]):
        if i > pos[1] and names[i] not in ORDER:
            problems.append('%s runs between %s and %s: nothing may stand there' % (refs[i], REQUEST_GUARD, STOP))
        if names[i] in (KEY, REQUEST_GUARD):
            continue
        hit = reaches_backend(refs[i], index)
        if hit:
            problems.append('%s runs before %s and can reach a backend unscanned: %s' % (refs[i], STOP, hit))
        else:
            warnings += ["%s runs %s (%s) before the scan: this check doesn't know that step" % (refs[i], r, d.get('kind'))
                         for r, d in walk(refs[i], index) if d.get('kind') not in QUIET_BEFORE]
    p, w = check_model(refs[pos[2] + 1:max(i for i, n in enumerate(names) if n == REPLY_GUARD)], index)
    problems += p
    warnings += w
    # What else the sequence holds. Its security and monitoring entries run at a point IBM's schema doesn't name; its error
    # and finally lists run after a failure, the backstop's Throw included.
    for entry in ('security', 'monitoring'):
        for r in refs_in(spec.get(entry)):
            hit = reaches_backend(r, index)
            if hit:
                problems.append('its %s entry can reach a backend unscanned: %s' % (entry, hit))
            else:
                warnings += ["its %s entry runs %s (%s): this check can't tell what it does to the call" % (entry, x, d.get('kind'))
                             for x, d in walk(r, index) if d.get('kind') not in QUIET_ENTRY]
    for label in ('error', 'finally'):
        problems += only_throw_or_set(label + ' list', refs_in(spec.get(label)), index)
    errors = spec.get('error') if isinstance(spec.get('error'), list) else [spec['error']] if 'error' in spec else []
    if any('Throw' not in [(index.get(r) or {}).get('kind') for r in refs_in(e)] for e in errors):
        warnings.append("its error list handles an error without a Throw: this check can't tell what the client then gets")
    for k in sorted(set(spec) - {'security', 'monitoring', 'main', 'error', 'finally'}):
        hits = [h for h in (reaches_backend(r, index) for r in refs_in(spec[k])) if h]
        if hits:
            problems.append('its %s entry can reach a backend unscanned: %s' % (k, hits[0]))
        warnings.append("its sequence holds an entry this check doesn't know: %s" % k)
    return problems, warnings


# ---- the files ------------------------------------------------------------------------------------------------------
def holds_description(text):
    """Whether text is one API description (OpenAPI, Swagger, AsyncAPI) and nothing else, told without parsing it. False
    also when it is something else, None when it may hold a resource: a top-level kind, or a second document."""
    try:
        doc = json.loads(text)
        return None if not isinstance(doc, dict) or 'kind' in doc else any(k in doc for k in DESCRIPTIONS)
    except ValueError:
        pass
    lines = [l for l in text.split('\n') if l.strip() and not l.lstrip().startswith('#')]
    if lines and lines[0].rstrip() == '---':
        lines = lines[1:]
    indent = len(lines[0]) - len(lines[0].lstrip()) if lines else 0
    top = [l.strip() for l in lines if len(l) - len(l.lstrip()) <= indent]
    if any(re.match(r'(---|\.\.\.)(\s|$)', l) or re.match(r'["\']?kind["\']?\s*:', l) or l[0] in '{[&*!%' for l in top):
        return None
    return any(re.match(r'["\']?(%s)["\']?\s*:' % '|'.join(DESCRIPTIONS), l) for l in top)


def read_project(root):
    """([(file, resource)], [a line for each file it can't read])."""
    docs, failed = [], {}
    for d, _, files in os.walk(root):
        for f in sorted(files):
            if not f.lower().endswith(('.yaml', '.yml')):
                continue
            path = os.path.join(d, f)
            rel = os.path.normpath(os.path.relpath(path, root))
            # utf-8-sig: a byte order mark (what Windows editors write) is skipped, as YAML readers and IBM's CLI skip it.
            # Every document must be a resource (it has a kind) or an API description: anything else is never skipped
            # but reported, and so is anything the reader trips on.
            text = None
            try:
                with open(path, encoding='utf-8-sig', newline='') as fh:
                    text = fh.read().replace('\r\n', '\n')
                if holds_description(text):
                    continue
                found = read_yaml(text)
                if any(x is not None and not (isinstance(x, dict) and ('kind' in x or any(k in x for k in DESCRIPTIONS))) for x in found):
                    failed[rel] = (text, 'a document that is neither an API Studio resource, with a kind, nor an API description')
                    continue
                docs += [(rel, x) for x in found if isinstance(x, dict) and 'kind' in x]
            except (YamlError, UnicodeDecodeError) as e:
                failed[rel] = (text, str(e))
            except Exception as e:                          # the reader tripped on something outside its subset
                failed[rel] = (text, type(e).__name__)
    # A file that an API names as its description is no step, whatever its YAML looks like, unless it may hold a resource too.
    for rel, doc in docs:
        spec = spec_of(doc) if doc.get('kind') in EXPOSED else {}
        for entry in ('api-spec', 'rest-def'):
            name = part(spec, entry).get('$path', part(spec, entry).get('path'))
            for base in (os.path.dirname(rel), ''):
                hit = os.path.normpath(os.path.join(base, str(name)))
                if hit in failed and (failed[hit][0] is None or holds_description(failed[hit][0]) is not None):
                    del failed[hit]
    return docs, ['%s: CANNOT READ (%s)' % (rel, failed[rel][1]) for rel in sorted(failed)]


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or not os.path.isdir(argv[0]):
        sys.stderr.write('usage: check_project.py <API Studio project folder>\n')
        return 2
    root = argv[0]
    found, unreadable = read_project(root)
    for line in unreadable:
        print(line)
    # A $ref names a step by namespace, name and version alone, so two steps with one name can't be told apart, whatever
    # their kinds. A product and its API may share a name: no sequence runs them.
    index, where = {}, {}
    for rel, doc in found:
        kind = doc.get('kind')
        if kind not in NO_STEP:
            index[id_of(doc)] = doc
        where.setdefault((id_of(doc), kind if kind in NO_STEP else ''), []).append(rel)
    twice = {i for i, kind in where if len(where[i, kind]) > 1}
    for i, kind in sorted(where):
        if len(where[i, kind]) > 1:
            print('%s: FAIL: two resources have this name (%s)' % (i, ', '.join(sorted(where[i, kind]))))
    exposed = sorted((d for _, d in found if d.get('kind') in EXPOSED), key=id_of)
    if not exposed:
        # Nothing to check is never a pass: the folder is not an API Studio project, or not the right one.
        print('no API found: %s holds no API, MCPServer or LLMProxy resource' % root)
        return 2
    failed = bool(twice)
    for doc in exposed:
        if len(where[id_of(doc), doc.get('kind')]) > 1:
            continue                                        # reported above
        seqs = spec_of(doc).get('policy-sequence')
        problems, warnings = [], []
        if not isinstance(seqs, list):
            problems.append('no policy sequence: nothing runs the Prisma AIRS steps')
            seqs = []
        for item in seqs:
            r = only_ref(item)
            seq = index.get(r) if r else None
            if seq is None or seq.get('kind') != 'FreeFlowPolicySequence':
                problems.append('its policy sequence %s is not a FreeFlowPolicySequence in the project' % (r or ref_of(item)))
                continue
            p, w = check_sequence(seq, index, twice)
            problems += p
            warnings += w
        if problems:
            failed = True
            print('%s: FAIL: %s' % (id_of(doc), '; '.join(problems)))
        elif warnings:
            print('%s: protected (WARN: %s)' % (id_of(doc), '; '.join(warnings)))
        else:
            print('%s: protected' % id_of(doc))
    if unreadable:
        return 2
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
