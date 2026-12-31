#!/usr/bin/env python3
"""Build the Prisma AIRS steps for the IBM DataPower Nano Gateway as IBM API Studio resources.

    python3 tools/build.py --settings settings.json --namespace <project namespace> --out <folder>
        [--version 1.0] [--tls-client-profile <name:version>] [--example [--model-url <url>]]

Writes one YAML file per resource into <folder>, for an API Studio project:

    prisma-airs-key            Set: the Prisma AIRS key, as the context variable prismaAirsApiKey
    prisma-airs-scan           Invoke: the Prisma AIRS sync scan, run by the two Lua steps
    prisma-airs-request        LuaScript: scans the prompt before the model
    prisma-airs-reply          LuaScript: scans the reply after the model
    prisma-airs-backstop       Throw: HTTP 503 when a Lua step itself fails
    prisma-airs-request-guard  Try: runs prisma-airs-request; any failure throws the backstop
    prisma-airs-reply-guard    Try: runs prisma-airs-reply; any failure throws the backstop
    prisma-airs-return         Return: ends the call with the answer the request step wrote
    prisma-airs-stop           If: returns when the request step refused the call

With --example, also an API to try them on:

    chat-model                 Invoke: the call to the model (--model-url)
    chat-sequence              FreeFlowPolicySequence: the steps, in order, around chat-model
    chat-api                   API: an OpenAI-compatible chat completions API, described by chat-openapi.yaml
    chat-plan, chat-product    Plan and Product: without one of each, a published project shows nothing in the catalog

Every protected API's policy sequence lists, in this order: prisma-airs-key, prisma-airs-request-guard,
prisma-airs-stop, the API's own call to the model, prisma-airs-reply-guard (last). tools/check_project.py checks it.

The key never goes into settings.json or any file this writes: prisma-airs-key holds REPLACE_WITH_PRISMA_AIRS_KEY, and
you replace it in the copy of the project that you publish. Python 3 standard library only.
"""
import argparse
import decimal
import json
import math
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CORE = os.path.join(ROOT, 'prisma_airs', 'core.lua')
STEPS = os.path.join(ROOT, 'prisma_airs', 'steps.lua')
PACKAGE_VERSION = '1.0.0'
KEY_PLACEHOLDER = 'REPLACE_WITH_PRISMA_AIRS_KEY'
DEFAULT_ENDPOINT = 'service.api.aisecurity.paloaltonetworks.com'
DEFAULT_MODEL_URL = 'https://bedrock-runtime.us-west-2.amazonaws.com/openai/v1/chat/completions'
# IBM's Nano validator: an Invoke to an HTTPS URL must name a TLS client profile; IBM's samples use this one.
DEFAULT_TLS_PROFILE = 'tls-client-profile-default:1.0.0'
BACKSTOP = ('{"error":{"message":"Prisma AIRS could not complete its check, so this was not passed on.",'
            '"type":"prisma_airs_unavailable","code":"prisma_airs_unavailable"}}')
KNOWN = ['currentProfile', 'enforcementMode', 'failOpen', 'onScanError', 'scanMessageRoles', 'maxScanChars',
         'truncationFailClosed', 'applyDlpMasking', 'allowDocumentReferences', 'blockStatus', 'appName', 'agentId', 'agentVersion',
         'prismaAirsEndpoint']
SECRET = re.compile(r'key|token|secret|password', re.I)
NAMESPACE = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$')
VERSION = re.compile(r'^[0-9A-Za-z][0-9A-Za-z._-]{0,31}$')
REF = re.compile(r'^[a-z0-9][a-z0-9-]*:[A-Za-z0-9][A-Za-z0-9._-]*:[0-9A-Za-z][0-9A-Za-z._-]*$')
# Prisma AIRS's API hosts: service (US), service-<two letters> for a region, and service-frmod (FedRAMP Moderate).
AIRS_HOST = re.compile(r'^service(-[a-z]{2}|-frmod)?\.api\.aisecurity\.paloaltonetworks\.com$')
ASCII_SPACE = ' \t\n\r\x0b\x0c'


MONITOR_STEP = 'prisma-airs-monitor-failed'


def is_monitor(settings):
    v = as_text(settings.get('enforcementMode'))
    return v is not None and v.lower() == 'monitor'


def config_message(name):
    return 'Prisma AIRS is not configured correctly, so it refused this request. Check the setting: %s.' % name


def js_number(x):
    """A number as JavaScript's String() writes it, which is how the Lua core reads a number setting: the fewest digits
    that read back as the same double (Python's repr picks the same ones), plain from 1e-7 up to 1e21."""
    x = float(x)
    if x != x:
        return 'NaN'
    if math.isinf(x):
        return 'Infinity' if x > 0 else '-Infinity'
    if x == 0:
        return '0'
    if x < 0:
        return '-' + js_number(-x)
    _, digits, exponent = decimal.Decimal(repr(x)).normalize().as_tuple()
    digits = ''.join(str(d) for d in digits)
    k, n = len(digits), len(digits) + exponent
    if k <= n <= 21:
        return digits + '0' * (n - k)
    if 0 < n <= 21:
        return digits[:n] + '.' + digits[n:]
    if -6 < n <= 0:
        return '0.' + '0' * -n + digits
    e = n - 1
    return digits[0] + ('.' + digits[1:] if k > 1 else '') + 'e' + ('-' if e < 0 else '+') + str(abs(e))


def as_text(v):
    """A setting as the Lua core reads it: booleans as written, numbers as JavaScript writes them, blank is unset."""
    if v is None:
        return None
    if isinstance(v, bool):
        s = 'true' if v else 'false'
    elif isinstance(v, (int, float)):
        s = js_number(v)
    else:
        s = v.strip(ASCII_SPACE)
    return s or None


def problem(raw):
    """The first setting the Lua core would refuse, or None: the same rules in the same order (core.settings)."""
    found = []

    def bad(name):
        found.append(name)

    def get(name):
        if isinstance(raw.get(name), (list, dict)):             # never a setting's value
            bad(name)
            return None
        return as_text(raw.get(name))

    v = get('enforcementMode')
    if v is not None and v.lower() not in ('enforce', 'monitor'):
        bad('enforcementMode')
    v = get('failOpen')
    if v is not None and v.lower() not in ('true', 'false'):
        bad('failOpen')
    v = get('onScanError')
    if v is not None and v.lower() not in ('block', 'allow'):
        bad('onScanError')
    v = get('scanMessageRoles')
    if v is not None:
        for part in v.lower().split(','):
            if part.strip(ASCII_SPACE) not in ('user', 'tool', 'system', 'developer', 'assistant'):
                bad('scanMessageRoles')
                break
    v = get('maxScanChars')
    if v is not None and not (re.match(r'^[0-9]{1,9}$', v) and 1 <= int(v) <= 2097152):
        bad('maxScanChars')
    for name in ('truncationFailClosed', 'applyDlpMasking', 'allowDocumentReferences'):
        v = get(name)
        if v is not None and v.lower() not in ('true', 'false'):
            bad(name)
    v = get('blockStatus')
    if v is not None and v.lower() != 'native' and not re.match(r'^[1-5][0-9][0-9]$', v):
        bad('blockStatus')
    v = get('appName')
    if v is not None and not (len(v) <= 64 and re.match(r'^[A-Za-z0-9._\- ]+$', v)):
        bad('appName')
    for name in ('agentId', 'agentVersion'):
        get(name)
    v = get('prismaAirsEndpoint')
    if v is not None and not AIRS_HOST.match(v.lower()):
        bad('prismaAirsEndpoint')
    if get('currentProfile') is None:
        bad('currentProfile')
    return found[0] if found else None


# ---- Lua --------------------------------------------------------------------------------------------------------------
def lua_string(s):
    out = ['"']
    for b in s.encode('utf-8'):
        if b == 0x22:
            out.append('\\"')
        elif b == 0x5C:
            out.append('\\\\')
        elif 0x20 <= b < 0x7F:
            out.append(chr(b))
        else:
            out.append('\\%03d' % b)
    out.append('"')
    return ''.join(out)


def lua_value(v):
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, (int, float)):
        return repr(v)
    return lua_string(str(v))


def lua_settings(settings):
    items = ['    %s = %s,' % (k, lua_value(settings[k])) for k in KNOWN if k in settings and settings[k] is not None]
    return '{\n' + '\n'.join(items) + '\n}' if items else '{}'


def lua_source(step, settings):
    with open(CORE, encoding='utf-8') as f:
        core = f.read().rstrip('\n')
    with open(STEPS, encoding='utf-8') as f:
        steps = f.read().rstrip('\n')
    if '\t' in core or '\t' in steps:
        raise SystemExit('build: the Lua sources hold a tab character; the YAML block would not read')
    return ('-- Prisma AIRS for the IBM DataPower Nano Gateway %s: the %s step.\n'
            '-- Generated by tools/build.py from the settings file; change the settings there and build again.\n'
            'local core = (function()\n%s\nend)()\n'
            'local steps = (function()\n%s\nend)()\n'
            'local settings = %s\n'
            'steps.%s(context, settings, core)'
            % (PACKAGE_VERSION, 'request' if step == 'request' else 'reply', core, steps, lua_settings(settings), step))


# ---- YAML (the block style API Studio writes) -----------------------------------------------------------------------
class Block(str):
    """A literal block scalar (|-)."""


# A string is written plain only when it starts with a letter, '_', '$' or '/': YAML 1.2 and 1.1 read a plain scalar that
# starts with a digit, a sign or a dot as a number or a date when they can (2e1, 0x1F, 0o17, 1_000, 1:20, 2001-12-14, .inf),
# so every such string is quoted.
PLAIN = re.compile(r'^[A-Za-z_$/][A-Za-z0-9_$./:@+-]*$')
RESERVED = {'true', 'false', 'null', 'yes', 'no', 'on', 'off', 'y', 'n', '~'}


def scalar(v):
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, int):
        return str(v)
    s = str(v)
    if PLAIN.match(s) and s.lower() not in RESERVED and not s.endswith(':'):
        return s
    return json.dumps(s)


def emit(v, indent=0):
    pad = ' ' * indent
    lines = []
    if isinstance(v, dict):
        for k, x in v.items():
            key = scalar(k)
            if isinstance(x, Block):
                lines.append(pad + key + ': |-')
                lines.extend((pad + '  ' + l) if l else '' for l in x.split('\n'))
            elif isinstance(x, (dict, list)) and x:
                lines.append(pad + key + ':')
                lines.extend(emit(x, indent + 2))
            elif isinstance(x, (dict, list)):
                lines.append(pad + key + ': ' + ('{}' if isinstance(x, dict) else '[]'))
            else:
                lines.append(pad + key + ': ' + scalar(x))
    else:
        for x in v:
            if isinstance(x, dict) and x:
                sub = emit(x, indent + 2)
                lines.append(pad + '- ' + sub[0][indent + 2:])
                lines.extend(sub[1:])
            else:
                lines.append(pad + '- ' + scalar(x))
    return lines


def resource(kind, name, ns, version, spec):
    return {'kind': kind, 'apiVersion': 'api.ibm.com/v1',
            'metadata': {'name': name, 'namespace': ns, 'version': version, 'tags': [], 'labels': {'gatewayTypes': ['nano']}},
            'spec': spec}


def resources(settings, ns, version, tls_profile):
    def ref(name):
        return {'$ref': '%s:%s:%s' % (ns, name, version)}

    endpoint = (as_text(settings.get('prismaAirsEndpoint')) or DEFAULT_ENDPOINT).lower()
    target = {'url': 'https://%s/v1/scan/sync/request' % endpoint, 'urlType': 'plain', 'timeout': 5,
              'followRedirects': False, 'persistentConnections': True, 'tlsClientProfile': tls_profile}
    # Monitor mode never changes what the client gets, so a Lua step that fails can't end in the 503 backstop: the
    # guards' catch sets prismaAirsStepFailed instead, and the call goes on.
    monitor = is_monitor(settings)
    on_failure = ref(MONITOR_STEP if monitor else 'prisma-airs-backstop')
    out = [
        resource('Set', 'prisma-airs-key', ns, version,
                 {'variable': {'name': 'prismaAirsApiKey', 'value': KEY_PLACEHOLDER}, 'valueType': 'plain'}),
        resource('Invoke', 'prisma-airs-scan', ns, version,
                 {'input': 'prismaAirsScanRequest', 'output': 'prismaAirsScanResponse',
                  'endpoint': {'http': {'verb': 'POST', 'target': target}}}),
        resource('LuaScript', 'prisma-airs-request', ns, version,
                 {'source': Block(lua_source('request', settings)), 'actions': {'prisma-airs-scan': ref('prisma-airs-scan')}}),
        resource('LuaScript', 'prisma-airs-reply', ns, version,
                 {'source': Block(lua_source('reply', settings)), 'actions': {'prisma-airs-scan': ref('prisma-airs-scan')}}),
        resource('Throw', 'prisma-airs-backstop', ns, version,
                 {'error': {'CustomError': {'status': 503, 'messageType': 'plain', 'message': BACKSTOP}}}),
        resource('Try', 'prisma-airs-request-guard', ns, version,
                 {'execute': [ref('prisma-airs-request')], 'catch': [{'execute': [on_failure]}]}),
        resource('Try', 'prisma-airs-reply-guard', ns, version,
                 {'execute': [ref('prisma-airs-reply')], 'catch': [{'execute': [on_failure]}]}),
        resource('Return', 'prisma-airs-return', ns, version, {'level': -1}),
        resource('If', 'prisma-airs-stop', ns, version,
                 {'condition': "$header('response', 'x-airs-blocked') = 'true'", 'execute': [ref('prisma-airs-return')]}),
    ]
    if monitor:
        out.append(resource('Set', MONITOR_STEP, ns, version,
                            {'variable': {'name': 'prismaAirsStepFailed', 'value': 'true'}, 'valueType': 'plain'}))
    return out


def example(ns, version, model_url, tls_profile):
    def ref(name):
        return {'$ref': '%s:%s:%s' % (ns, name, version)}

    openapi = {'openapi': '3.0.3',
               'info': {'title': 'Chat completions behind Prisma AIRS', 'version': version,
                        'description': 'An OpenAI-compatible chat completions API whose prompts and replies Prisma AIRS checks.',
                        'contact': {'name': 'API owner'}},
               'servers': [{'url': '/openai/v1'}],
               'tags': [{'name': 'chat', 'description': 'Chat completions'}],
               'paths': {'/chat/completions': {'post': {
                   'operationId': 'createChatCompletion',
                   'description': 'Creates a chat completion; Prisma AIRS checks the prompt before the model and the reply after it.',
                   'tags': ['chat'],
                   'requestBody': {'required': True, 'content': {'application/json': {'schema': {'type': 'object'}}}},
                   'responses': {'200': {'description': 'A chat completion, or a refusal in the same shape'}}}}}}
    seq = [ref('prisma-airs-key'), ref('prisma-airs-request-guard'), ref('prisma-airs-stop'), ref('chat-model'),
           ref('prisma-airs-reply-guard')]
    return openapi, [
        resource('Invoke', 'chat-model', ns, version,
                 {'endpoint': {'http': {'verb': 'POST', 'target': {'url': model_url, 'urlType': 'plain', 'timeout': 60,
                                                                   'tlsClientProfile': tls_profile}}}}),
        resource('FreeFlowPolicySequence', 'chat-sequence', ns, version, {'main': seq}),
        resource('API', 'chat-api', ns, version,
                 {'api-spec': {'$path': 'chat-openapi.yaml'}, 'policy-sequence': [ref('chat-sequence')]}),
        resource('Plan', 'chat-plan', ns, version, {'qos': {'withQuota': {'unlimited': {}}}}),
        resource('Product', 'chat-product', ns, version, {'apis': [ref('chat-api')], 'plans': [ref('chat-plan')]}),
    ]


def fail(message):
    sys.stderr.write('build: ' + message + '\n')
    sys.exit(1)


class NotFinite(ValueError):
    """NaN or Infinity in the settings file: Python's json reads them, JSON has no such numbers."""


def not_json_constant(name):
    raise NotFinite(name)


def finite(v):
    """Whether every number in v is one Lua can hold: no NaN or Infinity, and no number past the largest double (-1e400
    reads as -inf). The build writes numbers into the Lua source, where nan and inf would be names, not numbers."""
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return True
    if isinstance(v, int):
        try:
            return math.isfinite(float(v))
        except OverflowError:
            return False
    if isinstance(v, float):
        return math.isfinite(v)
    if isinstance(v, list):
        return all(finite(x) for x in v)
    if isinstance(v, dict):
        return all(finite(x) for x in v.values())
    return True


def shown(name):
    """A setting's name for a message: as it is when it reads as one (letters, _ and -). Any other may be a key pasted in the
    wrong place, so only its length is said."""
    return name if re.fullmatch(r'[A-Za-z_-]{1,40}', name) else 'a name of %d characters' % len(name)


def is_unicode(s):
    """Whether s can be written as UTF-8: JSON's \\ud800 with no partner is read as half a character."""
    try:
        s.encode('utf-8')
        return True
    except UnicodeEncodeError:
        return False


def main(argv=None):
    a = argparse.ArgumentParser(description='Build the Prisma AIRS steps for the DataPower Nano Gateway (API Studio resources).')
    a.add_argument('--settings', required=True, help='a JSON object of settings (no key)')
    a.add_argument('--namespace', required=True, help="the API Studio project's namespace")
    a.add_argument('--out', required=True, help='the folder to write the resources into')
    a.add_argument('--version', default='1.0', help='the resources\' version (default 1.0)')
    a.add_argument('--tls-client-profile', default=DEFAULT_TLS_PROFILE,
                   help='name:version of the TLS client profile for the HTTPS calls (default %s)' % DEFAULT_TLS_PROFILE)
    a.add_argument('--example', action='store_true', help='also write an example chat API protected by the steps')
    a.add_argument('--model-url', default=DEFAULT_MODEL_URL, help='the example API\'s model endpoint')
    args = a.parse_args(argv)
    if not NAMESPACE.match(args.namespace):
        fail('the namespace must be lowercase letters, digits and dashes')
    if not VERSION.match(args.version):
        fail('the version must be letters, digits, dots, dashes or underscores')
    if not re.match(r'^[A-Za-z0-9][A-Za-z0-9._-]*:[0-9A-Za-z][0-9A-Za-z._-]*$', args.tls_client_profile):
        fail('--tls-client-profile must be name:version')
    try:
        with open(args.settings, encoding='utf-8-sig') as f:        # a byte order mark, which Windows editors write, is skipped
            settings = json.load(f, parse_constant=not_json_constant)
    except NotFinite:
        fail('cannot read the settings file: it holds NaN or Infinity, which are not finite JSON numbers')
    except (OSError, ValueError) as e:
        fail('cannot read the settings file (%s)' % type(e).__name__)
    if not isinstance(settings, dict):
        fail('the settings file must hold a JSON object')
    secret = [k for k in settings if SECRET.search(str(k))]
    if secret:
        fail('the key never goes into the settings file: set it in the Set policy prisma-airs-key, after the build. '
             'Remove: ' + ', '.join(shown(k) for k in sorted(secret)))
    unknown = sorted(k for k in settings if k not in KNOWN and not k.startswith('_'))
    if unknown:
        fail('no setting has this name: ' + ', '.join(shown(k) for k in unknown) + '. (A name that starts with _ is a comment.)')
    settings = {k: v for k, v in settings.items() if k in KNOWN}
    huge = sorted(k for k in settings if not finite(settings[k]))
    if huge:
        fail('a number in the settings file is not finite (past the largest double the Lua steps can hold): ' + ', '.join(huge))
    broken = sorted(k for k in settings if isinstance(settings[k], str) and not is_unicode(settings[k]))
    if broken:
        fail('a text in the settings file is not valid Unicode (half of a surrogate pair): ' + ', '.join(broken))
    p = problem(settings)
    if p:
        fail(config_message(p))
    files = [(r['metadata']['name'] + '.yaml', r) for r in resources(settings, args.namespace, args.version, args.tls_client_profile)]
    if args.example:
        openapi, more = example(args.namespace, args.version, args.model_url, args.tls_client_profile)
        files += [(r['metadata']['name'] + '.yaml', r) for r in more]
        files.append(('chat-openapi.yaml', openapi))
    os.makedirs(args.out, exist_ok=True)
    for name, doc in files:
        with open(os.path.join(args.out, name), 'w', encoding='utf-8') as f:
            f.write('\n'.join(emit(doc)) + '\n')
    print('Wrote %d files to %s.' % (len(files), args.out))
    print('Each protected API lists, in its policy sequence: prisma-airs-key, prisma-airs-request-guard, prisma-airs-stop, '
          'its call to the model, prisma-airs-reply-guard (last).')
    print('Set the key in the copy of the project that you publish: in prisma-airs-key.yaml, replace %s.' % KEY_PLACEHOLDER)
    if is_monitor(settings):
        print('monitor mode: decisions are logged and never enforced, and a step that fails sets prismaAirsStepFailed '
              'and lets the call through (%s); build again with enforcementMode enforce to enforce.' % MONITOR_STEP)
    return 0


if __name__ == '__main__':
    sys.exit(main())
