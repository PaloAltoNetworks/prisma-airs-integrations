#!/usr/bin/env python3
"""Check a rendered KrakenD configuration for the Prisma AIRS guard, before KrakenD starts with it.

    python3 tools/check_config.py <rendered krakend.json> --exempt <guard_exempt.json>

KrakenD skips extra_config it can't read without a word, so a misspelt namespace or a missing step serves the endpoint
unguarded. This check fails the configuration when:
- an endpoint not named in the exempt file lacks the exact guard: modifier/lua-proxy with core.lua then krakend.lua in
  its sources, allow_open_libs, and prisma_airs.pre and prisma_airs.post given the same settings (JSON with a
  currentProfile, other than the example's placeholder, and no name the guard doesn't know: it would ignore a misspelt
  setting); and nothing else: KrakenD drops a guard whose md5 doesn't match its files without a word, and live or
  skip_next change what runs;
- a guarded endpoint has more than one backend, or isn't no-op both ways (the steps read and write raw bodies);
- input_headers forwards '*', Content-Length (a masked body would be cut) or Accept-Encoding (a compressed answer
  can't be read);
- the router's return_error_msg is off (a refusal of the prompt would reach the client with no body);
- allow_insecure_connections is on, at the top or in client_tls: it turns off certificate checks on the Prisma AIRS
  call too, so the key would go to whoever answers (a backend's own certificate goes in client_tls.ca_certs);
- logging is at DEBUG or not set (KrakenD then logs at DEBUG), or a debug or echo endpoint is on (they log or echo
  bodies);
- a guarded endpoint's timeout (its own, or the service's) is under 10 seconds (KrakenD's default is 2 seconds, too
  short for two scans and a model call).
The exempt file is {"endpoints": ["GET /v1/models", ...]}: endpoints that carry no AI traffic. It prints each problem
(never a setting's value) and exits 1, or prints OK and exits 0. Standard library only.
"""
import json
import re
import sys

NAMESPACE = 'modifier/lua-proxy'
MIN_TIMEOUT = 10.0
BAD_HEADERS = {'*': '*', 'content-length': 'Content-Length', 'accept-encoding': 'Accept-Encoding'}
UNITS = {'ns': 1e-9, 'us': 1e-6, 'µs': 1e-6, 'ms': 1e-3, 's': 1.0, 'm': 60.0, 'h': 3600.0}
STEP = re.compile(r'^prisma_airs\.(pre|post)\(\[==\[(.*)\]==\]\)$', re.S)
GUARD_KEYS = ('sources', 'allow_open_libs', 'pre', 'post')
# The names the guard reads (prisma_airs/core.lua, SETTING_NAMES); it ignores any other.
SETTING_NAMES = ('currentProfile', 'enforcementMode', 'failOpen', 'onScanError', 'scanMessageRoles', 'maxScanChars',
                 'truncationFailClosed', 'applyDlpMasking', 'allowDocumentReferences', 'blockStatus', 'appName',
                 'agentId', 'agentVersion', 'prismaAirsEndpoint')
PLACEHOLDER = 'REPLACE_WITH_YOUR_SECURITY_PROFILE_NAME'


def seconds(duration):
    """A Go duration ('1m30s', '500ms') in seconds, or None when it isn't one."""
    if not isinstance(duration, str) or not duration:
        return None
    parts = re.findall(r'(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)', duration)
    if not parts or ''.join(n + u for n, u in parts) != duration:
        return None
    return sum(float(n) * UNITS[u] for n, u in parts)


def name(endpoint):
    return f"{(endpoint.get('method') or 'GET').upper()} {endpoint.get('endpoint', '?')}"


def step_settings(guard, step):
    """The settings a step is given, as a dict; a problem text when it has none."""
    code = guard.get(step)
    if not isinstance(code, str):
        return f'no {step} step (prisma_airs.{step})'
    m = STEP.match(code.strip())
    if not m or m.group(1) != step:
        return f'the {step} step is not prisma_airs.{step}([==[<settings JSON>]==])'
    try:
        value = json.loads(m.group(2))
    except ValueError:
        return f'the {step} step\'s settings are not JSON'
    if not isinstance(value, dict):
        return f'the {step} step\'s settings are not a JSON object'
    return value


def guard_problems(endpoint):
    out = []
    guard = (endpoint.get('extra_config') or {}).get(NAMESPACE)
    if not isinstance(guard, dict):
        return ['no Prisma AIRS guard (modifier/lua-proxy)']
    other = sorted(str(k) for k in guard if k not in GUARD_KEYS)
    if other:
        out.append(f"the guard has keys besides {', '.join(GUARD_KEYS)} ({', '.join(k[:40] for k in other)}): "
                   "KrakenD drops a guard whose md5 doesn't match its files without a word, and live or skip_next "
                   "change what runs")
    src = guard.get('sources') or []
    if (len(src) != 2 or not str(src[0]).endswith('core.lua') or not str(src[1]).endswith('krakend.lua')):
        out.append('the guard\'s sources must be core.lua then krakend.lua')
    if guard.get('allow_open_libs') is not True:
        out.append('the guard needs allow_open_libs: true')
    got = {}
    for step in ('pre', 'post'):
        s = step_settings(guard, step)
        if isinstance(s, str):
            out.append(s)
        else:
            got[step] = s
    if len(got) == 2:
        if got['pre'] != got['post']:
            out.append('pre and post must be given the same settings')
        elif not str(got['pre'].get('currentProfile') or '').strip():
            out.append('the settings have no currentProfile')
        elif str(got['pre'].get('currentProfile')).strip() == PLACEHOLDER:
            out.append("set currentProfile to your security profile (the example's placeholder is still there)")
        unknown = sorted(str(k) for k in got['pre'] if k not in SETTING_NAMES)
        if unknown:
            out.append(f"the settings have names the guard doesn't know, so it ignores them "
                       f"({', '.join(k[:40] for k in unknown)}): check their spelling")
    backends = endpoint.get('backend') or []
    if len(backends) != 1:
        out.append('a guarded endpoint needs exactly one backend')
    if endpoint.get('output_encoding') != 'no-op' or any(b.get('encoding') != 'no-op' for b in backends):
        out.append('a guarded endpoint needs no-op encoding, on the endpoint and its backend')
    for h in endpoint.get('input_headers') or []:
        bad = BAD_HEADERS.get(str(h).lower())
        if bad:
            out.append(f'input_headers must not forward {h}' + (' (all headers)' if bad == '*' else ''))
    return out


def problems(config, exempt):
    """Every problem in a rendered configuration (a dict), as text; exempt: {'GET /v1/models', ...}."""
    out = []
    extra = config.get('extra_config') or {}
    if (extra.get('router') or {}).get('return_error_msg') is not True:
        out.append('service: router return_error_msg must be true (a refusal of the prompt has no body without it)')
    tls = config.get('client_tls') if isinstance(config.get('client_tls'), dict) else {}
    if config.get('allow_insecure_connections') is True or tls.get('allow_insecure_connections') is True:
        out.append('service: allow_insecure_connections turns off certificate checks on the Prisma AIRS call too, so '
                   "the key would go to whoever answers (put a backend's own certificate in client_tls.ca_certs)")
    logging = extra.get('telemetry/logging')
    if not isinstance(logging, dict):
        out.append('service: set telemetry/logging (without it KrakenD logs at DEBUG)')
    elif str(logging.get('level', 'DEBUG')).upper() == 'DEBUG':
        out.append('service: telemetry/logging must not be at DEBUG')
    for k in ('debug_endpoint', 'echo_endpoint'):
        if config.get(k) is True:
            out.append(f'service: {k} must be off (it logs or echoes bodies)')
    service_timeout = seconds(config.get('timeout'))
    for endpoint in config.get('endpoints') or []:
        n = name(endpoint)
        if n in exempt:
            continue
        for p in guard_problems(endpoint):
            out.append(f'{n}: {p}')
        t = seconds(endpoint.get('timeout')) if endpoint.get('timeout') is not None else service_timeout
        if t is None or t < MIN_TIMEOUT:
            out.append(f'{n}: set a timeout of at least {int(MIN_TIMEOUT)}s (KrakenD\'s 2s default is too short '
                       'for two scans and a model call)')
    return out


def exempt_names(entries):
    """'get  /v1/models' -> 'GET /v1/models': the method in capitals, the path as written."""
    out = set()
    for e in entries or []:
        parts = str(e).split()
        if len(parts) == 2:
            out.add(parts[0].upper() + ' ' + parts[1])
    return out


def main(argv):
    if len(argv) != 3 or argv[1] != '--exempt':
        print(__doc__.strip().split('\n\n')[1])
        return 2
    with open(argv[0], encoding='utf-8') as f:
        config = json.load(f)
    with open(argv[2], encoding='utf-8') as f:
        exempt = exempt_names(json.load(f).get('endpoints'))
    found = problems(config, exempt)
    if found:
        for p in found:
            print(p)
        return 1
    endpoints = config.get('endpoints') or []
    n_exempt = sum(1 for e in endpoints if name(e) in exempt)
    n_guarded = len(endpoints) - n_exempt
    print(f'OK: {n_guarded} endpoint{"" if n_guarded == 1 else "s"} guarded, {n_exempt} exempt')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
