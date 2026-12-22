"""The build: settings file in, API Studio resources out, with the Lua steps inlined and nothing secret in them."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BUILD = os.path.join(ROOT, 'tools', 'build.py')
CHECK = os.path.join(ROOT, 'tools', 'check_project.py')
LUAJIT = shutil.which('luajit')
NAMES = ['prisma-airs-key', 'prisma-airs-scan', 'prisma-airs-request', 'prisma-airs-reply', 'prisma-airs-backstop',
         'prisma-airs-request-guard', 'prisma-airs-reply-guard', 'prisma-airs-return', 'prisma-airs-stop']


def run(*args):
    return subprocess.run([sys.executable, *args], capture_output=True, text=True)


class Build(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.out = os.path.join(self.tmp, 'out')

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def build(self, settings, *extra):
        path = os.path.join(self.tmp, 'settings.json')
        with open(path, 'w') as f:
            json.dump(settings, f)
        return run(BUILD, '--settings', path, '--namespace', 'acme-ai', '--out', self.out, *extra)

    def read(self, name):
        with open(os.path.join(self.out, name + '.yaml')) as f:
            return f.read()

    def test_writes_every_resource(self):
        r = self.build({'currentProfile': 'test-profile'})
        self.assertEqual(r.returncode, 0, r.stderr)
        for n in NAMES:
            text = self.read(n)
            self.assertIn('apiVersion: api.ibm.com/v1', text, n)
            self.assertIn('  name: ' + n + '\n', text, n)
            self.assertIn('  namespace: acme-ai\n', text, n)
            self.assertIn('  version: "1.0"\n', text, n)
            self.assertIn('      - nano\n', text, n)
        scan = self.read('prisma-airs-scan')
        self.assertIn('kind: Invoke', scan)
        self.assertIn('url: https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request', scan)
        self.assertIn('input: prismaAirsScanRequest', scan)
        self.assertIn('output: prismaAirsScanResponse', scan)
        self.assertIn('timeout: 5', scan)
        self.assertIn('followRedirects: false', scan)
        self.assertIn('verb: POST', scan)
        # IBM's Nano validator: an Invoke to an HTTPS URL must name a TLS client profile (IBM's samples use this one).
        self.assertIn('tlsClientProfile: tls-client-profile-default:1.0.0', scan)
        req = self.read('prisma-airs-request')
        self.assertIn('kind: LuaScript', req)
        self.assertIn('  source: |-\n', req)
        self.assertIn('$ref: acme-ai:prisma-airs-scan:1.0', req)
        self.assertIn('steps.request(context, settings, core)', req)
        self.assertIn('steps.reply(context, settings, core)', self.read('prisma-airs-reply'))
        stop = self.read('prisma-airs-stop')
        self.assertIn('kind: If', stop)
        self.assertIn('condition: "$header(\'response\', \'x-airs-blocked\') = \'true\'"', stop)
        self.assertIn('$ref: acme-ai:prisma-airs-return:1.0', stop)
        self.assertIn('level: -1', self.read('prisma-airs-return'))
        backstop = self.read('prisma-airs-backstop')
        self.assertIn('status: 503', backstop)
        self.assertIn('messageType: plain', backstop)
        self.assertIn('could not complete its check', backstop)
        guard = self.read('prisma-airs-request-guard')
        self.assertIn('kind: Try', guard)
        self.assertIn('$ref: acme-ai:prisma-airs-request:1.0', guard)
        self.assertIn('$ref: acme-ai:prisma-airs-backstop:1.0', guard)
        key = self.read('prisma-airs-key')
        self.assertIn('kind: Set', key)
        self.assertIn('name: prismaAirsApiKey', key)
        self.assertIn('value: REPLACE_WITH_PRISMA_AIRS_KEY', key)
        self.assertIn('valueType: plain', key)

    def test_monitor_mode_guards_let_a_step_failure_through(self):
        # Monitor mode must never change what the client gets, so a Lua step that fails can't end in the 503 backstop:
        # the guards' catch sets a variable instead, and the call goes on.
        r = self.build({'currentProfile': 'p'})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.out, 'prisma-airs-monitor-failed.yaml')), 'enforce builds have none')
        shutil.rmtree(self.out)
        r = self.build({'currentProfile': 'p', 'enforcementMode': ' Monitor '})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(os.path.join(self.out, 'prisma-airs-monitor-failed.yaml')), 'monitor builds write it')
        note = self.read('prisma-airs-monitor-failed')
        self.assertIn('kind: Set', note)
        self.assertIn('name: prismaAirsStepFailed', note)
        self.assertIn('value: "true"', note)
        self.assertIn('valueType: plain', note)
        for g in ('prisma-airs-request-guard', 'prisma-airs-reply-guard'):
            text = self.read(g)
            self.assertIn('$ref: acme-ai:prisma-airs-monitor-failed:1.0', text, g)
            self.assertNotIn('prisma-airs-backstop', text, g)
        self.assertIn('monitor mode', r.stdout)

    def test_options(self):
        r = self.build({'currentProfile': 'p', 'prismaAirsEndpoint': 'service-de.api.aisecurity.paloaltonetworks.com'},
                       '--version', '2.1', '--tls-client-profile', 'tls-client-profile-default:1.0.0')
        self.assertEqual(r.returncode, 0, r.stderr)
        scan = self.read('prisma-airs-scan')
        self.assertIn('url: https://service-de.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request', scan)
        self.assertIn('tlsClientProfile: tls-client-profile-default:1.0.0', scan)
        self.assertIn('version: "2.1"', scan)
        self.assertIn('$ref: acme-ai:prisma-airs-scan:2.1', self.read('prisma-airs-request'))

    def test_prisma_airs_hosts(self):
        # Prisma AIRS's API hosts: service (US), service-<two letters> for a region, service-frmod (FedRAMP Moderate).
        for host in ('service', 'service-de', 'service-nl', 'service-gb', 'service-in', 'service-jp', 'service-sg', 'service-au',
                     'service-frmod', 'SERVICE-FRMOD'):
            name = host + '.api.aisecurity.paloaltonetworks.com'
            r = self.build({'currentProfile': 'p', 'prismaAirsEndpoint': name})
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn('url: https://%s/v1/scan/sync/request\n' % name.lower(), self.read('prisma-airs-scan'))
            shutil.rmtree(self.out)
        for host in ('service-frmo', 'service-frmodx', 'service-xfrmod', 'service--frmod', 'service-d'):
            r = self.build({'currentProfile': 'p', 'prismaAirsEndpoint': host + '.api.aisecurity.paloaltonetworks.com'})
            self.assertNotEqual(r.returncode, 0, host)
            self.assertIn('Check the setting: prismaAirsEndpoint.', r.stderr, host)

    def test_strings_yaml_reads_as_numbers_are_quoted(self):
        # Unquoted, YAML 1.2 reads a version or namespace such as 2e1, 0x1F or 0o17 as a number, and IBM's lint refuses
        # 'version: 2e1'.
        sys.path.insert(0, os.path.join(ROOT, 'tools'))
        import build
        for s in ('2e1', '1e3', '2E5', '0x1F', '0o17', '0e0', '0b101', '1_000', '1:20', '2001-12-14', '.inf', '.NaN', '.5', '1.0-beta', '10a'):
            self.assertTrue(build.scalar(s).startswith('"'), s)
            self.assertEqual(json.loads(build.scalar(s)), s)
        for s in ('v1', 'acme-ai', 'acme-ai:prisma-airs-scan:1.0', 'https://x.test/a', '$ref', '/openai/v1', build.KEY_PLACEHOLDER):
            self.assertEqual(build.scalar(s), s, 'stays plain')
        r = self.build({'currentProfile': 'p'}, '--version', '2e1', '--example')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('  version: "2e1"\n', self.read('prisma-airs-scan'))
        self.assertIn('$ref: acme-ai:prisma-airs-scan:2e1', self.read('prisma-airs-request'))
        shutil.rmtree(self.out)
        path = os.path.join(self.tmp, 'settings.json')
        r = run(BUILD, '--settings', path, '--namespace', '0x1f', '--out', self.out, '--version', '0o17', '--example')
        self.assertEqual(r.returncode, 0, r.stderr)
        text = self.read('prisma-airs-scan')
        self.assertIn('  namespace: "0x1f"\n', text)
        self.assertIn('  version: "0o17"\n', text)
        self.assertIn('$ref: "0x1f:prisma-airs-scan:0o17"', self.read('prisma-airs-request'))
        c = run(CHECK, self.out)
        self.assertEqual(c.returncode, 0, c.stdout + c.stderr)
        self.assertIn('0x1f:chat-api:0o17: protected', c.stdout)

    def test_bad_settings_stop_the_build_naming_the_setting(self):
        for settings, name in [({'currentProfile': 'p', 'failOpen': 'maybe'}, 'failOpen'), ({}, 'currentProfile'),
                               ({'currentProfile': 'p', 'prismaAirsEndpoint': 'evil.example.com'}, 'prismaAirsEndpoint'),
                               ({'currentProfile': 'p', 'maxScanChars': 0}, 'maxScanChars')]:
            r = self.build(settings)
            self.assertNotEqual(r.returncode, 0, settings)
            self.assertIn('Check the setting: ' + name + '.', r.stderr)
            self.assertFalse(os.path.exists(self.out), 'nothing is written')

    def test_a_name_that_is_no_setting_stops_the_build_naming_it(self):
        for name in ('scanMessageRole', 'failopen', 'toolProfile', 'fail-open', 'max_scan_chars'):
            r = self.build({'currentProfile': 'p', name: 'x'})
            self.assertEqual(r.returncode, 1, name)
            self.assertIn('no setting has this name: ' + name + '.', r.stderr)
            self.assertFalse(os.path.exists(self.out), 'nothing is written')
        # a key pasted in a name's place is never printed: only its length is said
        for name in ('AIRSIBMMARKER7Hq2Zp9Lw4Xc8Vb1Nm6Rt3YsAb', 'AIRSIBMMARKERkey7Hq2Zp9Lw4Xc8Vb1Nm6Rt3Ys', 'a' * 41, 'two words'):
            r = self.build({'currentProfile': 'p', name: 'x'})
            self.assertEqual(r.returncode, 1, name)
            self.assertNotIn(name, r.stdout + r.stderr)
            self.assertIn('a name of %d characters' % len(name), r.stderr)
        # a name that starts with _ is a comment, and is left out of the steps
        r = self.build({'currentProfile': 'p', '_note': 'AIRSIBM-MARKER, and 1e999', '_more': [1, {'a': None}]})
        self.assertEqual((r.returncode, r.stderr), (0, ''))
        self.assertNotIn('AIRSIBM-MARKER', self.read('prisma-airs-request') + self.read('prisma-airs-reply'))

    def test_numbers_that_are_not_finite_stop_the_build(self):
        # Python's json reads NaN, Infinity and -1e400. In the Lua source they would be the names nan and inf, which fail on
        # every call, so every request would get the guard's 503.
        path = os.path.join(self.tmp, 'settings.json')
        for name, value in [('appName', 'NaN'), ('agentVersion', '-Infinity'), ('agentVersion', 'Infinity'), ('agentVersion', '-1e400'),
                            ('agentId', '1e999'), ('agentId', '9' * 400), ('agentId', '[1, -1e400]'), ('zeta', '{"a": NaN}')]:
            with open(path, 'w') as f:
                f.write('{"currentProfile": "p", "%s": %s}' % (name, value))
            r = run(BUILD, '--settings', path, '--namespace', 'acme-ai', '--out', self.out)
            self.assertNotEqual(r.returncode, 0, value)
            self.assertIn('not finite', r.stderr, value)
            self.assertFalse(os.path.exists(self.out), 'nothing is written: ' + value)
        with open(path, 'w') as f:
            f.write('{"currentProfile": "p", "agentVersion": 1.5, "maxScanChars": 5e4, "agentId": %s}' % ('9' * 300))
        r = run(BUILD, '--settings', path, '--namespace', 'acme-ai', '--out', self.out)
        self.assertEqual(r.returncode, 0, 'finite numbers build: ' + r.stderr)

    def test_a_list_or_an_object_is_never_a_settings_value(self):
        for name in ('currentProfile', 'agentId', 'agentVersion', 'appName', 'failOpen', 'maxScanChars', 'scanMessageRoles', 'prismaAirsEndpoint'):
            for value in (['a', 'b'], {'a': 'b'}, [], {}):
                r = self.build(dict({'currentProfile': 'p'}, **{name: value}))
                self.assertEqual(r.returncode, 1, (name, value))
                self.assertIn('Check the setting: ' + name + '.', r.stderr, (name, value))
                self.assertFalse(os.path.exists(self.out), 'nothing is written')

    def test_text_that_is_not_unicode_stops_the_build_naming_the_setting(self):
        # JSON may hold \ud800 with no partner, and Python reads it, but it can't be written as UTF-8.
        path = os.path.join(self.tmp, 'settings.json')
        for text, name in (('{"currentProfile": "a\\ud800"}', 'currentProfile'), ('{"currentProfile": "p", "agentId": "\\udc00x"}', 'agentId')):
            with open(path, 'w') as f:
                f.write(text)
            r = run(BUILD, '--settings', path, '--namespace', 'acme-ai', '--out', self.out)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertNotIn('Traceback', r.stderr)
            self.assertIn('is not valid Unicode', r.stderr)
            self.assertIn(name, r.stderr)
            self.assertFalse(os.path.exists(self.out), 'nothing is written')

    def test_a_settings_file_with_a_byte_order_mark_is_read(self):
        path = os.path.join(self.tmp, 'settings.json')
        with open(path, 'wb') as f:
            f.write(b'\xef\xbb\xbf{"currentProfile": "caf\xc3\xa9"}')
        r = run(BUILD, '--settings', path, '--namespace', 'acme-ai', '--out', self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('currentProfile = "caf\\195\\169"', self.read('prisma-airs-request'))

    def test_the_key_is_never_taken_or_written(self):
        r = self.build({'currentProfile': 'p', 'prismaAirsApiKey': 'secret-123'})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('the key never goes into the settings file', r.stderr)
        self.assertNotIn('secret-123', r.stderr + r.stdout)
        self.assertFalse(os.path.exists(self.out))
        for k in ('apiKey', 'x-pan-token', 'token', 'password'):
            self.assertNotEqual(self.build({'currentProfile': 'p', k: 'v'}).returncode, 0, k)

    def test_not_a_json_object(self):
        path = os.path.join(self.tmp, 'settings.json')
        with open(path, 'w') as f:
            f.write('[1]')
        r = run(BUILD, '--settings', path, '--namespace', 'n', '--out', self.out)
        self.assertNotEqual(r.returncode, 0)

    def test_namespace_and_version_are_checked(self):
        self.assertNotEqual(self.build({'currentProfile': 'p'}, '--version', '1 0').returncode, 0)
        path = os.path.join(self.tmp, 'settings.json')
        with open(path, 'w') as f:
            json.dump({'currentProfile': 'p'}, f)
        self.assertNotEqual(run(BUILD, '--settings', path, '--namespace', 'a:b', '--out', self.out).returncode, 0)

    @unittest.skipUnless(LUAJIT, 'luajit not installed')
    def test_settings_agree_with_the_lua_core(self):
        cases = [{'enforcementMode': 'audit'}, {'blockStatus': '600'}, {'appName': 'a/b'}, {'scanMessageRoles': 'user,robot'},
                 {'truncationFailClosed': 'x'}, {'applyDlpMasking': 1}, {'allowDocumentReferences': 'no-x'}, {'onScanError': 'skip'},
                 {'maxScanChars': '2097153'}, {'prismaAirsEndpoint': 'service-frmodx.api.aisecurity.paloaltonetworks.com'}]
        # a list: the same setting is named by both, the first one when there are several
        cases += [{'currentProfile': ['a']}, {'agentId': ['a']}, {'agentVersion': ['a'], 'prismaAirsEndpoint': 'x'}, {'appName': 'a/b', 'agentId': ['a']}]
        for c in cases:
            settings = dict({'currentProfile': 'p'}, **c)
            r = self.build(settings)
            lua = ('package.path = "%s/prisma_airs/?.lua;" .. package.path; local core = require("core");'
                   'local s = {}; for k, v in pairs(%s) do s[k] = v end; io.write(tostring(core.settings(s).problem))') % (
                ROOT, lua_table(settings))
            out = subprocess.run([LUAJIT, '-e', lua], capture_output=True, text=True).stdout
            self.assertIn('Check the setting: ' + out + '.', r.stderr, c)

    @unittest.skipUnless(LUAJIT, 'luajit not installed')
    def test_number_settings_read_as_the_lua_core_reads_them(self):
        # The core reads a number setting as JavaScript's String() writes it, and the build's check must read it the same
        # way: 1e20 is the appName 100000000000000000000, a valid one.
        sys.path.insert(0, os.path.join(ROOT, 'tools'))
        import build
        for v in (1e20, 1e21, 0.1, 1 / 3, 1e-7, 1.5e-7, 5e-324, 123456789012345680000, 2 ** 60, -0.0, 7, 1.0, -2.5, 12345678.9):
            lua = ('package.path = "%s/prisma_airs/?.lua;" .. package.path; local core = require("core");'
                   'io.write(core.settings({currentProfile = "p", agentVersion = %s}).agentVersion)') % (ROOT, repr(v))
            out = subprocess.run([LUAJIT, '-e', lua], capture_output=True, text=True)
            self.assertEqual(out.stderr, '', repr(v))
            self.assertEqual(build.as_text(v), out.stdout, repr(v))
        r = self.build({'currentProfile': 'p', 'appName': 1e20})
        self.assertEqual(r.returncode, 0, r.stderr)

    @unittest.skipUnless(LUAJIT, 'luajit not installed')
    def test_built_source_runs_as_a_nano_step(self):
        r = self.build({'currentProfile': 'test-profile', 'blockStatus': '403'})
        self.assertEqual(r.returncode, 0, r.stderr)
        src = block_scalar(self.read('prisma-airs-request'), 'source')
        path = os.path.join(self.tmp, 'request.lua')
        with open(path, 'w') as f:
            f.write(src)
        harness = os.path.join(self.tmp, 'harness.lua')
        with open(harness, 'w') as f:
            f.write(HARNESS % {'tests': HERE, 'chunk': path})
        out = subprocess.run([LUAJIT, harness], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr + out.stdout)
        result = json.loads(out.stdout.strip().splitlines()[-1])
        self.assertEqual(result['status'], 403, 'the settings table reached the step')
        self.assertEqual(result['kind'], 'block')
        self.assertEqual(result['token'], 'k3y')
        self.assertIn('"prompt":"card 4111 1111 1111 1111"', result['scan'])

    def test_example_project_passes_the_project_check(self):
        r = self.build({'currentProfile': 'p'}, '--example')
        self.assertEqual(r.returncode, 0, r.stderr)
        for n in ('chat-api', 'chat-sequence', 'chat-model'):
            self.assertTrue(os.path.exists(os.path.join(self.out, n + '.yaml')), n)
        self.assertIn('tlsClientProfile: tls-client-profile-default:1.0.0', self.read('chat-model'))
        self.assertTrue(os.path.exists(os.path.join(self.out, 'chat-openapi.yaml')))
        seq = self.read('chat-sequence')
        order = [l.strip() for l in seq.splitlines() if '$ref:' in l]
        self.assertEqual(order, ['- $ref: acme-ai:prisma-airs-key:1.0', '- $ref: acme-ai:prisma-airs-request-guard:1.0',
                                 '- $ref: acme-ai:prisma-airs-stop:1.0', '- $ref: acme-ai:chat-model:1.0',
                                 '- $ref: acme-ai:prisma-airs-reply-guard:1.0'])
        c = run(CHECK, self.out)
        self.assertEqual(c.returncode, 0, c.stdout + c.stderr)
        self.assertIn('protected', c.stdout)

    def test_the_example_can_be_published(self):
        # A project without a Product and a Plan builds and publishes, but nothing shows in the catalog: the example has one
        # of each, and the product offers the example API under that plan.
        r = self.build({'currentProfile': 'p'}, '--version', '2.1', '--example')
        self.assertEqual(r.returncode, 0, r.stderr)
        for n in ('chat-product', 'chat-plan'):
            self.assertTrue(os.path.exists(os.path.join(self.out, n + '.yaml')), n)
            self.assertIn('labels:\n    gatewayTypes:\n      - nano\n', self.read(n), n)
        product, plan = self.read('chat-product'), self.read('chat-plan')
        self.assertIn('kind: Product\n', product)
        self.assertIn('  apis:\n    - $ref: acme-ai:chat-api:2.1\n', product)
        self.assertIn('  plans:\n    - $ref: acme-ai:chat-plan:2.1\n', product)
        self.assertIn('kind: Plan\n', plan)
        self.assertIn('  qos:\n    withQuota:\n      unlimited: {}\n', plan)
        shutil.rmtree(self.out)
        r = self.build({'currentProfile': 'p'})
        self.assertEqual(r.returncode, 0, r.stderr)
        kinds = [l for n in os.listdir(self.out) for l in self.read(n[:-len('.yaml')]).splitlines() if l.startswith('kind: ')]
        self.assertNotIn('kind: Product', kinds, 'only the example brings them: your project has its own')
        self.assertNotIn('kind: Plan', kinds)

    def test_the_example_settings_name_every_setting_and_build_clean(self):
        self.assertTrue(os.path.exists(EXAMPLE), 'settings.example.json ships with the package')
        with open(EXAMPLE) as f:
            example = json.load(f)
        sys.path.insert(0, os.path.join(ROOT, 'tools'))
        import build
        self.assertEqual(sorted(example), sorted(build.KNOWN), 'the example names every setting the build knows')
        r = self.build(example)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr, '', 'nothing in the example is ignored or refused')

    @unittest.skipUnless(LUAJIT, 'luajit not installed')
    def test_the_example_settings_are_the_core_defaults(self):
        self.assertTrue(os.path.exists(EXAMPLE), 'settings.example.json ships with the package')
        with open(EXAMPLE) as f:
            example = json.load(f)
        lua = ('package.path = "%s/prisma_airs/?.lua;" .. package.path; local core = require("core");'
               'local a, b = core.settings(%s), core.settings({currentProfile = %s});'
               'if not a.ok then io.write("problem:", a.problem) return end;'
               'local diff = {};'
               'for _, k in ipairs({"mode", "failOpen", "onScanError", "maxScanChars", "truncFailClosed", "applyMask",'
               ' "allowDocRefs", "blockMode", "appName", "agentId", "agentVersion", "endpoint", "scanUrl"}) do'
               ' if a[k] ~= b[k] then diff[#diff + 1] = k end end;'
               'if table.concat(a.scanRoles, ",") ~= table.concat(b.scanRoles, ",") then diff[#diff + 1] = "scanRoles" end;'
               'io.write(#diff == 0 and "same" or table.concat(diff, " "))') % (
            ROOT, lua_table(example), json.dumps(example['currentProfile']))
        out = subprocess.run([LUAJIT, '-e', lua], capture_output=True, text=True)
        self.assertEqual(out.stdout.strip(), 'same', 'the example shows the defaults: ' + out.stdout + out.stderr)


EXAMPLE = os.path.join(ROOT, 'settings.example.json')


def lua_table(d):
    def val(v):
        if isinstance(v, list):
            return '{' + ', '.join(val(x) for x in v) + '}'
        if isinstance(v, bool):
            return 'true' if v else 'false'
        if isinstance(v, (int, float)):
            return repr(v)
        return json.dumps(v)
    return '{' + ', '.join('[%s] = %s' % (json.dumps(k), val(v)) for k, v in d.items()) + '}'


def block_scalar(text, key):
    """The content of a `key: |-` block scalar in the build's YAML."""
    lines = text.splitlines()
    for i, l in enumerate(lines):
        if l.strip() == key + ': |-':
            indent = len(l) - len(l.lstrip()) + 2
            out = []
            for m in lines[i + 1:]:
                if m.strip() and len(m) - len(m.lstrip()) < indent:
                    break
                out.append(m[indent:])
            return '\n'.join(out).rstrip('\n') + '\n'
    raise AssertionError('no block ' + key)


HARNESS = r'''
package.path = "%(tests)s/?.lua;" .. package.path
local stub = require('nano_stub')
local fake = require('fake_airs')
local body = '{"model":"m","messages":[{"role":"user","content":"card 4111 1111 1111 1111"}]}'
local ctx, world = stub.new({ vars = { prismaAirsApiKey = 'k3y' }, request = { headers = { ['content-type'] = 'application/json' }, body = body } })
world.actions['prisma-airs-scan'] = fake.action(world, fake.block())
context = ctx
local chunk = assert(loadfile("%(chunk)s"))
chunk()
local r = world.messages.response
io.write('{"status":' .. tostring(r.status) .. ',"kind":"' .. tostring(r.headers:get('x-airs-kind')) .. '","token":"' ..
         tostring(world.scans[1].headers['x-pan-token']) .. '","scan":' .. string.format('%%q', world.scans[1].body):gsub('\\\n', '\\n') .. '}\n')
'''

if __name__ == '__main__':
    unittest.main()
