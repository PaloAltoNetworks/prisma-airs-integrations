"""tools/check_config.py: a rendered KrakenD configuration fails when an endpoint could serve AI traffic unguarded, or
when a setting would break or leak the guard. Run: python3 -I -m unittest discover -s tests -p 'test_*.py'"""
import copy
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, 'tools'))
import check_config  # noqa: E402

SETTINGS = '{"currentProfile":"lab-profile","enforcementMode":"enforce"}'
GUARD = {'sources': ['prisma_airs/core.lua', 'prisma_airs/krakend.lua'], 'allow_open_libs': True,
         'pre': 'prisma_airs.pre([==[' + SETTINGS + ']==])', 'post': 'prisma_airs.post([==[' + SETTINGS + ']==])'}


def good():
    return {
        'version': 4, 'timeout': '60s', 'dialer_timeout': '3s',
        'extra_config': {'router': {'return_error_msg': True}, 'telemetry/logging': {'level': 'INFO', 'stdout': True}},
        'endpoints': [
            {'endpoint': '/v1/chat/completions', 'method': 'POST', 'output_encoding': 'no-op', 'timeout': '60s',
             'input_headers': ['Authorization', 'Content-Type'],
             'backend': [{'host': ['https://model.example'], 'url_pattern': '/v1/chat/completions', 'encoding': 'no-op'}],
             'extra_config': {'modifier/lua-proxy': copy.deepcopy(GUARD)}},
            {'endpoint': '/v1/models', 'method': 'GET', 'output_encoding': 'no-op',
             'backend': [{'host': ['https://model.example'], 'url_pattern': '/v1/models', 'encoding': 'no-op'}]},
        ],
    }


EXEMPT = {'GET /v1/models'}


def chat(c):
    return c['endpoints'][0]


class Rules(unittest.TestCase):
    def assertFails(self, c, needle, exempt=EXEMPT):
        found = check_config.problems(c, exempt)
        self.assertTrue(any(needle in p for p in found), f'{needle!r} not in {found}')

    def test_a_good_config_passes(self):
        self.assertEqual(check_config.problems(good(), EXEMPT), [])

    def test_an_endpoint_without_the_guard_fails_unless_exempt(self):
        self.assertFails(good(), 'GET /v1/models: no Prisma AIRS guard', exempt=set())
        c = good()
        del chat(c)['extra_config']
        self.assertFails(c, 'POST /v1/chat/completions: no Prisma AIRS guard')

    def test_a_misspelt_namespace_is_no_guard(self):
        c = good()
        chat(c)['extra_config'] = {'modifier/lua-prox': copy.deepcopy(GUARD)}
        self.assertFails(c, 'no Prisma AIRS guard')

    def test_the_two_sources_in_order(self):
        for sources in (['prisma_airs/core.lua'], ['prisma_airs/krakend.lua', 'prisma_airs/core.lua'], []):
            c = good()
            chat(c)['extra_config']['modifier/lua-proxy']['sources'] = sources
            self.assertFails(c, 'sources')

    def test_both_steps_with_the_same_settings(self):
        for step in ('pre', 'post'):
            c = good()
            del chat(c)['extra_config']['modifier/lua-proxy'][step]
            self.assertFails(c, step)
        c = good()
        chat(c)['extra_config']['modifier/lua-proxy']['post'] = 'prisma_airs.post([==[{"currentProfile":"other"}]==])'
        self.assertFails(c, 'the same settings')
        c = good()
        chat(c)['extra_config']['modifier/lua-proxy']['pre'] = 'prisma_airs.pre([==[{not json]==])'
        self.assertFails(c, 'settings')
        c = good()
        for step in ('pre', 'post'):
            chat(c)['extra_config']['modifier/lua-proxy'][step] = f'prisma_airs.{step}([==[{{"currentProfile":""}}]==])'
        self.assertFails(c, 'currentProfile')

    def test_a_guard_with_other_keys_fails(self):
        # KrakenD drops a guard whose md5 doesn't match its files without a word; live and skip_next change what runs.
        for k, v in (('md5', {'prisma_airs/core.lua': '0' * 32}), ('live', True), ('skip_next', True)):
            c = good()
            chat(c)['extra_config']['modifier/lua-proxy'][k] = v
            self.assertFails(c, k)

    def test_insecure_tls_fails(self):
        # It turns off certificate checks on the Prisma AIRS call too: the key would go to whoever answers.
        c = good()
        c['allow_insecure_connections'] = True
        self.assertFails(c, 'allow_insecure_connections')
        c = good()
        c['client_tls'] = {'allow_insecure_connections': True}
        self.assertFails(c, 'allow_insecure_connections')
        c = good()
        c['client_tls'] = {'allow_insecure_connections': False, 'ca_certs': ['ca.pem']}
        self.assertEqual(check_config.problems(c, EXEMPT), [])

    def set_settings(self, c, text):
        for step in ('pre', 'post'):
            chat(c)['extra_config']['modifier/lua-proxy'][step] = f'prisma_airs.{step}([==[{text}]==])'

    def test_unknown_setting_names_fail(self):
        # The guard ignores a name it doesn't know, so a misspelt setting would leave its default on without a sign.
        c = good()
        self.set_settings(c, '{"currentProfile":"lab-profile","applyDLPMasking":true}')
        self.assertFails(c, 'applyDLPMasking')

    def test_the_placeholder_profile_fails(self):
        c = good()
        self.set_settings(c, '{"currentProfile":"REPLACE_WITH_YOUR_SECURITY_PROFILE_NAME"}')
        self.assertFails(c, 'currentProfile')

    def test_open_libs(self):
        c = good()
        chat(c)['extra_config']['modifier/lua-proxy']['allow_open_libs'] = False
        self.assertFails(c, 'allow_open_libs')

    def test_one_backend_no_op_both_ways(self):
        c = good()
        chat(c)['backend'].append(copy.deepcopy(chat(c)['backend'][0]))
        self.assertFails(c, 'one backend')
        c = good()
        chat(c)['output_encoding'] = 'json'
        self.assertFails(c, 'no-op')
        c = good()
        del chat(c)['backend'][0]['encoding']
        self.assertFails(c, 'no-op')

    def test_input_headers_that_break_the_guard(self):
        for h in ('*', 'Content-Length', 'accept-encoding'):
            c = good()
            chat(c)['input_headers'].append(h)
            self.assertFails(c, h)

    def test_return_error_msg(self):
        c = good()
        c['extra_config']['router']['return_error_msg'] = False
        self.assertFails(c, 'return_error_msg')
        c = good()
        del c['extra_config']['router']
        self.assertFails(c, 'return_error_msg')

    def test_logging_never_at_debug(self):
        c = good()
        c['extra_config']['telemetry/logging']['level'] = 'debug'
        self.assertFails(c, 'DEBUG')
        c = good()
        del c['extra_config']['telemetry/logging']
        self.assertFails(c, 'telemetry/logging')

    def test_no_debug_or_echo_endpoint(self):
        for k in ('debug_endpoint', 'echo_endpoint'):
            c = good()
            c[k] = True
            self.assertFails(c, k)

    def test_a_timeout_long_enough_for_two_scans_and_the_model(self):
        c = good()
        del c['timeout'], chat(c)['timeout']
        self.assertFails(c, 'timeout')
        c = good()
        chat(c)['timeout'] = '5s'
        self.assertFails(c, 'timeout')
        c = good()
        del chat(c)['timeout']
        self.assertEqual(check_config.problems(c, EXEMPT), [], 'the service timeout counts')
        for d, s in (('1m30s', 90), ('500ms', 0.5), ('2h', 7200), ('45s', 45)):
            self.assertEqual(check_config.seconds(d), s)


class Command(unittest.TestCase):
    def run_main(self, c, exempt=('GET /v1/models',)):
        with tempfile.TemporaryDirectory() as d:
            cp, ep = os.path.join(d, 'krakend.json'), os.path.join(d, 'exempt.json')
            with open(cp, 'w') as f:
                json.dump(c, f)
            with open(ep, 'w') as f:
                json.dump({'endpoints': list(exempt)}, f)
            out = io.StringIO()
            with redirect_stdout(out):
                code = check_config.main([cp, '--exempt', ep])
            return code, out.getvalue()

    def test_exit_codes_and_output(self):
        code, out = self.run_main(good())
        self.assertEqual(code, 0)
        self.assertIn('OK: 1 endpoint guarded, 1 exempt', out)
        code, out = self.run_main(good(), exempt=())
        self.assertEqual(code, 1)
        self.assertIn('GET /v1/models: no Prisma AIRS guard', out)

    def test_the_settings_text_never_printed(self):
        c = good()
        chat(c)['extra_config']['modifier/lua-proxy']['post'] = 'prisma_airs.post([==[{"currentProfile":"secret-profile-x"}]==])'
        code, out = self.run_main(c)
        self.assertEqual(code, 1)
        self.assertNotIn('secret-profile-x', out)
        self.assertNotIn('lab-profile', out)


@unittest.skipUnless(shutil.which('krakend'), 'needs krakend on the PATH')
class Example(unittest.TestCase):
    """The example renders offline; KRAKEND_LINT=1 adds --lint, which reads KrakenD's schema from krakend.io."""

    def render(self, d, settings_dir):
        out = os.path.join(d, 'krakend.json')
        env = dict(os.environ, FC_ENABLE='1', FC_SETTINGS=settings_dir,
                   FC_TEMPLATES=os.path.join(ROOT, 'config', 'templates'), FC_OUT=out)
        cmd = ['krakend', 'check', '-t', '-c', os.path.join(ROOT, 'config', 'krakend.tmpl')]
        if os.environ.get('KRAKEND_LINT') == '1':
            cmd.insert(2, '--lint')
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return out

    def check(self, out):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = check_config.main([out, '--exempt', os.path.join(ROOT, 'config', 'settings', 'guard_exempt.json')])
        return code, buf.getvalue().strip().splitlines()

    def test_the_example_fails_only_on_the_profile_to_set(self):
        with tempfile.TemporaryDirectory() as d:
            code, lines = self.check(self.render(d, os.path.join(ROOT, 'config', 'settings')))
            self.assertEqual(code, 1)
            self.assertEqual(len(lines), 1, lines)
            self.assertIn('currentProfile', lines[0])

    def test_the_example_with_a_profile_passes(self):
        with tempfile.TemporaryDirectory() as d:
            sd = os.path.join(d, 'settings')
            shutil.copytree(os.path.join(ROOT, 'config', 'settings'), sd)
            path = os.path.join(sd, 'prisma_airs.json')
            with open(path, encoding='utf-8') as f:
                s = json.load(f)
            s['currentProfile'] = 'my-security-profile'
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(s, f)
            code, lines = self.check(self.render(d, sd))
            self.assertEqual(code, 0, lines)


if __name__ == '__main__':
    unittest.main()
