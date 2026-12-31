"""The project check: every API's policy sequence lists the Prisma AIRS steps, in order, around its model call."""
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
sys.path.insert(0, os.path.join(ROOT, 'tools'))


def run(*args):
    return subprocess.run([sys.executable, *args], capture_output=True, text=True)


class Check(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.proj = os.path.join(self.tmp, 'proj')
        path = os.path.join(self.tmp, 'settings.json')
        with open(path, 'w') as f:
            json.dump({'currentProfile': 'p'}, f)
        r = run(BUILD, '--settings', path, '--namespace', 'acme-ai', '--out', self.proj, '--example')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.edit('prisma-airs-key', 'REPLACE_WITH_PRISMA_AIRS_KEY', 'a-key-for-tests')

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def seq_path(self):
        return os.path.join(self.proj, 'chat-sequence.yaml')

    def rewrite(self, old, new):
        with open(self.seq_path()) as f:
            text = f.read()
        self.assertIn(old, text)
        with open(self.seq_path(), 'w') as f:
            f.write(text.replace(old, new))

    def test_the_example_is_protected(self):
        self.assert_clean()

    def test_a_placeholder_key_is_a_warning(self):
        self.edit('prisma-airs-key', 'a-key-for-tests', 'REPLACE_WITH_PRISMA_AIRS_KEY')
        self.assert_warns('prisma-airs-key still holds the placeholder')
        self.edit('prisma-airs-key', 'name: prismaAirsApiKey', 'name: myKey')
        self.assert_fails('prisma-airs-key must set the variable prismaAirsApiKey')

    def test_a_missing_step_fails(self):
        self.rewrite('    - $ref: acme-ai:prisma-airs-reply-guard:1.0\n', '')
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 1)
        self.assertIn('acme-ai:chat-api:1.0: FAIL', r.stdout)
        self.assertIn('prisma-airs-reply-guard', r.stdout)

    def test_steps_out_of_order_fail(self):
        self.rewrite('    - $ref: acme-ai:prisma-airs-request-guard:1.0\n    - $ref: acme-ai:prisma-airs-stop:1.0\n',
                     '    - $ref: acme-ai:prisma-airs-stop:1.0\n    - $ref: acme-ai:prisma-airs-request-guard:1.0\n')
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 1)
        self.assertIn('out of order', r.stdout)

    def test_a_step_after_the_reply_guard_fails(self):
        self.rewrite('    - $ref: acme-ai:prisma-airs-reply-guard:1.0\n',
                     '    - $ref: acme-ai:prisma-airs-reply-guard:1.0\n    - $ref: acme-ai:chat-model:1.0\n')
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 1)
        self.assertIn('must be the last step', r.stdout)

    def test_a_referenced_step_that_is_not_in_the_project_fails(self):
        os.remove(os.path.join(self.proj, 'prisma-airs-stop.yaml'))
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 1)
        self.assertIn('not in the project', r.stdout)

    def test_an_api_without_a_sequence_fails(self):
        with open(os.path.join(self.proj, 'other-api.yaml'), 'w') as f:
            f.write('kind: API\napiVersion: api.ibm.com/v1\nmetadata:\n  name: other-api\n  namespace: acme-ai\n  version: "1.0"\n'
                    'spec:\n  api-spec:\n    $path: chat-openapi.yaml\n')
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 1)
        self.assertIn('acme-ai:other-api:1.0: FAIL', r.stdout)

    def test_an_ai_policy_model_step_is_untested(self):
        with open(os.path.join(self.proj, 'chat-model.yaml')) as f:
            text = f.read()
        with open(os.path.join(self.proj, 'chat-model.yaml'), 'w') as f:
            f.write(text.replace('kind: Invoke', 'kind: InvokeOpenAIChatCompletions'))
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn('WARN', r.stdout)
        self.assertIn('not tested', r.stdout)
        # No setting turns masking off: an allow that carries a masked copy always rewrites request.body, so the WARN can't
        # say masking stays off. It says what decides whether the mask holds.
        self.assertNotIn('masking stays off', r.stdout)
        self.assertIn('a masked prompt reaches the model only if this policy sends the rewritten request body', r.stdout)

    def test_products_and_plans_are_read_and_left_alone(self):
        # A project that a catalog takes holds at least one product and one plan: they are resources like any other, and
        # only an API is checked.
        self.assertTrue(os.path.exists(os.path.join(self.proj, 'chat-product.yaml')))
        head = 'apiVersion: api.ibm.com/v1\nmetadata:\n  name: %s\n  namespace: acme-ai\n  version: "1.0"\n  tags: []\n'
        self.write('gold-plan.yaml', 'kind: Plan\n' + head % 'gold-plan' +
                   'spec:\n  termsOfService: ""\n  qos:\n    withQuota:\n      perHour:\n        - $ref: acme-ai:hourly-limit:1.0\n'
                   '  extensions:\n    dp-nano-gateway:\n      apiVersion: api.ibm.com/v1\n      spec:\n        isApprovalRequired: true\n')
        self.write('second-product.yaml', 'kind: Product\n' + head % 'second-product' +
                   'spec:\n  info:\n    summary: "Chat: two plans"\n    contact:\n      name: API owner\n  apis:\n    - $ref: acme-ai:chat-api:1.0\n'
                   '  plans:\n    - $ref: acme-ai:chat-plan:1.0\n    - $ref: acme-ai:gold-plan:1.0\n'
                   '  extensions:\n    portal-config:\n      apiVersion: api.ibm.com/v1\n      spec:\n        visibility:\n'
                   '          view:\n            type: public\n            enabled: true\n          subscribe:\n            type: authenticated\n')
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.strip(), 'acme-ai:chat-api:1.0: protected', 'one line per API, none for a product or a plan')
        os.remove(os.path.join(self.proj, 'chat-api.yaml'))
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 2, 'products and plans with no API are not a pass')
        self.assertIn('no API found', r.stdout)

    def test_files_it_cannot_read_are_never_a_pass(self):
        for bad in ('kind: API\n\tmetadata: {}\n', 'kind: API\nmetadata: {name: x, namespace: y}\n', 'kind: &a API\n', 'kind: [API, x\n'):
            with open(os.path.join(self.proj, 'odd.yaml'), 'w') as f:
                f.write(bad)
            r = run(CHECK, self.proj)
            self.assertEqual(r.returncode, 2, bad)
            self.assertIn('odd.yaml', r.stdout + r.stderr)

    def write(self, name, text):
        with open(os.path.join(self.proj, name), 'wb') as f:
            f.write(text.encode('utf-8') if isinstance(text, str) else text)

    def test_a_file_with_a_byte_order_mark_is_read(self):
        # Windows editors write a UTF-8 byte order mark; YAML readers, IBM's CLI among them, skip it. Read as part of the
        # first key, it would hide the API from the check.
        self.write('raw-sequence.yaml', 'kind: FreeFlowPolicySequence\napiVersion: api.ibm.com/v1\nmetadata:\n  name: raw-sequence\n'
                   '  namespace: acme-ai\n  version: "1.0"\nspec:\n  main:\n    - $ref: acme-ai:chat-model:1.0\n')
        self.write('raw-api.yaml', b'\xef\xbb\xbf' + 'kind: API\napiVersion: api.ibm.com/v1\nmetadata:\n  name: raw-api\n'
                   '  namespace: acme-ai\n  version: "1.0"\nspec:\n  api-spec:\n    $path: chat-openapi.yaml\n  policy-sequence:\n'
                   '    - $ref: acme-ai:raw-sequence:1.0\n'.encode('utf-8'))
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn('acme-ai:raw-api:1.0: FAIL', r.stdout)
        self.assertIn('acme-ai:chat-api:1.0: protected', r.stdout)

    def test_every_file_with_a_byte_order_mark(self):
        for n in os.listdir(self.proj):
            with open(os.path.join(self.proj, n), 'rb') as f:
                data = f.read()
            self.write(n, b'\xef\xbb\xbf' + data)
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn('acme-ai:chat-api:1.0: protected', r.stdout)

    def test_a_document_that_is_not_a_resource_is_never_skipped(self):
        for bad in ('apiVersion: api.ibm.com/v1\nmetadata:\n  name: odd\n', 'Kind: API\nmetadata:\n  name: odd\n',
                    '- kind: API\n- kind: API\n', 'just text\n', 'kind: Set\n---\nmetadata:\n  name: odd\n'):
            self.write('odd.yaml', bad)
            r = run(CHECK, self.proj)
            self.assertEqual(r.returncode, 2, bad)
            self.assertIn('odd.yaml: CANNOT READ', r.stdout, bad)

    def test_a_reader_crash_is_cannot_read(self):
        # A sequence item written as a bare dash, its mapping on the next line, is YAML this reader trips on. Anything it
        # trips on is a file it can't read: exit 2, never a pass.
        self.rewrite('    - $ref: acme-ai:prisma-airs-key:1.0\n', '    -\n      $ref: acme-ai:prisma-airs-key:1.0\n')
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn('chat-sequence.yaml: CANNOT READ', r.stdout)
        self.assertNotIn('Traceback', r.stderr)

    def edit(self, name, old, new):
        path = os.path.join(self.proj, name + '.yaml')
        with open(path) as f:
            text = f.read()
        self.assertIn(old, text, name)
        with open(path, 'w') as f:
            f.write(text.replace(old, new, 1))

    def assert_fails(self, *words):
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn('acme-ai:chat-api:1.0: FAIL', r.stdout)
        for w in words:
            self.assertIn(w, r.stdout)
        return r

    def assert_warns(self, *words):
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('acme-ai:chat-api:1.0: protected (WARN: ', r.stdout)
        for w in words:
            self.assertIn(w, r.stdout)
        return r

    def assert_clean(self):
        r = run(CHECK, self.proj)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, 'acme-ai:chat-api:1.0: protected'), r.stdout + r.stderr)

    def res(self, kind, name, spec):
        self.write(name + '.yaml', 'kind: %s\napiVersion: api.ibm.com/v1\nmetadata:\n  name: %s\n  namespace: acme-ai\n  version: "1.0"\nspec:\n%s\n'
                   % (kind, name, spec))

    def put(self, step, before=None, after=None):
        """Lists step in the example's main list, before or after another one."""
        line, new = '    - $ref: acme-ai:%s:1.0\n' % (before or after), '    - $ref: acme-ai:%s:1.0\n' % step
        self.rewrite(line, new + line if before else line + new)

    def each(self, cases, check):
        """check(case) on a copy of the project as it is now, for every case; it is as it was afterwards."""
        keep = os.path.join(self.tmp, 'keep')
        shutil.copytree(self.proj, keep)
        for case in cases:
            with self.subTest(case=str(case)[:120]):
                check(case)
            shutil.rmtree(self.proj)
            shutil.copytree(keep, self.proj)
        shutil.rmtree(keep)

    # Steps present in name only are no protection: the check looks inside the guards, the stop step and the sequence's
    # error and finally lists, and at everything that runs before the stop step.
    def test_a_guard_that_runs_the_wrong_step_fails(self):
        self.edit('prisma-airs-reply-guard', 'acme-ai:prisma-airs-reply:1.0', 'acme-ai:prisma-airs-request:1.0')
        self.assert_fails('prisma-airs-reply-guard', 'prisma-airs-reply')

    def test_a_request_guard_that_runs_no_lua_step_fails(self):
        self.edit('prisma-airs-request-guard', 'acme-ai:prisma-airs-request:1.0', 'acme-ai:prisma-airs-key:1.0')
        self.assert_fails('prisma-airs-request-guard')

    def test_a_guard_whose_catch_does_not_stop_the_call_fails(self):
        self.edit('prisma-airs-request-guard', 'acme-ai:prisma-airs-backstop:1.0', 'acme-ai:prisma-airs-key:1.0')
        self.assert_fails('prisma-airs-request-guard', 'catch')

    def test_a_guard_that_catches_only_some_errors_fails(self):
        self.edit('prisma-airs-reply-guard', '  catch:\n    - execute:', '  catch:\n    - errors:\n        - LuaScriptError\n      execute:')
        self.assert_fails('prisma-airs-reply-guard', 'catch')

    def test_a_guard_with_a_finally_that_reaches_a_backend_fails(self):
        with open(os.path.join(self.proj, 'prisma-airs-request-guard.yaml'), 'a') as f:
            f.write('  finally:\n    - $ref: acme-ai:chat-model:1.0\n')
        self.assert_fails('prisma-airs-request-guard', 'finally')

    def test_a_stop_step_that_does_not_return_fails(self):
        self.edit('prisma-airs-stop', 'acme-ai:prisma-airs-return:1.0', 'acme-ai:prisma-airs-key:1.0')
        self.assert_fails('prisma-airs-stop', 'Return')

    MARK = "condition: \"$header('response', 'x-airs-blocked') = 'true'\""

    def test_a_stop_step_that_tests_something_else_fails(self):
        # Any other condition may be one that never stops a refused call, and this check can't work out which.
        def check(cond):
            self.edit('prisma-airs-stop', self.MARK, 'condition: ' + json.dumps(cond))
            self.assert_fails('prisma-airs-stop must test exactly the mark')
        self.each(["$header('response', 'x-something-else') = 'true'", "$header('response', 'x-airs-blocked') = 'false'",
                   "$header('request', 'x-airs-blocked') = 'true'", "false and $header('response', 'x-airs-blocked') = 'true'",
                   "$header('response', 'x-airs-blocked') = 'true' and $variable('prismaAirsStop') = 'no'", "$variable('prismaAirsStop')", '',
                   "$header('resp onse', 'x-airs-blocked') = 'true'", "$header('response', 'x-airs-blocked') = 'tr ue'", "$header('response', \"x-airs-blocked') = 'true'"], check)

    def test_the_two_marks_the_request_step_leaves(self):
        def check(cond):
            self.edit('prisma-airs-stop', self.MARK, 'condition: ' + json.dumps(cond))
            self.assert_clean()
        self.each(["$variable('prismaAirsStop') = 'true'", "$header('response','x-airs-blocked')='true'", '$header("response", "x-airs-blocked") = "true"'], check)

    def test_a_stop_step_must_return_to_the_top(self):
        def check(case):
            self.edit(*case)
            self.assert_fails('prisma-airs-stop')
        self.each([('prisma-airs-return', 'level: -1', 'level: 0'), ('prisma-airs-return', 'level: -1', 'level: 1'), ('prisma-airs-return', 'level: -1', 'levels: -1'),
                   ('prisma-airs-return', 'level: -1', 'level: -1\n  condition: "false"'),
                   ('prisma-airs-stop', '    - $ref: acme-ai:prisma-airs-return:1.0\n', '    - $ref: acme-ai:chat-model:1.0\n    - $ref: acme-ai:prisma-airs-return:1.0\n'),
                   ('prisma-airs-stop', '    - $ref: acme-ai:prisma-airs-return:1.0\n', '    - $ref: acme-ai:prisma-airs-return:1.0\n  else:\n    - $ref: acme-ai:chat-model:1.0\n')],
                  check)

    def test_nothing_runs_between_the_request_guard_and_the_stop_step(self):
        # A step there could remove the mark of a refused call, or change the request after it was scanned.
        def check(case):
            self.res(case[0], 'between', case[1])
            self.put('between', before='prisma-airs-stop')
            self.assert_fails('acme-ai:between:1.0 runs between prisma-airs-request-guard and prisma-airs-stop')
        self.each([('Remove', '  message:\n    messageName: response\n    headers:\n      - x-airs-blocked'),
                   ('LuaScript', "  source: |-\n    context:get_message('request').body:write('{}')"),
                   ('Transform', '  messageBody:\n    messageName: request\n    jsonataTransforms:\n      - capture: "$"\n        transform: "$"'),
                   ('Set', '  variable:\n    name: prismaAirsStop\n    value: "no"\n  valueType: plain')], check)

    def test_a_guard_must_be_what_the_build_writes(self):
        def check(case):
            name, old, new = case
            self.edit(name, old, new)
            self.assert_fails(name)
        run_step = '  execute:\n    - $ref: acme-ai:prisma-airs-request:1.0\n'
        self.each([('prisma-airs-request-guard', run_step, run_step + '  finally:\n    - $ref: acme-ai:prisma-airs-key:1.0\n'),
                   ('prisma-airs-request-guard', run_step, run_step + '  when: "false"\n'),
                   ('prisma-airs-request-guard', run_step, run_step + '    - $ref: acme-ai:prisma-airs-key:1.0\n'),
                   ('prisma-airs-reply-guard', '  catch:\n    - execute:', '  catch:\n    - errors: []\n      execute:'),
                   ('prisma-airs-reply-guard', '        - $ref: acme-ai:prisma-airs-backstop:1.0\n',
                    '        - $ref: acme-ai:prisma-airs-backstop:1.0\n    - execute:\n        - $ref: acme-ai:prisma-airs-key:1.0\n')], check)

    def test_the_backstop_must_be_what_the_build_writes(self):
        def check(case):
            self.edit('prisma-airs-backstop', *case)
            self.assert_fails('prisma-airs-request-guard', 'prisma-airs-reply-guard', 'prisma-airs-backstop')
        self.each([('status: 503', 'status: 200'), ('could not complete its check', 'is off'), ('messageType: plain', 'messageType: jsonata')], check)

    def test_the_lua_steps_scan_through_the_prisma_airs_invoke(self):
        def check(case):
            self.edit(*case)
            self.assert_fails('prisma-airs-request', 'prisma-airs-scan')
        url = 'https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request'
        self.each([('prisma-airs-request', '      $ref: acme-ai:prisma-airs-scan:1.0', '      $ref: acme-ai:chat-model:1.0'),
                   ('prisma-airs-scan', url, 'https://scan.example.com/v1/scan/sync/request'), ('prisma-airs-scan', url, 'http' + url[5:]),
                   ('prisma-airs-scan', url, json.dumps(url + '\n')),
                   ('prisma-airs-scan', 'output: prismaAirsScanResponse', 'output: other'), ('prisma-airs-scan', 'verb: POST', 'verb: GET'),
                   ('prisma-airs-scan', '  input: prismaAirsScanRequest', '  cache:\n    scope:\n      narrowScope: {}\n  input: prismaAirsScanRequest')], check)
        for host in ('service-de', 'service-frmod'):
            self.edit('prisma-airs-scan', 'https://service.', 'https://%s.' % host)
            self.assert_clean()
            self.edit('prisma-airs-scan', 'https://%s.' % host, 'https://service.')

    def test_lua_code_that_is_not_this_packages_is_a_warning(self):
        def check(case):
            self.edit('prisma-airs-reply', *case)
            self.assert_warns("prisma-airs-reply holds Lua code that is not this package's")
        last = '    steps.reply(context, settings, core)'
        self.each([(last, "    error('a test')\n" + last), (last, last + '\n    core = nil'), (last, '    steps.request(context, settings, core)'),
                   ('    local core = (function()\n', '    do return end\n    local core = (function()\n'),
                   ('    local core = (function()\n', '    --[[\n    local core = (function()\n'), ("    M.MAX_VALUES = 100000", "    M.MAX_VALUES = 5"),
                   ('      currentProfile = "p",', '      currentProfile = os.exit(),')], check)

    def test_security_and_monitoring_entries_are_read(self):
        self.res('Authenticate', 'auth', '  operation:\n    jwt:\n      providers:\n        - p')
        self.res('Log', 'log', '  logRequestPayload: false')
        self.res('LuaScript', 'lua', "  source: |-\n    context:set('x', 'y')")
        def entry(name, ref):
            self.rewrite('spec:\n  main:\n', 'spec:\n  %s:\n    $ref: acme-ai:%s:1.0\n  main:\n' % (name, ref))
        def check(case):
            entry(*case[:2])
            if case[2] == 'clean':
                self.assert_clean()
            elif case[2] == 'warn':
                self.assert_warns('its %s entry runs acme-ai:%s:1.0' % case[:2])
            else:
                self.assert_fails('its %s entry' % case[0], case[2])
        self.each([('security', 'auth', 'clean'), ('monitoring', 'log', 'clean'), ('security', 'lua', 'warn'), ('monitoring', 'lua', 'warn'),
                   ('security', 'chat-model', 'chat-model'), ('monitoring', 'chat-model', 'chat-model'), ('security', 'gone', 'not in the project')], check)

    def test_error_and_finally_lists_are_read_in_any_shape(self):
        def check(text):
            with open(self.seq_path(), 'a') as f:
                f.write(text)
            self.assert_fails('chat-model')
        ref = '$ref: acme-ai:chat-model:1.0\n'
        self.each(['  error:\n    - ' + ref, '  error:\n    execute:\n      - ' + ref, '  finally:\n    execute:\n      - ' + ref,
                   '  catch:\n    - execute:\n        - ' + ref], check)

    def test_an_error_list_that_does_not_throw_is_a_warning(self):
        # An error that is handled without a Throw, the guard's own among them, may leave the model's reply in place.
        self.res('Set', 'note', '  variable:\n    name: x\n    value: y\n  valueType: plain')
        self.res('Throw', 'again', '  error: CustomError')
        def check(case):
            with open(self.seq_path(), 'a') as f:
                f.write('  error:\n    - errorType:\n        - CustomError\n      execute:\n' + ''.join('        - $ref: acme-ai:%s:1.0\n' % n for n in case))
            if 'again' in case:
                self.assert_clean()
            else:
                self.assert_warns('its error list')
        self.each([('note',), ('note', 'again'), ('again',)], check)

    def test_an_entry_it_does_not_know_is_never_a_clean_pass(self):
        def check(text):
            with open(self.seq_path(), 'a') as f:
                f.write(text)
            self.assert_warns("an entry this check doesn't know: ")
        self.each(['  options:\n    skip: true\n', '  catch:\n    - execute:\n        - $ref: acme-ai:prisma-airs-backstop:1.0\n'], check)
        self.rewrite('    - $ref: acme-ai:prisma-airs-stop:1.0\n', '    - $ref: acme-ai:prisma-airs-stop:1.0\n      enabled: false\n')
        self.assert_fails('holds more than a $ref')

    def test_a_step_listed_twice_fails(self):
        self.put('prisma-airs-request-guard', after='chat-model')
        self.assert_fails('prisma-airs-request-guard is listed twice')

    def test_a_return_before_the_reply_guard_fails(self):
        # It can end the call before the reply is scanned.
        ret = '    - $ref: acme-ai:prisma-airs-return:1.0'
        cases = [('Return', '  level: -1'), ('If', '  condition: "true"\n  execute:\n' + ret), ('Try', '  execute:\n' + ret),
                 ('Switch', '  cases:\n    - condition: "true"\n      execute:\n        - $ref: acme-ai:prisma-airs-return:1.0'),
                 ('Switch', '  cases:\n    - condition: "true"\n      execute:\n        - $ref: acme-ai:prisma-airs-key:1.0\n  otherwise:\n' + ret)]
        def check(case):
            self.res(case[0], 'early', case[1])
            self.put('early', after='chat-model')
            self.assert_fails('acme-ai:early:1.0 can end the call before prisma-airs-reply-guard')
        self.each(cases, check)
        self.res('If', 'early', '  condition: "true"\n  execute:\n    - $ref: acme-ai:chat-model:1.0\n' + ret)
        self.rewrite('    - $ref: acme-ai:chat-model:1.0\n', '    - $ref: acme-ai:early:1.0\n')
        self.assert_fails('acme-ai:early:1.0 can end the call before prisma-airs-reply-guard')

    def test_the_model_call_takes_the_scanned_request(self):
        def check(case):
            self.edit('chat-model', 'spec:\n', 'spec:\n' + case[0])
            if case[1]:
                self.assert_fails('acme-ai:chat-model:1.0', case[1])
            else:
                self.assert_clean()
        self.each([('  input: request\n  output: response\n', None), ('  input: rawCopy\n', 'sends the message rawCopy'),
                   ('  output: modelReply\n', 'writes the message modelReply')], check)
        self.edit('chat-model', 'kind: Invoke', 'kind: InvokeOpenAiChatCompletions')
        self.edit('chat-model', 'spec:\n', 'spec:\n  inputMessage: rawCopy\n')
        self.assert_fails('sends the message rawCopy')

    def test_another_call_beside_the_model_is_a_warning(self):
        self.res('Invoke', 'audit', '  input: request\n  output: auditAnswer\n  endpoint:\n    http:\n      verb: POST\n      target:\n        url: https://audit.example.com')
        self.put('audit', before='chat-model')
        self.assert_warns('acme-ai:audit:1.0 writes the message auditAnswer')

    def test_no_call_to_the_model_fails(self):
        self.res('Set', 'note', '  variable:\n    name: x\n    value: y\n  valueType: plain')
        self.rewrite('    - $ref: acme-ai:chat-model:1.0\n', '    - $ref: acme-ai:note:1.0\n')
        self.assert_fails('no call to the model between prisma-airs-stop and prisma-airs-reply-guard')

    def test_a_step_it_does_not_know_before_the_scan_is_a_warning(self):
        self.res('TokenExchange', 'exchange', '  x: y')
        self.put('exchange', before='prisma-airs-key')
        self.assert_warns('acme-ai:exchange:1.0 (TokenExchange)')

    def test_two_resources_with_one_name_fail(self):
        # Which of the two IBM's tools take is not this check's to guess.
        os.makedirs(os.path.join(self.proj, 'copy'))
        with open(self.seq_path()) as f:
            text = f.read()
        self.write('copy/chat-sequence.yaml', text.split('  main:\n')[0] + '  main:\n    - $ref: acme-ai:chat-model:1.0\n')
        r = self.assert_fails('acme-ai:chat-sequence:1.0: FAIL: two resources have this name (chat-sequence.yaml, ' + os.path.join('copy', 'chat-sequence.yaml') + ')')
        self.assertNotIn(': protected', r.stdout)
        os.remove(os.path.join(self.proj, 'copy', 'chat-sequence.yaml'))
        self.res('Set', 'spare', '  variable:\n    name: x\n    value: y\n  valueType: plain')
        shutil.copy(os.path.join(self.proj, 'spare.yaml'), os.path.join(self.proj, 'copy', 'spare.yaml'))
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 1, 'two of a resource no API uses: ' + r.stdout)
        self.assertIn('acme-ai:spare:1.0: FAIL: two resources have this name', r.stdout)
        os.remove(os.path.join(self.proj, 'copy', 'spare.yaml'))
        shutil.copy(os.path.join(self.proj, 'chat-api.yaml'), os.path.join(self.proj, 'copy', 'chat-api.yaml'))
        r = self.assert_fails('two resources have this name')
        self.assertNotIn(': protected', r.stdout)
        os.remove(os.path.join(self.proj, 'copy', 'chat-api.yaml'))
        self.res('Throw', 'chat-model', '  error: CustomError')         # a file of its own: chat-model.yaml is replaced
        self.res('Invoke', 'x', '  endpoint: {}')
        os.rename(os.path.join(self.proj, 'x.yaml'), os.path.join(self.proj, 'copy', 'x.yaml'))
        self.edit(os.path.join('copy', 'x'), 'name: x', 'name: chat-model')
        self.assert_fails('acme-ai:chat-model:1.0: FAIL: two resources have this name')      # of two kinds

    def test_a_product_may_have_its_apis_name(self):
        self.edit('chat-product', 'name: chat-product', 'name: chat-api')
        self.edit('chat-plan', 'name: chat-plan', 'name: chat-sequence')
        self.assert_clean()

    def test_an_openapi_description_is_not_parsed(self):
        # It holds no step, and ordinary OpenAPI files use YAML this reader does not read.
        path = os.path.join(self.proj, 'chat-openapi.yaml')
        with open(path) as f:
            text = f.read()
        odd = ('security: [{apiKey: []}]\nx-example: {role: user, content: hi}\ncomponents:\n  schemas:\n    Thing:\n      description: a text that\n'
               '        goes on\n      properties:\n        kind:\n          type: string\n')
        def check(new):
            self.write('chat-openapi.yaml', new)
            self.assert_clean()
        self.each([text + odd, odd + text, '---\n# a comment\n' + text + odd, json.dumps({'openapi': '3.0.3', 'kind-of': {'a': [1]}}), b'\xff\xfe', 'info: {title: x}\n'], check)
        self.write('old-openapi.yml', text + odd)
        self.assert_clean()                                 # one no API names
        def bad(new):
            self.write('chat-openapi.yaml', new)
            r = run(CHECK, self.proj)
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertIn('chat-openapi.yaml: CANNOT READ', r.stdout)
        os.remove(os.path.join(self.proj, 'old-openapi.yml'))
        self.each([text + odd + '---\nkind: API\nx: {a: b}\n', text + odd + 'kind: API\n', json.dumps({'openapi': '3.0.3', 'kind': 'API'}),
                   '  kind: API\n  metadata: {name: x}\n', '{openapi: 3.0.3, kind: API}\n'], bad)

    def test_a_file_with_windows_line_ends_or_a_capital_extension_is_read(self):
        for n in os.listdir(self.proj):
            with open(os.path.join(self.proj, n), 'rb') as f:
                data = f.read()
            self.write(n, data.replace(b'\n', b'\r\n'))
        self.assert_clean()
        os.rename(os.path.join(self.proj, 'chat-api.yaml'), os.path.join(self.proj, 'chat-api.YAML'))
        self.assert_clean()

    def test_an_error_or_finally_list_that_reaches_the_model_fails(self):
        with open(self.seq_path(), 'a') as f:
            f.write('  error:\n    - errorType:\n        - ConnectionError\n        - TimeoutError\n      execute:\n'
                    '        - $ref: acme-ai:chat-model:1.0\n')
        self.assert_fails('error list', 'chat-model')
        self.setUp()
        with open(self.seq_path(), 'a') as f:
            f.write('  finally:\n    - $ref: acme-ai:chat-model:1.0\n')
        self.assert_fails('finally list', 'chat-model')

    def test_a_model_call_before_the_stop_step_fails(self):
        self.rewrite('    - $ref: acme-ai:prisma-airs-key:1.0\n', '    - $ref: acme-ai:chat-model:1.0\n    - $ref: acme-ai:prisma-airs-key:1.0\n')
        self.assert_fails('before prisma-airs-stop', 'chat-model')
        self.setUp()
        self.rewrite('    - $ref: acme-ai:prisma-airs-stop:1.0\n', '    - $ref: acme-ai:chat-model:1.0\n    - $ref: acme-ai:prisma-airs-stop:1.0\n')
        self.assert_fails('before prisma-airs-stop', 'chat-model')

    def test_a_model_call_nested_before_the_stop_step_fails(self):
        self.write('pre-if.yaml', 'kind: If\napiVersion: api.ibm.com/v1\nmetadata:\n  name: pre-if\n  namespace: acme-ai\n'
                   '  version: "1.0"\nspec:\n  condition: "true"\n  execute:\n    - $ref: acme-ai:chat-model:1.0\n')
        self.write('pre-lua.yaml', 'kind: LuaScript\napiVersion: api.ibm.com/v1\nmetadata:\n  name: pre-lua\n  namespace: acme-ai\n'
                   '  version: "1.0"\nspec:\n  source: |-\n    context:run_action("m")\n  actions:\n    m:\n'
                   '      $ref: acme-ai:chat-model:1.0\n')
        for step in ('pre-if', 'pre-lua'):
            self.rewrite('    - $ref: acme-ai:prisma-airs-key:1.0\n', '    - $ref: acme-ai:%s:1.0\n    - $ref: acme-ai:prisma-airs-key:1.0\n' % step)
            self.assert_fails('before prisma-airs-stop', step)
            self.rewrite('    - $ref: acme-ai:%s:1.0\n' % step, '')

    def test_harmless_steps_before_the_stop_step_pass(self):
        self.write('pre-set.yaml', 'kind: Set\napiVersion: api.ibm.com/v1\nmetadata:\n  name: pre-set\n  namespace: acme-ai\n'
                   '  version: "1.0"\nspec:\n  variable:\n    name: x\n    value: y\n  valueType: plain\n')
        self.write('pre-lua.yaml', 'kind: LuaScript\napiVersion: api.ibm.com/v1\nmetadata:\n  name: pre-lua\n  namespace: acme-ai\n'
                   '  version: "1.0"\nspec:\n  source: |-\n    context:set("y", "1")\n')
        self.rewrite('    - $ref: acme-ai:prisma-airs-key:1.0\n',
                     '    - $ref: acme-ai:pre-set:1.0\n    - $ref: acme-ai:pre-lua:1.0\n    - $ref: acme-ai:prisma-airs-key:1.0\n')
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn('acme-ai:chat-api:1.0: protected', r.stdout)

    def test_a_monitor_build_is_protected_with_a_warning(self):
        shutil.rmtree(self.proj)
        path = os.path.join(self.tmp, 'settings.json')
        with open(path, 'w') as f:
            json.dump({'currentProfile': 'p', 'enforcementMode': 'monitor'}, f)
        r = run(BUILD, '--settings', path, '--namespace', 'acme-ai', '--out', self.proj, '--example')
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn('acme-ai:chat-api:1.0: protected (WARN', r.stdout)
        self.assertIn('monitor mode: step failures pass', r.stdout)

    def test_a_folder_with_no_api_is_never_a_pass(self):
        # The wrong folder (an empty one, or the steps built without --example) is reported, with exit code 2.
        empty = os.path.join(self.tmp, 'empty')
        os.makedirs(empty)
        steps_only = os.path.join(self.tmp, 'steps-only')
        path = os.path.join(self.tmp, 'settings.json')
        self.assertEqual(run(BUILD, '--settings', path, '--namespace', 'acme-ai', '--out', steps_only).returncode, 0)
        for folder in (empty, steps_only):
            r = run(CHECK, folder)
            self.assertEqual(r.returncode, 2, folder + ': ' + r.stdout + r.stderr)
            self.assertIn('no API found', r.stdout + r.stderr)
        os.remove(os.path.join(self.proj, 'chat-api.yaml'))
        r = run(CHECK, self.proj)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn('no API found', r.stdout)

    def test_reader(self):
        import check_project as cp
        doc = cp.read_yaml('a: 1\nb:\n  - x\n  - $ref: n:s:1.0\nc: "q: d"\ne: |-\n  line 1\n  line 2\nf: []\ng: {}\nh: \'it\'\'s\'\n# c\n')
        self.assertEqual(doc, [{'a': '1', 'b': ['x', {'$ref': 'n:s:1.0'}], 'c': 'q: d', 'e': 'line 1\nline 2', 'f': [], 'g': {}, 'h': "it's"}])
        self.assertEqual(cp.read_yaml('kind: X\n---\nkind: Y\n'), [{'kind': 'X'}, {'kind': 'Y'}])
        self.assertEqual(cp.read_yaml('tags: [a, "b"]\n'), [{'tags': ['a', 'b']}])


if __name__ == '__main__':
    unittest.main()
