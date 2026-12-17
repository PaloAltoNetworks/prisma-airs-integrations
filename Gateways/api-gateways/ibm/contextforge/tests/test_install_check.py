"""The install check: run inside the gateway's container, it fails a setup that would leave the gateway unprotected."""
import pathlib
import tempfile
import textwrap
import unittest

from prisma_airs.install_check import check

GOOD_YAML = """
plugins:
  - name: Other
    kind: prisma_airs.plugin.PrismaAIRSPlugin
    hooks: [tool_pre_invoke]
    mode: sequential
    on_error: fail
    priority: 10
    config: {currentProfile: x}
  - name: PrismaAIRS
    kind: plugins.prisma_airs.plugin.PrismaAIRSPlugin
    hooks: [tool_pre_invoke, tool_post_invoke, prompt_pre_fetch, prompt_post_fetch, resource_pre_fetch, resource_post_fetch]
    mode: sequential
    on_error: fail
    priority: 1000
    config:
      currentProfile: "{{ env.PRISMA_AIRS_PROFILE }}"
"""


class InstallCheck(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def write(self, text):
        p = pathlib.Path(self.dir.name) / "prisma-airs.yaml"
        p.write_text(textwrap.dedent(text))
        return str(p)

    def env(self, path, **kw):
        e = {"PLUGINS_ENABLED": "true", "PLUGINS_CONFIG_FILE": path, "PLUGINS_FAIL_ON_PLUGIN_ERROR": "true",
             "PLUGINS_PLUGIN_TIMEOUT": "30", "LLMCHAT_ENABLED": "false", "MCPGATEWAY_A2A_ENABLED": "false",
             "LOG_LEVEL": "WARNING", "PRISMA_AIRS_API_KEY": "k" * 48, "PRISMA_AIRS_PROFILE": "example-profile"}
        e.update(kw)
        return {k: v for k, v in e.items() if v is not None}

    def run_check(self, env):
        lines = []
        code = check(env, lines.append, import_kind=lambda kind: True)
        return code, "\n".join(lines)

    def test_good_setup_passes(self):
        code, out = self.run_check(self.env(self.write(GOOD_YAML)))
        self.assertEqual(code, 0, out)
        self.assertEqual([l for l in out.splitlines() if l.startswith("FAIL")], [])
        self.assertIn("PASS", out)

    def test_key_shown_as_length_only(self):
        code, out = self.run_check(self.env(self.write(GOOD_YAML)))
        self.assertNotIn("k" * 48, out)
        self.assertIn("48 characters", out)

    def test_missing_file_fails(self):
        code, out = self.run_check(self.env(str(pathlib.Path(self.dir.name) / "nope.yaml")))
        self.assertEqual(code, 1)
        self.assertIn("FAIL", out)
        self.assertIn("no plugins", out)

    def test_plugins_off_or_load_failures_tolerated_fail(self):
        p = self.write(GOOD_YAML)
        for key, val in (("PLUGINS_ENABLED", None), ("PLUGINS_ENABLED", "false"), ("PLUGINS_FAIL_ON_PLUGIN_ERROR", None),
                         ("PLUGINS_FAIL_ON_PLUGIN_ERROR", "false"), ("PLUGINS_CONFIG_FILE", None)):
            code, out = self.run_check(self.env(p, **{key: val}))
            self.assertEqual(code, 1, (key, val, out))
            self.assertIn(key, out)

    def test_wrong_mode_on_error_or_priority_fail(self):
        for old, new in (("mode: sequential\n    on_error: fail\n    priority: 1000", "mode: transform\n    on_error: fail\n    priority: 1000"),
                         ("mode: sequential\n    on_error: fail\n    priority: 1000", "mode: sequential\n    on_error: ignore\n    priority: 1000"),
                         ("priority: 1000", "priority: 5")):
            code, out = self.run_check(self.env(self.write(GOOD_YAML.replace(old, new))))
            self.assertEqual(code, 1, (new, out))

    def test_not_listed_fails(self):
        code, out = self.run_check(self.env(self.write("plugins: []\n")))
        self.assertEqual(code, 1)
        self.assertIn("PrismaAIRS", out)

    def test_missing_hook_fails(self):
        for hook, rest in ((", resource_post_fetch]", "]"), (" resource_pre_fetch,", "")):
            code, out = self.run_check(self.env(self.write(GOOD_YAML.replace(hook, rest))))
            self.assertEqual(code, 1, hook)
            self.assertIn("FAIL PrismaAIRS hooks: missing " + hook.strip(" ,]"), out)

    def test_a_name_that_is_no_setting_fails(self):
        code, out = self.run_check(self.env(self.write(GOOD_YAML + "      failopen: true\n")))
        self.assertEqual(code, 1)
        self.assertIn("FAIL PrismaAIRS settings: check the setting failopen (no setting has this name): every call would be refused", out)

    def test_no_key_or_no_profile_fails(self):
        p = self.write(GOOD_YAML)
        code, out = self.run_check(self.env(p, PRISMA_AIRS_API_KEY=None))
        self.assertEqual(code, 1)
        self.assertIn("PRISMA_AIRS_API_KEY", out)
        code, out = self.run_check(self.env(p, PRISMA_AIRS_PROFILE=None))
        self.assertEqual(code, 1)
        self.assertIn("currentProfile", out)

    def test_short_timeout_fails(self):
        code, out = self.run_check(self.env(self.write(GOOD_YAML), PLUGINS_PLUGIN_TIMEOUT="8"))
        self.assertEqual(code, 1)
        self.assertIn("PLUGINS_PLUGIN_TIMEOUT", out)

    def test_gaps_warn_but_pass(self):
        code, out = self.run_check(self.env(self.write(GOOD_YAML), LLMCHAT_ENABLED=None, MCPGATEWAY_A2A_ENABLED=None, LOG_LEVEL=None,
                                            MCPGATEWAY_DIRECT_PROXY_ENABLED="true", MCPGATEWAY_REVERSE_PROXY_ENABLED="true",
                                            MCPGATEWAY_ADMIN_API_ENABLED="true"))
        self.assertEqual(code, 0, out)
        for name in ("LLMCHAT_ENABLED", "MCPGATEWAY_A2A_ENABLED", "LOG_LEVEL", "MCPGATEWAY_DIRECT_PROXY_ENABLED",
                     "MCPGATEWAY_REVERSE_PROXY_ENABLED", "MCPGATEWAY_ADMIN_API_ENABLED"):
            self.assertIn("WARN " + name, out)

    def test_connectivity_test_route(self):
        # Open by default, for registered servers. With registered servers no longer allowed and no host listed,
        # ContextForge refuses every test.
        p = self.write(GOOD_YAML)
        closed = {"GATEWAY_TEST_ALLOW_REGISTERED_ONLY": "false"}
        for env, level in (({}, "WARN"), ({"GATEWAY_TEST_ALLOW_REGISTERED_ONLY": "true"}, "WARN"), (closed, "PASS"),
                           (dict(closed, GATEWAY_TEST_ALLOWED_HOSTS=""), "PASS"), (dict(closed, GATEWAY_TEST_ALLOWED_HOSTS="[]"), "PASS"),
                           (dict(closed, GATEWAY_TEST_ALLOWED_HOSTS='["mcp.example.com"]'), "WARN")):
            code, out = self.run_check(self.env(p, **env))
            self.assertEqual(code, 0, out)
            self.assertIn(level + " connectivity test", out, env)

    def test_a_path_counts_as_closed_only_when_its_setting_says_false(self):
        # ContextForge reads t, y, on and 1 as true as well: any value that isn't one of its words for false is named.
        p = self.write(GOOD_YAML)
        for name in ("LLMCHAT_ENABLED", "MCPGATEWAY_A2A_ENABLED", "MCPGATEWAY_DIRECT_PROXY_ENABLED", "MCPGATEWAY_REVERSE_PROXY_ENABLED",
                     "MCPGATEWAY_ADMIN_API_ENABLED", "GATEWAY_TEST_ALLOW_REGISTERED_ONLY"):
            line = "WARN " + ("connectivity test" if name.startswith("GATEWAY_TEST") else name)
            for v in ("true", "t", "Y", "on", "1", "maybe"):
                self.assertIn(line, self.run_check(self.env(p, **{name: v}))[1], (name, v))
            for v in ("false", "F", "no", "n", "off", "0", " False "):
                self.assertNotIn(line, self.run_check(self.env(p, **{name: v}))[1], (name, v))

    def test_shipped_environment_closes_what_it_can(self):
        env = {}
        for line in (pathlib.Path(__file__).resolve().parents[1] / "config" / "gateway.env.example").read_text().splitlines():
            if line and not line.startswith("#"):
                k, _, v = line.partition("=")
                env[k] = v
        env.update(PLUGINS_CONFIG_FILE=self.write(GOOD_YAML), PRISMA_AIRS_API_KEY="k" * 48, PRISMA_AIRS_PROFILE="example-profile")
        code, out = self.run_check(env)
        self.assertEqual(code, 0, out)
        self.assertEqual([l for l in out.splitlines() if not l.startswith("PASS")], [])

    def test_a_disabled_plugin_does_not_count(self):
        # The gateway never runs it, so it can't change what PrismaAIRS judged, whatever its priority or mode was.
        for prio in ("10", "5000"):
            code, out = self.run_check(self.env(self.write(GOOD_YAML.replace(
                "mode: sequential\n    on_error: fail\n    priority: 10\n", f"mode: disabled\n    on_error: fail\n    priority: {prio}\n"))))
            self.assertEqual(code, 0, out)
        code, out = self.run_check(self.env(self.write(GOOD_YAML.replace("priority: 10\n", "priority: 5000\n", 1))))
        self.assertEqual(code, 1, out)

    def test_a_profile_name_the_templating_rewrites_is_named(self):
        # ContextForge renders the file with HTML escaping: R&D becomes R&amp;D, a profile Prisma AIRS doesn't know.
        p = self.write(GOOD_YAML)
        for name in ("R&D profile", "a<b", "Ada's", 'the "strict" one'):
            code, out = self.run_check(self.env(p, PRISMA_AIRS_PROFILE=name))
            self.assertIn("WARN currentProfile", out, name)
            self.assertNotIn(name, out)
        self.assertNotIn("WARN currentProfile", self.run_check(self.env(p))[1])
        literal = self.write(GOOD_YAML.replace('"{{ env.PRISMA_AIRS_PROFILE }}"', '"R&D profile"'))
        self.assertNotIn("WARN currentProfile", self.run_check(self.env(literal))[1])

    def test_conditions_fail(self):
        # cpex runs a plugin with conditions only for the calls they match: every other call would pass unchecked.
        code, out = self.run_check(self.env(self.write(GOOD_YAML.replace(
            "    priority: 1000\n", "    priority: 1000\n    conditions:\n      - server_ids: [only-this-server]\n"))))
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL PrismaAIRS conditions", out)

    def test_other_plugin_in_transform_mode_fails(self):
        # cpex runs every transform-mode plugin after every sequential one, whatever its priority, and it may still
        # rewrite the payload: PrismaAIRS would not judge what leaves the gateway.
        code, out = self.run_check(self.env(self.write(GOOD_YAML.replace(
            "mode: sequential\n    on_error: fail\n    priority: 10\n", "mode: transform\n    on_error: fail\n    priority: 10\n"))))
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL PrismaAIRS priority", out)
        self.assertIn("Other", out)

    def test_import_failure_fails(self):
        lines = []
        code = check(self.env(self.write(GOOD_YAML)), lines.append, import_kind=lambda kind: False)
        self.assertEqual(code, 1)
        self.assertIn("import", "\n".join(lines))

    def test_shipped_config_passes(self):
        shipped = str(pathlib.Path(__file__).resolve().parents[1] / "config" / "prisma-airs.yaml")
        code, out = self.run_check(self.env(shipped))
        self.assertEqual(code, 0, out)
        code, out = self.run_check(self.env(shipped, PRISMA_AIRS_PROFILE=None))
        self.assertEqual(code, 1)
        self.assertIn("currentProfile", out)

    def test_bad_yaml_fails(self):
        code, out = self.run_check(self.env(self.write("plugins: [\n")))
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
