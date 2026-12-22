"""Settings are read strictly: blank is the default, a value that can't be read is a problem named by its setting, and
reading never raises."""
import unittest

from prisma_airs.settings import DEFAULT_ENDPOINT, SETTING_NAMES, config_message, read_settings

P = {"currentProfile": "example-profile"}


def with_(**kw):
    d = dict(P)
    d.update(kw)
    return d


class Defaults(unittest.TestCase):
    def test_defaults(self):
        s = read_settings(P, key_present=True)
        self.assertIsNone(s.problem)
        self.assertTrue(s.ok)
        self.assertIsNone(s.message)
        self.assertEqual(s.mode, "enforce")
        self.assertFalse(s.fail_open)
        self.assertEqual(s.on_scan_error, "block")
        self.assertEqual(s.max_scan_chars, 100000)
        self.assertTrue(s.trunc_fail_closed)
        self.assertFalse(s.apply_mask)
        self.assertEqual(s.app_name, "Gateway")
        self.assertEqual(s.agent_id, "")
        self.assertEqual(s.agent_version, "")
        self.assertEqual(s.endpoint, "service.api.aisecurity.paloaltonetworks.com")
        self.assertEqual(s.scan_url, "https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request")
        self.assertEqual(s.profile, "example-profile")
        self.assertEqual(s.tool_profile, "example-profile")
        self.assertTrue(s.check_definitions)

    def test_missing_profile(self):
        s = read_settings({}, key_present=True)
        self.assertEqual(s.problem, "currentProfile")
        self.assertFalse(s.ok)
        self.assertEqual(s.message, "Prisma AIRS is not configured correctly, so it refused this request. "
                                    "Check the setting: currentProfile.")

    def test_none_config_is_missing_profile(self):
        self.assertEqual(read_settings(None, key_present=True).problem, "currentProfile")

    def test_blank_profile(self):
        self.assertEqual(read_settings({"currentProfile": "   "}, key_present=True).problem, "currentProfile")

    def test_key_absent(self):
        s = read_settings(P, key_present=False)
        self.assertEqual(s.problem, "PRISMA_AIRS_API_KEY")
        self.assertEqual(s.message, config_message("PRISMA_AIRS_API_KEY"))

    def test_setting_problem_named_before_the_key(self):
        self.assertEqual(read_settings({}, key_present=False).problem, "currentProfile")

    def test_names(self):
        for n in ("currentProfile", "toolProfile", "enforcementMode", "failOpen", "onScanError", "maxScanChars",
                  "truncationFailClosed", "applyDlpMasking", "appName", "agentId", "agentVersion",
                  "prismaAirsEndpoint", "checkToolDefinitions"):
            self.assertIn(n, SETTING_NAMES)


class Values(unittest.TestCase):
    def test_bool_forms(self):
        for v in (True, "true", " TRUE ", "True"):
            self.assertIs(read_settings(with_(failOpen=v), True).fail_open, True, v)
        for v in (False, "false", " FALSE "):
            s = read_settings(with_(failOpen=v), True)
            self.assertIs(s.fail_open, False, v)
            self.assertIsNone(s.problem)
        for v in (None, ""):
            s = read_settings(with_(failOpen=v), True)
            self.assertIs(s.fail_open, False)
            self.assertIsNone(s.problem)
        for bad in (1, 0, "yes", "1", {}, [], 2.5):
            s = read_settings(with_(failOpen=bad), True)
            self.assertEqual(s.problem, "failOpen", bad)
            self.assertIs(s.fail_open, False)

    def test_int_bounds(self):
        self.assertEqual(read_settings(with_(maxScanChars="500"), True).max_scan_chars, 500)
        self.assertEqual(read_settings(with_(maxScanChars=500), True).max_scan_chars, 500)
        self.assertEqual(read_settings(with_(maxScanChars=1), True).max_scan_chars, 1)
        self.assertEqual(read_settings(with_(maxScanChars=2097152), True).max_scan_chars, 2097152)
        for bad in (0, 2097153, "1e3", -1, "-1", "12.5", 12.5, True, "abc", float("nan"), [5]):
            s = read_settings(with_(maxScanChars=bad), True)
            self.assertEqual(s.problem, "maxScanChars", bad)
            self.assertEqual(s.max_scan_chars, 100000)

    def test_enforcement_mode(self):
        self.assertEqual(read_settings(with_(enforcementMode="monitor"), True).mode, "monitor")
        self.assertEqual(read_settings(with_(enforcementMode=" MONITOR "), True).mode, "monitor")
        s = read_settings(with_(enforcementMode="audit"), True)
        self.assertEqual(s.problem, "enforcementMode")
        self.assertEqual(s.mode, "enforce")

    def test_on_scan_error(self):
        self.assertEqual(read_settings(with_(onScanError="ALLOW"), True).on_scan_error, "allow")
        self.assertEqual(read_settings(with_(onScanError="block"), True).on_scan_error, "block")
        self.assertEqual(read_settings(with_(onScanError="maybe"), True).problem, "onScanError")

    def test_endpoint(self):
        s = read_settings(with_(prismaAirsEndpoint="service-de.api.aisecurity.paloaltonetworks.com"), True)
        self.assertIsNone(s.problem)
        self.assertEqual(s.scan_url, "https://service-de.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request")
        self.assertEqual(read_settings(with_(prismaAirsEndpoint="SERVICE.API.AISECURITY.PALOALTONETWORKS.COM"), True).endpoint,
                         DEFAULT_ENDPOINT)
        for region in ("service-in", "service-sg", "service-nl", "service-jp", "service-gb", "service-au", "service-frmod"):
            host = region + ".api.aisecurity.paloaltonetworks.com"
            s = read_settings(with_(prismaAirsEndpoint=host), True)
            self.assertIsNone(s.problem, host)
            self.assertEqual(s.scan_url, "https://" + host + "/v1/scan/sync/request")
        for bad in ("evil.example", "service.api.aisecurity.paloaltonetworks.com.evil.example",
                    "service-frmodx.api.aisecurity.paloaltonetworks.com", "servicefrmod.api.aisecurity.paloaltonetworks.com",
                    "service-de-frmod.api.aisecurity.paloaltonetworks.com",
                    "https://service.api.aisecurity.paloaltonetworks.com", "service.api.aisecurity.paloaltonetworks.com:443",
                    "service-xyz.api.aisecurity.paloaltonetworks.com", "service.api.aisecurity.paloaltonetworks.com/x", {"h": 1},
                    "serviceXapi.aisecurity.paloaltonetworks.com", "service.apiXaisecurity.paloaltonetworks.com",
                    "service.api.aisecurity-paloaltonetworks.com", "service.api.aisecurity.paloaltonetworksXcom"):
            s = read_settings(with_(prismaAirsEndpoint=bad), True)
            self.assertEqual(s.problem, "prismaAirsEndpoint", bad)
            self.assertEqual(s.endpoint, DEFAULT_ENDPOINT)
            self.assertEqual(s.scan_url, "https://" + DEFAULT_ENDPOINT + "/v1/scan/sync/request")

    def test_app_name(self):
        self.assertEqual(read_settings(with_(appName="Billing Team_1.2-x"), True).app_name, "Billing Team_1.2-x")
        for bad in ("a" * 65, "bad/name", ["x"]):
            s = read_settings(with_(appName=bad), True)
            self.assertEqual(s.problem, "appName", bad)
            self.assertEqual(s.app_name, "Gateway")

    def test_agent(self):
        s = read_settings(with_(agentId="agent-7", agentVersion=" 1.2 "), True)
        self.assertEqual((s.agent_id, s.agent_version), ("agent-7", "1.2"))
        self.assertEqual(read_settings(with_(agentId={"a": 1}), True).problem, "agentId")

    def test_profiles(self):
        s = read_settings(with_(currentProfile="  0f5e7c1a-1111-2222-3333-444455556666 ", toolProfile="tools-profile"), True)
        self.assertEqual(s.profile, "0f5e7c1a-1111-2222-3333-444455556666")
        self.assertEqual(s.tool_profile, "tools-profile")
        self.assertEqual(read_settings(with_(toolProfile="  "), True).tool_profile, "example-profile")
        self.assertEqual(read_settings({"currentProfile": {"name": "x"}}, True).problem, "currentProfile")
        self.assertEqual(read_settings(with_(toolProfile=["x"]), True).problem, "toolProfile")
        self.assertEqual(read_settings({"currentProfile": 12345}, True).profile, "12345")

    def test_check_definitions(self):
        self.assertFalse(read_settings(with_(checkToolDefinitions="false"), True).check_definitions)
        self.assertEqual(read_settings(with_(checkToolDefinitions="off"), True).problem, "checkToolDefinitions")

    def test_a_name_that_is_no_setting_is_a_problem(self):
        # The setting meant would silently keep its default. ContextForge adds no names of its own to a plugin's config.
        for name in ("failopen", "toolprofile", "maxScanchars", "type", "_note"):
            s = read_settings({"currentProfile": "p", name: "true"}, True)
            self.assertEqual(s.problem, name + " (no setting has this name)")
            self.assertEqual(s.message, config_message(name + " (no setting has this name)"))
        self.assertEqual(read_settings({"currentprofile": "p"}, True).problem, "currentprofile (no setting has this name)")       # before what it leaves unset
        for name in ("a name with spaces", "4111111111111111", "x" * 65, "note\n", "", 1, None, ("a",), "\u00e9"):
            self.assertEqual(read_settings({"currentProfile": "p", name: "x"}, True).problem, "a name (no setting has this name)", name)

    def test_never_raises(self):
        for cfg in ([], "text", 5, {"currentProfile": None}, {"currentProfile": "p", "maxScanChars": float("inf")},
                    {"currentProfile": "p", "failOpen": object()}):
            s = read_settings(cfg, True)
            self.assertIsInstance(s.problem, str, cfg)

    def test_non_mapping_config(self):
        for cfg in ([], "text", 5):
            self.assertEqual(read_settings(cfg, True).problem, "config")


if __name__ == "__main__":
    unittest.main()
