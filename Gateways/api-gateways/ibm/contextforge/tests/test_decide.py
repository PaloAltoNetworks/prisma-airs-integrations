"""The decision on one judged answer, and the violation each refusal becomes."""
import unittest

from cpex.framework import PluginViolation

from prisma_airs.decide import KEY_MESSAGE, MONITORED, decide, violation
from prisma_airs.scan import Judgement
from prisma_airs.settings import read_settings
from tests.fake_airs import allow_masked, block

S = read_settings({"currentProfile": "p"}, True)
MASKING = read_settings({"currentProfile": "p", "applyDlpMasking": True}, True)
OPEN = read_settings({"currentProfile": "p", "failOpen": True, "onScanError": "allow"}, True)


def j(outcome, body=None, note=""):
    return Judgement(outcome, note, 200 if body is not None else None, body)


class Rules(unittest.TestCase):
    def test_allow_plain(self):
        d = decide(j("allow", {"action": "allow", "category": "benign", "scan_id": "s1"}), side="prompt", settings=S, can_mask=True)
        self.assertEqual((d.outcome, d.kind, d.masked, d.category, d.scan_id), ("allow", "", None, "benign", "s1"))

    def test_allow_with_masked_copy(self):
        b = allow_masked("tool_input", '{"t": "XX"}')
        d = decide(j("allow", b), side="tool_input", settings=S, can_mask=True)
        self.assertEqual((d.outcome, d.masked), ("mask", '{"t": "XX"}'))
        d = decide(j("allow", b), side="tool_input", settings=S, can_mask=False)
        self.assertEqual((d.outcome, d.kind, d.masked), ("block", "block", None))
        self.assertIn("can't be rewritten", d.note)

    def test_masked_copy_of_the_other_side_is_ignored(self):
        b = allow_masked("tool_input", '{"t": "XX"}')
        d = decide(j("allow", b), side="tool_output", settings=S, can_mask=True)
        self.assertEqual(d.outcome, "allow")

    def test_dlp_block_masks_only_with_apply_mask(self):
        b = block({"dlp": True}, side="prompt", masked="XXXX")
        self.assertEqual(decide(j("block", b), side="prompt", settings=MASKING, can_mask=True).outcome, "mask")
        self.assertEqual(decide(j("block", b), side="prompt", settings=MASKING, can_mask=True).masked, "XXXX")
        self.assertEqual(decide(j("block", b), side="prompt", settings=S, can_mask=True).outcome, "block")
        self.assertEqual(decide(j("block", b), side="prompt", settings=MASKING, can_mask=False).outcome, "block")
        nomask = block({"dlp": True}, side="prompt")
        self.assertEqual(decide(j("block", nomask), side="prompt", settings=MASKING, can_mask=True).outcome, "block")

    def test_mixed_detections_never_mask(self):
        b = block({"dlp": True, "injection": True}, side="prompt", masked="XXXX")
        d = decide(j("block", b), side="prompt", settings=MASKING, can_mask=True)
        self.assertEqual((d.outcome, d.detections), ("block", ("prompt.dlp", "prompt.injection")))

    def test_input_only_block_at_output_allows_only_after_allow(self):
        b = block({"dlp": True}, side="tool_input")
        for pre in ("allow", "mask"):
            d = decide(j("block", b), side="tool_output", settings=S, can_mask=True, pre_verdict=pre)
            self.assertEqual((d.outcome, d.via), ("allow", "input-only"), pre)
        self.assertEqual(decide(j("block", b), side="tool_output", settings=S, can_mask=True, pre_verdict=None).outcome, "block")
        self.assertEqual(decide(j("block", b), side="tool_input", settings=S, can_mask=True, pre_verdict="allow").outcome, "block")
        both = block({"dlp": True}, side="tool_input")
        both["tool_detected"]["output_detected"] = {"detection_entries": [{"detections": {"injection": True}}]}
        self.assertEqual(decide(j("block", both), side="tool_output", settings=S, can_mask=True, pre_verdict="allow").outcome, "block")
        none = {"action": "block", "category": "malicious"}
        self.assertEqual(decide(j("block", none), side="tool_output", settings=S, can_mask=True, pre_verdict="allow").outcome, "block")

    def test_fail_open_only_failures(self):
        d = decide(j("failure", note="Prisma AIRS answered HTTP 502"), side="prompt", settings=OPEN, can_mask=True)
        self.assertEqual((d.outcome, d.via), ("allow", "failOpen"))
        self.assertTrue(d.note.startswith("failed open: "))
        self.assertEqual(decide(j("failure"), side="prompt", settings=S, can_mask=True).kind, "failure")

    def test_on_scan_error_only_refused(self):
        d = decide(j("refused", note="Prisma AIRS refused the content (HTTP 413)"), side="prompt", settings=OPEN, can_mask=True)
        self.assertEqual((d.outcome, d.via), ("allow", "onScanError"))
        self.assertEqual(decide(j("refused"), side="prompt", settings=S, can_mask=True).kind, "refused")
        only_ose = read_settings({"currentProfile": "p", "onScanError": "allow"}, True)
        self.assertEqual(decide(j("failure"), side="prompt", settings=only_ose, can_mask=True).kind, "failure")

    def test_own_failure_never_opened(self):
        # A 400 about the scan request's own fields: failOpen is for an outage, and a client can cause this one.
        own = Judgement("failure", "Prisma AIRS refused the scan request's own fields (HTTP 400)", 400, None, own=True)
        for side in ("prompt", "tool_input", "tool_output", "definition"):
            d = decide(own, side=side, settings=OPEN, can_mask=True, pre_verdict="allow")
            self.assertEqual((d.outcome, d.kind, d.via), ("failure", "failure", ""), side)

    def test_config_never_opened(self):
        d = decide(j("config", note="Prisma AIRS rejected the key (HTTP 401)"), side="prompt", settings=OPEN, can_mask=True)
        self.assertEqual((d.outcome, d.kind), ("config", "config"))

    def test_definition_never_masks(self):
        b = allow_masked("tool_output", "[]")
        self.assertEqual(decide(j("allow", b), side="definition", settings=MASKING, can_mask=True).outcome, "block")
        b = block({"dlp": True}, side="tool_output", masked="[]")
        self.assertEqual(decide(j("block", b), side="definition", settings=MASKING, can_mask=True).outcome, "block")


class Monitor(unittest.TestCase):
    def test_names(self):
        self.assertEqual(MONITORED, {"block": "monitored_block", "mask": "mask_not_applied", "failure": "failed_open",
                                     "refused": "gap_unenforced", "config": "config_unenforced"})


class Violations(unittest.TestCase):
    def test_codes_statuses_messages(self):
        cases = {
            ("block", "request"): ("PRISMA_AIRS_BLOCK", 403, -32001, "Request blocked by Prisma AIRS security policy."),
            ("block", "response"): ("PRISMA_AIRS_BLOCK", 403, -32001, "Response blocked by Prisma AIRS security policy."),
            ("refused", "request"): ("PRISMA_AIRS_REFUSED", 403, -32001, "Prisma AIRS could not inspect this request, so it was not forwarded."),
            ("refused", "response"): ("PRISMA_AIRS_REFUSED", 403, -32001, "Prisma AIRS could not inspect this response, so it was withheld."),
            ("failure", "request"): ("PRISMA_AIRS_FAILURE", 500, -32003, "Prisma AIRS could not scan this request, so it was not forwarded."),
            ("failure", "response"): ("PRISMA_AIRS_FAILURE", 500, -32003, "Prisma AIRS could not scan this response, so it was withheld."),
        }
        for (kind, leg), (code, status, mcp, msg) in cases.items():
            v = violation(kind, leg, scan_id="s9")
            self.assertIsInstance(v, PluginViolation)
            self.assertEqual((v.code, v.http_status_code, v.mcp_error_code, v.description), (code, status, mcp, msg), (kind, leg))
            self.assertEqual(v.details, {"kind": kind, "scan_id": "s9"})
            self.assertTrue(v.reason and v.reason != v.description)

    def test_config(self):
        v = violation("config", "request", message="Prisma AIRS is not configured correctly, so it refused this request. Check the setting: currentProfile.")
        self.assertEqual((v.code, v.http_status_code, v.mcp_error_code), ("PRISMA_AIRS_CONFIG", 500, -32003))
        self.assertTrue(v.description.endswith("Check the setting: currentProfile."))
        self.assertEqual(violation("config", "response").description, KEY_MESSAGE)
        self.assertEqual(KEY_MESSAGE, "Prisma AIRS is not configured correctly, so it refused this request. Prisma AIRS rejected the key.")

    def test_message_override(self):
        v = violation("refused", "request", message="This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.")
        self.assertEqual((v.code, v.http_status_code), ("PRISMA_AIRS_REFUSED", 403))
        self.assertEqual(v.description, "This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.")

    def test_never_503(self):
        for kind in ("block", "refused", "failure", "config"):
            for leg in ("request", "response"):
                self.assertNotEqual(violation(kind, leg).http_status_code, 503)


if __name__ == "__main__":
    unittest.main()
