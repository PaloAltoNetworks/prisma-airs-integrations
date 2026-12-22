"""The scan request, its limits, the call, and the verdict."""
import asyncio
import time
import unittest
from unittest import mock

import httpx

from prisma_airs.scan import Answer, SCAN_TIMEOUT_S, detections, judge, masked_copy, post_scan, scan_body
from prisma_airs.settings import read_settings
from tests.fake_airs import FakeAirs, allow_masked, block

URL = "https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request"


def run(c):
    return asyncio.run(c)


class ScanBody(unittest.TestCase):
    def test_profile_uuid_vs_name(self):
        b = scan_body({"prompt": "x"}, profile="0F5E7C1A-1111-2222-3333-444455556666", app_name="Gateway",
                      app_user="u@example.com", agent_id="", agent_version="", tr_id="")
        self.assertEqual(b["ai_profile"], {"profile_id": "0f5e7c1a-1111-2222-3333-444455556666"})
        b = scan_body({"prompt": "x"}, profile="example-profile", app_name="Gateway", app_user="", agent_id="",
                      agent_version="", tr_id="")
        self.assertEqual(b["ai_profile"], {"profile_name": "example-profile"})
        self.assertEqual(b["contents"], [{"prompt": "x"}])
        self.assertEqual(b["metadata"], {"app_name": "ContextForge-Gateway", "app_user": "contextforge", "ai_model": "unknown"})
        self.assertNotIn("tr_id", b)

    def test_tr_id_and_agent_meta(self):
        b = scan_body({"prompt": "x"}, profile="p", app_name="Billing", app_user="ada@example.com", agent_id="agent-7",
                      agent_version="1.2", tr_id="r" * 150)
        self.assertEqual(b["tr_id"], "r" * 100)
        self.assertEqual(b["metadata"]["agent_meta"], {"agent_id": "agent-7", "agent_version": "1.2"})
        self.assertEqual(b["metadata"]["app_user"], "ada@example.com")
        self.assertEqual(b["metadata"]["app_name"], "ContextForge-Billing")
        b = scan_body({"prompt": "x"}, profile="p", app_name="G", app_user="", agent_id="agent-7", agent_version="", tr_id="t")
        self.assertEqual(b["metadata"]["agent_meta"], {"agent_id": "agent-7"})
        self.assertNotIn("transaction_id", b)

    def body(self, **kw):
        a = dict(profile="p", app_name="Gateway", app_user="", agent_id="", agent_version="", tr_id="")
        a.update(kw)
        return scan_body({"prompt": "x"}, **a)

    def test_app_user_within_100_utf8_bytes(self):
        # Prisma AIRS counts bytes: a user id over 100 UTF-8 bytes draws HTTP 400 "app user name too long". Such an id,
        # or one with control characters, is left out and the default user is sent.
        for ok in ("a" * 100, "\u00e9" * 50, "\u65e5" * 33, "ada lovelace@example.com"):
            self.assertEqual(self.body(app_user=ok)["metadata"]["app_user"], ok)
        self.assertEqual(self.body(app_user="  ada@example.com ")["metadata"]["app_user"], "ada@example.com")
        for bad in ("a" * 101, "\u00e9" * 51, "\u65e5" * 34, "\U0001F600" * 26, "\ud800" * 34, "ada\n@example.com", "ada\x01",
                    "ada\x7f", "   "):
            self.assertEqual(self.body(app_user=bad)["metadata"]["app_user"], "contextforge", ascii(bad))

    def test_agent_fields_within_100_utf8_bytes(self):
        self.assertEqual(self.body(agent_id="\u00e9" * 50)["metadata"]["agent_meta"], {"agent_id": "\u00e9" * 50})
        for bad in ("a" * 101, "\u00e9" * 51, "agent\t7"):
            self.assertNotIn("agent_meta", self.body(agent_id=bad, agent_version="1.2")["metadata"], ascii(bad))
        for long, cut in (("v" * 150, "v" * 100), ("\u00e9" * 60, "\u00e9" * 50), ("v" + "\u00e9" * 50, "v" + "\u00e9" * 49)):
            self.assertEqual(self.body(agent_id="agent-7", agent_version=long)["metadata"]["agent_meta"],
                             {"agent_id": "agent-7", "agent_version": cut})

    def test_longest_app_name_fits(self):
        # The setting allows 64 ASCII characters, so the app_name sent never reaches Prisma AIRS's 100 bytes.
        s = read_settings({"currentProfile": "p", "appName": "a" * 64}, True)
        self.assertIsNone(s.problem)
        self.assertLessEqual(len(self.body(app_name=s.app_name)["metadata"]["app_name"].encode("utf-8")), 100)

    def test_tr_id_holds_printable_ascii_only(self):
        # ContextForge makes the request ID itself, but its source also has a path that takes the client's X-Correlation-ID
        # header, which can hold anything. Prisma AIRS refuses a tr_id over 100 UTF-8 bytes with HTTP 400.
        self.assertEqual(self.body(tr_id="~" * 101)["tr_id"], "~" * 100)
        self.assertEqual(self.body(tr_id="a-1_2.3:4/5=6!")["tr_id"], "a-1_2.3:4/5=6!")
        for odd in ("\u00e9" * 60, "caf\u00e9", "two words", "a\nb", "a\x7f", "\ud800"):
            self.assertNotIn("tr_id", self.body(tr_id=odd), ascii(odd))


class Post(unittest.TestCase):
    def test_sends_key_header_and_json(self):
        fake = FakeAirs()
        async def go():
            async with httpx.AsyncClient(transport=fake.transport) as c:
                return await post_scan(c, URL, fake.key, {"contents": [{"prompt": "hi"}]})
        a = run(go())
        self.assertEqual(a.status, 200)
        self.assertEqual(a.body["action"], "allow")
        r = fake.requests[0]
        self.assertEqual(r["url"], URL)
        self.assertEqual(r["method"], "POST")
        self.assertTrue(r["key_ok"])
        self.assertEqual(r["content_type"], "application/json")
        self.assertEqual(r["json"], {"contents": [{"prompt": "hi"}]})
        self.assertEqual(SCAN_TIMEOUT_S, 5.0)
        self.assertEqual(r["timeout"]["read"], 5.0)
        self.assertEqual(r["timeout"]["connect"], 5.0)

    def test_transport_errors_never_raise(self):
        for exc in (httpx.ConnectError("refused"), httpx.ReadTimeout("slow"), httpx.RemoteProtocolError("bad"), RuntimeError("odd")):
            fake = FakeAirs().raise_(exc)
            async def go():
                async with httpx.AsyncClient(transport=fake.transport) as c:
                    return await post_scan(c, URL, fake.key, {})
            a = run(go())
            self.assertIsNone(a.status, exc)
            self.assertTrue(a.note.startswith("no answer from Prisma AIRS"), a.note)

    def test_deadline_bounds_the_whole_scan(self):
        # httpx's timeout is per step (connect, each read); the plugin's deadline covers the whole scan.
        fake = FakeAirs().slow(0.6)
        async def go():
            async with httpx.AsyncClient(transport=fake.transport) as c:
                return await post_scan(c, URL, fake.key, {"contents": [{"prompt": "hi"}]})
        with mock.patch("prisma_airs.scan.SCAN_TIMEOUT_S", 0.1):
            t0 = time.monotonic()
            a = run(go())
            took = time.monotonic() - t0
        self.assertIsNone(a.status)
        self.assertTrue(a.note.startswith("no answer from Prisma AIRS"), a.note)
        self.assertLess(took, 0.45)

    def test_body_is_ascii_json(self):
        # A lone surrogate (which stdlib json accepts from a REST upstream) is escaped, not a reason to send nothing.
        fake = FakeAirs()
        async def go():
            async with httpx.AsyncClient(transport=fake.transport) as c:
                return await post_scan(c, URL, fake.key, {"contents": [{"prompt": "a\ud800b é"}]})
        a = run(go())
        self.assertEqual(a.status, 200)
        self.assertTrue(fake.requests[0]["ascii"])
        self.assertEqual(fake.requests[0]["json"], {"contents": [{"prompt": "a\ud800b é"}]})

    def test_local_errors(self):
        # Nothing was sent: a body that can't be built is content Prisma AIRS could not inspect; a key that can't be
        # sent as a header is a configuration problem. Neither is "no answer", which failOpen would pass.
        fake = FakeAirs()
        async def go(key, body):
            async with httpx.AsyncClient(transport=fake.transport) as c:
                return await post_scan(c, URL, key, body)
        self.assertEqual(run(go(fake.key, {"x": {1, 2}})).local, "request")
        self.assertEqual(run(go("kéy", {})).local, "key")
        self.assertEqual(fake.requests, [])
        fake.raise_(httpx.LocalProtocolError("Illegal header value"))   # h11 refuses such a header before sending
        self.assertEqual(run(go(fake.key, {})).local, "key")

    def test_non_json_body(self):
        fake = FakeAirs().answer(502, raw=b"<html>bad gateway</html>")
        async def go():
            async with httpx.AsyncClient(transport=fake.transport) as c:
                return await post_scan(c, URL, fake.key, {})
        a = run(go())
        self.assertEqual(a.status, 502)
        self.assertIsNone(a.body)


class Judge(unittest.TestCase):
    def test_verdicts(self):
        self.assertEqual(judge(Answer(200, {"action": "allow"})).outcome, "allow")
        j = judge(Answer(200, {"action": "block", "category": "malicious"}))
        self.assertEqual(j.outcome, "block")
        self.assertEqual(j.body["category"], "malicious")

    def test_failures(self):
        cases = [Answer(500, None), Answer(502, None), Answer(429, {"retry_after": {"interval": 1}}), Answer(200, None),
                 Answer(200, [{"action": "allow"}]), Answer(200, {"category": "benign"}), Answer(200, {"action": "maybe"}),
                 Answer(200, {"action": "allow", "error": True}), Answer(200, {"action": "allow", "timeout": True}),
                 Answer(200, {"action": "allow", "category": "timeout"}), Answer(200, {"action": "allow", "category": "error"}),
                 Answer(None, None, "no answer from Prisma AIRS (ConnectError)"), Answer(302, None), Answer(404, None)]
        for a in cases:
            self.assertEqual(judge(a).outcome, "failure", a)

    def test_refused_and_config(self):
        self.assertEqual(judge(Answer(400, {"error": "x"})).outcome, "refused")
        self.assertEqual(judge(Answer(413, None)).outcome, "refused")
        self.assertEqual(judge(Answer(401, None)).outcome, "config")
        self.assertEqual(judge(Answer(403, None)).outcome, "config")

    def test_local_errors_and_unknown_profile(self):
        self.assertEqual(judge(Answer(None, None, "the scan request could not be built (TypeError)", local="request")).outcome, "refused")
        j = judge(Answer(None, None, "the key can't be sent as a header (LocalProtocolError)", local="key"))
        self.assertEqual((j.outcome, j.message), ("config", "Prisma AIRS is not configured correctly, so it refused this "
                                                            "request. Check the setting: PRISMA_AIRS_API_KEY."))
        # Measured: 400 "AI Profile not found" when the key can't resolve the profile. A configuration problem, so no
        # setting opens it (onScanError opens only content Prisma AIRS refused).
        for a in (Answer(400, {"error": {"message": "AI Profile not found"}}), Answer(400, None, text="AI Profile not found"),
                  Answer(400, {"message": "No default AI profile available"})):
            self.assertEqual(judge(a).outcome, "config", a)
        self.assertEqual(judge(Answer(400, {"error": "x"}, text='{"error": "x"}')).outcome, "refused")

    def test_400_about_the_scan_requests_own_fields(self):
        # Recorded from Prisma AIRS: {"error": {"message": "\"app user name too long\"\n"}}. The plugin's own request was
        # wrong, not the content: a failure marked own, which no setting passes. Its text is never in the note.
        for msg in ("app user name too long", "model name too long", "agent version too long", "transactionID exceeds maximum length",
                    "transaction_id exceeds maximum length", "session_id exceeds maximum length", "invalid metadata", "Invalid request format"):
            for a in (Answer(400, {"error": {"message": f'"{msg}"\n'}}), Answer(400, None, text=msg)):
                j = judge(a)
                self.assertEqual((j.outcome, j.own, j.status), ("failure", True, 400), msg)
                self.assertEqual(j.note, "Prisma AIRS refused the scan request's own fields (HTTP 400)")

    def test_400_about_the_profile_or_the_content_is_not_an_own_field(self):
        j = judge(Answer(400, {"error": {"message": "AI Profile not found in the request metadata"}}))
        self.assertEqual((j.outcome, j.own), ("config", False))
        j = judge(Answer(400, {"error": {"message": '"prompt length exceeds maximum allowed length of 2097152 characters"\n'}}))
        self.assertEqual((j.outcome, j.own), ("refused", False))
        self.assertEqual(judge(Answer(413, {"error": {"message": "metadata"}})).outcome, "refused")
        j = judge(Answer(500, {"error": {"message": "session"}}))
        self.assertEqual((j.outcome, j.own), ("failure", False))

    def test_block_with_error_flag_is_still_block(self):
        self.assertEqual(judge(Answer(200, {"action": "block", "error": True})).outcome, "block")


class Detections(unittest.TestCase):
    def test_names(self):
        b = block({"dlp": True, "injection": True, "agent": False}, side="prompt")
        self.assertEqual(detections(b), ("prompt.dlp", "prompt.injection"))
        b = block({"dlp": True}, side="tool_output")
        self.assertEqual(detections(b), ("tool_output.dlp",))
        b = block({"agent": True}, side="tool_input")
        self.assertEqual(detections(b), ("tool_input.agent",))
        b = {"action": "block", "tool_detected": {"summary": {"detections": {"dlp": True}}}}
        self.assertEqual(detections(b), ("tool.dlp",))
        self.assertEqual(detections(None), ())
        self.assertEqual(detections({"prompt_detected": "odd"}), ())


class Masked(unittest.TestCase):
    def test_sides(self):
        self.assertEqual(masked_copy(block(side="prompt", masked="XXXX"), "prompt"), "XXXX")
        self.assertEqual(masked_copy(block(side="tool_output", masked='{"a": "XX"}'), "tool_output"), '{"a": "XX"}')
        self.assertEqual(masked_copy(allow_masked("tool_input", '{"x": 1}'), "tool_input"), '{"x": 1}')
        self.assertIsNone(masked_copy(block(side="tool_output", masked='{"a": "XX"}'), "tool_input"))
        self.assertIsNone(masked_copy(block(side="prompt"), "prompt"))
        self.assertIsNone(masked_copy({"prompt_masked_data": {"data": 5}}, "prompt"))
        self.assertIsNone(masked_copy(None, "prompt"))


if __name__ == "__main__":
    unittest.main()
