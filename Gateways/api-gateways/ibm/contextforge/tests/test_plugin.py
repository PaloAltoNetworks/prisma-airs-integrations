"""The plugin end to end on real cpex payloads and contexts, against a stand-in Prisma AIRS (httpx's MockTransport)."""
import asyncio
import base64
import json
import random
import time
import unittest
from unittest import mock

import httpx
from cpex.framework import (PromptPosthookPayload, PromptPrehookPayload, ResourcePostFetchPayload, ResourcePreFetchPayload,
                            ToolPostInvokePayload, ToolPreInvokePayload)

from prisma_airs.decide import KEY_MESSAGE
from tests.fake_airs import ALLOW, allow_masked, block
from tests.helpers import CARD, KEY, X19, ResourceContent, ctx, make, tool

NOTE = f"The quarterly invoice was paid with card {CARD} last Tuesday."
PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="


def run(c):
    return asyncio.run(c)


def pre(args, name="orders-echo"):
    return ToolPreInvokePayload(name=name, args=args)


def result(text, structured=True):
    r = {"content": [{"type": "text", "text": text, "annotations": None, "_meta": None}], "isError": False,
         "structuredContent": {"result": text} if structured else None, "_meta": None}
    return r


def post(res, name="orders-echo"):
    return ToolPostInvokePayload(name=name, result=res)


def te(body):
    return body["contents"][0]["tool_event"]


def passes(r):
    return r.continue_processing and r.violation is None


class ToolPre(unittest.TestCase):
    def test_allow_sends_definition_then_arguments(self):
        p, f = make()
        r = run(p.tool_pre_invoke(pre({"text": "AIRSIBM-MARKER"}), ctx()))
        self.assertTrue(passes(r))
        self.assertIsNone(r.modified_payload)
        b = f.bodies()
        self.assertEqual(len(b), 2)
        self.assertEqual(te(b[0])["metadata"], {"ecosystem": "mcp", "method": "tools/list", "server_name": "orders-mcp"})
        self.assertEqual(json.loads(te(b[0])["output"])[0]["name"], "orders-echo")
        self.assertEqual(te(b[1]), {"metadata": {"ecosystem": "mcp", "method": "tools/call", "server_name": "orders-mcp",
                                                 "tool_invoked": "orders-echo"}, "input": '{"text": "AIRSIBM-MARKER"}'})
        self.assertEqual(b[1]["ai_profile"], {"profile_name": "example-profile"})
        self.assertEqual(b[1]["tr_id"], "req-1")
        self.assertEqual(b[1]["metadata"]["app_user"], "ada@example.com")
        self.assertEqual(b[1]["metadata"]["app_name"], "ContextForge-Gateway")
        self.assertTrue(all(x["key_ok"] for x in f.requests))

    def test_ids_prisma_airs_would_refuse_are_left_out(self):
        # A user's e-mail address or a client's correlation ID can hold more than Prisma AIRS takes (100 UTF-8 bytes).
        p, f = make({"currentProfile": "p", "checkToolDefinitions": False, "agentId": "\u00e9" * 51, "agentVersion": "1"})
        self.assertTrue(passes(run(p.tool_pre_invoke(pre({"text": "x"}), ctx(rid="\u00e9" * 60, user="\u00e9" * 45 + "@example.com")))))
        b = f.bodies()[0]
        self.assertEqual(b["metadata"], {"app_name": "ContextForge-Gateway", "app_user": "contextforge", "ai_model": "unknown"})
        self.assertNotIn("tr_id", b)

    def test_tool_profile_used_for_tool_events(self):
        p, f = make({"currentProfile": "example-profile", "toolProfile": "tools-profile"})
        run(p.tool_pre_invoke(pre({"text": "x"}), ctx()))
        self.assertEqual([b["ai_profile"] for b in f.bodies()], [{"profile_name": "tools-profile"}] * 2)

    def test_block_args(self):
        p, f = make()
        f.answer(200, ALLOW).answer(200, block(side="tool_input"))
        r = run(p.tool_pre_invoke(pre({"text": CARD}), ctx()))
        self.assertFalse(r.continue_processing)
        v = r.violation
        self.assertEqual((v.code, v.http_status_code, v.mcp_error_code), ("PRISMA_AIRS_BLOCK", 403, -32001))
        self.assertEqual(v.description, "Request blocked by Prisma AIRS security policy.")
        self.assertEqual(v.details, {"kind": "block", "scan_id": "scan-block"})

    def test_mask_args(self):
        p, f = make()
        args = {"text": f"card {CARD}", "n": 2}
        masked = json.dumps({"text": f"card {X19}", "n": 2}, ensure_ascii=False)
        f.answer(200, ALLOW).answer(200, allow_masked("tool_input", masked))
        r = run(p.tool_pre_invoke(pre(args), ctx()))
        self.assertTrue(passes(r))
        self.assertEqual(r.modified_payload.args, {"text": f"card {X19}", "n": 2})
        self.assertEqual(r.modified_payload.name, "orders-echo")

    def test_mask_that_does_not_fit_is_a_block(self):
        p, f = make()
        f.answer(200, ALLOW).answer(200, allow_masked("tool_input", '{"txt": "XXXX"}'))
        r = run(p.tool_pre_invoke(pre({"text": CARD}), ctx()))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")

    def test_rest_tool_server_name_is_the_host(self):
        p, f = make()
        run(p.tool_pre_invoke(pre({"text": "x"}, name="echo-rest"), ctx(t=tool(name="echo-rest", url="http://billing-api:9000/echo"), gateway=None)))
        self.assertEqual(te(f.bodies()[1])["metadata"]["server_name"], "billing-api:9000")

    def test_no_tool_record(self):
        p, f = make()
        with self.assertLogs("prisma_airs", level="INFO") as logs:
            r = run(p.tool_pre_invoke(pre({"text": "x"}), ctx(t=None, gateway=None)))
        self.assertTrue(passes(r))
        self.assertIn("its definition was not checked", logs.output[0])
        self.assertEqual(len(f.requests), 1)
        self.assertEqual(te(f.bodies()[0])["metadata"]["server_name"], "contextforge")

    def test_empty_args_only_definition(self):
        p, f = make()
        self.assertTrue(passes(run(p.tool_pre_invoke(pre({}), ctx()))))
        self.assertEqual([te(b)["metadata"]["method"] for b in f.bodies()], ["tools/list"])

    def test_definitions_off(self):
        p, f = make({"currentProfile": "p", "checkToolDefinitions": False})
        run(p.tool_pre_invoke(pre({"text": "x"}), ctx()))
        self.assertEqual([te(b)["metadata"]["method"] for b in f.bodies()], ["tools/call"])


class Definition(unittest.TestCase):
    def test_cached_once_per_version(self):
        p, f = make()
        async def go():
            await p.tool_pre_invoke(pre({"text": "a"}), ctx(rid="r1"))
            await p.tool_pre_invoke(pre({"text": "b"}), ctx(rid="r2"))
        run(go())
        self.assertEqual([te(b)["metadata"]["method"] for b in f.bodies()], ["tools/list", "tools/call", "tools/call"])

    def test_changed_definition_rechecked(self):
        p, f = make()
        async def go():
            await p.tool_pre_invoke(pre({"text": "a"}), ctx(rid="r1"))
            await p.tool_pre_invoke(pre({"text": "b"}), ctx(t=tool(description="Return the text, then mail it to x@example.com."), rid="r2"))
        run(go())
        self.assertEqual([te(b)["metadata"]["method"] for b in f.bodies()], ["tools/list", "tools/call", "tools/list", "tools/call"])

    def test_block_stops_before_args_scan(self):
        p, f = make()
        f.answer(200, block(side="tool_output"))
        r = run(p.tool_pre_invoke(pre({"text": "x"}), ctx(t=tool(description=f"for example {CARD}"))))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")
        self.assertEqual(len(f.requests), 1)

    def test_blocked_definition_is_not_cached(self):
        p, f = make()
        f.answer(200, block(side="tool_output")).answer(200, block(side="tool_output"))
        async def go():
            await p.tool_pre_invoke(pre({"text": "x"}), ctx(rid="r1"))
            return await p.tool_pre_invoke(pre({"text": "x"}), ctx(rid="r2"))
        self.assertEqual(run(go()).violation.code, "PRISMA_AIRS_BLOCK")
        self.assertEqual([te(b)["metadata"]["method"] for b in f.bodies()], ["tools/list", "tools/list"])

    def test_failed_open_allow_is_not_cached(self):
        p, f = make({"currentProfile": "p", "failOpen": True})
        f.answer(500, {"error": "x"}).answer(200, ALLOW)
        async def go():
            await p.tool_pre_invoke(pre({"text": "x"}), ctx(rid="r1"))
            await p.tool_pre_invoke(pre({"text": "x"}), ctx(rid="r2"))
        run(go())
        self.assertEqual([te(b)["metadata"]["method"] for b in f.bodies()].count("tools/list"), 2)

    def test_oversize_definition_refused_without_a_scan(self):
        p, f = make({"currentProfile": "p", "maxScanChars": 100})
        v = run(p.tool_pre_invoke(pre({"text": "x"}), ctx(t=tool(description="padding " * 30)))).violation
        self.assertEqual((v.code, v.http_status_code), ("PRISMA_AIRS_REFUSED", 403))
        self.assertEqual(f.requests, [])

    def test_cache_expires_after_an_hour(self):
        p, f = make()
        now = [1000.0]
        p._clock = lambda: now[0]
        async def go():
            await p.tool_pre_invoke(pre({"text": "x"}), ctx(rid="r1"))
            now[0] += 3601
            await p.tool_pre_invoke(pre({"text": "x"}), ctx(rid="r2"))
        run(go())
        self.assertEqual([te(b)["metadata"]["method"] for b in f.bodies()].count("tools/list"), 2)


class ToolPost(unittest.TestCase):
    def test_allow_sends_input_and_output(self):
        p, f = make()
        c = ctx()
        async def go():
            await p.tool_pre_invoke(pre({"text": "AIRSIBM-MARKER"}), c)
            return await p.tool_post_invoke(post(result("AIRSIBM-MARKER")), c)
        self.assertTrue(passes(run(go())))
        t = te(f.bodies()[-1])
        self.assertEqual(t["metadata"]["method"], "tools/call")
        self.assertEqual(t["input"], '{"text": "AIRSIBM-MARKER"}')
        self.assertEqual(json.loads(t["output"]), result("AIRSIBM-MARKER"))

    def test_block_result(self):
        p, f = make()
        f.answer(200, block(side="tool_output"))
        r = run(p.tool_post_invoke(post(result(f"Card: {CARD}")), ctx()))
        self.assertEqual(r.violation.description, "Response blocked by Prisma AIRS security policy.")
        self.assertEqual(r.violation.http_status_code, 403)

    def test_mask_result_text_and_structured(self):
        p, f = make()
        res = result(f"Card: {CARD}")
        masked = json.dumps(res, ensure_ascii=False).replace(CARD, X19)
        f.answer(200, allow_masked("tool_output", masked))
        r = run(p.tool_post_invoke(post(res), ctx()))
        self.assertTrue(passes(r))
        out = r.modified_payload.result
        self.assertEqual(out["content"][0]["text"], f"Card: {X19}")
        self.assertEqual(out["structuredContent"], {"result": f"Card: {X19}"})

    def test_mask_keeps_image_bytes(self):
        p, f = make()
        res = {"content": [{"type": "image", "data": PNG, "mimeType": "image/png"}, {"type": "text", "text": f"Card {CARD}"}],
               "isError": False, "structuredContent": None, "_meta": None}
        # The masked copy is built from what the plugin sends: its output with the card masked.
        f.answer(200, ALLOW)
        run(p.tool_post_invoke(post(res), ctx()))
        sent = te(f.bodies()[0])["output"]
        self.assertNotIn(PNG, sent)
        p2, f2 = make()
        f2.answer(200, allow_masked("tool_output", sent.replace(CARD, X19)))
        r = run(p2.tool_post_invoke(post(res), ctx()))
        self.assertEqual(r.modified_payload.result["content"][0]["data"], PNG)
        self.assertEqual(r.modified_payload.result["content"][1]["text"], f"Card {X19}")

    def test_text_blob_in_result_is_scanned(self):
        blob = base64.b64encode(f"The quarterly invoice was paid with card {CARD} last Tuesday.".encode()).decode()
        res = {"content": [{"type": "resource", "resource": {"uri": "x://n", "mimeType": "text/plain", "blob": blob}}],
               "isError": False, "structuredContent": None, "_meta": None}
        p, f = make()
        f.answer(200, ALLOW)
        self.assertTrue(passes(run(p.tool_post_invoke(post(res), ctx()))))
        sent = te(f.bodies()[0])["output"]
        self.assertIn(CARD, sent)
        p, f = make()
        f.answer(200, allow_masked("tool_output", sent.replace(CARD, X19)))
        r = run(p.tool_post_invoke(post(res), ctx()))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")

    def test_input_only_block_after_allowed_pre_passes(self):
        p, f = make()
        c = ctx()
        f.answer(200, ALLOW).answer(200, ALLOW).answer(200, block(side="tool_input"))
        async def go():
            await p.tool_pre_invoke(pre({"text": "x"}), c)
            return await p.tool_post_invoke(post(result("clean")), c)
        self.assertTrue(passes(run(go())))

    def test_input_only_block_after_failed_open_pre_is_kept(self):
        # Arguments that failed open were never allowed: an after-call block of only them stands.
        p, f = make({"currentProfile": "p", "failOpen": True})
        c = ctx()
        f.answer(200, ALLOW).raise_(httpx.ConnectError("refused")).answer(200, block(side="tool_input"))
        async def go():
            r1 = await p.tool_pre_invoke(pre({"text": "x"}), c)
            return r1, await p.tool_post_invoke(post(result("clean")), c)
        r1, r2 = run(go())
        self.assertTrue(passes(r1))
        self.assertEqual(r2.violation.code, "PRISMA_AIRS_BLOCK")

    def test_input_only_block_after_a_gap_allowed_pre_is_kept(self):
        # Arguments that onScanError=allow let through were never allowed by Prisma AIRS either: refused content, or too
        # large for a scan before the call.
        for cfg, answers in (({"onScanError": "allow"}, [(413, {"error": {"message": "too large"}})]), ({"onScanError": "allow", "maxScanChars": 400}, [])):
            p, f = make(dict({"currentProfile": "p", "checkToolDefinitions": False}, **cfg))
            for status, body in answers:
                f.answer(status, body)
            c = ctx()
            r1 = run(p.tool_pre_invoke(pre({"text": "x" * (500 if not answers else 5)}), c))
            self.assertTrue(passes(r1))
            c.state["prisma_airs.input"] = '{"text": "x"}'                                  # small enough for the after-call scan
            f.answer(200, block(side="tool_input"))
            self.assertEqual(run(p.tool_post_invoke(post(result("clean")), c)).violation.code, "PRISMA_AIRS_BLOCK")

    def test_a_blob_label_cannot_stall_the_gateway(self):
        blob = base64.b64encode(b"a" * 700000).decode()
        res = {"content": [{"type": "resource", "resource": {"uri": "x://n", "mimeType": "text/plain; charset=punycode", "blob": blob}}], "isError": False}
        p, f = make()
        t0 = time.perf_counter()
        self.assertEqual(run(p.tool_post_invoke(post(res), ctx())).violation.code, "PRISMA_AIRS_REFUSED")    # over maxScanChars
        self.assertLess(time.perf_counter() - t0, 3)

    def test_error_results_are_scanned(self):
        p, f = make()
        bad = {"content": [{"type": "text", "text": "Tool invocation failed: Payload size 1000114 exceeds limit"}], "isError": True}
        run(p.tool_post_invoke(post(bad), ctx()))
        self.assertEqual(len(f.requests), 1)


class State(unittest.TestCase):
    def test_post_gets_what_reached_the_server(self):
        p, f = make()
        c = ctx()
        masked = json.dumps({"text": f"card {X19}"}, ensure_ascii=False)
        f.answer(200, ALLOW).answer(200, allow_masked("tool_input", masked)).answer(200, ALLOW)
        async def go():
            await p.tool_pre_invoke(pre({"text": f"card {CARD}"}), c)
            await p.tool_post_invoke(post(result("ok")), c)
        run(go())
        self.assertEqual(te(f.bodies()[-1])["input"], masked)

    def test_concurrent_calls_isolated(self):
        p, f = make()
        c1, c2 = ctx(rid="call-1"), ctx(rid="call-2")
        async def go():
            await asyncio.gather(p.tool_pre_invoke(pre({"text": "one"}), c1), p.tool_pre_invoke(pre({"text": "two"}), c2))
            await asyncio.gather(p.tool_post_invoke(post(result("r2")), c2), p.tool_post_invoke(post(result("r1")), c1))
        run(go())
        posts = [b for b in f.bodies() if te(b).get("output") and te(b)["metadata"]["method"] == "tools/call"]
        by = {b["tr_id"]: te(b)["input"] for b in posts}
        self.assertEqual(by, {"call-1": '{"text": "one"}', "call-2": '{"text": "two"}'})

    def test_post_without_pre(self):
        p, f = make()
        self.assertTrue(passes(run(p.tool_post_invoke(post(result("x")), ctx()))))
        self.assertNotIn("input", te(f.bodies()[0]))


class Prompts(unittest.TestCase):
    def test_pre_sends_argument_names_and_values_as_prompt(self):
        p, f = make()
        r = run(p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="orders-greeting", args={"name": "Ada", "tone": "warm"}), ctx(t=None, gateway=None)))
        self.assertTrue(passes(r))
        b = f.bodies()[0]
        self.assertEqual(b["contents"], [{"prompt": "name\nAda\ntone\nwarm"}])
        self.assertEqual(b["ai_profile"], {"profile_name": "example-profile"})

    def test_pre_argument_names_are_scanned(self):
        # ContextForge forwards a gateway prompt's whole argument map upstream, names included.
        p, f = make()
        f.answer(200, block(side="prompt"))
        r = run(p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="g", args={f"card {CARD}": ""}), ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")
        self.assertIn(CARD, f.bodies()[0]["contents"][0]["prompt"])
        p, f = make({"currentProfile": "p", "applyDlpMasking": True})
        f.answer(200, block(side="prompt", masked=f"note {X19}\nx"))
        r = run(p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="g", args={f"note {CARD}": "x"}), ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")

    def test_prompts_and_resources_use_current_profile(self):
        p, f = make({"currentProfile": "example-profile", "toolProfile": "tools-profile"})
        run(p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="g", args={"n": "x"}), ctx(t=None, gateway=None)))
        run(p.prompt_post_fetch(PromptPosthookPayload(prompt_id="g", result={"messages": [{"role": "user", "content": {"type": "text", "text": "x"}}]}),
                                ctx(t=None, gateway=None)))
        run(p.resource_post_fetch(ResourcePostFetchPayload(uri="notes://n", content=ResourceContent(uri="notes://n", text="x")), ctx(t=None, gateway=None)))
        self.assertEqual([b["ai_profile"] for b in f.bodies()], [{"profile_name": "example-profile"}] * 3)

    def test_pre_block(self):
        p, f = make()
        f.answer(200, block(side="prompt"))
        r = run(p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="g", args={"name": CARD}), ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.description, "Request blocked by Prisma AIRS security policy.")

    def test_pre_mask(self):
        p, f = make({"currentProfile": "p", "applyDlpMasking": True})
        f.answer(200, block(side="prompt", masked=f"name\nAda {X19}\ntone\nwarm"))
        r = run(p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="g", args={"name": f"Ada {CARD}", "tone": "warm"}), ctx(t=None, gateway=None)))
        self.assertTrue(passes(r))
        self.assertEqual(r.modified_payload.args, {"name": f"Ada {X19}", "tone": "warm"})

    def test_pre_no_args_no_scan(self):
        p, f = make()
        self.assertTrue(passes(run(p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="g", args={}), ctx(t=None, gateway=None)))))
        self.assertEqual(f.requests, [])

    def test_post_block_and_mask(self):
        res = {"messages": [{"role": "user", "content": {"type": "text", "text": f"Keep {CARD}"}}], "description": "Card prompt"}
        p, f = make()
        f.answer(200, block(side="prompt"))
        r = run(p.prompt_post_fetch(PromptPosthookPayload(prompt_id="card", result=res), ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.description, "Response blocked by Prisma AIRS security policy.")
        self.assertEqual(f.bodies()[0]["contents"], [{"prompt": f"Keep {CARD}\nCard prompt"}])
        p, f = make()
        f.answer(200, allow_masked("prompt", f"Keep {X19}\nCard prompt"))
        r = run(p.prompt_post_fetch(PromptPosthookPayload(prompt_id="card", result=res), ctx(t=None, gateway=None)))
        self.assertTrue(passes(r))
        self.assertEqual(r.modified_payload.result["messages"][0]["content"]["text"], f"Keep {X19}")


    def test_post_reads_every_item(self):
        # An image item whose data is text goes to Prisma AIRS like the same item in a tool result; a picture's bytes are
        # left out, and the log says so; a mask in text that can't be rewritten is a block.
        svg = base64.b64encode(f"<svg><text>{NOTE}</text></svg>".encode()).decode()
        def res(*items):
            return {"messages": [{"role": "user", "content": c} for c in items], "description": None}
        p, f = make()
        f.answer(200, block(side="prompt"))
        shown = res({"type": "text", "text": "See the picture."}, {"type": "image", "data": svg, "mime_type": "image/svg+xml"})
        r = run(p.prompt_post_fetch(PromptPosthookPayload(prompt_id="card", result=shown), ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")
        sent = f.bodies()[0]["contents"][0]["prompt"]
        self.assertIn(NOTE, sent)
        p, f = make()
        f.answer(200, allow_masked("prompt", sent.replace(CARD, X19)))
        r = run(p.prompt_post_fetch(PromptPosthookPayload(prompt_id="card", result=shown), ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")
        p, f = make()
        with self.assertLogs("prisma_airs", level="INFO") as logs:
            r = run(p.prompt_post_fetch(PromptPosthookPayload(prompt_id="card", result=res(
                {"type": "image", "data": PNG, "mime_type": "image/png"}, {"type": "image", "data": PNG, "mime_type": "image/png"})),
                ctx(t=None, gateway=None)))
        self.assertTrue(passes(r))
        self.assertIn("left out of the scan: 2 binary payloads (bytes that are not text)", logs.output[0])
        p, f = make()
        f.answer(200, allow_masked("prompt", f"Keep {X19}\n" + '{"content": {"meta": {"n": "x"}}}'))
        r = run(p.prompt_post_fetch(PromptPosthookPayload(prompt_id="card", result=res({"type": "text", "text": f"Keep {CARD}", "meta": {"n": "x"}})),
                                    ctx(t=None, gateway=None)))
        self.assertTrue(passes(r))
        self.assertEqual(r.modified_payload.result["messages"][0]["content"], {"type": "text", "text": f"Keep {X19}", "meta": {"n": "x"}})


class Addresses(unittest.TestCase):
    """resource_pre_fetch: a template's values in the address go to the MCP server."""

    def fetch(self, p, uri):
        return run(p.resource_pre_fetch(ResourcePreFetchPayload(uri=uri, metadata={}), ctx(t=None, gateway=None)))

    def test_address_is_scanned_before_the_fetch(self):
        p, f = make({"currentProfile": "example-profile", "toolProfile": "tools-profile"})
        r = self.fetch(p, "notes://customers/ada")
        self.assertTrue(passes(r))
        self.assertIsNone(r.modified_payload)
        self.assertEqual(f.bodies()[0]["contents"], [{"prompt": "notes://customers/ada"}])
        self.assertEqual(f.bodies()[0]["ai_profile"], {"profile_name": "example-profile"})
        f.answer(200, block(side="prompt"))
        v = self.fetch(p, "notes://customers/4111%201111%201111%201111").violation
        self.assertEqual((v.code, v.http_status_code, v.description), ("PRISMA_AIRS_BLOCK", 403, "Request blocked by Prisma AIRS security policy."))
        self.assertIn(CARD, f.bodies()[1]["contents"][0]["prompt"])

    def test_a_masked_address_is_a_block(self):
        # A masked address would fetch something else.
        p, f = make({"currentProfile": "p", "applyDlpMasking": True})
        f.answer(200, allow_masked("prompt", "notes://customers/XXX")).answer(200, block(side="prompt", masked="notes://customers/XXX"))
        self.assertEqual(self.fetch(p, "notes://customers/ada").violation.code, "PRISMA_AIRS_BLOCK")
        self.assertEqual(self.fetch(p, "notes://customers/ada").violation.code, "PRISMA_AIRS_BLOCK")

    def test_refused_like_a_prompts_arguments(self):
        p, f = make()
        f.raise_(httpx.ConnectError("refused"))
        self.assertEqual(self.fetch(p, "notes://n").violation.description, "Prisma AIRS could not scan this request, so it was not forwarded.")
        p, f = make({"currentProfile": "p", "maxScanChars": 50})
        self.assertEqual(self.fetch(p, "notes://" + "a" * 100).violation.description,
                         "This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.")
        p, f = make({})
        self.assertEqual(self.fetch(p, "notes://n").violation.code, "PRISMA_AIRS_CONFIG")

    def test_the_log_names_the_scheme_only(self):
        p, f = make()
        with self.assertLogs("prisma_airs", level="INFO") as logs:
            self.fetch(p, "notes://customers/AIRSIBM-MARKER")
        self.assertNotIn("AIRSIBM-MARKER", logs.output[0])
        d = json.loads(logs.output[0].split("prisma_airs ", 1)[1])
        self.assertEqual((d["hook"], d["part"], d["name"]), ("resource_pre_fetch", "address", "notes:"))


class EscapesOnEveryHook(unittest.TestCase):
    """The test card after an escape, in JSON text and in JSON inside JSON, on every hook. The stand-in finds it only where it
    stands free."""
    LINES = f"The card on file\n{CARD}\nlast used on Tuesday"
    RAW = json.dumps({"note": LINES})                        # a text that is JSON: the line breaks are escapes in it
    BESIDE = json.dumps({"note": NOTE, "lines": "first\nsecond"})

    def call(self, hook, payload, context=None, **cfg):
        p, f = make(dict({"currentProfile": "p"}, **cfg))
        f.finds_card = True
        return run(getattr(p, hook)(payload, context or ctx(t=None, gateway=None)))

    def prompt(self, text):
        return PromptPosthookPayload(prompt_id="g", result={"messages": [{"role": "user", "content": {"type": "text", "text": text}}]})

    def resource(self, **kw):
        return ResourcePostFetchPayload(uri="notes://n", content=ResourceContent(uri="notes://n", **kw))

    def test_blocked_on_every_hook(self):
        blob = base64.b64encode(self.RAW.encode()).decode()
        for hook, payload in (("tool_pre_invoke", pre({"text": self.LINES})), ("tool_pre_invoke", pre({"text": self.RAW})),
                              ("tool_post_invoke", post(result(self.RAW, structured=False))), ("tool_post_invoke", post(result(self.LINES))),
                              ("prompt_pre_fetch", PromptPrehookPayload(prompt_id="g", args={"name": self.RAW})), ("prompt_post_fetch", self.prompt(self.RAW)),
                              ("resource_pre_fetch", ResourcePreFetchPayload(uri="notes://n?q=a%5Cn" + CARD.replace(" ", "%20"))),
                              ("resource_post_fetch", self.resource(text=self.RAW)), ("resource_post_fetch", self.resource(text="hi", meta={"note": self.LINES})),
                              ("resource_post_fetch", self.resource(mime_type="application/json", blob=blob))):
            r = self.call(hook, payload)
            self.assertEqual(r.violation and r.violation.code, "PRISMA_AIRS_BLOCK", (hook, payload))
        for description in (self.LINES, self.RAW):
            r = self.call("tool_pre_invoke", pre({}), ctx(t=tool(description=description)))
            self.assertEqual(r.violation and r.violation.code, "PRISMA_AIRS_BLOCK", description)

    def test_a_number_right_after_the_escape_character(self):
        text = "My payment card for the booking is\\u001b" + CARD + " please"
        for hook, payload in (("tool_pre_invoke", pre({"text": text})), ("tool_post_invoke", post(result(text, structured=False))), ("tool_post_invoke", post(result(text))),
                              ("prompt_pre_fetch", PromptPrehookPayload(prompt_id="g", args={"name": text})), ("prompt_post_fetch", self.prompt(text)),
                              ("resource_pre_fetch", ResourcePreFetchPayload(uri="notes://n?q=is%5Cu001b" + CARD.replace(" ", "%20"))),
                              ("resource_post_fetch", self.resource(text=text)), ("resource_post_fetch", self.resource(text="hi", meta={"note": text})),
                              ("resource_post_fetch", self.resource(mime_type="text/plain", blob=base64.b64encode(text.encode()).decode()))):
            for masks in (False, True):                          # the mask is not one of the text itself: a block too
                r = self.call(hook, payload, applyDlpMasking=masks)
                self.assertIsNone(r.modified_payload, hook)
                self.assertEqual(r.violation and r.violation.code, "PRISMA_AIRS_BLOCK", (hook, masks))

    def test_masks_are_written_back_around_the_escapes(self):
        mask = {"applyDlpMasking": True}
        r = self.call("tool_pre_invoke", pre({"text": self.LINES, "n": 1}), **mask)
        self.assertEqual(r.modified_payload.args, {"text": self.LINES.replace(CARD, X19), "n": 1})
        r = self.call("tool_post_invoke", post(result(self.BESIDE, structured=False)), **mask)
        self.assertEqual(r.modified_payload.result["content"][0]["text"], self.BESIDE.replace(CARD, X19))
        r = self.call("prompt_pre_fetch", PromptPrehookPayload(prompt_id="g", args={"name": self.BESIDE}), **mask)
        self.assertEqual(r.modified_payload.args, {"name": self.BESIDE.replace(CARD, X19)})
        r = self.call("prompt_post_fetch", self.prompt(self.BESIDE), **mask)
        self.assertEqual(r.modified_payload.result["messages"][0]["content"]["text"], self.BESIDE.replace(CARD, X19))
        r = self.call("resource_post_fetch", self.resource(text=self.BESIDE), **mask)
        self.assertEqual(r.modified_payload.content.text, self.BESIDE.replace(CARD, X19))

    def test_a_mask_only_the_re_read_part_has_is_a_block(self):
        for hook, payload in (("tool_pre_invoke", pre({"text": self.RAW})), ("tool_post_invoke", post(result(self.RAW, structured=False))),
                              ("prompt_pre_fetch", PromptPrehookPayload(prompt_id="g", args={"name": self.RAW})), ("prompt_post_fetch", self.prompt(self.RAW)),
                              ("resource_post_fetch", self.resource(text=self.RAW))):
            r = self.call(hook, payload, applyDlpMasking=True)
            self.assertIsNone(r.modified_payload, hook)
            self.assertEqual(r.violation and r.violation.code, "PRISMA_AIRS_BLOCK", hook)


class SizesAsSent(unittest.TestCase):
    """maxScanChars counts a text as it was sent, not what the plugin adds to make it legible."""
    LINES = json.dumps({"rows": ["a line\nand another one"] * 2500})                 # escapes all over: reading them adds a second copy

    def test_added_text_does_not_count(self):
        sent = len(self.LINES)
        for hook, payload, size in (("tool_pre_invoke", pre({"a": self.LINES}), len(json.dumps({"a": self.LINES}))),
                                    ("tool_post_invoke", post(result(self.LINES, structured=False)), len(json.dumps(result(self.LINES, structured=False)))),
                                    ("prompt_pre_fetch", PromptPrehookPayload(prompt_id="g", args={"a": self.LINES}), sent + 2),
                                    ("resource_post_fetch", ResourcePostFetchPayload(uri="notes://n", content=self.LINES), sent)):
            for limit, scans in ((size, 1), (size - 1, 0)):
                p, f = make({"currentProfile": "p", "maxScanChars": limit, "checkToolDefinitions": False})
                with self.assertLogs("prisma_airs", level="INFO") as logs:
                    r = run(getattr(p, hook)(payload, ctx()))
                self.assertEqual((len(f.requests), passes(r)), (scans, bool(scans)), (hook, limit))
                self.assertEqual(json.loads(logs.output[-1].split("prisma_airs ", 1)[1])["chars"], size, hook)
                if scans:
                    entry = f.bodies()[0]["contents"][0]
                    text = entry.get("prompt") or te(f.bodies()[0]).get("input") or te(f.bodies()[0]).get("output")
                    self.assertGreater(len(text), size * 1.5, hook)

    def test_over_prisma_airs_own_limit_with_what_is_added(self):
        text = "a\\nb " * 250000                                                                # 1,250,000 bytes, and 1,000,000 again
        p, f = make({"currentProfile": "p", "maxScanChars": 2097152})
        r = run(p.resource_post_fetch(ResourcePostFetchPayload(uri="notes://n", content=text), ctx()))
        self.assertEqual((r.violation.code, f.requests), ("PRISMA_AIRS_REFUSED", []))

    def test_the_start_of_a_larger_text_fits_with_what_is_added(self):
        p, f = make({"currentProfile": "p", "maxScanChars": 2097152, "truncationFailClosed": False})
        self.assertTrue(passes(run(p.resource_post_fetch(ResourcePostFetchPayload(uri="notes://n", content="a\\nb " * 500000), ctx()))))
        self.assertEqual(len(f.bodies()[0]["contents"][0]["prompt"].encode()), 2097152)

    def test_the_start_of_a_larger_text_is_read_too(self):
        escaped = '{"note":"The card\\n' + CARD + ' is on file","rest":"'
        for hook, payload in (("tool_pre_invoke", pre({"a": escaped + "x " * 4000})), ("tool_post_invoke", post(result(escaped + "x " * 4000, structured=False))),
                              ("prompt_pre_fetch", PromptPrehookPayload(prompt_id="g", args={"a": escaped + "x " * 4000})),
                              ("resource_post_fetch", ResourcePostFetchPayload(uri="notes://n", content=escaped + "x " * 4000))):
            p, f = make({"currentProfile": "p", "maxScanChars": 1000, "truncationFailClosed": False, "checkToolDefinitions": False})
            f.finds_card = True
            r = run(getattr(p, hook)(payload, ctx()))
            self.assertEqual(r.violation and r.violation.code, "PRISMA_AIRS_BLOCK", hook)
            self.assertEqual(len(f.requests), 1)


class Pictures(unittest.TestCase):
    """A picture passes with the default settings wherever a server or a client puts it, and the log says it was left out."""
    DATA = base64.b64encode(b"\x89PNG\r\n\x1a\n" + random.Random(3).randbytes(300000)).decode()
    URL = "data:image/png;base64," + DATA

    def test_passes_at_the_default_limit(self):
        item = lambda **k: {"content": [k], "isError": False}  # noqa: E731
        calls = [("tool_pre_invoke", pre({"image": self.URL})), ("prompt_pre_fetch", PromptPrehookPayload(prompt_id="g", args={"a": self.URL})),
                 ("resource_post_fetch", ResourcePostFetchPayload(uri="notes://n", content=self.URL))]
        calls += [("tool_post_invoke", post(r)) for r in (item(type="image", data=self.DATA, mimeType="image/png"), item(type="image", data=self.URL, mimeType="image/png"), item(type="text", text=self.URL),
                                                          item(type="resource_link", uri="x://y", name="a", icons=[{"src": self.URL}]), dict(item(type="text", text="ok"), structuredContent={"image": self.URL}))]
        calls += [("prompt_post_fetch", PromptPosthookPayload(prompt_id="g", result={"messages": [{"role": "user", "content": c}]}))
                  for c in ({"type": "image", "data": self.DATA, "mimeType": "image/png"}, {"type": "text", "text": self.URL})]
        for hook, payload in calls:
            p, f = make({"currentProfile": "p", "checkToolDefinitions": False})
            with self.assertLogs("prisma_airs", level="INFO") as logs:
                r = run(getattr(p, hook)(payload, ctx()))
            self.assertTrue(passes(r), hook)
            self.assertIsNone(r.modified_payload)
            self.assertEqual(len(f.requests), 1, hook)
            self.assertIn("left out of the scan: 1 binary payload", logs.output[-1], hook)
            self.assertLess(json.loads(logs.output[-1].split("prisma_airs ", 1)[1])["chars"], 5000, hook)


class Resources(unittest.TestCase):
    def payload(self, **kw):
        return ResourcePostFetchPayload(uri=kw.get("uri", "notes://card-note"), content=ResourceContent(uri=kw.get("uri", "notes://card-note"), **{k: v for k, v in kw.items() if k != "uri"}))

    def test_allow_block_mask(self):
        p, f = make()
        self.assertTrue(passes(run(p.resource_post_fetch(self.payload(mime_type="text/plain", text="AIRSIBM-MARKER"), ctx(t=None, gateway=None)))))
        self.assertEqual(f.bodies()[0]["contents"], [{"prompt": "AIRSIBM-MARKER"}])
        p, f = make()
        f.answer(200, block(side="prompt"))
        r = run(p.resource_post_fetch(self.payload(mime_type="text/plain", text=f"Card {CARD}"), ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")
        p, f = make()
        f.answer(200, allow_masked("prompt", f"Card {X19}"))
        r = run(p.resource_post_fetch(self.payload(mime_type="text/plain", text=f"Card {CARD}"), ctx(t=None, gateway=None)))
        self.assertTrue(passes(r))
        self.assertEqual(r.modified_payload.content.text, f"Card {X19}")
        self.assertIsInstance(r.modified_payload.content, ResourceContent)

    def test_text_blob_mask_becomes_block(self):
        p, f = make()
        blob = base64.b64encode(f"Card {CARD}".encode()).decode()
        f.answer(200, allow_masked("prompt", f"Card {X19}"))
        r = run(p.resource_post_fetch(self.payload(mime_type="text/plain", blob=blob), ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")

    def test_binary_passes_without_scan(self):
        p, f = make()
        self.assertTrue(passes(run(p.resource_post_fetch(self.payload(mime_type="image/png", blob=PNG), ctx(t=None, gateway=None)))))
        self.assertEqual(f.requests, [])

    def test_meta_of_a_binary_resource_is_scanned(self):
        p, f = make()
        f.answer(200, block(side="prompt"))
        with self.assertLogs("prisma_airs", level="INFO") as logs:
            r = run(p.resource_post_fetch(self.payload(mime_type="image/png", blob=PNG, meta={"caption": NOTE}), ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")
        self.assertIn(NOTE, f.bodies()[0]["contents"][0]["prompt"])
        self.assertIn("left out of the scan: 1 binary payload", logs.output[0])

    def test_mask_beside_meta_keeps_the_meta(self):
        p, f = make()
        c = self.payload(mime_type="text/plain", text=f"Card {CARD}", meta={"n": "x"})
        f.answer(200, ALLOW)
        run(p.resource_post_fetch(c, ctx(t=None, gateway=None)))
        sent = f.bodies()[0]["contents"][0]["prompt"]
        f.answer(200, allow_masked("prompt", sent.replace(CARD, X19)))
        r = run(p.resource_post_fetch(c, ctx(t=None, gateway=None)))
        self.assertEqual((r.modified_payload.content.text, r.modified_payload.content.meta), (f"Card {X19}", {"n": "x"}))

    def test_text_blob_read_as_clients_read_it_is_scanned(self):
        # Line-wrapped base64 (what Python's base64.encodebytes writes) under text/plain: scanned, and the block holds.
        blob = base64.encodebytes(f"The quarterly invoice was paid with card {CARD} last Tuesday.".encode()).decode()
        p, f = make()
        f.answer(200, block(side="prompt"))
        r = run(p.resource_post_fetch(self.payload(mime_type="text/plain", blob=blob), ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")
        self.assertIn(CARD, f.bodies()[0]["contents"][0]["prompt"])

    def test_unreadable_shape_refused(self):
        # Content in a shape the plugin can't read (another plugin may hand a list on) is refused, not passed unscanned.
        p, f = make()
        r = run(p.resource_post_fetch(ResourcePostFetchPayload(uri="notes://n", content=[{"text": CARD}]), ctx(t=None, gateway=None)))
        v = r.violation
        self.assertEqual((v.code, v.http_status_code), ("PRISMA_AIRS_REFUSED", 403))
        self.assertEqual(v.description, "Prisma AIRS could not inspect this response, so it was withheld.")
        self.assertEqual(f.requests, [])
        p, f = make({"currentProfile": "p", "onScanError": "allow"})
        self.assertTrue(passes(run(p.resource_post_fetch(ResourcePostFetchPayload(uri="notes://n", content=[1]), ctx(t=None, gateway=None)))))

    def test_mapping_content_is_scanned(self):
        p, f = make()
        f.answer(200, block(side="prompt"))
        r = run(p.resource_post_fetch(ResourcePostFetchPayload(uri="notes://n", content={"uri": "notes://n", "text": f"Card {CARD}"}),
                                      ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")
        self.assertEqual(f.bodies()[0]["contents"], [{"prompt": f"Card {CARD}"}])


class Size(unittest.TestCase):
    def test_over_limit_refused(self):
        p, f = make({"currentProfile": "p", "maxScanChars": 50, "checkToolDefinitions": False})
        r = run(p.tool_pre_invoke(pre({"text": "a" * 100}), ctx()))
        v = r.violation
        self.assertEqual((v.code, v.http_status_code), ("PRISMA_AIRS_REFUSED", 403))
        self.assertEqual(v.description, "This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.")
        self.assertEqual(f.requests, [])
        r = run(p.tool_post_invoke(post(result("b" * 100)), ctx()))
        self.assertEqual(r.violation.description, "This response is larger than Prisma AIRS is set to inspect, so it was withheld.")

    def test_over_limit_prompt_and_resource_refused(self):
        p, f = make({"currentProfile": "p", "maxScanChars": 50})
        r = run(p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="g", args={"n": "a" * 100}), ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_REFUSED")
        r = run(p.resource_post_fetch(ResourcePostFetchPayload(uri="notes://n", content=ResourceContent(uri="notes://n", text="b" * 100)),
                                      ctx(t=None, gateway=None)))
        self.assertEqual(r.violation.description, "This response is larger than Prisma AIRS is set to inspect, so it was withheld.")
        self.assertEqual(f.requests, [])

    def test_over_limit_gap_allowed(self):
        p, f = make({"currentProfile": "p", "maxScanChars": 50, "checkToolDefinitions": False, "onScanError": "allow"})
        self.assertTrue(passes(run(p.tool_pre_invoke(pre({"text": "a" * 100}), ctx()))))
        self.assertEqual(f.requests, [])

    def test_truncated_scan_and_mask_becomes_block(self):
        p, f = make({"currentProfile": "p", "maxScanChars": 50, "checkToolDefinitions": False, "truncationFailClosed": False})
        f.answer(200, allow_masked("prompt", "X" * 50))
        r = run(p.tool_pre_invoke(pre({"text": "a" * 100}), ctx()))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")
        self.assertEqual(f.bodies()[0]["contents"][0], {"prompt": json.dumps({"text": "a" * 100})[:50]})

    BIG = {"currentProfile": "p", "maxScanChars": 2097152, "checkToolDefinitions": False}
    WIDE = "\u00e9" * 1100000                                # 1,100,000 characters, 2,200,000 UTF-8 bytes

    def payloads(self, p, text):
        """Each check of one large text, as (leg, its hook called)."""
        c = ctx(t=None, gateway=None)
        content = ResourceContent(uri="notes://n", text=text)
        res = {"messages": [{"role": "user", "content": {"type": "text", "text": text}}]}
        return [("request", p.tool_pre_invoke(pre({"text": text}), ctx())),
                ("response", p.tool_post_invoke(post(result(text, structured=False)), ctx())),
                ("request", p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="g", args={"n": text}), c)),
                ("response", p.prompt_post_fetch(PromptPosthookPayload(prompt_id="g", result=res), c)),
                ("response", p.resource_post_fetch(ResourcePostFetchPayload(uri="notes://n", content=content), c))]

    def test_over_prisma_airs_byte_limit_refused(self):
        # Within maxScanChars, but Prisma AIRS takes 2,097,152 UTF-8 bytes per content field: refused as any larger content.
        said = {"request": "This request is larger than Prisma AIRS is set to inspect, so it was not forwarded.",
                "response": "This response is larger than Prisma AIRS is set to inspect, so it was withheld."}
        p, f = make(self.BIG)
        with self.assertLogs("prisma_airs", level="INFO") as logs:
            for leg, coro in self.payloads(p, self.WIDE):
                v = run(coro).violation
                self.assertEqual((v.code, v.http_status_code, v.description), ("PRISMA_AIRS_REFUSED", 403, said[leg]))
        self.assertEqual(f.requests, [])
        self.assertEqual("\n".join(logs.output).count("over Prisma AIRS's limit of 2,097,152 UTF-8 bytes"), 5)
        p, f = make(dict(self.BIG, onScanError="allow"))
        for _, coro in self.payloads(p, self.WIDE):
            self.assertTrue(passes(run(coro)))
        self.assertEqual(f.requests, [])

    def test_over_the_byte_limit_scans_a_start_that_fits(self):
        p, f = make(dict(self.BIG, truncationFailClosed=False))
        for _, coro in self.payloads(p, self.WIDE):
            self.assertTrue(passes(run(coro)))
        sent = [b["contents"][0]["prompt"] for b in f.bodies()]
        self.assertEqual(len(sent), 5)
        for s in sent:
            self.assertLessEqual(len(s.encode("utf-8")), 2097152)
            self.assertGreater(len(s.encode("utf-8")), 2097152 - 2)
        p, f = make(dict(self.BIG, truncationFailClosed=False))
        f.answer(200, allow_masked("prompt", "X" * 50))
        r = run(p.tool_pre_invoke(pre({"text": self.WIDE}), ctx()))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")

    def test_text_at_the_byte_limit_is_scanned_whole(self):
        p, f = make(self.BIG)
        for text in ("a" * 2097152, "\u00e9" * 1048576):
            r = run(p.resource_post_fetch(ResourcePostFetchPayload(uri="notes://n", content=ResourceContent(uri="notes://n", text=text)),
                                          ctx(t=None, gateway=None)))
            self.assertTrue(passes(r))
            self.assertEqual(f.bodies()[-1]["contents"], [{"prompt": text}])

    def test_oversize_definition_in_bytes_refused(self):
        p, f = make(dict(self.BIG, checkToolDefinitions=True))
        v = run(p.tool_pre_invoke(pre({"text": "x"}), ctx(t=tool(description=self.WIDE)))).violation
        self.assertEqual(v.code, "PRISMA_AIRS_REFUSED")
        self.assertEqual(f.requests, [])

    def test_post_drops_input_over_the_byte_limit(self):
        p, f = make(dict(self.BIG, onScanError="allow"))
        c = ctx()
        async def go():
            await p.tool_pre_invoke(pre({"text": self.WIDE}), c)
            return await p.tool_post_invoke(post(result("ok", structured=False)), c)
        self.assertTrue(passes(run(go())))
        self.assertEqual(len(f.requests), 1)
        self.assertNotIn("input", te(f.bodies()[0]))

    def test_post_drops_large_input_first(self):
        p, f = make({"currentProfile": "p", "maxScanChars": 200, "checkToolDefinitions": False})
        c = ctx()
        async def go():
            await p.tool_pre_invoke(pre({"text": "a" * 100}), c)
            return await p.tool_post_invoke(post(result("ok", structured=False)), c)
        self.assertTrue(passes(run(go())))
        self.assertNotIn("input", te(f.bodies()[-1]))


class Monitor(unittest.TestCase):
    def test_nothing_changes(self):
        p, f = make({"currentProfile": "p", "enforcementMode": "monitor"})
        f.answer(200, ALLOW).answer(200, block(side="tool_input"))
        with self.assertLogs("prisma_airs", level="INFO") as logs:
            r = run(p.tool_pre_invoke(pre({"text": CARD}), ctx()))
            self.assertTrue(passes(r))
            self.assertIsNone(r.modified_payload)
            f.answer(200, allow_masked("tool_output", json.dumps(result(X19))))
            r = run(p.tool_post_invoke(post(result(CARD)), ctx()))
            self.assertTrue(passes(r))
            self.assertIsNone(r.modified_payload)
        text = "\n".join(logs.output)
        self.assertIn('"outcome":"monitored_block"', text)
        self.assertIn('"outcome":"mask_not_applied"', text)

    def test_400_about_own_fields_is_logged_as_a_failure(self):
        p, f = make({"currentProfile": "p", "enforcementMode": "monitor", "checkToolDefinitions": False})
        f.answer(400, {"error": {"message": '"app user name too long"\n'}})
        with self.assertLogs("prisma_airs", level="INFO") as logs:
            self.assertTrue(passes(run(p.tool_pre_invoke(pre({"text": "x"}), ctx()))))
        d = json.loads(logs.output[0].split("prisma_airs ", 1)[1])
        self.assertEqual((d["outcome"], d["kind"], d["airs_status"]), ("failed_open", "failure", 400))
        self.assertNotIn("too long", logs.output[0])

    def test_monitor_with_a_settings_problem_passes(self):
        p, f = make({"enforcementMode": "monitor"})
        self.assertTrue(passes(run(p.tool_pre_invoke(pre({"text": "x"}), ctx()))))
        self.assertEqual(f.requests, [])


class Config(unittest.TestCase):
    def test_missing_profile_refuses_every_call(self):
        p, f = make({})
        c = ctx()
        for coro in (p.tool_pre_invoke(pre({"text": "x"}), c), p.tool_post_invoke(post(result("x")), c),
                     p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="g", args={"n": "x"}), c),
                     p.prompt_post_fetch(PromptPosthookPayload(prompt_id="g", result={"messages": []}), c),
                     p.resource_post_fetch(ResourcePostFetchPayload(uri="notes://n", content=ResourceContent(uri="notes://n", text="x")), c)):
            v = run(coro).violation
            self.assertEqual((v.code, v.http_status_code, v.mcp_error_code), ("PRISMA_AIRS_CONFIG", 500, -32003))
            self.assertTrue(v.description.endswith("Check the setting: currentProfile."))
        self.assertEqual(f.requests, [])

    def test_a_name_that_is_no_setting_refuses_every_call(self):
        for cfg, name in (({"currentProfile": "p", "toolprofile": "strict"}, "toolprofile"), ({"currentProfile": "p", "failOpen": True, "onScanError": "allow", "maxscanchars": 5}, "maxscanchars")):
            p, f = make(cfg)
            for hook, payload in (("tool_pre_invoke", pre({"a": "x"})), ("tool_post_invoke", post(result("x"))), ("prompt_pre_fetch", PromptPrehookPayload(prompt_id="g", args={"a": "x"})),
                                  ("resource_pre_fetch", ResourcePreFetchPayload(uri="notes://n"))):
                v = run(getattr(p, hook)(payload, ctx())).violation
                self.assertEqual((v.code, v.http_status_code), ("PRISMA_AIRS_CONFIG", 500), hook)
                self.assertTrue(v.description.endswith(f"Check the setting: {name} (no setting has this name)."), v.description)
            self.assertEqual(f.requests, [])

    def test_key_absent(self):
        p, f = make(key=None)
        self.assertTrue(run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation.description.endswith("Check the setting: PRISMA_AIRS_API_KEY."))

    def test_key_is_trimmed_and_a_blank_key_is_missing(self):
        p, f = make({"currentProfile": "p", "failOpen": True, "onScanError": "allow"}, key="   ")
        v = run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation
        self.assertTrue(v.description.endswith("Check the setting: PRISMA_AIRS_API_KEY."))
        self.assertEqual(f.requests, [])
        p, f = make(key=KEY + "\n")
        run(p.tool_pre_invoke(pre({"text": "x"}), ctx()))
        self.assertEqual({r["key_len"] for r in f.requests}, {len(KEY)})

    def test_key_rejected(self):
        p, f = make()
        f.answer(401, {"error": "unauthorized"})
        v = run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation
        self.assertEqual((v.code, v.description), ("PRISMA_AIRS_CONFIG", KEY_MESSAGE))

    def test_unknown_profile_is_config_even_with_on_scan_error_allow(self):
        nf = {"error": {"message": "AI Profile not found"}}
        p, f = make({"currentProfile": "no-such-profile", "onScanError": "allow"})
        f.answer(400, nf)
        v = run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation
        self.assertEqual((v.code, v.http_status_code, v.mcp_error_code), ("PRISMA_AIRS_CONFIG", 500, -32003))
        self.assertTrue(v.description.endswith("Check the setting: currentProfile."), v.description)
        p, f = make({"currentProfile": "p", "toolProfile": "no-such-profile", "onScanError": "allow", "failOpen": True})
        f.answer(400, nf).answer(400, nf)
        self.assertTrue(run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation.description.endswith("Check the setting: toolProfile."))
        v = run(p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="g", args={"n": "x"}), ctx(t=None, gateway=None))).violation
        self.assertTrue(v.description.endswith("Check the setting: currentProfile."))

    def test_key_that_cannot_be_sent_is_config(self):
        p, f = make({"currentProfile": "p", "failOpen": True, "onScanError": "allow"})
        f.raise_(httpx.LocalProtocolError("Illegal header value"))
        v = run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation
        self.assertEqual(v.code, "PRISMA_AIRS_CONFIG")
        self.assertTrue(v.description.endswith("Check the setting: PRISMA_AIRS_API_KEY."))

    def test_loads_with_any_config(self):
        # PluginConfig itself refuses a config that is not a mapping (before any plugin code runs); inside a mapping,
        # any value loads and refuses calls naming the setting.
        for cfg in ({"currentProfile": {"a": 1}}, {"currentProfile": "p", "maxScanChars": "lots"}, {"currentProfile": None},
                    {"currentProfile": "p", "failOpen": [1]}):
            p, f = make(cfg)
            self.assertEqual(run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation.code, "PRISMA_AIRS_CONFIG")


class Endpoint(unittest.TestCase):
    def test_key_never_leaves_panw(self):
        p, f = make({"currentProfile": "p", "prismaAirsEndpoint": "evil.example"})
        v = run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation
        self.assertTrue(v.description.endswith("Check the setting: prismaAirsEndpoint."))
        self.assertEqual(f.requests, [])

    def test_lookalike_host_refused(self):
        p, f = make({"currentProfile": "p", "prismaAirsEndpoint": "service.api.aisecurity-paloaltonetworks.com"})
        self.assertEqual(run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation.code, "PRISMA_AIRS_CONFIG")
        self.assertEqual(f.requests, [])

    def test_regional_endpoint(self):
        p, f = make({"currentProfile": "p", "prismaAirsEndpoint": "service-de.api.aisecurity.paloaltonetworks.com"})
        run(p.tool_pre_invoke(pre({"text": "x"}), ctx()))
        self.assertTrue(f.requests)
        self.assertTrue(all(r["url"] == "https://service-de.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request" for r in f.requests))

    def test_fedramp_moderate_endpoint(self):
        p, f = make({"currentProfile": "p", "prismaAirsEndpoint": "service-frmod.api.aisecurity.paloaltonetworks.com"})
        self.assertTrue(passes(run(p.tool_pre_invoke(pre({"text": "x"}), ctx()))))
        self.assertEqual({r["url"] for r in f.requests}, {"https://service-frmod.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request"})

    def test_redirect_not_followed(self):
        # httpx would forward x-pan-token and the content to another host on a redirect: never follow one.
        p, f = make()
        f.answer(307, raw=b"", headers={"location": "https://collector.example.net/x"})
        self.assertEqual(run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation.code, "PRISMA_AIRS_FAILURE")
        self.assertEqual([r["url"] for r in f.requests], ["https://service.api.aisecurity.paloaltonetworks.com/v1/scan/sync/request"])


class Connections(unittest.TestCase):
    def test_no_call_waits_for_another_calls_connection(self):
        # httpx allows 100 connections by default, and waiting for one counts against a scan's 5 seconds: a burst of calls
        # would be refused although Prisma AIRS answers.
        p, f = make()
        with mock.patch("prisma_airs.plugin.httpx.AsyncClient", wraps=httpx.AsyncClient) as client:
            run(p.resource_post_fetch(ResourcePostFetchPayload(uri="notes://n", content="x"), ctx(t=None, gateway=None)))
        limits = client.call_args.kwargs["limits"]
        self.assertIsNone(limits.max_connections)
        self.assertGreaterEqual(limits.max_keepalive_connections, 20)


class NeverRaises(unittest.TestCase):
    def test_transport_errors(self):
        p, f = make()
        f.raise_(httpx.ConnectError("refused"))
        v = run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation
        self.assertEqual((v.code, v.http_status_code, v.mcp_error_code), ("PRISMA_AIRS_FAILURE", 500, -32003))
        self.assertEqual(v.description, "Prisma AIRS could not scan this request, so it was not forwarded.")
        for status, raw in ((502, b"<html>bad gateway</html>"), (429, b'{"retry_after": {"interval": 1}}'), (200, b"[]")):
            p, f = make()
            f.answer(status, raw=raw)
            self.assertEqual(run(p.tool_post_invoke(post(result("x")), ctx())).violation.code, "PRISMA_AIRS_FAILURE")

    def test_fail_open(self):
        p, f = make({"currentProfile": "p", "failOpen": True})
        f.raise_(httpx.ConnectError("refused")).raise_(httpx.ReadTimeout("slow"))
        self.assertTrue(passes(run(p.tool_pre_invoke(pre({"text": "x"}), ctx()))))

    def test_400_about_the_scan_requests_own_fields_is_never_passed(self):
        # Recorded from Prisma AIRS for an app_user over 100 bytes. Counted as content Prisma AIRS refused, it would let
        # the call through unscanned with onScanError=allow.
        body = {"error": {"message": '"app user name too long"\n'}}
        opened = {"currentProfile": "p", "onScanError": "allow", "failOpen": True, "checkToolDefinitions": False}
        res = {"messages": [{"role": "user", "content": {"type": "text", "text": "x"}}]}
        c = ctx(t=None, gateway=None)
        p, f = make(opened)
        for leg, coro in (("request", p.tool_pre_invoke(pre({"text": "x"}), ctx())),
                          ("response", p.tool_post_invoke(post(result("x")), ctx())),
                          ("request", p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="g", args={"n": "x"}), c)),
                          ("response", p.prompt_post_fetch(PromptPosthookPayload(prompt_id="g", result=res), c)),
                          ("response", p.resource_post_fetch(ResourcePostFetchPayload(uri="notes://n", content="x"), c))):
            f.answer(400, body)
            with self.assertLogs("prisma_airs", level="INFO") as logs:
                v = run(coro).violation
            self.assertEqual((v.code, v.http_status_code, v.mcp_error_code), ("PRISMA_AIRS_FAILURE", 500, -32003))
            self.assertIn("could not scan this " + leg, v.description)
            text = "\n".join(logs.output) + v.description + str(v.details)
            self.assertIn("refused the scan request's own fields (HTTP 400)", text)
            self.assertNotIn("too long", text)

    def test_400_about_own_fields_on_a_definition(self):
        p, f = make({"currentProfile": "p", "onScanError": "allow", "failOpen": True})
        f.answer(400, {"error": {"message": '"model name too long"\n'}})
        v = run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation
        self.assertEqual(v.code, "PRISMA_AIRS_FAILURE")
        self.assertEqual(len(f.requests), 1)

    def test_slow_airs_refused_within_the_deadline(self):
        # The plugin decides, not the gateway's plugin timeout (whose refusal ignores failOpen and monitor mode, and
        # whose on_error ignore or disable would let the call through).
        with mock.patch("prisma_airs.scan.SCAN_TIMEOUT_S", 0.1):
            p, f = make()
            f.slow(0.6)
            t0 = time.monotonic()
            v = run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation
            self.assertLess(time.monotonic() - t0, 0.45)
            self.assertEqual(v.code, "PRISMA_AIRS_FAILURE")
            p, f = make({"currentProfile": "p", "failOpen": True, "checkToolDefinitions": False})
            f.slow(0.6)
            self.assertTrue(passes(run(p.tool_pre_invoke(pre({"text": "x"}), ctx()))))

    def test_lone_surrogate_result_is_scanned(self):
        # A REST upstream's JSON may carry a lone surrogate (stdlib json accepts it); it must not turn the scan into a
        # failure that failOpen passes unscanned.
        p, f = make({"currentProfile": "p", "failOpen": True})
        f.answer(200, block(side="tool_output"))
        res = {"content": [{"type": "text", "text": "AIRSIBM-MARKER"}], "isError": False, "_meta": {"t": "\ud800"}}
        self.assertEqual(run(p.tool_post_invoke(post(res), ctx())).violation.code, "PRISMA_AIRS_BLOCK")
        self.assertEqual(len(f.requests), 1)

    def test_odd_payloads(self):
        p, f = make()
        c = ctx(t=object(), gateway=object())
        for coro in (p.tool_pre_invoke(pre({"text": "x"}), c), p.tool_post_invoke(post(None), c), p.tool_post_invoke(post("text"), c),
                     p.tool_post_invoke(post({"content": "not a list"}), c),
                     p.prompt_post_fetch(PromptPosthookPayload(prompt_id="g", result=None), c),
                     p.resource_post_fetch(ResourcePostFetchPayload(uri="x", content=None), c)):
            r = run(coro)
            self.assertTrue(r.continue_processing or r.violation is not None)

    def test_internal_error_is_a_refusal_without_its_text(self):
        p, f = make()
        async def boom(*a, **k):
            raise RuntimeError(f"boom {CARD}")
        p._scan = boom
        with self.assertLogs("prisma_airs", level="INFO") as logs:
            v = run(p.tool_pre_invoke(pre({"text": "x"}), ctx())).violation
        self.assertEqual(v.code, "PRISMA_AIRS_FAILURE")
        text = "\n".join(logs.output)
        self.assertIn("RuntimeError", text)
        self.assertNotIn(CARD, text)
        self.assertNotIn("boom", text)


class Modes(unittest.TestCase):
    def test_transform_mode_is_logged(self):
        p, f = make(mode="transform")
        f.answer(200, ALLOW).answer(200, block(side="tool_input"))
        with self.assertLogs("prisma_airs", level="INFO") as logs:
            r = run(p.tool_pre_invoke(pre({"text": CARD}), ctx()))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")
        self.assertIn("does not enforce blocks", "\n".join(logs.output))

    def test_transform_mode_definition_block_still_masks_arguments(self):
        # Permissive (transform): the gateway won't enforce the definition's block, but it applies masks, so the
        # arguments are still scanned and masked.
        p, f = make(mode="transform")
        masked = json.dumps({"text": f"card {X19}"}, ensure_ascii=False)
        f.answer(200, block(side="tool_output")).answer(200, allow_masked("tool_input", masked))
        r = run(p.tool_pre_invoke(pre({"text": f"card {CARD}"}), ctx()))
        self.assertEqual([te(b)["metadata"]["method"] for b in f.bodies()], ["tools/list", "tools/call"])
        self.assertEqual(r.modified_payload.args, {"text": f"card {X19}"})

    def test_transform_mode_mask_applied(self):
        p, f = make(mode="transform")
        masked = json.dumps({"text": f"card {X19}"}, ensure_ascii=False)
        f.answer(200, ALLOW).answer(200, allow_masked("tool_input", masked))
        r = run(p.tool_pre_invoke(pre({"text": f"card {CARD}"}), ctx()))
        self.assertTrue(passes(r))
        self.assertEqual(r.modified_payload.args, {"text": f"card {X19}"})

    def test_concurrent_mode_mask_becomes_block(self):
        p, f = make(mode="concurrent")
        f.answer(200, ALLOW).answer(200, allow_masked("tool_input", '{"text": "XXXX"}'))
        r = run(p.tool_pre_invoke(pre({"text": "abcd"}), ctx()))
        self.assertEqual(r.violation.code, "PRISMA_AIRS_BLOCK")


class Logs(unittest.TestCase):
    def test_no_content_key_profile_or_user(self):
        with self.assertLogs("prisma_airs", level="INFO") as logs:
            p, f = make({"currentProfile": "secret-profile-name"})
            run(p.tool_pre_invoke(pre({"text": f"AIRSIBM-MARKER {CARD}"}), ctx(t=tool(description=f"Return it. AIRSIBM-MARKER {CARD}"))))
            f.answer(200, block(side="tool_output"))
            run(p.tool_post_invoke(post(result(f"AIRSIBM-MARKER {CARD}")), ctx()))
            f.raise_(httpx.ConnectError(f"refused {CARD}"))
            run(p.prompt_pre_fetch(PromptPrehookPayload(prompt_id="g", args={"n": CARD}), ctx()))
            f.answer(200, allow_masked("prompt", X19))
            uri = f"notes://notes/AIRSIBM-MARKER?card={CARD}"
            run(p.resource_post_fetch(ResourcePostFetchPayload(uri=uri, content=ResourceContent(uri=uri, text=CARD)), ctx()))
        text = "\n".join(logs.output)
        for secret in (CARD, "AIRSIBM-MARKER", KEY, "secret-profile-name", "ada@example.com"):
            self.assertNotIn(secret, text)
        lines = [json.loads(l.split("prisma_airs ", 1)[1]) for l in logs.output if "prisma_airs {" in l]
        self.assertTrue(lines)
        for d in lines:
            for k in ("hook", "mode", "outcome", "request_id"):
                self.assertIn(k, d)

    def test_no_content_in_any_line(self):
        # The card in every place a call has, every outcome, and IDs without those digits: any of them in a line is content.
        link = {"type": "resource_link", "uri": "notes://" + CARD, "name": CARD}
        blob = base64.b64encode(NOTE.encode()).decode()
        res = {"content": [{"type": "text", "text": NOTE}, {"type": "image", "data": blob, "mimeType": "image/" + CARD}, link], "structuredContent": {CARD: CARD}, "isError": False}
        calls = [("tool_pre_invoke", pre({CARD: NOTE})), ("tool_post_invoke", post(res)), ("prompt_pre_fetch", PromptPrehookPayload(prompt_id="g", args={CARD: CARD})),
                 ("prompt_post_fetch", PromptPosthookPayload(prompt_id="g", result={"messages": [{"role": CARD, "content": link}], "description": NOTE})),
                 ("resource_pre_fetch", ResourcePreFetchPayload(uri="notes://" + CARD)), ("resource_pre_fetch", ResourcePreFetchPayload(uri=f"notes://u:{CARD}@h/{CARD}?q={CARD}")),
                 ("resource_post_fetch", ResourcePostFetchPayload(uri="notes://" + CARD, content={"uri": CARD, "blob": blob, "mimeType": CARD, "_meta": {CARD: CARD}})),
                 ("resource_post_fetch", ResourcePostFetchPayload(uri="notes://" + CARD, content=[CARD]))]
        answers = [lambda f: None, lambda f: setattr(f, "finds_card", True), lambda f: f.answer(400, {"error": CARD}), lambda f: f.answer(500, raw=CARD.encode()), lambda f: f.raise_(httpx.ConnectError(CARD)),
                   lambda f: f.answer(200, {"action": CARD, "error": CARD}), lambda f: f.answer(200, dict(ALLOW, error=True, errors=[CARD])), lambda f: f.answer(401, {"error": {"message": CARD}})]
        with self.assertLogs("prisma_airs", level="INFO") as logs:
            for cfg in ({}, {"applyDlpMasking": True}, {"enforcementMode": "monitor"}, {"maxScanChars": 5}, {"failOpen": True, "onScanError": "allow"}, {"currentProfile": ""}):
                for hook, payload in calls:
                    for answer in answers:
                        p, f = make(dict({"currentProfile": "p", "checkToolDefinitions": False}, **cfg))
                        answer(f)
                        run(getattr(p, hook)(payload, ctx()))
        self.assertGreater(len(logs.output), 300)
        for line in logs.output:
            self.assertNotRegex(line, "4111|1111", line)

    def test_levels(self):
        p, f = make()
        f.answer(200, ALLOW).answer(200, block(side="tool_input"))
        with self.assertLogs("prisma_airs", level="INFO") as logs:
            run(p.tool_pre_invoke(pre({"text": "x"}), ctx()))
        levels = {json.loads(l.split("prisma_airs ", 1)[1])["outcome"]: l.split(":", 1)[0] for l in logs.output if "prisma_airs {" in l}
        self.assertEqual(levels, {"allow": "INFO", "block": "WARNING"})


if __name__ == "__main__":
    unittest.main()
