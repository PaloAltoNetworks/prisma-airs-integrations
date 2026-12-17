"""PrismaAIRS through IBM's real plugin manager (cpex), as ContextForge drives it: loaded from a config file by its kind,
hook signatures validated, run after a lower-priority plugin on both sides of a call, a block raised as a violation,
a mask handed back, and its state carried from before the call to after it."""
import asyncio
import json
import os
import pathlib
import unittest

from cpex.framework import (GlobalContext, PluginManager, PluginViolationError, ResourcePreFetchPayload, ToolPostInvokePayload,
                            ToolPreInvokePayload)

from prisma_airs.settings import KEY_ENV
from tests.fake_airs import FakeAirs, allow_masked, block
from tests.helpers import CARD, KEY, X19

CONFIG = str(pathlib.Path(__file__).with_name("manager-config.yaml"))


class ThroughTheManager(unittest.TestCase):
    def setUp(self):
        PluginManager.reset()
        self.env = {k: os.environ.get(k) for k in (KEY_ENV, "TEST_AIRS_PROFILE")}
        os.environ[KEY_ENV] = KEY
        os.environ["TEST_AIRS_PROFILE"] = "templated-profile"

    def tearDown(self):
        PluginManager.reset()
        for k, v in self.env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    async def manager(self, fake):
        m = PluginManager(CONFIG)
        await m.initialize()
        m.get_plugin("PrismaAIRS")._transport = fake.transport
        return m

    def g(self, rid="m-1"):
        return GlobalContext(request_id=rid, user={"email": "ada@example.com"}, metadata={})

    def test_loads_and_runs_last_on_both_sides(self):
        fake = FakeAirs(KEY)
        async def go():
            m = await self.manager(fake)
            g = self.g()
            r, table = await m.invoke_hook("tool_pre_invoke", ToolPreInvokePayload(name="echo", args={"text": "hi"}), g,
                                           violations_as_exceptions=True)
            res = {"content": [{"type": "text", "text": "out"}], "isError": False, "structuredContent": None}
            r2, _ = await m.invoke_hook("tool_post_invoke", ToolPostInvokePayload(name="echo", result=res), g,
                                        local_contexts=table, violations_as_exceptions=True)
            await m.shutdown()
            return r, r2
        r, r2 = asyncio.run(go())
        self.assertTrue(r.continue_processing)
        bodies = fake.bodies()
        sent_in = json.loads(bodies[0]["contents"][0]["tool_event"]["input"])
        self.assertEqual(sent_in, {"text": "hi", "by_recorder": True})
        post = bodies[1]["contents"][0]["tool_event"]
        self.assertIn("out (recorded)", post["output"])
        self.assertEqual(json.loads(post["input"]), {"text": "hi", "by_recorder": True})
        self.assertEqual(bodies[0]["ai_profile"], {"profile_name": "templated-profile"})

    def test_block_is_a_violation_error(self):
        fake = FakeAirs(KEY).answer(200, block(side="tool_input"))
        async def go():
            m = await self.manager(fake)
            try:
                await m.invoke_hook("tool_pre_invoke", ToolPreInvokePayload(name="echo", args={"text": CARD}), self.g(),
                                    violations_as_exceptions=True)
            finally:
                await m.shutdown()
        with self.assertRaises(PluginViolationError) as cm:
            asyncio.run(go())
        v = cm.exception.violation
        self.assertEqual((v.code, v.http_status_code, v.mcp_error_code), ("PRISMA_AIRS_BLOCK", 403, -32001))
        self.assertEqual(v.plugin_name, "PrismaAIRS")

    def test_a_resource_address_is_refused_before_the_fetch(self):
        fake = FakeAirs(KEY).answer(200, block(side="prompt"))
        async def go():
            m = await self.manager(fake)
            try:
                await m.invoke_hook("resource_pre_fetch", ResourcePreFetchPayload(uri="notes://c/" + CARD, metadata={}), self.g(),
                                    violations_as_exceptions=True)
            finally:
                await m.shutdown()
        with self.assertRaises(PluginViolationError) as cm:
            asyncio.run(go())
        self.assertEqual(cm.exception.violation.code, "PRISMA_AIRS_BLOCK")

    def test_mask_reaches_the_caller(self):
        masked = json.dumps({"text": f"card {X19}", "by_recorder": True}, ensure_ascii=False)
        fake = FakeAirs(KEY).answer(200, allow_masked("tool_input", masked))
        async def go():
            m = await self.manager(fake)
            r, _ = await m.invoke_hook("tool_pre_invoke", ToolPreInvokePayload(name="echo", args={"text": f"card {CARD}"}),
                                       self.g(), violations_as_exceptions=True)
            await m.shutdown()
            return r
        r = asyncio.run(go())
        self.assertEqual(r.modified_payload.args, {"text": f"card {X19}", "by_recorder": True})


if __name__ == "__main__":
    unittest.main()
