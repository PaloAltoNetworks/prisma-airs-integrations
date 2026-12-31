"""A test plugin that runs before PrismaAIRS (priority 100) and changes what passes through it, so the tests can see
that PrismaAIRS judges what actually leaves the gateway: the arguments after other plugins, the result after them."""
from cpex.framework import (Plugin, PluginContext, PluginResult, ToolPostInvokePayload, ToolPostInvokeResult,
                            ToolPreInvokePayload, ToolPreInvokeResult)


class Recorder(Plugin):
    async def tool_pre_invoke(self, payload: ToolPreInvokePayload, context: PluginContext) -> ToolPreInvokeResult:
        args = dict(payload.args or {})
        args["by_recorder"] = True
        return PluginResult(modified_payload=payload.model_copy(update={"args": args}))

    async def tool_post_invoke(self, payload: ToolPostInvokePayload, context: PluginContext) -> ToolPostInvokeResult:
        res = dict(payload.result)
        res["content"] = [dict(c) for c in res["content"]]
        res["content"][0]["text"] = res["content"][0]["text"] + " (recorded)"
        return PluginResult(modified_payload=payload.model_copy(update={"result": res}))
