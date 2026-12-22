"""Builders for the plugin tests: a plugin wired to a stand-in Prisma AIRS, a tool record, a hook context."""
import os
from types import SimpleNamespace
from typing import Any, Optional

from cpex.framework import GlobalContext, PluginConfig, PluginContext
from pydantic import BaseModel

from prisma_airs.plugin import PrismaAIRSPlugin
from prisma_airs.settings import KEY_ENV
from tests.fake_airs import FakeAirs

KEY = "k" * 48
CARD = "4111 1111 1111 1111"
X19 = "X" * len(CARD)
HOOKS = ["tool_pre_invoke", "tool_post_invoke", "prompt_pre_fetch", "prompt_post_fetch", "resource_pre_fetch",
         "resource_post_fetch"]
PROFILE = {"currentProfile": "example-profile"}
_NONE = object()


class ResourceContent(BaseModel):
    """The gateway's resource content type, as measured."""
    type: str = "resource"
    id: Optional[str] = None
    uri: str
    mime_type: Optional[str] = None
    text: Optional[str] = None
    blob: Optional[str] = None
    meta: Optional[Any] = None


def make(cfg=None, mode="sequential", key=KEY):
    """A plugin with cfg as its config (PROFILE when None) and the key in the environment while it loads."""
    old = os.environ.pop(KEY_ENV, None)
    if key is not None:
        os.environ[KEY_ENV] = key
    try:
        p = PrismaAIRSPlugin(PluginConfig(name="PrismaAIRS", kind="prisma_airs.plugin.PrismaAIRSPlugin", hooks=HOOKS,
                                          mode=mode, priority=1000, config=PROFILE if cfg is None else cfg))
    finally:
        os.environ.pop(KEY_ENV, None)
        if old is not None:
            os.environ[KEY_ENV] = old
    fake = FakeAirs(key or "")
    p._transport = fake.transport
    return p, fake


def tool(name="orders-echo", description="Return the given text unchanged.", url="http://orders-mcp:8080/mcp"):
    return SimpleNamespace(name=name, title=None, description=description, url=url, gateway_id="gw-1", version=1,
                           input_schema={"type": "object", "properties": {"text": {"type": "string"}}},
                           output_schema=None, annotations={})


def ctx(t=_NONE, gateway=_NONE, rid="req-1", user="ada@example.com"):
    md = {}
    t = tool() if t is _NONE else t
    gateway = SimpleNamespace(name="orders-mcp") if gateway is _NONE else gateway
    if t is not None:
        md["tool"] = t
    if gateway is not None:
        md["gateway"] = gateway
    return PluginContext(global_context=GlobalContext(request_id=rid, user={"email": user}, tenant_id="team-1",
                                                      server_id="gw-1", metadata=md))
