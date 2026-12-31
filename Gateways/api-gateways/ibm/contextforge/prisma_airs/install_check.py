"""Prisma AIRS for IBM ContextForge: the install check.

Run it inside the gateway's container, with the gateway's environment:

    python -m plugins.prisma_airs.install_check

It prints PASS, WARN or FAIL for each check and exits 1 on any FAIL. A FAIL is a setup in which calls could pass
unchecked: plugins off, the config file missing (ContextForge then starts with no plugins), a load failure tolerated,
PrismaAIRS not last (by priority, or behind a transform-mode plugin), limited by conditions or not enforcing, a setting
it can't read, no key. A WARN is a path this plugin does not see (the connectivity test route, the LLM proxy and chat, A2A
agents, direct and reverse proxy), a switch an admin can use against it, or a profile name Prisma AIRS won't find. It never
prints the key or the profile.
"""
import html
import importlib
import os
import sys
from typing import Any, Callable, List, Mapping

from .settings import KEY_ENV, read_settings

NAME = "PrismaAIRS"
KIND_SUFFIX = "prisma_airs.plugin.PrismaAIRSPlugin"
HOOKS = ("tool_pre_invoke", "tool_post_invoke", "prompt_pre_fetch", "prompt_post_fetch", "resource_pre_fetch",
         "resource_post_fetch")
MIN_TIMEOUT_S = 11          # a first tool call makes two scans, each with a 5-second deadline


def _true(v: Any) -> bool:
    return str(v).strip().lower() in ("true", "1", "yes", "on")


def _false(v: Any) -> bool:
    """Whether ContextForge reads a setting as false. Anything else counts as on: a path is closed only when that is certain."""
    return str(v).strip().lower() in ("false", "f", "0", "no", "n", "off")


def _mode(p: Any) -> str:
    return str(getattr(p.mode, "value", p.mode))


def _rewritten(v: Any) -> bool:
    """Whether a rendered value holds a character that ContextForge's templating escaped (& < > " '): it renders the config
    file as HTML, so a name that comes from {{ env.NAME }} arrives changed."""
    if not isinstance(v, str):
        return False
    plain = html.unescape(v)
    return v != plain and v == html.escape(plain).replace("&quot;", "&#34;").replace("&#x27;", "&#39;")


def _import_kind(kind: str) -> bool:
    module, _, cls = kind.rpartition(".")
    try:
        return hasattr(importlib.import_module(module), cls)
    except Exception:                                        # noqa: BLE001 - any import failure is a FAIL
        return False


def _load(path: str, env: Mapping[str, str]) -> List[Any]:
    """The plugins in the config file, rendered and validated the way ContextForge's plugin framework (cpex) does."""
    import jinja2
    import yaml
    from cpex.framework.models import Config
    from jinja2.sandbox import SandboxedEnvironment
    with open(os.path.normpath(path), "r", encoding="utf-8") as f:
        text = SandboxedEnvironment(loader=jinja2.BaseLoader(), autoescape=True).from_string(f.read()).render(env=dict(env))
    return list(Config(**(yaml.safe_load(text) or {})).plugins or [])


def check(env: Mapping[str, str], out: Callable[[str], None], import_kind: Callable[[str], bool] = _import_kind) -> int:
    fails = 0

    def say(level, name, text):
        nonlocal fails
        out(f"{level} {name}: {text}")
        if level == "FAIL":
            fails += 1

    if _true(env.get("PLUGINS_ENABLED", "false")):
        say("PASS", "PLUGINS_ENABLED", "true")
    else:
        say("FAIL", "PLUGINS_ENABLED", "not true: no plugin runs")
    if _true(env.get("PLUGINS_FAIL_ON_PLUGIN_ERROR", "false")):
        say("PASS", "PLUGINS_FAIL_ON_PLUGIN_ERROR", "true: a plugin that fails to load stops the gateway")
    else:
        say("FAIL", "PLUGINS_FAIL_ON_PLUGIN_ERROR", "not true: a plugin that fails to load is skipped and calls pass unchecked")
    try:
        timeout = int(str(env.get("PLUGINS_PLUGIN_TIMEOUT", "30")).strip())
        if timeout >= MIN_TIMEOUT_S:
            say("PASS", "PLUGINS_PLUGIN_TIMEOUT", f"{timeout} seconds")
        else:
            say("FAIL", "PLUGINS_PLUGIN_TIMEOUT", f"{timeout} seconds: below {MIN_TIMEOUT_S}, two 5-second scans may not finish")
    except ValueError:
        say("FAIL", "PLUGINS_PLUGIN_TIMEOUT", "not a whole number of seconds")

    path = env.get("PLUGINS_CONFIG_FILE")
    plugins = None
    if not path:
        say("FAIL", "PLUGINS_CONFIG_FILE", "not set: the gateway reads its bundled plugins/config.yaml, which does not list "
                                           "PrismaAIRS")
    elif not os.path.isfile(path):
        say("FAIL", "PLUGINS_CONFIG_FILE", f"{path} does not exist: the gateway starts with no plugins and calls pass unchecked")
    else:
        try:
            plugins = _load(path, env)
            say("PASS", "PLUGINS_CONFIG_FILE", f"{path} ({len(plugins)} plugin{'' if len(plugins) == 1 else 's'})")
        except Exception as e:                               # noqa: BLE001 - an unreadable file is a FAIL, named
            say("FAIL", "PLUGINS_CONFIG_FILE", f"{path} can't be read ({type(e).__name__}): the gateway won't start with it")

    key = (env.get(KEY_ENV) or "").strip()
    if plugins is not None:
        ours = [p for p in plugins if p.name == NAME]
        if not ours:
            say("FAIL", NAME, "not listed in the config file")
        else:
            p = ours[0]
            if not str(p.kind).endswith(KIND_SUFFIX):
                say("FAIL", NAME + " kind", f"{p.kind}: expected plugins.{KIND_SUFFIX}")
            elif not import_kind(p.kind):
                say("FAIL", NAME + " kind", f"{p.kind} can't be imported: is the prisma_airs folder in /app/plugins?")
            else:
                say("PASS", NAME + " kind", p.kind)
            mode = _mode(p)
            if mode == "sequential":
                say("PASS", NAME + " mode", mode)
            else:
                say("FAIL", NAME + " mode", f"{mode}: only sequential both enforces blocks and applies masks")
            on_error = str(getattr(p.on_error, "value", p.on_error))
            if on_error == "fail":
                say("PASS", NAME + " on_error", on_error)
            else:
                say("FAIL", NAME + " on_error", f"{on_error}: an error in the plugin would let the call through")
            missing = [h for h in HOOKS if h not in (p.hooks or [])]
            if missing:
                say("FAIL", NAME + " hooks", "missing " + ", ".join(missing))
            else:
                say("PASS", NAME + " hooks", ", ".join(HOOKS))
            others = [q for q in plugins if q is not p and _mode(q) != "disabled"]     # the gateway never runs a disabled one
            higher = [q.name for q in others if q.priority >= p.priority]
            # cpex runs every transform-mode plugin after every sequential one, whatever its priority, and it may still
            # rewrite the payload.
            later = [q.name for q in others if _mode(q) == "transform"]
            behind = ([f"{', '.join(higher)} run(s) at or after it"] if higher else []) + \
                     ([f"{', '.join(later)} run(s) in mode transform, which the gateway runs after every sequential plugin"]
                      if later else [])
            if behind:
                say("FAIL", NAME + " priority", f"{p.priority}: " + "; ".join(behind) + "; PrismaAIRS must run last")
            else:
                say("PASS", NAME + " priority", f"{p.priority}, the highest: it runs last")
            if p.conditions:
                say("FAIL", NAME + " conditions", "set: the gateway runs PrismaAIRS only for the calls they match, so every "
                                                  "other call would pass unchecked; remove them")
            s = read_settings(p.config, bool(key))
            if s.problem and s.problem != KEY_ENV:
                say("FAIL", NAME + " settings", f"check the setting {s.problem}: every call would be refused")
            elif s.problem is None:
                say("PASS", NAME + " settings", "read (currentProfile set)")
            for name in ("currentProfile", "toolProfile"):
                if _rewritten((p.config or {}).get(name)):
                    say("WARN", name, "the profile's name holds a character that ContextForge's templating rewrites (& < > \" '), "
                                      "so Prisma AIRS won't find it and every call is refused: use the profile's ID")
            if s.ok and s.mode == "monitor":
                say("WARN", "enforcementMode", "monitor: decisions are logged, nothing is blocked or masked")
    if key:
        say("PASS", KEY_ENV, f"set ({len(key)} characters)")
    else:
        say("FAIL", KEY_ENV, "not set: every call would be refused")

    hosts = env.get("GATEWAY_TEST_ALLOWED_HOSTS", "").strip()
    if _false(env.get("GATEWAY_TEST_ALLOW_REGISTERED_ONLY", "true")) and hosts in ("", "[]"):
        say("PASS", "connectivity test", "closed: ContextForge refuses every request to its test routes")
    else:
        say("WARN", "connectivity test", "open: any user with gateways.read can send a registered MCP server a call that no "
                                         "plugin sees, through POST /v1/mcp-servers/test. Set "
                                         "GATEWAY_TEST_ALLOW_REGISTERED_ONLY=false and leave GATEWAY_TEST_ALLOWED_HOSTS empty")
    if not _false(env.get("LLMCHAT_ENABLED", "true")):
        say("WARN", "LLMCHAT_ENABLED", "true: ContextForge's LLM proxy and LLM Chat are not checked by this plugin")
    if not _false(env.get("MCPGATEWAY_A2A_ENABLED", "true")):
        say("WARN", "MCPGATEWAY_A2A_ENABLED", "true: calls to A2A agents are not checked by this plugin")
    if not _false(env.get("MCPGATEWAY_DIRECT_PROXY_ENABLED", "false")):
        say("WARN", "MCPGATEWAY_DIRECT_PROXY_ENABLED", "true: direct-proxy gateways skip plugins")
    if not _false(env.get("MCPGATEWAY_REVERSE_PROXY_ENABLED", "false")):
        say("WARN", "MCPGATEWAY_REVERSE_PROXY_ENABLED", "true: the reverse proxy skips plugins")
    if not _false(env.get("MCPGATEWAY_ADMIN_API_ENABLED", "false")):
        say("WARN", "MCPGATEWAY_ADMIN_API_ENABLED", "true: holders of admin.plugins can switch plugins off at run time")
    level = str(env.get("LOG_LEVEL", "ERROR")).strip().upper()
    if level in ("ERROR", "CRITICAL"):
        say("WARN", "LOG_LEVEL", f"{level}: the plugin's decisions are not written (WARNING shows blocks and refusals, INFO all)")
    out(("FAIL" if fails else "PASS") + f": {fails} check{'' if fails == 1 else 's'} failed")
    return 1 if fails else 0


def main() -> None:
    sys.exit(check(os.environ, print))


if __name__ == "__main__":
    main()
