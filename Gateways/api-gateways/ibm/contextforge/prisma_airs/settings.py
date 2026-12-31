"""Prisma AIRS for IBM ContextForge: the plugin's settings.

Read strictly: an unset or blank value takes the default; a value that can't be read is a problem named by its setting, and so
is a name that is no setting (the one meant would silently keep its default). Every call is then refused with a message that
names the setting and never its value. ContextForge adds no names of its own to this mapping. Reading never raises. The API
key is not a setting: it comes from the environment variable PRISMA_AIRS_API_KEY only, because ContextForge shows plugin
settings to its admins.
"""
import math
import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional

KEY_ENV = "PRISMA_AIRS_API_KEY"
DEFAULT_ENDPOINT = "service.api.aisecurity.paloaltonetworks.com"
SCAN_PATH = "/v1/scan/sync/request"
# One of Prisma AIRS's API hosts, so the key can't be sent anywhere else: service (US), service-<two-letter region>, and
# service-frmod (FedRAMP Moderate).
ENDPOINT_RE = re.compile(r"^service(-[a-z]{2}|-frmod)?\.api\.aisecurity\.paloaltonetworks\.com$")
APP_NAME_RE = re.compile(r"^[A-Za-z0-9._\- ]{1,64}$")
DIGITS_RE = re.compile(r"^[0-9]{1,9}$")
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,39}")                   # a name that can stand in a message

SETTING_NAMES = ("currentProfile", "toolProfile", "enforcementMode", "failOpen", "onScanError", "maxScanChars",
                 "truncationFailClosed", "applyDlpMasking", "appName", "agentId", "agentVersion", "prismaAirsEndpoint",
                 "checkToolDefinitions")


def config_message(name: str) -> str:
    return f"Prisma AIRS is not configured correctly, so it refused this request. Check the setting: {name}."


@dataclass(frozen=True)
class Settings:
    """The plugin's settings as read. problem is the first setting that could not be read (or the key's variable)."""
    mode: str = "enforce"
    fail_open: bool = False
    on_scan_error: str = "block"
    max_scan_chars: int = 100000
    trunc_fail_closed: bool = True
    apply_mask: bool = False
    app_name: str = "Gateway"
    agent_id: str = ""
    agent_version: str = ""
    endpoint: str = DEFAULT_ENDPOINT
    scan_url: str = "https://" + DEFAULT_ENDPOINT + SCAN_PATH
    profile: str = ""
    tool_profile: str = ""
    check_definitions: bool = True
    problem: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.problem is None

    @property
    def message(self) -> Optional[str]:
        return config_message(self.problem) if self.problem else None


_UNSET = object()
_BAD = object()


def _text(v: Any) -> Any:
    """A scalar as trimmed text: None and blank are unset; a mapping, list or other object can't be read."""
    if v is None:
        return _UNSET
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return str(v) if math.isfinite(v) else _BAD
    if isinstance(v, str):
        s = v.strip()
        return _UNSET if s == "" else s
    return _BAD


def read_settings(config: Optional[Mapping[str, Any]], key_present: bool) -> Settings:
    """The settings from a plugin's config mapping (the YAML file's, or a team binding's merged over it). Never raises."""
    problems = []
    if config is None:
        config = {}
    if not isinstance(config, Mapping):
        problems.append("config")
        config = {}
    for k in config:
        if not (isinstance(k, str) and k in SETTING_NAMES):
            problems.append(("a name" if not isinstance(k, str) or not NAME_RE.fullmatch(k) else k) + " (no setting has this name)")

    def raw(name):
        try:
            return _text(config.get(name))
        except Exception:                                    # noqa: BLE001 - an odd mapping is a problem, not a crash
            return _BAD

    def text(name, default, check=None):
        v = raw(name)
        if v is _UNSET:
            return default
        if v is _BAD or (check is not None and not check(v)):
            problems.append(name)
            return default
        return v

    def flag(name, default):
        v = raw(name)
        if v is _UNSET:
            return default
        if v is not _BAD and v.lower() in ("true", "false"):
            return v.lower() == "true"
        problems.append(name)
        return default

    def number(name, default, lo, hi):
        try:
            v = config.get(name)
        except Exception:                                    # noqa: BLE001
            v = None
        if isinstance(v, bool):
            problems.append(name)
            return default
        t = raw(name)
        if t is _UNSET:
            return default
        if t is _BAD or not DIGITS_RE.match(t):
            problems.append(name)
            return default
        n = int(t)
        if n < lo or n > hi:
            problems.append(name)
            return default
        return n

    def one_of(name, default, allowed):
        v = raw(name)
        if v is _UNSET:
            return default
        if v is not _BAD and v.lower() in allowed:
            return v.lower()
        problems.append(name)
        return default

    mode = one_of("enforcementMode", "enforce", ("enforce", "monitor"))
    fail_open = flag("failOpen", False)
    on_scan_error = one_of("onScanError", "block", ("block", "allow"))
    max_scan_chars = number("maxScanChars", 100000, 1, 2097152)
    trunc_fail_closed = flag("truncationFailClosed", True)
    apply_mask = flag("applyDlpMasking", False)
    app_name = text("appName", "Gateway", lambda s: bool(APP_NAME_RE.match(s)))
    agent_id = text("agentId", "")
    agent_version = text("agentVersion", "")
    endpoint = text("prismaAirsEndpoint", DEFAULT_ENDPOINT, lambda s: bool(ENDPOINT_RE.match(s.lower()))).lower()
    profile = text("currentProfile", "")
    if not profile and "currentProfile" not in problems:
        problems.append("currentProfile")
    tool_profile = text("toolProfile", "") or profile
    check_definitions = flag("checkToolDefinitions", True)
    if not key_present:
        problems.append("PRISMA_AIRS_API_KEY")
    return Settings(mode=mode, fail_open=fail_open, on_scan_error=on_scan_error, max_scan_chars=max_scan_chars,
                    trunc_fail_closed=trunc_fail_closed, apply_mask=apply_mask, app_name=app_name, agent_id=agent_id,
                    agent_version=agent_version, endpoint=endpoint, scan_url="https://" + endpoint + SCAN_PATH,
                    profile=profile, tool_profile=tool_profile, check_definitions=check_definitions,
                    problem=problems[0] if problems else None)
