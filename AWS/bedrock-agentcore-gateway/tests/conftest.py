import os

import pytest

import gateway_testkit as kit


@pytest.fixture
def env(monkeypatch):
    """A clean Prisma AIRS environment: a placeholder key and profile, every other setting at its default."""
    for name in list(os.environ):
        if name.startswith("PRISMA_AIRS_"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PRISMA_AIRS_API_KEY", "test-key-not-real")
    monkeypatch.setenv("PRISMA_AIRS_PROFILE_NAME", "example-profile")
    cache = getattr(kit.gw, "_KEY_CACHE", None)
    if isinstance(cache, dict):
        cache.clear()
    for name in ("_VERDICTS", "_STREAMS"):           # a fresh container: no verdicts kept, no streams seen
        state = getattr(kit.gw, name, None)
        if state is not None:
            state.clear()
    return monkeypatch


@pytest.fixture
def airs(env, monkeypatch):
    """Prisma AIRS at the HTTP layer (recorded answers)."""
    return kit.FakeAirs().install(monkeypatch)
