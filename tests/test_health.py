"""Регрессии health-check: Type=simple активен раньше готовности туннеля."""
import asyncio
import time

import pytest


@pytest.fixture
def health_setup(app, monkeypatch):
    cfg = app.parse_config("singbox: {enabled: false}\ntunnels:\n  a: {port: 1081, cmd: x}\n")
    state = {"active": "active", "since_monotonic": time.monotonic() - 1}
    calls = []

    async def units_status(units):
        return {app.unit_of("a"): state}

    async def probe(port, h, with_ip, http_port=None):
        calls.append(port)
        return {"ok": True, "checked_at": time.time()}

    monkeypatch.setattr(app, "load_config", lambda: cfg)
    monkeypatch.setattr(app, "units_status", units_status)
    monkeypatch.setattr(app, "probe", probe)
    monkeypatch.setattr(app, "HEALTH", {})
    monkeypatch.setattr(app, "HSTATE", {})
    monkeypatch.setattr(app, "_FORCE_IP", set())
    monkeypatch.setattr(app, "_MANUAL_CHECK", set())
    monkeypatch.setattr(app, "_KICK", None)
    return cfg, state, calls


def test_startup_grace_defers_probe_and_clears_old_failures(app, health_setup):
    _, state, calls = health_setup
    app.HSTATE["a"] = {"fails": 1, "down": True}
    ready = asyncio.run(app.health_cycle())
    assert ready == state["since_monotonic"] + 10
    assert calls == []
    assert app.HEALTH["a"] == {"ok": None, "starting": True}
    assert "a" not in app.HSTATE

    state["since_monotonic"] = time.monotonic() - 20
    assert asyncio.run(app.health_cycle()) is None
    assert calls == [1081]
    assert app.HEALTH["a"]["ok"] is True


def test_manual_check_bypasses_grace(app, health_setup):
    _, _, calls = health_setup
    asyncio.run(app.check_now("a"))
    assert asyncio.run(app.health_cycle()) is None
    assert calls == [1081]
    assert not app._MANUAL_CHECK


def test_automatic_kick_respects_grace(app, health_setup):
    _, _, calls = health_setup
    app.kick("a")
    asyncio.run(app.health_cycle())
    assert not calls
    assert "a" in app._FORCE_IP


@pytest.mark.parametrize("reason", ["disabled", "missing_timestamp"])
def test_no_grace_when_disabled_or_timestamp_unknown(app, health_setup, reason):
    cfg, state, calls = health_setup
    if reason == "disabled":
        cfg["health"]["startup_grace"] = 0
    else:
        state["since_monotonic"] = None
    assert asyncio.run(app.health_cycle()) is None
    assert calls == [1081]


def test_inactive_unit_is_not_probed_even_on_manual_check(app, health_setup):
    _, state, calls = health_setup
    state["active"] = "inactive"
    app.kick("a", immediate=True)
    assert asyncio.run(app.health_cycle()) is None
    assert not calls
    assert app.HEALTH["a"]["ok"] is None
    assert not app.HEALTH["a"].get("starting")


def test_units_status_reads_monotonic_timestamp(app, monkeypatch):
    async def sctl(*args):
        assert "ActiveEnterTimestampMonotonic" in args[-1]
        return 0, "Id=pp-a.service\nActiveState=active\nActiveEnterTimestampMonotonic=12500000\n", ""

    monkeypatch.setattr(app, "sctl", sctl)
    result = asyncio.run(app.units_status(["pp-a.service"]))
    assert result["pp-a.service"]["since_monotonic"] == 12.5
