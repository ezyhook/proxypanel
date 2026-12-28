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
    monkeypatch.setattr(app, "USER_TOUCH", {})
    monkeypatch.setattr(app, "_STATS", {})
    monkeypatch.setattr(app, "_BACKOFF", {})
    monkeypatch.setattr(app, "HEALTH", {})
    monkeypatch.setattr(app, "HSTATE", {})
    monkeypatch.setattr(app, "_FORCE_IP", set())
    monkeypatch.setattr(app, "_MANUAL_CHECK", set())
    monkeypatch.setattr(app, "_KICK", None)
    monkeypatch.setattr(app, "_SUSPEND_OFFSET", None)
    monkeypatch.setattr(app, "_RESUME_AT", None)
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


@pytest.mark.parametrize("v4,v6,expected", [
    ("[]", "[]", False),
    ('[{"dst":"default","dev":"eth0"}]', "[]", True),
    ("[]", '[{"dst":"default","dev":"eth0"}]', True),
    ('[{"dst":"default","type":"blackhole"}]', "[]", False),
    (None, "[]", None),
    ("bad JSON", "[]", None),
    (None, '[{"dst":"default"}]', True),
])
def test_has_default_route(app, monkeypatch, v4, v6, expected):
    async def run(*args, **kwargs):
        data = v4 if "-4" in args else v6
        return (1, "", "error") if data is None else (0, data, "")

    monkeypatch.setattr(app, "run", run)
    assert asyncio.run(app.has_default_route()) is expected


@pytest.mark.parametrize("route,enabled,http_ok,offline", [
    (False, True, None, True),
    (False, True, True, False),
    (True, True, None, False),
    (None, True, None, False),
    (False, False, None, False),
])
def test_failed_probe_route_classification(app, health_setup, monkeypatch, route, enabled, http_ok, offline):
    cfg, state, _ = health_setup
    cfg["health"]["check_default_route"] = enabled
    state["since_monotonic"] = time.monotonic() - 20
    cfg["notify"]["fail_threshold"] = 1
    events = []

    async def probe(*args):
        return {"ok": False, "checked_at": time.time(), "error": "timeout", "http_ok": http_ok}

    async def has_route():
        return route

    monkeypatch.setattr(app, "probe", probe)
    monkeypatch.setattr(app, "has_default_route", has_route)
    monkeypatch.setattr(app, "event", lambda *a, **kw: events.append(kw.get("kind")))
    asyncio.run(app.health_cycle())
    h = app.HEALTH["a"]
    assert bool(h.get("offline")) is offline
    assert h["ok"] is (None if offline else False)
    assert h["error"] == "timeout"
    assert events == ([] if offline else ["down"])


def test_success_does_not_query_default_route(app, health_setup, monkeypatch):
    _, state, calls = health_setup
    state["since_monotonic"] = time.monotonic() - 20

    async def has_route():
        pytest.fail("No route lookup is needed for a successful probe")

    monkeypatch.setattr(app, "has_default_route", has_route)
    asyncio.run(app.health_cycle())
    assert calls == [1081]
    assert app.HEALTH["a"]["ok"] is True


def test_offline_preserves_existing_down_state(app, health_setup, monkeypatch):
    cfg, _, _ = health_setup
    events = []
    monkeypatch.setattr(app, "event", lambda *a, **kw: events.append(kw.get("kind")))
    app.HSTATE["a"] = {"fails": 3, "down": True}
    app.health_transition(cfg, "a", {"ok": None, "offline": True}, {})
    assert app.HSTATE["a"] == {"fails": 0, "down": True}
    assert not events
    app.health_transition(cfg, "a", {"ok": True, "rtt_ms": 100}, {})
    assert events == ["recover"]


def test_resume_invalidates_health_and_keeps_confirmed_outage(app, health_setup, monkeypatch):
    cfg, state, calls = health_setup
    state["since_monotonic"] = time.monotonic() - 20
    app.HEALTH["a"] = {"ok": True, "rtt_ms": 100, "ip": "192.0.2.1"}
    app.HEALTH["stopped"] = {"ok": None, "checked_at": time.time()}
    app.HSTATE["a"] = {"fails": 1, "down": True}
    monkeypatch.setattr(app, "suspend_offset", lambda: 60.0)
    app.observe_resume()  # initial sample is not a resume
    assert app.HEALTH["a"]["ok"] is True
    monkeypatch.setattr(app, "suspend_offset", lambda: 120.0)
    app.observe_resume()
    assert app.HEALTH["a"] == {"ok": None, "resuming": True, "ip": "192.0.2.1"}
    assert not app.HEALTH["stopped"].get("resuming")
    assert app.HSTATE["a"] == {"fails": 0, "down": True}
    assert "a" in app._FORCE_IP
    assert asyncio.run(app.health_cycle()) == app._RESUME_AT + cfg["health"]["resume_grace"]
    assert not calls

    async def route():
        return True

    monkeypatch.setattr(app, "has_default_route", route)
    monkeypatch.setattr(app, "_RESUME_AT", time.monotonic() - cfg["health"]["resume_grace"] - 1)
    assert asyncio.run(app.health_cycle()) is None
    assert calls == [1081]
    assert app.HEALTH["a"]["ok"] is True


def test_manual_check_bypasses_resume_grace(app, health_setup, monkeypatch):
    _, state, calls = health_setup
    state["since_monotonic"] = time.monotonic() - 20
    monkeypatch.setattr(app, "_RESUME_AT", time.monotonic())
    app.kick("a", immediate=True)
    assert asyncio.run(app.health_cycle()) is None
    assert calls == [1081]


def test_probe_started_before_sleep_is_discarded(app, health_setup, monkeypatch):
    _, state, _ = health_setup
    state["since_monotonic"] = time.monotonic() - 20
    monkeypatch.setattr(app, "suspend_offset", lambda: 0.0)

    async def probe(*args):
        monkeypatch.setattr(app, "suspend_offset", lambda: 60.0)
        return {"ok": True, "checked_at": time.time()}

    monkeypatch.setattr(app, "probe", probe)
    assert asyncio.run(app.health_cycle()) is not None
    assert "a" not in app.HEALTH
    assert "a" in app._FORCE_IP
    assert "a" not in app.HSTATE


def test_resume_clock_unavailable(app, health_setup, monkeypatch):
    monkeypatch.setattr(app, "suspend_offset", lambda: None)
    app.observe_resume()
    assert app._RESUME_AT is None


def test_resume_waits_for_route_before_probing(app, health_setup, monkeypatch):
    _, state, calls = health_setup
    state["since_monotonic"] = time.monotonic() - 60
    monkeypatch.setattr(app, "_RESUME_AT", time.monotonic() - 30)
    app.HEALTH["a"] = {"ok": None, "resuming": True}
    online = False

    async def route():
        return online

    monkeypatch.setattr(app, "has_default_route", route)
    assert asyncio.run(app.health_cycle()) is not None
    assert not calls and app.HEALTH["a"]["offline"]
    online = True
    asyncio.run(app.health_cycle())
    assert calls == [1081]


def test_backoff_is_local_and_manual_bypasses(app, health_setup, monkeypatch):
    cfg, state, calls = health_setup
    state["since_monotonic"] = time.monotonic() - 20
    cfg["notify"]["fail_threshold"] = 10
    cfg["health"]["check_default_route"] = False

    async def fail(*args):
        calls.append(args[0])
        return {"ok": False, "checked_at": time.time()}

    monkeypatch.setattr(app, "probe", fail)
    for _ in range(4):
        asyncio.run(app.health_cycle())
    assert len(calls) == 3 and "a" in app._BACKOFF
    app.kick("a", immediate=True)
    asyncio.run(app.health_cycle())
    assert len(calls) == 4 and "a" not in app._BACKOFF
    assert app.health_stats("a")["samples"] == 3
    asyncio.run(app.health_cycle())
    assert "a" in app._BACKOFF
    app.reset_delays()
    assert not app._BACKOFF and app.HSTATE["a"]["fails"] == 0


def test_dns_log_requires_matching_host_and_pid(app, monkeypatch):
    async def run(*args, **kwargs):
        assert "_PID=42" in args and "pp-a.service" in args and "--since=@1234.000000" in args
        return 0, "dial: lookup check.test. on 2001:db8::1: read udp: i/o timeout", ""

    monkeypatch.setattr(app, "run", run)
    for host, expected in (("other.test", "timeout"), ("check.test", "dns")):
        result = {"ok": False, "error_kind": "timeout", "failures": [{"host": host, "kind": "timeout"}]}
        asyncio.run(app.correlate_dns("pp-a.service", 42, 1234, result))
        assert result["error_kind"] == expected
        assert "2001:db8" not in str(result)


def test_route_change_during_probe_discards_failures(app, health_setup, monkeypatch):
    cfg, state, _ = health_setup
    state["since_monotonic"] = time.monotonic() - 20
    cfg["health"]["check_default_route"] = False
    routes = iter([("eth0",), ("wlan0",)])
    monkeypatch.setattr(app, "route_signature", lambda: next(routes))

    async def probe(*args):
        return {"ok": False}

    monkeypatch.setattr(app, "probe", probe)
    assert asyncio.run(app.health_cycle()) is not None
    assert "a" not in app.HEALTH
    assert "a" not in app.HSTATE
    assert "a" in app._FORCE_IP


def test_awg_udp_failure_does_not_override_tcp(app, health_setup, monkeypatch):
    cfg, state, calls = health_setup
    state["since_monotonic"] -= 20
    tunnel = cfg["tunnels"]["a"]
    tunnel.update(kind="amnezia-box", native=True, _awg_dns="10.77.0.1")

    async def check_udp(port, dns, timeout):
        assert port == 1081 and dns == "10.77.0.1"
        return {"udp": {"ok": True, "ms": 5}, "uot": {"ok": False, "error": "таймаут DNS"}}

    monkeypatch.setattr(app.awg_probe, "check_udp", check_udp)
    asyncio.run(app.health_cycle())
    result = app.HEALTH["a"]
    assert calls == [1081] and result["ok"] and result["udp"]["ok"] and not result["uot"]["ok"]
    assert app.HSTATE["a"]["fails"] == 0
    tunnel["udp_check"] = False
    asyncio.run(app.health_cycle())
    assert "uot" not in app.HEALTH["a"] and "udp" not in app.HEALTH["a"]
