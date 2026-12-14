"""Опциональное восстановление: без реальных systemctl и сетевых запросов."""
import asyncio
import time

import pytest


@pytest.fixture
def recovery_setup(app, monkeypatch, tmp_path):
    cfg = app.parse_config("tunnels: {a: {port: 1081, cmd: x, recovery: {enabled: true, fail_threshold: 3}}}")
    state = {"active": "active", "pid": 42, "since_monotonic": time.monotonic() - 60}
    calls = []

    async def units_status(units):
        return {"pp-a.service": state}

    async def sctl(*args):
        calls.append(args)
        return 0, "", ""

    async def route():
        return True

    monkeypatch.setattr(app, "RECOVERY_FILE", tmp_path / "recovery.json")
    monkeypatch.setattr(app, "_RECOVERY_FAILURES", {})
    monkeypatch.setattr(app, "_RECOVERY_WARNED", set())
    monkeypatch.setattr(app, "USER_TOUCH", {})
    monkeypatch.setattr(app, "_STATS", {})
    monkeypatch.setattr(app, "_BACKOFF", {})
    monkeypatch.setattr(app, "HEALTH", {})
    monkeypatch.setattr(app, "_FORCE_IP", set())
    monkeypatch.setattr(app, "_KICK", None)
    monkeypatch.setattr(app, "_RESUME_AT", None)
    monkeypatch.setattr(app, "observe_resume", lambda: None)
    monkeypatch.setattr(app, "pending_apply", lambda: False)
    monkeypatch.setattr(app, "load_config", lambda: cfg)
    monkeypatch.setattr(app, "units_status", units_status)
    monkeypatch.setattr(app, "has_default_route", route)
    monkeypatch.setattr(app, "sctl", sctl)
    monkeypatch.setattr(app, "event", lambda *args, **kwargs: None)
    return cfg, state, calls


def cycle(app, setup, *, route=True, manual=False, result=None):
    cfg, state, _ = setup
    result = {"ok": False, "failures": [{"host": host, "kind": "timeout"} for host in ("a", "b")], **(result or {})}
    asyncio.run(app.recovery_cycle(cfg, {"pp-a.service": state},
                                  {"a": result},
                                  {"a"} if manual else set(), None, route))


def test_recovery_threshold_and_persistent_cooldown(app, recovery_setup):
    _, _, calls = recovery_setup
    for _ in range(2):
        cycle(app, recovery_setup)
    assert not calls
    cycle(app, recovery_setup)
    assert calls == [("try-restart", "pp-a.service")]
    assert app.RECOVERY_FILE.stat().st_mode & 0o777 == 0o600
    app.USER_TOUCH.clear()
    app._RECOVERY_FAILURES.clear()
    for _ in range(3):
        cycle(app, recovery_setup)
    assert len(calls) == 1


@pytest.mark.parametrize("reason", ["disabled", "offline", "unknown", "manual", "http", "inactive", "pending"])
def test_recovery_safety(app, recovery_setup, monkeypatch, reason):
    cfg, state, calls = recovery_setup
    if reason == "disabled":
        cfg["tunnels"]["a"]["recovery"]["enabled"] = False
    if reason == "inactive":
        state["active"] = "inactive"
    if reason == "pending":
        monkeypatch.setattr(app, "pending_apply", lambda: True)
    for _ in range(5):
        cycle(app, recovery_setup, route=False if reason == "offline" else None if reason == "unknown" else True,
              manual=reason == "manual", result={"ok": False, "http_ok": reason == "http"})
    assert not calls
    assert not app.RECOVERY_FILE.exists()


def test_recovery_limit_and_bad_history(app, recovery_setup):
    cfg, _, _ = recovery_setup
    policy = cfg["tunnels"]["a"]["recovery"]
    now = int(time.time())
    app.RECOVERY_FILE.write_text(f'{{"a": [{now-1200}, {now-900}, {now-600}]}}')
    assert app.reserve_recovery("a", policy) == "limit"
    app.RECOVERY_FILE.write_text("invalid")
    with pytest.raises(ValueError):
        app.reserve_recovery("a", policy)


@pytest.mark.parametrize("raw", ["{enabled: yesplease}", "{fail_threshold: true}", "{cooldown: 0}",
                                 "{max_attempts: 0}", "{window: 0}", "{unknown: 1}"])
def test_invalid_recovery_config(app, raw):
    with pytest.raises(app.ConfigError, match="recovery"):
        app.parse_config("tunnels: {a: {port: 1081, cmd: x, recovery: " + raw + "}}")


def test_recovery_default_disabled(app):
    cfg = app.parse_config("tunnels: {a: {port: 1081, cmd: x}}")
    assert cfg["tunnels"]["a"]["recovery"]["enabled"] is False


@pytest.mark.parametrize("reason", ["one_site", "partial", "status", "shared", "user", "new_pid", "grace", "bridge", "pending_check"])
def test_no_recovery_when_uncertain(app, recovery_setup, monkeypatch, reason):
    cfg, state, calls = recovery_setup
    bad = {"ok": False, "failures": [{"host": host, "kind": "timeout"} for host in ("a", "b")]}
    results = {"a": bad}
    states = {"pp-a.service": state}
    if reason == "one_site":
        bad["failures"].pop()
    if reason == "partial":
        bad["passed"] = 1
    if reason == "status":
        bad["failures"][0]["kind"] = "status"
    if reason == "shared":
        cfg["tunnels"]["b"] = dict(cfg["tunnels"]["a"])
        states["pp-b.service"] = state
        results["b"] = bad
    if reason == "user":
        app.touch("pp-a.service")
    if reason == "new_pid":
        states["pp-a.service"] = {**state, "pid": 88}
    if reason == "grace":
        state["since_monotonic"] = time.monotonic()
    if reason == "bridge":
        cfg["tunnels"]["a"]["_http_mode"] = "bridge"
    if reason == "pending_check":
        monkeypatch.setattr(app, "_MANUAL_CHECK", {"a"})
    for _ in range(5):
        asyncio.run(app.recovery_cycle(cfg, states, results, set(), None, True))
    assert not calls
    assert not app.RECOVERY_FILE.exists()


def test_global_policy_per_tunnel_override(app):
    cfg = app.parse_config("""health:
  recovery: {enabled: true, fail_threshold: 6}
tunnels:
  a: {cmd: x, port: 1101}
  b: {cmd: x, port: 1102, recovery: {enabled: false}}
  c: {cmd: x, socks: false}
""")
    assert cfg["tunnels"]["a"]["recovery"]["enabled"]
    assert cfg["tunnels"]["a"]["recovery"]["fail_threshold"] == 6
    assert not cfg["tunnels"]["b"]["recovery"]["enabled"]
    assert not cfg["tunnels"]["c"]["recovery"]["enabled"]


def test_failure_streak_survives_skipped_cycle(app, recovery_setup):
    _, state, calls = recovery_setup
    cycle(app, recovery_setup)
    cycle(app, recovery_setup)
    app._BACKOFF["a"] = (app.recovery_identity(state), time.monotonic() + 60)
    asyncio.run(app.recovery_cycle(recovery_setup[0], {"pp-a.service": state}, {}, set(), None, None))
    cycle(app, recovery_setup)
    assert calls == [("try-restart", "pp-a.service")]
