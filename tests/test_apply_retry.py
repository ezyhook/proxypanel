"""Повторное применение конфигурации после ошибок systemd."""
import asyncio

import pytest


@pytest.fixture
def apply_setup(app, conf_dir, tmp_path, monkeypatch):
    calls = []
    failure = []
    for name in ("UNIT_DIR", "RUN_DIR", "ENV_DIR", "PCHAINS_DIR", "APPS_DIR"):
        monkeypatch.setattr(app, name, tmp_path / name)
    monkeypatch.setattr(app, "STATE", {})
    monkeypatch.setattr(app, "preflight", lambda *args: {})

    async def no_units(units):
        return {}

    async def sctl(*args):
        calls.append(args)
        return (1, "", "test failure") if args in failure else (0, "", "")

    monkeypatch.setattr(app, "units_status", no_units)
    monkeypatch.setattr(app, "sctl", sctl)
    return calls, failure


def test_reload_failure_retries_new_and_changed_units(app, apply_setup):
    calls, failure = apply_setup
    app.CONF_FILE.write_text("tunnels: {a: {port: 1081, cmd: x}}\n")
    asyncio.run(app.apply_config())
    original_hash = app.STATE["applied_hash"]
    calls.clear()
    app.CONF_FILE.write_text(
        "tunnels: {a: {port: 1081, cmd: y}, b: {port: 1082, cmd: x}}\n"
    )
    failure.append(("daemon-reload",))
    with pytest.raises(RuntimeError, match="daemon-reload"):
        asyncio.run(app.apply_config())
    assert calls == [("daemon-reload",)]
    assert app.STATE["applied_hash"] == original_hash
    assert app.pending_apply()
    assert app.APPLY_PENDING_FILE.stat().st_mode & 0o777 == 0o600
    assert app.load_pending_units() == {"pp-a.service": [False, True], "pp-b.service": [True, True]}
    failure.clear()
    calls.clear()
    asyncio.run(app.apply_config())
    assert ("try-restart", "pp-a.service") in calls
    assert ("enable", "--now", "pp-b.service") in calls
    assert not app.pending_apply()
    assert not app.APPLY_PENDING_FILE.exists()


def test_failed_restart_retries_only_unfinished_unit(app, apply_setup):
    calls, failure = apply_setup
    app.CONF_FILE.write_text("tunnels: {a: {port: 1081, cmd: x}, b: {port: 1082, cmd: x}}\n")
    asyncio.run(app.apply_config())
    app.CONF_FILE.write_text("tunnels: {a: {port: 1081, cmd: y}, b: {port: 1082, cmd: y}}\n")
    failure.append(("try-restart", "pp-b.service"))
    calls.clear()
    with pytest.raises(RuntimeError, match="try-restart"):
        asyncio.run(app.apply_config())
    assert ("try-restart", "pp-a.service") in calls
    assert app.load_pending_units() == {"pp-b.service": [False, True]}
    failure.clear()
    calls.clear()
    asyncio.run(app.apply_config())
    assert ("try-restart", "pp-a.service") not in calls
    assert ("try-restart", "pp-b.service") in calls
    assert not app.pending_apply()


def test_failed_disable_does_not_remove_unit(app, apply_setup):
    calls, failure = apply_setup
    app.CONF_FILE.write_text("tunnels: {a: {port: 1081, cmd: x}}\n")
    asyncio.run(app.apply_config())
    app.CONF_FILE.write_text("tunnels: {}\n")
    failure.append(("disable", "--now", "pp-a.service"))
    with pytest.raises(RuntimeError, match="disable"):
        asyncio.run(app.apply_config())
    assert (app.UNIT_DIR / "pp-a.service").is_file()
    assert app.pending_apply()
    failure.clear()
    asyncio.run(app.apply_config())
    assert not (app.UNIT_DIR / "pp-a.service").exists()
    assert not app.pending_apply()
