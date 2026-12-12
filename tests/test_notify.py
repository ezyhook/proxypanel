"""Уведомления: Linger, ошибки отправки, cooldown и ручной тест."""
import asyncio

import pytest


@pytest.fixture
def notify_setup(app, monkeypatch):
    cfg = app.parse_config("")
    monkeypatch.setattr(app, "try_config", lambda: cfg)
    monkeypatch.setattr(app.shutil, "which", lambda name: "/usr/bin/notify-send")
    monkeypatch.setattr(app, "_session_env", lambda: {})
    monkeypatch.setattr(app, "NOTIFY_LAST", {})
    monkeypatch.setattr(app, "_NOTIFY_PENDING", set())
    monkeypatch.setattr(app, "NOTIFY_STATE", {"available": None, "last_error": None})
    return cfg


@pytest.mark.parametrize("output,rc,expected", [("b true", 0, True), ("b false", 0, False),
                                                ("bad", 0, None), ("", 1, None)])
def test_notification_owner(app, monkeypatch, output, rc, expected):
    async def run(*args, **kwargs):
        assert args[1] == "--address=unix:path=/test/bus"
        assert args[-2:] == ("s", "org.freedesktop.Notifications")
        return rc, output, ""

    monkeypatch.setattr(app, "run", run)
    assert asyncio.run(app.notification_owner({"DBUS_SESSION_BUS_ADDRESS": "unix:path=/test/bus"})) is expected


@pytest.mark.parametrize("owner", [False, None])
def test_no_notification_without_owner(app, notify_setup, monkeypatch, owner):
    async def check(env):
        return owner

    async def send(*args):
        pytest.fail("notify-send must not run without an active notification service")

    monkeypatch.setattr(app, "notification_owner", check)
    monkeypatch.setattr(app, "_send_notification", send)
    assert not asyncio.run(app.desktop_notify("down", "a", "title", "body"))
    assert app.NOTIFY_STATE["last_error"]
    assert not app.NOTIFY_LAST
    assert not app._NOTIFY_PENDING


def test_failed_send_does_not_consume_cooldown(app, notify_setup, monkeypatch):
    attempts = []

    async def check(env):
        return True

    async def send(*args):
        attempts.append(1)
        return len(attempts) > 1

    monkeypatch.setattr(app, "notification_owner", check)
    monkeypatch.setattr(app, "_send_notification", send)
    assert not asyncio.run(app.desktop_notify("down", "a", "title", "body"))
    assert not app.NOTIFY_LAST
    assert asyncio.run(app.desktop_notify("down", "a", "title", "body"))
    assert "a" in app.NOTIFY_LAST
    assert not asyncio.run(app.desktop_notify("down", "a", "title", "body"))
    assert len(attempts) == 2


def test_pending_notification_is_deduplicated(app, notify_setup, monkeypatch):
    async def check(env):
        return True

    async def scenario():
        started = asyncio.Event()
        release = asyncio.Event()

        async def send(*args):
            started.set()
            await release.wait()
            return True

        monkeypatch.setattr(app, "_send_notification", send)
        task = asyncio.create_task(app.desktop_notify("down", "a", "title", "body"))
        await started.wait()
        assert not await app.desktop_notify("down", "a", "title", "body")
        release.set()
        assert await task
        assert not app._NOTIFY_PENDING

    monkeypatch.setattr(app, "notification_owner", check)
    asyncio.run(scenario())


def test_manual_notification_has_no_action_and_ignores_disabled_setting(app, notify_setup, monkeypatch):
    notify_setup["notify"]["enabled"] = False

    async def check(env):
        return True

    async def run(*args, **kwargs):
        assert args[0] == "/usr/bin/notify-send"
        assert not any(a.startswith("--action") for a in args)
        return 0, "", ""

    monkeypatch.setattr(app, "notification_owner", check)
    monkeypatch.setattr(app, "run", run)
    assert asyncio.run(app.api_notify_test()) == {"ok": True}
    assert not app.NOTIFY_LAST
    assert app.NOTIFY_STATE["last_error"] is None


def test_missing_notify_send_lists_both_packages(app, notify_setup, monkeypatch):
    monkeypatch.setattr(app.shutil, "which", lambda name: None)
    assert not asyncio.run(app.desktop_notify("down", "a", "title", "body"))
    assert app.NOTIFY_STATE["available"] is False
    assert "libnotify (Arch Linux)" in app.NOTIFY_STATE["last_error"]
    assert "libnotify-bin" in app.NOTIFY_STATE["last_error"]


@pytest.mark.parametrize("output,display", [
    ('{"WAYLAND_DISPLAY":"wayland-2","XDG_CURRENT_DESKTOP":"Hyprland","PATH":"/other"}', "wayland-2"),
    ("WAYLAND_DISPLAY=wayland-2", "wayland-1"),  # systemd без JSON
])
def test_notification_uses_current_display_only_for_opener(app, monkeypatch, output, display):
    original = {"PATH": "/usr/bin", "WAYLAND_DISPLAY": "wayland-1"}
    calls = []

    async def run(*args, env, **kwargs):
        calls.append(args)
        if args[0] == "systemctl":
            return 0, output, ""
        assert env["WAYLAND_DISPLAY"] == display
        assert env["PATH"] == "/usr/bin"
        return 0, "", ""

    monkeypatch.setattr(app, "run", run)
    asyncio.run(app._open_panel("http://[::1]:8800", original))
    assert calls == [("systemctl", "--user", "show-environment", "--output=json"),
                     ("xdg-open", "http://[::1]:8800")]
    assert original == {"PATH": "/usr/bin", "WAYLAND_DISPLAY": "wayland-1"}
