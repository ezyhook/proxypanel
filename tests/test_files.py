"""Права конфигов, атомарная запись и временные файлы."""
import asyncio
from pathlib import Path

import pytest


def test_write_repairs_mode_without_content_change(app, tmp_path):
    p = tmp_path / "secret.json"
    p.write_text("data")
    p.chmod(0o644)
    assert app.write_if_changed(p, "data", 0o600) is False
    assert p.stat().st_mode & 0o777 == 0o600
    assert p.read_text() == "data"
    assert list(tmp_path.iterdir()) == [p]


def test_atomic_write_does_not_follow_destination_symlink(app, tmp_path):
    external = tmp_path / "external"
    external.write_text("original")
    p = tmp_path / "config"
    p.symlink_to(external)
    assert app.write_if_changed(p, "replacement", 0o600)
    assert not p.is_symlink()
    assert p.read_text() == "replacement"
    assert external.read_text() == "original"


def test_failed_replace_cleans_temporary_file(app, tmp_path, monkeypatch):
    p = tmp_path / "config"
    p.write_text("old")

    def fail(src, dest):
        assert src.stat().st_mode & 0o777 == 0o600
        raise OSError("test")

    monkeypatch.setattr(app.os, "replace", fail)
    with pytest.raises(OSError, match="test"):
        app.write_if_changed(p, "new", 0o600)
    assert p.read_text() == "old"
    assert list(tmp_path.iterdir()) == [p]


def test_secure_dirs_repairs_known_files(app, conf_dir):
    paths = (app.CONF_FILE, app.CONF_FILE.with_suffix(".yaml.bak"),
             app.SECRET_FILE, app.SINGBOX_JSON, app.STATE_FILE)
    for p in paths:
        p.write_text("test")
        p.chmod(0o644)
    source = conf_dir / "custom.conf"
    source.write_text("test")
    source.chmod(0o644)
    conf_dir.chmod(0o755)
    app.secure_dirs()
    assert conf_dir.stat().st_mode & 0o777 == 0o700
    assert app.RUN_DIR.stat().st_mode & 0o777 == 0o700
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in paths)
    assert source.stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize("cancel", [False, True])
def test_singbox_check_private_temp_cleanup(app, conf_dir, monkeypatch, cancel):
    created = []

    async def run(*args, **kwargs):
        p = Path(args[-1])
        created.append(p)
        assert p.stat().st_mode & 0o777 == 0o600
        assert p.parent == app.RUN_DIR
        if cancel:
            raise asyncio.CancelledError
        return 0, "", ""

    monkeypatch.setattr(app, "run", run)
    if cancel:
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(app._singbox_check("sing-box", {"test": 1}, "a"))
    else:
        asyncio.run(app._singbox_check("sing-box", {"test": 1}, "a"))
    assert len(created) == 1
    assert not created[0].exists()
