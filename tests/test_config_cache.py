"""Кэш разбора конфигурации не скрывает внешние правки."""
import pytest


@pytest.fixture
def counted(app, monkeypatch, conf_dir):
    calls = []
    original = app.parse_config
    monkeypatch.setattr(app, "_CONFIG_CACHE", None)

    def parse(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(app, "parse_config", parse)
    return calls


def test_cache_isolation_and_main_edit(app, counted):
    app.CONF_FILE.write_text("tunnels: {a: {port: 1081, cmd: x}}\n")
    first = app.load_config()
    first["tunnels"]["a"]["port"] = 9999
    assert app.load_config()["tunnels"]["a"]["port"] == 1081
    assert len(counted) == 1
    app.CONF_FILE.write_text("tunnels: {a: {port: 1082, cmd: x}}\n")
    assert app.load_config()["tunnels"]["a"]["port"] == 1082
    assert len(counted) == 2


def test_cache_client_edit_and_removal(app, counted, conf_dir):
    p = conf_dir / "hy.yaml"
    p.write_text("server: a:443\nauth: old\n")
    app.CONF_FILE.write_text("tunnels: {a: {kind: hysteria2, config: hy.yaml, port: 1081}}\n")
    assert "auth: old" in app.load_config()["tunnels"]["a"]["_config_text"]
    assert app.load_config()["tunnels"]["a"]["port"] == 1081
    assert len(counted) == 1
    p.write_text("server: a:443\nauth: new\n")
    assert "auth: new" in app.load_config()["tunnels"]["a"]["_config_text"]
    assert len(counted) == 2
    p.unlink()
    with pytest.raises(app.ConfigError):
        app.load_config()


def test_cache_wireguard_include_edit(app, counted, conf_dir):
    wg = conf_dir / "wg.conf"
    wg.write_text("[Peer]\nEndpoint = one:123\n")
    (conf_dir / "wp.conf").write_text("WGConfig = wg.conf\n")
    app.CONF_FILE.write_text(
        "tunnels: {a: {kind: wireproxy, config: wp.conf, port: 1081, obfuscator: {key: k}}}\n"
    )
    assert app.load_config()["tunnels"]["a"]["_obfs_target"] == "one:123"
    assert app.load_config()["tunnels"]["a"]["_obfs_target"] == "one:123"
    assert len(counted) == 1
    wg.write_text("[Peer]\nEndpoint = two:123\n")
    assert app.load_config()["tunnels"]["a"]["_obfs_target"] == "two:123"
    assert len(counted) == 2


def test_cache_invalid_config_not_reused(app, counted):
    app.CONF_FILE.write_text("tunnels: {}\n")
    app.load_config()
    app.CONF_FILE.write_text("tunnels: [\n")
    with pytest.raises(app.ConfigError):
        app.load_config()
    app.CONF_FILE.write_text("tunnels: {}\n")
    assert app.load_config()["tunnels"] == {}
    assert len(counted) == 3
