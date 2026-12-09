"""HTTP API: защита от чужих сайтов, сохранение конфига, проверка портов."""
import socket

import pytest
from fastapi.testclient import TestClient

H = {"X-PP": "1"}


@pytest.fixture
def client(app, conf_dir, monkeypatch):
    async def no_systemd(*args):  # systemctl в тестах не трогаем
        return 0, "", ""

    async def no_units(units):
        return {}

    monkeypatch.setattr(app, "sctl", no_systemd)
    monkeypatch.setattr(app, "units_status", no_units)
    app.CONF_FILE.write_text("tunnels: {}\n")
    return TestClient(app.app, base_url="http://127.0.0.1:8800")  # без with — фоновые циклы не стартуют


def test_ready_endpoint(client):
    import os

    assert client.get("/api/ready").status_code == 403
    r = client.get("/api/ready", headers=H)
    assert r.status_code == 200
    assert r.json() == {"ok": True, "pid": os.getpid()}
    assert r.headers["Cache-Control"] == "no-store"


def test_guard_host_and_header(client):
    assert client.get("/api/state").status_code == 403  # без X-PP (CSRF)
    assert client.get("/api/state", headers={**H, "Host": "evil.example"}).status_code == 403  # DNS rebinding
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 403
    assert client.get("/api/state", headers=H).status_code == 200
    assert client.get("/api/state", headers={**H, "Host": "localhost:8800"}).status_code == 200


@pytest.mark.parametrize("host", [
    "localhost:0", "localhost:65536", "127.0.0.1:abc", "localhost:8800:80",
    "[::1]suffix", "[::1]:8800/abc", "localhost.",
])
def test_guard_rejects_malformed_host(client, host):
    assert client.get("/api/state", headers={**H, "Host": host}).status_code == 403


@pytest.mark.parametrize("origin", [
    "http://evil.example", "http://127.0.0.1:8801", "http://localhost:8800",
    "https://127.0.0.1:8800", "null", "http://127.0.0.1:8800/path",
])
def test_guard_rejects_cross_origin(client, origin):
    assert client.get("/api/state", headers={**H, "Origin": origin}).status_code == 403


def test_same_origin_and_no_cache(client):
    r = client.get("/api/config", headers={**H, "Origin": "http://127.0.0.1:8800"})
    assert r.status_code == 200
    assert r.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("origin,host,scheme,expected", [
    ("http://localhost", "localhost:80", "http", True),
    ("https://localhost:443", "localhost", "https", True),
    ("http://[::1]:8800", "[::1]:8800", "ws", True),
    ("http://localhost:8801", "localhost:8800", "ws", False),
    ("http://localhost:8800", "localhost:8800", "wss", False),
    (None, "localhost:8800", "http", True),
])
def test_origin_authority(app, origin, host, scheme, expected):
    assert app._origin_ok(origin, host, scheme) is expected


def test_put_config_validates_and_force(client, app):
    r = client.put("/api/config", headers=H, json={"text": "tunnels: [\n"})
    assert r.status_code == 400 and "YAML" in r.json()["detail"]
    assert app.CONF_FILE.read_text() == "tunnels: {}\n"
    r = client.put("/api/config", headers=H, json={"text": "tunnels: [\n", "force": True})
    assert r.status_code == 200 and r.json()["error"]
    assert app.CONF_FILE.read_text() == "tunnels: [\n"
    assert app.CONF_FILE.with_suffix(".yaml.bak").read_text() == "tunnels: {}\n"
    assert oct(app.CONF_FILE.stat().st_mode & 0o777) == "0o600"
    assert app.CONF_FILE.with_suffix(".yaml.bak").stat().st_mode & 0o777 == 0o600


def test_put_config_ok_reports_pending(client, app):
    r = client.put("/api/config", headers=H, json={"text": "tunnels:\n  a: {port: 1081, cmd: x}\n"})
    body = r.json()
    assert r.status_code == 200 and body["changed"] and body["pending_apply"]
    s = client.get("/api/state", headers=H).json()
    assert s["pending_apply"] and s["tunnels"][0]["name"] == "a"


def test_state_with_config_error(client, app):
    app.CONF_FILE.write_text("tunnels:\n  a: {port: nope, cmd: x}\n")
    s = client.get("/api/state", headers=H).json()
    assert "неверный port" in s["config_error"]


def test_unknown_unit_and_action(client):
    assert client.post("/api/units/nope/start", headers=H).status_code == 404
    assert client.post("/api/units/x/explode", headers=H).status_code == 400


@pytest.mark.parametrize("origin", ["http://evil.example", "http://127.0.0.1:8801", "null"])
def test_websocket_rejects_foreign_origin(client, origin):
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect), \
            client.websocket_connect("/api/logs/panel/ws", headers={"Origin": origin}) as ws:
        ws.receive_text()


# ── проверка портов ──
def test_port_busy_real_listener(app):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    try:
        assert app.port_busy(srv.getsockname()[1])
    finally:
        srv.close()


def test_port_busy_ignores_time_wait(app):
    """Порт остановленного туннеля, через который шёл трафик, не считается занятым (TIME_WAIT)."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    cli = socket.create_connection(("127.0.0.1", port))
    conn, _ = srv.accept()
    conn.close()  # сервер закрывает первым → TIME_WAIT на стороне сервера
    cli.recv(1)
    cli.close()
    srv.close()
    assert not app.port_busy(port)


# ── apply: уборка run/ ──
def test_apply_removes_stale_run_files(client, app, write):
    import asyncio
    write("wp.conf", "[Interface]\nWGConfig = wg.conf\n")
    write("wg.conf", "[Interface]\nPrivateKey = k\n[Peer]\nEndpoint = vps:1\n")
    app.CONF_FILE.write_text("tunnels:\n  w: {kind: wireproxy, port: 1083, config: wp.conf, obfuscator: {key: k}}\n"
                             "  gone: {port: 1084, cmd: 'ssh -D {port} h'}\n")
    asyncio.run(app.apply_config())
    run = app.RUN_DIR
    assert {"w.wg.conf", "w-obfs.conf", "gone.sh"} <= {f.name for f in run.iterdir()}
    # сняли obfuscator и удалили туннель: копия WGConfig с ключом и прочие хвосты не остаются
    app.CONF_FILE.write_text("tunnels:\n  w: {kind: wireproxy, port: 1083, config: wp.conf}\n")
    asyncio.run(app.apply_config())
    names = {f.name for f in run.iterdir() if f.is_file()}
    assert names == {"w.conf", "w.sh"}
    assert (run / "env").is_dir()


def test_obfs_auto_port_skips_combiner_ports(app, write):
    write("wp.conf", "[Peer]\nEndpoint = vps:1\n")
    cfg = app.parse_config("singbox: {enabled: true, port: 1080, clash_api_port: 52000}\n"
                           "tunnels:\n  w: {kind: wireproxy, port: 1083, config: wp.conf, obfuscator: {key: k}}\n")
    assert cfg["tunnels"]["w"]["_obfs_port"] == 52001


def test_logo_served(client):
    r = client.get("/logo.svg")  # favicon и шапка: без X-PP, как и сама страница
    assert r.status_code == 200 and r.headers["content-type"].startswith("image/svg+xml")
    assert r.text.lstrip().startswith("<svg")
    assert client.get("/logo.svg", headers={"Host": "evil.example"}).status_code == 403
