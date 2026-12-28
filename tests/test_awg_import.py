"""Импорт через HTTP, отдельное хранение и запуск на локальном AWG-сервере."""
import asyncio
import json
import os
import socket
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

import awg
import awg_build
import awg_probe
from conftest import PRIV, PSK, PUB
from test_amneziawg import AWG_IFACE, AWG_PEER

CONF = AWG_IFACE + AWG_PEER
MAIN = b"# keep formatting\r\nsingbox: {enabled: false}\r\ntunnels: {}\r\n"
BODY = {"name": "office", "text": CONF, "start": False}


@pytest.fixture
def client(app, monkeypatch, tmp_path):
    for key in ("BIN_DIR", "UNIT_DIR", "APPS_DIR", "CONF_DIR", "RUN_DIR", "ENV_DIR", "PCHAINS_DIR",
                "CONF_FILE", "SECRET_FILE", "SINGBOX_JSON", "STATE_FILE", "APPLY_PENDING_FILE", "RECOVERY_FILE",
                "PP_RUN"):
        path = getattr(app, key)
        monkeypatch.setattr(app, key, tmp_path / path.relative_to(app.MAIN.parent))
    monkeypatch.setattr(app, "_CONFIG_CACHE", None)
    monkeypatch.setattr(app, "STATE", {"installed": {}, "updates": {}, "updates_meta": {}, "notified": {}})
    monkeypatch.setattr(app, "sctl", AsyncMock(return_value=(0, "", "")))
    monkeypatch.setattr(app, "units_status", AsyncMock(return_value={}))
    monkeypatch.setattr(app, "_find_prog", lambda _: None)
    app.secure_dirs()
    app.CONF_FILE.write_bytes(MAIN)
    app.CONF_FILE.chmod(0o600)
    return TestClient(app.app, base_url="http://127.0.0.1:8800", headers={"X-PP": "1"})


def test_save_and_delete(app, client):
    before = app.conf_hash()
    text = "\ufeff" + CONF.replace("\n", "\r\n")
    result = client.post("/api/awg", json={**BODY, "text": text, "autostart": False, "udp_check": False})
    assert result.status_code == 200 and not result.json()["started"]
    port = result.json()["port"]
    folder = app.CONF_DIR / "awg.d"
    assert folder.stat().st_mode & 0o777 == 0o700
    assert (folder / "office.conf").read_bytes() == text.encode()
    for path in folder.iterdir():
        assert path.stat().st_mode & 0o777 == 0o600
    meta = (folder / "office.yaml").read_text()
    assert PRIV not in meta and yaml.safe_load(meta)["port"] == port
    assert app.conf_hash() != before
    assert not app.sctl.called
    app._CONFIG_CACHE = None
    t = app.load_config()["tunnels"]["office"]
    assert t["port"] == port and not t["autostart"] and not t["udp_check"]
    assert t["kind"] == "amnezia-box"
    state = client.get("/api/state")
    assert PRIV not in state.text and state.json()["tunnels"][0]["imported"]
    assert client.post("/api/awg", json=BODY).status_code == 409
    assert app.CONF_FILE.read_bytes() == MAIN and not app.CONF_FILE.with_suffix(".yaml.bak").exists()
    assert client.delete("/api/awg/office").status_code == 200
    assert not list(folder.iterdir()) and app.conf_hash() == before
    assert app.CONF_FILE.read_bytes() == MAIN


@pytest.mark.parametrize("bad", [
    {"name": "../x"}, {"name": "panel"}, {"name": "x-http"}, {"name": "all"},
    {"cmd": "echo x"}, {"port": True}, {"port": 8800}, {"port": 70000}, {"http_port": 3000, "port": 3000},
    {"engine": "other"}, {"autostart": 1}, {"text": "a" * 65537}, {"text": CONF + "[Socks5]\nBindAddress=0.0.0.0:5"},
    {"text": CONF.replace(PRIV, "invalid")}, {"text": CONF + "broken=" + PRIV}, {"text": CONF + "\0"},
    {"text": CONF.replace("Jmin = 40", "Jmin = 100")}, {"text": CONF.replace("512371092", "1820461437")},
    {"text": CONF.replace("0.0.0.0/0", "bogus")}, {"text": CONF.replace("S2 = 76", "S2 = 108")},
])
def test_bad_request_does_not_write_or_disclose(app, client, bad):
    r = client.post("/api/awg", json={**BODY, **bad})
    assert r.status_code == 400 and PRIV not in r.text
    assert not (app.CONF_DIR / "awg.d").exists() and app.CONF_FILE.read_bytes() == MAIN


def test_import_guards(app, client):
    assert client.post("/api/awg", headers={"X-PP": ""}, json=BODY).status_code == 403
    assert client.post("/api/awg", content=b"a" * 131073).status_code == 413
    assert client.post("/api/awg", content=br'{"name":"office","text":"\ud800"}').status_code == 400
    assert client.post("/api/awg", json={**BODY, "start": True}).status_code == 409
    assert not (app.CONF_DIR / "awg.d").exists()


def test_manual_files(app, client, monkeypatch):
    folder = app.CONF_DIR / "awg.d"
    folder.mkdir()
    raw = folder / "test.conf"
    raw.write_text(CONF)
    (folder / "link.conf").symlink_to(app.CONF_FILE)
    (folder / "huge.conf").write_bytes(b"-" * 65537)
    monkeypatch.setattr(app, "port_busy", lambda p, *args: p == 1081)
    cfg = app.load_config()
    assert set(cfg["tunnels"]) == {"test"} and set(cfg["_awg_invalid"]) == {"link", "huge"}
    port = cfg["tunnels"]["test"]["port"]
    assert port > 1081
    asyncio.run(app.apply_config())
    assert yaml.safe_load((folder / "test.yaml").read_text())["port"] == port
    assert not app.pending_apply()
    runtime = app.RUN_DIR / "test.json"
    assert runtime.stat().st_mode & 0o777 == 0o600
    saved = runtime.read_bytes()
    raw.write_text("invalid " + PRIV)
    assert app.pending_apply() and not app.load_config()["tunnels"]
    report = asyncio.run(app.apply_config())
    assert report["warnings"] and PRIV not in str(report)
    assert runtime.read_bytes() == saved and (app.UNIT_DIR / app.unit_of("test")).exists()
    assert (app.ENV_DIR / "test.env").is_file()


def test_busy_and_reserved(app, client, monkeypatch):
    app.CONF_FILE.write_text("tunnels: {old: {port: 1081, cmd: ssh}}")
    monkeypatch.setattr(app, "port_busy", lambda p, *args: p == 1082)
    assert client.post("/api/awg", json={**BODY, "name": "old"}).status_code == 409
    assert client.post("/api/awg", json={**BODY, "port": 1081}).status_code == 400
    assert client.post("/api/awg", json={**BODY, "port": 1082}).status_code == 409
    assert client.post("/api/awg", json={**BODY, "http_port": 1083}).json()["port"] == 1084


def test_native_config_and_keys(app, client):
    text = AWG_IFACE.replace("10.8.1.2/32", "10.8.1.2/32, fd00::2/128") + (
        "DNS = 10.77.0.1, 1.1.1.1\nPostUp = echo unsafe\nI1 = <b 0xaabb>\nS3 = 16\n"
        + AWG_PEER + "PresharedKey = " + PSK + "\nPersistentKeepalive = 25\n"
        + AWG_PEER.replace("awg.example.com", "[2001:db8::1]").replace("0.0.0.0/0", "::/0").replace(PUB, PRIV))
    ep, dns = awg.parse(text)
    assert ep["peers"][1]["address"] == "2001:db8::1" and ep["peers"][0]["preshared_key"] == PSK
    assert ep["i1"] == "<b 0xaabb>" and ep["s3"] == 16 and ep["peers"][0]["persistent_keepalive_interval"] == 25
    assert ep["useIntegratedTun"] is False
    cfg = awg.config(ep, dns, 2085, 3085, "warn")
    assert "unsafe" not in json.dumps(cfg)
    assert cfg["route"]["final"] == "out" and cfg["dns"]["servers"][0]["detour"] == "out" and dns == "10.77.0.1"
    assert [i["listen_port"] for i in cfg["inbounds"]] == [2085, 3085]
    assert all(i["listen"] == "127.0.0.1" for i in cfg["inbounds"])


def test_switch_existing_and_rollback(app, client, monkeypatch):
    (app.CONF_DIR / "a.conf").write_text(CONF)
    original = "tunnels: {old: {kind: amneziawg, port: 2085, config: a.conf}}"
    app.CONF_FILE.write_text(original)
    monkeypatch.setattr(app, "_find_prog", lambda _: "/fake")
    monkeypatch.setattr(app, "run", AsyncMock(return_value=(0, "", "")))
    path = "/api/awg/old/engine"
    assert client.post(path, json={"engine": awg.ENGINE}).status_code == 200
    cfg = app.load_config()
    assert cfg["tunnels"]["old"]["kind"] == awg.ENGINE
    assert app.unit_of("old") in app.affected_units(cfg, awg.ENGINE)
    assert app.unit_of("old") not in app.affected_units(cfg, "sing-box")
    assert client.delete("/api/awg/old").status_code == 404
    monkeypatch.setattr(app, "_apply_config", AsyncMock(side_effect=[RuntimeError("test"), {}]))
    r = client.post(path, json={"engine": awg.LEGACY})
    assert r.status_code >= 400 and app.load_config()["tunnels"]["old"]["kind"] == awg.ENGINE
    assert app.CONF_FILE.read_text() == original


def test_delete_rollback(app, client, monkeypatch):
    client.post("/api/awg", json=BODY)
    monkeypatch.setattr(app, "_apply_config", AsyncMock(side_effect=RuntimeError("test")))
    assert client.delete("/api/awg/office").status_code >= 400
    assert (app.CONF_DIR / "awg.d/office.conf").read_text() == CONF
    assert "office" in app.load_config()["tunnels"]


def test_rejected_check(app, client, monkeypatch):
    monkeypatch.setattr(app, "_find_prog", lambda _: "/fake")
    monkeypatch.setattr(app, "run", AsyncMock(return_value=(1, "", PRIV)))
    for engine in [awg.ENGINE, awg.LEGACY]:
        r = client.post("/api/awg", json={**BODY, "engine": engine})
        assert r.status_code == 400 and PRIV not in r.text
    assert not (app.CONF_DIR / "awg.d").exists()


def test_source_checksum(tmp_path):
    path = tmp_path / "source"
    path.write_text("bad")
    with pytest.raises(RuntimeError, match="sha256"):
        asyncio.run(awg_build.build({}, "amd64", path, tmp_path / "box", None))


def test_udp_associate_announces_actual_loopback_sender(monkeypatch):
    async def run(relay):
        reader, writer = asyncio.StreamReader(), Mock()
        # Ответ SOCKS5 со служебным адресом 0.0.0.0. Клиент отправляет только на loopback.
        reader.feed_data(bytes.fromhex("0500 05000001 00000000") + relay.getsockname()[1].to_bytes(2, "big"))
        connect = AsyncMock(return_value=(reader, writer))
        monkeypatch.setattr(asyncio, "open_connection", connect)
        task = asyncio.create_task(awg_probe._exchange(1081, "10.77.0.1", False))
        packet, sender = await asyncio.to_thread(relay.recvfrom, 4096)
        connect.assert_awaited_once_with("127.0.0.1", 1081)
        assert sender[0] == "127.0.0.1" and sender[1] > 0
        writer.write.assert_called_with(bytes.fromhex("05030001 7f000001") + sender[1].to_bytes(2, "big"))
        assert packet.startswith(bytes.fromhex("00000001 0a4d0001 0035"))
        answer = bytes.fromhex("c00c 0001 0001 0000003c 0004 0a4d0001")
        relay.sendto(packet[:12] + bytes.fromhex("8180 0001 0001") + packet[18:] + answer, sender)
        await asyncio.wait_for(task, 2)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        relay.bind(("127.0.0.1", 0))
        relay.settimeout(2)
        asyncio.run(run(relay))


@pytest.mark.skipif(not all(os.getenv(k) for k in ("PP_TEST_AWG_BOX", "PP_TEST_AWG_PEER")),
                    reason="Требуются бинарники amnezia-box и tests/awg_peer.go")
def test_local_peer(app, client, monkeypatch):
    """Реальные SOCKS, HTTP и два варианта UDP. Только systemd заменён запуском готового скрипта."""
    box = str(Path(os.environ["PP_TEST_AWG_BOX"]).resolve())
    monkeypatch.setattr(app, "_find_prog", lambda name: box if name == awg.ENGINE else None)
    processes = []

    async def sctl(*args):
        if (args[0] == "start" or "--now" in args) and not processes:
            processes.append(await asyncio.to_thread(subprocess.Popen, [app.RUN_DIR / "office.sh"], stdout=subprocess.DEVNULL))
        return 0, "", ""

    async def status(units):
        if processes and processes[0].poll() is None:
            return {app.unit_of("office"): {"active": "active"}}
        return {}

    monkeypatch.setattr(app, "sctl", sctl)
    monkeypatch.setattr(app, "units_status", status)
    peer = subprocess.Popen([os.environ["PP_TEST_AWG_PEER"]], text=True, stdout=subprocess.PIPE)
    try:
        remote, private, public = peer.stdout.readline().split()
        text = (AWG_IFACE.replace(PRIV, private).replace("10.8.1.2", "10.77.0.2") + "DNS=10.77.0.1\n"
                + AWG_PEER.replace(PUB, public).replace("awg.example.com:51820", f"127.0.0.1:{remote}"))
        r = client.post("/api/awg", json={**BODY, "text": text, "start": True})
        assert r.status_code == 200 and r.json()["started"], r.text
        port = r.json()["port"]
        assert app.CONF_FILE.read_bytes() == MAIN
        assert private not in client.get("/api/state").text
        results = asyncio.run(awg_probe.check_udp(port, "10.77.0.1", 5))
        assert results["udp"]["ok"] and results["uot"]["ok"], results
        for scheme in ("socks5", "http"):
            with httpx.Client(proxy=f"{scheme}://127.0.0.1:{port}", timeout=5, trust_env=False) as c:
                assert c.get("http://test.awg").text.strip() == "awg-ok"
    finally:
        for proc in [peer, *processes]:
            proc.terminate()
            proc.wait(timeout=5)


def test_release_or_source(app, client, monkeypatch):
    cfg = app.load_config()
    comp = app.components(cfg)[awg.ENGINE]
    assert not app.needed(cfg, comp, {})
    client.post("/api/awg", json=BODY)
    assert app.needed(app.load_config(), comp, {})
    monkeypatch.setattr(app, "host_arch", lambda: "arm64")
    monkeypatch.setattr(app, "gh_get", AsyncMock(return_value=(httpx.Response(200, json=[]), "test")))
    info = asyncio.run(app.check_component(cfg, awg.ENGINE, comp))
    assert info["source_build"] and info["digest"] == "sha256:" + awg_build.SOURCE_SHA
    assert info["url"].endswith(awg_build.REVISION)
    release = {"tag_name": "amnezia-box-v1.260910.0", "assets": [
        {"name": "amnezia-box-linux-arm64", "browser_download_url": "https://example.org/box"},
        {"name": "SHA256SUMS", "browser_download_url": "https://example.org/sums"}]}
    app.gh_get.return_value = (httpx.Response(200, json=[release]), "test")
    info = asyncio.run(app.check_component(cfg, awg.ENGINE, comp))
    assert info["asset"] == "amnezia-box-linux-arm64" and info["sums_url"].endswith("/sums")


def test_legacy_with_separate_http(app, client):
    response = client.post("/api/awg", json={**BODY, "engine": awg.LEGACY, "http_port": 31085})
    assert response.status_code == 200 and response.json()["http_port"] == 31085
    cfg = app.load_config()
    tunnel = cfg["tunnels"]["office"]
    assert app.client_kind(tunnel) == "amneziawg" and not tunnel["native"]
    assert app.affected_units(cfg, awg.LEGACY) == [app.unit_of("office")]
    assert not app.affected_units(cfg, awg.ENGINE)
    text = app.render_config("office", tunnel, cfg)[app.config_out("office", tunnel)]
    assert app.ini_values(text, "http", "BindAddress") == ["127.0.0.1:31085"]
    assert app.CONF_FILE.read_bytes() == MAIN
