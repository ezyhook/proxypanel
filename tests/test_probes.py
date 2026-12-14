"""Проверки доступности без исходящих подключений."""
import asyncio
import socket
import ssl
import time
from types import SimpleNamespace

import pytest

from conftest import PRIV, PUB


class Client:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.calls = []

    async def get(self, url, **kwargs):
        self.calls.append(url)
        reply = next(self.replies)
        if isinstance(reply, Exception):
            raise reply
        if reply == "hang":
            await asyncio.sleep(10)
        return SimpleNamespace(status_code=reply, text="")


def test_legacy_config_single_url_and_default_fallback(app):
    assert len(app.parse_config("{}")["health"]["urls"]) == 2
    h = app.parse_config("health: {url: https://unit.test/a}")["health"]
    assert h["urls"] == ["https://unit.test/a"]
    assert not h["recovery"]["enabled"]


@pytest.mark.parametrize("value", ["urls: []", "urls: [a]", "urls: a", "urls: [https://a, https://a]",
                                   "urls: [https://user:pass@example.org]", "urls: [file:///tmp/x]",
                                   "min_success: true", "min_success: 3", "adaptive: 0", "slow_ms: 0",
                                   "recovery: {enabled: 1}", "recovery: {window: 301, cooldown: 600}"])
def test_invalid_health(app, value):
    with pytest.raises(app.ConfigError):
        app.parse_config("health: {" + value + "}")


@pytest.mark.parametrize("reply,kind", [
    (200, "status"), (302, "status"), (403, "status"), ("hang", "timeout"),
    (socket.gaierror(), "dns"), (ssl.SSLError(), "tls"),
])
def test_fallback_keeps_first_error(app, reply, kind):
    h = app.parse_config("{}")["health"]
    h["timeout"] = .05
    client = Client([reply, 204])
    r = asyncio.run(app.check_endpoints(client, h, "socks"))
    assert r["ok"] and r["partial"] and r["failures"][0]["kind"] == kind
    assert client.calls == h["urls"]


def test_stop_after_quorum_and_validate_apple_body(app):
    h = app.parse_config("health: {urls: [https://a, https://b, https://www.apple.com/library/test/success.html], min_success: 2}")["health"]
    client = Client([200, 202])
    r = asyncio.run(app.check_endpoints(client, h, "http"))
    assert r["ok"] and not r["partial"] and len(client.calls) == 2
    client = Client([200, 503, 200])
    r = asyncio.run(app.check_endpoints(client, h, "http"))
    assert not r["ok"] and r["passed"] == 1
    assert r["error_kind"] == "status"
    assert not app.transport_failure(r)


def test_ip_timeout_does_not_replace_socks_or_http_result(app, monkeypatch):
    class Proxy(Client):
        def __init__(self, **kw):
            assert not kw["trust_env"]
            super().__init__([204, "hang"] if kw["proxy"].startswith("socks5h:") else [302, 503])

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            pass

    monkeypatch.setattr(app.httpx, "AsyncClient", Proxy)
    h = app.parse_config("{}")["health"]
    h["timeout"] = .05
    result = asyncio.run(app.probe(1001, h, True, 1002))
    assert result["ok"] and result["ip_error"] and not result["http_ok"]
    assert result["http_error_kind"] == "status"


def test_reject_blocked_only_for_requested_endpoints(app):
    yaml = f"""tunnels:
  wg:
    port: 1084
    endpoint:
      type: wireguard
      address: [10.0.0.2/32]
      private_key: {PRIV}
      peers: [{{address: vpn.example.org, port: 19999, allowed_ips: [0.0.0.0/0], public_key: {PUB}}}]
"""
    cfg = app.parse_config(yaml)
    assert "rules" not in app.build_native("wg", cfg["tunnels"]["wg"], cfg)["route"]
    cfg = app.parse_config(yaml + "    reject_blocked: true\n")
    rules = app.build_native("wg", cfg["tunnels"]["wg"], cfg)["route"]["rules"]
    assert [r["action"] for r in rules] == ["resolve", "reject"]
    assert "127.0.0.0/8" in rules[1]["ip_cidr"]
    with pytest.raises(app.ConfigError, match="reject_blocked"):
        app.parse_config("tunnels: {x: {port: 1001, cmd: x, reject_blocked: true}}")


def test_stats_exclude_offline_manual_and_expire(app, monkeypatch):
    monkeypatch.setattr(app, "_STATS", {})
    now = time.time()
    app.record_probe("a", {"ok": True, "ip": "192.0.2.1", "rtt_ms": 34}, False)
    app.record_probe("a", {"ok": True, "ip": "192.0.2.2"}, True)
    app.record_probe("a", {"ok": False, "error": "SOCKS"}, False)
    assert app.health_stats("a")["outage_s"] is not None
    app.record_probe("a", {"ok": None, "offline": True}, False)
    s = app.health_stats("a")
    assert s["success_pct"] == 50 and s["samples"] == 2 and s["series"][-1] == 34
    assert len(s["ips"]) == 2 and s["outage_s"] is None
    monkeypatch.setattr(time, "time", lambda: now + 86401)
    assert app.health_stats("a")["success_pct"] is None
    assert not app.health_stats("a")["ips"]


def test_retry_delay(app):
    assert [app.retry_delay(f, 30) for f in [0, 2, 3, 5, 6, 10, 11]] == [30, 30, 60, 60, 120, 120, 300]
    assert app.retry_delay(20, 600) == 600


def test_real_socks_handshake_fallback_and_http(app):
    """Два локальных входа. Прокси отвечает сам, запрос во внешнюю сеть не выходит."""
    async def scenario():
        hosts = []

        async def handler(reader, writer):
            try:
                first = await reader.readexactly(1)
                if first == b"\x05":
                    n = (await reader.readexactly(1))[0]
                    await reader.readexactly(n)
                    writer.write(b"\x05\x00")
                    await writer.drain()
                    assert await reader.readexactly(4) == b"\x05\x01\x00\x03"
                    size = (await reader.readexactly(1))[0]
                    hosts.append((await reader.readexactly(size)).decode())
                    await reader.readexactly(2)
                    writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x01\xbb")
                    await writer.drain()
                headers = await reader.readuntil(b"\r\n\r\n")
                code = b"302 Found" if b"first.invalid" in headers else b"204 No Content"
                writer.write(b"HTTP/1.1 " + code + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        socks = await asyncio.start_server(handler, "127.0.0.1", 0)
        http = await asyncio.start_server(handler, "127.0.0.1", 0)
        async with socks, http:
            h = app.parse_config("health: {urls: [http://first.invalid/generate_204, http://second.invalid/generate_204]}")["health"]
            r = await app.probe(socks.sockets[0].getsockname()[1], h, False, http.sockets[0].getsockname()[1])
        assert r["ok"] and r["partial"] and r["http_ok"] and r["http_partial"]
        assert hosts == ["first.invalid", "second.invalid"]

    asyncio.run(scenario())
