"""Готовность HTTP API без сетевых обращений."""
import asyncio

import httpx
import pytest


@pytest.mark.parametrize("host,url", [
    ("127.0.0.1", "http://127.0.0.1:8888"),
    ("localhost", "http://localhost:8888"),
    ("::1", "http://[::1]:8888"),
])
def test_panel_url(app, host, url):
    assert app.panel_url({"listen": host, "port": 8888}) == url


def test_wait_ready_retries_and_checks_pid(app, monkeypatch):
    calls = []
    client = httpx.AsyncClient

    def response(request):
        calls.append(request)
        assert request.headers["X-PP"] == "1"
        assert request.url.path == "/api/ready"
        if len(calls) == 1:
            raise httpx.ConnectError("not listening", request=request)
        return httpx.Response(200, json={"ok": True, "pid": 42 if len(calls) == 2 else 123})

    def create(**kwargs):
        assert kwargs["trust_env"] is False
        return client(transport=httpx.MockTransport(response), **kwargs)

    monkeypatch.setattr(app.httpx, "AsyncClient", create)
    asyncio.run(app.wait_panel_ready("http://127.0.0.1:8800", 123, timeout=3))
    assert len(calls) == 3


def test_wait_ready_times_out(app, monkeypatch):
    client = httpx.AsyncClient

    def create(**kwargs):
        return client(transport=httpx.MockTransport(lambda r: httpx.Response(503)), **kwargs)

    monkeypatch.setattr(app.httpx, "AsyncClient", create)
    with pytest.raises(RuntimeError, match="не ответила"):
        asyncio.run(app.wait_panel_ready("http://127.0.0.1:8800", 123, timeout=0.1))


def test_wait_ready_requires_pid(app):
    with pytest.raises(RuntimeError, match="PID"):
        asyncio.run(app.wait_panel_ready("http://127.0.0.1:8800", 0))
