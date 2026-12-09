"""TLS health-check: повторное использование CA без отключения проверки."""
import asyncio
import os
import shutil
import ssl
from types import SimpleNamespace


def test_probe_tls_context_reused_and_refreshed(app, tmp_path, monkeypatch):
    ca = tmp_path / "ca.pem"
    shutil.copyfile(app.certifi.where(), ca)
    monkeypatch.setattr(app.certifi, "where", lambda: str(ca))
    app._load_probe_tls.cache_clear()
    try:
        first = app.probe_tls_context()
        assert first.verify_mode == ssl.CERT_REQUIRED
        assert first.check_hostname
        assert first.get_ca_certs()
        assert app.probe_tls_context() is first
        replacement = tmp_path / "next.pem"
        shutil.copyfile(ca, replacement)
        os.replace(replacement, ca)
        second = app.probe_tls_context()
        assert second is not first
        assert second.verify_mode == ssl.CERT_REQUIRED
        assert second.check_hostname
        assert app.probe_tls_context() is second
    finally:
        app._load_probe_tls.cache_clear()


def test_probe_clients_share_tls_context(app, monkeypatch):
    contexts = []
    proxies = []

    class Client:
        def __init__(self, **kwargs):
            contexts.append(kwargs["verify"])
            proxies.append(kwargs["proxy"])
            assert kwargs["trust_env"] is False

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def get(self, *args, **kwargs):
            return SimpleNamespace(status_code=204)

    monkeypatch.setattr(app.httpx, "AsyncClient", Client)
    h = app.DEFAULTS["health"]
    result = asyncio.run(app._probe(1081, h, False, 1181))
    assert result["ok"] and result["http_ok"]
    assert proxies == ["socks5h://127.0.0.1:1081", "http://127.0.0.1:1181"]
    assert contexts[0] is contexts[1]
    assert contexts[0].verify_mode == ssl.CERT_REQUIRED
    assert contexts[0].check_hostname
