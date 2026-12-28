"""Импорт awg-quick и запуск amnezia-box без системного TUN."""
from __future__ import annotations

import base64
import ipaddress
import itertools
import json
import os
import re
import socket
import sys
import tempfile
from pathlib import Path

MAX_CONF = 64 * 1024
LOOPBACK = "127.0.0.1"
ENGINE = "amnezia-box"
LEGACY = "wireproxy-awg"
_RANGE_FIELDS = ("content_padding_addition", "rekey_after_time", "rekey_timeout", "reject_after_time",
                   "keepalive_timeout", "max_handshake_attempts")
_RANGES = {k.replace("_", ""): k for k in _RANGE_FIELDS}
_INTS = {"jc": 128, "jmin": 1280, "jmax": 1280, "s1": 65535, "s2": 65535, "s3": 65535, "s4": 65535,
         "mtu": 65535, "listenport": 65535}
_IGNORE = {"table", "fwmark", "preup", "postup", "predown", "postdown", "saveconfig"}


class Invalid(ValueError):
    """Только сообщения без значений из пользовательского файла."""


def _sections(text: str) -> tuple[dict, list[dict]]:
    if len(text.encode()) > MAX_CONF or "\x00" in text:
        raise Invalid("Нужен текстовый файл .conf до 64 КиБ")
    iface: dict[str, str] = {}
    peers: list[dict] = []
    section = None
    for i, line in enumerate(text.removeprefix("\ufeff").splitlines(), 1):
        line = re.split(r"\s+[;#]", line, maxsplit=1)[0].strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.lower() == "[interface]" and section is None:
            section = iface
            continue
        if line.lower() == "[peer]" and section is not None:
            section = {}
            peers.append(section)
            continue
        key, eq, value = line.partition("=")
        key = key.strip().lower().replace("_", "")
        if section is None or not eq or not key or not value.strip():
            raise Invalid(f"Строка {i}. Ожидается экспорт AmneziaWG с [Interface] и [Peer]")
        if section is iface and key in _IGNORE:
            continue  # Не выполняем команды и не меняем маршруты хоста.
        if key in section:
            if key not in {"address", "allowedips", "dns"}:
                raise Invalid(f"Строка {i}. Повтор параметра")
            value = section[key] + "," + value
        section[key] = value.strip()
    if not iface or not peers:
        raise Invalid("Нужны секции [Interface] и [Peer]")
    return iface, peers


def _key(value: str, field: str) -> str:
    try:
        if len(base64.b64decode(value, validate=True)) == 32:
            return value
    except ValueError:
        pass
    raise Invalid(f"{field} должен содержать 32 байта в base64")


def _number(value: str, name: str, maximum: int, minimum: int = 0) -> int:
    if re.fullmatch(r"[0-9]{1,10}", value) and minimum <= int(value) <= maximum:
        return int(value)
    raise Invalid(f"{name} должен быть целым числом от {minimum} до {maximum}")


def _interval(value: str, name: str) -> tuple[int, int]:
    low, _, high = value.partition("-")
    start = _number(low, name, 2**32 - 1)
    return start, _number(high if "-" in value else low, name, 2**32 - 1, start)


def _peer(data: dict) -> dict:
    if data.keys() - {"endpoint", "publickey", "presharedkey", "allowedips", "persistentkeepalive"}:
        raise Invalid("Неизвестный параметр в [Peer]")
    match = re.fullmatch(r"(\[[0-9a-fA-F:./]+\]|[a-zA-Z0-9_.-]+):([0-9]+)", data.get("endpoint", ""))
    if not match:
        raise Invalid("Нужен Endpoint в формате host:port или [IPv6]:port")
    host = match[1]
    if host.startswith("["):
        host = str(ipaddress.IPv6Address(host[1:-1]))
    elif len(host) > 253 or not all(re.fullmatch(r"[a-zA-Z0-9_-]{1,63}", part)
                                    for part in host.rstrip(".").split(".")):
        raise Invalid("Некорректное имя сервера в Endpoint")
    peer = {"address": host, "port": _number(match[2], "Endpoint", 65535, 1),
            "public_key": _key(data.get("publickey", ""), "PublicKey"),
            "allowed_ips": [str(ipaddress.ip_network(v.strip(), strict=False))
                            for v in data.get("allowedips", "").split(",")]}
    if "presharedkey" in data:
        peer["preshared_key"] = _key(data["presharedkey"], "PresharedKey")
    if "persistentkeepalive" in data:
        val = data["persistentkeepalive"]
        peer["persistent_keepalive_interval"] = 0 if val.lower() == "off" else _number(
            val, "PersistentKeepalive", 65535)
    return peer


def parse(text: str) -> tuple[dict, str]:
    iface, peers = _sections(text)
    try:
        addresses = [ipaddress.ip_interface(v.strip()) for v in iface.pop("address", "").split(",")]
        default_dns = "1.1.1.1" if any(a.version == 4 for a in addresses) else "2606:4700:4700::1111"
        dns = [ipaddress.ip_address(v.strip()) for v in iface.pop("dns", default_dns).split(",")]
        endpoints = [_peer(p) for p in peers]
    except Invalid:
        raise
    except ValueError:
        raise Invalid("Проверьте Address, DNS, AllowedIPs и IPv6 в Endpoint") from None
    ep = {"type": "awg", "useIntegratedTun": False, "address": [str(v) for v in addresses],
          "private_key": _key(iface.pop("privatekey", ""), "PrivateKey"), "peers": endpoints}
    for key, value in iface.items():
        if key in _INTS:
            ep["listen_port" if key == "listenport" else key] = _number(
                value, key, _INTS[key], 576 if key == "mtu" else 0)
        elif re.fullmatch("h[1-4]", key) or key in _RANGES:
            _interval(value, key)
            ep[_RANGES.get(key, key)] = value
        elif re.fullmatch("i[1-5]", key):
            ep[key] = value
        elif key == "headerprotectionkey":
            ep["header_protection_key"] = _key(value, "HeaderProtectionKey")
        elif key in ("randomtrailers", "disablecookies") and value.lower() in ("true", "false", "1", "0"):
            ep["random_trailers" if key == "randomtrailers" else "disable_cookies"] = value.lower() in ("true", "1")
        else:
            raise Invalid("Неизвестный или некорректный параметр в [Interface]. Нужен экспорт awg-quick")
    if ep.get("jmin", 0) > ep.get("jmax", 0):
        raise Invalid("Jmin превышает Jmax")
    ranges = sorted(_interval(ep.get(f"h{i}", str(i)), f"H{i}") for i in range(1, 5))
    if any(a[1] >= b[0] for a, b in itertools.pairwise(ranges)):
        raise Invalid("Диапазоны H1–H4 пересекаются")
    if 148 + ep.get("s1", 0) == 92 + ep.get("s2", 0):
        raise Invalid("Конфликт размеров пакетов S1 и S2")
    if "header_protection_key" in ep and any(ep.get(f"s{i}", 0) < 12 for i in range(1, 5)):
        raise Invalid("Для HeaderProtectionKey каждое из S1–S4 должно быть не меньше 12")
    versions = {a.version for a in addresses}
    return ep, str(next((d for d in dns if d.version in versions), dns[0]))


def config(endpoint: dict, dns: str, port: int, http_port: int | None, level: str) -> dict:
    inbounds = [{"type": "mixed", "tag": "in", "listen": LOOPBACK, "listen_port": port}]
    if http_port:
        inbounds.append({"type": "http", "tag": "in-http", "listen": LOOPBACK, "listen_port": http_port})
    versions = {ipaddress.ip_interface(a).version for a in endpoint["address"]}
    strategy = "prefer_ipv4" if len(versions) == 2 else "ipv4_only" if 4 in versions else "ipv6_only"
    return {
        "log": {"level": level, "timestamp": False},
        "inbounds": inbounds,
        "endpoints": [{**endpoint, "tag": "out"}],
        "dns": {"servers": [{"type": "udp", "tag": "tunnel", "server": dns, "detour": "out"}],
                "strategy": strategy},
        "route": {"final": "out", "rules": [{"action": "resolve", "server": "tunnel"}]},
    }


def launch(binary: str, path: Path) -> None:
    # ParseEndpoint в amnezia-box принимает только IP. Резолвим адрес VPN при каждом старте.
    cfg = json.loads(path.read_text())
    for peer in cfg["endpoints"][0]["peers"]:
        host = peer["address"]
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            try:
                results = socket.getaddrinfo(host, peer["port"], type=socket.SOCK_DGRAM)
            except OSError:
                sys.exit("Не удалось разрешить Endpoint сервера AmneziaWG")
            ip = ipaddress.ip_address(results[0][4][0])
        peer["address"] = f"[{ip}]" if ip.version == 6 else str(ip)
    # Не передаём ключи в argv и не оставляем копию файла с разрешённым адресом.
    with tempfile.TemporaryFile() as f:
        f.write(json.dumps(cfg).encode())
        f.seek(0)
        os.dup2(f.fileno(), 0)
        os.execv(binary, [binary, "run", "-c", "stdin"])  # noqa: S606


if __name__ == "__main__":
    launch(sys.argv[1], Path(sys.argv[2]))
