"""Проверка DNS через локальный SOCKS5 двумя независимыми способами. Без прямого выхода."""
import asyncio
import ipaddress
import secrets
import socket
import struct
import time

from awg import LOOPBACK

_UOT = b"sp.v2.udp-over-tcp.arpa"


async def socks_ready(port: int) -> bool:
    async def handshake() -> bool:
        reader, writer = await asyncio.open_connection(LOOPBACK, port)
        try:
            writer.write(b"\x05\x01\x00")
            return await reader.readexactly(2) == b"\x05\x00"
        finally:
            writer.close()

    try:
        return await asyncio.wait_for(handshake(), 0.5)
    except (OSError, EOFError, asyncio.TimeoutError):
        return False


async def _exchange(port: int, dns: str, uot: bool) -> None:
    ip = ipaddress.ip_address(dns)
    target = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed + b"\x00\x35"
    query = (secrets.token_bytes(2) + bytes.fromhex("0100 0001 0000 0000 0000")
             + b"\x07example\x03org\x00\x00\x01\x00\x01")
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    read = reader.readexactly
    sock = None
    try:
        writer.write(b"\x05\x01\x00")
        if await read(2) != b"\x05\x00":
            raise ValueError("SOCKS5")
        if uot:
            writer.write(b"\x05\x01\x00\x03" + bytes([len(_UOT)]) + _UOT + b"\x00\x00")
        else:
            # UDP ASSOCIATE сообщает прокси реальный адрес и порт отправителя.
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            sock.bind((LOOPBACK, 0))
            host, local_port = sock.getsockname()
            writer.write(b"\x05\x03\x00\x01" + socket.inet_aton(host) + struct.pack("!H", local_port))
        header = await read(4)
        if header[:3] != b"\x05\x00\x00" or header[3] not in (1, 4):
            raise ValueError("SOCKS5 отказал")
        relay = ipaddress.ip_address(await read(4 if header[3] == 1 else 16))
        relay_port = int.from_bytes(await read(2), "big")
        if sock is None:
            # UoT v2, connect mode. Адрес передаётся однократно, затем длина и данные.
            writer.write(b"\x01" + target + struct.pack("!H", len(query)) + query)
            reply = await read(int.from_bytes(await read(2), "big"))
        else:
            if not (relay.is_loopback or relay.is_unspecified) or not relay_port:
                raise ValueError("SOCKS5 вернул внешний адрес")
            loop = asyncio.get_running_loop()
            sock.connect((LOOPBACK, relay_port))
            frame = b"\0\0\0" + target
            await loop.sock_sendall(sock, frame + query)
            packet = await loop.sock_recv(sock, 4096)
            if not packet.startswith(frame):
                raise ValueError("неверный адрес ответа UDP")
            reply = packet[len(frame):]
        if (len(reply) < 12 or reply[:2] != query[:2] or not reply[2] & 128
                or reply[3] & 15 or reply[6:8] == b"\0\0" or not reply[12:].startswith(query[12:])):
            raise ValueError("неверный ответ DNS")
    finally:
        if sock is not None:
            sock.close()
        writer.close()


async def _measure(port: int, dns: str, uot: bool, timeout: float) -> dict:
    start = time.monotonic()
    try:
        await asyncio.wait_for(_exchange(port, dns, uot), timeout)
        return {"ok": True, "ms": round((time.monotonic() - start) * 1000)}
    except asyncio.TimeoutError:
        return {"ok": False, "error": "таймаут DNS"}
    except (OSError, EOFError, ValueError) as exc:
        return {"ok": False, "error": str(exc) if isinstance(exc, ValueError) else "нет ответа SOCKS5"}


async def check_udp(port: int, dns: str, timeout: float) -> dict:
    udp, uot = await asyncio.gather(*(_measure(port, dns, mode, timeout) for mode in (False, True)))
    return {"udp": udp, "uot": uot}
