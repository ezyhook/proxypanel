"""Приватный каталог awg.d. Загруженный профиль не может задавать команды или пути."""
from __future__ import annotations

import os
import stat
from pathlib import Path

import yaml

import awg

Snapshot = dict[str, bytes | None]


def directory(root: Path, create: bool = False) -> Path:
    folder = root / "awg.d"
    if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        raise awg.Invalid("awg.d должен быть обычным каталогом")
    if create:
        folder.mkdir(exist_ok=True, mode=0o700)
    if folder.exists() and stat.S_IMODE(folder.stat().st_mode) != 0o700:
        folder.chmod(0o700)
    return folder


def snapshot(root: Path) -> Snapshot:
    folder = directory(root)
    files: Snapshot = {}
    if not folder.exists():
        return files
    for path in sorted(folder.iterdir()):
        if path.suffix not in (".conf", ".yaml", ".engine") or path.name.startswith("."):
            continue
        files[path.name] = None
        try:
            if not stat.S_ISREG(path.lstat().st_mode):
                continue
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as f:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > awg.MAX_CONF:
                    continue
                if stat.S_IMODE(st.st_mode) != 0o600:
                    os.fchmod(fd, 0o600)
                data = f.read(awg.MAX_CONF + 1)
                if len(data) <= awg.MAX_CONF:
                    files[path.name] = data
        except OSError:
            continue
    return files


def options(raw: dict) -> dict:
    if not isinstance(raw, dict) or raw.keys() - {
        "description", "port", "http_port", "autostart", "udp_check", "engine",
    }:
        raise awg.Invalid("Некорректные параметры профиля")
    engine = raw.get("engine", awg.ENGINE)
    description = raw.get("description", "")
    if engine not in (awg.ENGINE, awg.LEGACY):
        raise awg.Invalid("Неизвестный движок AWG")
    if not isinstance(description, str) or len(description) > 120 or (description and not description.isprintable()):
        raise awg.Invalid("Описание должно быть строкой до 120 символов")
    for key in ("autostart", "udp_check"):
        if key in raw and not isinstance(raw[key], bool):
            raise awg.Invalid(f"{key} должен быть true или false")
    for key in ("port", "http_port"):
        p = raw.get(key)
        if p is not None and (type(p) is not int or not 1 <= p <= 65535):
            raise awg.Invalid("Порт должен быть целым числом от 1 до 65535")
    return {"engine": engine, "description": description, "port": raw.get("port"),
            "http_port": raw.get("http_port"), "autostart": raw.get("autostart", True),
            "udp_check": raw.get("udp_check", True)}


def read(files: Snapshot, name: str) -> tuple[str, dict]:
    try:
        data = files[name + ".conf"]
        meta = files.get(name + ".yaml", b"{}")
        if data is None or meta is None:
            raise awg.Invalid("Недоступный файл, ссылка или размер больше 64 КиБ")
        text = data.decode("utf-8-sig")
        opts = options(yaml.safe_load(meta))
    except awg.Invalid:
        raise
    except (yaml.YAMLError, RecursionError, ValueError):
        raise awg.Invalid("Проверьте кодировку UTF-8 и настройки профиля") from None
    return text, opts
