"""Резервная сборка CLI из фиксированной ревизии без системного Go и root."""
import asyncio
import hashlib
import os
import shutil
import signal
import tarfile
import time
from pathlib import Path

VERSION = "1.260910.0"
REVISION = "16724484cfa00d9b2c14d8280dc055564e2e12ba"
SOURCE_SHA = "c60f2d95ce84711c542db8c6921f24216d712e226916e24e8ce557464c6b3d27"
GO_SHA = {
    "amd64": "9e9b755d63b36acf30c12a9a3fc379243714c1c6d3dd72861da637f336ebb35b",
    "arm64": "b00b694903d126c588c378e72d3545549935d3982635ba3f7a964c9fa23fe3b9",
}


def source_info(arch: str) -> dict:
    return {"version": VERSION, "tag": "v" + VERSION, "asset": f"amnezia-box-source-{arch}.tar.gz",
            "url": f"https://codeload.github.com/amnezia-vpn/amnezia-box/tar.gz/{REVISION}",
            "html_url": f"https://github.com/amnezia-vpn/amnezia-box/tree/{REVISION}",
            "digest": "sha256:" + SOURCE_SHA, "source_build": True,
            "checked_at": time.time(), "route": "сборка из исходников"}


def _unpack(archive: Path, folder: Path) -> None:
    with tarfile.open(archive, "r:gz") as tf:
        for member in tf:
            if member.isdir():
                continue
            path = folder / member.name
            if not member.isfile() or not path.resolve().is_relative_to(folder.resolve()):
                raise RuntimeError("Некорректный архив исходников")
            path.parent.mkdir(parents=True, exist_ok=True)
            with tf.extractfile(member) as src, path.open("xb") as dest:
                shutil.copyfileobj(src, dest)
            path.chmod(0o700 if member.mode & 0o111 else 0o600)


async def build(cfg: dict, arch: str, source: Path, dest: Path, download) -> str:
    root = dest.parent.resolve()
    if hashlib.sha256(source.read_bytes()).hexdigest() != SOURCE_SHA:
        raise RuntimeError("Не совпадает sha256 исходников amnezia-box")
    archive = root / "go.tar.gz"
    digest, _ = await download(cfg, f"https://go.dev/dl/go1.25.5.linux-{arch}.tar.gz", archive)
    if digest != GO_SHA[arch]:
        raise RuntimeError("Не совпадает sha256 Go")
    await asyncio.to_thread(_unpack, archive, root)
    await asyncio.to_thread(_unpack, source, root)
    tree = root / f"amnezia-box-{REVISION}"
    # Та же конфигурация, что в Makefile.amnezia. На минимальной системе нет make.
    tags = next(line.split()[-1] for line in (tree / "Makefile.amnezia").read_text().splitlines()
                if line.startswith("BUILD_TAGS ?="))
    env = {**os.environ, "GOTOOLCHAIN": "local", "GOWORK": "off", "GOENV": "off", "CGO_ENABLED": "0",
           "GOPATH": str(root / "deps"), "GOCACHE": str(root / "cache"), "GOMODCACHE": str(root / "mod"),
           "GOFLAGS": "-mod=readonly -modcacherw", "GOMAXPROCS": "4", "GOTELEMETRY": "off"}
    proc = await asyncio.create_subprocess_exec(
        root / "go/bin/go", "build", "-buildvcs=false", "-trimpath", "-tags", tags,
        "-ldflags", f"-X github.com/sagernet/sing-box/constant.Version={VERSION} -s -w -buildid=",
        "-o", dest.resolve(), "./cmd/sing-box", cwd=tree, env=env, start_new_session=True,
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
    try:
        _, err = await asyncio.wait_for(proc.communicate(), 1200)
    except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
        if proc.returncode is None:
            os.killpg(proc.pid, signal.SIGKILL)
        await proc.wait()
        if isinstance(exc, asyncio.CancelledError):
            raise
        raise RuntimeError("Сборка amnezia-box заняла больше 20 минут") from None
    if proc.returncode:
        # Не возвращаем stderr компилятора в API (там могут быть URL с учётными данными).
        reason = "недостаточно места" if b"no space left" in err else "проверьте доступ к proxy.golang.org"
        raise RuntimeError(f"Ошибка сборки amnezia-box, {reason}")
    return hashlib.sha256(dest.read_bytes()).hexdigest()
