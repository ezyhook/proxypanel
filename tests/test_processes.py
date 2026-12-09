"""Управление дочерними процессами и остановка панели."""
import asyncio
import sys
from types import SimpleNamespace

import pytest
from starlette.websockets import WebSocketDisconnect


@pytest.mark.parametrize("cancel", [False, True])
def test_run_reaps_child(app, monkeypatch, cancel):
    original = asyncio.create_subprocess_exec

    async def scenario():
        started = asyncio.Event()
        children = []

        async def create(*args, **kwargs):
            proc = await original(*args, **kwargs)
            children.append(proc)
            started.set()
            return proc

        monkeypatch.setattr(app.asyncio, "create_subprocess_exec", create)
        task = asyncio.create_task(app.run(sys.executable, "-c", "import time; time.sleep(60)",
                                           timeout=10 if cancel else 0.1))
        await started.wait()
        if cancel:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            assert (await task)[0] == 124
        assert children[0].returncode is not None

    asyncio.run(scenario())


@pytest.mark.parametrize("disconnect", [False, True])
def test_logs_ws_reaps_child(app, monkeypatch, disconnect):
    original = asyncio.create_subprocess_exec

    async def scenario():
        children = []
        closed = []
        received = []

        async def create(*args, **kwargs):
            code = "import time; time.sleep(60)" if disconnect else "print('end', flush=True)"
            proc = await original(sys.executable, "-c", code, **kwargs)
            children.append(proc)
            return proc

        async def accept():
            pass

        async def send_text(text):
            received.append(text)

        async def receive_text():
            if disconnect:
                raise WebSocketDisconnect()
            await asyncio.Event().wait()

        async def close():
            closed.append(True)

        monkeypatch.setattr(app.asyncio, "create_subprocess_exec", create)
        ws = SimpleNamespace(headers={"host": "127.0.0.1:8800"},
                             url=SimpleNamespace(scheme="ws"), accept=accept,
                             send_text=send_text, receive_text=receive_text, close=close)
        await asyncio.wait_for(app.logs_ws(ws, "panel"), timeout=5)
        assert children[0].returncode is not None
        if not disconnect:
            assert received == ["end"]
            assert closed

    asyncio.run(scenario())


def test_lifespan_awaits_task_cleanup(app, monkeypatch):
    async def scenario():
        cleaned = []
        entered = asyncio.Event()

        async def worker():
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                await asyncio.sleep(0)
                cleaned.append(True)

        for name in ("health_loop", "resume_watch", "monitor_loop", "updates_loop"):
            monkeypatch.setattr(app, name, worker)
        monkeypatch.setattr(app, "secure_dirs", lambda: None)
        monkeypatch.setattr(app, "load_state", lambda: None)
        monkeypatch.setattr(app, "event", lambda *args: None)
        monkeypatch.setattr(app, "_BG", set())
        async with app.lifespan(app.app):
            app._spawn(worker())
            await entered.wait()
            await asyncio.sleep(0)
        assert len(cleaned) == 5
        assert not app._BG

    asyncio.run(scenario())
