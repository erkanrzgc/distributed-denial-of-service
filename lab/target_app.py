from __future__ import annotations

import asyncio
from collections import defaultdict
from collections.abc import AsyncIterator

import aiohttp
from aiohttp import web

COUNTS: dict[str, int] = defaultdict(int)
OBSERVER = "http://observer:9080"
RECEIVED = 0


async def notify(run_id: str, count: int = 1) -> None:
    if not run_id:
        return
    session = _session
    if session is None:
        return
    try:
        await session.post(
            f"{OBSERVER}/v1/runs/{run_id}/observe",
            json={"kind": "packet", "protocol": "tcp", "count": count},
            timeout=aiohttp.ClientTimeout(total=0.5),
        )
    except (aiohttp.ClientError, TimeoutError):
        pass


_session: aiohttp.ClientSession | None = None


async def handle(request: web.Request) -> web.Response:
    global RECEIVED
    if request.path == "/health":
        return web.json_response({"ok": True})
    run_id = request.headers.get("X-DDoS-Run-ID", "unlabelled")
    COUNTS[run_id] += 1
    RECEIVED += 1
    if run_id != "unlabelled":
        asyncio.create_task(notify(run_id))
    if request.path == "/large":
        return web.Response(body=b"x" * 1024 * 1024)
    if request.path.startswith("/status/"):
        return web.Response(status=int(request.path.rsplit("/", 1)[1]))
    return web.json_response({"ok": True, "run_id": run_id, "count": COUNTS[run_id]})


async def run_metrics(request: web.Request) -> web.Response:
    run_id = request.match_info["run_id"]
    return web.json_response({"run_id": run_id, "requests": COUNTS.get(run_id, 0)})


async def totals(request: web.Request) -> web.Response:
    return web.json_response({"requests": RECEIVED, "runs": len(COUNTS)})


async def app_context(app: web.Application) -> AsyncIterator[None]:
    global _session
    _session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=64))
    try:
        yield
    finally:
        await _session.close()
        _session = None


def create_app() -> web.Application:
    app = web.Application(client_max_size=2 * 1024 * 1024)
    app.router.add_get("/metrics/{run_id}", run_metrics)
    app.router.add_get("/metrics", totals)
    app.router.add_route("*", "/{path:.*}", handle)
    app.cleanup_ctx.append(app_context)
    return app


app = create_app()

if __name__ == "__main__":
    web.run_app(app, host="0.0.0.0", port=8080)
