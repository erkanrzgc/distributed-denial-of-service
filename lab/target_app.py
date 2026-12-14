from __future__ import annotations

import asyncio
from collections import defaultdict

import aiohttp
from aiohttp import web


COUNTS: dict[str, int] = defaultdict(int)
OBSERVER = "http://observer:9080"


async def notify(run_id: str) -> None:
    if not run_id:
        return
    try:
        async with aiohttp.ClientSession() as session:
            await session.post(
                f"{OBSERVER}/v1/runs/{run_id}/observe",
                json={"kind": "packet", "protocol": "tcp", "count": 1},
                timeout=aiohttp.ClientTimeout(total=0.5),
            )
    except (aiohttp.ClientError, asyncio.TimeoutError):
        pass


async def handle(request: web.Request) -> web.Response:
    if request.path == "/health":
        return web.json_response({"ok": True})
    run_id = request.headers.get("X-DDoS-Run-ID", "unlabelled")
    COUNTS[run_id] += 1
    asyncio.create_task(notify(run_id if run_id != "unlabelled" else ""))
    if request.path == "/large":
        return web.Response(body=b"x" * 1024 * 1024)
    if request.path.startswith("/status/"):
        return web.Response(status=int(request.path.rsplit("/", 1)[1]))
    return web.json_response({"ok": True, "run_id": run_id, "count": COUNTS[run_id]})


async def run_metrics(request: web.Request) -> web.Response:
    run_id = request.match_info["run_id"]
    return web.json_response({"run_id": run_id, "requests": COUNTS.get(run_id, 0)})


app = web.Application(client_max_size=2 * 1024 * 1024)
app.router.add_get("/metrics/{run_id}", run_metrics)
app.router.add_route("*", "/{path:.*}", handle)

if __name__ == "__main__":
    web.run_app(app, host="0.0.0.0", port=8080)
