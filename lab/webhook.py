from __future__ import annotations

from aiohttp import web


ALERTS: list[dict] = []


async def receive(request: web.Request) -> web.Response:
    ALERTS.append(await request.json())
    return web.json_response({"ok": True})


async def list_alerts(request: web.Request) -> web.Response:
    return web.json_response({"alerts": ALERTS})


app = web.Application()
app.router.add_post("/alerts", receive)
app.router.add_get("/alerts", list_alerts)

if __name__ == "__main__":
    web.run_app(app, host="0.0.0.0", port=8081)
