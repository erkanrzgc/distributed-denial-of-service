import asyncio
import time

import aiohttp
import pytest
from aiohttp import web
from distributed.agent import Agent
from distributed.master import create_app

from core.report_store import ReportStore
from tests.test_platform import _start_app

TOKEN = "test-token"
HEADERS = {"Authorization": f"Bearer {TOKEN}"}


@pytest.mark.asyncio
async def test_master_run_lifecycle(tmp_path):
    app = create_app(TOKEN, ReportStore(tmp_path / "runs.db"))
    server, url = await _start_app(app)
    try:
        async with aiohttp.ClientSession() as client:
            assert (
                await client.post(f"{url}/v1/agents/register", json={"agent_id": "a"}, headers=HEADERS)
            ).status == 200
            assert (await client.post(f"{url}/v1/agents/register", json={"agent_id": "a"})).status == 401
            assert (await client.get(f"{url}/v1/agents/missing/poll", headers=HEADERS)).status == 404

            run = asyncio.create_task(
                client.post(
                    f"{url}/v1/run",
                    json={"scenario": "http", "target": "http://x", "rate": 10, "duration": 1, "agents": 1},
                    headers=HEADERS,
                )
            )
            await asyncio.sleep(0.1)
            poll = await client.get(f"{url}/v1/agents/a/poll", headers=HEADERS)
            assert poll.status == 200
            command = await poll.json()
            assert command["job"]["scenario"] == "http"
            assert command["job"]["rate"] == 10
            await client.post(
                f"{url}/v1/agents/a/stats", json={"attempts": 5, "success": 5, "errors": 0, "p95": 2}, headers=HEADERS
            )
            while True:
                poll = await client.get(f"{url}/v1/agents/a/poll", headers=HEADERS)
                command = await poll.json()
                if command.get("stop"):
                    break
            response = await run
            assert response.status == 200
            result = await response.json()
            assert result["agents"] == ["a"]
            assert result["metrics"]["requests_attempted"] >= 5
            assert result["status"] == "passed"
            health = await (await client.get(f"{url}/v1/health")).json()
            assert health["agents"] == 1
    finally:
        await server.cleanup()


@pytest.mark.asyncio
async def test_master_requires_online_agent(tmp_path):
    app = create_app(TOKEN, ReportStore(tmp_path / "runs.db"))
    server, url = await _start_app(app)
    try:
        async with aiohttp.ClientSession() as client:
            response = await client.post(
                f"{url}/v1/run", json={"scenario": "http", "target": "http://x"}, headers=HEADERS
            )
            assert response.status == 409
    finally:
        await server.cleanup()


@pytest.mark.asyncio
async def test_agent_registers_and_runs_job(tmp_path):
    state = {"polls": 0}
    stats: list[dict] = []

    async def register(request):
        return web.json_response({"ok": True})

    async def poll(request):
        state["polls"] += 1
        if state["polls"] <= 1:
            return web.json_response({"stop": False, "job": None})
        if state["polls"] <= 12:
            return web.json_response({"stop": False, "job": None})
        return web.json_response({"stop": True, "job": None})

    async def post_stats(request):
        stats.append(await request.json())
        return web.json_response({"ok": True})

    master = web.Application()
    master.router.add_post("/v1/agents/register", register)
    master.router.add_get("/v1/agents/{id}/poll", poll)
    master.router.add_post("/v1/agents/{id}/stats", post_stats)
    master_server, master_url = await _start_app(master)

    async def target(request):
        return web.Response(text="ok")

    target_app = web.Application()
    target_app.router.add_get("/", target)
    target_server, target_url = await _start_app(target_app)

    agent = Agent(master_url, TOKEN, "agent-test")
    job = {
        "scenario": "http",
        "target": target_url,
        "rate": 500,
        "concurrent": 5,
        "duration": 2.0,
        "max_requests": 0,
        "settings": {},
        "start_at": time.time(),
    }
    try:
        async with aiohttp.ClientSession() as client:
            await agent.register(client)
            await agent.run_job(client, job)
    finally:
        await master_server.cleanup()
        await target_server.cleanup()
    assert stats and stats[-1]["final"] is True
    assert stats[-1]["attempts"] >= 1
