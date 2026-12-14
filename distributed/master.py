"""Distributed load master.

Agents register with a shared bearer token and long-poll for work. A run is
split evenly across online agents; the master collects aggregate counters and
stops every agent when the duration or request budget is exhausted.

This is a control plane, not a packet relay: each agent sends from its own
address, which is what makes the distributed mode useful.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from aiohttp import web

from core.report_store import ReportStore

AGENT_TIMEOUT = 30.0


@dataclass
class Agent:
    agent_id: str
    capacity: dict[str, Any]
    last_seen: float
    queue: asyncio.Queue[dict[str, Any]] = field(default_factory=asyncio.Queue)
    busy: bool = False


@dataclass
class Stats:
    attempts: int = 0
    success: int = 0
    errors: int = 0
    p95: float = 0.0


class Master:
    def __init__(self, token: str, store: ReportStore | None = None) -> None:
        self.token = token
        self.agents: dict[str, Agent] = {}
        self.store = store or ReportStore()
        self.run_lock = asyncio.Lock()

    def _authorized(self, request: web.Request) -> bool:
        header = request.headers.get("Authorization", "")
        return secrets.compare_digest(header, f"Bearer {self.token}")

    def online(self) -> list[Agent]:
        now = time.monotonic()
        return [agent for agent in self.agents.values() if now - agent.last_seen < AGENT_TIMEOUT and not agent.busy]

    async def register(self, request: web.Request) -> web.Response:
        if not self._authorized(request):
            raise web.HTTPUnauthorized()
        body = await request.json()
        agent_id = str(body.get("agent_id") or "").strip()
        if not agent_id or len(agent_id) > 64:
            raise web.HTTPBadRequest(text="agent_id required")
        existing = self.agents.get(agent_id)
        if existing is not None:
            existing.last_seen = time.monotonic()
            existing.capacity = body.get("capacity") or {}
            return web.json_response({"ok": True, "known": True})
        self.agents[agent_id] = Agent(agent_id, body.get("capacity") or {}, time.monotonic())
        print(f"agent registered: {agent_id} {self.agents[agent_id].capacity}", flush=True)
        return web.json_response({"ok": True, "known": False})

    async def poll(self, request: web.Request) -> web.Response:
        if not self._authorized(request):
            raise web.HTTPUnauthorized()
        agent_id = request.match_info["agent_id"]
        agent = self.agents.get(agent_id)
        if agent is None:
            raise web.HTTPNotFound(text="unknown agent")
        agent.last_seen = time.monotonic()
        try:
            command = await asyncio.wait_for(agent.queue.get(), timeout=15)
        except TimeoutError:
            return web.json_response({"stop": False, "job": None})
        return web.json_response(command)

    async def stats(self, request: web.Request) -> web.Response:
        if not self._authorized(request):
            raise web.HTTPUnauthorized()
        agent = self.agents.get(request.match_info["agent_id"])
        if agent is None:
            raise web.HTTPNotFound(text="unknown agent")
        agent.last_seen = time.monotonic()
        body = await request.json()
        agent.capacity["stats"] = body
        return web.json_response({"ok": True})

    async def unregister(self, request: web.Request) -> web.Response:
        if not self._authorized(request):
            raise web.HTTPUnauthorized()
        self.agents.pop(request.match_info["agent_id"], None)
        return web.json_response({"ok": True})

    async def run(self, request: web.Request) -> web.Response:
        if not self._authorized(request):
            raise web.HTTPUnauthorized()
        body = await request.json()
        scenario = str(body.get("scenario", "http"))
        target = str(body.get("target", ""))
        if not target:
            raise web.HTTPBadRequest(text="target required")
        if self.run_lock.locked():
            raise web.HTTPConflict(text="a distributed run is already active")
        async with self.run_lock:
            return await self._run(body | {"scenario": scenario, "target": target})

    async def _run(self, body: dict[str, Any]) -> web.Response:
        agents = self.online()
        if not agents:
            raise web.HTTPConflict(text="no online agents")
        wanted = max(1, min(int(body.get("agents") or len(agents)), len(agents)))
        agents = sorted(agents, key=lambda agent: agent.agent_id)[:wanted]
        duration = float(body.get("duration") or 10.0)
        requests = int(body.get("max_requests") or 0)
        rate = max(1, int(body.get("rate") or 100))
        concurrency = max(1, int(body.get("concurrent") or 20))
        per_agent_rate, rate_rest = divmod(rate, len(agents))
        per_agent_requests, request_rest = divmod(requests, len(agents))
        run_id = uuid.uuid4().hex[:12]
        created = time.time()
        result: dict[str, Any] = {
            "run_id": run_id,
            "target_id": body["target"],
            "profile": "distributed",
            "scenario": body["scenario"],
            "status": "running",
            "pass": False,
            "created_at": created,
            "settings": {key: value for key, value in body.items() if key != "token"},
            "metrics": {},
            "agents": [agent.agent_id for agent in agents],
        }
        self.store.save_run(result)
        start_at = time.time() + 1.5
        start_monotonic = time.monotonic() + 1.5
        for index, agent in enumerate(agents):
            agent.busy = True
            agent.capacity.pop("stats", None)
            job = {
                "job": {
                    "run_id": run_id,
                    "scenario": body["scenario"],
                    "target": body["target"],
                    "rate": per_agent_rate + (1 if index < rate_rest else 0),
                    "concurrent": max(1, concurrency // len(agents)),
                    "duration": duration,
                    "max_requests": per_agent_requests + (1 if index < request_rest else 0),
                    "settings": body.get("settings") or {},
                    "start_at": start_at,
                },
                "stop": False,
            }
            await agent.queue.put(job)

        try:
            while time.monotonic() < start_monotonic + duration + 5:
                await asyncio.sleep(0.5)
                elapsed = max(0.0, time.monotonic() - start_monotonic)
                stats = Stats()
                for agent in agents:
                    item = agent.capacity.get("stats") or {}
                    stats.attempts += int(item.get("attempts", 0))
                    stats.success += int(item.get("success", 0))
                    stats.errors += int(item.get("errors", 0))
                    stats.p95 = max(stats.p95, float(item.get("p95", 0)))
                print(
                    f"run {run_id}: {elapsed:.1f}s agents={len(agents)} "
                    f"attempts={stats.attempts} ok={stats.success} err={stats.errors} p95={stats.p95:.0f}ms",
                    flush=True,
                )
                if elapsed >= duration:
                    break
                if requests and stats.attempts >= requests:
                    break
        finally:
            for agent in agents:
                await agent.queue.put({"stop": True, "job": None})
            for agent in agents:
                agent.busy = False

        await asyncio.sleep(0.6)
        stats = Stats()
        for agent in agents:
            item = agent.capacity.get("stats") or {}
            stats.attempts += int(item.get("attempts", 0))
            stats.success += int(item.get("success", 0))
            stats.errors += int(item.get("errors", 0))
            stats.p95 = max(stats.p95, float(item.get("p95", 0)))
        elapsed = max(0.001, time.monotonic() - start_monotonic)
        result["metrics"] = {
            "duration": elapsed,
            "requests_attempted": stats.attempts,
            "passed": stats.success,
            "errors": stats.errors,
            "error_rate_percent": (stats.errors / stats.attempts * 100) if stats.attempts else 0.0,
            "achieved_rps": stats.attempts / elapsed,
            "p95_ms": stats.p95,
        }
        result["status"] = "failed" if stats.attempts == 0 else "passed"
        result["pass"] = result["status"] == "passed" and stats.attempts > 0
        result["completed_at"] = time.time()
        self.store.save_run(result)
        return web.json_response(result)


MASTER_KEY = web.AppKey("master", Master)


def create_app(token: str, store: ReportStore | None = None) -> web.Application:
    master = Master(token, store)
    app = web.Application(client_max_size=1024 * 1024)
    app[MASTER_KEY] = master
    app.router.add_post("/v1/agents/register", master.register)
    app.router.add_get("/v1/agents/{agent_id}/poll", master.poll)
    app.router.add_post("/v1/agents/{agent_id}/stats", master.stats)
    app.router.add_post("/v1/agents/{agent_id}/unregister", master.unregister)
    app.router.add_post("/v1/run", master.run)

    async def health(request: web.Request) -> web.Response:
        return web.json_response({"ok": True, "agents": len(master.agents)})

    app.router.add_get("/v1/health", health)
    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Distributed load master")
    parser.add_argument("--listen", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--token", default=os.environ.get("DDOS_AGENT_TOKEN") or secrets.token_urlsafe(24))
    parser.add_argument("--insecure", action="store_true", help="Plain HTTP (lab)")
    args = parser.parse_args()
    print(f"master token: {args.token}", flush=True)
    web.run_app(create_app(args.token), host=args.listen, port=args.port)


if __name__ == "__main__":
    main()
