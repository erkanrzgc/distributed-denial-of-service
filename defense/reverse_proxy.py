from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import urlsplit

import aiohttp
import structlog
from aiohttp import web

from core.events import EventType, event_bus
from defense.base import BaseDefender
from defense.challenge import ChallengeDefender
from defense.data_guard import DataGuard
from defense.decision import DecisionAction, DecisionChain, DecisionComponent, RequestContext
from defense.rate_limiter import RateLimiter
from defense.traffic_shaper import TrafficShaper
from defense.waf import WAF

logger = structlog.get_logger(__name__)

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
}


class ReverseProxy(BaseDefender):
    name = "reverse_proxy"
    description = "Defensive reverse proxy with a shared allow/block/throttle/challenge chain"

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._app: web.Application | None = None
        self._runner: web.AppRunner | None = None
        self._backend_session: aiohttp.ClientSession | None = None
        self._observer_session: aiohttp.ClientSession | None = None
        self._stats = {
            "requests": 0,
            "blocked": 0,
            "passed": 0,
            "errors": 0,
            "waf_triggers": 0,
            "rate_hits": 0,
            "throttled": 0,
            "challenged": 0,
        }
        self._waf = WAF(session=self.session, event_bus=self.event_bus)
        self._data_guard = DataGuard(session=self.session, event_bus=self.event_bus)
        self._rate_limiter = RateLimiter(session=self.session, event_bus=self.event_bus)
        self._traffic_shaper = TrafficShaper(session=self.session, event_bus=self.event_bus)
        self._challenge = ChallengeDefender(session=self.session, event_bus=self.event_bus)
        self._chain = DecisionChain([])

    async def run(
        self,
        listen: str = "0.0.0.0:8080",
        backend: str = "http://localhost:3000",
        rate_limit: int = 100,
        rate_window: float = 60,
        block_duration: float = 300,
        max_body_size: int = 10485760,
        burst_threshold: int = 5000,
        challenge_enabled: bool = False,
        observer_url: str | None = None,
        backend_timeout: float = 30.0,
        throttle_delay: float = 0.05,
        challenge_mode: str = "header",
        data_guard_mode: str = "detect",
        **kwargs: Any,
    ) -> None:
        host, port_text = listen.rsplit(":", 1) if ":" in listen else (listen, "8080")
        port = int(port_text)
        self._backend_url = backend.rstrip("/")
        self._max_body_size = max_body_size
        self._challenge_enabled = challenge_enabled
        self._challenge_mode = challenge_mode
        self._throttle_delay = max(0.0, throttle_delay)
        self._observer_url = observer_url.rstrip("/") if observer_url else None
        self._data_guard._max_body_size = max_body_size
        self._data_guard._mode = data_guard_mode
        self._rate_limiter.configure(rate_limit, rate_window, block_duration)
        self._traffic_shaper._burst_threshold = burst_threshold
        self._traffic_shaper._window_size = max(1, int(rate_window))
        components: list[DecisionComponent] = [self._rate_limiter, self._waf, self._data_guard, self._traffic_shaper]
        if challenge_enabled:
            components.append(self._challenge)
        self._chain = DecisionChain(components)

        self._backend_session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=backend_timeout),
            connector=aiohttp.TCPConnector(limit=200),
        )
        self._app = web.Application(client_max_size=max_body_size)
        self._app.router.add_route("*", "/{path:.*}", self._handle_request)
        self._observer_session = (
            aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=1)) if self._observer_url else None
        )
        self._runner = web.AppRunner(self._app)
        await self._runner.setup()
        await web.TCPSite(self._runner, host, port).start()
        logger.info("reverse_proxy_started", listen=f"{host}:{port}", backend=backend)

        try:
            while not self.session.is_stopped:
                await self.session._pause_event.wait()
                self.session.update_stats(
                    packets_sent=self._stats["requests"],
                    blocked_count=self._stats["blocked"],
                    passed_count=self._stats["passed"],
                    errors=self._stats["errors"],
                    waf_triggers=self._stats["waf_triggers"],
                    rate_hits=self._stats["rate_hits"],
                    challenges_sent=self._stats["challenged"],
                )
                await asyncio.sleep(0.25)
        finally:
            if self._backend_session:
                await self._backend_session.close()
            if self._observer_session:
                await self._observer_session.close()
            if self._runner:
                await self._runner.cleanup()

    async def _handle_request(self, request: web.Request) -> web.StreamResponse:
        self._stats["requests"] += 1
        client_ip = request.remote or "unknown"
        try:
            body = await request.read()
        except web.HTTPRequestEntityTooLarge:
            self._stats["blocked"] += 1
            return web.Response(status=413, text="Request body too large")

        context = RequestContext(
            client_ip=client_ip,
            method=request.method,
            path=request.path,
            query=request.query_string,
            headers=dict(request.headers),
            body=body,
            metadata={
                "challenge_required": self._challenge_enabled
                and (
                    request.headers.get("X-DDoS-Challenge") == "required"
                    or (self._challenge_mode == "auto" and not self._challenge.is_verified(client_ip))
                )
            },
        )
        decision = self._chain.evaluate(context)
        if decision.action != DecisionAction.ALLOW:
            if decision.action == DecisionAction.BLOCK:
                self._stats["blocked"] += 1
            elif decision.action == DecisionAction.THROTTLE:
                self._stats["throttled"] += 1
            elif decision.action == DecisionAction.CHALLENGE:
                self._stats["challenged"] += 1
            if decision.component == "waf":
                self._stats["waf_triggers"] += 1
            if decision.component == "rate_limiter":
                self._stats["rate_hits"] += 1
            event_bus.publish_sync(
                EventType.DEFENSE_BLOCKED,
                ip=client_ip,
                action=decision.action.value,
                reason=decision.reason,
                component=decision.component,
            )
            self._notify_observer(request, decision.component, decision.action.value)
            if decision.action == DecisionAction.CHALLENGE:
                return web.json_response(decision.details, status=decision.status)
            if decision.action == DecisionAction.BLOCK:
                return web.Response(status=decision.status, text=decision.reason)
            if self._throttle_delay:
                await asyncio.sleep(self._throttle_delay)

        target_url = self._backend_url + request.path_qs
        backend = urlsplit(self._backend_url)
        headers = {
            key: value
            for key, value in request.headers.items()
            if key.lower() not in HOP_BY_HOP and key.lower() != "host"
        }
        headers["X-Forwarded-For"] = client_ip
        headers["X-Real-IP"] = client_ip
        headers["Host"] = backend.netloc
        try:
            assert self._backend_session is not None
            async with self._backend_session.request(
                request.method,
                target_url,
                headers=headers,
                data=body,
                allow_redirects=False,
            ) as response:
                response_headers = {
                    key: value for key, value in response.headers.items() if key.lower() not in HOP_BY_HOP
                }
                self._stats["passed"] += 1
                self._notify_observer(request, "waf", "allow")
                stream = web.StreamResponse(status=response.status, headers=response_headers)
                await stream.prepare(request)
                if request.method != "HEAD":
                    async for chunk in response.content.iter_chunked(64 * 1024):
                        await stream.write(chunk)
                await stream.write_eof()
                return stream
        except TimeoutError:
            self._stats["errors"] += 1
            return web.Response(status=504, text="Gateway Timeout")
        except (aiohttp.ClientError, OSError) as exc:
            self._stats["errors"] += 1
            logger.error("proxy_error", error=str(exc))
            return web.Response(status=502, text="Bad Gateway")

    def _check_rate_limit(self, ip: str) -> bool:
        return bool(self._rate_limiter.check_request(ip)["allowed"])

    def _check_waf(self, request: web.Request) -> str | None:
        findings = self._waf.scan_request(request.method, request.path_qs, dict(request.headers))
        return findings[0]["type"] if findings else None

    def _notify_observer(self, request: web.Request, component: str, action: str) -> None:
        run_id = request.headers.get("X-DDoS-Run-ID")
        if not self._observer_url or not run_id:
            return
        kind = "waf" if component == "waf" else "firewall"
        payload = {
            "kind": kind,
            "decision": "block" if action == "block" else action,
            "expected": request.headers.get("X-DDoS-Expected", "unknown"),
            "count": 1,
        }

        async def send() -> None:
            try:
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=0.5)) as session:
                    await session.post(f"{self._observer_url}/v1/runs/{run_id}/observe", json=payload)
            except (TimeoutError, aiohttp.ClientError):
                pass

        asyncio.create_task(send())

    def get_stats(self) -> dict[str, Any]:
        return {**self._stats, "active_blocks": self._rate_limiter.get_stats()["active_blocks"]}
