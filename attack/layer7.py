from __future__ import annotations

import asyncio
import random
import ssl
import string
import time
from collections import defaultdict
from typing import Any

import aiohttp

from attack.base import BaseAttacker
from core.rate_controller import GlobalRateController
from utils.histogram import Histogram

COMMON_ROUTES = ["/", "/api/v1/", "/login", "/search", "/profile"]


class Layer7Attack(BaseAttacker):
    name = "layer7"
    description = "Layer 7 application traffic simulation"

    async def run(
        self,
        target: str = "",
        concurrent: int = 20,
        rate: int = 20,
        routes: list[str] | None = None,
        do_post: bool = True,
        random_params: bool = True,
        max_requests: int = 0,
        verify_tls: bool = True,
        request_timeout: float = 30,
        headers: dict[str, str] | None = None,
        run_id: str = "",
        **kwargs: Any,
    ) -> None:
        if not target.startswith(("http://", "https://")):
            target = f"https://{target}"
        routes = routes or COMMON_ROUTES
        ssl_context: ssl.SSLContext | bool = ssl.create_default_context() if verify_tls else False
        connector = aiohttp.TCPConnector(limit=concurrent, ssl=ssl_context)
        timeout = aiohttp.ClientTimeout(total=request_timeout, connect=min(5, request_timeout))
        client = aiohttp.ClientSession(connector=connector, timeout=timeout)
        controller = GlobalRateController(rate)
        histogram = Histogram()
        statuses: dict[int, int] = defaultdict(int)
        errors: dict[str, int] = defaultdict(int)
        attempt_lock = asyncio.Lock()

        def random_body() -> dict[str, str]:
            return {
                "username": "".join(random.choices(string.ascii_lowercase, k=8)),
                "nonce": "".join(random.choices(string.ascii_letters + string.digits, k=12)),
            }

        async def reserve() -> bool:
            async with attempt_lock:
                if max_requests and self.session.stats.requests_attempted >= max_requests:
                    return False
                self.session.stats.requests_attempted += 1
                self.session.stats.packets_sent += 1
                self.session.stats.packets_local_sent += 1
                return True

        async def worker() -> None:
            while not self.session.is_stopped:
                await self.session._pause_event.wait()
                await controller.acquire()
                if self.session.is_stopped or not await reserve():
                    if max_requests:
                        self.session.stop()
                    return
                route = random.choice(routes)
                url = target.rstrip("/") + "/" + route.lstrip("/")
                use_post = do_post and random.random() < 0.3
                if random_params and not use_post:
                    separator = "&" if "?" in url else "?"
                    url += f"{separator}q={''.join(random.choices(string.ascii_lowercase, k=6))}"
                started = time.monotonic()
                try:
                    request_headers = {"User-Agent": "ddos-toolkit-authorized-stress/2", **(headers or {})}
                    if run_id:
                        request_headers.setdefault("X-DDoS-Run-ID", run_id)
                    async with client.request(
                        "POST" if use_post else "GET",
                        url,
                        json=random_body() if use_post else None,
                        headers=request_headers,
                        allow_redirects=False,
                    ) as response:
                        content = await response.read()
                        histogram.add((time.monotonic() - started) * 1000)
                        statuses[response.status] += 1
                        self.session.stats.packets_received += 1
                        self.session.stats.bytes_received += len(content)
                        self.session.stats.bytes_sent += len(url) + 128
                        if response.status >= 400:
                            self.session.stats.errors += 1
                            errors[f"http_status:{response.status}"] += 1
                        else:
                            self.session.stats.passed_count += 1
                except TimeoutError:
                    self.session.stats.errors += 1
                    errors["timeout"] += 1
                except aiohttp.ClientError as exc:
                    self.session.stats.errors += 1
                    errors[type(exc).__name__] += 1
                if max_requests and self.session.stats.requests_attempted >= max_requests:
                    self.session.stop()

        tasks = [asyncio.create_task(worker()) for _ in range(concurrent)]
        self.session._latency_hist = histogram
        self.session._status_codes = statuses
        self.session._error_types = errors
        self.session._rate_samples = controller.samples
        try:
            await self.session.wait_for_stop()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await client.close()
            self.session.stats.status_codes = dict(statuses)
            self.session.stats.error_types = dict(errors)
