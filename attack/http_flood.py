from __future__ import annotations

import asyncio
import random
import ssl
import time
from collections import defaultdict
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

import aiohttp
import structlog

from attack.base import BaseAttacker
from core.rate_controller import GlobalRateController
from utils.histogram import Histogram

logger = structlog.get_logger(__name__)

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0",
]


def build_url(target: str, path: str = "/", port: Optional[int] = None) -> str:
    if not target.startswith(("http://", "https://")):
        scheme = "https" if port == 443 else "http"
        suffix = f":{port}" if port and port not in {80, 443} else ""
        target = f"{scheme}://{target}{suffix}"
    parsed = urlsplit(target)
    base_path = parsed.path.rstrip("/")
    requested = "/" + path.lstrip("/") if path else "/"
    final_path = base_path + requested if requested != "/" else (base_path or "/")
    return urlunsplit((parsed.scheme, parsed.netloc, final_path, parsed.query, ""))


class HTTPFloodAttack(BaseAttacker):
    name = "http_flood"
    description = "HTTP/HTTPS load & stress testing with latency, ramp-up, status tracking"

    async def run(
        self,
        target: str,
        method: str = "GET",
        path: str = "/",
        port: Optional[int] = None,
        rate: int = 100,
        concurrent: int = 50,
        max_requests: int = 0,
        body: Optional[str | bytes] = None,
        headers: Optional[dict[str, str]] = None,
        ramp_start: int = 0,
        ramp_end: int = 0,
        ramp_duration: float = 0,
        verify_tls: bool = True,
        connect_timeout: float = 5.0,
        read_timeout: float = 30.0,
        request_timeout: float = 30.0,
        **kwargs: Any,
    ) -> None:
        if rate <= 0 or concurrent <= 0:
            self.session.fail("rate and concurrency must be positive")
            return

        url = build_url(target, path, port)
        method = method.upper()
        ssl_context: ssl.SSLContext | bool
        if verify_tls:
            ssl_context = ssl.create_default_context()
        else:
            ssl_context = False

        worker_count = max(concurrent, ramp_end if ramp_end > 0 else 0)
        connector = aiohttp.TCPConnector(
            limit=max(1, worker_count * 2),
            limit_per_host=max(1, worker_count),
            ssl=ssl_context,
            force_close=False,
            enable_cleanup_closed=True,
            ttl_dns_cache=300,
            keepalive_timeout=30,
        )
        timeout = aiohttp.ClientTimeout(
            total=request_timeout, connect=connect_timeout, sock_read=read_timeout
        )
        client = aiohttp.ClientSession(connector=connector, timeout=timeout)
        controller = GlobalRateController(rate)
        latency_hist = Histogram()
        status_codes: dict[int, int] = defaultdict(int)
        error_types: dict[str, int] = defaultdict(int)
        attempts_lock = asyncio.Lock()
        ramp_enabled = ramp_start > 0 and ramp_end > ramp_start and ramp_duration > 0
        ramp_started = time.monotonic()
        ramp_samples: list[tuple[float, int]] = []

        def worker_limit() -> int:
            if not ramp_enabled:
                return concurrent
            elapsed = time.monotonic() - ramp_started
            if elapsed >= ramp_duration:
                return ramp_end
            fraction = elapsed / ramp_duration
            return max(1, int(ramp_start + (ramp_end - ramp_start) * fraction))

        async def reserve_attempt() -> bool:
            async with attempts_lock:
                if max_requests > 0 and self.session.stats.requests_attempted >= max_requests:
                    return False
                self.session.stats.requests_attempted += 1
                self.session.stats.packets_sent += 1
                self.session.stats.packets_local_sent += 1
                return True

        async def make_request() -> None:
            request_headers = dict(headers or {})
            request_headers.setdefault("User-Agent", random.choice(USER_AGENTS))
            request_headers.setdefault("Accept", "*/*")
            payload = body.encode() if isinstance(body, str) else (body or b"")
            estimated_header_bytes = sum(len(k) + len(v) + 4 for k, v in request_headers.items())
            self.session.stats.bytes_sent += len(method) + len(url) + estimated_header_bytes + len(payload) + 12
            started = time.monotonic()
            try:
                async with client.request(
                    method,
                    url,
                    data=payload if method not in {"GET", "HEAD"} else None,
                    headers=request_headers,
                    allow_redirects=False,
                ) as response:
                    content = await response.read()
                    latency_hist.add((time.monotonic() - started) * 1000)
                    status_codes[response.status] += 1
                    self.session.stats.packets_received += 1
                    self.session.stats.bytes_received += len(content)
                    if response.status >= 400:
                        self.session.stats.errors += 1
                        error_types[f"http_status:{response.status}"] += 1
                    else:
                        self.session.stats.passed_count += 1
            except asyncio.TimeoutError:
                self.session.stats.errors += 1
                error_types["timeout"] += 1
            except aiohttp.ClientConnectorCertificateError:
                self.session.stats.errors += 1
                error_types["tls_certificate"] += 1
            except aiohttp.ClientConnectorError:
                self.session.stats.errors += 1
                error_types["connect"] += 1
            except aiohttp.ClientPayloadError:
                self.session.stats.errors += 1
                error_types["payload"] += 1
            except aiohttp.ClientError as exc:
                self.session.stats.errors += 1
                error_types[f"http_client:{type(exc).__name__}"] += 1
            except OSError as exc:
                self.session.stats.errors += 1
                error_types[f"network:{type(exc).__name__}"] += 1

        async def worker(index: int) -> None:
            while not self.session.is_stopped:
                await self.session._pause_event.wait()
                limit = worker_limit()
                if index >= limit:
                    await asyncio.sleep(0.02)
                    continue
                await controller.acquire()
                if self.session.is_stopped or not await reserve_attempt():
                    if max_requests > 0:
                        self.session.stop()
                    return
                ramp_samples.append((time.monotonic() - ramp_started, limit))
                await make_request()
                if max_requests > 0 and self.session.stats.requests_attempted >= max_requests:
                    self.session.stop()
                    return

        tasks = [asyncio.create_task(worker(index)) for index in range(worker_count)]
        self.session._latency_hist = latency_hist
        self.session._status_codes = status_codes
        self.session._error_types = error_types
        self.session._rate_samples = controller.samples
        self.session._ramp_samples = ramp_samples

        try:
            await self.session.wait_for_stop()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await client.close()
            self.session.stats.status_codes = dict(status_codes)
            self.session.stats.error_types = dict(error_types)
