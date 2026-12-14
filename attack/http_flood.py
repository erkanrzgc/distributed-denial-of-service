from __future__ import annotations

import ssl
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from attack.base import BaseAttacker
from engines.http import HttpJob, run_job


def build_url(target: str, path: str = "/", port: int | None = None) -> str:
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
    description = "HTTP/1.1 load and flood engine with keep-alive, pacing, ramp and latency percentiles"

    async def run(
        self,
        target: str = "",
        method: str = "GET",
        path: str = "/",
        port: int | None = None,
        rate: int = 100,
        concurrent: int = 50,
        workers: int = 1,
        mode: str = "request",
        cache_bust: bool = True,
        http2: bool = False,
        max_requests: int = 0,
        max_packets: int = 0,
        body: str | bytes | None = None,
        headers: dict[str, str] | None = None,
        ramp_start: int = 0,
        ramp_end: int = 0,
        ramp_duration: float = 0,
        verify_tls: bool = True,
        request_timeout: float = 30.0,
        duration: float = 0.0,
        **kwargs: Any,
    ) -> None:
        if rate <= 0 or concurrent <= 0:
            self.session.fail("rate and concurrency must be positive")
            return
        raw_body = body.encode() if isinstance(body, str) else (body or b"")
        url = build_url(target, path, port)
        job = HttpJob(
            url=url,
            method=method,
            rate=rate,
            concurrent=concurrent,
            workers=workers,
            mode=mode,
            cache_bust=cache_bust,
            http2=http2,
            max_requests=max_requests or max_packets,
            body=raw_body,
            headers=dict(headers or {}),
            ramp_start=ramp_start,
            ramp_end=ramp_end,
            ramp_duration=ramp_duration,
            verify_tls=verify_tls,
            timeout=request_timeout,
            duration=duration,
        )
        await run_job(self.session, job)


_ = ssl  # re-exported for callers that patched the old module
