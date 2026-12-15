"""Live dashboard helpers.

This module stays independent of Textual so the safety gate, the rate math
and the target probe can be unit-tested and reused from the CLI.
"""

from __future__ import annotations

import ipaddress
import socket
import time
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlparse, urlunparse

import aiohttp

from core.targets import TargetLimits, TargetRegistry, TargetValidationError, make_ephemeral_lab_target

# The friendly dashboard is deliberately gentler than the raw CLI for public
# targets. Anything bigger should go through an explicit manifest + scenario.
PUBLIC_MAX_RATE = 500
PUBLIC_MAX_CONCURRENT = 200
PUBLIC_MAX_DURATION = 120.0
PUBLIC_MAX_REQUESTS = 50_000
DEFAULT_DURATION = 30.0

SPARK_BLOCKS = "▁▂▃▄▅▆▇█"


class DashboardError(ValueError):
    """User-facing dashboard validation error."""


@dataclass(slots=True)
class DashboardTarget:
    registry: TargetRegistry
    target_id: str
    endpoint: str
    is_public: bool
    warnings: list[str]
    limits: TargetLimits
    rate: int
    concurrent: int
    duration: float
    max_requests: int = 0


def _is_private(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return ip.is_private or ip.is_loopback or ip.is_link_local


def resolve_addresses(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return []
    addresses: list[str] = []
    for info in infos:
        address = str(info[4][0])
        if address not in addresses:
            addresses.append(address)
    return addresses


def normalize_url(raw: str) -> str:
    """Accept ``example.com``, add a scheme, and reject unusable input."""
    value = raw.strip()
    if not value:
        raise DashboardError("hedef URL boş")
    if "://" not in value:
        host = urlparse(f"//{value}").hostname or ""
        addresses = resolve_addresses(host) if host else []
        local = host in {"localhost", "127.0.0.1", "::1"} or (
            bool(addresses) and all(_is_private(address) for address in addresses)
        )
        value = f"{'http' if local else 'https'}://{value}"
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise DashboardError("geçerli bir http(s) URL gir")
    if parsed.hostname in {"0.0.0.0", "::"}:
        raise DashboardError("0.0.0.0 bir hedef değil")
    return urlunparse(parsed)


def build_dashboard_target(
    raw_url: str,
    *,
    allow_public: bool,
    rate: int,
    concurrent: int,
    duration: float,
    max_requests: int = 0,
) -> DashboardTarget:
    """Build a guarded ephemeral target for one dashboard run.

    Private/lab addresses are accepted directly. Public addresses require the
    CLI ``--allow-public`` opt-in *and* the in-app authorization switch; the
    dashboard also caps rate/concurrency/duration for public targets.
    """
    if rate < 1 or concurrent < 1:
        raise DashboardError("rate ve eşzamanlılık en az 1 olmalı")
    if duration <= 0:
        raise DashboardError("sonlu ve pozitif bir süre gir")

    url = normalize_url(raw_url)
    host = urlparse(url).hostname or ""
    addresses = resolve_addresses(host)
    if not addresses:
        raise DashboardError(f"{host} çözümlenemedi — adresi ve ağını kontrol et")

    public = any(not _is_private(address) for address in addresses)
    warnings: list[str] = []
    if public and not allow_public:
        raise DashboardError(
            f"{host} genel bir adrese çözümleniyor ({', '.join(addresses)}). "
            "Yalnızca sahibi olduğun veya yazılı izin verdiğin hedefte çalıştır. "
            "Kendi sitense `--allow-public` ile başlat ve panelde yetki anahtarını aç."
        )
    if public:
        capped_rate = min(rate, PUBLIC_MAX_RATE)
        capped_concurrent = min(concurrent, PUBLIC_MAX_CONCURRENT)
        capped_duration = min(duration, PUBLIC_MAX_DURATION)
        if (capped_rate, capped_concurrent, capped_duration) != (rate, concurrent, duration):
            warnings.append(
                f"genel hedef panel sınırı: {PUBLIC_MAX_RATE} RPS, "
                f"{PUBLIC_MAX_CONCURRENT} eşzamanlı, {PUBLIC_MAX_DURATION:.0f}s"
            )
        rate, concurrent, duration = capped_rate, capped_concurrent, capped_duration
        requested = max_requests or max(1, int(rate * duration))
        if requested > PUBLIC_MAX_REQUESTS:
            requested = PUBLIC_MAX_REQUESTS
            warnings.append(f"genel hedef istek tavanı: {PUBLIC_MAX_REQUESTS:,}".replace(",", "."))
        warnings.append(f"çözümlenen IP: {', '.join(addresses)}")
        request_limit = requested
    else:
        requested = max_requests or max(1, int(rate * duration))
        request_limit = 0

    limits = TargetLimits(
        max_rps=max(1, rate),
        max_concurrency=max(1, concurrent),
        max_duration=max(0.001, duration),
        max_packets=max(1, requested),
    )
    try:
        ephemeral = make_ephemeral_lab_target("dashboard", url, limits, allow_public=allow_public)
    except TargetValidationError as exc:
        raise DashboardError(str(exc)) from exc
    return DashboardTarget(
        registry=TargetRegistry([ephemeral]),
        target_id=ephemeral.id,
        endpoint=url,
        is_public=public,
        warnings=warnings,
        limits=limits,
        rate=rate,
        concurrent=concurrent,
        duration=duration,
        max_requests=request_limit,
    )


@dataclass(slots=True)
class RateSample:
    rps: float = 0.0
    p95: float = 0.0
    error_rate: float = 0.0
    delta_attempts: int = 0
    delta_errors: int = 0


class RateTracker:
    """Turn cumulative counters into one-second samples for the sparklines."""

    def __init__(self, interval: float = 1.0, history: int = 60) -> None:
        self.interval = interval
        self.history = history
        self.rps: list[float] = []
        self.p95: list[float] = []
        self.error_rate: list[float] = []
        self.latest = RateSample()
        self._last_at: float | None = None
        self._last_attempts = 0
        self._last_errors = 0

    def reset(self) -> None:
        self.rps.clear()
        self.p95.clear()
        self.error_rate.clear()
        self.latest = RateSample()
        self._last_at = None
        self._last_attempts = 0
        self._last_errors = 0

    def sample(self, attempts: int, errors: int, p95: float, now: float | None = None) -> RateSample:
        now = time.monotonic() if now is None else now
        if self._last_at is None:
            self._last_at = now
            self._last_attempts = attempts
            self._last_errors = errors
            self.latest = RateSample(0.0, p95, 0.0, 0, 0)
            return self.latest
        elapsed = now - self._last_at
        if elapsed < self.interval:
            return self.latest
        delta_attempts = max(0, attempts - self._last_attempts)
        delta_errors = max(0, errors - self._last_errors)
        self.latest = RateSample(
            rps=delta_attempts / elapsed,
            p95=p95,
            error_rate=(delta_errors / delta_attempts * 100) if delta_attempts else 0.0,
            delta_attempts=delta_attempts,
            delta_errors=delta_errors,
        )
        for series, value in (
            (self.rps, self.latest.rps),
            (self.p95, self.latest.p95),
            (self.error_rate, self.latest.error_rate),
        ):
            series.append(value)
            del series[: -self.history]
        self._last_at = now
        self._last_attempts = attempts
        self._last_errors = errors
        return self.latest


def sparkline(values: Sequence[float], width: int = 40) -> str:
    points = [float(value) for value in values][-width:]
    if not points:
        return ""
    low, high = min(points), max(points)
    if high <= low:
        return SPARK_BLOCKS[0] * len(points)
    span = high - low
    last = len(SPARK_BLOCKS) - 1
    return "".join(SPARK_BLOCKS[min(last, int((value - low) / span * last))] for value in points)


@dataclass(slots=True)
class ProbeResult:
    at: float
    status: int | None
    latency_ms: float
    error: str | None

    @property
    def reachable(self) -> bool:
        return self.status is not None

    @property
    def healthy(self) -> bool:
        return self.status is not None and 200 <= self.status < 400

    @property
    def verdict(self) -> str:
        if self.status is None:
            return "DOWN"
        if self.status >= 500:
            return f"ERROR {self.status}"
        if self.status >= 400:
            return f"BLOCKED {self.status}"
        if self.status >= 300:
            return f"REDIRECT {self.status}"
        return f"UP {self.status}"


async def probe_target(
    url: str,
    *,
    timeout: float = 3.0,
    verify_tls: bool = True,
) -> ProbeResult:
    """Independent canary request: shows what the site answers under load."""
    started = time.monotonic()
    try:
        connector = aiohttp.TCPConnector() if verify_tls else aiohttp.TCPConnector(ssl=False)
        async with (
            aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=timeout),
                connector=connector,
                trust_env=False,
            ) as session,
            session.get(
                url,
                headers={
                    "User-Agent": "ddos-dashboard-probe/1",
                    "Cache-Control": "no-cache",
                    "X-DDoS-Probe": "1",
                },
                allow_redirects=False,
            ) as response,
        ):
            await response.content.read(64 * 1024)
            return ProbeResult(
                at=time.monotonic(),
                status=response.status,
                latency_ms=(time.monotonic() - started) * 1000,
                error=None,
            )
    except (TimeoutError, aiohttp.ClientError, OSError) as exc:
        return ProbeResult(
            at=time.monotonic(),
            status=None,
            latency_ms=(time.monotonic() - started) * 1000,
            error=type(exc).__name__,
        )


def probe_health(results: Sequence[ProbeResult]) -> str:
    """Summarize the last few probes into a human label."""
    recent = list(results)[-3:]
    if not recent:
        return "bekleniyor"
    if all(not item.reachable for item in recent):
        return "DOWN"
    if any(item.status is not None and item.status >= 500 for item in recent):
        return "DEGRADED"
    if any(item.latency_ms >= 1000 for item in recent):
        return "SLOW"
    return "UP"
