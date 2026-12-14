import asyncio
import time
from collections import deque
from typing import Any

import structlog

from defense.base import BaseDefender
from defense.decision import Decision, DecisionAction, RequestContext

logger = structlog.get_logger(__name__)


class TrafficShaper(BaseDefender):
    name = "traffic_shaper"
    description = "One-second burst detection and per-IP traffic profiling"

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._timestamps: deque[float] = deque(maxlen=200_000)
        self._per_ip_stats: dict[str, dict[str, float]] = {}
        self._max_ips = 50_000
        self._ip_ttl = 300.0
        self._stats: dict[str, float] = {"total_bytes": 0, "peak_rps": 0, "peak_bps": 0}
        self._window_size = 10
        self._burst_threshold = 5000
        self._last_prune = time.monotonic()

    async def run(
        self,
        window_size: int = 10,
        burst_threshold: int = 5000,
        **kwargs: Any,
    ) -> None:
        self._window_size = max(1, window_size)
        self._burst_threshold = max(1, burst_threshold)
        logger.info("traffic_shaper_started", threshold=burst_threshold)

        while not self.session.is_stopped:
            await self.session._pause_event.wait()
            self.session.update_stats(
                blocked_count=len(self._per_ip_stats),
                rate_hits=sum(1 for s in self._per_ip_stats.values() if s.get("blocked", 0)),
            )
            await asyncio.sleep(0.5)

    def record_traffic(self, client_ip: str, bytes_count: int) -> dict[str, Any]:
        now = time.monotonic()
        self._timestamps.append(now)
        while self._timestamps and self._timestamps[0] < now - 1.0:
            self._timestamps.popleft()

        self._stats["total_bytes"] += bytes_count
        stats = self._per_ip_stats.get(client_ip)
        if stats is None:
            stats = {"bytes": 0, "requests": 0, "first_seen": now, "last_seen": now, "blocked": 0}
            self._per_ip_stats[client_ip] = stats
        stats["bytes"] += bytes_count
        stats["requests"] += 1
        stats["last_seen"] = now

        rps = float(len(self._timestamps))
        bps = rps * (bytes_count or 1)
        self._stats["peak_rps"] = max(self._stats["peak_rps"], rps)
        self._stats["peak_bps"] = max(self._stats["peak_bps"], bps)
        if now - self._last_prune > 5:
            self._prune(now)

        action = "allow"
        if rps > self._burst_threshold:
            action = "throttle"
            stats["blocked"] = stats.get("blocked", 0) + 1
            logger.warning("burst_detected", ip=client_ip, rps=rps)
        return {
            "action": action,
            "current_rps": rps,
            "ip_requests": stats["requests"],
            "ip_bytes": stats["bytes"],
        }

    def _prune(self, now: float) -> None:
        self._last_prune = now
        if len(self._per_ip_stats) <= self._max_ips:
            stale = [ip for ip, stats in self._per_ip_stats.items() if now - stats["last_seen"] > self._ip_ttl]
        else:
            ordered = sorted(self._per_ip_stats.items(), key=lambda item: item[1]["last_seen"])
            stale = [ip for ip, _ in ordered[: len(self._per_ip_stats) - self._max_ips]]
        for ip in stale:
            self._per_ip_stats.pop(ip, None)

    def get_stats(self) -> dict[str, Any]:
        return {
            "total_bytes": self._stats["total_bytes"],
            "peak_rps": self._stats["peak_rps"],
            "peak_bps": self._stats["peak_bps"],
            "tracked_ips": len(self._per_ip_stats),
        }

    def decide(self, context: RequestContext) -> Decision:
        result = self.record_traffic(context.client_ip, len(context.body))
        if result["action"] == "throttle":
            return Decision(DecisionAction.THROTTLE, self.name, "burst", status=429, details=result)
        return Decision(DecisionAction.ALLOW, self.name, details=result)
