import asyncio
import time
from collections import deque
from statistics import mean, median
from typing import Any

import structlog

from core.events import EventType, event_bus
from detection.base import BaseDetector

logger = structlog.get_logger(__name__)


class AnomalyDetector(BaseDetector):
    name = "anomaly"
    description = "Baseline-based anomaly detection for DDoS attack patterns"

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._baseline: dict[str, float] = {}
        self._baseline_collected = False
        self._baseline_samples: list[dict] = []
        self._recent_metrics: deque[dict] = deque(maxlen=300)
        self._alerts: deque[dict] = deque(maxlen=100)
        self._anomaly_count = 0
        self._baseline_duration = 60
        self._anomaly_threshold = 2.5
        self._sensitivity = 1.5
        self._baseline_min_samples = 10
        self._started_at = 0.0

    async def run(
        self,
        baseline_duration: int = 60,
        anomaly_threshold: float = 2.5,
        sensitivity: float = 1.5,
        **kwargs: Any,
    ) -> None:
        self._baseline_duration = baseline_duration
        self._anomaly_threshold = anomaly_threshold
        self._sensitivity = max(0.1, sensitivity)
        self._started_at = time.monotonic()
        logger.info("anomaly_detector_started", baseline_duration=baseline_duration)
        bus = self.event_bus or event_bus
        bus.subscribe(EventType.TRAFFIC_SAMPLE, self._on_traffic_sample)

        start_time = time.monotonic()

        try:
            while not self.session.is_stopped:
                await self.session._pause_event.wait()
                if not self._baseline_collected and time.monotonic() - start_time >= baseline_duration:
                    self._build_baseline()
                await asyncio.sleep(0.25)
        finally:
            bus.unsubscribe(EventType.TRAFFIC_SAMPLE, self._on_traffic_sample)

    def feed_data(self, packets_per_sec: int, bytes_per_sec: int, connections: int, unique_ips: int) -> None:
        sample = {
            "packets_per_sec": packets_per_sec,
            "bytes_per_sec": bytes_per_sec,
            "connections": connections,
            "unique_ips": unique_ips,
            "time": time.monotonic(),
        }
        if not self._baseline_collected:
            self._baseline_samples.append(sample)
            waited = time.monotonic() - self._started_at if self._started_at else 0.0
            if len(self._baseline_samples) >= self._baseline_min_samples and (
                self._baseline_duration <= 0 or waited >= self._baseline_duration
            ):
                self._build_baseline()
        else:
            self._recent_metrics.append(sample)
            self._detect_anomalies(sample)

    def _on_traffic_sample(self, metrics: dict[str, Any] | None = None, **data: Any) -> None:
        metrics = metrics or data
        self.feed_data(
            int(metrics.get("packets_per_sec", 0)),
            int(metrics.get("bytes_per_sec", 0)),
            int(metrics.get("connections", 0)),
            int(metrics.get("unique_ips", 0)),
        )

    def _build_baseline(self) -> None:
        if len(self._baseline_samples) < self._baseline_min_samples:
            logger.warning("baseline_insufficient", samples=len(self._baseline_samples))
            return

        for metric in ("packets_per_sec", "bytes_per_sec", "connections", "unique_ips"):
            values = [s[metric] for s in self._baseline_samples]
            center = median(values) if values else 0
            deviations = [abs(value - center) for value in values]
            mad = median(deviations) if deviations else 0
            self._baseline[f"{metric}_median"] = center
            self._baseline[f"{metric}_mad"] = mad or 1.0
            self._baseline[f"{metric}_mean"] = mean(values) if values else 0

        self._baseline_collected = True
        logger.info("baseline_established", baseline=self._baseline)

    def _get_current_metrics(self) -> dict[str, Any]:
        if self._recent_metrics:
            return self._recent_metrics[-1]
        return {"packets_per_sec": 0, "bytes_per_sec": 0, "connections": 0, "unique_ips": 0}

    def _detect_anomalies(self, metrics: dict[str, Any]) -> None:
        anomalies = []

        threshold = max(1.0, self._anomaly_threshold / self._sensitivity)
        for metric in ("packets_per_sec", "bytes_per_sec", "connections", "unique_ips"):
            center_key = f"{metric}_median"
            mad_key = f"{metric}_mad"
            if center_key not in self._baseline:
                continue

            center = self._baseline[center_key]
            mad = max(1.0, self._baseline[mad_key])
            current = metrics.get(metric, 0)
            z_score = 0.6745 * (current - center) / mad

            if z_score > threshold:
                anomalies.append(
                    {
                        "metric": metric,
                        "value": current,
                        "baseline_mean": round(center, 1),
                        "z_score": round(z_score, 2),
                        "severity": "high" if abs(z_score) > 4 else "medium",
                    }
                )

        if anomalies:
            self._anomaly_count += 1
            alert = {
                "time": time.time(),
                "anomalies": anomalies,
                "id": self._anomaly_count,
            }
            self._alerts.append(alert)
            self.session.update_stats(
                rate_hits=self._anomaly_count,
            )
            logger.warning("anomaly_detected", count=len(anomalies), metrics=[a["metric"] for a in anomalies])
            bus = self.event_bus or event_bus
            bus.publish_sync(
                EventType.DETECT_ANOMALY,
                event="anomaly",
                run_id=self.session.session_id,
                detected_at=time.time(),
                count=len(anomalies),
                metrics=[a["metric"] for a in anomalies],
            )

    def get_alerts(self, limit: int = 20) -> list[dict]:
        return list(self._alerts)[-limit:]

    def get_baseline(self) -> dict:
        return dict(self._baseline)

    def get_stats(self) -> dict[str, Any]:
        return {
            "baseline_ready": self._baseline_collected,
            "baseline": dict(self._baseline) if self._baseline_collected else {},
            "anomalies_found": self._anomaly_count,
            "recent_alerts": len(self._alerts),
        }
