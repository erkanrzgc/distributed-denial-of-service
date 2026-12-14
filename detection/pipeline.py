from __future__ import annotations

import time
from collections import deque
from typing import Any, Optional

from core.events import EventBus, EventType, event_bus
from core.session import Session
from detection.anomaly import AnomalyDetector
from detection.entropy import EntropyAnalyzer
from detection.fingerprint import FingerprintTracker


class MetricWindow:
    def __init__(self, seconds: float = 2.0, max_samples: int = 600) -> None:
        self.seconds = seconds
        self.samples: deque[dict[str, Any]] = deque(maxlen=max_samples)

    def add(self, sample: dict[str, Any]) -> None:
        self.samples.append(sample)
        cutoff = float(sample.get("time", time.time())) - self.seconds
        while self.samples and float(self.samples[0].get("time", 0)) < cutoff:
            self.samples.popleft()

    def aggregate(self) -> dict[str, Any]:
        samples = list(self.samples)
        traffic = [packet for sample in samples for packet in sample.get("traffic", [])]
        return {
            "packets_per_sec": max((int(item.get("packets_per_sec", 0)) for item in samples), default=0),
            "bytes_per_sec": max((int(item.get("bytes_per_sec", 0)) for item in samples), default=0),
            "connections": max((int(item.get("connections", 0)) for item in samples), default=0),
            "unique_ips": max((int(item.get("unique_ips", 0)) for item in samples), default=0),
            "src_ips": [str(item.get("src", "?")) for item in traffic],
            "dst_ips": [str(item.get("dst", "?")) for item in traffic],
            "protocol": max(
                ("TCP", "UDP", "ICMP"),
                key=lambda protocol: sum(1 for item in traffic if item.get("proto") == protocol),
            ) if traffic else "OTHER",
            "packet_size_avg": (
                sum(int(item.get("size", 0)) for item in traffic) / len(traffic) if traffic else 0
            ),
        }


class DetectionPipeline:
    """Connect monitor samples to windowed detectors and the shared event bus."""

    def __init__(
        self,
        run_id: str,
        *,
        bus: Optional[EventBus] = None,
        baseline_samples: int = 10,
        window_seconds: float = 2.0,
    ) -> None:
        self.bus = bus or event_bus
        self.session = Session(session_id=run_id, module="detection_pipeline", mode="detection")
        self.anomaly = AnomalyDetector(self.session, self.bus)
        self.anomaly._baseline_min_samples = baseline_samples
        self.entropy = EntropyAnalyzer(self.session, self.bus)
        self.fingerprint = FingerprintTracker(self.session, self.bus)
        self.window = MetricWindow(window_seconds)
        self._subscribed = False

    def start(self) -> None:
        if not self._subscribed:
            self.bus.subscribe(EventType.TRAFFIC_SAMPLE, self._on_sample)
            self._subscribed = True

    def stop(self) -> None:
        if self._subscribed:
            self.bus.unsubscribe(EventType.TRAFFIC_SAMPLE, self._on_sample)
            self._subscribed = False

    def _on_sample(self, metrics: Optional[dict[str, Any]] = None, **data: Any) -> None:
        self.process(metrics or data)

    def process(self, sample: dict[str, Any]) -> dict[str, Any]:
        sample = {"time": time.time(), **sample}
        self.window.add(sample)
        aggregate = self.window.aggregate()
        self.anomaly.feed_data(
            aggregate["packets_per_sec"],
            aggregate["bytes_per_sec"],
            aggregate["connections"],
            aggregate["unique_ips"],
        )
        entropy_result: dict[str, Any] = {"alerts": []}
        if aggregate["src_ips"] and aggregate["dst_ips"]:
            entropy_result = self.entropy.analyze_traffic(
                aggregate["src_ips"], aggregate["dst_ips"]
            )
        fingerprint = self.fingerprint.create_fingerprint(
            {
                "rate": aggregate["packets_per_sec"],
                "protocol": aggregate["protocol"],
                "packet_size_avg": aggregate["packet_size_avg"],
                "port": sample.get("port", 0),
                "flags": sample.get("flags", ""),
            }
        )
        return {
            "window": aggregate,
            "baseline_ready": self.anomaly.get_stats()["baseline_ready"],
            "anomalies": self.anomaly.get_alerts(),
            "entropy": entropy_result,
            "fingerprint": fingerprint,
        }
