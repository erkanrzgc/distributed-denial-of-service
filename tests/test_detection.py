import pytest

from core.session import Session
from detection.entropy import EntropyAnalyzer
from detection.fingerprint import FingerprintTracker


class TestEntropyAnalyzer:
    def test_ip_entropy_low(self):
        analyzer = EntropyAnalyzer(session=Session(), event_bus=None)
        entropy = analyzer._calculate_ip_entropy(["1.2.3.4", "1.2.3.4", "1.2.3.4", "1.2.3.4"])
        assert entropy == 0.0

    def test_ip_entropy_high(self):
        analyzer = EntropyAnalyzer(session=Session(), event_bus=None)
        entropy = analyzer._calculate_ip_entropy(["1.2.3.4", "5.6.7.8", "9.10.11.12", "13.14.15.16"])
        assert entropy >= 2.0

    def test_value_entropy(self):
        analyzer = EntropyAnalyzer(session=Session(), event_bus=None)
        entropy = analyzer._value_entropy(b"aaaaaaaa")
        assert entropy == 0.0

    def test_traffic_analysis_ddos(self):
        analyzer = EntropyAnalyzer(session=Session(), event_bus=None)
        result = analyzer.analyze_traffic(
            src_ips=["1.2.3.4", "1.2.3.5", "1.2.3.6", "1.2.3.7"],
            dst_ips=["10.0.0.1", "10.0.0.1", "10.0.0.1", "10.0.0.1"],
        )
        assert result["dst_entropy"] == 0.0
        assert any(a["type"] == "DDoS_LIKELY" for a in result["alerts"])

    def test_traffic_analysis_exfil(self):
        analyzer = EntropyAnalyzer(session=Session(), event_bus=None)
        result = analyzer.analyze_traffic(
            src_ips=["10.0.0.1"],
            dst_ips=["1.2.3.4"],
            payloads=[b"\x00\xff\x12\xab\xcd\xef\x99\x88"],
        )
        assert result["payload_entropy"] > 2.0

    def test_body_data_analysis(self):
        analyzer = EntropyAnalyzer(session=Session(), event_bus=None)
        result = analyzer.analyze_body_data(b"Hello World")
        assert result["is_plaintext"]


class TestFingerprintTracker:
    def test_create_fingerprint(self):
        tracker = FingerprintTracker(session=Session(), event_bus=None)
        fp = tracker.create_fingerprint({"rate": 1000, "protocol": "TCP", "port": 443})
        assert fp["id"]
        assert fp["hash"]
        assert tracker._stats["fingerprints_created"] == 1

    def test_group_similar_fingerprints(self):
        tracker = FingerprintTracker(session=Session(), event_bus=None)
        tracker.create_fingerprint(
            {"rate": 1000, "protocol": "TCP", "port": 443, "packet_size_avg": 64, "flags": "SYN"}
        )
        tracker.create_fingerprint(
            {"rate": 1050, "protocol": "TCP", "port": 443, "packet_size_avg": 64, "flags": "SYN"}
        )
        assert tracker._stats["fingerprints_created"] == 2
        assert tracker._stats["new_patterns"] == 1

    def test_known_attack_detection(self):
        tracker = FingerprintTracker(session=Session(), event_bus=None)
        data = {"rate": 5000, "protocol": "UDP", "port": 53}
        fp = tracker.create_fingerprint(data)
        tracker.register_known_attack(fp["hash"], "DNS Amplification", data)
        tracker.create_fingerprint(data)
        assert tracker._stats["known_attacks_detected"] >= 1


def test_anomaly_baseline_and_sensitivity():
    from detection.anomaly import AnomalyDetector

    detector = AnomalyDetector(Session(), None)
    detector._baseline_min_samples = 5
    detector._baseline_duration = 0
    for _ in range(5):
        detector.feed_data(10, 1000, 2, 2)
    assert detector.get_stats()["baseline_ready"]
    for _ in range(5):
        detector.feed_data(10_000, 1_000_000, 500, 200)
    assert detector.get_alerts()
    assert detector.get_stats()["anomalies_found"] >= 1


def test_anomaly_insufficient_baseline():
    from detection.anomaly import AnomalyDetector

    detector = AnomalyDetector(Session(), None)
    detector._baseline_min_samples = 5
    detector._build_baseline()
    assert not detector.get_stats()["baseline_ready"]


def test_monitor_processes_packets_and_calculates_rates():
    pytest.importorskip("scapy")
    from scapy.layers.inet import ICMP, IP, TCP, UDP

    from core.events import EventBus, EventType
    from detection.monitor import TrafficMonitor

    bus = EventBus()
    monitor = TrafficMonitor(Session(module="monitor"), bus)
    monitor.session.start()
    tcp = IP(src="1.2.3.4", dst="5.6.7.8") / TCP(dport=80)
    udp = IP(src="9.9.9.9", dst="5.6.7.8") / UDP(dport=53)
    icmp = IP(src="8.8.8.8", dst="5.6.7.8") / ICMP()
    for packet in (tcp, udp, icmp, tcp):
        monitor._process_packet(packet)
    stats = monitor.get_stats()
    assert stats["total_packets"] == 4
    assert stats["tcp_packets"] == 2
    assert stats["udp_packets"] == 1
    assert stats["icmp_packets"] == 1
    assert stats["unique_ips"] == 3
    assert monitor.get_top_ips()[0]["address"] == "1.2.3.4->5.6.7.8"

    events: list[dict] = []
    bus.subscribe(EventType.TRAFFIC_SAMPLE, lambda **data: events.append(data))
    monitor._calculate_rates()
    assert monitor.get_stats()["active_connections"] == 3
    assert events and events[0]["run_id"] == monitor.session.session_id
    assert monitor.get_recent_traffic(2)
    assert len(monitor.get_recent_traffic()) == 4

    monitor._stats["packets_per_sec"] = 10_000
    monitor._alert_threshold = 5
    monitor._check_alerts()


def test_monitor_ignores_malformed_packets():
    pytest.importorskip("scapy")
    from detection.monitor import TrafficMonitor

    monitor = TrafficMonitor(Session(module="monitor"), None)
    monitor._process_packet(object())
    assert monitor.get_stats()["total_packets"] == 1


def test_monitor_run_without_scapy_still_polls(monkeypatch):
    import sys

    from core.events import EventBus
    from detection import monitor as monitor_module

    monkeypatch.setitem(sys.modules, "scapy.all", None)
    monkeypatch.setattr(monitor_module, "get_default_interface", lambda: None)

    async def scenario():
        import asyncio

        monitor = monitor_module.TrafficMonitor(Session(module="monitor"), EventBus())
        monitor.session.start()
        task = asyncio.create_task(monitor.run())
        await asyncio.sleep(0.35)
        monitor.session.stop()
        await asyncio.wait_for(task, timeout=3)
        return monitor

    import asyncio

    monitor = asyncio.run(scenario())
    assert monitor._interface in {"eth0", "lo", None} or isinstance(monitor._interface, str)


def test_monitor_run_starts_and_stops_sniffer(monkeypatch):
    pytest.importorskip("scapy")
    import asyncio

    import scapy.all as scapy_all

    from detection import monitor as monitor_module

    class FakeSniffer:
        instances: list = []

        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.started = False
            self.stopped = False
            FakeSniffer.instances.append(self)

        def start(self):
            self.started = True

        def stop(self):
            self.stopped = True

    monkeypatch.setattr(scapy_all, "AsyncSniffer", FakeSniffer)
    monkeypatch.setattr(monitor_module, "get_default_interface", lambda: None)

    async def scenario():
        monitor = monitor_module.TrafficMonitor(Session(module="monitor"), monitor_module.event_bus)
        monitor.session.start()
        task = asyncio.create_task(monitor.run(interface="lo0", capture_filter="tcp"))
        await asyncio.sleep(0.35)
        monitor.session.stop()
        await asyncio.wait_for(task, timeout=3)
        return monitor

    monitor = asyncio.run(scenario())
    sniffer = FakeSniffer.instances[0]
    assert sniffer.kwargs["iface"] == "lo0"
    assert sniffer.kwargs["filter"] == "tcp"
    assert sniffer.started is True
    assert sniffer.stopped is True
    assert monitor._interface == "lo0"
