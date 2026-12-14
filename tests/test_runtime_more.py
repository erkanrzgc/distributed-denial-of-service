import asyncio
import time

import pytest
from aiohttp import web

from attack.layer7 import Layer7Attack
from attack.slow_read import SlowReadAttack
from core.events import EventBus, EventType
from core.session import Session
from detection.alert import AlertSystem
from detection.monitor import TrafficMonitor
from tests.test_platform import _start_app


@pytest.mark.asyncio
async def test_layer7_records_statuses():
    async def handler(request):
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get("/", handler)
    server, url = await _start_app(app)
    session = Session(module="layer7", target=url)
    try:
        await asyncio.wait_for(
            Layer7Attack(session, None).start(
                target=url, rate=100, concurrent=4, max_requests=5, do_post=False, random_params=False, routes=["/"]
            ),
            timeout=10,
        )
    finally:
        await server.cleanup()
    assert session.stats.requests_attempted == 5
    assert session.stats.passed_count == 5


@pytest.mark.asyncio
async def test_slow_read_holds_and_reads():
    async def handler(request):
        return web.Response(body=b"x" * 200_000)

    app = web.Application()
    app.router.add_get("/", handler)
    server, url = await _start_app(app)
    session = Session(module="slow_read", target=url)
    task = asyncio.create_task(
        SlowReadAttack(session, None).start(target=url, connections=3, read_delay=0.005, chunk_size=4096)
    )
    try:
        await asyncio.sleep(0.5)
        session.stop()
        await asyncio.wait_for(task, timeout=5)
    finally:
        await server.cleanup()
    assert session.stats.requests_attempted == 3
    assert session.stats.bytes_received > 0


@pytest.mark.asyncio
async def test_alert_dispatches_webhook():
    received = asyncio.Event()

    async def hook(request):
        received.set()
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_post("/", hook)
    server, url = await _start_app(app)
    session = Session(module="alert")
    module = AlertSystem(session, None)
    task = asyncio.create_task(module.start(webhook_url=url))
    try:
        module.send_alert("title", "message", severity="critical")
        await asyncio.wait_for(received.wait(), timeout=3)
    finally:
        session.stop()
        await asyncio.wait_for(task, timeout=3)
        await server.cleanup()
    assert module.get_stats()["webhooks_sent"] >= 1


def test_monitor_pipeline_processes_packets():
    from scapy.layers.inet import IP, TCP

    bus = EventBus()
    events: list[dict] = []
    bus.subscribe(EventType.TRAFFIC_SAMPLE, lambda **data: events.append(data))
    session = Session(module="monitor")
    session.start()
    monitor = TrafficMonitor(session, bus)
    packet = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1000, dport=80)
    for _ in range(3):
        monitor._process_packet(packet)
        monitor._calculate_rates()
        time.sleep(0.01)
    assert monitor.get_stats()["total_packets"] == 3
    assert monitor.get_stats()["unique_ips"] == 1
    assert events
    assert monitor.get_top_ips()


@pytest.mark.asyncio
async def test_tui_mounts_and_navigates():
    from ui.app import DDoSToolkitApp

    app = DDoSToolkitApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause(0.2)
        assert type(app.screen).__name__ == "MainMenuScreen"
        await pilot.press("a")
        await pilot.pause(0.2)
        assert type(app.screen).__name__ == "AttackMenuScreen"


def test_pipeline_subscribes_and_analyzes_traffic():
    from detection.pipeline import DetectionPipeline

    bus = EventBus()
    pipeline = DetectionPipeline("run-e2e", bus=bus, baseline_samples=2, window_seconds=30)
    pipeline.start()
    pipeline.start()
    assert pipeline._subscribed is True
    bus.publish_sync(
        EventType.TRAFFIC_SAMPLE,
        metrics={
            "packets_per_sec": 100,
            "traffic": [
                {"src": f"10.0.0.{index}", "dst": "10.0.1.1", "proto": "TCP", "size": 60} for index in range(1, 6)
            ],
        },
    )
    result = pipeline.process(
        {"packets_per_sec": 50, "traffic": [{"src": "10.0.0.1", "dst": "10.0.1.1", "proto": "TCP", "size": 60}]}
    )
    assert result["entropy"]["src_entropy"] > 0
    assert result["window"]["protocol"] in {"TCP", "UDP", "ICMP", "OTHER"}
    pipeline.stop()
    pipeline.stop()
    assert pipeline._subscribed is False
