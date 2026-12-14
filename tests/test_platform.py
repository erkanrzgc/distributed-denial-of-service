import asyncio
import socket
import time
from typing import Any, cast

import aiohttp
import pytest
from aiohttp import web

from attack.http_flood import HTTPFloodAttack
from attack.icmp_flood import ICMPFloodAttack
from attack.slowloris import SlowlorisAttack
from core.events import EventBus, EventType
from core.report_store import ReportStore
from core.scenarios import SafetyGate, ScenarioRunner
from core.session import Session
from core.targets import (
    HealthConfig,
    Target,
    TargetLimits,
    TargetRegistry,
)
from defense.rate_limiter import RateLimiter
from defense.waf import WAF
from detection.pipeline import DetectionPipeline
from observer.client import ObserverClient
from observer.server import create_app
from utils.packet import PacketCrafter


def _craft_icmp_recorder(sources: list[str | None]):
    def craft(source: str | None, target: str, payload_size: int = 0) -> bytes:
        sources.append(source)
        return b"packet"

    return craft


async def _start_app(app: web.Application) -> tuple[web.AppRunner, str]:
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    server = cast(Any, site._server)
    assert server is not None and server.sockets
    port = server.sockets[0].getsockname()[1]
    return runner, f"http://127.0.0.1:{port}"


def test_target_manifest_shorthand_and_cidr_validation(tmp_path):
    manifest = tmp_path / "targets.yaml"
    manifest.write_text(
        """
targets:
  local:
    profile: lab
    url: http://service.test:8080
    domain: service.test
    allowed_cidrs: [10.20.0.0/16]
    allowed_scenarios: [http-flood]
    max_rps: 20
"""
    )
    registry = TargetRegistry.load(manifest)
    result = registry.validate("local", profile="lab", vector="http_flood", resolver=lambda _: ["10.20.1.8"])
    assert result.valid
    assert registry.get("local").limits.max_rps == 20


def test_target_rejects_dns_outside_allowlist():
    target = Target(
        id="bad",
        profiles=["lab"],
        url="http://service.test",
        domains=["service.test"],
        allowed_cidrs=["10.0.0.0/8"],
    )
    result = TargetRegistry([target]).validate("bad", resolver=lambda _: ["203.0.113.7"])
    assert not result.valid
    assert "outside allowed CIDRs" in result.errors[0]


def test_approval_is_single_use(tmp_path):
    store = ReportStore(tmp_path / "runs.db")
    token = store.issue_approval("site", "staging", ttl=60)
    assert store.consume_approval(token, "site", "staging")
    assert not store.consume_approval(token, "site", "staging")


def test_production_outside_maintenance_is_low_impact_only(tmp_path):
    from core.targets import ObserverConfig

    target = Target(
        id="prod",
        profiles=["production"],
        url="http://127.0.0.1",
        ips=["127.0.0.1"],
        allowed_cidrs=["127.0.0.0/8"],
        allowed_vectors=["http", "udp_flood"],
        observer=ObserverConfig(url="http://127.0.0.1:9080", mtls=False),
        limits=TargetLimits(max_rps=20, max_concurrency=5, max_duration=5, max_packets=100),
    )
    store = ReportStore(tmp_path / "runs.db")
    gate = SafetyGate(TargetRegistry([target]), store)
    token = store.issue_approval("prod", "production")
    denied = gate.assess(
        "http",
        target,
        "production",
        {"rate": 11, "duration": 1},
        observer_ready=True,
        approval=token,
    )
    assert not denied.allowed
    assert not denied.checks["maintenance"]

    token = store.issue_approval("prod", "production")
    allowed = gate.assess(
        "http",
        target,
        "production",
        {"rate": 10, "duration": 1},
        observer_ready=True,
        approval=token,
    )
    assert allowed.allowed

    token = store.issue_approval("prod", "production")
    active = gate.assess(
        "udp_flood",
        target,
        "production",
        {"rate": 10, "duration": 1},
        observer_ready=True,
        approval=token,
    )
    assert not active.allowed
    assert not active.checks["maintenance"]


def test_reflector_must_resolve_inside_owned_cidr():
    target = Target(
        id="closed",
        profiles=["lab"],
        url="victim.test",
        domains=["victim.test"],
        allowed_cidrs=["10.0.0.0/24"],
        allowed_vectors=["amplification"],
        closed_topology=True,
        reflectors=["reflector.test"],
    )
    registry = TargetRegistry([target])
    valid = registry.validate("closed", vector="amplification", resolver=lambda _: ["10.0.0.8"])
    assert valid.valid

    def split_resolver(host):
        return ["10.0.0.8"] if host == "victim.test" else ["203.0.113.10"]

    invalid = registry.validate("closed", vector="amplification", resolver=split_resolver)
    assert not invalid.valid
    assert any("reflector address" in error for error in invalid.errors)


def test_rate_limit_block_expires_and_window_resets():
    limiter = RateLimiter(Session(), None)
    limiter.configure(max_rate=1, window_secs=60, block_duration=0.02)
    assert limiter.check_request("127.0.0.1")["allowed"]
    assert not limiter.check_request("127.0.0.1")["allowed"]
    time.sleep(0.03)
    assert limiter.check_request("127.0.0.1")["allowed"]
    assert limiter.get_stats()["active_blocks"] == 0


def test_waf_scans_fields_without_accept_false_positive():
    waf = WAF(Session(), None)
    assert not waf.scan_request("GET", "/", {"Accept": "*/*"})
    assert waf.scan_request("GET", "/search?q=1%27%20OR%20%271%27=%271", {"Accept": "*/*"})
    assert waf.scan_request("GET", "/../../etc/passwd", {})


@pytest.mark.asyncio
async def test_http_request_limit_is_exact_and_rate_is_global():
    received = 0

    async def handler(request):
        nonlocal received
        received += 1
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get("/", handler)
    server, url = await _start_app(app)
    session = Session(module="http_flood", target=url)
    module = HTTPFloodAttack(session, None)
    started = time.monotonic()
    try:
        await asyncio.wait_for(module.start(target=url, rate=20, concurrent=8, max_requests=8), timeout=3)
    finally:
        await server.cleanup()
    elapsed = time.monotonic() - started
    assert received == 8
    assert session.stats.requests_attempted == 8
    assert session.stats.packets_sent == 8
    assert elapsed >= 0.30


def test_icmp_source_is_not_spoofed_by_default():
    from engines.packet.sinks import RawSink, SinkConfig

    config = SinkConfig(
        vector="icmp",
        target_ip="127.0.0.1",
        port=0,
        source_ip=None,
        spoof=False,
        payload_size=8,
        pool_size=2,
        batch=1,
        seed=1,
    )
    packet = RawSink(config)._build_frame()
    assert socket.inet_ntoa(packet[12:16]) == "127.0.0.1"

    config.spoof = True
    config.target_ip = "10.1.2.3"
    packet = RawSink(config)._build_frame()
    assert socket.inet_ntoa(packet[12:16]).startswith("10.1.2.")


@pytest.mark.skipif(not PacketCrafter.ensure_privileges()[0], reason="raw packet send needs CAP_NET_RAW")
@pytest.mark.asyncio
async def test_icmp_engine_sends_to_loopback():
    session = Session(module="icmp_flood", target="127.0.0.1")
    await ICMPFloodAttack(session, None).start(target="127.0.0.1", rate=100, threads=1, max_packets=2)
    assert session.stats.packets_local_sent >= 1


@pytest.mark.asyncio
async def test_slowloris_sends_an_incomplete_header_stream():
    captured: asyncio.Future[bytes] = asyncio.Future()

    async def receive(reader, writer):
        data = await reader.read(4096)
        if not captured.done():
            captured.set_result(data)
        await asyncio.sleep(0.2)
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(receive, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    session = Session(module="slowloris", target="127.0.0.1")
    module = SlowlorisAttack(session, None)
    task = asyncio.create_task(
        module.start(
            target="127.0.0.1",
            port=port,
            connections=1,
            rate=100,
            header_interval=0.05,
            timeout=1,
        )
    )
    try:
        data = await asyncio.wait_for(captured, timeout=1)
        session.stop()
        await asyncio.wait_for(task, timeout=1)
    finally:
        server.close()
        await server.wait_closed()
    assert data.startswith(b"GET / HTTP/1.1\r\n")
    assert b"\r\n\r\n" not in data


@pytest.mark.asyncio
async def test_scenario_runner_persists_end_to_end_http_result(tmp_path):
    labelled = 0

    async def handler(request):
        nonlocal labelled
        if request.headers.get("X-DDoS-Run-ID"):
            labelled += 1
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get("/", handler)
    server, url = await _start_app(app)
    target = Target(
        id="local",
        profiles=["lab"],
        url=url,
        ips=["127.0.0.1"],
        allowed_cidrs=["127.0.0.0/8"],
        allowed_vectors=["http"],
        health=HealthConfig(url=url, interval=1),
        limits=TargetLimits(
            max_rps=100,
            max_concurrency=10,
            max_duration=3,
            max_packets=100,
            max_p95_ms=1000,
        ),
    )
    store = ReportStore(tmp_path / "runs.db")
    try:
        result = await ScenarioRunner(TargetRegistry([target]), store).run(
            "http",
            "local",
            "lab",
            {"rate": 50, "concurrent": 5, "duration": 2, "max_requests": 10},
        )
    finally:
        await server.cleanup()
    assert result["status"] == "passed"
    assert result["metrics"]["requests_attempted"] == 10
    assert labelled == 10
    stored = store.get_run(result["run_id"])
    assert stored is not None and stored["pass"] is True


def test_detection_pipeline_uses_live_samples_and_emits_event():
    bus = EventBus()
    events = []
    bus.subscribe(EventType.DETECT_ANOMALY, lambda **data: events.append(data))
    pipeline = DetectionPipeline("run-detect", bus=bus, baseline_samples=3, window_seconds=0.01)
    for _ in range(3):
        pipeline.process({"packets_per_sec": 10, "bytes_per_sec": 1000, "connections": 2, "unique_ips": 2})
        time.sleep(0.02)
    result = pipeline.process({"packets_per_sec": 1000, "bytes_per_sec": 100000, "connections": 200, "unique_ips": 100})
    assert result["baseline_ready"]
    assert result["anomalies"]
    assert events and events[0]["run_id"] == "run-detect"


@pytest.mark.asyncio
async def test_observer_correlates_metrics_by_run_id():
    server, url = await _start_app(create_app())
    from core.targets import ObserverConfig

    client = ObserverClient(ObserverConfig(url=url, mtls=False))
    try:
        assert (await client.health())["ok"]
        await client.start_run("run-1", {"scenario": "http"})
        async with aiohttp.ClientSession() as session:
            await session.post(
                f"{url}/v1/runs/run-1/observe",
                json={"kind": "packet", "protocol": "tcp", "count": 4},
            )
            await session.post(
                f"{url}/v1/runs/run-1/observe",
                json={"kind": "detection", "event": "anomaly"},
            )
        metrics = await client.stop_run("run-1")
    finally:
        await server.cleanup()
    assert metrics["packets_observed"] >= 4
    assert metrics["protocol_counts"]["tcp"] >= 4
    assert metrics["detection_events"][0]["event"] == "anomaly"


@pytest.mark.asyncio
async def test_http_engine_tracks_status_and_latency():
    calls = 0

    async def handler(request):
        nonlocal calls
        calls += 1
        return web.Response(status=200 if calls % 2 else 500, text="x")

    app = web.Application()
    app.router.add_get("/", handler)
    server, url = await _start_app(app)
    session = Session(module="http_flood", target=url)
    module = HTTPFloodAttack(session, None)
    try:
        await asyncio.wait_for(module.start(target=url, rate=500, concurrent=4, max_requests=6), timeout=5)
    finally:
        await server.cleanup()
    assert session.stats.requests_attempted == 6
    assert session.stats.passed_count == 3
    assert session.stats.errors == 3
    assert session.stats.status_codes == {200: 3, 500: 3}
    assert session._latency_hist is not None and session._latency_hist.count == 6


@pytest.mark.asyncio
async def test_http_engine_max_requests_is_exact_across_workers():
    async def handler(request):
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get("/", handler)
    server, url = await _start_app(app)
    session = Session(module="http_flood", target=url)
    module = HTTPFloodAttack(session, None)
    try:
        await asyncio.wait_for(module.start(target=url, rate=1000, concurrent=8, workers=2, max_requests=10), timeout=5)
    finally:
        await server.cleanup()
    assert session.stats.requests_attempted == 10


@pytest.mark.asyncio
async def test_http_connection_mode_reopens_connections():
    peers: set[Any] = set()

    async def handler(request):
        transport = request.transport
        if transport is not None:
            peers.add(transport.get_extra_info("peername"))
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get("/", handler)
    server, url = await _start_app(app)
    session = Session(module="http_flood", target=url)
    module = HTTPFloodAttack(session, None)
    try:
        await asyncio.wait_for(
            module.start(target=url, rate=100, concurrent=2, mode="connection", max_requests=5),
            timeout=10,
        )
    finally:
        await server.cleanup()
    assert session.stats.requests_attempted == 5
    assert session.stats.passed_count == 5
    assert len(peers) >= 1


@pytest.mark.asyncio
async def test_scenario_runner_finalizes_on_module_exception(tmp_path, monkeypatch):
    from core.engine import BaseModule, registry

    class Boom(BaseModule):
        name = "boom"

        async def run(self, **kwargs):
            raise RuntimeError("kaboom")

    monkeypatch.setitem(registry.list_attacks(), "http_flood", Boom)
    target = Target(
        id="local",
        profiles=["lab"],
        url="http://127.0.0.1:9",
        ips=["127.0.0.1"],
        allowed_cidrs=["127.0.0.0/8"],
        allowed_vectors=["http"],
        health=HealthConfig(enabled=False),
        limits=TargetLimits(max_rps=10, max_concurrency=2, max_duration=2, max_packets=10),
    )
    store = ReportStore(tmp_path / "runs.db")
    result = await ScenarioRunner(TargetRegistry([target]), store).run(
        "http", "local", "lab", {"rate": 10, "concurrent": 1, "duration": 1}
    )
    assert result["status"] == "failed"
    assert "kaboom" in result["abort_reason"]
    saved = store.get_run(result["run_id"])
    assert saved is not None and saved["status"] == "failed"


async def _wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout=0.5)
            writer.close()
            await writer.wait_closed()
            return
        except (OSError, TimeoutError):
            await asyncio.sleep(0.02)
    raise AssertionError(f"port {port} did not open")


def _free_port() -> int:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


@pytest.mark.asyncio
async def test_reverse_proxy_forwards_streams_and_blocks_waf():
    from defense.reverse_proxy import ReverseProxy

    body = b"x" * 200_000

    async def backend_handler(request):
        return web.Response(body=body, content_type="application/octet-stream")

    backend_app = web.Application()
    backend_app.router.add_get("/", backend_handler)
    backend_runner, backend_url = await _start_app(backend_app)
    session = Session(module="reverse_proxy")
    proxy = ReverseProxy(session, None)
    port = _free_port()
    task = asyncio.create_task(proxy.run(listen=f"127.0.0.1:{port}", backend=backend_url, rate_limit=10_000))
    try:
        await _wait_port(port)
        async with aiohttp.ClientSession() as client:
            async with client.get(f"http://127.0.0.1:{port}/") as response:
                assert response.status == 200
                assert await response.read() == body
            async with client.get(f"http://127.0.0.1:{port}/?q=1%27%20OR%20%271%27=%271") as response:
                assert response.status == 403
    finally:
        session.stop()
        await asyncio.wait_for(task, timeout=5)
        await backend_runner.cleanup()


@pytest.mark.asyncio
async def test_reverse_proxy_rate_limit_returns_429():
    from defense.reverse_proxy import ReverseProxy

    async def backend_handler(request):
        return web.Response(text="ok")

    backend_app = web.Application()
    backend_app.router.add_get("/", backend_handler)
    backend_runner, backend_url = await _start_app(backend_app)
    session = Session(module="reverse_proxy")
    proxy = ReverseProxy(session, None)
    port = _free_port()
    task = asyncio.create_task(proxy.run(listen=f"127.0.0.1:{port}", backend=backend_url, rate_limit=1, rate_window=60))
    try:
        await _wait_port(port)
        async with aiohttp.ClientSession() as client:
            assert (await client.get(f"http://127.0.0.1:{port}/")).status == 200
            assert (await client.get(f"http://127.0.0.1:{port}/")).status == 429
    finally:
        session.stop()
        await asyncio.wait_for(task, timeout=5)
        await backend_runner.cleanup()


def test_event_bus_dispatches_from_a_thread(monkeypatch):
    import threading

    bus = EventBus()
    seen: list[int] = []

    async def handler(**data):
        seen.append(data["value"])

    bus.subscribe(EventType.TRAFFIC_SAMPLE, handler)

    async def main():
        bus.publish_sync(EventType.TRAFFIC_SAMPLE, value=0)
        thread = threading.Thread(target=lambda: bus.publish_sync(EventType.TRAFFIC_SAMPLE, value=1))
        thread.start()
        thread.join()
        await asyncio.sleep(0.05)

    asyncio.run(main())
    assert seen == [0, 1]


def test_dynamic_firewall_parses_connections_and_blocks(monkeypatch):
    from defense.dynamic_firewall import DynamicFirewall

    firewall = DynamicFirewall(Session(), None)
    output = """State Recv-Q Send-Q Local Address:Port Peer Address:Port
ESTAB 0 0 172.30.0.10:80 203.0.113.5:5555
ESTAB 0 0 172.30.0.10:80 203.0.113.5:5556
ESTAB 0 0 172.30.0.10:80 198.51.100.9:4444
"""
    monkeypatch.setattr(
        "defense.dynamic_firewall.subprocess.run",
        lambda *args, **kwargs: type("Result", (), {"stdout": output})(),
    )
    counts = firewall._connection_counts()
    assert counts["203.0.113.5"] == 2
    blocked: list[str] = []
    monkeypatch.setattr(firewall, "block_ip", lambda ip, reason="ddos": blocked.append(ip))
    firewall._threshold_connections = 2
    asyncio.run(firewall._monitor_connections())
    assert blocked == ["203.0.113.5"]


def test_observer_run_store_is_bounded_and_expires():
    from observer.server import MAX_RUNS, ObserverState

    state = ObserverState()
    for index in range(MAX_RUNS + 10):
        state.add_run(f"run{index}", {"started_at": 1.0})
    assert len(state.runs) == MAX_RUNS
    state.add_run("stale", {"started_at": 1.0})
    state.runs["old"] = {"started_at": 1.0}
    state.get_run("missing")
    assert "old" not in state.runs


def test_report_store_prunes_old_runs(tmp_path):
    store = ReportStore(tmp_path / "runs.db")
    store.save_run(
        {
            "run_id": "old",
            "target_id": "t",
            "profile": "lab",
            "scenario": "http",
            "status": "passed",
            "created_at": 1.0,
        }
    )
    store.save_run(
        {
            "run_id": "new",
            "target_id": "t",
            "profile": "lab",
            "scenario": "http",
            "status": "passed",
            "created_at": time.time(),
        }
    )
    assert store.prune(retention_days=1) == 1
    assert store.get_run("old") is None
    assert store.get_run("new") is not None


def test_build_url_forms():
    from attack.http_flood import build_url

    assert build_url("example.test", "/x") == "http://example.test/x"
    assert build_url("example.test", "/x", 443) == "https://example.test/x"
    assert build_url("example.test", "/x", 8080) == "http://example.test:8080/x"
    assert build_url("https://example.test/base/", "probe") == "https://example.test/base/probe"
    assert build_url("https://example.test/base/", "") == "https://example.test/base"


@pytest.mark.asyncio
async def test_http_flood_rejects_nonpositive_rate():
    session = Session(module="http_flood")
    await HTTPFloodAttack(session, None).start(target="http://127.0.0.1", rate=0)
    assert "positive" in (session.error_message or "")
