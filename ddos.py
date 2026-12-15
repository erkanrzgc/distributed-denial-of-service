import asyncio
import json
import os
import platform
import shutil
import sys
from pathlib import Path

import click

from core.config import get_config
from core.engine import registry, session_manager
from core.logger import LogLevel, setup_logger
from utils.duration import parse_duration
from utils.reporter import reporter


def _target_registry(path: str | None = None):
    from core.targets import TargetRegistry

    return TargetRegistry.load(path)


@click.group(invoke_without_command=True)
@click.version_option("1.2.0", prog_name="ddos")
@click.option("--tui/--no-tui", default=True, help="Launch Text User Interface (default)")
@click.option("--log-level", default="INFO", help="Log level")
@click.pass_context
def cli(ctx: click.Context, tui: bool, log_level: str) -> None:
    setup_logger(level=LogLevel(log_level.upper()))
    registry.auto_discover()

    if ctx.invoked_subcommand is None and tui:
        from ui.app import run_tui

        run_tui()
        return


@cli.command("demo")
@click.option("--rate", "-r", default=1000, type=int)
@click.option("--concurrent", "-c", default=100)
@click.option("--duration", "-d", default="5s")
def demo_cmd(rate: int, concurrent: int, duration: str) -> None:
    """Run a self-contained stress demo against a local HTTP server."""
    from aiohttp import web

    from core.session import Session
    from engines.http import HttpJob, run_job

    async def run() -> int:
        async def handler(request: web.Request) -> web.Response:
            return web.Response(text="ok")

        app = web.Application()
        app.router.add_get("/", handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        from typing import Any, cast

        server = cast(Any, site._server)
        assert server is not None and server.sockets
        port = server.sockets[0].getsockname()[1]
        session = Session(module="demo", target=f"http://127.0.0.1:{port}")
        session.start()
        try:
            job = HttpJob(
                url=f"http://127.0.0.1:{port}",
                rate=rate,
                concurrent=concurrent,
                workers=2,
                duration=parse_duration(duration) or 5.0,
            )
            await run_job(session, job)
        finally:
            await runner.cleanup()
        histogram = session._latency_hist
        elapsed = max(0.001, session.duration)
        click.echo(
            f"demo: {session.stats.passed_count} ok, {session.stats.errors} errors, "
            f"{session.stats.passed_count / elapsed:.0f} RPS, "
            f"p95={histogram.pct(95) if histogram else 0:.1f}ms"
        )
        return 0 if session.stats.errors == 0 and session.stats.passed_count else 2

    raise click.exceptions.Exit(asyncio.run(run()))


@cli.command("dashboard")
@click.option("--target", "-t", default="", help="Prefill target URL")
@click.option("--rate", "-r", default=50, type=click.IntRange(min=1), help="Requests per second")
@click.option("--concurrent", "-c", default=20, type=click.IntRange(min=1), help="Concurrent connections")
@click.option("--duration", "-d", default="30s", help="Finite duration: 30s, 2m, ...")
@click.option("--workers", "-w", default=2, type=click.IntRange(min=1, max=32), help="Worker processes")
@click.option(
    "--allow-public",
    is_flag=True,
    help="Allow a public target (the dashboard still asks for in-app authorization)",
)
def dashboard_cmd(target: str, rate: int, concurrent: int, duration: str, workers: int, allow_public: bool) -> None:
    """Live sender + target dashboard: URL, RPS, p95, status codes and logs."""
    from ui.app import run_dashboard

    run_dashboard(
        target=target,
        rate=rate,
        concurrent=concurrent,
        duration=parse_duration(duration) or 30.0,
        workers=workers,
        allow_public=allow_public,
    )


@cli.group()
def attack() -> None:
    pass


@attack.command("http-flood")
@click.option("--target", "-t", required=True, help="Target URL or IP")
@click.option("--port", "-p", default=443, type=int)
@click.option("--rate", "-r", default=1000, type=int, help="Requests per second")
@click.option("--concurrent", "-c", default=100, type=int, help="Concurrent connections")
@click.option("--method", "-m", default="GET", type=click.Choice(["GET", "POST", "HEAD", "PUT", "PATCH", "DELETE"]))
@click.option("--duration", "-d", default="0", help="Duration: 30s, 5m, 1h, or seconds (0=unlimited)")
@click.option("--requests", "-n", default=0, type=int, help="Stop after N requests")
@click.option("--ramp-up", default="", help="Ramp-up: start:end:duration (e.g. 10:100:30s)")
@click.option("--workers", "-w", default=4, type=int, help="Worker processes")
@click.option(
    "--mode",
    default="request",
    type=click.Choice(["request", "connection"]),
    help="Keep-alive requests or connection churn",
)
@click.option("--path", default="/", help="Request path")
@click.option("--body", default="", help="Request body")
@click.option("--header", "header_items", multiple=True, help="Extra header: 'Name: value'")
@click.option("--cache-bust/--no-cache-bust", default=True, help="Random query token to defeat caches")
@click.option("--timeout", default=30.0, type=float, help="Per-request timeout (seconds)")
@click.option("--insecure", is_flag=True, help="Disable TLS verification")
@click.option("--http2", is_flag=True, help="Use HTTP/2 (needs the stress extra)")
@click.option("--allow-public", is_flag=True, help="Allow a direct target outside a manifest")
@click.option("--dry-run", is_flag=True, help="Validate and print the plan without sending")
def http_flood_cmd(
    target: str,
    port: int,
    rate: int,
    concurrent: int,
    method: str,
    duration: str,
    requests: int,
    ramp_up: str,
    workers: int,
    mode: str,
    path: str,
    body: str,
    header_items: tuple[str, ...],
    cache_bust: bool,
    timeout: float,
    insecure: bool,
    http2: bool,
    allow_public: bool,
    dry_run: bool,
    assert_p95: float,
    assert_error_rate: float,
    assert_min_rps: float,
) -> None:
    from attack.http_flood import HTTPFloodAttack

    dur = parse_duration(duration)
    ramp = parse_ramp(ramp_up)
    _run_attack(
        HTTPFloodAttack,
        target,
        port=port,
        rate=rate,
        concurrent=concurrent,
        method=method,
        duration=dur,
        max_requests=requests,
        ramp_start=ramp[0],
        ramp_end=ramp[1],
        ramp_duration=ramp[2],
        workers=workers,
        mode=mode,
        path=path,
        body=body,
        headers=_parse_headers(header_items),
        cache_bust=cache_bust,
        request_timeout=timeout,
        verify_tls=not insecure,
        http2=http2,
        allow_public=allow_public,
        dry_run=dry_run,
    )


@attack.command("syn-flood")
@click.option("--target", "-t", required=True)
@click.option("--port", "-p", default=443, type=int)
@click.option("--rate", "-r", default=1000, type=int)
@click.option("--spoof/--no-spoof", default=False)
@click.option("--source-ip", help="Source address used with --spoof")
@click.option("--batch", default=0, type=int, help="Packets per sendmmsg batch (0=auto)")
@click.option("--threads", "-n", default=10, type=int, help="Worker processes")
@click.option("--allow-public", is_flag=True, help="Allow a direct target outside a manifest")
@click.option("--dry-run", is_flag=True, help="Validate and print the plan without sending")
def syn_flood_cmd(
    target: str,
    port: int,
    rate: int,
    spoof: bool,
    source_ip: str | None,
    batch: int,
    threads: int,
    allow_public: bool,
    dry_run: bool,
) -> None:
    from attack.syn_flood import SYNFloodAttack

    _run_attack(
        SYNFloodAttack,
        target,
        port=port,
        rate=rate,
        spoof=spoof,
        source_ip=source_ip,
        batch=batch,
        threads=threads,
        allow_public=allow_public,
        dry_run=dry_run,
    )


def _run_tcp_control(
    cls_name: str,
    target: str,
    port: int,
    rate: int,
    spoof: bool,
    source_ip: str | None,
    batch: int,
    threads: int,
    allow_public: bool,
    dry_run: bool,
) -> None:
    from attack import ack_flood, rst_flood

    cls = ack_flood.ACKFloodAttack if cls_name == "ack" else rst_flood.RSTFloodAttack
    _run_attack(
        cls,
        target,
        port=port,
        rate=rate,
        spoof=spoof,
        source_ip=source_ip,
        batch=batch,
        threads=threads,
        allow_public=allow_public,
        dry_run=dry_run,
    )


@attack.command("ack-flood")
@click.option("--target", "-t", required=True)
@click.option("--port", "-p", default=80, type=int)
@click.option("--rate", "-r", default=1000, type=int)
@click.option("--spoof/--no-spoof", default=False)
@click.option("--source-ip", help="Source address used with --spoof")
@click.option("--batch", default=0, type=int, help="Packets per sendmmsg batch (0=auto)")
@click.option("--threads", "-n", default=10, type=int, help="Worker processes")
@click.option("--allow-public", is_flag=True, help="Allow a direct target outside a manifest")
@click.option("--dry-run", is_flag=True, help="Validate and print the plan without sending")
def ack_flood_cmd(
    target: str,
    port: int,
    rate: int,
    spoof: bool,
    source_ip: str | None,
    batch: int,
    threads: int,
    allow_public: bool,
    dry_run: bool,
) -> None:
    _run_tcp_control("ack", target, port, rate, spoof, source_ip, batch, threads, allow_public, dry_run)


@attack.command("rst-flood")
@click.option("--target", "-t", required=True)
@click.option("--port", "-p", default=80, type=int)
@click.option("--rate", "-r", default=1000, type=int)
@click.option("--spoof/--no-spoof", default=False)
@click.option("--source-ip", help="Source address used with --spoof")
@click.option("--batch", default=0, type=int, help="Packets per sendmmsg batch (0=auto)")
@click.option("--threads", "-n", default=10, type=int, help="Worker processes")
@click.option("--allow-public", is_flag=True, help="Allow a direct target outside a manifest")
@click.option("--dry-run", is_flag=True, help="Validate and print the plan without sending")
def rst_flood_cmd(
    target: str,
    port: int,
    rate: int,
    spoof: bool,
    source_ip: str | None,
    batch: int,
    threads: int,
    allow_public: bool,
    dry_run: bool,
) -> None:
    _run_tcp_control("rst", target, port, rate, spoof, source_ip, batch, threads, allow_public, dry_run)


@attack.command("udp-flood")
@click.option("--target", "-t", required=True)
@click.option("--port", "-p", default=53, type=int)
@click.option("--rate", "-r", default=1000, type=int)
@click.option("--packet-size", "-s", default=512, type=int)
@click.option("--spoof/--no-spoof", default=False)
@click.option("--source-ip", help="Source address used with --spoof")
@click.option("--batch", default=0, type=int, help="Packets per sendmmsg batch (0=auto)")
@click.option("--threads", "-n", default=10, type=int, help="Worker processes")
@click.option("--allow-public", is_flag=True, help="Allow a direct target outside a manifest")
@click.option("--dry-run", is_flag=True, help="Validate and print the plan without sending")
def udp_flood_cmd(
    target: str,
    port: int,
    rate: int,
    packet_size: int,
    spoof: bool,
    source_ip: str | None,
    batch: int,
    threads: int,
    allow_public: bool,
    dry_run: bool,
) -> None:
    from attack.udp_flood import UDPFloodAttack

    _run_attack(
        UDPFloodAttack,
        target,
        port=port,
        rate=rate,
        packet_size=packet_size,
        spoof=spoof,
        source_ip=source_ip,
        batch=batch,
        threads=threads,
        allow_public=allow_public,
        dry_run=dry_run,
    )


@attack.command("slowloris")
@click.option("--target", "-t", required=True)
@click.option("--port", "-p", default=80, type=int)
@click.option("--connections", "-c", default=200, type=int)
@click.option("--timeout", default=120, type=int)
def slowloris_cmd(target: str, port: int, connections: int, timeout: int) -> None:
    from attack.slowloris import SlowlorisAttack

    _run_attack(SlowlorisAttack, target, port=port, connections=connections, timeout=timeout)


@attack.command("layer7")
@click.option("--target", "-t", required=True)
@click.option("--concurrent", "-c", default=100, type=int)
@click.option("--rate", "-r", default=50, type=int)
def layer7_cmd(target: str, concurrent: int, rate: int) -> None:
    from attack.layer7 import Layer7Attack

    _run_attack(Layer7Attack, target, concurrent=concurrent, rate=rate)


@attack.command("icmp-flood")
@click.option("--target", "-t", required=True)
@click.option("--rate", "-r", default=1000, type=int)
@click.option("--packet-size", "-s", default=64, type=int)
@click.option("--spoof/--no-spoof", default=False)
@click.option("--source-ip", help="Explicit owned source address when spoofing")
@click.option("--threads", "-n", default=10, type=int, help="Worker processes")
@click.option("--allow-public", is_flag=True, help="Allow a direct target outside a manifest")
@click.option("--dry-run", is_flag=True, help="Validate and print the plan without sending")
def icmp_flood_cmd(
    target: str,
    rate: int,
    packet_size: int,
    spoof: bool,
    source_ip: str | None,
    threads: int,
    allow_public: bool,
    dry_run: bool,
) -> None:
    from attack.icmp_flood import ICMPFloodAttack

    _run_attack(
        ICMPFloodAttack,
        target,
        rate=rate,
        packet_size=packet_size,
        spoof=spoof,
        source_ip=source_ip,
        threads=threads,
        allow_public=allow_public,
        dry_run=dry_run,
    )


@attack.command("amplification")
@click.option("--target", "-t", required=True, help="Victim IP (spoofed source)")
@click.option("--reflector", "-r", required=True, help="Reflector server IP")
@click.option("--service", "-s", default="dns", type=click.Choice(["dns", "ntp", "memcached", "ssdp"]))
@click.option("--rate", default=100, type=int)
@click.option("--allow-public", is_flag=True, help="Allow a public reflector/victim outside a manifest")
@click.option("--qname", default="", help="Victim domain suffix for DNS queries (random label prepended)")
@click.option("--dry-run", is_flag=True, help="Validate and print the plan without sending")
def amp_cmd(
    target: str, reflector: str, service: str, rate: int, allow_public: bool, qname: str, dry_run: bool
) -> None:
    from attack.amplification import AmplificationAttack

    svc_ports = {"dns": 53, "ntp": 123, "memcached": 11211, "ssdp": 1900}
    _run_attack(
        AmplificationAttack,
        target,
        reflector_ip=reflector,
        reflector_port=svc_ports.get(service, 53),
        service=service,
        rate=rate,
        spoof_src=target,
        allow_public=allow_public,
        dry_run=dry_run,
        qname=qname,
    )


@cli.group()
def defend() -> None:
    pass


@defend.command("proxy")
@click.option("--listen", "-l", default="0.0.0.0:8080")
@click.option("--backend", "-b", default="http://localhost:3000")
@click.option("--rate-limit", "-r", default=100, type=int)
@click.option("--observer", help="Observer base URL for run-correlated decisions")
@click.option("--data-guard-block", is_flag=True, help="Block instead of only reporting PII")
def proxy_cmd(listen: str, backend: str, rate_limit: int, observer: str | None, data_guard_block: bool) -> None:
    from defense.reverse_proxy import ReverseProxy

    _run_defense(
        ReverseProxy,
        "reverse_proxy",
        listen=listen,
        backend=backend,
        rate_limit=rate_limit,
        observer_url=observer,
        data_guard_mode="block" if data_guard_block else "detect",
    )


@defend.command("rate-limit")
@click.option("--max-rate", "-r", default=100, type=int)
@click.option("--window", "-w", default=60, type=int)
def rate_limit_cmd(max_rate: int, window: int) -> None:
    from defense.rate_limiter import RateLimiter

    _run_defense(RateLimiter, "rate_limiter", max_rate=max_rate, window_secs=window)


@defend.command("data-guard")
@click.option("--max-body", default=10485760, type=int)
@click.option("--entropy", default=5.5, type=float)
def dataguard_cmd(max_body: int, entropy: float) -> None:
    from defense.data_guard import DataGuard

    _run_defense(DataGuard, "data_guard", max_body_size=max_body, entropy_threshold=entropy)


@cli.group()
def stress() -> None:
    pass


@stress.command("http")
@click.option("--target", "-t", required=True, help="Target URL")
@click.option("--concurrent", "-c", default=50, type=int, help="Concurrent connections")
@click.option("--duration", "-d", default="30s", help="Duration: 30s, 5m, 1h")
@click.option("--requests", "-n", default=0, type=int, help="Stop after N requests")
@click.option("--ramp-up", default="", help="Ramp: start:end:duration (10:100:30s)")
@click.option("--rate", "-r", default=100, type=int, help="Requests per second")
@click.option("--method", "-m", default="GET", type=click.Choice(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]))
@click.option("--workers", "-w", default=4, type=int, help="Worker processes")
@click.option(
    "--mode",
    default="request",
    type=click.Choice(["request", "connection"]),
    help="Keep-alive requests or connection churn",
)
@click.option("--path", default="/", help="Request path")
@click.option("--body", default="", help="Request body")
@click.option("--header", "header_items", multiple=True, help="Extra header: 'Name: value'")
@click.option("--cache-bust/--no-cache-bust", default=True, help="Random query token to defeat caches")
@click.option("--timeout", default=30.0, type=float, help="Per-request timeout (seconds)")
@click.option("--insecure", is_flag=True, help="Disable TLS verification")
@click.option("--http2", is_flag=True, help="Use HTTP/2 (needs the stress extra)")
@click.option("--allow-public", is_flag=True, help="Allow a direct target outside a manifest")
@click.option("--dry-run", is_flag=True, help="Validate and print the plan without sending")
@click.option("--assert-p95", default=0.0, type=float, help="Fail if p95 latency exceeds this (ms)")
@click.option("--assert-error-rate", default=0.0, type=float, help="Fail if error rate exceeds this (percent)")
@click.option("--assert-min-rps", default=0.0, type=float, help="Fail if achieved RPS is below this")
def stress_http(
    target: str,
    concurrent: int,
    duration: str,
    requests: int,
    ramp_up: str,
    rate: int,
    method: str,
    workers: int,
    mode: str,
    path: str,
    body: str,
    header_items: tuple[str, ...],
    cache_bust: bool,
    timeout: float,
    insecure: bool,
    http2: bool,
    allow_public: bool,
    dry_run: bool,
    assert_p95: float,
    assert_error_rate: float,
    assert_min_rps: float,
) -> None:
    from attack.http_flood import HTTPFloodAttack

    dur = parse_duration(duration)
    ramp = parse_ramp(ramp_up)
    _run_attack(
        HTTPFloodAttack,
        target,
        rate=rate,
        concurrent=concurrent,
        method=method,
        duration=dur,
        max_requests=requests,
        ramp_start=ramp[0],
        ramp_end=ramp[1],
        ramp_duration=ramp[2],
        workers=workers,
        mode=mode,
        path=path,
        body=body,
        headers=_parse_headers(header_items),
        cache_bust=cache_bust,
        request_timeout=timeout,
        verify_tls=not insecure,
        http2=http2,
        allow_public=allow_public,
        dry_run=dry_run,
        _assertions={
            "p95": assert_p95,
            "error_rate": assert_error_rate,
            "min_rps": assert_min_rps,
        },
    )


@cli.group()
def detect() -> None:
    pass


@detect.command("monitor")
@click.option("--interface", "-i", default="eth0")
@click.option("--threshold", "-t", default=5000, type=int)
def monitor_cmd(interface: str, threshold: int) -> None:
    from detection.monitor import TrafficMonitor

    _run_detection(TrafficMonitor, "monitor", interface=interface, alert_threshold=threshold)


@detect.command("anomaly")
@click.option("--baseline", "-b", default=60, type=int, help="Baseline collection duration (seconds)")
@click.option("--sensitivity", "-s", default=1.5, type=float)
def anomaly_cmd(baseline: int, sensitivity: float) -> None:
    from detection.anomaly import AnomalyDetector

    _run_detection(AnomalyDetector, "anomaly", baseline_duration=baseline, sensitivity=sensitivity)


@detect.command("entropy")
@click.option("--ddos-threshold", default=0.3, type=float)
@click.option("--exfil-threshold", default=7.0, type=float)
def entropy_cmd(ddos_threshold: float, exfil_threshold: float) -> None:
    from detection.entropy import EntropyAnalyzer

    _run_detection(EntropyAnalyzer, "entropy", ddos_threshold=ddos_threshold, exfil_threshold=exfil_threshold)


@cli.group("target")
def target_group() -> None:
    """Validate and authorize manifest targets."""


@target_group.command("validate")
@click.argument("target_id")
@click.option("--profile", type=click.Choice(["lab", "staging", "production"]))
@click.option("--manifest", type=click.Path(exists=True, dir_okay=False))
def target_validate_cmd(target_id: str, profile: str | None, manifest: str | None) -> None:
    registry_ = _target_registry(manifest)
    result = registry_.validate(target_id, profile=profile)
    for address in result.resolved_addresses:
        click.echo(f"resolved: {address}")
    for warning in result.warnings:
        click.echo(f"warning: {warning}")
    if not result.valid:
        for error in result.errors:
            click.echo(f"error: {error}", err=True)
        raise click.exceptions.Exit(1)
    click.echo(f"target {target_id}: valid")


@target_group.command("approve")
@click.argument("target_id")
@click.option("--profile", required=True, type=click.Choice(["staging", "production"]))
@click.option("--ttl", default=300.0, type=click.FloatRange(min=1, max=3600))
@click.option("--manifest", type=click.Path(exists=True, dir_okay=False))
def target_approve_cmd(target_id: str, profile: str, ttl: float, manifest: str | None) -> None:
    from core.report_store import ReportStore

    registry_ = _target_registry(manifest)
    registry_.validate(target_id, profile=profile).require_valid()
    token = ReportStore().issue_approval(target_id, profile, ttl)
    click.echo(token)
    click.echo("This approval is single-use; do not store it in the repository.", err=True)


def _selftest_checks(manifest: str | None) -> list[tuple[str, bool, bool, str]]:
    """Return (name, ok, required, detail) diagnostics."""
    from core.report_store import ReportStore
    from utils.packet import PacketCrafter

    checks: list[tuple[str, bool, bool, str]] = []
    python_ok = sys.version_info >= (3, 11)
    checks.append(("python", python_ok, True, platform.python_version()))
    try:
        store = ReportStore()
        checks.append(("sqlite", True, True, str(store.path)))
    except OSError as exc:
        checks.append(("sqlite", False, True, str(exc)))
    try:
        registry_ = _target_registry(manifest)
        has_targets = bool(registry_.targets)
        checks.append(("targets", has_targets, manifest is not None, str(registry_.source)))
    except Exception as exc:
        checks.append(("targets", False, manifest is not None, str(exc)))
    checks.append(
        (
            "docker",
            shutil.which("docker") is not None,
            False,
            shutil.which("docker") or "not installed (lab unavailable)",
        )
    )
    raw_ok, raw_detail = PacketCrafter.ensure_privileges()
    checks.append(("raw_socket", raw_ok, False, raw_detail if not raw_ok else "CAP_NET_RAW available"))
    return checks


def _emit_checks(checks: list[tuple[str, bool, bool, str]], strict: bool) -> None:
    for name, ok, required, detail in checks:
        level = "PASS" if ok else ("FAIL" if required or strict else "WARN")
        click.echo(f"{level} {name}: {detail}")
    failed = [item for item in checks if not item[1] and (item[2] or strict)]
    if failed:
        raise click.exceptions.Exit(1)


@cli.command("doctor")
@click.option("--manifest", type=click.Path(exists=True, dir_okay=False))
@click.option("--strict", is_flag=True, help="Treat warnings as failures")
def doctor_cmd(manifest: str | None, strict: bool) -> None:
    _emit_checks(_selftest_checks(manifest), strict)


@cli.command("selftest")
@click.option("--strict", is_flag=True, help="Treat warnings as failures")
@click.option("--manifest", type=click.Path(exists=True, dir_okay=False))
def selftest_cmd(strict: bool, manifest: str | None) -> None:
    """Verify the local engine, permissions and report store."""
    checks = _selftest_checks(manifest)
    if not any(name == "raw_socket" and not ok for name, ok, _r, _d in checks):
        click.echo("selftest: raw engine ready")
    _emit_checks(checks, strict)


@cli.group("scenario")
def scenario_group() -> None:
    """Run a guarded scenario against a manifest target."""


@scenario_group.command("run")
@click.argument("scenario")
@click.option("--target", "target_id", required=True)
@click.option("--profile", required=True, type=click.Choice(["lab", "staging", "production"]))
@click.option("--rate", type=click.IntRange(min=1))
@click.option("--concurrent", type=click.IntRange(min=1))
@click.option("--duration", default="10s")
@click.option("--requests", type=click.IntRange(min=0))
@click.option("--approval", envvar="DDOS_APPROVAL_TOKEN")
@click.option("--set", "settings", multiple=True, help="Additional key=value scenario setting")
@click.option("--manifest", type=click.Path(exists=True, dir_okay=False))
def scenario_run_cmd(
    scenario: str,
    target_id: str,
    profile: str,
    rate: int | None,
    concurrent: int | None,
    duration: str,
    requests: int | None,
    approval: str | None,
    settings: tuple[str, ...],
    manifest: str | None,
) -> None:
    from core.scenarios import ScenarioRunner

    params: dict[str, object] = {"duration": parse_duration(duration)}
    if rate is not None:
        params["rate"] = rate
    if concurrent is not None:
        params["concurrent"] = concurrent
    if requests is not None:
        params["max_requests"] = requests
    for setting in settings:
        if "=" not in setting:
            raise click.ClickException(f"invalid --set value: {setting}")
        key, value = setting.split("=", 1)
        params[key.strip()] = _parse_value(value.strip())
    runner = ScenarioRunner(_target_registry(manifest))
    result = asyncio.run(runner.run(scenario, target_id, profile, params, approval=approval))
    _print_run_result(result)
    if not result.get("pass"):
        raise click.exceptions.Exit(2)


@cli.group("suite")
def suite_group() -> None:
    """Run target suites."""


@suite_group.command("run")
@click.argument("suite_name", type=click.Choice(["all"]))
@click.option("--target", "target_id", required=True)
@click.option("--profile", type=click.Choice(["lab", "staging", "production"]))
@click.option("--approval", envvar="DDOS_APPROVAL_TOKEN")
@click.option("--manifest", type=click.Path(exists=True, dir_okay=False))
def suite_run_cmd(
    suite_name: str,
    target_id: str,
    profile: str | None,
    approval: str | None,
    manifest: str | None,
) -> None:
    from core.scenarios import ScenarioDenied, ScenarioRunner

    registry_ = _target_registry(manifest)
    selected_profile = profile or registry_.get(target_id).profiles[0]
    try:
        result = asyncio.run(ScenarioRunner(registry_).run_suite(target_id, selected_profile, approval=approval))
    except ScenarioDenied as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(result, indent=2, default=str))
    if result["status"] != "passed":
        raise click.exceptions.Exit(2)


@cli.group("report", invoke_without_command=True)
@click.option("--session-id", "-s", help="Legacy in-memory session ID")
@click.option("--format", "-f", "fmt", default="terminal", type=click.Choice(["terminal", "json", "html", "csv"]))
@click.pass_context
def report_group(ctx: click.Context, session_id: str | None, fmt: str) -> None:
    """Show or export persistent run reports."""
    if ctx.invoked_subcommand is not None:
        return
    if session_id:
        session = session_manager.get_session(session_id)
        if not session:
            click.echo(f"Session {session_id} not found")
            return
        data = session.to_dict()
    else:
        sessions = session_manager.list_sessions()
        if not sessions:
            click.echo("No sessions found")
            return
        data = {"sessions": sessions, "count": len(sessions)}

    if fmt == "terminal":
        reporter.print_result(data, title="Session Report")
    elif fmt == "json":
        path = reporter.export_json(data)
        click.echo(f"Exported to {path}")
    elif fmt == "html":
        path = reporter.export_html(data)
        click.echo(f"Exported to {path}")
    elif fmt == "csv":
        path = reporter.export_csv(data)
        click.echo(f"Exported to {path}")


@report_group.command("show")
@click.argument("run_id", required=False)
@click.option("--limit", default=20, type=click.IntRange(min=1, max=500))
def report_show_cmd(run_id: str | None, limit: int) -> None:
    from core.report_store import ReportStore

    store = ReportStore()
    data: object = store.get_run(run_id) if run_id else store.list_runs(limit)
    if data is None:
        raise click.ClickException(f"run not found: {run_id}")
    click.echo(json.dumps(data, indent=2, default=str))


@report_group.command("export")
@click.argument("run_id")
@click.option("--format", "fmt", required=True, type=click.Choice(["json", "html", "csv"]))
@click.option("--output", type=click.Path(dir_okay=False))
def report_export_cmd(run_id: str, fmt: str, output: str | None) -> None:
    from core.report_store import ReportStore

    data = ReportStore().get_run(run_id)
    if not data:
        raise click.ClickException(f"run not found: {run_id}")
    filename = Path(output).name if output else f"report_{run_id}.{fmt}"
    if fmt == "json":
        exported = reporter.export_json(data, filename)
    elif fmt == "html":
        exported = reporter.export_html(data, filename)
    else:
        exported = reporter.export_csv(data, filename)
    if output:
        destination = Path(output).expanduser().resolve()
        source = Path(exported).resolve()
        if destination != source:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
            exported = str(destination)
    click.echo(exported)


@cli.command("config")
@click.option("--get", "key", help="Get config value (e.g. attack.default_rate)")
@click.option("--set", "set_pair", help="Set config value (format: key=value)")
def config_cmd(key: str | None, set_pair: str | None) -> None:
    config = get_config()
    if set_pair:
        try:
            k, v = set_pair.split("=", 1)
            config.set(k.strip(), _parse_value(v.strip()))
            config.save()
            click.echo(f"Set {k} = {v}")
        except Exception as e:
            click.echo(f"Error: {e}", err=True)
    elif key:
        val = config.get(key)
        click.echo(f"{key} = {val}")
    else:
        import yaml

        click.echo(yaml.dump(config.model_dump(), default_flow_style=False))


@cli.command("interfaces")
def interfaces_cmd() -> None:
    from utils.network import get_interfaces

    for iface in get_interfaces():
        status = "UP" if iface.is_up else "DOWN"
        click.echo(f"{iface.name:15s} {iface.ip:15s} {iface.mac:20s} [{status}]")


@cli.command("recon")
@click.option("--target", "-t", required=True, help="Target URL or host")
@click.option("--no-ports", is_flag=True, help="Skip port scanning")
def recon_cmd(target: str, no_ports: bool) -> None:
    from utils.validators import validate_target

    valid, host, error = validate_target(target)
    if not valid:
        click.echo(f"\n  [error] {error}\n")
        return

    from utils.target_profiler import scan_target

    profile = asyncio.run(scan_target(target, scan_ports=not no_ports))

    click.echo(f"\n  Target Profile: {profile.url}")
    click.echo(f"  {'═' * 40}")
    click.echo(f"  Host:    {profile.host}")
    click.echo(f"  IP:      {profile.ip or '?'}")
    click.echo(f"  Port:    {profile.port} {'(HTTPS)' if profile.is_https else '(HTTP)'}")
    click.echo(f"  Status:  {profile.status_code or 'unreachable'}")
    click.echo(f"  Time:    {profile.response_time * 1000:.0f}ms")
    click.echo(f"  Server:  {profile.server or '?'}")

    if profile.tech_stack:
        click.echo(f"  Tech:    {', '.join(profile.tech_stack)}")
    if profile.waf:
        click.echo(f"  WAF:     {', '.join(profile.waf)}")
    else:
        click.echo("  WAF:     None")
    if profile.tls_version:
        click.echo(f"  TLS:     {profile.tls_version}")
    if profile.open_ports:
        click.echo(f"  Ports:   {', '.join(str(p) for p in profile.open_ports)}")
    if profile.rate_limited:
        click.echo("  Rate-limited: YES")

    if profile.suggested_attacks:
        click.echo("\n  Suggested Attacks:")
        for s in profile.suggested_attacks:
            icon = click.style("HIGH", fg="green") if s["priority"] == "high" else click.style("MED", fg="yellow")
            click.echo(f"    [{icon}] {s['attack']} — {s['reason']}")
            if "config" in s:
                cfg = " ".join(f"--{k} {v}" for k, v in s["config"].items() if k not in ("spoof",))
                click.echo(f"         ddos.py attack {s['attack']} -t {profile.host} {cfg}")

    if profile.errors:
        click.echo(f"\n  Notes: {'; '.join(profile.errors[:5])}")
    click.echo()


def _is_private_cidr(cidr: str) -> bool:
    import ipaddress

    return ipaddress.ip_network(cidr, strict=False).is_private


def _parse_headers(items: tuple[str, ...]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in items:
        if ":" not in item:
            raise click.BadParameter(f"header must be 'Name: value': {item}")
        key, value = item.split(":", 1)
        headers[key.strip()] = value.strip()
    return headers


def _parse_value(v: str):
    if v.lower() in ("true", "yes"):
        return True
    if v.lower() in ("false", "no"):
        return False
    try:
        return int(v)
    except ValueError:
        pass
    try:
        return float(v)
    except ValueError:
        pass
    return v


def parse_ramp(s: str) -> tuple[int, int, float]:
    if not s:
        return (0, 0, 0)
    parts = s.split(":")
    if len(parts) != 3:
        return (0, 0, 0)
    try:
        start = int(parts[0])
        end = int(parts[1])
        duration = parse_duration(parts[2])
        return (start, end, duration)
    except (ValueError, IndexError):
        return (0, 0, 0)


def _run_attack(cls, target: str, *, allow_public: bool = False, dry_run: bool = False, **kwargs):
    from core.scenarios import ScenarioRunner
    from core.targets import TargetLimits, TargetRegistry, make_ephemeral_lab_target

    duration = float(kwargs.pop("duration", 0) or get_config().attack.default_duration)
    assertions = kwargs.pop("_assertions", {})
    kwargs["duration"] = duration
    registry_ = None
    profile = "lab"
    target_id = target
    try:
        configured = _target_registry()
        if target in configured.targets:
            registry_ = configured
            profile = configured.get(target).profiles[0]
    except Exception:
        pass

    if registry_ is None:
        concurrency = max(
            int(kwargs.get("concurrent", 1)),
            int(kwargs.get("connections", 1)),
            int(kwargs.get("threads", 1)),
        )
        rate = int(kwargs.get("rate", 1))
        requested = int(kwargs.get("max_requests", 0) or kwargs.get("max_packets", 0) or rate * duration)
        limits = TargetLimits(
            max_rps=max(1, rate),
            max_concurrency=max(1, concurrency),
            max_duration=max(0.001, duration),
            max_packets=max(1, requested),
        )
        try:
            if cls.name == "amplification":
                from engines.packet import resolve_ipv4

                reflector = str(kwargs.get("reflector_ip") or "")
                reflector_ip = resolve_ipv4(reflector)
                ephemeral = make_ephemeral_lab_target("legacy-lab", reflector_ip, limits, allow_public=allow_public)
                victim_ip = resolve_ipv4(target)
                ephemeral.allowed_cidrs = sorted({*ephemeral.allowed_cidrs, f"{victim_ip}/32", f"{reflector_ip}/32"})
                ephemeral.closed_topology = True
                ephemeral.reflectors = [reflector_ip]
            else:
                ephemeral = make_ephemeral_lab_target("legacy-lab", target, limits, allow_public=allow_public)
        except Exception as exc:
            raise click.ClickException(str(exc)) from exc
        public = [cidr for cidr in ephemeral.allowed_cidrs if not _is_private_cidr(cidr)]
        if public:
            click.echo(f"public target resolved: {', '.join(public)} (outside manifest guard)", err=True)
        registry_ = TargetRegistry([ephemeral])
        target_id = ephemeral.id

    if dry_run:
        validation = registry_.validate(target_id, profile)
        click.echo(f"plan: {cls.name} -> {target} (profile {profile})")
        click.echo(f"resolved: {', '.join(validation.resolved_addresses) or 'n/a'}")
        click.echo(f"rate={kwargs.get('rate', '?')} duration={kwargs.get('duration', '?')}s")
        workers = kwargs.get("threads") or kwargs.get("workers")
        if workers:
            click.echo(f"workers={workers}")
        click.echo(f"limits: {registry_.get(target_id).limits}")
        if cls.name in {"syn_flood", "ack_flood", "rst_flood", "udp_flood", "icmp_flood", "amplification"}:
            from utils.packet import PacketCrafter

            ok, reason = PacketCrafter.ensure_privileges()
            click.echo("raw: ok" if ok else f"raw: {reason}")
        click.echo("dry run; no traffic sent")
        return

    try:
        result = asyncio.run(
            ScenarioRunner(registry_).run(
                cls.name,
                target_id,
                profile,
                kwargs,
                approval=os.environ.get("DDOS_APPROVAL_TOKEN"),
            )
        )
    except KeyboardInterrupt:
        click.echo("\nScenario stopped.")
        return
    _print_run_result(result)

    from utils.log_writer import create_log, write_session_summary

    log_path = create_log(target, "scenario", cls.name)
    write_session_summary(log_path, result)
    failed_assertions = _check_assertions(result, assertions)
    if failed_assertions:
        for failure in failed_assertions:
            click.echo(f"assertion failed: {failure}", err=True)
        raise click.exceptions.Exit(3)
    if not result.get("pass"):
        raise click.exceptions.Exit(2)


def _check_assertions(result: dict, thresholds: dict) -> list[str]:
    failures: list[str] = []
    if not thresholds:
        return failures
    metrics = result.get("metrics") or {}
    latency = metrics.get("latency_ms") or {}
    if thresholds.get("p95") and latency.get("p95", 0) > thresholds["p95"]:
        failures.append(f"p95 {latency.get('p95', 0):.1f}ms > {thresholds['p95']}ms")
    if thresholds.get("error_rate") and metrics.get("error_rate_percent", 0) > thresholds["error_rate"]:
        failures.append(f"error rate {metrics.get('error_rate_percent', 0):.2f}% > {thresholds['error_rate']}%")
    if thresholds.get("min_rps") and metrics.get("achieved_rps", 0) < thresholds["min_rps"]:
        failures.append(f"achieved {metrics.get('achieved_rps', 0):.2f} RPS < {thresholds['min_rps']}")
    return failures


def _print_run_result(result: dict) -> None:
    click.echo(
        f"Run {result.get('run_id', '?')}: {result.get('status', 'unknown')} "
        f"({result.get('scenario', '?')} -> {result.get('target_id', '?')})"
    )
    if result.get("abort_reason"):
        click.echo(f"Reason: {result['abort_reason']}", err=True)
    metrics = result.get("metrics") or {}
    if metrics:
        latency = metrics.get("latency_ms") or {}
        click.echo(
            f"RPS={metrics.get('achieved_rps', 0):.2f} "
            f"errors={metrics.get('error_rate_percent', 0):.2f}% "
            f"p95={latency.get('p95', 0):.1f}ms"
        )


def _run_defense(cls, name: str, **kwargs):
    from core.scenarios import ScenarioRunner
    from core.targets import TargetRegistry

    runner = ScenarioRunner(TargetRegistry([]))
    try:
        result = asyncio.run(runner.run_local_service(cls, name, "defense", "localhost", kwargs))
    except KeyboardInterrupt:
        click.echo("\nDefense stopped.")
        return
    _print_run_result(result)
    from utils.log_writer import create_log, write_session_summary

    log_path = create_log("defense://localhost", "defense", name)
    write_session_summary(log_path, result)
    if not result.get("pass"):
        raise click.exceptions.Exit(2)


def _run_detection(cls, name: str, **kwargs):
    from core.scenarios import ScenarioRunner
    from core.targets import TargetRegistry

    runner = ScenarioRunner(TargetRegistry([]))
    try:
        result = asyncio.run(runner.run_local_service(cls, name, "detection", "monitor", kwargs))
    except KeyboardInterrupt:
        click.echo("\nDetection stopped.")
        return
    _print_run_result(result)
    from utils.log_writer import create_log, write_session_summary

    log_path = create_log("detection://monitor", "detection", name)
    write_session_summary(log_path, result)


@cli.command("master")
@click.option("--listen", default="0.0.0.0")
@click.option("--port", default=8090, type=int)
@click.option("--token", envvar="DDOS_AGENT_TOKEN")
def master_cmd(listen: str, port: int, token: str | None) -> None:
    """Run the distributed control plane."""
    import secrets

    from distributed.master import create_app

    shared = token or secrets.token_urlsafe(24)
    click.echo(f"master token: {shared}", err=True)
    from aiohttp import web

    web.run_app(create_app(shared), host=listen, port=port)


@cli.command("agent")
@click.option("--master", "master_url", default="http://127.0.0.1:8090", envvar="DDOS_MASTER_URL")
@click.option("--token", required=True, envvar="DDOS_AGENT_TOKEN")
@click.option("--id", "agent_id", default=None)
def agent_cmd(master_url: str, token: str, agent_id: str | None) -> None:
    """Join a master and execute distributed work."""
    import socket

    from distributed.agent import Agent

    try:
        asyncio.run(Agent(master_url, token, agent_id or socket.gethostname()).loop())
    except KeyboardInterrupt:
        click.echo("agent stopped")


@cli.group("dist")
def dist_group() -> None:
    """Distributed runs through a master."""


@dist_group.command("run")
@click.option("--master", "master_url", default="http://127.0.0.1:8090", envvar="DDOS_MASTER_URL")
@click.option("--token", required=True, envvar="DDOS_AGENT_TOKEN")
@click.option("--scenario", default="http")
@click.option("--target", "-t", required=True)
@click.option("--rate", "-r", default=1000, type=int)
@click.option("--concurrent", "-c", default=100, type=int)
@click.option("--duration", "-d", default="10s")
@click.option("--requests", "-n", default=0, type=int)
@click.option("--agents", default=0, type=int, help="Number of agents (0=all)")
@click.option("--set", "settings", multiple=True, help="Engine setting key=value")
def dist_run_cmd(
    master_url: str,
    token: str,
    scenario: str,
    target: str,
    rate: int,
    concurrent: int,
    duration: str,
    requests: int,
    agents: int,
    settings: tuple[str, ...],
) -> None:
    import aiohttp

    payload = {
        "scenario": scenario,
        "target": target,
        "rate": rate,
        "concurrent": concurrent,
        "duration": parse_duration(duration),
        "max_requests": requests,
        "agents": agents,
        "settings": {
            key.strip(): _parse_value(value.strip())
            for key, value in (item.split("=", 1) for item in settings if "=" in item)
        },
    }
    headers = {"Authorization": f"Bearer {token}"}

    async def call() -> dict:
        timeout = aiohttp.ClientTimeout(total=parse_duration(duration) + 60)
        async with (
            aiohttp.ClientSession(timeout=timeout) as session,
            session.post(f"{master_url.rstrip('/')}/v1/run", json=payload, headers=headers) as response,
        ):
            body = await response.json()
            if response.status >= 400:
                raise click.ClickException(str(body))
            return body

    result = asyncio.run(call())
    metrics = result.get("metrics") or {}
    click.echo(
        f"distributed run {result.get('run_id')}: {result.get('status')} "
        f"agents={len(result.get('agents') or [])} attempts={metrics.get('requests_attempted', 0)} "
        f"errors={metrics.get('errors', 0)} p95={metrics.get('p95_ms', 0):.0f}ms"
    )
    if not result.get("pass"):
        raise click.exceptions.Exit(2)


if __name__ == "__main__":
    try:
        cli()
    except KeyboardInterrupt:
        pass
