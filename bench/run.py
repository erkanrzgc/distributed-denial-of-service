"""Reproducible packet benchmark for the isolated lab.

Run inside the lab runner container:

    python3 -m bench.run --suite packet --seconds 2 --workers 4

Target-side counters come from the lab receiver stats endpoints; without those
numbers a sender-side pps figure is meaningless.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import subprocess
import time
import urllib.request
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.session import Session
from engines.http import HttpJob
from engines.http import run_job as run_http_job
from engines.packet import make_job, run_job

RESULTS = Path("bench/results")
UDP_TARGET = os.environ.get("BENCH_UDP_TARGET", "172.30.0.21")
UDP_PORT = int(os.environ.get("BENCH_UDP_PORT", "9999"))
UDP_STATS = os.environ.get("BENCH_UDP_STATS", f"http://{UDP_TARGET}:8091/stats")
SYN_TARGET = os.environ.get("BENCH_SYN_TARGET", "172.30.0.20")
SYN_PORT = int(os.environ.get("BENCH_SYN_PORT", "8082"))
SYN_STATS = os.environ.get("BENCH_SYN_STATS", f"http://{SYN_TARGET}:8090/stats")
HTTP_TARGET = os.environ.get("BENCH_HTTP_TARGET", "http://172.30.0.15:80")
H2_TARGET = os.environ.get("BENCH_H2_TARGET", "https://172.30.0.16:443")


@dataclass
class Result:
    name: str
    rate: int
    workers: int
    seconds: float
    sent: int
    attempts: int
    errors: int
    sender_pps: float
    target_rx: int
    target_pps: float
    delivery_percent: float


def stats(url: str, key: str) -> int:
    with urllib.request.urlopen(url, timeout=2) as response:
        return int(json.load(response)[key])


async def packet_case(name: str, rate: int, workers: int, seconds: float) -> Result:
    if name == "udp":
        job = make_job(
            vector="udp",
            target_ip=UDP_TARGET,
            port=UDP_PORT,
            rate=rate,
            workers=workers,
            payload_size=64,
            duration=seconds,
        )
        endpoint, counter = UDP_STATS, "udp_datagrams"
    else:
        job = make_job(
            vector="syn",
            target_ip=SYN_TARGET,
            port=SYN_PORT,
            rate=rate,
            workers=workers,
            spoof=True,
            duration=seconds,
        )
        endpoint, counter = SYN_STATS, "tcp_in_segs"

    before = stats(endpoint, counter)
    session = Session(module=name, target=endpoint)
    session.start()
    started = time.monotonic()
    run = await run_job(session, job)
    elapsed = max(0.001, time.monotonic() - started)
    after = stats(endpoint, counter)
    sent = int(run.get("packets", 0))
    received = max(0, after - before)
    return Result(
        name=name,
        rate=rate,
        workers=workers,
        seconds=elapsed,
        sent=sent,
        attempts=int(run.get("attempts", 0)),
        errors=int(run.get("errors", 0)),
        sender_pps=sent / elapsed,
        target_rx=received,
        target_pps=received / elapsed,
        delivery_percent=(received / sent * 100) if sent else 0.0,
    )


async def http_case(rate: int, workers: int, seconds: float, *, http2: bool = False) -> Result:
    target = H2_TARGET if http2 else HTTP_TARGET
    job = HttpJob(
        url=target,
        rate=rate,
        concurrent=max(20, workers * 50),
        workers=workers,
        duration=seconds,
        http2=http2,
        verify_tls=not http2,
    )
    session = Session(module="h2" if http2 else "http", target=target)
    session.start()
    started = time.monotonic()
    await run_http_job(session, job)
    elapsed = max(0.001, time.monotonic() - started)
    attempted = session.stats.requests_attempted
    success = session.stats.passed_count
    latency = session._latency_hist
    assert latency is not None
    return Result(
        name=f"{'h2' if http2 else 'http'} p95={latency.pct(95):.0f}ms",
        rate=rate,
        workers=workers,
        seconds=elapsed,
        sent=success,
        attempts=attempted,
        errors=session.stats.errors,
        sender_pps=success / elapsed,
        target_rx=success,
        target_pps=success / elapsed,
        delivery_percent=(success / attempted * 100) if attempted else 0.0,
    )


def git_commit() -> str:
    if os.environ.get("BENCH_COMMIT"):
        return os.environ["BENCH_COMMIT"]
    try:
        return subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


async def main_async(args: argparse.Namespace) -> list[Result]:
    results: list[Result] = []
    if args.suite in {"packet", "all"}:
        for rate in args.rates:
            results.append(await packet_case("udp", rate, args.workers, args.seconds))
            results.append(await packet_case("syn", rate, args.workers, args.seconds))
    if args.suite in {"http", "all"}:
        for rate in args.http_rates:
            results.append(await http_case(rate, args.workers, args.seconds))
    if args.suite in {"h2", "all"}:
        for rate in args.h2_rates:
            results.append(await http_case(rate, args.workers, args.seconds, http2=True))
    return results


def render(results: list[Result], meta: dict[str, Any]) -> str:
    lines = [
        f"# Packet benchmark {meta['timestamp']}",
        f"commit={meta['commit']} host={meta['host']} cpus={meta['cpus']}",
        "",
        "| case | rate | sent | sender pps | target pps | delivery | errors |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for result in results:
        lines.append(
            f"| {result.name} | {result.rate} | {result.sent} | {result.sender_pps:.0f} "
            f"| {result.target_pps:.0f} | {result.delivery_percent:.1f}% | {result.errors} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", choices=["packet", "http", "h2", "all"], default="packet")
    parser.add_argument("--seconds", type=float, default=2.0)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--rates", type=int, nargs="+", default=[10_000, 100_000])
    parser.add_argument("--http-rates", type=int, nargs="+", default=[5_000, 20_000])
    parser.add_argument("--h2-rates", type=int, nargs="+", default=[500, 1_500])
    parser.add_argument("--min-delivery", type=float, default=20.0)
    args = parser.parse_args()

    results = asyncio.run(main_async(args))
    meta = {
        "timestamp": datetime.now(UTC).isoformat(),
        "commit": git_commit(),
        "host": platform.node(),
        "cpus": os.cpu_count(),
        "python": platform.python_version(),
        "kernel": platform.release(),
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    (RESULTS / f"{stamp}.json").write_text(
        json.dumps({"meta": meta, "results": [asdict(r) for r in results]}, indent=2)
    )
    report = render(results, meta)
    (RESULTS / "latest.md").write_text(report)
    print(report)

    failed = [r for r in results if r.delivery_percent < args.min_delivery]
    if failed:
        print(f"FAIL: delivery below {args.min_delivery}% for {[r.name for r in failed]}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
