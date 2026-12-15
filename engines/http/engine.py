"""High-throughput HTTP/1.1 stress engine.

Design notes:

* one event loop per worker process, persistent keep-alive connections
* requests are serialized per request with a random cache-buster
* responses are parsed with a bounded reader (status, headers, body)
* a per-worker scheduler paces the aggregate rate; all counters and the latency
  histogram live in shared memory slots
* the parent process only aggregates counters and bridges stop requests
"""

from __future__ import annotations

import asyncio
import bisect
import multiprocessing as mp
import os
import random
import socket
import ssl
import time
import traceback

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore[assignment]
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

HTTP_WORKER_STARTUP_TIMEOUT = 30.0

LATENCY_MS = (
    0.5,
    1,
    2,
    3,
    5,
    8,
    12,
    20,
    30,
    50,
    80,
    120,
    200,
    300,
    500,
    800,
    1200,
    2000,
    3000,
    5000,
    8000,
    12000,
    30000,
)
LATENCY_MID = tuple(
    [LATENCY_MS[0] / 2, *[(a + b) / 2 for a, b in zip(LATENCY_MS, LATENCY_MS[1:], strict=False)], LATENCY_MS[-1] * 1.5]
)
STATUS_SLOTS = 600
ERRORS = (
    "timeout",
    "connect",
    "tls",
    "reset",
    "parse",
    "payload",
    "client",
    "http_4xx",
    "http_5xx",
)
ERROR_SLOTS = len(ERRORS)
MAX_BODY = 8 * 1024 * 1024
MAX_HEADER = 64 * 1024


@dataclass
class HttpJob:
    url: str
    method: str = "GET"
    rate: int = 100
    concurrent: int = 50
    workers: int = 1
    duration: float = 0.0
    max_requests: int = 0
    mode: str = "request"
    path: str = ""
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    cache_bust: bool = True
    http2: bool = False
    verify_tls: bool = True
    timeout: float = 30.0
    ramp_start: int = 0
    ramp_end: int = 0
    ramp_duration: float = 0.0
    seed: int = field(default_factory=lambda: int.from_bytes(os.urandom(4), "big"))

    def normalized(self) -> HttpJob:
        self.method = self.method.upper()
        if self.method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
            raise ValueError(f"unsupported method: {self.method}")
        self.rate = max(1, int(self.rate))
        self.concurrent = max(1, min(int(self.concurrent), 50_000))
        self.workers = max(1, min(int(self.workers), 64))
        self.mode = self.mode.lower()
        if self.http2:
            self.mode = "request"
        if self.mode not in {"request", "connection"}:
            raise ValueError(f"unsupported mode: {self.mode}")
        self.timeout = max(0.1, float(self.timeout))
        if self.max_requests < 0:
            self.max_requests = 0
        parsed = urlsplit(self.url if "://" in self.url else f"//{self.url}")
        if not parsed.hostname:
            raise ValueError(f"invalid target url: {self.url}")
        if "://" not in self.url:
            self.url = f"{'https' if parsed.port == 443 else 'http'}://{self.url}"
        if self.ramp_end <= self.ramp_start or self.ramp_duration <= 0:
            self.ramp_start = self.ramp_end = self.concurrent
            self.ramp_duration = 0.0
        return self


@dataclass
class WorkerContext:
    job: HttpJob
    index: int
    attempts: Any
    success: Any
    bytes_received: Any
    bytes_sent: Any
    errors: Any
    statuses: Any
    latency: Any
    ready: Any
    start: Any
    stop: Any
    share: int


class WorkerRate:
    """Aggregate per-worker pacing shared by all its connections."""

    def __init__(self, rate: float) -> None:
        self.interval = 1.0 / max(0.001, rate)
        self._next = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            scheduled = max(now, self._next)
            self._next = scheduled + self.interval
            delay = scheduled - now
            if delay > 0.25:
                self._next = now + self.interval
        if delay > 0:
            await asyncio.sleep(delay)


def _request_uri(job: HttpJob, rng: random.Random) -> tuple[str, str]:
    parsed = urlsplit(job.url)
    base_path = parsed.path.rstrip("/")
    extra = job.path
    if extra:
        extra = "/" + extra.lstrip("/")
    path = base_path + extra or "/"
    query = parsed.query
    if job.cache_bust:
        token = f"{rng.randrange(1 << 32):08x}"
        query = f"{query}&cb={token}" if query else f"cb={token}"
    return path, query


def _serialize(job: HttpJob, rng: random.Random) -> bytes:
    parsed = urlsplit(job.url)
    path, query = _request_uri(job, rng)
    target = path + (f"?{query}" if query else "")
    headers = {
        "Host": parsed.netloc,
        "User-Agent": "ddos-toolkit-stress/2",
        "Accept": "*/*",
        "Accept-Encoding": "identity",
        "Connection": "close" if job.mode == "connection" else "keep-alive",
    }
    headers.update(job.headers)
    if job.body or job.method in {"POST", "PUT", "PATCH"}:
        headers.setdefault("Content-Length", str(len(job.body)))
    lines = [f"{job.method} {target} HTTP/1.1\r\n"]
    lines.extend(f"{key}: {value}\r\n" for key, value in headers.items())
    lines.append("\r\n")
    return "".join(lines).encode("latin-1") + job.body


async def _read_headers(reader: asyncio.StreamReader) -> tuple[int, dict[str, str], str]:
    raw = await reader.readuntil(b"\r\n\r\n")
    if len(raw) > MAX_HEADER:
        raise ValueError("header block too large")
    lines = raw.decode("latin-1").split("\r\n")
    status_line = lines[0].split(" ", 2)
    version = status_line[0].upper()
    status = int(status_line[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return status, headers, version


async def _read_body(reader: asyncio.StreamReader, headers: dict[str, str]) -> int:
    if headers.get("transfer-encoding", "").lower() == "chunked":
        total = 0
        while total <= MAX_BODY:
            line = await reader.readline()
            if not line:
                return total
            size = int(line.strip().split(b";", 1)[0], 16)
            if size == 0:
                while True:
                    trailer = await reader.readline()
                    if trailer in (b"\r\n", b"\n", b""):
                        return total
            remaining = size
            while remaining:
                chunk = await reader.read(min(remaining, 65536))
                if not chunk:
                    return total
                remaining -= len(chunk)
                total += len(chunk)
            await reader.readline()
        return total
    length = int(headers.get("content-length", "0") or 0)
    remaining = min(length, MAX_BODY)
    total = 0
    while remaining:
        chunk = await reader.read(min(remaining, 65536))
        if not chunk:
            break
        total += len(chunk)
        remaining -= len(chunk)
    return total


def _error_slot(name: str) -> int:
    return ERRORS.index(name)


async def _connection_loop(ctx: WorkerContext, connection_index: int, rate: WorkerRate) -> None:
    job = ctx.job
    idx = ctx.index
    rng = random.Random(job.seed + idx * 104729 + connection_index)
    parsed = urlsplit(job.url)
    host = parsed.hostname or "localhost"
    port = parsed.port or (443 if job.url.startswith("https://") else 80)
    tls = job.url.startswith("https://")
    ssl_context = None
    if tls:
        ssl_context = ssl.create_default_context() if job.verify_tls else ssl._create_unverified_context()
    started_at = time.monotonic()
    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None

    async def close() -> None:
        nonlocal reader, writer
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ssl.SSLError):
                pass
        reader = writer = None

    try:
        while not ctx.stop.is_set():
            if job.ramp_duration and time.monotonic() - started_at < job.ramp_duration:
                elapsed = time.monotonic() - started_at
                limit = int(job.ramp_start + (job.ramp_end - job.ramp_start) * elapsed / job.ramp_duration)
                limit = max(1, limit // job.workers)
                if connection_index >= limit:
                    await asyncio.sleep(0.02)
                    continue
            if ctx.share and ctx.attempts[idx] >= ctx.share:
                return
            await rate.acquire()
            if ctx.stop.is_set():
                return
            if ctx.share and ctx.attempts[idx] >= ctx.share:
                return
            ctx.attempts[idx] += 1
            started = time.monotonic()
            try:
                if writer is None or writer.is_closing():
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(host, port, ssl=ssl_context, server_hostname=host if tls else None),
                        timeout=job.timeout,
                    )
                    assert writer is not None
                    sock = writer.get_extra_info("socket")
                    if sock is not None:
                        try:
                            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        except OSError:
                            pass
                assert reader is not None and writer is not None
                payload = _serialize(job, rng)
                ctx.bytes_sent[idx] += len(payload)
                writer.write(payload)
                await asyncio.wait_for(writer.drain(), timeout=job.timeout)
                status, headers, version = await asyncio.wait_for(_read_headers(reader), timeout=job.timeout)
                if job.method != "HEAD":
                    ctx.bytes_received[idx] += await asyncio.wait_for(_read_body(reader, headers), timeout=job.timeout)
                elapsed_ms = (time.monotonic() - started) * 1000
                bucket = min(bisect.bisect_left(LATENCY_MS, elapsed_ms), len(LATENCY_MID) - 1)
                ctx.latency[idx * len(LATENCY_MID) + bucket] += 1
                if status < 400:
                    ctx.success[idx] += 1
                elif status < 500:
                    ctx.errors[idx * ERROR_SLOTS + _error_slot("http_4xx")] += 1
                else:
                    ctx.errors[idx * ERROR_SLOTS + _error_slot("http_5xx")] += 1
                if status < STATUS_SLOTS:
                    ctx.statuses[idx * STATUS_SLOTS + status] += 1
                connection = headers.get("connection", "").lower()
                # HTTP/1.0 defaults to close unless the server explicitly opts
                # into keep-alive. Reusing that socket causes parse errors on
                # the next request (a common issue with simple/dev servers).
                if (
                    job.mode == "connection"
                    or connection == "close"
                    or (version == "HTTP/1.0" and connection != "keep-alive")
                ):
                    await close()
            except TimeoutError:
                ctx.errors[idx * ERROR_SLOTS + _error_slot("timeout")] += 1
                await close()
            except (ssl.SSLError, ssl.SSLCertVerificationError):
                ctx.errors[idx * ERROR_SLOTS + _error_slot("tls")] += 1
                await close()
            except (ConnectionResetError, BrokenPipeError):
                ctx.errors[idx * ERROR_SLOTS + _error_slot("reset")] += 1
                await close()
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError):
                ctx.errors[idx * ERROR_SLOTS + _error_slot("parse")] += 1
                await close()
            except OSError:
                ctx.errors[idx * ERROR_SLOTS + _error_slot("connect")] += 1
                await close()
    finally:
        await close()


async def _worker(ctx: WorkerContext) -> None:
    job = ctx.job
    connections = max(1, job.concurrent // job.workers)
    rate = WorkerRate(job.rate / job.workers)
    tasks = [asyncio.create_task(_connection_loop(ctx, index, rate)) for index in range(connections)]
    ctx.ready[ctx.index] = 1
    while not ctx.start.is_set():
        await asyncio.sleep(0.02)
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _h2_connection(ctx: WorkerContext, connection_index: int, rate: WorkerRate, client: Any) -> None:
    job = ctx.job
    idx = ctx.index
    rng = random.Random(job.seed + idx * 104729 + connection_index)
    while not ctx.stop.is_set():
        if ctx.share and ctx.attempts[idx] >= ctx.share:
            return
        await rate.acquire()
        if ctx.stop.is_set():
            return
        ctx.attempts[idx] += 1
        parsed = urlsplit(job.url)
        path, query = _request_uri(job, rng)
        url = urlunsplit((parsed.scheme, parsed.netloc, path, query, ""))
        started = time.monotonic()
        try:
            response = await client.request(job.method, url, content=job.body or None)
            await response.aread()
            elapsed_ms = (time.monotonic() - started) * 1000
            bucket = min(bisect.bisect_left(LATENCY_MS, elapsed_ms), len(LATENCY_MID) - 1)
            ctx.latency[idx * len(LATENCY_MID) + bucket] += 1
            ctx.bytes_sent[idx] += len(job.body or b"") + 128
            ctx.bytes_received[idx] += len(response.content)
            if response.status_code < 400:
                ctx.success[idx] += 1
            elif response.status_code < 500:
                ctx.errors[idx * ERROR_SLOTS + _error_slot("http_4xx")] += 1
            else:
                ctx.errors[idx * ERROR_SLOTS + _error_slot("http_5xx")] += 1
            if response.status_code < STATUS_SLOTS:
                ctx.statuses[idx * STATUS_SLOTS + response.status_code] += 1
        except (TimeoutError, httpx.TimeoutException):
            ctx.errors[idx * ERROR_SLOTS + _error_slot("timeout")] += 1
        except (ssl.SSLError, ssl.SSLCertVerificationError):
            ctx.errors[idx * ERROR_SLOTS + _error_slot("tls")] += 1
        except httpx.ConnectError:
            ctx.errors[idx * ERROR_SLOTS + _error_slot("connect")] += 1
        except httpx.HTTPError:
            ctx.errors[idx * ERROR_SLOTS + _error_slot("client")] += 1


async def _worker_h2(ctx: WorkerContext) -> None:
    import httpx

    connections = max(1, ctx.job.concurrent // ctx.job.workers)
    pool = max(1, min(64, connections // 2 or 1))
    rate = WorkerRate(ctx.job.rate / ctx.job.workers)
    headers = {
        "User-Agent": "ddos-toolkit-stress/2",
        "Accept": "*/*",
        "Accept-Encoding": "identity",
    }
    headers.update(ctx.job.headers)
    limits = httpx.Limits(max_connections=pool, max_keepalive_connections=pool, keepalive_expiry=30)
    async with httpx.AsyncClient(
        http2=True,
        verify=ctx.job.verify_tls,
        limits=limits,
        timeout=ctx.job.timeout,
        headers=headers,
    ) as client:
        tasks = [asyncio.create_task(_h2_connection(ctx, index, rate, client)) for index in range(connections)]
        ctx.ready[ctx.index] = 1
        while not ctx.start.is_set():
            await asyncio.sleep(0.02)
        try:
            await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


def _worker_main(ctx: WorkerContext) -> None:
    import os

    if os.environ.get("DDOS_HTTP_STARTUP_DEBUG"):
        import faulthandler
        import sys

        faulthandler.dump_traceback_later(8, exit=True, file=sys.stderr)
    try:
        import uvloop

        uvloop.install()
    except ImportError:
        pass
    try:
        asyncio.run(_worker_h2(ctx) if ctx.job.http2 else _worker(ctx))
    except Exception:
        print(f"http worker {ctx.index} failed\n{traceback.format_exc()}", flush=True)
        ctx.stop.set()


class RemoteHistogram:
    def __init__(self, buckets: Any, workers: int) -> None:
        self.buckets = buckets
        self.workers = workers

    def counts(self) -> list[int]:
        width = len(LATENCY_MID)
        return [sum(self.buckets[w * width + b] for w in range(self.workers)) for b in range(width)]

    @property
    def count(self) -> int:
        return sum(self.counts())

    def pct(self, percentile: float) -> float:
        counts = self.counts()
        total = sum(counts)
        if not total:
            return 0.0
        target = total * percentile / 100.0
        seen = 0
        for count, midpoint in zip(counts, LATENCY_MID, strict=False):
            seen += count
            if seen >= target:
                return float(midpoint)
        return float(LATENCY_MID[-1])

    def stats(self) -> dict[str, float]:
        return {
            "count": self.count,
            "min": self.pct(0),
            "max": self.pct(100),
            "mean": 0.0,
            "p50": self.pct(50),
            "p75": self.pct(75),
            "p90": self.pct(90),
            "p95": self.pct(95),
            "p99": self.pct(99),
            "p999": self.pct(99.9),
        }


def _sum_slots(array: Any, slots: int, workers: int) -> list[int]:
    return [sum(array[w * slots + slot] for w in range(workers)) for slot in range(slots)]


async def run_job(session: Any, job: HttpJob) -> dict[str, Any]:
    job = job.normalized()
    # Pre-import optional modules in the parent so forked workers don't run
    # import machinery in a copy of a multi-threaded process (avoids rare
    # fork/import deadlocks under pytest and other hosts).
    try:
        import uvloop  # noqa: F401
    except ImportError:
        pass
    if job.http2:
        import httpx  # noqa: F401
    ctx = mp.get_context("fork")
    workers = job.workers
    attempts = ctx.Array("Q", workers, lock=False)
    success = ctx.Array("Q", workers, lock=False)
    bytes_received = ctx.Array("Q", workers, lock=False)
    bytes_sent = ctx.Array("Q", workers, lock=False)
    errors = ctx.Array("Q", workers * ERROR_SLOTS, lock=False)
    statuses = ctx.Array("Q", workers * STATUS_SLOTS, lock=False)
    latency = ctx.Array("Q", workers * len(LATENCY_MID), lock=False)
    ready = ctx.Array("b", workers, lock=False)  # one slot per worker: lock-free and race-free
    start = ctx.Event()
    stop = ctx.Event()

    base, remainder = divmod(job.max_requests, workers) if job.max_requests else (0, 0)

    def spawn_workers() -> list[Any]:
        procs: list[Any] = []
        for index in range(workers):
            context = WorkerContext(
                job=job,
                index=index,
                attempts=attempts,
                success=success,
                bytes_received=bytes_received,
                bytes_sent=bytes_sent,
                errors=errors,
                statuses=statuses,
                latency=latency,
                ready=ready,
                start=start,
                stop=stop,
                share=base + (1 if index < remainder else 0),
            )
            process = ctx.Process(target=_worker_main, args=(context,), daemon=True)
            process.start()
            procs.append(process)
        return procs

    def stop_workers(procs: list[Any]) -> None:
        stop.set()
        for process in procs:
            process.join(timeout=2)
        for process in procs:
            if process.is_alive():
                process.terminate()
        for process in procs:
            process.join(timeout=1)

    started = time.monotonic()
    session._latency_hist = RemoteHistogram(latency, workers)
    processes = spawn_workers()
    try:
        for attempt in range(2):
            deadline = time.monotonic() + HTTP_WORKER_STARTUP_TIMEOUT
            while sum(ready) < workers and not stop.is_set():
                if time.monotonic() > deadline:
                    break
                if any(not process.is_alive() for process in processes):
                    break
                await asyncio.sleep(0.02)
            if sum(ready) >= workers:
                break
            stop_workers(processes)
            if attempt == 0:
                # A forked worker can occasionally stall before its first
                # event-loop tick (fork/import interaction). Retry once with
                # a clean process set before reporting a failure.
                print("http worker startup stalled; retrying", flush=True)
                for index in range(workers):
                    ready[index] = 0
                stop.clear()
                processes = spawn_workers()
                continue
            session.fail("http workers failed to start")
            return {"ok": False}
        start.set()
        while not session.is_stopped:
            session.stats.requests_attempted = sum(attempts)
            session.stats.packets_sent = sum(attempts)
            session.stats.packets_local_sent = sum(attempts)
            session.stats.passed_count = sum(success)
            session.stats.errors = sum(errors)
            session.stats.bytes_received = sum(bytes_received)
            session.stats.bytes_sent = sum(bytes_sent)
            session.stats.status_codes = {
                status: count for status, count in enumerate(_sum_slots(statuses, STATUS_SLOTS, workers)) if count
            }
            session.stats.error_types = {
                ERRORS[i]: count for i, count in enumerate(_sum_slots(errors, ERROR_SLOTS, workers)) if count
            }
            session._status_codes = session.stats.status_codes
            elapsed = time.monotonic() - started
            if job.duration and elapsed >= job.duration:
                session.stop()
                break
            if job.max_requests and sum(attempts) >= job.max_requests and sum(success) + sum(errors) >= sum(attempts):
                session.stop()
                break
            if not any(process.is_alive() for process in processes):
                session.fail("all http workers exited early")
                break
            await asyncio.sleep(0.05)
    finally:
        stop.set()
        for process in processes:
            process.join(timeout=3)
        for process in processes:
            if process.is_alive():
                process.terminate()
        for process in processes:
            process.join(timeout=1)

    session.stats.requests_attempted = sum(attempts)
    session.stats.packets_sent = sum(attempts)
    session.stats.packets_local_sent = sum(attempts)
    session.stats.passed_count = sum(success)
    session.stats.errors = sum(errors)
    session.stats.bytes_received = sum(bytes_received)
    session.stats.bytes_sent = sum(bytes_sent)
    return {"ok": True, "exitcodes": [p.exitcode for p in processes]}
