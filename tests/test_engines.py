import asyncio
import errno
import random
import socket
import struct

import pytest

from core.session import Session
from engines.packet import frames, make_job, run_job
from engines.packet.mmsg import SendMMsg, is_blocking_error
from engines.packet.runner import split_target
from engines.packet.sinks import RawSink, SinkConfig


def test_packet_job_normalization_and_split():
    job = make_job(vector="SYN", target_ip="10.0.0.1", port=443, rate=1000, workers=4).normalized()
    assert job.vector == "syn"
    assert 1 <= job.batch <= 1024
    assert split_target("http://host.test:8080/x", 80) == ("host.test", 8080)
    assert split_target("host.test", 443) == ("host.test", 443)
    with pytest.raises(ValueError):
        make_job(vector="nope", target_ip="10.0.0.1").normalized()
    with pytest.raises(ValueError):
        make_job(vector="syn", target_ip="10.0.0.1").normalized()


def test_frame_checksums_and_payloads():
    src = socket.inet_aton("10.0.0.1")
    dst = socket.inet_aton("10.0.0.2")
    syn = frames.tcp_syn_segment(1234, 80, 5, src, dst)
    packet = frames.ip_packet(dst, socket.IPPROTO_TCP, syn, src=src, ident=7)
    assert len(packet) == 40
    assert frames.checksum(packet[:20]) == 0
    assert frames.checksum(frames._pseudo_header(src, dst, socket.IPPROTO_TCP, len(syn)) + syn) == 0

    ack = frames.ack_segment(1, 2, 3, 4, src, dst)
    rst = frames.rst_segment(1, 2, 3, src, dst)
    assert ack[13] == 0x10 and rst[13] == 0x04
    assert frames.checksum(frames._pseudo_header(src, dst, 6, len(ack)) + ack) == 0
    assert frames.checksum(frames._pseudo_header(src, dst, 6, len(rst)) + rst) == 0

    udp = frames.udp_segment(1, 2, b"hello", src, dst)
    assert struct.unpack("!H", udp[4:6])[0] == 13
    icmp = frames.icmp_echo(b"abc", 1, 2)
    assert frames.checksum(icmp) == 0

    rng = random.Random(1)
    dns = frames.payload_for("dns", rng, 64, "victim.example")
    assert b"victim" in dns and b"example" in dns
    assert frames.payload_for("ntp", rng, 64)[0] == 0x1B
    assert frames.payload_for("ssdp", rng, 64).startswith(b"M-SEARCH")
    assert frames.payload_for("memcached", rng, 64) == b"stats\r\n"


def test_raw_sink_builds_each_vector():
    for vector in ("ack", "rst", "syn", "udp", "icmp", "dns", "ntp", "ssdp", "memcached"):
        config = SinkConfig(
            vector=vector,
            target_ip="10.1.2.3",
            port=1234,
            source_ip="10.9.9.9",
            spoof=False,
            payload_size=64,
            pool_size=4,
            batch=1,
            seed=2,
        )
        sink = RawSink(config)
        packet = sink._build_frame()
        assert packet[0] >> 4 == 4
        assert socket.inet_ntoa(packet[12:16]) == "10.9.9.9"
        assert socket.inet_ntoa(packet[16:20]) == "10.1.2.3"
        assert frames.checksum(packet[:20]) == 0
        if vector in {"ack", "rst", "syn"}:
            assert packet[9] == socket.IPPROTO_TCP
        if vector in {"udp", "dns", "ntp", "ssdp", "memcached"}:
            assert packet[9] == socket.IPPROTO_UDP
        if vector == "ssdp":
            assert struct.unpack("!H", packet[20:22])[0] == 1900


def test_spoof_prefers_explicit_source():
    config = SinkConfig(
        vector="syn",
        target_ip="10.1.2.3",
        port=80,
        source_ip="203.0.113.7",
        spoof=True,
        payload_size=64,
        pool_size=2,
        batch=1,
        seed=1,
    )
    packet = RawSink(config)._build_frame()
    assert socket.inet_ntoa(packet[12:16]) == "203.0.113.7"
    config.source_ip = None
    packet = RawSink(config)._build_frame()
    assert socket.inet_ntoa(packet[12:16]).startswith("10.1.2.")


def test_mmsg_wrapper_and_errors():
    assert SendMMsg.available()
    sender = SendMMsg(4)
    assert sender.count == 4
    assert is_blocking_error(errno.EAGAIN)
    assert not is_blocking_error(errno.ECONNREFUSED)


async def _run_udp(rate: int, workers: int, max_packets: int, duration: float = 5.0) -> tuple[int, int, int]:
    received = 0

    class Protocol(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            nonlocal received
            received += 1

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(Protocol, local_addr=("127.0.0.1", 0))
    port = transport.get_extra_info("sockname")[1]
    session = Session(module="udp_flood", target="127.0.0.1")
    session.start()
    try:
        job = make_job(
            vector="udp",
            target_ip="127.0.0.1",
            port=port,
            rate=rate,
            workers=workers,
            payload_size=64,
            max_packets=max_packets,
            duration=duration,
        )
        result = await run_job(session, job)
        await asyncio.sleep(0.1)
    finally:
        transport.close()
    return int(result.get("attempts", 0)), int(result.get("packets", 0)), received


@pytest.mark.asyncio
async def test_packet_engine_udp_loopback_exact_budget():
    attempts, sent, received = await _run_udp(rate=1000, workers=2, max_packets=40)
    assert attempts == 40
    assert sent == 40
    assert received >= 40


@pytest.mark.asyncio
async def test_packet_engine_udp_rate_is_paced():
    import time

    started = time.monotonic()
    attempts, sent, _received = await _run_udp(rate=200, workers=1, max_packets=1000, duration=0.5)
    elapsed = time.monotonic() - started
    assert attempts == sent
    assert 60 <= attempts <= 140
    assert elapsed >= 0.4


@pytest.mark.asyncio
async def test_packet_engine_udp_fallback_without_sendmmsg(monkeypatch):
    monkeypatch.setattr("engines.packet.mmsg.SendMMsg.available", classmethod(lambda cls: False))
    attempts, sent, received = await _run_udp(rate=1000, workers=1, max_packets=10)
    assert attempts == 10 and sent == 10 and received >= 10


@pytest.mark.asyncio
async def test_worker_rate_paces_aggregate_throughput():
    from engines.http.engine import WorkerRate

    rate = WorkerRate(40)
    count = 0

    async def loop() -> None:
        nonlocal count
        while True:
            await rate.acquire()
            count += 1

    tasks = [asyncio.create_task(loop()) for _ in range(25)]
    try:
        await asyncio.sleep(0.8)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    # 40 RPS for 0.8s is ~32 acquisitions. The old limiter reset its schedule
    # whenever a connection waited more than 250ms, which let this overshoot
    # by ~3.5x.
    assert 15 <= count <= 55, count


@pytest.mark.asyncio
async def test_http_worker_startup_retries_after_stall(monkeypatch, capfd):
    import multiprocessing as mp
    import time

    from engines.http import engine as http_engine
    from engines.http.engine import HttpJob, run_job

    monkeypatch.setattr(http_engine, "HTTP_WORKER_STARTUP_TIMEOUT", 0.05)
    counter = mp.get_context("fork").Value("i", 0)

    def fake_worker(ctx):
        with counter.get_lock():
            counter.value += 1
            current = counter.value
        if current <= ctx.job.workers:
            return
        ctx.ready[ctx.index] = 1
        while not ctx.stop.is_set():
            time.sleep(0.01)

    monkeypatch.setattr(http_engine, "_worker_main", fake_worker)
    session = Session(module="http")
    session.start()
    job = HttpJob(url="http://127.0.0.1:1", rate=10, concurrent=2, workers=2, duration=0.15)
    try:
        result = await asyncio.wait_for(run_job(session, job), timeout=10)
    finally:
        session.stop()
    assert result["ok"] is True
    assert counter.value == 4
    assert "retrying" in capfd.readouterr().out
