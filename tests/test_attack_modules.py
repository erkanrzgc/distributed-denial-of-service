from typing import Any

import pytest

from attack import ack_flood, amplification, icmp_flood, rst_flood, syn_flood, udp_flood
from core.session import Session


@pytest.fixture
def recorder(monkeypatch):
    jobs = []

    async def fake_run(session, job):
        jobs.append(job)
        session.stats.requests_attempted = 1
        session.stats.packets_sent = 1

    for module in (ack_flood, amplification, icmp_flood, rst_flood, syn_flood, udp_flood):
        monkeypatch.setattr(module, "run_job", fake_run)
    return jobs


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("module", "vector", "kwargs"),
    [
        (ack_flood, "ack", {"target": "127.0.0.1", "port": 80}),
        (rst_flood, "rst", {"target": "127.0.0.1", "port": 80}),
        (syn_flood, "syn", {"target": "127.0.0.1", "port": 443}),
        (udp_flood, "udp", {"target": "127.0.0.1", "port": 53}),
        (icmp_flood, "icmp", {"target": "127.0.0.1"}),
    ],
)
async def test_tcp_udp_modules_build_jobs(recorder, module, vector, kwargs):
    cls: type[Any] = {
        "ack": ack_flood.ACKFloodAttack,
        "rst": rst_flood.RSTFloodAttack,
        "syn": syn_flood.SYNFloodAttack,
        "udp": udp_flood.UDPFloodAttack,
        "icmp": icmp_flood.ICMPFloodAttack,
    }[vector]
    await cls(Session(module=vector), None).start(rate=100, threads=1, **kwargs)
    assert recorder[-1].vector == vector
    assert recorder[-1].target_ip == "127.0.0.1"


@pytest.mark.asyncio
async def test_icmp_spoof_requires_source(recorder):
    session = Session(module="icmp")
    await icmp_flood.ICMPFloodAttack(session, None).start(target="127.0.0.1", spoof=True)
    assert "source_ip" in (session.error_message or "")


@pytest.mark.asyncio
async def test_amplification_uses_victim_as_source(recorder, monkeypatch):
    monkeypatch.setattr(amplification, "resolve_ipv4", lambda host: "10.0.0.9" if host == "victim.test" else "10.0.0.5")
    await amplification.AmplificationAttack(Session(module="dns"), None).start(
        target="victim.test", reflector_ip="reflector.test", service="dns", rate=10, threads=1
    )
    job = recorder[-1]
    assert job.vector == "dns"
    assert job.target_ip == "10.0.0.5"
    assert job.source_ip == "10.0.0.9"
    assert job.spoof is True
    assert job.port == 53


@pytest.mark.asyncio
async def test_amplification_rejects_bad_service(recorder):
    session = Session(module="amp")
    await amplification.AmplificationAttack(session, None).start(
        target="victim", reflector_ip="10.0.0.5", service="bogus"
    )
    assert "unsupported" in (session.error_message or "")


@pytest.mark.asyncio
async def test_amplification_requires_reflector_and_victim():
    session = Session(module="amp")
    await amplification.AmplificationAttack(session, None).start(service="dns")
    assert "reflector" in (session.error_message or "")

    session = Session(module="amp")
    await amplification.AmplificationAttack(session, None).start(reflector_ip="10.0.0.5", service="dns")
    assert "victim" in (session.error_message or "")
