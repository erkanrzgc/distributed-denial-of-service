import asyncio
import time

import pytest
from aiohttp import web

from core.session import Session
from defense.challenge import ChallengeDefender
from defense.decision import RequestContext
from defense.rate_limiter import RateLimiter, SlidingWindow, TokenBucket
from utils.crypto import solve_pow


def context(ip: str = "10.0.0.1", headers=None, metadata=None) -> RequestContext:
    return RequestContext(ip, "GET", "/", headers=headers or {}, metadata=metadata or {})


def test_token_bucket_refills():
    bucket = TokenBucket(rate=1000, capacity=2)
    assert bucket.consume()
    assert bucket.consume()
    assert not bucket.consume()
    time.sleep(0.01)
    assert bucket.consume()


def test_sliding_window_cleanup():
    window = SlidingWindow(max_requests=1, window_secs=0.01)
    assert window.allow("a")
    assert not window.allow("a")
    time.sleep(0.02)
    window.cleanup()
    assert window.allow("a")


def test_challenge_roundtrip():
    defender = ChallengeDefender(Session(), None)
    assert defender.decide(context()).allowed
    denied = defender.decide(context(metadata={"challenge_required": True}))
    assert denied.status == 401
    challenge = defender._pending_challenges["10.0.0.1"]
    solution = solve_pow(challenge)
    assert solution is not None
    allowed = defender.decide(
        context(headers={"X-DDoS-Challenge-Solution": solution}, metadata={"challenge_required": True})
    )
    assert allowed.allowed
    assert defender.is_verified("10.0.0.1")
    assert defender.get_stats()["challenges_passed"] == 1


def test_rate_limiter_decide_and_unblock():
    limiter = RateLimiter(Session(), None)
    limiter.configure(max_rate=1, window_secs=0.01, block_duration=0.01)
    assert limiter.decide(context()).allowed
    blocked = limiter.decide(context())
    assert blocked.status == 429
    time.sleep(0.02)
    limiter._unblock("10.0.0.1")
    assert limiter.decide(context()).allowed


@pytest.mark.asyncio
async def test_proxy_data_guard_block_and_backend_error():
    from defense.reverse_proxy import ReverseProxy
    from tests.test_platform import _free_port, _start_app, _wait_port

    async def backend(request):
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_post("/", backend)
    server, url = await _start_app(app)

    session = Session(module="reverse_proxy")
    proxy = ReverseProxy(session, None)
    port = _free_port()
    task = asyncio.create_task(
        proxy.run(listen=f"127.0.0.1:{port}", backend=url, rate_limit=10_000, data_guard_mode="block")
    )
    try:
        await _wait_port(port)
        async with aiohttp.ClientSession() as client:
            response = await client.post(f"http://127.0.0.1:{port}/", data="mail: a@b.com")
            assert response.status == 400
    finally:
        session.stop()
        await asyncio.wait_for(task, timeout=5)
        await server.cleanup()

    session = Session(module="reverse_proxy")
    proxy = ReverseProxy(session, None)
    port = _free_port()
    task = asyncio.create_task(proxy.run(listen=f"127.0.0.1:{port}", backend="http://127.0.0.1:1"))
    try:
        await _wait_port(port)
        async with aiohttp.ClientSession() as client:
            response = await client.get(f"http://127.0.0.1:{port}/")
            assert response.status == 502
    finally:
        session.stop()
        await asyncio.wait_for(task, timeout=5)


@pytest.mark.asyncio
async def test_proxy_throttle_delays_but_allows():
    from defense.reverse_proxy import ReverseProxy
    from tests.test_platform import _free_port, _start_app, _wait_port

    async def backend(request):
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get("/", backend)
    server, url = await _start_app(app)
    session = Session(module="reverse_proxy")
    proxy = ReverseProxy(session, None)
    port = _free_port()
    task = asyncio.create_task(
        proxy.run(
            listen=f"127.0.0.1:{port}",
            backend=url,
            rate_limit=10_000,
            burst_threshold=1,
            throttle_delay=0.01,
        )
    )
    try:
        await _wait_port(port)
        async with aiohttp.ClientSession() as client:
            for _ in range(3):
                assert (await client.get(f"http://127.0.0.1:{port}/")).status == 200
    finally:
        session.stop()
        await asyncio.wait_for(task, timeout=5)
        await server.cleanup()
    assert proxy.get_stats()["throttled"] > 0


import aiohttp  # noqa: E402


def test_traffic_shaper_burst_and_prune():
    from defense.decision import DecisionAction
    from defense.traffic_shaper import TrafficShaper

    shaper = TrafficShaper(Session(), None)
    shaper._burst_threshold = 5
    for _ in range(6):
        result = shaper.record_traffic("1.1.1.1", 100)
    assert result["action"] == "throttle"
    assert shaper.decide(context()).action == DecisionAction.THROTTLE
    shaper._ip_ttl = 0
    shaper._prune(time.monotonic())
    assert shaper.get_stats()["tracked_ips"] == 0


def test_challenge_cleanup_expired():
    defender = ChallengeDefender(Session(), None)
    defender.challenge_ip("2.2.2.2")
    defender._pending_challenges["2.2.2.2"].created_at -= 999
    defender._verified_ips["3.3.3.3"] = 0
    defender._cleanup_expired()
    assert "2.2.2.2" not in defender._pending_challenges
    assert "3.3.3.3" not in defender._verified_ips


@pytest.mark.asyncio
async def test_proxy_auto_challenge_roundtrip():
    from defense.reverse_proxy import ReverseProxy
    from tests.test_platform import _free_port, _start_app, _wait_port
    from utils.crypto import ProofOfWorkChallenge, solve_pow

    async def backend(request):
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get("/", backend)
    server, url = await _start_app(app)
    session = Session(module="reverse_proxy")
    proxy = ReverseProxy(session, None)
    port = _free_port()
    task = asyncio.create_task(
        proxy.run(
            listen=f"127.0.0.1:{port}",
            backend=url,
            rate_limit=10_000,
            challenge_enabled=True,
            challenge_mode="auto",
        )
    )
    try:
        await _wait_port(port)
        async with aiohttp.ClientSession() as client:
            denied = await client.get(f"http://127.0.0.1:{port}/")
            assert denied.status == 401
            payload = await denied.json()
            challenge = ProofOfWorkChallenge(
                challenge=payload["challenge"], difficulty=payload["difficulty"], created_at=time.time()
            )
            solution = solve_pow(challenge)
            assert solution is not None
            allowed = await client.get(f"http://127.0.0.1:{port}/", headers={"X-DDoS-Challenge-Solution": solution})
            assert allowed.status == 200
    finally:
        session.stop()
        await asyncio.wait_for(task, timeout=5)
        await server.cleanup()
    assert proxy.get_stats()["challenged"] >= 1
