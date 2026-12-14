import asyncio
import time
from datetime import time as dt_time
from typing import Any

import pytest

from core.report_store import ReportStore
from core.scenarios import (
    SafetyGate,
    ScenarioRunner,
    _safe_settings,
    _suite_defaults,
    normalize_scenario,
)
from core.targets import (
    HealthConfig,
    MaintenanceWindow,
    ObserverConfig,
    Target,
    TargetLimits,
    TargetRegistry,
)


def make_target(**overrides) -> Target:
    data: dict[str, Any] = {
        "id": "t",
        "profiles": ["lab"],
        "url": "http://127.0.0.1:9",
        "ips": ["127.0.0.1"],
        "allowed_cidrs": ["127.0.0.0/8"],
        "allowed_vectors": ["http", "udp_flood"],
        "health": HealthConfig(enabled=False),
        "limits": TargetLimits(max_rps=100, max_concurrency=5, max_duration=10, max_packets=100),
    }
    data.update(overrides)
    return Target(**data)


def gate(tmp_path) -> SafetyGate:
    store = ReportStore(tmp_path / "runs.db")
    return SafetyGate(TargetRegistry([make_target()]), store)


def test_normalize_and_safe_settings():
    assert normalize_scenario(" HTTP Flood ") == "http_flood"
    hidden = _safe_settings({"token": "x", "approval": "y", "rate": 10})
    assert hidden == {"token": "***", "approval": "***", "rate": 10}


def test_suite_defaults_respect_limits():
    params = _suite_defaults("http", TargetLimits(max_rps=5, max_concurrency=2, max_duration=3, max_packets=7))
    assert params["rate"] == 5
    assert params["concurrent"] == 2
    assert params["duration"] == 3
    assert params["max_requests"] == 7


def test_gate_allows_basic_lab_run(tmp_path):
    assessment = gate(tmp_path).assess(
        "http", make_target(), "lab", {"rate": 10, "duration": 1}, observer_ready=False, approval=None
    )
    assert assessment.allowed


def test_gate_rejects_missing_duration(tmp_path):
    assessment = gate(tmp_path).assess(
        "http", make_target(), "lab", {"duration": 0}, observer_ready=False, approval=None
    )
    assert not assessment.allowed
    assert any("duration" in error for error in assessment.errors)


def test_gate_rejects_over_limit(tmp_path):
    assessment = gate(tmp_path).assess(
        "http", make_target(), "lab", {"rate": 1000, "duration": 1}, observer_ready=False, approval=None
    )
    assert not assessment.allowed
    assert any("exceeds manifest limit" in error for error in assessment.errors)


def test_gate_requires_observer_and_approval_for_staging(tmp_path):
    target = make_target(
        profiles=["staging"],
        observer=ObserverConfig(url="http://127.0.0.1:9", mtls=False),
    )
    store = ReportStore(tmp_path / "runs.db")
    gate_ = SafetyGate(TargetRegistry([target]), store)
    denied = gate_.assess("http", target, "staging", {"rate": 10, "duration": 1}, observer_ready=False, approval=None)
    assert not denied.allowed
    assert not denied.checks["observer"]
    token = store.issue_approval("t", "staging")
    allowed = gate_.assess("http", target, "staging", {"rate": 10, "duration": 1}, observer_ready=True, approval=token)
    assert allowed.allowed


def test_gate_requires_maintenance_for_active_vectors(tmp_path):
    target = make_target(
        profiles=["staging"],
        observer=ObserverConfig(url="http://127.0.0.1:9", mtls=False),
        allowed_vectors=["udp_flood"],
    )
    store = ReportStore(tmp_path / "runs.db")
    gate_ = SafetyGate(TargetRegistry([target]), store)
    token = store.issue_approval("t", "staging")
    assessment = gate_.assess(
        "udp_flood", target, "staging", {"rate": 10, "duration": 1}, observer_ready=True, approval=token
    )
    assert not assessment.allowed
    assert not assessment.checks["maintenance"]


def test_gate_allows_active_vector_inside_maintenance(tmp_path):
    window = MaintenanceWindow(
        days=["mon", "tue", "wed", "thu", "fri", "sat", "sun"], start_time=dt_time(0, 0), end_time=dt_time(23, 59)
    )
    target = make_target(
        profiles=["staging"],
        observer=ObserverConfig(url="http://127.0.0.1:9", mtls=False),
        allowed_vectors=["udp_flood"],
        maintenance_windows=[window],
    )
    store = ReportStore(tmp_path / "runs.db")
    gate_ = SafetyGate(TargetRegistry([target]), store)
    token = store.issue_approval("t", "staging")
    assessment = gate_.assess(
        "udp_flood", target, "staging", {"rate": 10, "duration": 1}, observer_ready=True, approval=token
    )
    assert assessment.allowed


def test_gate_production_http_outside_maintenance_is_capped(tmp_path):
    target = make_target(
        profiles=["production"],
        observer=ObserverConfig(url="http://127.0.0.1:9", mtls=False),
    )
    store = ReportStore(tmp_path / "runs.db")
    gate_ = SafetyGate(TargetRegistry([target]), store)
    token = store.issue_approval("t", "production")
    denied = gate_.assess(
        "http", target, "production", {"rate": 11, "duration": 1}, observer_ready=True, approval=token
    )
    assert not denied.allowed


def test_gate_requires_closed_topology_reflector(tmp_path):
    target = make_target(
        allowed_vectors=["amplification"],
        closed_topology=True,
        reflectors=["127.0.0.1"],
    )
    store = ReportStore(tmp_path / "runs.db")
    gate_ = SafetyGate(TargetRegistry([target]), store)
    token = None
    assessment = gate_.assess(
        "amplification", target, "lab", {"rate": 10, "duration": 1}, observer_ready=False, approval=token
    )
    assert assessment.allowed
    assert assessment.checks["closed_topology"]


async def _fast_target(tmp_path, handler=None):
    from aiohttp import web

    from tests.test_platform import _start_app

    async def default_handler(request):
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get("/", handler or default_handler)
    runner, url = await _start_app(app)
    target = make_target(
        url=url,
        health=HealthConfig(url=url, interval=0.2),
        limits=TargetLimits(max_rps=1000, max_concurrency=10, max_duration=3, max_packets=100),
    )
    return runner, target


@pytest.mark.asyncio
async def test_runner_denies_without_approval(tmp_path):
    runner, target = await _fast_target(tmp_path)
    target.profiles = ["staging"]
    target.observer = ObserverConfig(url="http://127.0.0.1:9", mtls=False)
    target.allowed_vectors = ["http"]
    store = ReportStore(tmp_path / "runs.db")
    try:
        result = await ScenarioRunner(TargetRegistry([target]), store).run(
            "http", "t", "staging", {"rate": 10, "duration": 1}
        )
    finally:
        await runner.cleanup()
    assert result["status"] == "denied"
    assert result["safety"]["allowed"] is False


@pytest.mark.asyncio
async def test_runner_denies_failed_health_canary(tmp_path):
    runner, target = await _fast_target(tmp_path)
    target.health.url = "http://127.0.0.1:1/health"
    store = ReportStore(tmp_path / "runs.db")
    try:
        result = await ScenarioRunner(TargetRegistry([target]), store).run(
            "http", "t", "lab", {"rate": 10, "duration": 1}
        )
    finally:
        await runner.cleanup()
    assert result["status"] == "denied"
    assert "health canary" in result["abort_reason"]


@pytest.mark.asyncio
async def test_runner_unknown_scenario_finishes_failed(tmp_path):
    runner, target = await _fast_target(tmp_path)
    target.allowed_vectors = ["not-a-scenario"]
    store = ReportStore(tmp_path / "runs.db")
    try:
        result = await ScenarioRunner(TargetRegistry([target]), store).run(
            "not-a-scenario", "t", "lab", {"rate": 10, "duration": 1}
        )
    finally:
        await runner.cleanup()
    assert result["status"] == "failed"
    assert "unknown scenario" in result["abort_reason"]


@pytest.mark.asyncio
async def test_runner_persists_observer_start_failure(tmp_path):
    class FailingObserver:
        def __init__(self, config):
            pass

        async def health(self):
            return {"ok": True}

        async def start_run(self, run_id, metadata):
            from observer.client import ObserverError

            raise ObserverError("start failed")

        async def stop_run(self, run_id):
            return {}

    runner, target = await _fast_target(tmp_path)
    target.observer = ObserverConfig(url="http://127.0.0.1:9", mtls=False)
    store = ReportStore(tmp_path / "runs.db")
    try:
        result = await ScenarioRunner(TargetRegistry([target]), store, observer_factory=FailingObserver).run(
            "http", "t", "lab", {"rate": 10, "duration": 1}
        )
    finally:
        await runner.cleanup()
    assert result["status"] == "denied"
    assert "start failed" in result["abort_reason"]


@pytest.mark.asyncio
async def test_runner_passive_mode_finalizes(tmp_path):
    class PassiveObserver:
        def __init__(self, config):
            pass

        async def health(self):
            return {"ok": True}

        async def start_run(self, run_id, metadata):
            return {}

        async def metrics(self, run_id):
            return {"packets_observed": 1}

        async def stop_run(self, run_id):
            return {"detection_events": [{"observed_at": time.time()}]}

    runner, target = await _fast_target(tmp_path)
    target.observer = ObserverConfig(url="http://127.0.0.1:9", mtls=False)
    target.allowed_vectors = ["passive_detection"]
    store = ReportStore(tmp_path / "runs.db")
    try:
        result = await ScenarioRunner(TargetRegistry([target]), store, observer_factory=PassiveObserver).run(
            "passive_detection", "t", "lab", {"duration": 0.2}
        )
    finally:
        await runner.cleanup()
    assert result["status"] == "passed"
    assert result["metrics"]["duration"] >= 0.1


def test_assertions_error_and_latency():
    target = make_target(limits=TargetLimits(max_p95_ms=10, error_budget_percent=1))
    assertions = ScenarioRunner._assertions("http", target, {"error_rate_percent": 2, "latency_ms": {"p95": 20}}, {})
    assert [item["passed"] for item in assertions] == [False, False]


def test_suite_denied_without_approval(tmp_path):
    target = make_target(profiles=["staging"], observer=ObserverConfig(url="http://127.0.0.1:9", mtls=False))
    runner = ScenarioRunner(TargetRegistry([target]), ReportStore(tmp_path / "db"))
    with pytest.raises(Exception, match="approval"):
        asyncio.run(runner.run_suite("t", "staging"))


@pytest.mark.asyncio
async def test_runner_cancellation_finalizes(tmp_path, monkeypatch):
    from core.engine import BaseModule, registry

    class Slow(BaseModule):
        name = "slow"

        async def run(self, **kwargs):
            await asyncio.sleep(30)

    monkeypatch.setitem(registry.list_attacks(), "http_flood", Slow)
    runner, target = await _fast_target(tmp_path)
    store = ReportStore(tmp_path / "runs.db")
    task = asyncio.create_task(
        ScenarioRunner(TargetRegistry([target]), store).run("http", "t", "lab", {"rate": 10, "duration": 2})
    )
    try:
        await asyncio.sleep(0.3)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    finally:
        await runner.cleanup()
    saved = store.list_runs()[0]
    assert saved["status"] == "aborted", saved.get("abort_reason")
