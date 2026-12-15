from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import aiohttp

from core.engine import registry
from core.events import event_bus
from core.report_store import ReportStore
from core.session import Session, SessionStatus
from core.targets import Target, TargetLimits, TargetRegistry
from observer.client import ObserverClient, ObserverError

HTTP_SCENARIOS = {"http", "http_flood", "http-flood", "layer7"}
SLOW_SCENARIOS = {"slowloris", "slow_read", "slow-read"}
L3_L4_SCENARIOS = {
    "syn_flood",
    "syn-flood",
    "ack_flood",
    "ack-flood",
    "rst_flood",
    "rst-flood",
    "udp_flood",
    "udp-flood",
    "icmp_flood",
    "icmp-flood",
    "amplification",
}
PASSIVE_SCENARIOS = {"detection", "passive_detection", "passive-detection"}


SCENARIO_MODULES = {
    "http": "http_flood",
    "http-flood": "http_flood",
    "http_flood": "http_flood",
    "layer7": "layer7",
    "slowloris": "slowloris",
    "slow-read": "slow_read",
    "slow_read": "slow_read",
    "syn-flood": "syn_flood",
    "syn_flood": "syn_flood",
    "udp-flood": "udp_flood",
    "udp_flood": "udp_flood",
    "icmp-flood": "icmp_flood",
    "icmp_flood": "icmp_flood",
    "ack-flood": "ack_flood",
    "ack_flood": "ack_flood",
    "rst-flood": "rst_flood",
    "rst_flood": "rst_flood",
    "amplification": "amplification",
}


class ScenarioDenied(RuntimeError):
    pass


@dataclass
class SafetyAssessment:
    checks: dict[str, bool]
    errors: list[str]
    warnings: list[str]

    @property
    def allowed(self) -> bool:
        return not self.errors and all(self.checks.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "checks": self.checks,
            "errors": self.errors,
            "warnings": self.warnings,
        }


class SafetyGate:
    def __init__(self, targets: TargetRegistry, store: ReportStore) -> None:
        self.targets = targets
        self.store = store

    def assess(
        self,
        scenario: str,
        target: Target,
        profile: str,
        params: dict[str, Any],
        *,
        observer_ready: bool,
        approval: str | None,
        approval_checked: bool = False,
    ) -> SafetyAssessment:
        vector = normalize_scenario(scenario)
        validation = self.targets.validate(target.id, profile=profile, vector=vector)
        checks = {
            "manifest": validation.valid,
            "limits": True,
            "observer": True,
            "approval": True,
            "maintenance": True,
            "closed_topology": True,
        }
        errors = list(validation.errors)
        warnings = list(validation.warnings)
        limits = target.limits

        for key, maximum in (
            ("rate", limits.max_rps),
            ("concurrent", limits.max_concurrency),
            ("connections", limits.max_concurrency),
            ("threads", limits.max_concurrency),
            ("duration", limits.max_duration),
            ("max_requests", limits.max_packets),
            ("requests", limits.max_packets),
            ("packet_count", limits.max_packets),
        ):
            value = params.get(key)
            if value is not None and float(value) > float(maximum):
                checks["limits"] = False
                errors.append(f"{key}={value} exceeds manifest limit {maximum}")

        if float(params.get("duration", 0) or 0) <= 0:
            checks["limits"] = False
            errors.append("a finite positive duration is required")

        real_profile = profile in {"staging", "production"}
        if real_profile and (not target.observer or not observer_ready):
            checks["observer"] = False
            errors.append(f"{profile} run requires a reachable observer")

        if (
            real_profile
            and not approval_checked
            and (not approval or not self.store.consume_approval(approval, target.id, profile))
        ):
            checks["approval"] = False
            errors.append("a valid unused approval token is required")

        active = vector in SLOW_SCENARIOS or vector in L3_L4_SCENARIOS
        if real_profile and active and not target.in_maintenance():
            checks["maintenance"] = False
            errors.append("active L3/L4 and slow scenarios require an open maintenance window")

        if profile == "production" and vector in HTTP_SCENARIOS:
            low_impact = min(10, target.limits.max_rps)
            if float(params.get("rate", 1)) > low_impact and not target.in_maintenance():
                checks["maintenance"] = False
                errors.append(f"production HTTP outside maintenance is limited to {low_impact} RPS")

        if vector == "amplification" or bool(params.get("spoof")):
            reflector = params.get("reflector_ip") or params.get("reflector")
            if not reflector and target.reflectors:
                reflector = target.reflectors[0]
            if not target.closed_topology or not reflector or reflector not in target.reflectors:
                checks["closed_topology"] = False
                errors.append("spoof/reflection endpoint is not an owned reflector in the closed topology")

        return SafetyAssessment(checks, errors, warnings)


class ScenarioRunner:
    def __init__(
        self,
        targets: TargetRegistry,
        store: ReportStore | None = None,
        observer_factory: Callable[[Any], Any] = ObserverClient,
    ) -> None:
        self.targets = targets
        self.store = store or ReportStore()
        self.gate = SafetyGate(targets, self.store)
        self.observer_factory = observer_factory
        registry.auto_discover()

    async def run(
        self,
        scenario: str,
        target_id: str,
        profile: str,
        params: dict[str, Any] | None = None,
        *,
        approval: str | None = None,
        approval_checked: bool = False,
        on_session: Callable[[Session], None] | None = None,
    ) -> dict[str, Any]:
        params = dict(params or {})
        target = self.targets.get(target_id)
        vector = normalize_scenario(scenario)
        duration = float(params.get("duration") or min(10.0, target.limits.max_duration))
        params["duration"] = duration
        run_id = uuid.uuid4().hex[:12]
        created_at = time.time()
        result: dict[str, Any] = {
            "run_id": run_id,
            "target_id": target.id,
            "profile": profile,
            "scenario": vector,
            "status": "preflight",
            "pass": False,
            "created_at": created_at,
            "settings": _safe_settings(params),
            "safety": {},
            "metrics": {},
            "observer": {},
            "assertions": [],
            "abort_reason": None,
        }
        self.store.save_run(result)

        observer: ObserverClient | None = None
        try:
            observer_ready = False
            if target.observer:
                try:
                    observer = self.observer_factory(target.observer)
                    health = await observer.health()
                    observer_ready = bool(health.get("ok", True))
                    result["observer"]["health"] = health
                except (ObserverError, OSError, ValueError) as exc:
                    result["observer"]["error"] = str(exc)

            assessment = self.gate.assess(
                vector,
                target,
                profile,
                params,
                observer_ready=observer_ready,
                approval=approval,
                approval_checked=approval_checked,
            )
            result["safety"] = assessment.to_dict()
            if not assessment.allowed:
                result["status"] = "denied"
                result["abort_reason"] = "; ".join(assessment.errors)
                self.store.save_run(result)
                return result

            canary = await self._health_check(target, profile)
            result["safety"]["checks"]["health_canary"] = canary["ok"]
            result["health"] = {"canary": canary, "failures": 0}
            if not canary["ok"]:
                result["status"] = "denied"
                result["abort_reason"] = f"health canary failed: {canary.get('error', 'unhealthy')}"
                self.store.save_run(result)
                return result

            if observer:
                try:
                    await observer.start_run(
                        run_id,
                        {"target_id": target.id, "profile": profile, "scenario": vector, "started_at": time.time()},
                    )
                except ObserverError as exc:
                    result["status"] = "denied"
                    result["abort_reason"] = str(exc)
                    self.store.save_run(result)
                    return result

            if vector in PASSIVE_SCENARIOS:
                return await self._run_passive(result, target, observer, duration)

            module_name = SCENARIO_MODULES.get(vector)
            module_class = registry.get_module(module_name or "", "attack")
            if not module_class:
                result["status"] = "failed"
                result["abort_reason"] = f"unknown scenario: {scenario}"
                self.store.save_run(result)
                return result

            endpoint = target.endpoint_for(profile)
            session = Session(
                session_id=run_id, module=module_name or vector, target=endpoint, mode="scenario", config=params
            )
            if on_session is not None:
                on_session(session)
            module = module_class(session=session, event_bus=event_bus)
            module_params = {key: value for key, value in params.items() if key != "duration"}
            module_params["target"] = endpoint
            module_params.setdefault("verify_tls", True)
            module_params.setdefault("run_id", run_id)
            if vector in HTTP_SCENARIOS:
                headers = dict(module_params.get("headers") or {})
                headers.setdefault("X-DDoS-Run-ID", run_id)
                headers.setdefault("X-DDoS-Expected", "clean")
                module_params["headers"] = headers
            if vector == "amplification":
                endpoint_host = urlparse(endpoint if "://" in endpoint else f"//{endpoint}").hostname
                module_params["spoof_src"] = endpoint_host or endpoint
                reflector = str(
                    module_params.get("reflector_ip") or (target.reflectors[0] if target.reflectors else "")
                )
                if reflector:
                    module_params.setdefault("reflector_ip", reflector)
                    service = module_params.get("service") or target.labels.get("reflector_service", "dns")
                    module_params.setdefault("service", service)
                    labeled_port = target.labels.get(f"reflector_port_{service}")
                    if labeled_port:
                        module_params.setdefault("reflector_port", int(labeled_port))
            result["status"] = "running"
            self.store.save_run(result)
            started = time.monotonic()
            task = asyncio.create_task(module.start(**module_params))
            abort_reason: str | None = None
            health_failures = 0
            next_health = started + target.health.interval
            observer_metrics: dict[str, Any] = {}

            try:
                while not task.done():
                    await asyncio.sleep(min(0.1, target.health.interval))
                    elapsed = time.monotonic() - started
                    if elapsed >= duration:
                        session.stop()
                        break

                    attempts = max(
                        getattr(session.stats, "requests_attempted", 0),
                        session.stats.packets_sent,
                    )
                    if attempts >= 10:
                        error_rate = (session.stats.errors / attempts) * 100
                        if error_rate > target.limits.error_budget_percent:
                            abort_reason = (
                                f"error budget exceeded: {error_rate:.2f}% > {target.limits.error_budget_percent:.2f}%"
                            )
                            session.stop()
                            break
                    histogram = getattr(session, "_latency_hist", None)
                    if histogram and histogram.count >= 10 and histogram.pct(95) > target.limits.max_p95_ms:
                        abort_reason = (
                            f"p95 limit exceeded: {histogram.pct(95):.1f}ms > {target.limits.max_p95_ms:.1f}ms"
                        )
                        session.stop()
                        break

                    if target.health.enabled and time.monotonic() >= next_health:
                        check = await self._health_check(target, profile)
                        health_failures = 0 if check["ok"] else health_failures + 1
                        result["health"]["failures"] = health_failures
                        next_health = time.monotonic() + target.health.interval
                        if health_failures >= 3:
                            abort_reason = "three consecutive health checks failed"
                            session.stop()
                            break

                    if observer and int(elapsed * 2) != int((elapsed - 0.1) * 2):
                        try:
                            observer_metrics = await observer.metrics(run_id)
                        except ObserverError as exc:
                            if target.observer and target.observer.required:
                                abort_reason = str(exc)
                                session.stop()
                                break

                await task
            finally:
                if not task.done():
                    session.stop()
                    try:
                        await asyncio.wait_for(task, timeout=2)
                    except TimeoutError:
                        task.cancel()
                        await asyncio.gather(task, return_exceptions=True)
                if observer:
                    try:
                        observer_metrics = await observer.stop_run(run_id)
                    except ObserverError as exc:
                        result["observer"]["stop_error"] = str(exc)

            result["observer"]["metrics"] = observer_metrics
            result["metrics"] = self._metrics(session, time.monotonic() - started, observer_metrics)
            result["abort_reason"] = abort_reason or session.error_message
            result["assertions"] = self._assertions(vector, target, result["metrics"], observer_metrics)
            passed = (
                not result["abort_reason"]
                and session.status == SessionStatus.COMPLETED
                and all(item["passed"] for item in result["assertions"])
            )
            result["pass"] = passed
            result["status"] = "passed" if passed else ("aborted" if abort_reason else "failed")
            result["completed_at"] = time.time()
            self.store.save_run(result)
            return result

        except asyncio.CancelledError:
            result["status"] = "aborted"
            result["abort_reason"] = "cancelled"
            result["completed_at"] = time.time()
            self.store.save_run(result)
            raise
        except Exception as exc:
            result["status"] = "failed"
            result["abort_reason"] = f"{type(exc).__name__}: {exc}"
            result["completed_at"] = time.time()
            self.store.save_run(result)
            if observer is not None:
                try:
                    await observer.stop_run(run_id)
                except (ObserverError, OSError, ValueError):
                    pass
            return result

    async def run_suite(
        self,
        target_id: str,
        profile: str,
        *,
        approval: str | None = None,
    ) -> dict[str, Any]:
        target = self.targets.get(target_id)
        preapproved = profile == "lab"
        if not preapproved:
            preapproved = self.store.consume_approval(approval or "", target_id, profile)
            if not preapproved:
                raise ScenarioDenied("suite requires a valid unused approval token")
        scenarios = target.allowed_vectors or ["http"]
        runs = []
        for scenario in scenarios:
            params = _suite_defaults(scenario, target.limits)
            runs.append(
                await self.run(
                    scenario,
                    target_id,
                    profile,
                    params,
                    approval_checked=preapproved,
                )
            )
            if runs[-1]["status"] in {"aborted", "denied"}:
                break
        return {
            "target_id": target_id,
            "profile": profile,
            "status": "passed" if runs and all(run["pass"] for run in runs) else "failed",
            "runs": runs,
        }

    async def run_local_service(
        self,
        module_class: type,
        name: str,
        mode: str,
        target: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run a non-traffic legacy defense/detection service with common persistence."""
        run_id = uuid.uuid4().hex[:12]
        created = time.time()
        result = {
            "run_id": run_id,
            "target_id": target,
            "profile": "lab",
            "scenario": name,
            "status": "running",
            "pass": False,
            "created_at": created,
            "settings": _safe_settings(params or {}),
            "safety": {"allowed": True, "checks": {"local_service": True}, "errors": [], "warnings": []},
            "metrics": {},
        }
        self.store.save_run(result)
        session = Session(session_id=run_id, module=name, target=target, mode=mode, config=params or {})
        module = module_class(session=session, event_bus=event_bus)
        await module.start(**(params or {}))
        result["metrics"] = session.to_dict()
        result["pass"] = session.status == SessionStatus.COMPLETED
        result["status"] = "passed" if result["pass"] else "failed"
        result["completed_at"] = time.time()
        result["abort_reason"] = session.error_message
        self.store.save_run(result)
        return result

    async def _run_passive(
        self,
        result: dict[str, Any],
        target: Target,
        observer: ObserverClient | None,
        duration: float,
    ) -> dict[str, Any]:
        started = time.monotonic()
        metrics: dict[str, Any] = {}
        error: str | None = None
        while time.monotonic() - started < duration:
            await asyncio.sleep(min(0.5, duration))
            if observer:
                try:
                    metrics = await observer.metrics(result["run_id"])
                except (ObserverError, OSError, ValueError) as exc:
                    error = str(exc)
                    break
        if observer:
            try:
                metrics = await observer.stop_run(result["run_id"])
            except (ObserverError, OSError, ValueError) as exc:
                error = error or str(exc)
        result["observer"]["metrics"] = metrics
        result["metrics"] = {"duration": time.monotonic() - started}
        result["assertions"] = [{"name": "observer_connected", "passed": observer is not None}]
        result["pass"] = all(item["passed"] for item in result["assertions"]) and error is None
        result["status"] = "passed" if result["pass"] else "failed"
        result["abort_reason"] = error
        result["completed_at"] = time.time()
        self.store.save_run(result)
        return result

    async def _health_check(self, target: Target, profile: str) -> dict[str, Any]:
        if not target.health.enabled:
            return {"ok": True, "skipped": True}
        endpoint = target.health.url or target.endpoint_for(profile)
        if not endpoint.startswith(("http://", "https://")):
            return {"ok": True, "skipped": True, "reason": "non-http target"}
        started = time.monotonic()
        try:
            timeout = aiohttp.ClientTimeout(total=target.health.timeout)
            async with (
                aiohttp.ClientSession(timeout=timeout) as session,
                session.get(endpoint, allow_redirects=False) as response,
            ):
                await response.read()
                return {
                    "ok": response.status in target.health.expected_statuses,
                    "status": response.status,
                    "latency_ms": (time.monotonic() - started) * 1000,
                }
        except (TimeoutError, aiohttp.ClientError) as exc:
            return {"ok": False, "error": type(exc).__name__}

    @staticmethod
    def _metrics(session: Session, duration: float, observer_metrics: dict[str, Any]) -> dict[str, Any]:
        attempts = max(getattr(session.stats, "requests_attempted", 0), session.stats.packets_sent)
        errors = session.stats.errors
        histogram = getattr(session, "_latency_hist", None)
        latency = histogram.stats() if histogram and histogram.count else {}
        observed = int(observer_metrics.get("packets_observed", 0) or 0)
        passed = session.stats.passed_count
        blocked = session.stats.blocked_count
        return {
            "duration": duration,
            "requests_attempted": attempts,
            "packets_local_sent": getattr(session.stats, "packets_local_sent", session.stats.packets_sent),
            "packets_observed": observed,
            "bytes_sent": session.stats.bytes_sent,
            "bytes_received": session.stats.bytes_received,
            "errors": errors,
            "error_rate_percent": (errors / attempts * 100) if attempts else 0.0,
            "achieved_rps": attempts / duration if duration > 0 else 0.0,
            "packet_loss_percent": ((attempts - observed) / attempts * 100) if attempts else None,
            "block_rate_percent": (blocked / (passed + blocked) * 100) if passed + blocked else 0.0,
            "false_positive_count": int(observer_metrics.get("false_positive_count", 0) or 0),
            "time_to_detect": _time_to_detect(observer_metrics),
            "latency_ms": latency,
            "status_codes": dict(getattr(session, "_status_codes", session.stats.status_codes)),
            "error_types": dict(getattr(session, "_error_types", session.stats.error_types)),
        }

    @staticmethod
    def _assertions(
        scenario: str,
        target: Target,
        metrics: dict[str, Any],
        observer_metrics: dict[str, Any],
    ) -> list[dict[str, Any]]:
        assertions = [
            {
                "name": "error_budget",
                "passed": metrics["error_rate_percent"] <= target.limits.error_budget_percent,
                "actual": metrics["error_rate_percent"],
                "expected_max": target.limits.error_budget_percent,
            },
            {
                "name": "p95_latency",
                "passed": metrics["latency_ms"].get("p95", 0) <= target.limits.max_p95_ms,
                "actual": metrics["latency_ms"].get("p95", 0),
                "expected_max": target.limits.max_p95_ms,
            },
        ]
        if scenario in L3_L4_SCENARIOS and target.observer:
            sent = metrics["packets_local_sent"]
            observed = metrics["packets_observed"]
            ratio = observed / sent if sent else 0.0
            assertions.append(
                {"name": "observer_packet_ratio", "passed": ratio >= 0.95, "actual": ratio, "expected_min": 0.95}
            )
        if scenario in SLOW_SCENARIOS and target.observer:
            maximum_open = int(observer_metrics.get("max_open_connections", 0) or 0)
            durations = observer_metrics.get("connection_durations") or []
            longest = max((float(value) for value in durations), default=0.0)
            assertions.append(
                {
                    "name": "observer_slow_connection",
                    "passed": maximum_open > 0 and longest > 0,
                    "max_open_connections": maximum_open,
                    "longest_duration": longest,
                }
            )
        if scenario in {"detection", "passive_detection", "passive-detection"}:
            ttd = _time_to_detect(observer_metrics)
            assertions.append(
                {"name": "time_to_detect", "passed": ttd is not None and ttd <= 2.0, "actual": ttd, "expected_max": 2.0}
            )
        return assertions


def normalize_scenario(name: str) -> str:
    return name.strip().lower().replace(" ", "_")


def _time_to_detect(metrics: dict[str, Any]) -> float | None:
    started = metrics.get("started_at")
    events = metrics.get("detection_events") or []
    if not started or not events:
        return None
    observed = events[0].get("observed_at")
    return max(0.0, float(observed) - float(started)) if observed else None


def _safe_settings(params: dict[str, Any]) -> dict[str, Any]:
    hidden = {"password", "token", "secret", "client_key", "approval"}
    return {key: ("***" if key.lower() in hidden else value) for key, value in params.items()}


def _suite_defaults(scenario: str, limits: TargetLimits) -> dict[str, Any]:
    base: dict[str, Any] = {
        "duration": min(5.0, limits.max_duration),
        "rate": min(10, limits.max_rps),
        "concurrent": min(5, limits.max_concurrency),
        "connections": min(5, limits.max_concurrency),
        "threads": min(2, limits.max_concurrency),
        "max_requests": min(50, limits.max_packets),
    }
    if normalize_scenario(scenario) in PASSIVE_SCENARIOS:
        return {"duration": base["duration"]}
    if normalize_scenario(scenario) in {"slow_read", "slow-read"}:
        base.update({"path": "/large", "read_delay": 0.25, "chunk_size": 1024})
    return base
