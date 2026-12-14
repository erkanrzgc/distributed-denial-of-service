from __future__ import annotations

import ipaddress
import os
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DEFAULT_TARGETS_FILE = Path("targets.yaml")


class TargetLimits(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_rps: int = Field(default=100, ge=1)
    max_concurrency: int = Field(default=20, ge=1)
    max_duration: float = Field(default=30.0, gt=0)
    max_packets: int = Field(default=10_000, ge=1)
    max_p95_ms: float = Field(default=2_000.0, gt=0)
    error_budget_percent: float = Field(default=5.0, ge=0, le=100)


class HealthConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    url: str | None = None
    timeout: float = Field(default=3.0, gt=0, le=30)
    interval: float = Field(default=1.0, gt=0)
    expected_statuses: list[int] = Field(default_factory=lambda: list(range(200, 400)))


class ObserverConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str
    required: bool = True
    mtls: bool = True
    ca_cert: str | None = None
    client_cert: str | None = None
    client_key: str | None = None
    server_name: str | None = None
    timeout: float = Field(default=3.0, gt=0, le=30)

    @field_validator("url")
    @classmethod
    def observer_url(cls, value: str) -> str:
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("observer url must be http(s)")
        return value.rstrip("/")

    @model_validator(mode="after")
    def validate_mtls(self) -> ObserverConfig:
        # Plain HTTP is accepted only for an isolated lab observer.
        if self.mtls and self.url.startswith("https://"):
            missing = [
                name
                for name, value in (
                    ("ca_cert", self.ca_cert),
                    ("client_cert", self.client_cert),
                    ("client_key", self.client_key),
                )
                if not value
            ]
            if missing:
                raise ValueError(f"mTLS observer is missing: {', '.join(missing)}")
        return self


class MaintenanceWindow(BaseModel):
    """One absolute or recurring maintenance window.

    Absolute windows use ISO-8601 ``start`` and ``end``. Recurring windows use
    ``days`` (mon..sun), ``start_time``, ``end_time`` and an IANA timezone.
    """

    model_config = ConfigDict(extra="forbid")

    start: datetime | None = None
    end: datetime | None = None
    days: list[str] = Field(default_factory=list)
    start_time: time | None = None
    end_time: time | None = None
    timezone: str = "UTC"

    @model_validator(mode="after")
    def complete_window(self) -> MaintenanceWindow:
        absolute = self.start is not None or self.end is not None
        recurring = bool(self.days) or self.start_time is not None or self.end_time is not None
        if absolute and (self.start is None or self.end is None):
            raise ValueError("absolute maintenance window needs start and end")
        if recurring and (not self.days or self.start_time is None or self.end_time is None):
            raise ValueError("recurring maintenance window needs days, start_time and end_time")
        if not absolute and not recurring:
            raise ValueError("maintenance window is empty")
        ZoneInfo(self.timezone)
        return self

    def contains(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(UTC)
        if self.start and self.end:
            start = self.start if self.start.tzinfo else self.start.replace(tzinfo=UTC)
            end = self.end if self.end.tzinfo else self.end.replace(tzinfo=UTC)
            return start <= now.astimezone(start.tzinfo) <= end

        local = now.astimezone(ZoneInfo(self.timezone))
        allowed_days = {day[:3].lower() for day in self.days}
        if local.strftime("%a").lower() not in allowed_days:
            return False
        current = local.timetz().replace(tzinfo=None)
        assert self.start_time is not None and self.end_time is not None
        if self.start_time <= self.end_time:
            return self.start_time <= current <= self.end_time
        return current >= self.start_time or current <= self.end_time


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    id: str
    profiles: list[str] = Field(default_factory=lambda: ["lab"])
    url: str | None = None
    endpoints: dict[str, str] = Field(default_factory=dict)
    domains: list[str] = Field(default_factory=list)
    ip_addresses: list[str] = Field(default_factory=list, alias="ips")
    allowed_cidrs: list[str]
    allowed_vectors: list[str] = Field(default_factory=list)
    observer: ObserverConfig | None = None
    health: HealthConfig = Field(default_factory=HealthConfig)
    limits: TargetLimits = Field(default_factory=TargetLimits)
    maintenance_windows: list[MaintenanceWindow] = Field(default_factory=list)
    reflectors: list[str] = Field(default_factory=list)
    closed_topology: bool = False
    labels: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def accept_manifest_shorthand(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        data = dict(value)
        if "profile" in data and "profiles" not in data:
            profile = data.pop("profile")
            data["profiles"] = profile if isinstance(profile, list) else [profile]
        if "domain" in data and "domains" not in data:
            domain = data.pop("domain")
            data["domains"] = domain if isinstance(domain, list) else [domain]
        if "ip" in data and "ips" not in data and "ip_addresses" not in data:
            ip = data.pop("ip")
            data["ips"] = ip if isinstance(ip, list) else [ip]
        if "allowed_scenarios" in data and "allowed_vectors" not in data:
            data["allowed_vectors"] = data.pop("allowed_scenarios")
        if isinstance(data.get("observer"), str):
            data["observer"] = {"url": data["observer"]}
        limit_keys = {
            "max_rps",
            "max_concurrency",
            "max_duration",
            "max_packets",
            "max_p95_ms",
            "error_budget_percent",
        }
        inline_limits = {key: data.pop(key) for key in list(data) if key in limit_keys}
        if inline_limits:
            data["limits"] = {**data.get("limits", {}), **inline_limits}
        return data

    @field_validator("profiles")
    @classmethod
    def profiles_known(cls, values: list[str]) -> list[str]:
        normalized = [v.lower() for v in values]
        unknown = set(normalized) - {"lab", "staging", "production"}
        if unknown:
            raise ValueError(f"unknown profiles: {', '.join(sorted(unknown))}")
        return normalized

    @field_validator("allowed_cidrs")
    @classmethod
    def cidrs_valid(cls, values: list[str]) -> list[str]:
        if not values:
            raise ValueError("at least one allowed CIDR is required")
        for value in values:
            ipaddress.ip_network(value, strict=False)
        return values

    @model_validator(mode="after")
    def has_endpoint(self) -> Target:
        if not self.url and not self.endpoints and not self.domains and not self.ip_addresses:
            raise ValueError("target must define url, endpoint, domain, or IP")
        for profile, endpoint in self.endpoints.items():
            if profile not in {"lab", "staging", "production"}:
                raise ValueError(f"unknown endpoint profile: {profile}")
            self._validate_endpoint(endpoint)
        if self.url:
            self._validate_endpoint(self.url)
        return self

    @staticmethod
    def _validate_endpoint(endpoint: str) -> None:
        parsed = urlparse(endpoint if "://" in endpoint else f"//{endpoint}")
        if not parsed.hostname:
            raise ValueError(f"invalid target endpoint: {endpoint}")

    def endpoint_for(self, profile: str) -> str:
        endpoint = self.endpoints.get(profile) or self.url
        if endpoint:
            return endpoint
        if self.domains:
            return self.domains[0]
        return self.ip_addresses[0]

    def in_maintenance(self, now: datetime | None = None) -> bool:
        return any(window.contains(now) for window in self.maintenance_windows)

    def permits_address(self, address: str) -> bool:
        ip = ipaddress.ip_address(address)
        return any(ip in ipaddress.ip_network(cidr, strict=False) for cidr in self.allowed_cidrs)


@dataclass
class ValidationResult:
    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    resolved_addresses: list[str] = field(default_factory=list)

    def require_valid(self) -> None:
        if not self.valid:
            raise TargetValidationError("; ".join(self.errors))


class TargetValidationError(ValueError):
    pass


Resolver = Callable[[str], Iterable[str]]


def _resolve(host: str) -> Iterable[str]:
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        return sorted({str(item[4][0]) for item in socket.getaddrinfo(host, None, socket.AF_UNSPEC)})


class TargetRegistry:
    def __init__(self, targets: Iterable[Target], source: Path | None = None) -> None:
        items = list(targets)
        self.targets = {target.id: target for target in items}
        if len(self.targets) != len(items):
            raise TargetValidationError("duplicate target id")
        self.source = source

    @classmethod
    def load(cls, path: str | Path | None = None) -> TargetRegistry:
        source = Path(path) if path else Path(os.environ.get("DDOS_TARGETS_FILE", DEFAULT_TARGETS_FILE))
        if not source.exists():
            raise TargetValidationError(f"target manifest not found: {source}")
        raw = yaml.safe_load(source.read_text()) or {}
        entries = raw.get("targets", raw) if isinstance(raw, dict) else raw
        targets: list[Target] = []
        if isinstance(entries, dict):
            for target_id, data in entries.items():
                if not isinstance(data, dict):
                    raise TargetValidationError(f"target {target_id} must be an object")
                targets.append(Target(id=str(target_id), **data))
        elif isinstance(entries, list):
            targets = [Target(**item) for item in entries]
        else:
            raise TargetValidationError("targets must be a mapping or list")
        return cls(targets, source=source)

    def get(self, target_id: str) -> Target:
        try:
            return self.targets[target_id]
        except KeyError as exc:
            raise TargetValidationError(f"unknown target: {target_id}") from exc

    def validate(
        self,
        target_id: str,
        profile: str | None = None,
        vector: str | None = None,
        resolver: Resolver = _resolve,
        now: datetime | None = None,
    ) -> ValidationResult:
        target = self.get(target_id)
        errors: list[str] = []
        warnings: list[str] = []
        resolved: set[str] = set()
        selected_profile = (profile or target.profiles[0]).lower()

        if selected_profile not in target.profiles:
            errors.append(f"profile {selected_profile} is not enabled for {target.id}")
        allowed_vectors = {item.replace("-", "_") for item in target.allowed_vectors}
        selected_vector = vector.replace("-", "_") if vector else None
        if selected_vector and allowed_vectors and selected_vector not in allowed_vectors:
            errors.append(f"vector {vector} is not allowed for {target.id}")

        endpoint = target.endpoint_for(selected_profile)
        parsed = urlparse(endpoint if "://" in endpoint else f"//{endpoint}")
        host = parsed.hostname
        if not host:
            errors.append(f"endpoint has no hostname: {endpoint}")
        else:
            declared_hosts = set(target.domains) | set(target.ip_addresses)
            if declared_hosts and host not in declared_hosts:
                errors.append(f"endpoint host {host} is not declared in domains/ips")
            try:
                addresses = list(resolver(host))
                if not addresses:
                    errors.append(f"{host} did not resolve to an address")
                for address in addresses:
                    resolved.add(address)
                    if not target.permits_address(address):
                        errors.append(f"resolved address {address} is outside allowed CIDRs")
            except (OSError, ValueError) as exc:
                errors.append(f"cannot resolve {host}: {exc}")

        if selected_profile != "lab" and not target.observer:
            errors.append(f"{selected_profile} target requires an observer")
        if selected_profile == "production" and not target.maintenance_windows:
            warnings.append("production has no maintenance window; active scenarios will be denied")
        elif target.maintenance_windows and not target.in_maintenance(now):
            warnings.append("target is currently outside its maintenance window")

        if vector in {"amplification", "spoof"}:
            if not target.closed_topology:
                errors.append("spoof/reflection requires a declared closed topology")
            if not target.reflectors:
                errors.append("closed topology has no owned reflector")
            for reflector in target.reflectors:
                parsed_reflector = urlparse(reflector if "://" in reflector else f"//{reflector}")
                reflector_host = parsed_reflector.hostname
                if not reflector_host:
                    errors.append(f"invalid reflector: {reflector}")
                    continue
                try:
                    reflector_addresses = list(resolver(reflector_host))
                    if not reflector_addresses:
                        errors.append(f"reflector {reflector_host} did not resolve")
                    for address in reflector_addresses:
                        if not target.permits_address(address):
                            errors.append(f"reflector address {address} is outside allowed CIDRs")
                except (OSError, ValueError) as exc:
                    errors.append(f"cannot resolve reflector {reflector_host}: {exc}")

        return ValidationResult(not errors, errors, warnings, sorted(resolved))


def make_ephemeral_lab_target(
    target_id: str, endpoint: str, limits: TargetLimits, *, allow_public: bool = False
) -> Target:
    """Create a guarded compatibility target for direct commands.

    Private/lab addresses are always accepted. Public addresses require an
    explicit opt-in (``--allow-public`` or a manifest).
    """
    parsed = urlparse(endpoint if "://" in endpoint else f"//{endpoint}")
    host = parsed.hostname or endpoint
    addresses = list(_resolve(host))
    if not addresses:
        raise TargetValidationError(f"cannot resolve {host}")
    networks: list[str] = []
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not (ip.is_private or ip.is_loopback or ip.is_link_local):
            if not allow_public:
                raise TargetValidationError(
                    f"{host} resolves to public {address}; pass --allow-public or declare it in targets.yaml"
                )
        networks.append(f"{address}/{32 if ip.version == 4 else 128}")
    return Target(
        id=target_id,
        profiles=["lab"],
        url=endpoint,
        domains=[] if _is_ip(host) else [host],
        ips=[host] if _is_ip(host) else [],
        allowed_cidrs=networks,
        allowed_vectors=[],
        limits=limits,
        health=HealthConfig(enabled=False),
    )


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
