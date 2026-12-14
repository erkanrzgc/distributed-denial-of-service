from __future__ import annotations

import argparse
import os
import resource
import ssl
import time
from collections import defaultdict
from typing import Any

from aiohttp import web

MAX_RUNS = 1000
RUN_TTL = 3600.0


class ObserverState:
    def __init__(self) -> None:
        self.runs: dict[str, dict[str, Any]] = {}
        self.started = time.time()
        self._network_start = self._network_bytes()

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        self.evict()
        return self.runs.get(run_id)

    def add_run(self, run_id: str, payload: dict[str, Any]) -> None:
        self.runs[run_id] = payload
        while len(self.runs) > MAX_RUNS:
            oldest = min(self.runs, key=lambda item: self.runs[item]["started_at"])
            self.runs.pop(oldest, None)

    def evict(self) -> None:
        cutoff = time.time() - RUN_TTL
        for run_id in [key for key, value in self.runs.items() if value["started_at"] < cutoff]:
            self.runs.pop(run_id, None)

    @staticmethod
    def _network_bytes() -> tuple[int, int]:
        received = sent = 0
        try:
            with open("/proc/net/dev", encoding="utf-8") as handle:
                for line in handle:
                    if ":" not in line:
                        continue
                    values = line.split(":", 1)[1].split()
                    received += int(values[0])
                    sent += int(values[8])
        except OSError:
            pass
        return received, sent

    def system_metrics(self) -> dict[str, Any]:
        received, sent = self._network_bytes()
        usage = resource.getrusage(resource.RUSAGE_SELF)
        memory_bytes = int(usage.ru_maxrss * (1024 if os.name != "darwin" else 1))
        return {
            "cpu_seconds": usage.ru_utime + usage.ru_stime,
            "memory_bytes": memory_bytes,
            "network_received_bytes": received - self._network_start[0],
            "network_sent_bytes": sent - self._network_start[1],
        }

    @staticmethod
    def protocol_snapshot() -> dict[str, int]:
        counters = {"ip": 0, "tcp": 0, "udp": 0, "icmp": 0}
        try:
            with open("/proc/net/snmp", encoding="utf-8") as handle:
                lines = [line.strip().split() for line in handle if ":" in line]
            for header, values in zip(lines[0::2], lines[1::2], strict=False):
                names = [item.rstrip(":") for item in header]
                data = dict(zip(names[1:], (int(item) for item in values[1:]), strict=False))
                section = names[0].lower()
                if section == "ip":
                    counters["ip"] = data.get("InReceives", 0)
                elif section == "tcp":
                    counters["tcp"] = data.get("InSegs", 0)
                elif section == "udp":
                    counters["udp"] = data.get("InDatagrams", 0)
                elif section == "icmp":
                    counters["icmp"] = data.get("InMsgs", 0)
        except (OSError, ValueError, IndexError):
            pass
        return counters

    @staticmethod
    def open_connections() -> int:
        total = 0
        for source in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                with open(source, encoding="utf-8") as handle:
                    total += sum(1 for line in list(handle)[1:] if len(line.split()) > 3 and line.split()[3] == "01")
            except OSError:
                pass
        return total

    def run_metrics(self, run: dict[str, Any]) -> dict[str, Any]:
        current = self.protocol_snapshot()
        baseline = run.get("protocol_start", {})
        observed_protocols = {
            protocol: max(0, current.get(protocol, 0) - int(baseline.get(protocol, 0)))
            for protocol in ("tcp", "udp", "icmp")
        }
        explicit = dict(run["protocol_counts"])
        protocol_counts = {
            key: max(explicit.get(key, 0), observed_protocols.get(key, 0))
            for key in set(explicit) | set(observed_protocols)
        }
        packet_delta = max(0, current.get("ip", 0) - int(baseline.get("ip", 0)))
        current_open = max(0, self.open_connections() - int(run.get("open_start", 0)))
        run["max_open_connections"] = max(int(run.get("max_open_connections", 0)), current_open)
        if run.get("stopped_at") and run["max_open_connections"] > 0 and not run["connection_durations"]:
            run["connection_durations"].append(max(0.0, float(run["stopped_at"]) - float(run["started_at"])))
        return {
            **_plain(run),
            "packets_observed": max(int(run["packets_observed"]), packet_delta),
            "protocol_counts": protocol_counts,
            "open_connections": current_open,
            "system": self.system_metrics(),
        }


STATE_KEY = web.AppKey("observer_state", ObserverState)


async def health(request: web.Request) -> web.Response:
    state = request.app[STATE_KEY]
    return web.json_response({"ok": True, "uptime": time.time() - state.started, "mtls": request.secure})


def _valid_run_id(run_id: str) -> bool:
    return 4 <= len(run_id) <= 64 and all(char.isalnum() or char in "-_" for char in run_id)


async def start_run(request: web.Request) -> web.Response:
    state = request.app[STATE_KEY]
    run_id = request.match_info["run_id"]
    if not _valid_run_id(run_id):
        raise web.HTTPBadRequest(text="invalid run id")
    metadata = await request.json()
    state.add_run(
        run_id,
        {
            "run_id": run_id,
            "metadata": metadata,
            "started_at": time.time(),
            "stopped_at": None,
            "packets_observed": 0,
            "protocol_counts": defaultdict(int),
            "firewall": defaultdict(int),
            "waf": defaultdict(int),
            "detection_events": [],
            "false_positive_count": 0,
            "open_connections": 0,
            "open_start": state.open_connections(),
            "max_open_connections": 0,
            "connection_durations": [],
            "protocol_start": state.protocol_snapshot(),
        },
    )
    return web.json_response({"ok": True, "run_id": run_id})


async def observe(request: web.Request) -> web.Response:
    state = request.app[STATE_KEY]
    run_id = request.match_info["run_id"]
    run = state.get_run(run_id)
    if run is None:
        raise web.HTTPNotFound(text="unknown run")
    item = await request.json()
    kind = item.get("kind")
    if kind == "packet":
        count = max(0, int(item.get("count", 1)))
        run["packets_observed"] += count
        run["protocol_counts"][str(item.get("protocol", "other")).lower()] += count
    elif kind in {"firewall", "waf"}:
        run[kind][str(item.get("decision", "allow"))] += max(0, int(item.get("count", 1)))
        if item.get("expected") == "clean" and item.get("decision") == "block":
            run["false_positive_count"] += max(0, int(item.get("count", 1)))
    elif kind == "detection":
        run["detection_events"].append({**item, "observed_at": time.time()})
    elif kind == "connection":
        run["open_connections"] = max(0, int(item.get("open", run["open_connections"])))
        if "duration" in item:
            run["connection_durations"].append(float(item["duration"]))
    else:
        raise web.HTTPBadRequest(text="unknown observation kind")
    return web.json_response({"ok": True})


def _plain(value: Any) -> Any:
    if isinstance(value, defaultdict):
        return dict(value)
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return value


async def metrics(request: web.Request) -> web.Response:
    state = request.app[STATE_KEY]
    run = state.get_run(request.match_info["run_id"])
    if run is None:
        raise web.HTTPNotFound(text="unknown run")
    return web.json_response(state.run_metrics(run))


async def stop_run(request: web.Request) -> web.Response:
    state = request.app[STATE_KEY]
    run = state.get_run(request.match_info["run_id"])
    if run is None:
        raise web.HTTPNotFound(text="unknown run")
    run["stopped_at"] = time.time()
    return web.json_response(state.run_metrics(run))


def create_app() -> web.Application:
    app = web.Application(client_max_size=256 * 1024)
    app[STATE_KEY] = ObserverState()
    app.router.add_get("/v1/health", health)
    app.router.add_post("/v1/runs/{run_id}/start", start_run)
    app.router.add_post("/v1/runs/{run_id}/observe", observe)
    app.router.add_get("/v1/runs/{run_id}/metrics", metrics)
    app.router.add_post("/v1/runs/{run_id}/stop", stop_run)
    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="DDoS toolkit target observer")
    parser.add_argument("--listen", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--client-ca")
    parser.add_argument("--insecure-lab", action="store_true")
    args = parser.parse_args()

    ssl_context = None
    if not args.insecure_lab:
        if not all((args.cert, args.key, args.client_ca)):
            parser.error("--cert, --key and --client-ca are required unless --insecure-lab is used")
        ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ssl_context.load_cert_chain(args.cert, args.key)
        ssl_context.load_verify_locations(args.client_ca)
        ssl_context.verify_mode = ssl.CERT_REQUIRED
    web.run_app(create_app(), host=args.listen, port=args.port, ssl_context=ssl_context)


if __name__ == "__main__":
    main()
