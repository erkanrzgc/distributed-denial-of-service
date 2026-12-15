# Changelog

## 1.2.1

### Fixed

- HTTP pacing no longer overshoots at low requested rates. `WorkerRate` used
  to reset its schedule whenever a connection had to wait more than 250 ms,
  which let a 100 RPS run send roughly 3.5x that rate. The limiter now keeps
  its reservation order, and the dashboard holds 100 / 500 / 1000 RPS within
  measurement noise in local tests.

## 1.2.0

### Added

- `ddos dashboard`: a live Textual panel with URL/rate/duration input, sender
  metrics (RPS, p50/p95/p99, status codes, error types), an independent
  target-health probe (`UP`/`SLOW`/`DEGRADED`/`DOWN`), sparklines and a run
  log. Private/lab targets run directly; public targets require
  `--allow-public` plus an in-app authorization switch and are capped at
  500 RPS / 200 connections / 120 s / 50,000 requests. Includes a one-click
  local lab demo.
- `ScenarioRunner.run(..., on_session=...)` lets callers attach to live run
  stats; used by the dashboard and available to other front-ends.

### Fixed

- The HTTP client now treats HTTP/1.0 responses as connection-close unless the
  server advertises `Connection: keep-alive`. Reusing those sockets caused
  parse errors against simple/dev HTTP servers (visible as a ~50% error rate
  in the dashboard demo before the fix).

## 1.1.1

### Fixed

- `TrafficMonitor` now records packet metadata with `getlayer()`; the old
  `Packet.get(IP)` call raised silently, so the traffic log and entropy input
  stayed empty while packet counters advanced.
- `DynamicFirewall` can block/unblock before `run()` (defaults for port,
  thresholds and duration) and honors `block_duration` in non-root simulation
  mode instead of leaking blocked entries forever.
- Interface detection falls back to the hostname/loopback path when
  `ip -j addr` exits non-zero.
- Target profiler matches technology/WAF signatures case-insensitively and
  detects WAF cookies such as `cf_clearance`.

### Changed

- HTTP worker readiness now uses one shared flag per worker. The previous
  lock-free `+=` counter could lose increments when several forked workers
  started at once, so the parent waited forever on workers that were already
  running (the intermittent "http workers failed to start" stall). A one-shot
  retry with a clean process set remains as a safety net, and workers are
  forked after optional imports with a 30 s startup deadline.
- Test suite grew to 196 tests at ~82% coverage, covering alerts, firewall
  rules, network helpers, observer errors, profiler and monitor paths.

## 1.1.0

### Engines

- Replaced the Scapy hot path with a `sendmmsg` packet engine: pre-built frame
  pools, checksum helpers, raw/UDP sinks, worker processes and pacing.
  Single-process lab throughput is ~240k pps; 8 workers reach ~290k UDP pps.
- Added a raw HTTP/1.1 stress engine on uvloop with keep-alive, connection mode,
  worker processes, cache busting, shared latency histogram and HTTP/2 support.
- Real reflection payloads for DNS, NTP, SSDP and memcached, with victim-owned
  DNS suffixes (`--qname`).
- Stateless TCP ACK and RST flood vectors.

### Safety and correctness

- Direct public targets with explicit `--allow-public` and resolved-address
  warnings.
- Every scenario run finalizes (`passed`/`failed`/`aborted`/`denied`), including
  module and observer exceptions.
- Thread-safe event bus with real handler error reporting; fixed PoW solver.
- Real firewall connection blocking, robust MAD anomaly baseline, DataGuard
  detect/block modes, fixed burst shaper and bounded state.
- Streaming reverse proxy with backend timeout, shared observer session and
  optional auto challenge.

### Distributed

- Token-authenticated master/agent control plane with synchronized start,
  budget splitting and aggregate metrics.

### Engineering

- `pyproject.toml`, CI matrix, ruff/mypy/coverage gates, pre-commit, security
  audit and Docker smoke.
- Reproducible benchmark harness, lab nginx/HTTP2 targets, receiver counters.
- Reports use WAL, retention, busy timeout; observer state is bounded.
- 64 tests; proxy, engine, distributed and safety regressions covered.

## 1.0.0

Initial guarded platform: TUI, attack/defense/detection modules, manifests,
observer, approvals and SQLite reports.
