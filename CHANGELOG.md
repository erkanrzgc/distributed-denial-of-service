# Changelog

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
