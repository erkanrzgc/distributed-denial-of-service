# Architecture

## Layers

```text
CLI / TUI
  attack modules        defense modules       detection modules
        |                     |                     |
        +-------- core safety gate / scenario runner +
        |                     |                     |
   engines (packet/http)  proxy chain        detection pipeline
        |                     |                     |
  worker processes      event bus + observer   report store (SQLite)
```

## Packet engine

`engines/packet` pre-builds complete IPv4 frames (or UDP payloads) into a ring
buffer. Workers own one socket each and call `sendmmsg(2)` with `MSG_DONTWAIT`;
the parent only aggregates shared counters. Pacing is per worker
(`rate / workers`) with a monotonic deadline. A readiness barrier prevents slow
workers from stealing a share of the run.

Sinks:

- `UDPSink` — connected UDP socket, kernel headers, fastest non-spoofed path.
- `RawSink` — `IPPROTO_RAW` + `IP_HDRINCL`, complete frames, required for
  spoofing and reflection. Checksums are pre-computed.
- A plain `send` fallback exists when `sendmmsg` is unavailable.

Source selection: explicit `--source-ip`, otherwise the kernel-chosen local
address. Reflected traffic always uses the victim as source. In a Docker bridge
the spoof pool is the target's /24 because Docker isolation drops foreign
sources; outside Docker public sources are used.

## HTTP engine

`engines/http` is a raw HTTP/1.1 client on uvloop. One process per worker, one
keep-alive connection set per worker, a shared per-worker rate scheduler, bounded
response parsing and a shared logarithmic latency histogram. Connection mode
reopens TCP per request. HTTP/2 uses httpx with a bounded multiplexed pool.

## Live dashboard

`ddos dashboard` wraps the same HTTP engine and safety gate in a Textual
screen. `ScenarioRunner.run(..., on_session=...)` hands the live `Session` to
the UI, which turns cumulative counters into per-second RPS/p95 samples and
sparklines. A separate canary GET probes the target every second, so the panel
shows reachable/blocked/5xx/timeout states independently of the load
generator's connection pool. Public targets require `--allow-public` plus an
in-app authorization switch and are capped at 500 RPS / 200 connections /
120 s / 50,000 requests.

## Safety gate

`ScenarioRunner` validates the manifest, hard limits, observer readiness,
maintenance window, approval token and closed-topology rules before traffic
starts. Every run is persisted with `preflight` and finalized as
`passed`/`failed`/`aborted`/`denied` even on exceptions or cancellation.

## Observer

The target-side service exposes `/v1/runs/{id}/...`. It correlates `/proc`
protocol counters, open connections, defense observations and detection events.
Response correlation is by run ID header, never by timing guesswork. State is
bounded (1000 runs, one hour TTL).

## Distributed control plane

Agents authenticate with a bearer token, register capacity and long-poll for
work. The master splits rate/request budgets, sets a shared start epoch, polls
cumulative stats and broadcasts stop. The master is not in the data path.

## Invariants

1. No traffic without a resolved target and a satisfied safety assessment.
2. Parent never blocks on per-packet work.
3. A failed worker cannot leave a run in `running`.
4. Reports and approvals are atomic and survive restarts.
5. Claims in the README are backed by a test or benchmark.
