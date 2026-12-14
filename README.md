# distributed-denial-of-service

[![Python](https://img.shields.io/badge/python-3.11+-blue?logo=python)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-53%2F53-brightgreen)](tests/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![TUI](https://img.shields.io/badge/TUI-Textual-purple?logo=textual)](https://textual.textualize.io/)
[![Platform](https://img.shields.io/badge/platform-linux-lightgrey)]()

**Context-aware, observer-verified stress and defensive security testing.**

> **Warning**: This tool is for **educational purposes and authorized testing only**. Unauthorized use is illegal. Read the [disclaimer](DISCLAIMER.md).

## Quick Start

```bash
git clone https://github.com/erkanrzgc/distributed-denial-of-service.git
cd distributed-denial-of-service
pip install -r requirements.txt
python3 ddos.py
```

### CLI Mode

```bash
# Copy the example and define only targets you own or are authorized to test
cp targets.example.yaml targets.yaml

# Validate DNS resolution, CIDR ownership, profile, observer and limits
python3 ddos.py --no-tui target validate isolated-lab-web --profile lab
python3 ddos.py --no-tui doctor

# Run one guarded scenario and persist its pass/fail report
python3 ddos.py --no-tui scenario run http \
  --target isolated-lab-web --profile lab --rate 20 \
  --concurrent 5 --duration 5s --requests 100

# Run every scenario explicitly allowed by the target manifest
python3 ddos.py --no-tui suite run all --target isolated-lab-web

# View or export the durable SQLite-backed report
python3 ddos.py --no-tui report show RUN_ID
python3 ddos.py --no-tui report export RUN_ID --format html

# Defense — reverse proxy with built-in WAF
python3 ddos.py --no-tui defend proxy --listen :8080 --backend http://app:3000

# Detection — live traffic monitor
python3 ddos.py --no-tui detect monitor --interface eth0
```

## Features

- **TUI Dashboard** — Full terminal interface with mouse + keyboard navigation, live stats, 4 themes (dark, light, neon, matrix)
- **8 Attack Vectors** — HTTP flood, SYN flood, UDP flood, Slowloris, Slow Read, Layer 7 simulation, ICMP flood, DNS/NTP amplification
- **7 Defense Modules** — Async reverse proxy with embedded WAF, sliding-window rate limiter, iptables/nftables firewall, proof-of-work challenge-response, burst-detection traffic shaper, multi-pattern WAF scanner, PII/entropy data guard
- **5 Detection Modules** — Real-time packet capture, baseline anomaly detection, Shannon entropy analysis, attack fingerprint tracking, webhook/email/Slack alert dispatch
- **Stress Testing** — Latency percentiles (p50/p95/p99), ramp-up mode, HTTP status code breakdown, error classification, request-count termination
- **Guarded Target Profiles** — `lab`, `staging`, and `production` manifests with DNS/CIDR allowlists, maintenance windows, per-vector limits, health canaries, error budgets, and single-use approvals
- **Observer Verification** — mTLS target observer correlates packet/protocol counts, defense decisions, system usage, connection duration, and detection events by run ID
- **Durable Reports** — SQLite run history plus JSON, HTML, and CSV exports containing settings, safety checks, achieved RPS, latency, loss, block rate, false positives, and time-to-detect
- **Data Leak Protection** — Real-time PII regex scanning, entropy-based encrypted/exfiltrated data detection, SQLi/XSS/path-traversal/command-injection pattern matching
- **Per-Target Logging** — Every attack, defense, and detection session auto-generates a timestamped log under `logs/{target}/`
- **Modular Plugin System** — Add new attack, defense, or detection modules as single files; auto-registered via `__init_subclass__`
- **CLI + TUI Dual Mode** — Run interactively in the terminal UI or script from the command line

## Architecture

```
.
├── attack/          ⚔️  8 attack modules
├── defense/         🛡️  7 defense modules
├── detection/       🔍  5 detection modules
├── observer/        👁️  mTLS target-side metrics service
├── core/            🧠  Config, session manager, event bus, engine
├── lab/             🧪  Internal-only Docker integration services
├── ui/              🖥️  Textual TUI (screens, widgets, 4 themes)
├── utils/           🔧  Network, packets, crypto, IP utils, histogram, profiler, validators, log writer
├── tests/           🧪  Unit and end-to-end integration tests
├── config/          ⚙️  Default YAML configuration
├── ddos.py          ▶️  Entry point (TUI + CLI)
└── logs/            📝  Auto-generated per-target session logs
```

## Modules

### Attack
| Module | Type | Description |
|--------|------|-------------|
| `http-flood` | Layer 7 | HTTP/HTTPS load & stress test with latency, ramp-up, status tracking |
| `syn-flood` | Layer 4 | TCP SYN flood via raw sockets with IP spoofing |
| `udp-flood` | Layer 4 | UDP packet flood with configurable payload |
| `slowloris` | Layer 7 | Partial HTTP header attack exhausting connection pool |
| `slow-read` | Layer 7 | Slow response reading consuming server resources |
| `layer7` | Layer 7 | Human-like browsing behaviour simulation |
| `icmp-flood` | Layer 3 | ICMP echo request (ping) flood |
| `amplification` | Layer 4 | DNS/NTP/SSDP amplification simulation |

### Defense
| Module | Description |
|--------|-------------|
| `reverse-proxy` | Async reverse proxy with embedded WAF, rate limiting, data guard |
| `rate-limiter` | Token bucket + sliding window rate limiting with auto-block |
| `dynamic-firewall` | iptables/nftables auto-blocking on connection thresholds |
| `challenge` | Proof-of-work challenge-response for unverified clients |
| `traffic-shaper` | Burst detection and per-IP traffic profiling |
| `waf` | SQLi, XSS, path traversal, command injection pattern matching |
| `data-guard` | PII scanning, Shannon entropy analysis, body size enforcement |

### Detection
| Module | Description |
|--------|-------------|
| `monitor` | Real-time packet capture with per-protocol statistics |
| `anomaly` | Baseline collection → z-score anomaly detection engine |
| `entropy` | Shannon entropy for DDoS detection and data exfiltration alerts |
| `fingerprint` | Attack pattern fingerprinting, grouping, and known-signature matching |
| `alert` | Multi-channel alert dispatch (webhook, email, Slack) |

## Target manifests and safety profiles

`targets.yaml` is the authorization boundary. Each record declares its endpoint,
domain/IP identities, allowed CIDRs, observer, allowed vectors, maintenance
windows, and hard load limits. See [`targets.example.yaml`](targets.example.yaml).

- `lab` runs are restricted to their manifest CIDRs and are intended for the
  internal Docker lab.
- `staging` and `production` require a reachable observer and a single-use token
  from `ddos target approve <id> --profile <profile>`.
- Active L3/L4, slow-connection, spoof, and reflection scenarios additionally
  require an open maintenance window. Reflection is accepted only when both
  endpoints are named in a closed topology and resolve inside owned CIDRs.
- Production outside maintenance is limited to passive detection and HTTP at no
  more than 10 RPS (or the lower manifest limit).

Legacy `attack`, `stress`, `defend`, and `detect` commands remain available, but
they use the same persisted runner. Direct traffic targets are accepted only for
loopback/private lab addresses; real targets must be referenced by manifest ID.

## Stress Testing

The `http-flood` module doubles as a performance load tester with latency tracking.

```bash
# Manifest-based stress test with live latency percentiles
python3 ddos.py --no-tui scenario run http --target lab-web --profile lab \
  --duration 30s --concurrent 20 --rate 100

# Stop after exactly 1,000 attempts, including failed attempts
python3 ddos.py --no-tui scenario run http --target lab-web --profile lab \
  --duration 30s --requests 1000

# Ramp-up from 10 to 100 workers over 15 seconds
python3 ddos.py stress http --target https://api.com --duration 60s --ramp-up 10:100:15s
```

`rate` is aggregate RPS across all workers. TLS certificate verification is on by
default. Each test reports p50/p95/p99, achieved RPS, status and error classes,
bytes, packet observation/loss, block rate, false positives, and time-to-detect.

## CLI Commands

```bash
$ python3 ddos.py attack --help
Commands: http-flood, syn-flood, udp-flood, slowloris, slow-read,
          layer7, icmp-flood, amplification

$ python3 ddos.py stress --help
Commands: http

$ python3 ddos.py defend --help
Commands: proxy, rate-limit, data-guard

$ python3 ddos.py detect --help
Commands: monitor, anomaly, entropy, fingerprint, alert

$ python3 ddos.py target validate <id>
$ python3 ddos.py doctor
$ python3 ddos.py scenario run <scenario> --target <id> --profile <profile>
$ python3 ddos.py suite run all --target <id>
$ python3 ddos.py report show|export <run-id>
$ python3 ddos.py recon --target example.com    # scan & profile target
$ python3 ddos.py config                        # view/edit config
$ python3 ddos.py report                        # session reports (json/html/csv)
$ python3 ddos.py interfaces                    # list network interfaces
```

## Configuration

```bash
# View current config
python3 ddos.py config

# Change default attack rate
python3 ddos.py config --set attack.default_rate=5000

# Set Slack alert webhook
python3 ddos.py config --set alert.slack_webhook=https://hooks.slack.com/...
```

Or edit `~/.config/ddos-toolkit/config.yaml` directly.

## Requirements

| Component | Minimum |
|-----------|---------|
| Python | 3.11+ |
| OS | Linux |
| Root | Required only for SYN flood and firewall (optional) |
| Dependencies | textual, rich, click, aiohttp, scapy, pydantic, structlog |

## Testing

```bash
pip install pytest pytest-asyncio
python3 -m pytest tests/ -v
# 53 passed
```

### Isolated Docker lab

The reproducible lab uses an `internal: true` Docker network and publishes no
host ports. It includes the runner, web target, reverse proxy, observer,
TCP/UDP receivers, bounded DNS/NTP-labelled reflectors, and webhook receiver.
Only the runner and observer receive `NET_RAW`; host firewall integration is not
performed. See [`lab/README.md`](lab/README.md) for commands.

## Disclaimer

This tool is for **educational and authorized testing only**. Unauthorized use against systems you do not own is illegal. See [DISCLAIMER.md](DISCLAIMER.md) for full legal references by country.

## Security

Found a vulnerability? See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © erkanrzgc
