# Safety model

This tool sends real traffic. Three layers keep that predictable.

## 1. Manifest boundary

`targets.yaml` declares endpoint, covered domains/IPs, allowed CIDRs, observer,
allowed vectors, maintenance windows and hard limits. Validation resolves DNS
and rejects any address outside the allowed CIDRs. Reflectors must resolve
inside the same owned ranges and be declared as a closed topology.

## 2. Profiles

- `lab` — internal Docker network, no approval.
- `staging` — observer must be reachable, single-use approval token.
- `production` — same, plus a maintenance window for active L3/L4 and slow
  vectors. HTTP outside maintenance is capped at 10 RPS (or the manifest cap if
  lower). Health canaries and error/p95 budgets abort the run automatically.

Approvals come from `ddos target approve <id> --profile <profile>` and are
single-use, expiring and bound to target+profile.

## 3. Direct targets

A direct IP/hostname bypasses the manifest. Private/lab addresses are accepted;
public addresses need `--allow-public` and print their resolved addresses. Use
manifests for anything repeated or important.

## Choosing load

- Start at 10–100 RPS / 1–5k pps and watch target health.
- HTTP is usually the safest WAN vector. SYN/ACK/RST/UDP are more likely to hit
  upstream policers or NAT state.
- ACK flood is cheap and stateless but looks like return traffic; it bypasses
  SYN-cookie protections without completing a handshake.
- CDN-fronted sites absorb L3/L4 at the edge; L7 reaches the edge, not the
  origin. Slowloris/slow-read only work against origin servers.
- Keep `--duration` finite. The runner aborts on three failed health checks or
  an exceeded error/p95 budget when a manifest is used.

## Kernel and permissions

Raw sockets need `CAP_NET_RAW`. Firewall integration additionally needs
`CAP_NET_ADMIN` and is best-effort (iptables or nftables). The tool never
changes host sysctls or rp_filter.

## Spoofing

Spoofed sources mean return traffic (SYN-ACK/ICMP) goes elsewhere. Sources must
be routable back to the target path. Docker's bridge isolation rules drop
foreign-source frames; the lab therefore spoofs inside the bridge /24. Some
cloud providers and ISPs also apply uRPF; test before a large run.

## Distributed runs

The master does not re-run the manifest safety gate; agents accept the target
from the master. Put the manifest gate in front (`scenario run`) when you need
approvals/limits, or keep distributed runs to targets you already authorized.
Use a secret token and TLS on the master.

## Reporting

Every run stores settings, safety checks, achieved rate, latency percentiles,
loss, block rate, false positives and time-to-detect. Keep the run ID with any
change ticket.
