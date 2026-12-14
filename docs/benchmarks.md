# Benchmarks

Benchmarks run inside the isolated lab so sender and target share no host
processes. Sender-side counts are worthless without target-side counters; the
harness reads the receiver stats endpoints.

```bash
make bench
# or inside the lab runner
python3 -m bench.run --suite packet --seconds 2 --workers 4
python3 -m bench.run --suite http --seconds 3 --workers 4
```

`bench/results/latest.md` holds the last table and a timestamped JSON keeps the
raw data. Exit code is non-zero when packet delivery drops below the configured
threshold.

ACK/RST are measured by the receiver's TCP InSegs counter the same way as SYN; they are not part of the default table because they add little to the sender-side picture.

## Reference run (8 vCPU VM, isolated bridge)

| case | requested | sender | target | delivery | errors |
|---|---:|---:|---:|---:|---:|
| UDP 64B, 8 workers | 1M (max) | ~290k pps | — | — | 0 |
| SYN 40B, 8 workers | 1M (max) | ~200k pps | ~205k pps | ~102%* | 0 |
| HTTP/1.1, 4 workers | 20k RPS | ~17.4k RPS | 100% 2xx | p95 16 ms | 0 |
| HTTP/2 TLS, 8 workers | 1M (max) | ~1.5–2.5k RPS | 98% 2xx | p95 400 ms | ~1.6% |

\* target counts include RST segments triggered by SYN-ACKs to spoofed sources.

## Caveats

- Lab targets are Python receivers; UDP drops at high pps reflect receiver
  limits, not necessarily sender loss.
- Virtual NICs, bridge netfilter and the hypervisor dominate small-packet tests.
- HTTP/2 is TLS/CPU bound in Python; expect higher rates from native tools.
- Absolute numbers move between machines. Compare commits on the same host.
