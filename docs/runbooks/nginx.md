# Runbook: nginx / Apache origin

1. Confirm the origin IP, not the CDN address (`dig +short`).
2. Start low: `stress http -r 50 -c 10 -d 30s --assert-p95 1000`.
3. Watch origin `ss -s`, worker CPU and access log 499/503s.
4. Raise in steps (50 → 200 → 1000 RPS) or use a ramp.
5. Slowloris worth testing only against origins whose `keepalive_requests`
   and worker connection limits are finite.

```bash
python3 ddos.py stress http -t http://ORIGIN -r 200 -c 50 -d 60s \
  --assert-p95 800 --assert-error-rate 2 --allow-public
python3 ddos.py attack slowloris -t ORIGIN -c 300 --timeout 120 --allow-public
```

For nginx, useful target-side knobs: `worker_connections`, `keepalive_timeout`,
`client_header_timeout`, `limit_conn`, `limit_req`.
