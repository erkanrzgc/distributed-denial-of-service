# Runbook: own API / VPS

1. Capture a baseline: `stress http -r 20 -c 5 -d 30s`.
2. Set budgets: p95, error rate and RPS. Use a maintenance window manifest.
3. Exercise expensive endpoints (`--path /search?q=...`), POST bodies and
   randomized cache busters.
4. Verify application-level limits (DB pool, queue depth) not just HTTP 200s.

```bash
python3 ddos.py scenario run http --target api --profile staging \
  --rate 100 --concurrent 20 --duration 60s \
  --set path=/search --set cache_bust=false
```

Keep the report ID. If p95 or errors abort the run, the report contains the
assertion that fired before the budget was exhausted.
