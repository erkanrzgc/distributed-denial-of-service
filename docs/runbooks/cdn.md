# Runbook: Cloudflare / CDN fronted site

The CDN terminates TCP/TLS. SYN and UDP floods hit the edge; the origin only
sees cache misses and L7 requests.

1. `recon` the hostname and check `Server`/`cf-ray` headers.
2. Use HTTP/1.1 or HTTP/2 stress with cache busting.
3. Expect 403/429 challenge pages at higher rates; classify them as 4xx rather
   than transport errors.
4. If the goal is origin impact, find the origin IP (DNS history, direct
   subdomain) and run against it directly.

```bash
python3 ddos.py stress http -t https://site.example -r 1000 -c 300 -d 60s \
  --http2 --assert-p95 1000 --allow-public
```

A single VPS rarely knocks a large CDN down; use `dist run` with multiple
agents and measure 2xx/4xx ratios instead of raw RPS alone.
