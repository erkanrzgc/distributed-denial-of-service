# Isolated integration lab

The lab network is Docker `internal: true`; none of its services publish host
ports. `NET_RAW` is granted only to the observer and on-demand runner. No lab
service edits the host firewall.

```bash
docker compose -f docker-compose.lab.yml up -d target-web observer reverse-proxy \
  tcp-receiver udp-receiver dns-reflector ntp-reflector webhook

docker compose -f docker-compose.lab.yml --profile tools run --rm runner \
  scenario run http --target lab-web --profile lab --rate 20 \
  --concurrent 5 --duration 5s --requests 100 --manifest config/targets.lab.yaml

docker compose -f docker-compose.lab.yml down -v
```

The DNS/NTP-labelled reflectors use non-standard ports, cap every response at
512 bytes, and exist only on the non-routable internal network; they are
deliberately unusable as public reflectors.
