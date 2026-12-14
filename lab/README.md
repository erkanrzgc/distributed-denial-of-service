# Isolated integration lab

The lab network is Docker `internal: true`; no service publishes host ports.
`NET_RAW` is granted only to the observer, agents and on-demand runner. No lab
service edits the host firewall.

```bash
# core services
docker compose -f docker-compose.lab.yml up -d target-web observer observer-udp \
  reverse-proxy tcp-receiver udp-receiver dns-reflector ntp-reflector webhook

# guarded HTTP scenario
docker compose -f docker-compose.lab.yml --profile tools run --rm --no-deps runner \
  scenario run http --target lab-web --profile lab --rate 20 \
  --concurrent 5 --duration 5s --requests 100 --manifest config/targets.lab.yaml

# benchmark targets and suite
docker compose -f docker-compose.lab.yml up -d bench-web bench-h2
docker compose -f docker-compose.lab.yml --profile tools run --rm --no-deps \
  --entrypoint python3 runner -m bench.run --suite all

# distributed control plane
docker compose -f docker-compose.lab.yml --profile dist up -d master agent-1 agent-2
```

The DNS/NTP-labelled reflectors use non-standard ports, cap every response at
512 bytes and exist only on the non-routable internal network; they are
deliberately unusable as public reflectors.

Docker's network isolation rule drops frames whose source is outside the bridge
subnet, so packet spoofing inside the lab uses the bridge /24. Outside Docker,
public spoof sources are used.
