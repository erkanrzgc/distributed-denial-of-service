# Contributing

## Setup

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pre-commit install
python3 ddos.py selftest
```

Raw integration tests are skipped without `CAP_NET_RAW`; run the lab for those.

## Rules

- `make check` must pass (ruff, ruff format, mypy, pytest).
- New behavior gets a test. Bug fixes get a regression test first.
- Packet hot-path changes include a `make bench` before/after on the same host.
- Keep the parent loop free of per-packet or per-request blocking work.
- Preserve safety-gate invariants: every run finalizes, every claim is measured.
- Conventional commits (`feat:`, `fix:`, `build:`, `docs:` ...).

## Lab and benchmarks

```bash
make lab-up
make lab-smoke
make dist-smoke
make bench
make lab-down
```

The lab is an isolated Docker network. Do not publish ports; add services under
the `tools` / `bench` profiles.

## Pull requests

Include: what changed, how it was verified, before/after numbers for engine work
and any user-visible CLI or report change. Update README/docs in the same PR if
behavior moved.
