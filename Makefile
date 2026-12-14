PYTHON ?= python3
COMPOSE ?= docker-compose
MANIFEST ?= config/targets.lab.yaml

.PHONY: install dev test lint format typecheck check build lab-up lab-down lab-smoke dist-smoke bench clean

install:
	$(PYTHON) -m pip install -e .

dev:
	$(PYTHON) -m pip install -e '.[dev,stress]'
	pre-commit install

test:
	$(PYTHON) -m pytest -q

lint:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .

format:
	$(PYTHON) -m ruff check --fix .
	$(PYTHON) -m ruff format .

typecheck:
	$(PYTHON) -m mypy .

check: lint typecheck test

build:
	$(PYTHON) -m build
	$(PYTHON) -m twine check dist/*

lab-up:
	$(COMPOSE) -f docker-compose.lab.yml up -d target-web observer observer-udp reverse-proxy \
		tcp-receiver udp-receiver dns-reflector ntp-reflector webhook

lab-down:
	$(COMPOSE) -f docker-compose.lab.yml down -v

dist-smoke:
	$(COMPOSE) -f docker-compose.lab.yml --profile dist build master agent-1 agent-2
	$(COMPOSE) -f docker-compose.lab.yml --profile dist up -d master agent-1 agent-2 bench-web
	$(COMPOSE) -f docker-compose.lab.yml --profile tools run --rm --no-deps runner dist run \
		--master http://master:8090 --token lab-token --scenario http \
		--target http://bench-web --rate 200 --duration 3s --agents 2

lab-smoke:
	$(COMPOSE) -f docker-compose.lab.yml --profile tools run --rm --no-deps runner \
		scenario run http --target lab-web --profile lab --rate 20 \
		--concurrent 5 --duration 5s --requests 100 --manifest $(MANIFEST)

bench:
	BENCH_COMMIT=$$(git rev-parse --short HEAD) $(COMPOSE) -f docker-compose.lab.yml --profile tools run --rm \
		--entrypoint python3 -e BENCH_COMMIT runner -m bench.run --suite all

clean:
	rm -rf build dist .pytest_cache .mypy_cache .ruff_cache *.egg-info
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
