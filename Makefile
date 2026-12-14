PYTHON ?= python3
COMPOSE ?= docker-compose
MANIFEST ?= config/targets.lab.yaml

.PHONY: install dev test lint format typecheck check build lab-up lab-down lab-smoke bench clean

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

lab-smoke:
	$(COMPOSE) -f docker-compose.lab.yml --profile tools run --rm runner \
		scenario run http --target lab-web --profile lab --rate 20 \
		--concurrent 5 --duration 5s --requests 100 --manifest $(MANIFEST)

bench:
	$(COMPOSE) -f docker-compose.lab.yml --profile tools run --rm --entrypoint python3 runner -m bench.run

clean:
	rm -rf build dist .pytest_cache .mypy_cache .ruff_cache *.egg-info
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
