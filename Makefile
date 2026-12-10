.PHONY: install test docker-build docker-test docker-clean clean

# Point this at the interpreter you want: `make test PYTHON=python3.11` runs the
# suite under the floor Python, which is the only thing that proves the floor.
PYTHON ?= python3

# ── local development ─────────────────────────────────────────────────────────

install:
	$(PYTHON) -m pip install -r requirements-dev.txt

test:
	# --timeout is not tidiness: a test that blocks in a join the code
	# under test is supposed to bound produces no output at all, and a
	# hang looks like a slow machine.
	$(PYTHON) -m pytest test_priestsh.py -v --timeout=120

# ── docker integration tests ──────────────────────────────────────────────────

docker-build:
	docker compose build

docker-test: docker-build
	docker compose run --rm priestsh

docker-clean:
	docker compose down -v --remove-orphans

# ── misc ──────────────────────────────────────────────────────────────────────

clean: docker-clean
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .pytest_cache -exec rm -rf {} + 2>/dev/null || true
