.PHONY: install test docker-build docker-test docker-clean clean

# ── local development ─────────────────────────────────────────────────────────

install:
	pip install fabric paramiko invoke pytest pytest-timeout requests

test:
	pytest test_priestsh.py -v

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
