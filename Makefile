PYTHON ?= python3

.PHONY: help run test lint clean docker-run

help:
	@echo "Available targets:"
	@echo "  make run         Generate a safe synthetic PE sample and run full JSON + HTML triage"
	@echo "  make test        Run the full unit and integration test suite"
	@echo "  make lint        Run syntax compilation and style checks"
	@echo "  make docker-run  Build and execute the one-command Docker Compose demo"
	@echo "  make clean       Remove generated reports and Python cache files"

run:
	$(PYTHON) scripts/demo.py --out-dir output

test:
	$(PYTHON) -m unittest discover -s tests -v

lint:
	$(PYTHON) -m compileall -q bintriage tests scripts
	@if command -v ruff >/dev/null 2>&1; then \
		ruff check bintriage tests scripts; \
	else \
		echo "ruff not installed locally; bytecode syntax check passed."; \
	fi

docker-run:
	docker compose up --build

clean:
	rm -rf output __pycache__ .pytest_cache *.egg-info build dist
	find . -type d -name "__pycache__" -exec rm -rf {} +
