# deb-sec-audit developer tasks. Run `make help` for a summary.

PYTHON    ?= python3
LAB_IMAGE ?= deb-sec-audit-vuln-lab

.DEFAULT_GOAL := help
.PHONY: help install lint fmt test lab-build demo distro-test clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "} {printf "  %-10s %s\n", $$1, $$2}'

install: ## Install the package in editable mode with dev dependencies
	$(PYTHON) -m pip install -e ".[dev]"

lint: ## Run ruff lint and format checks
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .

fmt: ## Apply ruff formatting and safe lint fixes
	$(PYTHON) -m ruff format .
	$(PYTHON) -m ruff check --fix .

test: ## Run the pytest suite
	$(PYTHON) -m pytest -v

lab-build: ## Build the intentionally vulnerable Docker test lab
	docker build -f examples/Dockerfile.vuln-lab -t $(LAB_IMAGE) .

demo: lab-build ## Run the vulnerable lab: scan, drift, SARIF and remediation into ./lab-out
	mkdir -p lab-out
	docker run --rm -e HOST_UID=$$(id -u) -e HOST_GID=$$(id -g) -v "$(CURDIR)/lab-out:/out" $(LAB_IMAGE)

distro-test: ## Scan real distros in Docker (DISTRO=rocky-9 to pick one)
	$(PYTHON) examples/distro_matrix.py $(if $(DISTRO),--only $(DISTRO),)

clean: ## Remove build, cache and lab artefacts (fixed relative paths only)
	rm -rf build dist src/deb_sec_audit.egg-info .pytest_cache .ruff_cache lab-out
	find src tests -name __pycache__ -type d -prune -exec rm -rf {} +
