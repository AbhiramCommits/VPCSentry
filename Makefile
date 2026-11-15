# VPCSentry Makefile
# All targets are lab-only. Nothing here contacts a third-party system.

SHELL := /bin/bash
PYTHON ?= $(shell [ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)
COMPOSE := docker compose -f target/docker-compose.yml
LOCALSTACK_COMPOSE := docker compose -f docker-compose.localstack.yml
TARGET_HOST ?= 127.0.0.1
TARGET_ADMIN ?= http://$(TARGET_HOST):8080

.PHONY: help venv package lab-up lab-down scan capture detect pipeline localstack-up localstack-down test all clean

help:
	@echo "VPCSentry targets:"
	@echo "  make lab-up      build + start the intentionally weak target"
	@echo "  make lab-down    stop the target"
	@echo "  make scan        Nmap service scan, TLS cipher enumeration, admin exploit PoC"
	@echo "  make capture     capture attack.pcap and benign.pcap"
	@echo "  make detect      run Suricata over both pcaps and compute TP/FP metrics"
	@echo "  make pipeline    deploy LocalStack pipeline, ingest alerts, print dedup counts"
	@echo "  make test        run the pytest suite"
	@echo "  make all         lab-up -> scan -> capture -> detect -> pipeline -> test"

venv:
	python3 -m venv .venv
	.venv/bin/pip install --quiet --upgrade pip
	.venv/bin/pip install --quiet -e . pytest

package:
	$(PYTHON) -c "import zipfile; z=zipfile.ZipFile('pipeline/normalizer.zip','w',zipfile.ZIP_DEFLATED); z.write('pipeline/normalizer.py','normalizer.py'); z.close()"

lab-up:
	$(COMPOSE) up -d --build
	@echo "waiting for weak target health..."
	@for i in $$(seq 1 60); do \
		if curl -fsS $(TARGET_ADMIN)/health >/dev/null 2>&1; then \
			echo "target ready: $(TARGET_ADMIN)/admin (unauthenticated) and https://$(TARGET_HOST):8443 (weak TLS)"; \
			exit 0; \
		fi; \
		sleep 2; \
	done; \
	echo "target did not become healthy"; $(COMPOSE) logs --tail=50; exit 1

lab-down:
	$(COMPOSE) down -v --remove-orphans

scan:
	$(PYTHON) tools/scan.py --container vpcsentry-target
	$(PYTHON) tools/cipher_check.py --target $(TARGET_HOST)
	$(PYTHON) tools/exploit_admin.py --url $(TARGET_ADMIN)

capture:
	$(PYTHON) tools/capture.py --target $(TARGET_HOST)

detect:
	$(PYTHON) tools/dissect.py
	$(PYTHON) tools/detect.py

localstack-up:
	$(LOCALSTACK_COMPOSE) up -d
	@echo "waiting for LocalStack health..."
	@for i in $$(seq 1 90); do \
		if curl -fsS http://localhost:4566/_localstack/health >/dev/null 2>&1; then \
			echo "LocalStack ready on http://localhost:4566"; exit 0; \
		fi; \
		sleep 2; \
	done; \
	echo "LocalStack did not become healthy"; $(LOCALSTACK_COMPOSE) logs --tail=50; exit 1

localstack-down:
	$(LOCALSTACK_COMPOSE) down -v --remove-orphans

pipeline: localstack-up package
	$(PYTHON) tools/deploy_local.py
	$(PYTHON) tools/ingest.py
	$(PYTHON) tools/pipeline_report.py

test:
	$(PYTHON) -m pytest

all: lab-up scan capture detect pipeline test

clean:
	rm -rf .pytest_cache tools/__pycache__ pipeline/__pycache__ tests/__pycache__ pipeline/build pipeline/normalizer.zip
