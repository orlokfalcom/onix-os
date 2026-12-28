# Onix OS v1.1.0 - Makefile Profissional (Linux / macOS / WSL2)
PYTHON ?= python3
NODE   ?= node

.PHONY: help test selftest unittest doctor check build-native web desktop office clean

help:
	@echo "Onix OS v1.1.0 - Comandos de Engenharia:"
	@echo "  make test         - Executa selftest + unittest + Web HUD + installer unit tests"
	@echo "  make doctor       - Executa System Doctor (diagnostico de prontidao e seguranca)"
	@echo "  make build-native - Compila o modulo nativo C11 (Seccomp-BPF + Landlock)"
	@echo "  make check        - Valida sintaxe Python, Node.js, Bash e conformidade ASCII"
	@echo "  make desktop      - Abre o Onix OS Concept Desktop (GUI)"
	@echo "  make office       - Abre o Onix Office Concept Suite"
	@echo "  make web          - Inicia o Web Spatial Shell (http://127.0.0.1:8787)"
	@echo "  make clean        - Remove caches __pycache__ e artefatos temporarios"

test: selftest unittest
	$(NODE) web-dashboard/server.mjs --selftest
	bash onix-installer/tests/verify-install.sh --unit

selftest:
	$(PYTHON) -W default main.py --selftest

unittest:
	$(PYTHON) -W default -m unittest discover -s tests -p "test_*.py" -v

doctor:
	$(PYTHON) main.py --doctor

build-native:
	$(MAKE) -C native/onix-sandbox-c clean
	$(MAKE) -C native/onix-sandbox-c

check:
	$(PYTHON) -m compileall -q onixos main.py tests
	$(NODE) --check web-dashboard/server.mjs
	$(NODE) --check web-dashboard/app.js
	bash -n scripts/install_onix_wsl.sh

desktop:
	$(PYTHON) main.py --gui

office:
	$(PYTHON) main.py --office

web:
	$(NODE) web-dashboard/server.mjs

clean:
	find . -type d -name "__pycache__" -prune -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
