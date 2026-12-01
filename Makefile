PYTHON ?= python3
CXX ?= c++
CXXFLAGS ?= -O2
CARGO_BUILD_JOBS ?= 2
export CARGO_BUILD_JOBS
export PYTHONPATH := $(CURDIR)/python$(if $(PYTHONPATH),:$(PYTHONPATH))

.PHONY: build dashboard native test lint benchmark evaluate security-test dashboard-test

build: dashboard native
	cargo build --locked --release

dashboard:
	npm --prefix dashboard run build

native: target/aegis-simulator

target/aegis-simulator: native/simulator.cpp
	mkdir -p target
	$(CXX) $(CXXFLAGS) -std=c++20 -Wall -Wextra -Wpedantic -Wconversion -Werror $< -o $@

test: native
	cargo test --locked --all-targets
	$(PYTHON) -m unittest discover -s python/tests -p test_analytics.py -v

security-test: native
	cargo build --locked
	AEGIS_NETWORK_TESTS=1 $(PYTHON) -m unittest discover -s python/tests -v

dashboard-test:
	cargo build --locked
	npm --prefix dashboard test

lint:
	cargo fmt --all -- --check
	cargo clippy --locked --all-targets -- -D warnings
	npm --prefix dashboard run lint
	node --check dashboard/test/smoke.mjs
	$(CXX) -std=c++20 -Wall -Wextra -Wpedantic -Wconversion -Werror -fsyntax-only native/simulator.cpp
	$(PYTHON) -m compileall -q python
	$(PYTHON) scripts/check_python_source.py
	$(PYTHON) -m ruff check python scripts
	$(PYTHON) -m ruff format --check python scripts
	$(PYTHON) -m mypy

benchmark: native
	cargo build --locked --release
	$(PYTHON) -m aegis benchmark --devices 100 --rounds 80 --seed 20261

evaluate: native
	$(PYTHON) -m aegis evaluate --devices 100 --rounds 100 --seed 20262
