# Aegis

[![Aegis CI](https://github.com/hymandot/Aegis/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hymandot/Aegis/actions/workflows/ci.yml)

Aegis is an industrial telemetry gateway that keeps collecting and analyzing data when its uplink goes down. It accepts authenticated MQTT readings, stores device state and history locally in SQLite, and retries queued telemetry once the upstream receiver is reachable.

## Run a simulated fleet

Build with Rust 1.85.1, Node 22, Python 3.12+, OpenSSL 3, GNU Make, and a C++20 compiler. After restoring dependencies, the simulator, gateway, and dashboard can run offline.

```sh
rustup toolchain install 1.85.1 --profile minimal --component rustfmt --component clippy
export RUSTUP_TOOLCHAIN=1.85.1
npm --prefix dashboard ci --ignore-scripts --no-audit --no-fund
make build
```

Start the gateway in loopback demo mode with a local database and bootstrap token.

```sh
umask 077
mkdir -p .aegis
openssl rand -hex 32 > .aegis/bootstrap.token
printf 'admin.%s\n' "$(cat .aegis/bootstrap.token)" > .aegis/admin.token
target/release/aegis-edge --demo-loopback --database .aegis/edge.sqlite3 \
  --bootstrap-token-file .aegis/bootstrap.token
```

In a second terminal, publish a reproducible series of readings for 100 simulated motors.

```sh
export PYTHONPATH=python
export AEGIS_TOKEN_FILE=.aegis/admin.token
python3 -m aegis simulate --devices 100 --rounds 80 --seed 20261 \
  --credentials .aegis/fleet.json
python3 -m aegis status
python3 -m aegis export --device motor-0001 --format csv --output .aegis/motor-0001.csv
```

Open [localhost:8080](http://127.0.0.1:8080/) and sign in with the contents of `.aegis/admin.token`. Keep `.aegis/fleet.json` private. The simulator reuses it when the seed and fleet size match.

## How the pieces fit

| Component | Role |
| --- | --- |
| [Rust gateway](gateway) | Tokio and Axum, MQTT 3.1.1, SQLite device state, and a persistent outbound queue |
| [Python worker and CLI](python/aegis) | Anomaly scoring, wear trends, simulator control, and administration |
| [C++20 simulator](native) | Deterministic motor telemetry for local testing |
| [TypeScript dashboard](dashboard) | Device and telemetry views, embedded in the gateway and served without a CDN |

The default gateway mode uses mutual TLS. Conforming physical devices can publish readings, while actuators and signed firmware trials are simulated. The [operations guide](docs/operations.md) covers certificates, dedicated analyst credentials, upstream synchronization, and Compose. See the [threat model](docs/threat-model.md) for deployment assumptions.

## Verify the build

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r python/requirements-dev.txt
make lint test security-test
make benchmark
```

Run `CHROME_BIN=/path/to/chrome make dashboard-test` to check the UI with an installed browser. The [architecture](docs/architecture.md), [HTTP and MQTT reference](docs/api.md), and [recorded benchmark](docs/benchmark.md) explain the design and how it was tested.

[MIT license](LICENSE)
