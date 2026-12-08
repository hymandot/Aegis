# Aegis

Aegis is an offline-first industrial telemetry platform. A Tokio and Axum gateway ingests authenticated MQTT readings, maintains digital twins and local history in SQLite, and ships queued telemetry when an upstream receiver is reachable. A dependency-free Python worker scores anomalies and wear trends. A C++20 simulator supplies deterministic sensor data, and an embedded TypeScript dashboard runs without a CDN.

## Build and verify

Use Rust 1.85.1 with `rustfmt` and `clippy`, Python 3.12 or later, Node 22, OpenSSL 3, GNU Make, and a C++20 compiler. The first dependency restore requires access to Cargo and npm or pre-populated caches. The release executable, dashboard, simulator, runtime analytics, and tests run without external network access after dependencies are available. Network tests use ordinary unprivileged loopback ports.

```sh
rustup toolchain install 1.85.1 --profile minimal --component rustfmt --component clippy
export RUSTUP_TOOLCHAIN=1.85.1
npm --prefix dashboard ci --ignore-scripts --no-audit --no-fund
python3 -m pip install -r python/requirements-dev.txt
make build lint test security-test
make benchmark
```

Install the Python lint tools inside a virtual environment when using a distribution-managed Python. Run `CHROME_BIN=/path/to/chrome make dashboard-test` for the headless dashboard suite, or install the bundled test browser with `npm --prefix dashboard exec -- playwright install chromium` and run `make dashboard-test`.

[Architecture](docs/architecture.md) · [API and MQTT](docs/api.md) · [Threat model](docs/threat-model.md) · [Operations and Compose](docs/operations.md) · [Benchmark](docs/benchmark.md)

## Run a local simulation

From the repository root, create a private working directory and start the gateway in explicit loopback demo mode.

```sh
umask 077
mkdir -p .aegis
openssl rand -hex 32 > .aegis/bootstrap.token
printf 'admin.%s\n' "$(cat .aegis/bootstrap.token)" > .aegis/admin.token
target/release/aegis-edge --demo-loopback --database .aegis/edge.sqlite3 \
  --bootstrap-token-file .aegis/bootstrap.token
```

In another terminal, generate and publish data for 100 motors. The simulator reuses its private credential file to resume subsequent runs with the same seed and fleet size.

```sh
export PYTHONPATH=python
export AEGIS_TOKEN_FILE=.aegis/admin.token
python3 -m aegis simulate --devices 100 --rounds 80 --seed 20261 \
  --credentials .aegis/fleet.json
python3 -m aegis status
python3 -m aegis export --device motor-0001 --format csv --output .aegis/motor-0001.csv
```

Open [the loopback dashboard](http://127.0.0.1:8080/) and sign in with the contents of `.aegis/admin.token`. Start the analytics worker using a dedicated analyst credential. [Operations and Compose](docs/operations.md) describes the secure mTLS configuration, which is the default gateway mode.

## Architecture and configuration

The gateway authenticates MQTT publishers, persists device state in SQLite, and queues outbound telemetry for later delivery. The dashboard reads gateway state over HTTP. The Python analytics worker scores records independently of the ingest path.

| Location | Responsibility |
| --- | --- |
| [`gateway/`](gateway) | Tokio and Axum gateway, SQLite persistence, and HTTP API |
| [`python/aegis/`](python/aegis) | Simulator control, analytics, and administration CLI |
| [`native/`](native) | C++20 sensor simulator |
| [`dashboard/`](dashboard) | TypeScript dashboard embedded in the gateway |

Use the [operations guide](docs/operations.md) for mutual TLS trust files, token provisioning, the database path, and Compose settings.

## Supported scope

The gateway supports physical devices publishing conforming telemetry over mTLS and MQTT 3.1.1. This release has software-simulated actuators and signed firmware trials. Optional ESP32/ESP-IDF firmware and hardware flashing are outside this release. Industrial-site Wi-Fi, sensor calibration, field protocols, and physical safety interlocks require separate hardware validation.

Aegis is distributed under the [MIT License](LICENSE).
