from __future__ import annotations

import collections
import concurrent.futures
import contextlib
import json
import os
import platform
import secrets
import select
import socket
import socketserver
import ssl
import statistics
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import IO, Any, cast

from .analytics import connect, evaluate, process_batch
from .protocol import Api, ApiError, MqttDevice
from .simulator import Record, records


def available_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for[T](condition: Callable[[], T], detail: str, seconds: float = 25.0) -> T:
    started = time.monotonic()
    while True:
        try:
            value = condition()
            if value:
                return value
        except (ApiError, OSError):
            pass
        if time.monotonic() - started > seconds:
            raise TimeoutError(detail)
        time.sleep(0.06)


class Relay(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, origin: int) -> None:
        super().__init__(("127.0.0.1", 0), RelayHandler)
        self.origin = origin
        self.enabled = threading.Event()
        self.enabled.set()


class RelayHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = cast(Relay, self.server)
        if not server.enabled.is_set():
            return
        with (
            contextlib.suppress(OSError),
            socket.create_connection(("127.0.0.1", server.origin), 0.5) as upstream,
        ):
            upstream.settimeout(0.5)
            self.request.settimeout(0.5)
            while server.enabled.is_set():
                ready, _, _ = select.select([self.request, upstream], [], [], 0.05)
                for sender in ready:
                    data = sender.recv(32 * 1024)
                    if not server.enabled.is_set() or not data:
                        return
                    receiver = upstream if sender is self.request else self.request
                    receiver.sendall(data)


@contextlib.contextmanager
def relay(origin: int) -> Iterator[Relay]:
    with Relay(origin) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield server
        finally:
            server.enabled.clear()
            server.shutdown()
            thread.join()


class Gateway:
    def __init__(
        self,
        binary: Path,
        folder: Path,
        source: str,
        http_port: int,
        mqtt_port: int,
        extra: list[str] | None = None,
        demo: bool = True,
    ) -> None:
        self.secret = secrets.token_hex(32)
        self.database = folder / f"{source}.sqlite3"
        self.token_file = folder / f"{source}.token"
        self.token_file.write_text(self.secret, encoding="ascii")
        self.token_file.chmod(0o600)
        self.http_port = http_port
        self.mqtt_port = mqtt_port
        self.log_path = folder / f"{source}.log"
        self.command = [
            str(binary.resolve()),
            "--database",
            str(self.database),
            "--source",
            source,
            "--http",
            f"127.0.0.1:{http_port}",
            "--mqtt",
            f"127.0.0.1:{mqtt_port}",
            "--bootstrap-token-file",
            str(self.token_file),
            *(["--demo-loopback"] if demo else []),
            *(extra or []),
        ]
        self.process: subprocess.Popen[bytes] | None = None
        self.log: IO[bytes] | None = None
        self.max_rss: int | None = None

    def api(self, bearer: str | None = None, tls: ssl.SSLContext | None = None) -> Api:
        return Api(
            f"{'https' if tls else 'http'}://127.0.0.1:{self.http_port}",
            bearer or f"admin.{self.secret}",
            tls,
        )

    def start(self, readiness: Api | None = None) -> None:
        self.log = self.log_path.open("ab")
        self.process = subprocess.Popen(self.command, stdout=self.log, stderr=subprocess.STDOUT)
        api = readiness or self.api()

        def ready() -> bool:
            if self.process is None or self.process.poll() is not None:
                raise RuntimeError(self.log_path.read_text(encoding="utf-8"))
            api.request("GET", "/healthz")
            return True

        try:
            wait_for(ready, "gateway readiness timed out", 10)
        except BaseException:
            self.stop()
            raise

    def measure(self) -> None:
        if self.process is not None:
            high = process_peak(self.process.pid)
            if high is not None:
                self.max_rss = max(self.max_rss or 0, high)

    def stop(self, abrupt: bool = False) -> None:
        if self.process is not None:
            self.measure()
            if self.process.poll() is None:
                if abrupt:
                    self.process.kill()
                else:
                    self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
            self.process = None
        if self.log is not None:
            self.log.close()
            self.log = None


def process_peak(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/status", encoding="ascii") as status:
            for line in status:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1])
    except FileNotFoundError:
        return None
    return None


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def quantiles(samples: list[float]) -> dict[str, float]:
    values = sorted(samples)
    return {
        "p50": statistics.median(values),
        "p95": values[(95 * len(values) + 99) // 100 - 1],
        "p99": values[(99 * len(values) + 99) // 100 - 1],
        "max": values[-1],
    }


def collect(api: Api, path: str) -> list[dict[str, Any]]:
    position = 0
    items: list[dict[str, Any]] = []
    while page := api.request("GET", f"{path}?after={position}&limit=1000"):
        items.extend(page)
        position = page[-1]["id"]
    return items


def partition(binary: Path, simulator: Path, devices: int, rounds: int, seed: int) -> dict[str, Any]:
    if not 1 <= devices <= 500 or not 65 <= rounds <= 200:
        raise ValueError("partition benchmark accepts 1 to 500 devices and 65 to 200 rounds")
    with tempfile.TemporaryDirectory(prefix="aegis-scenario-") as temporary:
        folder = Path(temporary)
        receiver = Gateway(binary, folder, "receiver", available_port(), available_port())
        receiver.start()
        try:
            with relay(receiver.http_port) as wan:
                return run_scenario(binary, simulator, folder, receiver, wan, devices, rounds, seed)
        finally:
            receiver.stop()


def run_scenario(
    binary: Path,
    simulator: Path,
    folder: Path,
    receiver: Gateway,
    wan: Relay,
    devices: int,
    rounds: int,
    seed: int,
) -> dict[str, Any]:
    remote = receiver.api()
    uplink = remote.request("PUT", "/api/v1/principals/factory", {"role": "replicator"})["bearer"]
    credential = folder / "uplink.token"
    credential.write_text(uplink, encoding="ascii")
    credential.chmod(0o600)
    edge = Gateway(
        binary,
        folder,
        "factory",
        available_port(),
        available_port(),
        [
            "--uplink",
            f"http://127.0.0.1:{wan.server_address[1]}",
            "--uplink-token-file",
            str(credential),
            "--outbox-limit",
            str(devices * rounds),
            "--history-limit",
            str(devices * rounds),
        ],
    )
    edge.start()
    local = edge.api()
    clients: dict[str, MqttDevice] = {}
    latencies: dict[str, list[float]] = collections.defaultdict(list)
    timings: dict[str, float] = collections.defaultdict(float)
    samples: dict[tuple[str, int], dict[str, int | float]] = {}
    phases = {"online": 0, "offline": 0, "reconnected": 0}
    failed = {f"motor-{number:04d}" for number in range(1, min(devices, 5) + 1)}
    end_partition = 51
    lost_count = 0
    storage = connect(folder / "models.sqlite3")
    try:
        analysis_bearer = local.request("PUT", "/api/v1/principals/analytics", {"role": "analyst"})[
            "bearer"
        ]
        analytics = edge.api(analysis_bearer)
        local.request(
            "PUT",
            "/api/v1/rules",
            {
                "id": "heat-limit",
                "device": None,
                "metric": "temperature",
                "above": True,
                "threshold": 43.0,
                "cooldown_ms": 1000,
                "enabled": True,
                "actuator": "fan",
            },
        )
        for number in range(1, devices + 1):
            identity = f"motor-{number:04d}"
            token = local.request(
                "POST",
                "/api/v1/devices",
                {"id": identity, "label": f"Motor {number:04d}", "target": "simulator"},
            )["token"]
            clients[identity] = MqttDevice("127.0.0.1", edge.mqtt_port, identity, token)
            if identity in failed:
                local.request("PUT", f"/api/v1/devices/{identity}/config", {"expected_interval_ms": 100})
        wait_for(
            lambda: local.request("GET", "/api/v1/status")["link"]["online"],
            "uplink never became available",
        )
        queued_before_restart = 0
        queued_at_reconnect = 0
        outage_started = 0.0
        outage_seconds = 0.0
        elapsed_sync = 0.0
        rules_during_partition = 0
        analysis_during_partition = 0

        def publish(record: Record) -> float:
            return clients[record["device"]].publish(record["sample"], retries=5)

        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
            stream = records(simulator, devices, rounds, seed)
            try:
                for sequence in range(1, rounds + 1):
                    if sequence == 21:
                        wait_for(
                            lambda: (
                                remote.request("GET", "/api/v1/status")["replicas"].get("factory")
                                == phases["online"]
                            ),
                            "warm-up did not synchronize",
                        )
                        wait_for(
                            lambda: local.request("GET", "/api/v1/status")["outbox"] == 0,
                            "warm-up acknowledgment was not committed",
                        )
                        wan.enabled.clear()
                        outage_started = time.monotonic()
                        wait_for(
                            lambda: not local.request("GET", "/api/v1/status")["link"]["online"],
                            "gateway did not detect the WAN partition",
                        )
                    if sequence == 36:
                        queued_before_restart = local.request("GET", "/api/v1/status")["outbox"]
                        require(
                            queued_before_restart == phases["offline"],
                            "incorrect queue before gateway restart",
                        )
                        edge.stop(abrupt=True)
                        for client in clients.values():
                            client.close()
                        edge.start()
                        require(
                            local.request("GET", "/api/v1/status")["outbox"] == queued_before_restart,
                            "queue did not survive the gateway restart",
                        )
                    if sequence == 45:
                        time.sleep(0.32)
                        for identity in failed:
                            require(
                                not local.request("GET", f"/api/v1/devices/{identity}")["online"],
                                f"failed device {identity} did not become offline",
                            )
                    if sequence == end_partition:
                        status = local.request("GET", "/api/v1/status")
                        queued_at_reconnect = status["outbox"]
                        require(queued_at_reconnect == phases["offline"], "incorrect offline queue length")
                        require(
                            status["telemetry"] == phases["online"] + phases["offline"],
                            "local telemetry missing during partition",
                        )
                        require(
                            remote.request("GET", "/api/v1/status")["replicas"].get("factory")
                            == phases["online"],
                            "WAN isolation leaked data",
                        )
                        while process_batch(analytics, storage):
                            pass
                        analysis_during_partition = local.request("GET", "/api/v1/status")["analyses"]
                        require(
                            analysis_during_partition == status["telemetry"],
                            "local analytics did not process the WAN backlog",
                        )
                        alerts = local.request("GET", "/api/v1/alerts?limit=500")
                        rules_during_partition = sum(alert["source"] == "heat-limit" for alert in alerts)
                        require(
                            rules_during_partition > 0,
                            "local automation did not fire during the WAN partition",
                        )
                        outage_seconds = time.monotonic() - outage_started
                        started = time.monotonic()
                        wan.enabled.set()
                        wait_for(
                            lambda: local.request("GET", "/api/v1/status")["outbox"] == 0,
                            "offline queue did not drain",
                        )
                        elapsed_sync = time.monotonic() - started
                    phase = (
                        "online"
                        if sequence < 21
                        else "offline"
                        if sequence < end_partition
                        else "reconnected"
                    )
                    batch = []
                    for record in (next(stream) for _ in range(devices)):
                        identity = record["device"]
                        if 27 <= sequence < 46 and identity in failed:
                            lost_count += 1
                            continue
                        samples[(identity, sequence)] = record["sample"]
                        batch.append(record)
                    started = time.perf_counter()
                    latencies[phase].extend(pool.map(publish, batch))
                    timings[phase] += time.perf_counter() - started
                    phases[phase] += len(batch)
                    if sequence % 8 == 0:
                        while process_batch(analytics, storage):
                            pass
                require(next(stream, None) is None, "simulator produced unexpected extra samples")
            finally:
                stream.close()
        total = sum(phases.values())
        wait_for(
            lambda: local.request("GET", "/api/v1/status")["synced_through"] == total,
            "final replication did not complete",
        )
        while process_batch(analytics, storage):
            pass
        original = collect(local, "/api/v1/telemetry")
        replicated = collect(remote, "/api/v1/replicas/factory")
        require(
            len(original) == len(replicated) == total and original == replicated,
            "replica records differ from local committed data",
        )
        require(
            {(record["device"], record["sample"]["sequence"]): record["sample"] for record in original}
            == samples,
            "committed data differs from simulator inputs",
        )
        edge.measure()
        receiver.measure()
        return {
            "simulation": {
                "devices": devices,
                "rounds": rounds,
                "seed": seed,
                "transport": "localhost MQTT QoS 1; isolated TCP relay for WAN replication; explicit plaintext demo mode",
            },
            "host": {
                "architecture": platform.machine(),
                "logical_cpus": os.cpu_count(),
                "python": platform.python_version(),
            },
            "ingest": {
                phase: {
                    "acked": count,
                    "active_publish_seconds": timings[phase],
                    "messages_per_active_second": count / timings[phase],
                    "client_publish_ack_ms": quantiles(latencies[phase]),
                }
                for phase, count in phases.items()
            },
            "partition": {
                "seconds": outage_seconds,
                "offline_local_analysis_records_including_warmup": analysis_during_partition,
                "rule_alerts_in_recent_window": rules_during_partition,
                "failed_devices": len(failed),
                "generated_but_untransmitted": lost_count,
                "queue_recovered_after_process_kill": queued_before_restart,
                "queue_before_reconnect": queued_at_reconnect,
                "drain_seconds": elapsed_sync,
                "acknowledged_records": total,
                "exact_replica_records": len(replicated),
                "duplicates": len(replicated) - len({row["id"] for row in replicated}),
            },
            "memory_kib_high_water": {
                "edge_across_processes": edge.max_rss,
                "receiver": receiver.max_rss,
                "scenario_and_analytics_python": process_peak(os.getpid()),
            },
            "anomaly_evaluation": evaluate(simulator, devices, max(rounds, 100), (seed + 1) % (2**32)),
        }
    finally:
        storage.close()
        for client in clients.values():
            client.close()
        edge.stop()


def report(data: dict[str, Any], destination: Path | None) -> None:
    result = json.dumps(data, indent=2, allow_nan=False) + "\n"
    if destination is not None:
        destination.write_text(result, encoding="utf-8")
    print(result, end="")
