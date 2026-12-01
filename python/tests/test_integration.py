from __future__ import annotations

import contextlib
import csv
import http.client
import json
import os
import ssl
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path

from aegis.benchmark import Gateway, available_port, wait_for
from aegis.protocol import ApiError, MqttDevice, tls_context
from aegis.security import fingerprint, firmware_pack, firmware_public, local_pki, openssl

EDGE = Path(os.environ.get("AEGIS_TEST_GATEWAY", "target/debug/aegis-edge"))


@unittest.skipUnless(
    os.environ.get("AEGIS_NETWORK_TESTS") == "1" and EDGE.is_file(),
    "enable AEGIS_NETWORK_TESTS with a built gateway",
)
class NetworkSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory(prefix="aegis-mtls-")
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        self.pki = self.folder / "pki"
        local_pki(self.pki)
        self.ca = self.pki / "ca.pem"
        self.admin = self.context("admin")
        self.device = self.context("device")
        self.analyst = self.context("analytics")
        self.device_fingerprint = fingerprint(self.pki / "device.pem")
        self.admin_fingerprint = fingerprint(self.pki / "admin.pem")
        self.analyst_fingerprint = fingerprint(self.pki / "analytics.pem")
        self.signing = self.folder / "signing.key"
        self.firmware = self.folder / "image.bin"
        self.public = self.folder / "public.key"
        openssl("genpkey", "-algorithm", "ED25519", "-out", str(self.signing))
        self.public.write_text(firmware_public(self.signing), encoding="ascii")
        self.firmware.write_bytes(b"deterministic simulator firmware")

    def context(self, name: str) -> ssl.SSLContext | None:
        return tls_context(self.ca, self.pki / f"{name}.pem", self.pki / f"{name}.key")

    def start(self, name: str, extra: list[str] | None = None) -> Gateway:
        options = [
            "--tls-certificate",
            str(self.pki / "gateway.pem"),
            "--tls-key",
            str(self.pki / "gateway.key"),
            "--tls-client-ca",
            str(self.ca),
            "--bootstrap-certificate-sha256",
            self.admin_fingerprint,
            "--firmware-public-key-file",
            str(self.public),
            *(extra or []),
        ]
        gateway = Gateway(EDGE, self.folder, name, available_port(), available_port(), options, demo=False)
        self.addCleanup(gateway.stop)
        gateway.start(gateway.api(tls=self.admin))
        return gateway

    def assert_status(self, status: int, operation: Callable[..., object], *args: object) -> None:
        with self.assertRaises(ApiError) as raised:
            operation(*args)
        self.assertEqual(raised.exception.status, status)

    def test_mutual_tls_role_separation_and_simulated_ota(self) -> None:
        gateway = self.start("edge")
        api = gateway.api(tls=self.admin)
        unauthenticated = ssl.create_default_context(cafile=str(self.ca))
        with (
            contextlib.closing(
                http.client.HTTPSConnection(
                    "127.0.0.1", gateway.http_port, timeout=3, context=unauthenticated
                )
            ) as client,
            self.assertRaises((ssl.SSLError, ConnectionError)),
        ):
            client.request("GET", "/healthz")
            client.getresponse()
        self.assert_status(401, gateway.api(tls=self.device).request, "GET", "/api/v1/status")
        self.assert_status(
            401, gateway.api("admin." + "1" * 64, self.admin).request, "GET", "/api/v1/status"
        )
        self.assert_status(
            400,
            api.request,
            "POST",
            "/api/v1/devices",
            {"id": "unbound", "label": "Unbound device", "target": "simulator"},
        )
        dashboard = api.request("GET", "/", raw=True)
        self.assertIn(b"Operations overview", dashboard)
        self.assertIn(b"loadHistory", api.request("GET", "/app.js", raw=True))
        viewer = api.request(
            "PUT",
            "/api/v1/principals/viewer",
            {"role": "viewer", "certificate_sha256": self.analyst_fingerprint},
        )["bearer"]
        user = gateway.api(viewer, self.analyst)
        self.assert_status(403, user.request, "GET", "/api/v1/audit")
        self.assertEqual(user.request("GET", "/api/v1/status")["devices"], 0)
        token = api.request(
            "POST",
            "/api/v1/devices",
            {
                "id": "chiller",
                "label": "Chiller",
                "target": "simulator",
                "certificate_sha256": self.device_fingerprint,
            },
        )["token"]
        with (
            contextlib.closing(
                MqttDevice("127.0.0.1", gateway.mqtt_port, "chiller", token, self.admin)
            ) as impersonator,
            self.assertRaises(PermissionError),
        ):
            impersonator.connect()
        reading = {
            "sequence": 1,
            "timestamp_ms": 1234,
            "temperature": 46.0,
            "humidity": 20.0,
            "vibration": 1.0,
            "voltage": 230.0,
            "current": 2.0,
            "energy": 0.75,
        }
        with MqttDevice("127.0.0.1", gateway.mqtt_port, "chiller", token, self.device) as sensor:
            sensor.publish(reading)
            with self.assertRaises(OSError):
                sensor.publish({**reading, "sequence": 2, "humidity": -1.0})
        self.assertIn(b"chiller", user.request("GET", "/api/v1/telemetry?format=csv", raw=True))
        package = firmware_pack(self.firmware, self.signing, "simulator", 1, 3)
        endpoint = "/api/v1/devices/chiller/firmware"
        self.assert_status(403, user.request, "POST", endpoint, package)
        self.assert_status(400, api.request, "POST", endpoint, {**package, "image": "AAA="})
        api.request("POST", endpoint, package)
        api.request("POST", endpoint + "/transition", "activate")
        self.assertEqual(api.request("GET", endpoint)["running_version"], 1)
        api.request("POST", endpoint + "/transition", "recover")
        self.assertEqual(api.request("GET", endpoint)["confirmed_version"], 0)
        self.assert_status(409, api.request, "POST", endpoint, package)
        physical = {
            "id": "real",
            "label": "Physical Controller",
            "target": "esp32",
            "certificate_sha256": self.device_fingerprint,
        }
        api.request("POST", "/api/v1/devices", physical)
        self.assert_status(
            403, api.request, "PUT", "/api/v1/devices/real/actuator", {"state": "fan", "ttl_ms": 1000}
        )
        self.assert_status(
            403,
            api.request,
            "POST",
            "/api/v1/devices/real/firmware",
            firmware_pack(self.firmware, self.signing, "esp32", 1, 3),
        )
        self.assert_status(403, user.request, "POST", "/api/v1/sync", {"source": "viewer", "readings": []})

    def test_mtls_replication_and_source_binding(self) -> None:
        receiver = self.start("receiver")
        remote = receiver.api(tls=self.admin)
        link = remote.request(
            "PUT",
            "/api/v1/principals/plant",
            {"role": "replicator", "certificate_sha256": self.device_fingerprint},
        )["bearer"]
        token = self.folder / "link.token"
        token.write_text(link, encoding="ascii")
        identity = self.folder / "identity.pem"
        identity.write_bytes(
            (self.pki / "device.pem").read_bytes() + (self.pki / "device.key").read_bytes()
        )
        edge = self.start(
            "plant",
            [
                "--uplink",
                f"https://127.0.0.1:{receiver.http_port}",
                "--uplink-token-file",
                str(token),
                "--uplink-ca",
                str(self.ca),
                "--uplink-identity",
                str(identity),
            ],
        )
        local = edge.api(tls=self.admin)
        wait_for(
            lambda: local.request("GET", "/api/v1/status")["link"]["online"],
            "mutual TLS synchronization did not initialize",
        )
        bound = receiver.api(link, self.device)
        self.assert_status(
            403, bound.request, "POST", "/api/v1/sync", {"source": "another", "readings": []}
        )
        self.assert_status(401, receiver.api(link, self.admin).request, "GET", "/api/v1/sync/ready")
        token_value = local.request(
            "POST",
            "/api/v1/devices",
            {
                "id": "mill",
                "label": "Mill",
                "target": "simulator",
                "certificate_sha256": self.device_fingerprint,
            },
        )["token"]
        item = {
            "sequence": 1,
            "timestamp_ms": 4321,
            "temperature": 34.0,
            "humidity": 60.0,
            "vibration": 0.1,
            "voltage": 229.0,
            "current": 0.5,
            "energy": 1.25,
        }
        with MqttDevice("127.0.0.1", edge.mqtt_port, "mill", token_value, self.device) as sensor:
            sensor.publish(item)
        replica = wait_for(
            lambda: remote.request("GET", "/api/v1/replicas/plant"),
            "replication did not deliver the committed record",
        )
        self.assertEqual(replica[0]["sample"], item)

    def test_secure_cli_simulation_resumes_and_exports(self) -> None:
        gateway = self.start("cli")
        bearer = self.folder / "cli.token"
        bearer.write_text(f"admin.{gateway.secret}", encoding="ascii")
        credentials = self.folder / "fleet.json"
        command = [
            sys.executable,
            "-m",
            "aegis",
            "--api",
            f"https://127.0.0.1:{gateway.http_port}",
            "--token-file",
            str(bearer),
            "--ca",
            str(self.ca),
            "--certificate",
            str(self.pki / "admin.pem"),
            "--key",
            str(self.pki / "admin.key"),
        ]
        simulation = [
            "simulate",
            "--devices",
            "2",
            "--seed",
            "11",
            "--mqtt-port",
            str(gateway.mqtt_port),
            "--credentials",
            str(credentials),
            "--device-certificate",
            str(self.pki / "device.pem"),
            "--device-key",
            str(self.pki / "device.key"),
        ]
        for rounds, expected in ((3, 6), (2, 4)):
            reply = subprocess.run(
                [*command, *simulation, "--rounds", str(rounds)], check=True, capture_output=True, text=True
            )
            self.assertEqual(json.loads(reply.stdout)["acknowledged_readings"], expected)
        self.assertEqual(credentials.stat().st_mode & 0o077, 0)
        status = subprocess.run([*command, "status"], check=True, capture_output=True, text=True)
        self.assertEqual(json.loads(status.stdout)["telemetry"], 10)
        for format_name in ("json", "csv"):
            result = subprocess.run(
                [*command, "export", "--device", "motor-0002", "--format", format_name],
                check=True,
                capture_output=True,
                text=True,
            )
            if format_name == "json":
                positions = [item["sample"]["sequence"] for item in json.loads(result.stdout)]
            else:
                positions = [int(item["sequence"]) for item in csv.DictReader(result.stdout.splitlines())]
            self.assertEqual(positions, [1, 2, 3, 4, 5])

    def test_bootstrap_refuses_plaintext_outside_explicit_loopback(self) -> None:
        for additional, message in (
            ([], "configure the certificate"),
            (["--demo-loopback", "--http", "0.0.0.0:0"], "must bind to loopback"),
        ):
            result = subprocess.run(
                [str(EDGE.resolve()), *additional], check=False, capture_output=True, text=True
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(message, result.stderr)
