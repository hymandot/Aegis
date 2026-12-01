from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import csv
import itertools
import json
import os
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import quote, urlencode

from . import analytics, benchmark, security
from .protocol import Api, ApiError, MqttDevice, tls_context
from .simulator import Record, records


def output(value: Any) -> None:
    print(json.dumps(value, indent=2, allow_nan=False))


def make_api(args: argparse.Namespace) -> Api:
    if args.token_file is None:
        raise ValueError("--token-file is required")
    bearer = args.token_file.read_text(encoding="ascii").strip()
    return Api(args.api, bearer, tls_context(args.ca, args.certificate, args.key))


def save_credentials(path: Path, data: dict[str, Any]) -> None:
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            json.dump(data, file, allow_nan=False)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def simulate(args: argparse.Namespace) -> None:
    if not 1 <= args.devices <= 500 or not 1 <= args.rounds <= 1_000_000 or not 0 <= args.seed < 2**32:
        raise ValueError("invalid device count, round count or seed")
    api = make_api(args)
    context = (
        tls_context(args.ca, args.device_certificate, args.device_key)
        if args.device_certificate or args.device_key
        else None
    )
    cert = security.fingerprint(args.device_certificate) if args.device_certificate else None
    if context is None and api.tls is not None:
        raise ValueError("secure simulation requires --device-certificate and --device-key")
    state: dict[str, Any] = {
        "seed": args.seed,
        "device_count": args.devices,
        "gateway": args.api,
        "tokens": {},
    }
    if args.credentials.exists():
        state = json.loads(args.credentials.read_text(encoding="ascii"))
        if (state["seed"], state["device_count"], state["gateway"]) != (args.seed, args.devices, args.api):
            raise ValueError("credential file is bound to the original gateway, seed and fleet size")
    if args.credentials.exists() and args.credentials.stat().st_mode & 0o077:
        raise ValueError("simulator credential file must be readable by its owner only")
    clients: dict[str, MqttDevice] = {}
    starts: dict[str, int] = {}
    tokens = state["tokens"]
    try:
        for number in range(1, args.devices + 1):
            name = f"motor-{number:04d}"
            if name not in tokens:
                tokens[name] = api.request(
                    "POST",
                    "/api/v1/devices",
                    {
                        "id": name,
                        "label": f"Motor {number:04d}",
                        "target": "simulator",
                        "certificate_sha256": cert,
                    },
                )["token"]
                save_credentials(args.credentials, state)
            twin = api.request("GET", f"/api/v1/devices/{name}")
            starts[name] = twin["latest"]["sequence"] if twin["latest"] else 0
            clients[name] = MqttDevice(args.mqtt_host, args.mqtt_port, name, tokens[name], context)
        final = max(starts.values()) + args.rounds
        if final > 1_000_000:
            raise ValueError("simulator sequence limit is 1,000,000")

        def publish(record: Record) -> float:
            return clients[record["device"]].publish(record["sample"], retries=5)

        sent = 0
        with (
            concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool,
            contextlib.closing(records(args.simulator, args.devices, final, args.seed)) as stream,
        ):
            for round_records in itertools.batched(stream, args.devices):
                valid = [
                    item
                    for item in round_records
                    if starts[item["device"]]
                    < item["sample"]["sequence"]
                    <= starts[item["device"]] + args.rounds
                ]
                sent += len(list(pool.map(publish, valid)))
        output({"devices": len(clients), "acknowledged_readings": sent})
    finally:
        for client in clients.values():
            client.close()


def export(args: argparse.Namespace) -> None:
    api = make_api(args)
    endpoint = (
        "/api/v1/telemetry" if args.replica is None else f"/api/v1/replicas/{quote(args.replica, safe='')}"
    )
    if args.device is not None and args.replica is not None:
        raise ValueError("device filters apply to local exports")
    destination: TextIO
    with contextlib.ExitStack() as stack:
        destination = (
            stack.enter_context(args.output.open("x", encoding="utf-8", newline=""))
            if args.output
            else sys.stdout
        )
        cursor = 0
        first = True
        if args.format == "json":
            destination.write("[\n")
        while True:
            query = {"after": cursor, "limit": 1000, "format": args.format}
            if args.device:
                query["device"] = args.device
            response = api.request("GET", f"{endpoint}?{urlencode(query)}", raw=args.format == "csv")
            if args.format == "csv":
                lines = response.decode("utf-8").splitlines()
                if first:
                    destination.write(lines[0] + "\r\n")
                if len(lines) == 1:
                    break
                destination.writelines(line + "\r\n" for line in lines[1:])
                cursor = int(next(csv.reader([lines[-1]]))[0])
                first = False
            else:
                if not response:
                    break
                for item in response:
                    if not first:
                        destination.write(",\n")
                    destination.write(json.dumps(item, allow_nan=False, separators=(",", ":")))
                    first = False
                cursor = response[-1]["id"]
        if args.format == "json":
            destination.write("\n]\n")


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="aegis", description="Aegis edge operations and simulation CLI")
    root.add_argument("--api", default=os.environ.get("AEGIS_API", "http://127.0.0.1:8080"))
    root.add_argument("--token-file", type=Path, default=os.environ.get("AEGIS_TOKEN_FILE"))
    root.add_argument("--ca", type=Path)
    root.add_argument("--certificate", type=Path)
    root.add_argument("--key", type=Path)
    commands = root.add_subparsers(dest="command", required=True)
    commands.add_parser("status", help="display current gateway and uplink status")
    request = commands.add_parser("request", help="call a versioned REST endpoint")
    request.add_argument("method", choices=("GET", "POST", "PUT", "DELETE"))
    request.add_argument("path")
    request.add_argument("--json-file", type=Path)
    exporter = commands.add_parser("export", help="stream JSON or CSV telemetry")
    exporter.add_argument("--format", choices=("json", "csv"), default="json")
    exporter.add_argument("--device")
    exporter.add_argument("--replica")
    exporter.add_argument("--output", type=Path)
    worker = commands.add_parser("analytics", help="run the local analytics worker")
    worker.add_argument("--state", type=Path, required=True)
    worker.add_argument("--once", action="store_true")
    for name in ("simulate", "benchmark", "evaluate"):
        command = commands.add_parser(name)
        command.add_argument("--simulator", type=Path, default=Path("target/aegis-simulator"))
        command.add_argument("--devices", type=int, default=100)
        command.add_argument("--rounds", type=int, default=80 if name != "evaluate" else 100)
        command.add_argument("--seed", type=int, default=20261)
        if name == "benchmark":
            command.add_argument("--gateway", type=Path, default=Path("target/release/aegis-edge"))
            command.add_argument("--output", type=Path)
        if name == "simulate":
            command.add_argument("--mqtt-host", default="127.0.0.1")
            command.add_argument("--mqtt-port", type=int, default=8883)
            command.add_argument("--credentials", type=Path, required=True)
            command.add_argument("--device-certificate", type=Path)
            command.add_argument("--device-key", type=Path)
    pki = commands.add_parser("local-pki", help="generate a local testing CA and leaf certificates")
    pki.add_argument("destination", type=Path)
    certificate = commands.add_parser("fingerprint", help="print a certificate's SHA-256 DER fingerprint")
    certificate.add_argument("certificate_file", type=Path)
    public = commands.add_parser("firmware-public", help="print a signing key's raw Ed25519 public key")
    public.add_argument("private_key", type=Path)
    pack = commands.add_parser(
        "firmware-pack", help="create a signed simulator firmware manifest and image"
    )
    pack.add_argument("image", type=Path)
    pack.add_argument("private_key", type=Path)
    pack.add_argument("--target", default="simulator")
    pack.add_argument("--version", type=int, required=True)
    pack.add_argument("--counter", type=int, required=True)
    return root


def main() -> int:
    args = parser().parse_args()
    try:
        if args.command == "status":
            output(make_api(args).request("GET", "/api/v1/status"))
        elif args.command == "request":
            data = json.loads(args.json_file.read_text(encoding="utf-8")) if args.json_file else None
            output(make_api(args).request(args.method, args.path, data))
        elif args.command == "export":
            export(args)
        elif args.command == "analytics":
            output({"analyzed": analytics.worker(make_api(args), args.state, args.once)})
        elif args.command == "simulate":
            simulate(args)
        elif args.command == "benchmark":
            benchmark.report(
                benchmark.partition(args.gateway, args.simulator, args.devices, args.rounds, args.seed),
                args.output,
            )
        elif args.command == "evaluate":
            output(analytics.evaluate(args.simulator, args.devices, args.rounds, args.seed))
        elif args.command == "local-pki":
            security.local_pki(args.destination)
        elif args.command == "fingerprint":
            print(security.fingerprint(args.certificate_file))
        elif args.command == "firmware-public":
            print(security.firmware_public(args.private_key))
        elif args.command == "firmware-pack":
            output(
                security.firmware_pack(
                    args.image, args.private_key, args.target, args.version, args.counter
                )
            )
        return 0
    except (ApiError, OSError, RuntimeError, ValueError, subprocess.SubprocessError, ssl.SSLError) as error:
        print(f"aegis: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


raise SystemExit(main())
