from __future__ import annotations

import http.client
import json
import socket
import ssl
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self
from urllib.parse import urlsplit


class ApiError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status


def tls_context(ca: Path | None, certificate: Path | None, key: Path | None) -> ssl.SSLContext | None:
    if ca is None and certificate is None and key is None:
        return None
    if ca is None or certificate is None or key is None:
        raise ValueError("a CA, client certificate and client key are required together")
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certificate, key)
    return context


def local_host(value: str) -> bool:
    return value in ("127.0.0.1", "::1")


@dataclass(frozen=True)
class Api:
    origin: str
    bearer: str
    tls: ssl.SSLContext | None = None

    def request(self, method: str, path: str, body: object = None, raw: bool = False) -> Any:
        url = urlsplit(self.origin)
        if (
            not url.hostname
            or url.username
            or url.password
            or url.path not in ("", "/")
            or url.query
            or url.fragment
        ):
            raise ValueError("API address must be an origin")
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("API paths must be relative to the origin")
        connection: http.client.HTTPConnection
        if url.scheme == "https" and self.tls is not None:
            connection = http.client.HTTPSConnection(url.hostname, url.port, timeout=8, context=self.tls)
        elif url.scheme == "http" and local_host(url.hostname) and self.tls is None:
            connection = http.client.HTTPConnection(url.hostname, url.port, timeout=8)
        else:
            raise ValueError("only mutually authenticated HTTPS and explicit loopback HTTP are supported")
        headers = {"Connection": "close", "Authorization": f"Bearer {self.bearer}"}
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body, separators=(",", ":"), allow_nan=False).encode()
        try:
            connection.request(method, path, body=payload, headers=headers)
            response = connection.getresponse()
            data = response.read(4 * 1024 * 1024 + 1)
            if len(data) > 4 * 1024 * 1024:
                raise ValueError("gateway response exceeded the size limit")
            if response.status >= 300:
                raise ApiError(response.status, data.decode(errors="replace")[:300])
            if raw:
                return data
            return json.loads(data) if data else None
        finally:
            connection.close()


def field(value: str) -> bytes:
    raw = value.encode("utf-8")
    return struct.pack("!H", len(raw)) + raw


def mqtt_packet(header: int, body: bytes) -> bytes:
    size = len(body)
    output = bytearray([header])
    while True:
        digit = size % 128
        size //= 128
        output.append(digit | (128 if size else 0))
        if not size:
            return bytes(output) + body


def exact(stream: socket.socket, count: int) -> bytes:
    result = bytearray()
    while len(result) < count:
        part = stream.recv(count - len(result))
        if not part:
            raise ConnectionError("MQTT connection closed before acknowledgment")
        result.extend(part)
    return bytes(result)


class MqttDevice:
    def __init__(
        self, host: str, port: int, device: str, token: str, context: ssl.SSLContext | None = None
    ) -> None:
        if context is None and not local_host(host):
            raise ValueError("plaintext MQTT is restricted to loopback")
        self._host = host
        self._port = port
        self._device = device
        self._token = token
        self._context = context
        self._stream: socket.socket | None = None
        self._packet_id = 0

    def connect(self) -> None:
        self.close()
        stream = socket.create_connection((self._host, self._port), timeout=5)
        try:
            if self._context is not None:
                stream = self._context.wrap_socket(stream, server_hostname=self._host)
            stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            arguments = (
                field("MQTT")
                + b"\x04\xc2\x00\x3c"
                + field(self._device)
                + field(self._device)
                + field(self._token)
            )
            stream.sendall(mqtt_packet(0x10, arguments))
            ack = exact(stream, 4)
            if ack != b"\x20\x02\x00\x00":
                if ack == b"\x20\x02\x00\x04":
                    raise PermissionError("MQTT credentials rejected")
                raise ConnectionError("MQTT registration unavailable")
        except BaseException:
            stream.close()
            raise
        self._stream = stream

    def publish(self, sample: dict[str, int | float], retries: int = 0) -> float:
        payload = json.dumps(sample, separators=(",", ":"), allow_nan=False).encode()
        self._packet_id = self._packet_id % 65535 + 1
        packet_id = struct.pack("!H", self._packet_id)
        topic = field(f"aegis/{self._device}/telemetry")
        started = time.perf_counter()
        for attempt in range(retries + 1):
            try:
                if self._stream is None:
                    self.connect()
                stream = self._stream
                if stream is None:
                    raise ConnectionError("MQTT session unavailable")
                stream.sendall(mqtt_packet(0x3A if attempt else 0x32, topic + packet_id + payload))
                if exact(stream, 4) != b"\x40\x02" + packet_id:
                    raise ConnectionError("unexpected MQTT acknowledgment")
                return (time.perf_counter() - started) * 1000
            except PermissionError:
                self.close()
                raise
            except OSError:
                self.close()
                if attempt == retries:
                    raise
                time.sleep(min(0.1 * (attempt + 1), 1.0))
        raise ConnectionError("unable to publish")

    def close(self) -> None:
        if self._stream is not None:
            self._stream.close()
            self._stream = None

    def __enter__(self) -> Self:
        self.connect()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
