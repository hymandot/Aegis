from __future__ import annotations

import base64
import hashlib
import secrets
import subprocess
import tempfile
from pathlib import Path


def openssl(*arguments: str) -> bytes:
    return subprocess.run(["openssl", *arguments], check=True, capture_output=True).stdout


def fingerprint(certificate: Path) -> str:
    return hashlib.sha256(openssl("x509", "-in", str(certificate), "-outform", "DER")).hexdigest()


def issue_leaf(folder: Path, name: str, server: bool = False) -> Path:
    if not name or not name.isascii() or not all(char.isalnum() or char in "-_" for char in name):
        raise ValueError("invalid certificate name")
    certificate = folder / f"{name}.pem"
    key = folder / f"{name}.key"
    if certificate.exists() or key.exists():
        raise FileExistsError(name)
    with tempfile.TemporaryDirectory() as temporary:
        workspace = Path(temporary)
        csr = workspace / "leaf.csr"
        extensions = workspace / "extensions"
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage="
            + (
                "serverAuth\nsubjectAltName=DNS:localhost,DNS:edge,IP:127.0.0.1,IP:::1\n"
                if server
                else "clientAuth\n"
            ),
            encoding="ascii",
        )
        openssl(
            "req",
            "-new",
            "-newkey",
            "ed25519",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(csr),
            "-subj",
            f"/CN={name}",
        )
        openssl(
            "x509",
            "-req",
            "-in",
            str(csr),
            "-CA",
            str(folder / "ca.pem"),
            "-CAkey",
            str(folder / "ca.key"),
            "-set_serial",
            f"0x{secrets.token_hex(16)}",
            "-days",
            "7",
            "-extfile",
            str(extensions),
            "-out",
            str(certificate),
        )
    key.chmod(0o600)
    return certificate


def local_pki(folder: Path) -> None:
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if any(folder.iterdir()):
        raise FileExistsError("PKI fixture destination is not empty")
    openssl(
        "req",
        "-x509",
        "-newkey",
        "ed25519",
        "-nodes",
        "-keyout",
        str(folder / "ca.key"),
        "-out",
        str(folder / "ca.pem"),
        "-days",
        "7",
        "-subj",
        "/CN=Aegis Local Test CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    )
    (folder / "ca.key").chmod(0o600)
    issue_leaf(folder, "gateway", server=True)
    for role in ("admin", "analytics", "device"):
        issue_leaf(folder, role)
    for name in ("bootstrap.token",):
        with open(folder / name, "x", encoding="ascii", opener=private_open) as output:
            output.write(secrets.token_hex(32) + "\n")
    (folder / "admin.fingerprint").write_text(fingerprint(folder / "admin.pem") + "\n", encoding="ascii")


def private_open(path: str, flags: int) -> int:
    import os

    return os.open(path, flags, 0o600)


def firmware_pack(path: Path, key: Path, target: str, version: int, counter: int) -> dict[str, int | str]:
    if (
        not target
        or len(target) > 64
        or not target.isascii()
        or not all(char.isalnum() or char in "-_" for char in target)
    ):
        raise ValueError("invalid firmware target")
    if not 1 <= version <= 2**32 - 1 or not 1 <= counter <= 2**32 - 1:
        raise ValueError("invalid firmware version or security counter")
    with path.open("rb") as source:
        image = source.read(1024 * 1024 + 1)
    if not 1 <= len(image) <= 1024 * 1024:
        raise ValueError("firmware image must be between 1 byte and 1 MiB")
    image_hash = hashlib.sha256(image).hexdigest()
    with tempfile.TemporaryDirectory() as temporary:
        manifest = Path(temporary) / "manifest"
        manifest.write_bytes(
            f"aegis-ota-v1\n{target}\n{version}\n{counter}\n{image_hash}\n".encode("ascii")
        )
        signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(manifest))
    return {
        "target": target,
        "version": version,
        "security_counter": counter,
        "sha256": image_hash,
        "signature": base64.b64encode(signature).decode("ascii"),
        "image": base64.b64encode(image).decode("ascii"),
    }


def firmware_public(key: Path) -> str:
    der = openssl("pkey", "-in", str(key), "-pubout", "-outform", "DER")
    prefix = bytes.fromhex("302a300506032b6570032100")
    if len(der) != len(prefix) + 32 or not der.startswith(prefix):
        raise ValueError("the signing key must be Ed25519")
    return der[len(prefix) :].hex()
