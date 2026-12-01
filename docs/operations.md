# Operations and deployment

## Mutual TLS

Obtain a PEM server certificate and private key, the trusted client CA PEM, and a client certificate identifying the administrator. The server certificate must include the gateway address in its SAN. Compute the client fingerprint over the leaf DER encoding with `PYTHONPATH=python python3 -m aegis fingerprint admin.pem`. Generate a unique bootstrap token with `openssl rand -hex 32`, store it in a mode-0600 file, and prefix it with `admin.` for REST clients. Use `--tls-certificate`, `--tls-key`, `--tls-client-ca`, `--bootstrap-token-file`, and `--bootstrap-certificate-sha256` (or `--bootstrap-certificate-sha256-file`). New databases require the token and administrator fingerprint. A gateway with existing storage uses the identity already enrolled.

Obtain separate certificates for device, viewer, operator, analyst, and replication use. For the embedded dashboard, import the appropriate individual certificate/private key (for example as PKCS#12) and local CA into a trusted browser profile. The bearer is kept only in the open application tab. For the CLI, pass `--api https://127.0.0.1:8080 --ca ca.pem --certificate viewer.pem --key viewer.key --token-file viewer.token` before the subcommand. Take a consistent SQLite backup using SQLite's online backup API or by stopping the service and copying the database and any WAL files together. Keep backups private and test restoration before relying on them.

To rotate an API credential, call `PUT /api/v1/principals/{id}` with the same role and the intended leaf fingerprint. Write the new bearer to a private file. To rotate a device secret and certificate, use the device's `rotate` route, update its local credentials, and reconnect. To rotate the CA or a server certificate, plan a listener restart with the new PEM material and compatible client trust.

## Synchronization and analytics

On the receiver, create a `replicator` principal whose ID equals the sending edge `--source` and bind it to that edge's outbound client certificate. Use a private bearer file for `--uplink-token-file`. A sender uses an HTTPS origin for `--uplink`, the receiver CA PEM for `--uplink-ca`, and a PEM file containing its outbound client certificate chain and private key for `--uplink-identity`. A source's replication mode is persisted with the source identity. Rotate the shared credential during a coordinated restart of the sender. Review queue depth and last successful sync under `/api/v1/status` and use `aegis export --replica SOURCE` on the receiver to confirm availability.

Create a separate `analyst` principal and run `aegis analytics --state models.sqlite3` with that principal's TLS identity and bearer. `--once` processes the current local backlog and exits. Run one worker per gateway and retain enough local telemetry for the expected worker downtime. Keep each analytics checkpoint with its original gateway database.

## Docker Compose

The included Compose setup uses mTLS, host loopback port mappings, private certificate mounts, an unprivileged user, read-only containers, and resource limits. For a local evaluation, create the short-lived fixture and directories as the host user.

```sh
export PYTHONPATH=python
export AEGIS_UID="$(id -u)" AEGIS_GID="$(id -g)"
umask 077
mkdir -p .aegis data/edge data/analytics
python3 -m aegis local-pki .aegis/pki
printf 'admin.%s\n' "$(cat .aegis/pki/bootstrap.token)" > .aegis/admin.token
docker compose up --build -d edge
```

Provision the analytics role using the generated leaf, store the bearer, and start the optional service.

```sh
fingerprint="$(python3 -m aegis fingerprint .aegis/pki/analytics.pem)"
printf '{"role":"analyst","certificate_sha256":"%s"}\n' "$fingerprint" > .aegis/analytics.json
python3 -m aegis --api https://127.0.0.1:8080 --ca .aegis/pki/ca.pem \
  --certificate .aegis/pki/admin.pem --key .aegis/pki/admin.key \
  --token-file .aegis/admin.token request PUT /api/v1/principals/analytics \
  --json-file .aegis/analytics.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["bearer"])' > .aegis/analytics.token
docker compose --profile analytics up -d analytics
```

For a secure test fleet, run the simulator against HTTPS and pass the fixture `device.pem` and `device.key` with `--device-certificate` and `--device-key`. Each simulated device still receives its own application token. Deployed systems should issue one certificate per device.

## Signed simulated firmware

Generate a separate Ed25519 signing key with `openssl genpkey -algorithm ED25519` and protect it off the runtime host. Extract its verification key using `aegis firmware-public` and pass the raw-hex file to the gateway with `--firmware-public-key-file`. Sign a simulator image with `aegis firmware-pack IMAGE KEY --version VERSION --counter COUNTER`, then submit the resulting JSON to the device firmware route. The signed UTF-8 message has five LF-terminated lines containing `aegis-ota-v1`, the target, version, security counter, and lowercase SHA-256 digest in that order. Stage, activate, verify the simulated status, and explicitly confirm. Use `recover` to discard the candidate. A trial that runs out of time recovers automatically. The device must be active to stage, activate, or confirm.
