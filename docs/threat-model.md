# Threat model

## Assets and boundaries

The system protects telemetry integrity, availability of local ingestion, device and operator identities, firmware signing authority, and the integrity of automation state. Trust boundaries are the sensor LAN, management LAN, upstream WAN, release-signing workstation, and each host's SQLite files. The gateway host, SQLite administrator, issuing CA, and OTA signers are trusted. A compromised sensor can report plausible false data for its own identity.

| Threat | Control | Residual risk |
| --- | --- | --- |
| Device or API impersonation | TLS 1.3 mTLS; bearer or device secret plus pinned SHA-256 leaf fingerprint; per-device topic binding | Stolen leaf private key and corresponding secret give the thief that identity until rotation or suspension |
| Credential theft and reuse | CSPRNG-derived 256-bit secrets; SHA-256-only secret persistence; constant-time digest comparison; HTTPS, rotation, revocation and MQTT generation invalidation | Operations must protect CA material, bearer files, TLS private keys, and browser profiles |
| Topic injection, replay, and payload tampering | Exact MQTT topic, bounded framing, strict JSON and sensor ranges, monotonic sequences, bounded transaction queue | An authorized sensor can fabricate its own readings or make its own stream unavailable by advancing its sequence |
| Excess permissions or cross-source replication | Role-specific endpoints; receiver derives permitted namespace from the replicator principal; append-only authenticated source progress | An administrator can intentionally change device settings and issue valid credentials. A replicator controls its own source namespace |
| Load spikes or prolonged network partition | Connection, payload, database and queue quotas; short handshakes; history retention; durable no-ACK backpressure; retried sync | Authorized peers can consume connection and storage capacity. Reserve disk and plan upstream outages around the queue budget |
| Corrupt, unsigned, or old firmware | Ed25519 signatures; SHA-256 image digest; pinned key; target and monotonic floors; audited staging, trial, and recovery | The simulated state machine depends on host storage integrity and time. Hardware anti-rollback needs a secure boot chain and protected counters |
| Unsafe commands and faulty automation | Commands change simulated state only; per-device allowlist, role checks and expiring leases; device disablement clears state | Rule tuning and analytics output require human validation. There is no physical safety controller in this release |
| Audit and host tampering | SQLite transactions and bounded local audit for privileged changes, credentials, rules, and firmware operations | Local audit can be rewritten or rolled back by someone with host access. Forward audit snapshots to separately managed immutable storage where required |
| Dashboard injection and cross-site actions | CSP, same-origin API, no cookie-based auth, JavaScript-rendered data uses text nodes, credential kept in tab memory | A compromised origin can read its own DOM and memory. Browsers must be trusted with imported client identities |

## Deployment assumptions

Use an offline CA or an internal PKI and issue distinct leaf certificates to deployed devices, users, and services. The built-in PKI helper is a short-lived local fixture. Revoking a device or principal suspends its application access immediately on subsequent MQTT writes or HTTP requests. Removing a trust root or renewing the server certificate requires restarting the gateway with updated PEM files. There is no automatic CRL or OCSP fetch in offline mode.

Keep signing keys, application credentials and CA keys separate. Hold signing private keys outside the runtime. Protect the SQLite directory with filesystem permissions, backup controls and host disk encryption where needed. Recovery from a trusted firmware slot is simulated. A future physical implementation needs explicit authorization, signed boot partitions, protected counters, independent watchdogs and independent actuator safety interlocks. This release ships no hardware-control path.
