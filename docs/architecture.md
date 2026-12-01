# Architecture

```mermaid
flowchart LR
    Device[Devices or C++ simulator] -->|MQTT 3.1.1 TLS 1.3 QoS 1| Edge[Tokio edge gateway]
    UI[TypeScript dashboard and Python CLI] <-->|Axum REST and TLS 1.3| Edge
    Edge <-->|SQLite transactions| Store[(Twins, telemetry, audit, outbox)]
    Worker[Python analytics worker] <-->|Read telemetry and write scores| Edge
    Worker --> Models[(Local model checkpoints)]
    Edge --> Rules[Threshold and cooldown rules]
    Rules --> Actuator[Leased simulated actuator state]
    Edge -->|Ordered HTTPS mTLS batches| Receiver[Upstream Aegis receiver]
    Receiver --> Replica[(Replica rows and source watermarks)]
```

## Telemetry and durability

```mermaid
sequenceDiagram
    participant D as Sensor
    participant E as Edge
    participant S as Edge SQLite
    participant R as Receiver
    participant U as Receiver SQLite
    D->>E: PUBLISH device sequence and reading
    E->>S: Commit reading, twin, rule effects and outbox row
    S-->>E: Committed under WAL synchronous FULL
    E-->>D: PUBACK
    Note over E,R: WAN unavailable, bounded outbox grows
    E->>R: Authenticated contiguous batch after reconnect
    R->>U: Commit replica records and source watermark
    U-->>R: Committed
    R-->>E: Acknowledge final source ID
    E->>S: Remove acknowledged outbox prefix
```

Each device maintains its own increasing sequence. The gateway acknowledges identical replay of the latest sequence and rejects altered or stale samples. Sensor timestamps describe the measurement. Edge receive time controls liveness, rules, and leases. The twin combines the latest metrics, health, configuration, current simulated actuator state, and confirmed firmware version. A timeout of three expected reading intervals marks an active device offline. Historical pages use gateway IDs, independent of device sequences.

The receiver scopes its replication watermark to the authenticated source. It accepts retry of a committed prefix, rejects gaps, and advances the watermark in the same transaction as the replica rows. History expiry has no effect on outstanding outbox copies or deduplication watermarks. The queue replicates telemetry and its original receive time. Twins, rules, local alerts, credentials, audit records, and OTA state remain local to each gateway. Restore an edge database with its receiver relationship intact. A replacement installation with fresh storage requires a fresh source identity.

SQLite uses one serialized writer behind a bounded asynchronous work queue, separate from the Tokio I/O threads. Defaults are 50,000 pending telemetry rows, 100,000 retained local readings, 100,000 retained replica readings across sources, a 256 MiB SQLite main database, 256 HTTP connections, 1,024 MQTT connections, and 64 scheduled database operations. History shrinks as new IDs arrive. Raw readings are capped at 2 KiB and OTA images at 1 MiB. Audit and alerts each retain the last 10,000 rows. SQLite WAL files can temporarily extend beyond the main-file limit. Size filesystem space and disk failure monitoring separately.

When storage or the outbox is full, the gateway rejects new publishes before acknowledging them. Existing local twin and history queries remain available subject to the connection and work limits. Devices can retry without a sequence advance. Client software must retain any unacknowledged measurements it wants to preserve through a device crash. The built-in simulator retries individual sends and can reconstruct deterministic readings from the gateway’s last committed device sequence.

## Local intelligence

Rules compare a named metric to a threshold and optionally request a five-second simulated actuator lease. Manual leases last 100 ms to 30 seconds. State resolves to off on expiry, lifecycle disablement, or loss of telemetry liveness. A genuinely new offline-to-online transition clears a prior manual lease before processing current automation rules.

The Python worker uses per-device online mean and variance with a 20-reading warmup, bounded update weight, sensor noise floors, and exclusion of outliers from baseline learning. It fits an eight-reading linear vibration trend for wear warnings and flags energy counter resets separately. It writes deterministic decisions in bounded REST batches, then commits the models and last processed ID locally. After a crash, resequencing the same retained observations produces the same database results. Keep enough history for the worker’s expected downtime. A local reading that has already aged out cannot be analyzed.

## Firmware trials

An administrator signs a domain-separated manifest externally using an Ed25519 key. The gateway pins a configured public key and verifies the manifest, target, image digest, version, and security counter before staging. Activation records monotonic floors and starts a 30-second trial. Explicit confirmation promotes the candidate to the confirmed slot. Manual recovery or the watchdog discards the candidate and resumes the last confirmed simulated version. The version and security floors remain raised after a failed trial. The trial runs in the digital twin state machine. See [the threat model](threat-model.md) for what must change before a physical rollout.
