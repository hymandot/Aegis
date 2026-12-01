# REST, MQTT, and exports

In secure mode all listeners require a certificate issued by the configured client CA. On management routes send `Authorization: Bearer <principal>.<token>`. Request bodies are UTF-8 JSON with `Content-Type: application/json`. `GET /healthz` returns `204` after the TLS handshake. It does not disclose state. The API returns `400` for semantically invalid values, `401` for invalid credentials, `403` for missing permissions, `404` for missing resources, `409` for state conflicts, and `503` for capacity limits. Axum also uses `413`, `415`, and `422` for request-body errors. Secret-minting endpoints return credentials once.

## Roles and routes

All paths below are under `/api/v1`.

| Method and path | Roles | Body or behavior |
| --- | --- | --- |
| `GET /status` | admin, operator, viewer | Queue usage, telemetry and analysis counts, energy total, remote watermarks, and uplink availability |
| `GET /devices` | admin, operator, viewer | Digital twins in ID order. Use `after_device` and `limit` (up to 200) |
| `POST /devices` | admin | `id`, `label`, `target`, and `certificate_sha256`. Set `target` to `simulator` for virtual controls. Fingerprint required in secure mode |
| `GET /devices/{id}` | admin, operator, viewer | Specific twin |
| `PUT /devices/{id}/config` | admin, operator | `expected_interval_ms`, 100–3,600,000 |
| `POST /devices/{id}/rotate` | admin | `{}` retains the bound certificate. `certificate_sha256` can change it. Returns a new device token |
| `PUT /devices/{id}/lifecycle` | admin | `phase` is `suspended`, `active`, or `retired`. The first successfully authenticated MQTT connection registers a provisioned device. Retirement is permanent |
| `PUT /devices/{id}/actuator` | admin, operator | `state` is `off`, `fan`, or `alarm`. `ttl_ms` is 100–30,000 |
| `GET /devices/{id}/history` | admin, operator, viewer | Latest readings in ascending ID order, limited by `limit` up to 2,000 |
| `GET /devices/{id}/firmware` | admin, operator, viewer | Confirmed and running simulated version, monotonic floors, and candidate |
| `POST /devices/{id}/firmware` | admin | Signed `target`, `version`, `security_counter`, `sha256`, base64 `signature`, and base64 `image` |
| `POST /devices/{id}/firmware/transition` | admin | JSON string `"activate"`, `"confirm"`, or `"recover"` |
| `PUT /principals/{id}` | admin | `role` and `certificate_sha256`. Provisions or rotates the principal and returns a `bearer`. The `admin` name and role are reserved for each other |
| `DELETE /principals/{id}` | admin | Revokes a principal. The bootstrap administrator can be rotated |
| `GET /rules` | admin, operator, viewer | Configured rules |
| `PUT /rules` | admin, operator | `id`, optional `device`, `metric`, `above`, `threshold`, `cooldown_ms`, `enabled`, optional `actuator`. Replaces the rule and resets its cooldown state |
| `GET /alerts` | admin, operator, viewer | Recent threshold, anomaly, and maintenance alerts. `limit` up to 500 |
| `GET /audit` | admin | Recent privileged operations. `limit` up to 500 |
| `GET /telemetry` | admin, operator, viewer, analyst | `after` exclusive cursor, `limit` up to 2,000, optional `device` and `format=json` or `format=csv` |
| `POST /analysis` or `PUT /analysis` | analyst | One decision or an array of up to 128 decisions with `row_id`, `score`, `anomalous`, and `maintenance` |
| `GET /sync/ready` and `POST /sync` | replicator | Checks the receiver and pushes contiguous source `readings`. Principal name must match `source` |
| `GET /replicas/{id}` | admin, operator, viewer | Retained replica readings for source ID with `after`, `limit`, and `format` |

Use `python3 -m aegis request METHOD /api/v1/path --json-file file.json` for any route. `aegis export` follows cursors to stream all available pages. CSV uses a header and CRLF line endings. JSON exports contain nested sample objects. Exports reflect bounded retained history and an advancing cursor. Pause ingest or work from a database snapshot when a point-in-time export is required.

## MQTT device profile

Connect on port `8883` using MQTT 3.1.1 with the provisioned ID as both client ID and username and the issued token as password. Use a clean session, one in-flight QoS 1 publish per device, and a 5–120-second keepalive. Topic `aegis/<device-id>/telemetry` is exact. This listener supports `CONNECT`, QoS 1 `PUBLISH` with `PUBACK`, `PINGREQ` with `PINGRESP`, and `DISCONNECT`. It is an ingress endpoint for this profile. Full broker features such as subscription, retained messages, and Last Will are outside this protocol profile. Duplicate latest readings with identical values are safe to replay. On connection loss, retry the same unacknowledged measurement before advancing its sequence. An invalid, stale, oversized, or uncommitted publish receives no `PUBACK`.

```json
{
  "sequence": 1,
  "timestamp_ms": 1735689601000,
  "temperature": 33.25,
  "humidity": 48.5,
  "vibration": 0.81,
  "voltage": 229.5,
  "current": 4.2,
  "energy": 0.26775
}
```

Temperature is in degrees Celsius, humidity in percent, vibration in mm/s, voltage in volts, current in amperes, and cumulative energy in watt-hours. Keys are mandatory, extra keys are rejected, and sequences must be positive integers. Plaintext is available only through the explicit loopback demo mode.
