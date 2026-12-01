use crate::model::{
    digest, now_ms, valid_hash, valid_id, valid_token, Analysis, DeviceConfig, DeviceInput, Fault,
    Principal, Reading, Result, Role, Rule, Sample, SyncAck, SyncBatch, BATCH_SIZE,
    MAX_DEVICE_COUNT, MAX_RULE_COUNT,
};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

const SCHEMA: &str = include_str!("schema.sql");
const MAX_ALERTS: i64 = 10_000;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub outbox: i64,
    pub history: i64,
    pub storage_mib: u32,
    pub replication: bool,
    pub demo: bool,
}

#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
    permits: Arc<Semaphore>,
    pub limits: Limits,
}

#[derive(Debug, Clone)]
pub struct DeviceSession {
    pub id: String,
    pub generation: i64,
}

pub(crate) fn encode(value: &impl Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|_| Fault::Invalid("invalid JSON value"))
}

pub(crate) fn decode<T: DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value).map_err(|_| Fault::Invalid("invalid stored record"))
}

pub(crate) fn audit(db: &Transaction<'_>, actor: &str, action: &str, target: &str) -> Result<()> {
    db.execute(
        "INSERT INTO audit(time_ms, actor, action, target) VALUES(?, ?, ?, ?)",
        params![now_ms(), actor, action, target],
    )?;
    db.execute(
        "DELETE FROM audit WHERE id <= last_insert_rowid() - ?",
        [MAX_ALERTS],
    )?;
    Ok(())
}

fn alert(
    db: &Transaction<'_>,
    device: &str,
    source: &str,
    kind: &str,
    detail: f64,
    time: i64,
) -> Result<()> {
    db.execute(
        "INSERT INTO alerts(time_ms, device, source, kind, score) VALUES(?, ?, ?, ?, ?)",
        params![time, device, source, kind, detail],
    )?;
    db.execute(
        "DELETE FROM alerts WHERE id <= last_insert_rowid() - ?",
        [MAX_ALERTS],
    )?;
    Ok(())
}

fn secret() -> Result<String> {
    let mut bytes = [0; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Fault::Worker)?;
    Ok(hex::encode(bytes))
}

fn check_secret(expected: &[u8], token: &str) -> Result<()> {
    if !valid_token(token) || !bool::from(digest(token.as_bytes()).as_slice().ct_eq(expected)) {
        Err(Fault::Unauthorized)
    } else {
        Ok(())
    }
}

fn check_peer(expected: Option<&str>, peer: Option<&str>) -> Result<()> {
    if expected.is_some() && expected != peer {
        Err(Fault::Unauthorized)
    } else {
        Ok(())
    }
}

fn retained_count(db: &Connection) -> Result<i64> {
    Ok(db.query_row(
        "SELECT COALESCE((SELECT MAX(id) FROM outbox) - (SELECT MIN(id) FROM outbox) + 1, 0)",
        [],
        |row| row.get(0),
    )?)
}

impl Store {
    pub fn open(
        path: &Path,
        limits: Limits,
        bootstrap_token: Option<&str>,
        bootstrap_peer: Option<&str>,
        source: &str,
    ) -> Result<Self> {
        if !valid_id(source)
            || limits.outbox < 1
            || limits.history < 1
            || !(16..=4096).contains(&limits.storage_mib)
        {
            return Err(Fault::Invalid("invalid gateway limits or identity"));
        }
        #[cfg(unix)]
        {
            use std::{
                fs::OpenOptions,
                io::ErrorKind,
                os::unix::fs::{OpenOptionsExt, PermissionsExt},
            };
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
            {
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    let metadata = std::fs::metadata(path).map_err(Fault::Filesystem)?;
                    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
                        return Err(Fault::Invalid("database must be a private regular file"));
                    }
                }
                Err(error) => return Err(Fault::Filesystem(error)),
            }
        }
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(3))?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA cache_size=-8192; PRAGMA journal_size_limit=8388608; PRAGMA wal_autocheckpoint=256;")?;
        let page_size: u64 = connection.pragma_query_value(None, "page_size", |row| row.get(0))?;
        connection.pragma_update(
            None,
            "max_page_count",
            u64::from(limits.storage_mib) * 1024 * 1024 / page_size,
        )?;
        connection.execute_batch(SCHEMA)?;
        let db = connection.transaction()?;
        let persisted: Option<String> = db
            .query_row("SELECT value FROM metadata WHERE key='source'", [], |r| {
                r.get(0)
            })
            .optional()?;
        if let Some(persisted) = persisted {
            if persisted != source {
                return Err(Fault::Conflict(
                    "database belongs to another gateway identity",
                ));
            }
        } else {
            let token =
                bootstrap_token
                    .filter(|token| valid_token(token))
                    .ok_or(Fault::Invalid(
                        "new storage requires a 64-digit lowercase hexadecimal bootstrap token",
                    ))?;
            db.execute(
                "INSERT INTO metadata(key, value) VALUES('source', ?)",
                [source],
            )?;
            db.execute(
                "INSERT INTO metadata(key, value) VALUES('replication', ?)",
                [i64::from(limits.replication)],
            )?;
            let peer = bootstrap_peer.filter(|value| valid_hash(value));
            if !limits.demo && peer.is_none() {
                return Err(Fault::Invalid(
                    "new storage requires the bootstrap administrator certificate fingerprint",
                ));
            }
            db.execute(
                "INSERT INTO metadata(key, value) VALUES('demo', ?)",
                [i64::from(limits.demo)],
            )?;
            db.execute(
                "INSERT INTO principals(name, role, secret, peer) VALUES('admin', 'admin', ?, ?)",
                params![digest(token.as_bytes()).as_slice(), peer],
            )?;
            audit(&db, "system", "bootstrap", source)?;
        }
        let replication: String = db.query_row(
            "SELECT value FROM metadata WHERE key='replication'",
            [],
            |r| r.get(0),
        )?;
        if replication != if limits.replication { "1" } else { "0" } {
            return Err(Fault::Conflict("database replication mode cannot change"));
        }
        let demo: String =
            db.query_row("SELECT value FROM metadata WHERE key='demo'", [], |r| {
                r.get(0)
            })?;
        if demo != if limits.demo { "1" } else { "0" } {
            return Err(Fault::Conflict("database security mode cannot change"));
        }
        db.commit()?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            permits: Arc::new(Semaphore::new(64)),
            limits,
        })
    }

    pub(crate) async fn run<T, F>(&self, work: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| Fault::Capacity("storage queue is busy"))?;
        let connection = self.connection.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut connection = connection.lock().map_err(|_| Fault::Worker)?;
            work(&mut connection)
        })
        .await
        .map_err(|_| Fault::Worker)?
    }

    pub async fn principal(
        &self,
        name: String,
        token: String,
        peer: Option<String>,
    ) -> Result<Principal> {
        if !valid_id(&name) || !valid_token(&token) {
            return Err(Fault::Unauthorized);
        }
        self.run(move |db| {
            let row = db
                .query_row(
                    "SELECT role, secret, peer FROM principals WHERE name=? AND enabled=1",
                    [&name],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    },
                )
                .optional()?;
            let (role, expected, bound) = row.ok_or(Fault::Unauthorized)?;
            check_secret(&expected, &token)?;
            check_peer(bound.as_deref(), peer.as_deref())?;
            Ok(Principal {
                name,
                role: Role::parse(&role)?,
            })
        })
        .await
    }

    pub async fn provision_principal(
        &self,
        actor: String,
        name: String,
        role: Role,
        peer: Option<String>,
    ) -> Result<String> {
        if !valid_id(&name)
            || peer.as_deref().is_some_and(|value| !valid_hash(value))
            || (!self.limits.demo && peer.is_none())
            || (role == Role::Admin && name != "admin")
            || (name == "admin" && role != Role::Admin)
        {
            return Err(Fault::Invalid("invalid principal identity or role"));
        }
        self.run(move |db| {
            let db = db.transaction()?;
            let count: i64 = db.query_row("SELECT COUNT(*) FROM principals", [], |r| r.get(0))?;
            let exists: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM principals WHERE name=?)", [&name], |r| r.get(0))?;
            if !exists && count >= 1024 { return Err(Fault::Capacity("principal quota reached")); }
            let token = secret()?;
            db.execute("INSERT INTO principals(name, role, secret, peer) VALUES(?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET role=excluded.role, secret=excluded.secret, peer=excluded.peer, enabled=1", params![name, role.name(), digest(token.as_bytes()).as_slice(), peer])?;
            audit(&db, &actor, "principal_provision_or_rotate", &name)?;
            db.commit()?;
            Ok(token)
        }).await
    }

    pub async fn revoke_principal(&self, actor: String, name: String) -> Result<()> {
        if name == "admin" {
            return Err(Fault::Forbidden);
        }
        self.run(move |db| {
            let db = db.transaction()?;
            if db.execute("UPDATE principals SET enabled=0 WHERE name=?", [&name])? == 0 {
                return Err(Fault::Missing);
            }
            audit(&db, &actor, "principal_revoke", &name)?;
            db.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn provision_device(&self, actor: String, input: DeviceInput) -> Result<String> {
        if !valid_id(&input.id)
            || !valid_id(&input.target)
            || input.label.is_empty()
            || input.label.len() > 128
            || input.label.chars().any(char::is_control)
            || input
                .certificate_sha256
                .as_deref()
                .is_some_and(|value| !valid_hash(value))
            || (!self.limits.demo && input.certificate_sha256.is_none())
        {
            return Err(Fault::Invalid(
                "invalid device identity, label, target or certificate fingerprint",
            ));
        }
        self.run(move |db| {
            let db = db.transaction()?;
            let exists: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?)", [&input.id], |r| r.get(0))?;
            if exists { return Err(Fault::Conflict("device already provisioned")); }
            let count: i64 = db.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0))?;
            if count >= MAX_DEVICE_COUNT { return Err(Fault::Capacity("device quota reached")); }
            let token = secret()?;
            db.execute("INSERT INTO devices(id, label, target, secret, peer, config) VALUES(?, ?, ?, ?, ?, ?)", params![input.id, input.label, input.target, digest(token.as_bytes()).as_slice(), input.certificate_sha256, encode(&DeviceConfig::default())?])?;
            audit(&db, &actor, "device_provision", &input.id)?;
            db.commit()?;
            Ok(token)
        }).await
    }

    pub async fn device_session(
        &self,
        id: String,
        token: String,
        peer: Option<String>,
    ) -> Result<DeviceSession> {
        if !valid_id(&id) || !valid_token(&token) {
            return Err(Fault::Unauthorized);
        }
        self.run(move |db| {
            let db = db.transaction()?;
            let row = db.query_row("SELECT secret, peer, generation, phase FROM devices WHERE id=? AND phase IN ('provisioned','active')", [&id], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?))).optional()?;
            let (expected, bound, generation, phase) = row.ok_or(Fault::Unauthorized)?;
            check_secret(&expected, &token)?;
            check_peer(bound.as_deref(), peer.as_deref())?;
            db.execute("UPDATE devices SET phase='active', generation=generation+1 WHERE id=?", [&id])?;
            if phase == "provisioned" {
                audit(&db, &id, "device_register", &id)?;
            }
            db.commit()?;
            Ok(DeviceSession { id, generation: generation + 1 })
        }).await
    }

    pub async fn rotate_device(
        &self,
        actor: String,
        id: String,
        peer: Option<String>,
    ) -> Result<String> {
        if peer.as_deref().is_some_and(|value| !valid_hash(value)) {
            return Err(Fault::Invalid("invalid certificate fingerprint"));
        }
        self.run(move |db| {
            let db = db.transaction()?;
            let token = secret()?;
            if db.execute("UPDATE devices SET secret=?, peer=COALESCE(?, peer), generation=generation+1 WHERE id=? AND phase!='retired'", params![digest(token.as_bytes()).as_slice(), peer, id])? == 0 { return Err(Fault::Missing); }
            audit(&db, &actor, "device_rotate", &id)?;
            db.commit()?;
            Ok(token)
        }).await
    }

    pub async fn lifecycle(&self, actor: String, id: String, phase: String) -> Result<()> {
        if !matches!(phase.as_str(), "active" | "suspended" | "retired") {
            return Err(Fault::Invalid("invalid lifecycle state"));
        }
        self.run(move |db| {
            let db = db.transaction()?;
            let old: String = db.query_row("SELECT phase FROM devices WHERE id=?", [&id], |r| r.get(0)).optional()?.ok_or(Fault::Missing)?;
            if !matches!((old.as_str(), phase.as_str()), ("active" | "provisioned", "suspended" | "retired") | ("suspended", "active" | "retired")) { return Err(Fault::Conflict("invalid lifecycle transition")); }
            db.execute("UPDATE devices SET phase=?, generation=generation+1, last_seen=NULL, actuator='off', actuator_until=0 WHERE id=?", params![phase, id])?;
            if phase != "active" {
                let canceled = db.execute("DELETE FROM ota_images WHERE device=? AND slot='candidate'", [&id])?;
                if canceled != 0 { audit(&db, &actor, "firmware_cancel_disabled_device", &id)?; }
            }
            audit(&db, &actor, &format!("device_{phase}"), &id)?;
            db.commit()?;
            Ok(())
        }).await
    }

    pub async fn configure(&self, actor: String, id: String, config: DeviceConfig) -> Result<()> {
        if !(100..=3_600_000).contains(&config.expected_interval_ms) {
            return Err(Fault::Invalid("invalid expected interval"));
        }
        self.run(move |db| {
            let db = db.transaction()?;
            if db.execute(
                "UPDATE devices SET config=? WHERE id=? AND phase!='retired'",
                params![encode(&config)?, id],
            )? == 0
            {
                return Err(Fault::Missing);
            }
            audit(&db, &actor, "device_configure", &id)?;
            db.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn ingest(&self, session: DeviceSession, sample: Sample) -> Result<()> {
        sample.validate()?;
        let limits = self.limits;
        self.run(move |db| {
            let db = db.transaction()?;
            let stored: Option<(i64, Option<String>)> = db.query_row("SELECT last_sequence, latest FROM devices WHERE id=? AND phase='active' AND generation=?", params![session.id, session.generation], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            let (last, previous) = stored.ok_or(Fault::Unauthorized)?;
            let body = encode(&sample)?;
            if last == sample.sequence {
                return if previous.as_deref() == Some(body.as_str()) { Ok(()) } else { Err(Fault::Conflict("sequence payload changed")) };
            }
            if sample.sequence < last { return Err(Fault::Conflict("stale telemetry sequence")); }
            if limits.replication && retained_count(&db)? >= limits.outbox { return Err(Fault::Capacity("outbox is full")); }
            let time = now_ms();
            db.execute("INSERT INTO telemetry(device, received_ms, sample) VALUES(?, ?, ?)", params![session.id, time, body])?;
            let row_id = db.last_insert_rowid();
            if limits.replication {
                db.execute("INSERT INTO outbox(id, device, received_ms, sample) VALUES(?, ?, ?, ?)", params![row_id, session.id, time, body])?;
            }
            db.execute("UPDATE devices SET actuator='off', actuator_until=0 WHERE id=? AND actuator_until>0 AND (last_seen IS NULL OR ?-last_seen>3 * json_extract(config, '$.expected_interval_ms'))", params![session.id, time])?;
            db.execute("UPDATE devices SET last_sequence=?, latest=?, last_seen=? WHERE id=?", params![sample.sequence, body, time, session.id])?;
            db.execute("DELETE FROM telemetry WHERE id <= ?", [row_id - limits.history])?;
            apply_rules(&db, &session.id, &sample, time)?;
            db.commit()?;
            Ok(())
        }).await
    }

    pub async fn devices(&self, after: String, limit: u32) -> Result<Vec<Value>> {
        self.run(move |db| {
            let mut query = db.prepare("SELECT id, label, target, phase, config, last_seen, latest, actuator, actuator_until, firmware_version FROM devices WHERE id > ? ORDER BY id LIMIT ?")?;
            let rows = query.query_map(params![after, limit.clamp(1, 200)], twin_row)?;
            Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
        }).await
    }

    pub async fn device(&self, id: String) -> Result<Value> {
        self.run(move |db| {
            db.query_row("SELECT id, label, target, phase, config, last_seen, latest, actuator, actuator_until, firmware_version FROM devices WHERE id=?", [&id], twin_row).optional()?.ok_or(Fault::Missing)
        }).await
    }

    pub async fn readings(
        &self,
        device: Option<String>,
        after: i64,
        limit: u32,
    ) -> Result<Vec<Reading>> {
        self.run(move |db| {
            if let Some(device) = device {
                let mut query = db.prepare("SELECT id, device, received_ms, sample FROM telemetry WHERE device=? AND id>? ORDER BY id LIMIT ?")?;
                read_rows(&mut query, params![device, after.max(0), limit.clamp(1, 2000)])
            } else {
                let mut query = db.prepare("SELECT id, device, received_ms, sample FROM telemetry WHERE id>? ORDER BY id LIMIT ?")?;
                read_rows(&mut query, params![after.max(0), limit.clamp(1, 2000)])
            }
        }).await
    }

    pub async fn history(&self, device: String, limit: u32) -> Result<Vec<Reading>> {
        self.run(move |db| {
            let mut query = db.prepare("SELECT id, device, received_ms, sample FROM telemetry WHERE device=? ORDER BY id DESC LIMIT ?")?;
            let mut readings = read_rows(&mut query, params![device, limit.clamp(1, 2000)])?;
            readings.reverse();
            Ok(readings)
        }).await
    }

    pub async fn rule(&self, actor: String, rule: Rule) -> Result<()> {
        if !valid_id(&rule.id)
            || rule.device.as_deref().is_some_and(|id| !valid_id(id))
            || !rule.threshold.is_finite()
            || !(1000..=86_400_000).contains(&rule.cooldown_ms)
            || rule
                .actuator
                .as_deref()
                .is_some_and(|state| !matches!(state, "off" | "fan" | "alarm"))
        {
            return Err(Fault::Invalid("invalid rule"));
        }
        self.run(move |db| {
            let db = db.transaction()?;
            let count: i64 = db.query_row("SELECT COUNT(*) FROM rules", [], |r| r.get(0))?;
            let exists: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM rules WHERE id=?)", [&rule.id], |r| r.get(0))?;
            if !exists && count >= MAX_RULE_COUNT { return Err(Fault::Capacity("rule quota reached")); }
            if let Some(device) = &rule.device {
                let exists: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?)", [device], |r| r.get(0))?;
                if !exists { return Err(Fault::Missing); }
            }
            db.execute("INSERT INTO rules(id, device, body, enabled) VALUES(?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET device=excluded.device, body=excluded.body, enabled=excluded.enabled", params![rule.id, rule.device, encode(&rule)?, rule.enabled])?;
            db.execute("DELETE FROM rule_fires WHERE rule=?", [&rule.id])?;
            audit(&db, &actor, "rule_change", &rule.id)?;
            db.commit()?;
            Ok(())
        }).await
    }

    pub async fn rules(&self) -> Result<Vec<Rule>> {
        self.run(|db| {
            let mut query = db.prepare("SELECT body FROM rules ORDER BY id")?;
            let rows = query.query_map([], |r| r.get::<_, String>(0))?;
            rows.map(|row| decode(&row?)).collect()
        })
        .await
    }

    pub async fn actuator(
        &self,
        actor: String,
        id: String,
        state: String,
        ttl_ms: u32,
    ) -> Result<()> {
        if !matches!(state.as_str(), "off" | "fan" | "alarm") || !(100..=30_000).contains(&ttl_ms) {
            return Err(Fault::Invalid("invalid actuator state or lease"));
        }
        self.run(move |db| {
            let db = db.transaction()?;
            let (phase, target): (String, String) = db
                .query_row("SELECT phase, target FROM devices WHERE id=?", [&id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?
                .ok_or(Fault::Missing)?;
            if target != "simulator" {
                return Err(Fault::Forbidden);
            }
            if !matches!(phase.as_str(), "active" | "provisioned") {
                return Err(Fault::Conflict("device is disabled"));
            }
            db.execute(
                "UPDATE devices SET actuator=?, actuator_until=? WHERE id=?",
                params![state, now_ms() + i64::from(ttl_ms), id],
            )?;
            audit(&db, &actor, &format!("simulated_actuator_{state}"), &id)?;
            db.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn analysis(&self, submissions: Vec<Analysis>) -> Result<()> {
        if submissions.is_empty()
            || submissions.len() > BATCH_SIZE as usize
            || submissions
                .iter()
                .any(|item| item.row_id < 1 || !(0.0..=1_000_000.0).contains(&item.score))
        {
            return Err(Fault::Invalid("invalid analysis batch"));
        }
        self.run(move |db| {
            let db = db.transaction()?;
            for submission in submissions {
                let device: Option<String> = db
                    .query_row(
                        "SELECT device FROM telemetry WHERE id=?",
                        [submission.row_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                let Some(device) = device else { continue };
                let body = encode(&submission)?;
                let prior: Option<String> = db
                    .query_row(
                        "SELECT body FROM analyses WHERE row_id=?",
                        [submission.row_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(prior) = prior {
                    if prior != body {
                        return Err(Fault::Conflict("analysis already recorded"));
                    }
                    continue;
                }
                db.execute(
                    "INSERT INTO analyses(row_id, body) VALUES(?, ?)",
                    params![submission.row_id, body],
                )?;
                if submission.anomalous {
                    alert(
                        &db,
                        &device,
                        "analytics",
                        "anomaly",
                        submission.score,
                        now_ms(),
                    )?;
                }
                if submission.maintenance {
                    alert(
                        &db,
                        &device,
                        "analytics",
                        "maintenance",
                        submission.score,
                        now_ms(),
                    )?;
                }
            }
            db.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn events(&self, audit_log: bool, limit: u32) -> Result<Vec<Value>> {
        self.run(move |db| {
            let sql = if audit_log {
                "SELECT id, time_ms, actor, action, target, NULL FROM audit ORDER BY id DESC LIMIT ?"
            } else {
                "SELECT id, time_ms, device, source, kind, score FROM alerts ORDER BY id DESC LIMIT ?"
            };
            let mut query = db.prepare(sql)?;
            let rows = query.query_map([limit.clamp(1, 500)], |r| {
                let id = r.get::<_, i64>(0)?;
                let time = r.get::<_, i64>(1)?;
                let first = r.get::<_, String>(2)?;
                let second = r.get::<_, String>(3)?;
                let third = r.get::<_, String>(4)?;
                if audit_log {
                    Ok(json!({"id": id, "time_ms": time, "actor": first, "action": second, "target": third}))
                } else {
                    Ok(json!({"id": id, "time_ms": time, "device": first, "source": second, "kind": third, "score": r.get::<_, f64>(5)?}))
                }
            })?;
            Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
        }).await
    }

    pub async fn outbox(&self) -> Result<Vec<Reading>> {
        self.run(|db| {
            let mut query = db.prepare(
                "SELECT id, device, received_ms, sample FROM outbox ORDER BY id LIMIT ?",
            )?;
            read_rows(&mut query, [BATCH_SIZE])
        })
        .await
    }

    pub async fn confirm_sync(&self, through: i64) -> Result<()> {
        self.run(move |db| {
            let db = db.transaction()?;
            let found: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM outbox WHERE id=?)", [through], |r| r.get(0))?;
            if !found { return Err(Fault::Conflict("replication acknowledgment is not pending")); }
            db.execute("DELETE FROM outbox WHERE id<=?", [through])?;
            db.execute("INSERT INTO metadata(key, value) VALUES('synced', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [through])?;
            db.commit()?;
            Ok(())
        }).await
    }

    pub async fn receive_batch(&self, batch: SyncBatch) -> Result<SyncAck> {
        if !valid_id(&batch.source)
            || batch.readings.is_empty()
            || batch.readings.len() > BATCH_SIZE as usize
        {
            return Err(Fault::Invalid("invalid replication batch"));
        }
        for reading in &batch.readings {
            if reading.id <= 0 || !valid_id(&reading.device) || reading.received_ms < 0 {
                return Err(Fault::Invalid("invalid replicated reading"));
            }
            reading.sample.validate()?;
        }
        if !batch
            .readings
            .windows(2)
            .all(|pair| pair[0].id.checked_add(1) == Some(pair[1].id))
        {
            return Err(Fault::Invalid("batch must be contiguous"));
        }
        let history = self.limits.history;
        self.run(move |db| {
            let db = db.transaction()?;
            let mut through: i64 = db.query_row("SELECT through_id FROM replicas WHERE source=?", [&batch.source], |r| r.get(0)).optional()?.unwrap_or(0);
            let mut last_insert = None;
            for reading in batch.readings {
                let body = encode(&reading.sample)?;
                if reading.id <= through {
                    let stored: Option<(String, i64, String)> = db.query_row("SELECT device, received_ms, sample FROM replica_telemetry WHERE source=? AND origin_id=?", params![batch.source, reading.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
                    if stored.is_some_and(|record| record != (reading.device, reading.received_ms, body)) {
                        return Err(Fault::Conflict("replication replay differs from committed reading"));
                    }
                    continue;
                }
                if through.checked_add(1) != Some(reading.id) { return Err(Fault::Conflict("replication gap")); }
                db.execute("INSERT INTO replica_telemetry(source, origin_id, device, received_ms, sample) VALUES(?, ?, ?, ?, ?)", params![batch.source, reading.id, reading.device, reading.received_ms, body])?;
                through = reading.id;
                last_insert = Some(db.last_insert_rowid());
            }
            if let Some(last_insert) = last_insert {
                db.execute("INSERT INTO replicas(source, through_id) VALUES(?, ?) ON CONFLICT(source) DO UPDATE SET through_id=excluded.through_id", params![batch.source, through])?;
                db.execute("DELETE FROM replica_telemetry WHERE id<=?", [last_insert - history])?;
            }
            db.commit()?;
            Ok(SyncAck { through })
        }).await
    }

    pub async fn replica_readings(
        &self,
        source: String,
        after: i64,
        limit: u32,
    ) -> Result<Vec<Reading>> {
        self.run(move |db| {
            let mut query = db.prepare("SELECT origin_id, device, received_ms, sample FROM replica_telemetry WHERE source=? AND origin_id>? ORDER BY origin_id LIMIT ?")?;
            read_rows(&mut query, params![source, after.max(0), limit.clamp(1, 2000)])
        }).await
    }

    pub async fn status(&self) -> Result<Value> {
        self.run(|db| {
            let outbox = retained_count(db)?;
            let mut replicas = db.prepare("SELECT source, through_id FROM replicas ORDER BY source")?;
            let replicas = replicas.query_map([], |r| Ok((r.get::<_, String>(0)?, json!(r.get::<_, i64>(1)?))))?.collect::<std::result::Result<serde_json::Map<String, Value>, _>>()?;
            let mut result = json!({"outbox": outbox, "replicas": replicas});
            for (name, query) in [
                ("devices", "SELECT COUNT(*) FROM devices"),
                ("telemetry", "SELECT COUNT(*) FROM telemetry"),
                ("replica_records", "SELECT COUNT(*) FROM replica_telemetry"),
                ("synced_through", "SELECT COALESCE(CAST((SELECT value FROM metadata WHERE key='synced') AS INTEGER), 0)"),
                ("alerts", "SELECT COUNT(*) FROM alerts"),
                ("analyses", "SELECT COUNT(*) FROM analyses"),
                ("energy_wh", "SELECT COALESCE(SUM(json_extract(latest, '$.energy')), 0.0) FROM devices WHERE latest IS NOT NULL AND phase!='retired'"),
            ] {
                result[name] = if name == "energy_wh" {
                    json!(db.query_row(query, [], |r| r.get::<_, f64>(0))?)
                } else {
                    json!(db.query_row(query, [], |r| r.get::<_, i64>(0))?)
                };
            }
            Ok(result)
        }).await
    }
}

fn read_rows<P: rusqlite::Params>(
    statement: &mut rusqlite::Statement<'_>,
    params: P,
) -> Result<Vec<Reading>> {
    let rows = statement.query_map(params, |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    rows.map(|row| {
        let (id, device, received_ms, sample) = row?;
        Ok(Reading {
            id,
            device,
            received_ms,
            sample: decode(&sample)?,
        })
    })
    .collect()
}

fn twin_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let phase: String = r.get(3)?;
    let config_raw: String = r.get(4)?;
    let config: DeviceConfig = serde_json::from_str(&config_raw).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(error))
    })?;
    let last_seen: Option<i64> = r.get(5)?;
    let latest: Option<String> = r.get(6)?;
    let latest = latest
        .map(|value| serde_json::from_str::<Sample>(&value))
        .transpose()
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
    let time = now_ms();
    let online = phase == "active"
        && last_seen.is_some_and(|seen| {
            time.saturating_sub(seen) <= i64::from(config.expected_interval_ms) * 3
        });
    let actuator: String = r.get(7)?;
    let actuator_until: i64 = r.get(8)?;
    Ok(
        json!({"id": r.get::<_, String>(0)?, "label": r.get::<_, String>(1)?, "target": r.get::<_, String>(2)?, "phase": phase, "online": online,
        "config": config, "last_seen_ms": last_seen, "latest": latest, "actuator": if online && time < actuator_until { actuator.as_str() } else { "off" }, "firmware_version": r.get::<_, u32>(9)?}),
    )
}

fn apply_rules(db: &Transaction<'_>, device: &str, sample: &Sample, time: i64) -> Result<()> {
    let mut query =
        db.prepare("SELECT body FROM rules WHERE enabled=1 AND (device IS NULL OR device=?)")?;
    let mut rows = query.query([device])?;
    while let Some(row) = rows.next()? {
        let rule: Rule = decode(&row.get::<_, String>(0)?)?;
        let value = rule.metric.value(sample);
        if (rule.above && value <= rule.threshold) || (!rule.above && value >= rule.threshold) {
            continue;
        }
        let count = db.execute("INSERT INTO rule_fires(rule, device, time_ms) VALUES(?, ?, ?) ON CONFLICT(rule, device) DO UPDATE SET time_ms=excluded.time_ms WHERE rule_fires.time_ms <= ?", params![rule.id, device, time, time - i64::from(rule.cooldown_ms)])?;
        if count == 0 {
            continue;
        }
        alert(db, device, &rule.id, "threshold", value, time)?;
        if let Some(state) = rule.actuator {
            let changed = db.execute(
                "UPDATE devices SET actuator=?, actuator_until=? WHERE id=? AND target='simulator'",
                params![state, time + 5000, device],
            )?;
            if changed > 0 {
                audit(db, &rule.id, &format!("simulated_actuator_{state}"), device)?;
            }
        }
    }
    Ok(())
}
