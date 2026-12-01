use crate::db::{audit, Store};
use crate::model::{digest, now_ms, valid_hash, valid_id, Fault, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

const MAX_IMAGE: usize = 1024 * 1024;
const TRIAL_MS: i64 = 30_000;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Firmware {
    pub target: String,
    pub version: u32,
    pub security_counter: u32,
    pub sha256: String,
    pub signature: String,
    pub image: String,
}

pub fn manifest(target: &str, version: u32, security_counter: u32, sha256: &str) -> String {
    format!("aegis-ota-v1\n{target}\n{version}\n{security_counter}\n{sha256}\n")
}

impl Firmware {
    fn verify(&self, key: &VerifyingKey) -> Result<Vec<u8>> {
        if !valid_id(&self.target)
            || self.version == 0
            || self.security_counter == 0
            || !valid_hash(&self.sha256)
            || self.image.len() > MAX_IMAGE.div_ceil(3) * 4
            || self.signature.len() != 88
        {
            return Err(Fault::Invalid("invalid firmware manifest"));
        }
        let image = STANDARD
            .decode(&self.image)
            .map_err(|_| Fault::Invalid("invalid firmware encoding"))?;
        if image.is_empty() || image.len() > MAX_IMAGE || hex::encode(digest(&image)) != self.sha256
        {
            return Err(Fault::Invalid("firmware digest mismatch"));
        }
        let signature = STANDARD
            .decode(&self.signature)
            .map_err(|_| Fault::Invalid("invalid signature encoding"))?;
        let signature = Signature::from_slice(&signature)
            .map_err(|_| Fault::Invalid("invalid firmware signature"))?;
        let message = manifest(
            &self.target,
            self.version,
            self.security_counter,
            &self.sha256,
        );
        key.verify_strict(message.as_bytes(), &signature)
            .map_err(|_| Fault::Invalid("invalid firmware signature"))?;
        Ok(image)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transition {
    Activate,
    Confirm,
    Recover,
}

impl Store {
    pub async fn stage_firmware(
        &self,
        actor: String,
        id: String,
        firmware: Firmware,
        key: VerifyingKey,
    ) -> Result<()> {
        let image = firmware.verify(&key)?;
        self.run(move |db| {
            let db = db.transaction()?;
            let device: Option<(String, String, u32, u32)> = db.query_row("SELECT target, phase, version_floor, security_floor FROM devices WHERE id=?", [&id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional()?;
            let (target, phase, version_floor, security_floor) = device.ok_or(Fault::Missing)?;
            if target != "simulator" || firmware.target != target { return Err(Fault::Forbidden); }
            if phase != "active" { return Err(Fault::Conflict("firmware requires an active device")); }
            if firmware.version <= version_floor || firmware.security_counter < security_floor { return Err(Fault::Conflict("firmware version or counter would roll back")); }
            let current: Option<(String, u32, u32, i64)> = db.query_row("SELECT sha256, version, security_counter, deadline FROM ota_images WHERE device=? AND slot='candidate'", [&id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional()?;
            if let Some((hash, version, counter, deadline)) = current {
                if hash == firmware.sha256 && version == firmware.version && counter == firmware.security_counter && deadline == 0 { return Ok(()); }
                return Err(Fault::Conflict("recover the existing candidate before staging another"));
            }
            db.execute("INSERT INTO ota_images(device, slot, version, security_counter, sha256, image) VALUES(?, 'candidate', ?, ?, ?, ?)", params![id, firmware.version, firmware.security_counter, firmware.sha256, image])?;
            audit(&db, &actor, "firmware_stage", &id)?;
            db.commit()?;
            Ok(())
        }).await
    }

    pub async fn firmware_status(&self, id: String) -> Result<Value> {
        self.run(move |db| {
            let current: Option<(u32, u32, u32)> = db.query_row("SELECT firmware_version, version_floor, security_floor FROM devices WHERE id=? AND target='simulator'", [&id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
            let (confirmed, version_floor, security_floor) = current.ok_or(Fault::Missing)?;
            let candidate: Option<Value> = db.query_row("SELECT version, security_counter, sha256, deadline FROM ota_images WHERE device=? AND slot='candidate'", [&id], |r| {
                let deadline: i64 = r.get(3)?;
                Ok(json!({"version":r.get::<_, u32>(0)?,"security_counter":r.get::<_, u32>(1)?,"sha256":r.get::<_, String>(2)?,"phase":if deadline == 0 {"staged"} else {"trial"},"deadline_ms": deadline}))
            }).optional()?;
            let running = candidate.as_ref().and_then(|value| (value["phase"] == "trial" && value["deadline_ms"].as_i64()? > now_ms()).then(|| value["version"].as_u64()).flatten()).unwrap_or(u64::from(confirmed));
            Ok(json!({"confirmed_version": confirmed, "running_version": running, "version_floor": version_floor, "security_floor": security_floor, "candidate": candidate}))
        }).await
    }

    pub async fn firmware_transition(
        &self,
        actor: String,
        id: String,
        transition: Transition,
    ) -> Result<()> {
        self.run(move |db| {
            let db = db.transaction()?;
            let device: String = db.query_row("SELECT phase FROM devices WHERE id=? AND target='simulator'", [&id], |r| r.get(0)).optional()?.ok_or(Fault::Missing)?;
            if device != "active" && !matches!(transition, Transition::Recover) { return Err(Fault::Conflict("firmware requires an active device")); }
            let candidate: Option<(u32, u32, i64, String, Vec<u8>)> = db.query_row("SELECT version, security_counter, deadline, sha256, image FROM ota_images WHERE device=? AND slot='candidate'", [&id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).optional()?;
            let (version, counter, deadline, hash, image) = candidate.ok_or(Fault::Missing)?;
            let now = now_ms();
            let action = match transition {
                Transition::Activate if deadline == 0 => {
                    if hex::encode(digest(&image)) != hash { return Err(Fault::Conflict("stored image is corrupted")); }
                    db.execute("UPDATE ota_images SET deadline=? WHERE device=? AND slot='candidate'", params![now + TRIAL_MS,id])?;
                    db.execute("UPDATE devices SET version_floor=?, security_floor=? WHERE id=?", params![version,counter,id])?;
                    "firmware_activate_trial"
                }
                Transition::Confirm if deadline > now => {
                    if hex::encode(digest(&image)) != hash { return Err(Fault::Conflict("stored image is corrupted")); }
                    db.execute("DELETE FROM ota_images WHERE device=? AND slot='confirmed'", [&id])?;
                    db.execute("UPDATE ota_images SET slot='confirmed', deadline=0 WHERE device=? AND slot='candidate'", [&id])?;
                    db.execute("UPDATE devices SET firmware_version=? WHERE id=?", params![version,id])?;
                    "firmware_confirm"
                }
                Transition::Recover => {
                    db.execute("DELETE FROM ota_images WHERE device=? AND slot='candidate'", [&id])?;
                    "firmware_recover"
                }
                _ => return Err(Fault::Conflict("invalid firmware transition")),
            };
            audit(&db, &actor, action, &id)?;
            db.commit()?;
            Ok(())
        }).await
    }

    pub async fn reap_firmware(&self) -> Result<()> {
        self.run(|db| {
            let db = db.transaction()?;
            let expired = {
                let mut query = db.prepare("SELECT device FROM ota_images WHERE slot='candidate' AND deadline>0 AND deadline<=? LIMIT 128")?;
                let rows = query.query_map([now_ms()], |r| r.get::<_, String>(0))?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            for id in expired {
                db.execute("DELETE FROM ota_images WHERE device=? AND slot='candidate'", [&id])?;
                audit(&db, "system", "firmware_watchdog_recover", &id)?;
            }
            db.commit()?;
            Ok(())
        }).await
    }
}
