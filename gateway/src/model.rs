use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub const TELEMETRY_BYTES: usize = 2048;
pub const MAX_BODY: usize = 2 * 1024 * 1024;
pub const MAX_DEVICE_COUNT: i64 = 10_000;
pub const MAX_RULE_COUNT: i64 = 128;
pub const BATCH_SIZE: u32 = 128;

#[derive(Debug, thiserror::Error)]
pub enum Fault {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("authentication required")]
    Unauthorized,
    #[error("permission denied")]
    Forbidden,
    #[error("not found")]
    Missing,
    #[error("{0}")]
    Conflict(&'static str),
    #[error("{0}")]
    Capacity(&'static str),
    #[error("storage error")]
    Storage(#[from] rusqlite::Error),
    #[error("database filesystem error")]
    Filesystem(#[source] std::io::Error),
    #[error("worker unavailable")]
    Worker,
}

pub type Result<T> = std::result::Result<T, Fault>;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_millis() as i64)
}

pub fn valid_id(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_'))
}

pub fn digest(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

pub fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn valid_token(value: &str) -> bool {
    valid_hash(value)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Operator,
    Viewer,
    Analyst,
    Replicator,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::Viewer => "viewer",
            Self::Analyst => "analyst",
            Self::Replicator => "replicator",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "admin" => Ok(Self::Admin),
            "operator" => Ok(Self::Operator),
            "viewer" => Ok(Self::Viewer),
            "analyst" => Ok(Self::Analyst),
            "replicator" => Ok(Self::Replicator),
            _ => Err(Fault::Forbidden),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Principal {
    pub name: String,
    pub role: Role,
}

impl Principal {
    pub fn allow(&self, roles: &[Role]) -> Result<()> {
        if roles.contains(&self.role) {
            Ok(())
        } else {
            Err(Fault::Forbidden)
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    Temperature,
    Humidity,
    Vibration,
    Voltage,
    Current,
    Energy,
}

impl Metric {
    pub fn value(self, sample: &Sample) -> f64 {
        match self {
            Self::Temperature => sample.temperature,
            Self::Humidity => sample.humidity,
            Self::Vibration => sample.vibration,
            Self::Voltage => sample.voltage,
            Self::Current => sample.current,
            Self::Energy => sample.energy,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub sequence: i64,
    pub timestamp_ms: i64,
    pub temperature: f64,
    pub humidity: f64,
    pub vibration: f64,
    pub voltage: f64,
    pub current: f64,
    pub energy: f64,
}

impl Sample {
    pub fn validate(&self) -> Result<()> {
        if !(1..i64::MAX).contains(&self.sequence)
            || !(0..=253_402_300_799_999).contains(&self.timestamp_ms)
            || ![
                (self.temperature, -100.0, 1000.0),
                (self.humidity, 0.0, 100.0),
                (self.vibration, 0.0, 1000.0),
                (self.voltage, 0.0, 100_000.0),
                (self.current, 0.0, 100_000.0),
                (self.energy, 0.0, 1_000_000_000_000.0),
            ]
            .iter()
            .all(|(value, minimum, maximum)| (*minimum..=*maximum).contains(value))
        {
            return Err(Fault::Invalid("telemetry outside accepted ranges"));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceInput {
    pub id: String,
    pub label: String,
    pub target: String,
    pub certificate_sha256: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    pub expected_interval_ms: u32,
}

impl Default for DeviceConfig {
    fn default() -> Self {
        Self {
            expected_interval_ms: 1000,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub device: Option<String>,
    pub metric: Metric,
    pub above: bool,
    pub threshold: f64,
    pub cooldown_ms: u32,
    pub enabled: bool,
    pub actuator: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Analysis {
    pub row_id: i64,
    pub score: f64,
    pub anomalous: bool,
    pub maintenance: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Reading {
    pub id: i64,
    pub device: String,
    pub received_ms: i64,
    pub sample: Sample,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncBatch {
    pub source: String,
    pub readings: Vec<Reading>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncAck {
    pub through: i64,
}
