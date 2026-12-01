use aegis_edge::{
    db::{DeviceSession, Limits, Store},
    model::{digest, Analysis, DeviceInput, Fault, Metric, Role, Rule, Sample, SyncBatch},
    mqtt,
    ota::{manifest, Firmware, Transition},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use proptest::prelude::*;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BOOTSTRAP: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const WRONG_TOKEN: &str = "0000000000000000000000000000000000000000000000000000000000000002";
const PEER: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn path(dir: &TempDir) -> std::path::PathBuf {
    dir.path().join("gateway.sqlite3")
}

fn limits(replication: bool, capacity: i64, history: i64) -> Limits {
    Limits {
        outbox: capacity,
        history,
        storage_mib: 16,
        replication,
        demo: true,
    }
}

fn store(dir: &TempDir, limits: Limits, name: &str) -> Store {
    Store::open(&path(dir), limits, Some(BOOTSTRAP), None, name).unwrap()
}

fn sample(sequence: i64) -> Sample {
    Sample {
        sequence,
        timestamp_ms: 10 * sequence,
        temperature: 52.125,
        humidity: 52.0,
        vibration: 1.2,
        voltage: 230.0,
        current: 4.0,
        energy: 154.2,
    }
}

async fn provision(store: &Store, id: &str, peer: Option<String>) -> String {
    store
        .provision_device(
            "admin".into(),
            DeviceInput {
                id: id.into(),
                label: format!("Conveyor {id}"),
                target: "simulator".into(),
                certificate_sha256: peer,
            },
        )
        .await
        .unwrap()
}

async fn session(store: &Store, id: &str) -> DeviceSession {
    let token = provision(store, id, None).await;
    store.device_session(id.into(), token, None).await.unwrap()
}

#[tokio::test]
async fn bounded_queue_replays_after_restart_and_replication_is_idempotent() {
    let edge_dir = TempDir::new().unwrap();
    let receiver_dir = TempDir::new().unwrap();
    let edge_limits = limits(true, 2, 1);
    let edge = store(&edge_dir, edge_limits, "edge");
    let device = session(&edge, "conveyor").await;
    edge.ingest(device.clone(), sample(1)).await.unwrap();
    edge.ingest(device.clone(), sample(1)).await.unwrap();
    assert!(matches!(
        edge.ingest(
            device.clone(),
            Sample {
                temperature: 2.0,
                ..sample(1)
            }
        )
        .await,
        Err(Fault::Conflict(_))
    ));
    edge.ingest(device.clone(), sample(2)).await.unwrap();
    assert!(matches!(
        edge.ingest(device.clone(), sample(3)).await,
        Err(Fault::Capacity(_))
    ));
    assert_eq!(edge.history(device.id.clone(), 20).await.unwrap().len(), 1);
    drop(edge);
    let edge = Store::open(&path(&edge_dir), edge_limits, None, None, "edge").unwrap();
    let first = edge.outbox().await.unwrap();
    assert_eq!(first.len(), 2);
    let receiver = store(&receiver_dir, limits(false, 2, 10), "receiver");
    let skipped = SyncBatch {
        source: "edge".into(),
        readings: vec![first[1].clone()],
    };
    assert!(matches!(
        receiver.receive_batch(skipped).await,
        Err(Fault::Conflict(_))
    ));
    for _ in 0..2 {
        let ack = receiver
            .receive_batch(SyncBatch {
                source: "edge".into(),
                readings: first.clone(),
            })
            .await
            .unwrap();
        assert_eq!(ack.through, 2);
    }
    let mut altered = first.clone();
    altered[0].sample.current = 123.0;
    assert!(matches!(
        receiver
            .receive_batch(SyncBatch {
                source: "edge".into(),
                readings: altered
            })
            .await,
        Err(Fault::Conflict(_))
    ));
    assert_eq!(
        receiver
            .replica_readings("edge".into(), 0, 20)
            .await
            .unwrap(),
        first
    );
    edge.confirm_sync(2).await.unwrap();
    edge.ingest(device, sample(3)).await.unwrap();
    assert_eq!(edge.outbox().await.unwrap()[0].id, 3);
}

#[tokio::test]
async fn lifecycle_and_rotation_revoke_active_connections_and_old_credentials() {
    let dir = TempDir::new().unwrap();
    let store = store(&dir, limits(false, 100, 100), "edge");
    let token = provision(&store, "device", Some(PEER.into())).await;
    assert!(matches!(
        store
            .device_session("device".into(), token.clone(), None)
            .await,
        Err(Fault::Unauthorized)
    ));
    let active = store
        .device_session("device".into(), token.clone(), Some(PEER.into()))
        .await
        .unwrap();
    let rotated = store
        .rotate_device("admin".into(), "device".into(), None)
        .await
        .unwrap();
    assert!(matches!(
        store.ingest(active, sample(1)).await,
        Err(Fault::Unauthorized)
    ));
    assert!(matches!(
        store
            .device_session("device".into(), token, Some(PEER.into()))
            .await,
        Err(Fault::Unauthorized)
    ));
    let fresh = store
        .device_session("device".into(), rotated.clone(), Some(PEER.into()))
        .await
        .unwrap();
    store.ingest(fresh.clone(), sample(1)).await.unwrap();
    store
        .lifecycle("admin".into(), "device".into(), "suspended".into())
        .await
        .unwrap();
    assert!(!store.device("device".into()).await.unwrap()["online"]
        .as_bool()
        .unwrap());
    assert!(matches!(
        store.ingest(fresh, sample(2)).await,
        Err(Fault::Unauthorized)
    ));
    store
        .lifecycle("admin".into(), "device".into(), "retired".into())
        .await
        .unwrap();
    assert!(matches!(
        store
            .lifecycle("admin".into(), "device".into(), "active".into())
            .await,
        Err(Fault::Conflict(_))
    ));
    assert!(matches!(
        store
            .device_session("device".into(), rotated, Some(PEER.into()))
            .await,
        Err(Fault::Unauthorized)
    ));
    assert!(store
        .events(true, 20)
        .await
        .unwrap()
        .iter()
        .any(|entry| entry["action"] == "device_retired"));
}

#[tokio::test]
async fn roles_rotate_and_revoke_with_certificate_binding() {
    let dir = TempDir::new().unwrap();
    let store = store(&dir, limits(false, 100, 100), "edge");
    assert!(matches!(
        store
            .principal("admin".into(), WRONG_TOKEN.into(), None)
            .await,
        Err(Fault::Unauthorized)
    ));
    let token = store
        .provision_principal(
            "admin".into(),
            "dashboard".into(),
            Role::Viewer,
            Some(PEER.into()),
        )
        .await
        .unwrap();
    let user = store
        .principal("dashboard".into(), token.clone(), Some(PEER.into()))
        .await
        .unwrap();
    assert!(matches!(user.allow(&[Role::Admin]), Err(Fault::Forbidden)));
    assert!(matches!(
        store
            .principal("dashboard".into(), token.clone(), Some(WRONG_TOKEN.into()))
            .await,
        Err(Fault::Unauthorized)
    ));
    store
        .revoke_principal("admin".into(), "dashboard".into())
        .await
        .unwrap();
    assert!(matches!(
        store
            .principal("dashboard".into(), token, Some(PEER.into()))
            .await,
        Err(Fault::Unauthorized)
    ));
    assert!(matches!(
        Store::open(
            &path(&dir),
            Limits {
                demo: false,
                ..limits(false, 100, 100)
            },
            None,
            None,
            "edge"
        ),
        Err(Fault::Conflict(_))
    ));
}

#[tokio::test]
async fn local_rules_are_fail_safe_and_analyses_are_idempotent() {
    let dir = TempDir::new().unwrap();
    let store = store(&dir, limits(false, 100, 100), "edge");
    let device = session(&store, "device").await;
    store
        .rule(
            "operator".into(),
            Rule {
                id: "heat".into(),
                device: None,
                metric: Metric::Temperature,
                above: true,
                threshold: 40.0,
                cooldown_ms: 5000,
                enabled: true,
                actuator: Some("fan".into()),
            },
        )
        .await
        .unwrap();
    store.ingest(device.clone(), sample(1)).await.unwrap();
    store.ingest(device.clone(), sample(2)).await.unwrap();
    assert_eq!(store.events(false, 20).await.unwrap().len(), 1);
    assert_eq!(
        store.device("device".into()).await.unwrap()["actuator"],
        "fan"
    );
    for _ in 0..2 {
        store
            .analysis(vec![Analysis {
                row_id: 1,
                score: 18.0,
                anomalous: true,
                maintenance: true,
            }])
            .await
            .unwrap();
    }
    assert_eq!(store.events(false, 20).await.unwrap().len(), 3);
    store
        .actuator("operator".into(), "device".into(), "alarm".into(), 100)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    assert_eq!(
        store.device("device".into()).await.unwrap()["actuator"],
        "off"
    );
    assert!(matches!(
        store
            .ingest(
                device,
                Sample {
                    humidity: 101.0,
                    ..sample(3)
                }
            )
            .await,
        Err(Fault::Invalid(_))
    ));
}

fn image(key: &SigningKey, version: u32, counter: u32) -> Firmware {
    let bytes = b"Aegis simulator test image";
    let sha256 = hex::encode(digest(bytes));
    let data = manifest("simulator", version, counter, &sha256);
    Firmware {
        target: "simulator".into(),
        version,
        security_counter: counter,
        image: STANDARD.encode(bytes),
        sha256,
        signature: STANDARD.encode(key.sign(data.as_bytes()).to_bytes()),
    }
}

#[tokio::test]
async fn firmware_verification_trial_watchdog_and_rollback_floor_are_enforced() {
    let directory = TempDir::new().unwrap();
    let db_limits = limits(false, 100, 100);
    let store = store(&directory, db_limits, "edge");
    session(&store, "a").await;
    let signing = SigningKey::from_bytes(&[7; 32]);
    let key = signing.verifying_key();
    let mut invalid = image(&signing, 1, 1);
    invalid.image = STANDARD.encode(b"corrupt image");
    assert!(matches!(
        store
            .stage_firmware("admin".into(), "a".into(), invalid, key)
            .await,
        Err(Fault::Invalid(_))
    ));
    let other = SigningKey::from_bytes(&[8; 32]);
    assert!(matches!(
        store
            .stage_firmware("admin".into(), "a".into(), image(&other, 1, 1), key)
            .await,
        Err(Fault::Invalid(_))
    ));
    store
        .stage_firmware("admin".into(), "a".into(), image(&signing, 1, 2), key)
        .await
        .unwrap();
    assert!(matches!(
        store
            .firmware_transition("admin".into(), "a".into(), Transition::Confirm)
            .await,
        Err(Fault::Conflict(_))
    ));
    store
        .firmware_transition("admin".into(), "a".into(), Transition::Activate)
        .await
        .unwrap();
    store
        .firmware_transition("admin".into(), "a".into(), Transition::Confirm)
        .await
        .unwrap();
    assert!(matches!(
        store
            .stage_firmware("admin".into(), "a".into(), image(&signing, 2, 1), key)
            .await,
        Err(Fault::Conflict(_))
    ));
    store
        .stage_firmware("admin".into(), "a".into(), image(&signing, 2, 3), key)
        .await
        .unwrap();
    store
        .firmware_transition("admin".into(), "a".into(), Transition::Activate)
        .await
        .unwrap();
    assert_eq!(
        store.firmware_status("a".into()).await.unwrap()["running_version"],
        2
    );
    drop(store);
    let connection = rusqlite::Connection::open(path(&directory)).unwrap();
    connection
        .execute(
            "UPDATE ota_images SET deadline=1 WHERE slot='candidate'",
            [],
        )
        .unwrap();
    drop(connection);
    let reopened = Store::open(&path(&directory), db_limits, None, None, "edge").unwrap();
    reopened.reap_firmware().await.unwrap();
    let state = reopened.firmware_status("a".into()).await.unwrap();
    assert_eq!(state["running_version"], 1);
    assert_eq!(state["version_floor"], 2);
    assert_eq!(state["security_floor"], 3);
    assert!(state["candidate"].is_null());
    assert!(matches!(
        reopened
            .stage_firmware("admin".into(), "a".into(), image(&signing, 2, 3), key)
            .await,
        Err(Fault::Conflict(_))
    ));
}

fn frame(header: u8, body: &[u8]) -> Vec<u8> {
    let mut wire = vec![header];
    let mut left = body.len();
    while left >= 128 {
        wire.push((left as u8 & 127) | 128);
        left >>= 7;
    }
    wire.push(left as u8);
    wire.extend_from_slice(body);
    wire
}

fn text(body: &mut Vec<u8>, value: &str) {
    body.extend_from_slice(&(value.len() as u16).to_be_bytes());
    body.extend_from_slice(value.as_bytes());
}

#[tokio::test]
async fn mqtt_authentication_scopes_topics_and_rejects_malformed_messages() {
    let directory = TempDir::new().unwrap();
    let store = store(&directory, limits(false, 100, 100), "edge");
    let token = provision(&store, "device", None).await;
    for (password, connack) in [(WRONG_TOKEN, 4), (token.as_str(), 0), (token.as_str(), 0)] {
        let (mut client, gateway) = tokio::io::duplex(8192);
        let handle = tokio::spawn(mqtt::connection(gateway, store.clone(), None));
        let mut connect = Vec::new();
        text(&mut connect, "MQTT");
        connect.extend([4, 0xc2, 0, 30]);
        text(&mut connect, "device");
        text(&mut connect, "device");
        text(&mut connect, password);
        client.write_all(&frame(0x10, &connect)).await.unwrap();
        let mut ack = [0; 4];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack, [0x20, 2, 0, connack]);
        if connack == 0 {
            let mut publish = Vec::new();
            text(&mut publish, "aegis/device/telemetry");
            publish.extend([0, 1]);
            publish.extend(serde_json::to_vec(&sample(1)).unwrap());
            client.write_all(&frame(0x32, &publish)).await.unwrap();
            client.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack, [0x40, 2, 0, 1]);
            let mut wrong = Vec::new();
            text(&mut wrong, "aegis/other/telemetry");
            wrong.extend([0, 1]);
            wrong.extend(serde_json::to_vec(&sample(2)).unwrap());
            client.write_all(&frame(0x32, &wrong)).await.unwrap();
            assert!(handle.await.unwrap().is_err());
        } else {
            assert!(handle.await.unwrap().is_ok());
        }
    }
    assert_eq!(store.history("device".into(), 100).await.unwrap().len(), 1);
}

proptest! {
    #[test]
    fn telemetry_ranges_exclude_nonfinite_and_out_of_bound_values(value in any::<f64>()) {
        let payload = Sample { humidity: value, ..sample(1) };
        prop_assert_eq!(payload.validate().is_ok(), (0.0..=100.0).contains(&value));
    }

    #[test]
    fn device_ids_cannot_inject_mqtt_topics(value in ".{0,80}") {
        if aegis_edge::model::valid_id(&value) {
            prop_assert!(!value.contains('/'));
            prop_assert!(!value.contains('+'));
            prop_assert!(!value.contains('#'));
            prop_assert!(!value.contains(','));
        }
    }
}
