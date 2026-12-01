#![forbid(unsafe_code)]

use aegis_edge::{
    api::{router, App},
    db::{Limits, Store},
    mqtt,
    transport::{serve_http, Link, Security, Uplink},
};
use anyhow::{bail, Context, Result};
use clap::Parser;
use ed25519_dalek::VerifyingKey;
use std::{net::SocketAddr, path::PathBuf, time::Duration};
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[command(version, about = "Offline-first industrial edge gateway")]
struct Options {
    #[arg(long, default_value = "aegis.sqlite3")]
    database: PathBuf,
    #[arg(long, default_value = "edge")]
    source: String,
    #[arg(long, default_value = "127.0.0.1:8080")]
    http: SocketAddr,
    #[arg(long, default_value = "127.0.0.1:8883")]
    mqtt: SocketAddr,
    #[arg(long)]
    demo_loopback: bool,
    #[arg(long)]
    tls_certificate: Option<PathBuf>,
    #[arg(long)]
    tls_key: Option<PathBuf>,
    #[arg(long)]
    tls_client_ca: Option<PathBuf>,
    #[arg(long, env = "AEGIS_BOOTSTRAP_TOKEN_FILE")]
    bootstrap_token_file: Option<PathBuf>,
    #[arg(long, conflicts_with = "bootstrap_certificate_sha256_file")]
    bootstrap_certificate_sha256: Option<String>,
    #[arg(long)]
    bootstrap_certificate_sha256_file: Option<PathBuf>,
    #[arg(long)]
    uplink: Option<String>,
    #[arg(long, env = "AEGIS_UPLINK_TOKEN_FILE")]
    uplink_token_file: Option<PathBuf>,
    #[arg(long)]
    uplink_ca: Option<PathBuf>,
    #[arg(long)]
    uplink_identity: Option<PathBuf>,
    #[arg(long)]
    firmware_public_key_file: Option<PathBuf>,
    #[arg(long, default_value_t = 50_000)]
    outbox_limit: i64,
    #[arg(long, default_value_t = 100_000)]
    history_limit: i64,
    #[arg(long, default_value_t = 256)]
    storage_mib: u32,
}

fn read_credential(path: Option<&PathBuf>) -> Result<Option<String>> {
    path.map(|file| {
        std::fs::read_to_string(file)
            .with_context(|| format!("opening {}", file.display()))
            .map(|value| value.trim().to_string())
    })
    .transpose()
}

async fn shutdown() -> Result<()> {
    #[cfg(unix)]
    {
        let mut terminated =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! { result = tokio::signal::ctrl_c() => result?, _ = terminated.recv() => {} }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let args = Options::parse();
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("failed to install the TLS crypto provider"))?;
    let security = match (&args.tls_certificate, &args.tls_key, &args.tls_client_ca) {
        (Some(certificate), Some(key), Some(ca)) if !args.demo_loopback => {
            Security::from_pem(certificate, key, ca)?
        }
        (None, None, None) if args.demo_loopback => Security::Loopback,
        _ => bail!(
            "configure the certificate, key and client CA, or choose explicit loopback demo mode"
        ),
    };
    security.check_bind(args.http)?;
    security.check_bind(args.mqtt)?;
    let firmware_key = read_credential(args.firmware_public_key_file.as_ref())?
        .map(|text| -> Result<_> {
            let bytes = hex::decode(text)?;
            let raw: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("firmware key must be 32 raw Ed25519 bytes in hex"))?;
            Ok(VerifyingKey::from_bytes(&raw)?)
        })
        .transpose()?;
    let link = Link::default();
    let uplink = if let Some(base) = &args.uplink {
        let token = read_credential(args.uplink_token_file.as_ref())?
            .context("uplink token file is required")?;
        let auth = args
            .uplink_ca
            .as_deref()
            .zip(args.uplink_identity.as_deref());
        Some(Uplink::new(
            base,
            args.source.clone(),
            token,
            auth,
            args.demo_loopback,
            &link,
        )?)
    } else {
        None
    };
    let token = read_credential(args.bootstrap_token_file.as_ref())?;
    let bootstrap_peer = args.bootstrap_certificate_sha256.or(read_credential(
        args.bootstrap_certificate_sha256_file.as_ref(),
    )?);
    let limits = Limits {
        outbox: args.outbox_limit,
        history: args.history_limit,
        storage_mib: args.storage_mib,
        replication: uplink.is_some(),
        demo: args.demo_loopback,
    };
    let store = Store::open(
        &args.database,
        limits,
        token.as_deref(),
        bootstrap_peer.as_deref(),
        &args.source,
    )?;
    let http = TcpListener::bind(args.http).await?;
    let mqtt_listener = TcpListener::bind(args.mqtt).await?;
    eprintln!(
        "Aegis {} HTTP={} MQTT={}",
        args.source,
        http.local_addr()?,
        mqtt_listener.local_addr()?
    );
    if let Some(uplink) = uplink {
        tokio::spawn(uplink.run(store.clone(), link.clone()));
    }
    let watcher = store.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        loop {
            timer.tick().await;
            if let Err(error) = watcher.reap_firmware().await {
                eprintln!("firmware watchdog: {error}");
            }
        }
    });
    let app = router(App {
        store: store.clone(),
        link,
        firmware_key,
        source: args.source,
    });
    tokio::select! {
        result = serve_http(http, app, security.clone()) => Ok(result?),
        result = mqtt::serve(mqtt_listener, store, security.clone()) => Ok(result?),
        result = shutdown() => result,
    }
}
