use crate::db::Store;
use crate::model::{digest, now_ms, valid_id, valid_token, SyncAck, SyncBatch};
use anyhow::{bail, Context, Result};
use axum::{Extension, Router};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use std::{
    io,
    net::SocketAddr,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

#[derive(Clone, Debug)]
pub struct Peer(pub Option<String>);

#[derive(Clone)]
pub enum Security {
    Loopback,
    Tls(TlsAcceptor),
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certificates = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("opening {}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("reading certificates from {}", path.display()))?;
    if certificates.is_empty() {
        bail!("no PEM certificates in {}", path.display());
    }
    Ok(certificates)
}

impl Security {
    pub fn from_pem(cert: &Path, key: &Path, ca: &Path) -> Result<Self> {
        let mut trust = RootCertStore::empty();
        for cert in certificates(ca)? {
            trust.add(cert)?;
        }
        let verifier = WebPkiClientVerifier::builder(Arc::new(trust)).build()?;
        let key = PrivateKeyDer::from_pem_file(key)
            .with_context(|| format!("reading private key from {}", key.display()))?;
        let tls = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_client_cert_verifier(verifier)
            .with_single_cert(certificates(cert)?, key)?;
        Ok(Self::Tls(TlsAcceptor::from(Arc::new(tls))))
    }

    pub fn check_bind(&self, address: SocketAddr) -> Result<()> {
        if matches!(self, Self::Loopback) && !address.ip().is_loopback() {
            bail!("plaintext demo listeners must bind to loopback");
        }
        Ok(())
    }
}

pub async fn open_peer(
    socket: TcpStream,
    security: &Security,
) -> io::Result<(Box<dyn Stream>, Option<String>)> {
    socket.set_nodelay(true)?;
    match security {
        Security::Loopback => Ok((Box::new(socket), None)),
        Security::Tls(acceptor) => {
            let stream = timeout(Duration::from_secs(8), acceptor.accept(socket)).await??;
            let identity = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|cert| hex::encode(digest(cert.as_ref())));
            if identity.is_none() {
                return Err(io::Error::other("client certificate missing"));
            }
            Ok((Box::new(stream), identity))
        }
    }
}

pub async fn serve_http(listener: TcpListener, app: Router, security: Security) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(256));
    loop {
        let (socket, _) = listener.accept().await?;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let security = security.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let _slot = slot;
            if let Ok((stream, identity)) = open_peer(socket, &security).await {
                let app = app.layer(Extension(Peer(identity)));
                let mut builder = http1::Builder::new();
                builder
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(8))
                    .max_buf_size(32 * 1024)
                    .max_headers(40);
                let _ = timeout(
                    Duration::from_secs(60),
                    builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(app)),
                )
                .await;
            }
        });
    }
}

#[derive(Clone, Default)]
pub struct Link(Arc<RwLock<LinkState>>);

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct LinkState {
    pub configured: bool,
    pub online: bool,
    pub last_success_ms: Option<i64>,
    pub last_error_ms: Option<i64>,
}

impl Link {
    pub fn snapshot(&self) -> LinkState {
        self.0.read().map(|state| state.clone()).unwrap_or_default()
    }

    fn record(&self, online: bool) {
        if let Ok(mut state) = self.0.write() {
            state.online = online;
            if online {
                state.last_success_ms = Some(now_ms());
            } else {
                state.last_error_ms = Some(now_ms());
            }
        }
    }
}

pub struct Uplink {
    client: reqwest::Client,
    base: String,
    source: String,
    bearer: String,
}

impl Uplink {
    pub fn new(
        base: &str,
        source: String,
        bearer: String,
        tls: Option<(&Path, &Path)>,
        demo: bool,
        link: &Link,
    ) -> Result<Self> {
        let url = reqwest::Url::parse(base)?;
        let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
            || (url.scheme() != "https" && !(demo && loopback && url.scheme() == "http"))
        {
            bail!(
                "uplink must be an HTTPS origin or an explicitly enabled loopback HTTP demo origin"
            );
        }
        let (identity, token) = bearer
            .split_once('.')
            .context("uplink token requires a source prefix")?;
        if !valid_id(&source) || identity != source || !valid_token(token) {
            bail!("uplink token must belong to the gateway identity");
        }
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .pool_max_idle_per_host(1)
            .min_tls_version(reqwest::tls::Version::TLS_1_3);
        if url.scheme() == "https" {
            let (ca, pem) =
                tls.context("HTTPS uplink requires a trusted CA and client identity PEM")?;
            builder = builder
                .tls_built_in_root_certs(false)
                .identity(reqwest::Identity::from_pem(&std::fs::read(pem)?)?);
            for cert in certificates(ca)? {
                builder =
                    builder.add_root_certificate(reqwest::Certificate::from_der(cert.as_ref())?);
            }
        }
        let client = builder.build()?;
        if let Ok(mut state) = link.0.write() {
            state.configured = true;
        }
        Ok(Self {
            client,
            base: base.trim_end_matches('/').to_string(),
            source,
            bearer,
        })
    }

    async fn sync_once(&self, store: &Store) -> Result<bool> {
        let readings = store.outbox().await?;
        if readings.is_empty() {
            self.client
                .get(format!("{}/api/v1/sync/ready", self.base))
                .bearer_auth(&self.bearer)
                .send()
                .await?
                .error_for_status()?;
            return Ok(false);
        }
        let last = readings.last().context("empty outbox")?.id;
        let batch = SyncBatch {
            source: self.source.clone(),
            readings,
        };
        let mut response = self
            .client
            .post(format!("{}/api/v1/sync", self.base))
            .bearer_auth(&self.bearer)
            .json(&batch)
            .send()
            .await?
            .error_for_status()?;
        let mut body = Vec::new();
        while let Some(bytes) = response.chunk().await? {
            if body.len() + bytes.len() > 256 {
                bail!("uplink acknowledgment exceeded size limit");
            }
            body.extend_from_slice(&bytes);
        }
        let acknowledgment: SyncAck = serde_json::from_slice(&body)?;
        if acknowledgment.through != last {
            bail!("uplink acknowledgment does not match the submitted batch");
        }
        store.confirm_sync(last).await?;
        Ok(true)
    }

    pub async fn run(self, store: Store, link: Link) {
        let mut delay = Duration::from_millis(200);
        loop {
            match self.sync_once(&store).await {
                Ok(has_backlog) => {
                    link.record(true);
                    delay = Duration::from_millis(200);
                    if !has_backlog {
                        sleep(delay).await;
                    }
                }
                Err(_) => {
                    link.record(false);
                    sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(5));
                }
            }
        }
    }
}
