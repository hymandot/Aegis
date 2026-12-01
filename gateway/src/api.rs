use crate::db::Store;
use crate::model::{
    valid_id, Analysis, DeviceConfig, DeviceInput, Fault, Principal, Result, Role, Rule, SyncAck,
    SyncBatch, MAX_BODY,
};
use crate::ota::{Firmware, Transition};
use crate::transport::{Link, Peer};
use axum::{
    extract::{DefaultBodyLimit, FromRequestParts, Path, Query, State},
    http::{header, request::Parts, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fmt::Write;

const READ: &[Role] = &[Role::Admin, Role::Operator, Role::Viewer];
const MANAGE: &[Role] = &[Role::Admin, Role::Operator];
const ADMIN: &[Role] = &[Role::Admin];

#[derive(Clone)]
pub struct App {
    pub store: Store,
    pub link: Link,
    pub firmware_key: Option<VerifyingKey>,
    pub source: String,
}

impl IntoResponse for Fault {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Invalid(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::Missing => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Capacity(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Storage(_) | Self::Filesystem(_) | Self::Worker => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
        (status, Json(json!({"error": self.to_string()}))).into_response()
    }
}

impl FromRequestParts<App> for Principal {
    type Rejection = Fault;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self> {
        let authorization = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or(Fault::Unauthorized)?;
        let (name, token) = authorization.split_once('.').ok_or(Fault::Unauthorized)?;
        let peer = parts
            .extensions
            .get::<Peer>()
            .and_then(|peer| peer.0.clone());
        app.store
            .principal(name.to_string(), token.to_string(), peer)
            .await
    }
}

pub fn router(app: App) -> Router {
    Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../../dashboard/public/index.html")) }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../dashboard/dist/app.js"),
                )
            }),
        )
        .route(
            "/theme.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../../dashboard/public/theme.css"),
                )
            }),
        )
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route("/api/v1/status", get(status))
        .route("/api/v1/devices", get(devices).post(provision_device))
        .route("/api/v1/devices/{id}", get(device))
        .route("/api/v1/devices/{id}/history", get(history))
        .route("/api/v1/devices/{id}/config", put(configure))
        .route("/api/v1/devices/{id}/rotate", post(rotate_device))
        .route("/api/v1/devices/{id}/lifecycle", put(lifecycle))
        .route("/api/v1/devices/{id}/actuator", put(actuator))
        .route(
            "/api/v1/devices/{id}/firmware",
            get(firmware_status).post(stage_firmware),
        )
        .route(
            "/api/v1/devices/{id}/firmware/transition",
            post(firmware_transition),
        )
        .route(
            "/api/v1/principals/{id}",
            put(provision_principal).delete(revoke_principal),
        )
        .route("/api/v1/telemetry", get(telemetry))
        .route("/api/v1/rules", get(rules).put(put_rule))
        .route("/api/v1/alerts", get(alerts))
        .route("/api/v1/analysis", post(analysis).put(analysis_batch))
        .route("/api/v1/audit", get(audit))
        .route("/api/v1/sync", post(sync))
        .route("/api/v1/sync/ready", get(sync_ready))
        .route("/api/v1/replicas/{id}", get(replica))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn(security_headers))
        .with_state(app)
}

async fn security_headers(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"));
    response
}

#[derive(Deserialize)]
struct Page {
    limit: Option<u32>,
    after: Option<i64>,
    after_device: Option<String>,
    device: Option<String>,
    format: Option<String>,
}

async fn status(State(app): State<App>, user: Principal) -> Result<Json<Value>> {
    user.allow(READ)?;
    let mut status = app.store.status().await?;
    status["link"] = json!(app.link.snapshot());
    status["source"] = json!(app.source);
    status["outbox_limit"] = json!(app.store.limits.outbox);
    status["time_ms"] = json!(crate::model::now_ms());
    Ok(Json(status))
}

async fn devices(
    State(app): State<App>,
    user: Principal,
    Query(page): Query<Page>,
) -> Result<Json<Vec<Value>>> {
    user.allow(READ)?;
    let after = page.after_device.unwrap_or_default();
    if !after.is_empty() && !valid_id(&after) {
        return Err(Fault::Invalid("invalid device cursor"));
    }
    Ok(Json(
        app.store.devices(after, page.limit.unwrap_or(100)).await?,
    ))
}

async fn device(
    State(app): State<App>,
    user: Principal,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    user.allow(READ)?;
    Ok(Json(app.store.device(id).await?))
}

async fn provision_device(
    State(app): State<App>,
    user: Principal,
    Json(input): Json<DeviceInput>,
) -> Result<(StatusCode, Json<Value>)> {
    user.allow(ADMIN)?;
    let id = input.id.clone();
    let token = app.store.provision_device(user.name, input).await?;
    Ok((StatusCode::CREATED, Json(json!({"id": id, "token": token}))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    certificate_sha256: Option<String>,
}

async fn rotate_device(
    State(app): State<App>,
    user: Principal,
    Path(id): Path<String>,
    Json(input): Json<Credential>,
) -> Result<Json<Value>> {
    user.allow(ADMIN)?;
    let token = app
        .store
        .rotate_device(user.name, id.clone(), input.certificate_sha256)
        .await?;
    Ok(Json(json!({"id": id, "token": token})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lifecycle {
    phase: String,
}

async fn lifecycle(
    State(app): State<App>,
    user: Principal,
    Path(id): Path<String>,
    Json(input): Json<Lifecycle>,
) -> Result<StatusCode> {
    user.allow(ADMIN)?;
    app.store.lifecycle(user.name, id, input.phase).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn configure(
    State(app): State<App>,
    user: Principal,
    Path(id): Path<String>,
    Json(config): Json<DeviceConfig>,
) -> Result<StatusCode> {
    user.allow(MANAGE)?;
    app.store.configure(user.name, id, config).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Actuator {
    state: String,
    ttl_ms: u32,
}

async fn actuator(
    State(app): State<App>,
    user: Principal,
    Path(id): Path<String>,
    Json(input): Json<Actuator>,
) -> Result<StatusCode> {
    user.allow(MANAGE)?;
    app.store
        .actuator(user.name, id, input.state, input.ttl_ms)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalInput {
    role: Role,
    certificate_sha256: Option<String>,
}

async fn provision_principal(
    State(app): State<App>,
    user: Principal,
    Path(id): Path<String>,
    Json(input): Json<PrincipalInput>,
) -> Result<Json<Value>> {
    user.allow(ADMIN)?;
    if !app.store.limits.demo && input.certificate_sha256.is_none() {
        return Err(Fault::Invalid(
            "principal certificate fingerprint is required",
        ));
    }
    let token = app
        .store
        .provision_principal(user.name, id.clone(), input.role, input.certificate_sha256)
        .await?;
    Ok(Json(json!({"bearer": format!("{id}.{token}")})))
}

async fn revoke_principal(
    State(app): State<App>,
    user: Principal,
    Path(id): Path<String>,
) -> Result<StatusCode> {
    user.allow(ADMIN)?;
    app.store.revoke_principal(user.name, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn history(
    State(app): State<App>,
    user: Principal,
    Path(id): Path<String>,
    Query(page): Query<Page>,
) -> Result<Json<Vec<crate::model::Reading>>> {
    user.allow(READ)?;
    Ok(Json(
        app.store.history(id, page.limit.unwrap_or(100)).await?,
    ))
}

async fn telemetry(
    State(app): State<App>,
    user: Principal,
    Query(page): Query<Page>,
) -> Result<Response> {
    user.allow(&[Role::Admin, Role::Operator, Role::Viewer, Role::Analyst])?;
    let rows = app
        .store
        .readings(
            page.device,
            page.after.unwrap_or_default(),
            page.limit.unwrap_or(100),
        )
        .await?;
    represent(rows, page.format)
}

fn represent(rows: Vec<crate::model::Reading>, format: Option<String>) -> Result<Response> {
    match format.as_deref() {
        None | Some("json") => Ok(Json(rows).into_response()),
        Some("csv") => {
            let mut result = String::from("id,device,received_ms,sequence,timestamp_ms,temperature,humidity,vibration,voltage,current,energy\r\n");
            for row in rows {
                let sample = row.sample;
                write!(
                    &mut result,
                    "{},{},{},{},{},{},{},{},{},{},{}\r\n",
                    row.id,
                    row.device,
                    row.received_ms,
                    sample.sequence,
                    sample.timestamp_ms,
                    sample.temperature,
                    sample.humidity,
                    sample.vibration,
                    sample.voltage,
                    sample.current,
                    sample.energy
                )
                .map_err(|_| Fault::Worker)?;
            }
            Ok((
                [
                    (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=telemetry.csv",
                    ),
                ],
                result,
            )
                .into_response())
        }
        _ => Err(Fault::Invalid("format must be json or csv")),
    }
}

async fn rules(State(app): State<App>, user: Principal) -> Result<Json<Vec<Rule>>> {
    user.allow(READ)?;
    Ok(Json(app.store.rules().await?))
}

async fn put_rule(
    State(app): State<App>,
    user: Principal,
    Json(rule): Json<Rule>,
) -> Result<StatusCode> {
    user.allow(MANAGE)?;
    app.store.rule(user.name, rule).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn alerts(
    State(app): State<App>,
    user: Principal,
    Query(page): Query<Page>,
) -> Result<Json<Vec<Value>>> {
    user.allow(READ)?;
    Ok(Json(
        app.store.events(false, page.limit.unwrap_or(100)).await?,
    ))
}

async fn audit(
    State(app): State<App>,
    user: Principal,
    Query(page): Query<Page>,
) -> Result<Json<Vec<Value>>> {
    user.allow(ADMIN)?;
    Ok(Json(
        app.store.events(true, page.limit.unwrap_or(100)).await?,
    ))
}

async fn analysis(
    State(app): State<App>,
    user: Principal,
    Json(submission): Json<Analysis>,
) -> Result<StatusCode> {
    user.allow(&[Role::Analyst])?;
    app.store.analysis(vec![submission]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn analysis_batch(
    State(app): State<App>,
    user: Principal,
    Json(submissions): Json<Vec<Analysis>>,
) -> Result<StatusCode> {
    user.allow(&[Role::Analyst])?;
    app.store.analysis(submissions).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn sync(
    State(app): State<App>,
    user: Principal,
    Json(batch): Json<SyncBatch>,
) -> Result<Json<SyncAck>> {
    user.allow(&[Role::Replicator])?;
    if user.name != batch.source || app.source == batch.source {
        return Err(Fault::Forbidden);
    }
    Ok(Json(app.store.receive_batch(batch).await?))
}

async fn sync_ready(user: Principal) -> Result<StatusCode> {
    user.allow(&[Role::Replicator])?;
    Ok(StatusCode::NO_CONTENT)
}

async fn replica(
    State(app): State<App>,
    user: Principal,
    Path(id): Path<String>,
    Query(page): Query<Page>,
) -> Result<Response> {
    user.allow(READ)?;
    let rows = app
        .store
        .replica_readings(
            id,
            page.after.unwrap_or_default(),
            page.limit.unwrap_or(100),
        )
        .await?;
    represent(rows, page.format)
}

async fn firmware_status(
    State(app): State<App>,
    user: Principal,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    user.allow(READ)?;
    Ok(Json(app.store.firmware_status(id).await?))
}

async fn stage_firmware(
    State(app): State<App>,
    user: Principal,
    Path(id): Path<String>,
    Json(firmware): Json<Firmware>,
) -> Result<StatusCode> {
    user.allow(ADMIN)?;
    let key = app.firmware_key.ok_or(Fault::Forbidden)?;
    app.store
        .stage_firmware(user.name, id, firmware, key)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn firmware_transition(
    State(app): State<App>,
    user: Principal,
    Path(id): Path<String>,
    Json(transition): Json<Transition>,
) -> Result<StatusCode> {
    user.allow(ADMIN)?;
    if app.firmware_key.is_none() && !matches!(transition, Transition::Recover) {
        return Err(Fault::Forbidden);
    }
    app.store
        .firmware_transition(user.name, id, transition)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
