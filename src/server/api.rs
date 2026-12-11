//! `/api/v1` handlers; the contract is docs/api.md.

use crate::{
    api_keys::{self, ApiKey, NewKey, Scope, Scopes},
    audit::{self, Action},
    auth::{AuthMethod, ClientIp, Identity},
    db::{self, DbError},
    names::NameError,
    state::AppState,
    stats::{self, Range, Rate, Series, TopTunnel},
    tunnels::{Tunnel, TunnelError},
};
use axum::{
    Json, Router,
    extract::{FromRequest, FromRequestParts, Path, State, rejection::JsonRejection},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }

    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Authentication required",
        )
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({ "error": { "code": self.code, "message": self.message } });
        (self.status, Json(body)).into_response()
    }
}

impl From<DbError> for ApiError {
    fn from(e: DbError) -> Self {
        tracing::error!("Database error: {e}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Internal server error",
        )
    }
}

impl From<TunnelError> for ApiError {
    fn from(e: TunnelError) -> Self {
        let message = e.to_string();
        match e {
            TunnelError::Name(NameError::Invalid) => {
                Self::new(StatusCode::BAD_REQUEST, "invalid_name", message)
            }
            TunnelError::Name(NameError::Reserved(_)) => {
                Self::new(StatusCode::BAD_REQUEST, "reserved_name", message)
            }
            TunnelError::Exists(_) => Self::new(StatusCode::CONFLICT, "tunnel_exists", message),
            TunnelError::NotFound(_) => Self::not_found(message),
            TunnelError::DescriptionTooLong => Self::bad_request(message),
            TunnelError::Db(e) => e.into(),
        }
    }
}

/// `Json` with contract-shaped errors.
pub struct ApiJson<T>(T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    Json<T>: FromRequest<S, Rejection = JsonRejection>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, ApiError> {
        let Json(value) = Json::<T>::from_request(req, state).await.map_err(|e| {
            // Invalid JSON is a plain 400; 413 and 415 keep their status.
            let status = match e.status() {
                StatusCode::UNPROCESSABLE_ENTITY => StatusCode::BAD_REQUEST,
                other => other,
            };
            ApiError::new(status, "bad_request", e.body_text())
        })?;
        Ok(Self(value))
    }
}

/// `Query` with contract-shaped errors.
pub struct ApiQuery<T>(T);

impl<T: serde::de::DeserializeOwned, S: Send + Sync> FromRequestParts<S> for ApiQuery<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut http::request::Parts, s: &S) -> Result<Self, ApiError> {
        let axum::extract::Query(value) = axum::extract::Query::<T>::from_request_parts(parts, s)
            .await
            .map_err(|e| ApiError::bad_request(e.body_text()))?;
        Ok(Self(value))
    }
}

type ApiResult<T> = Result<T, ApiError>;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/me", get(me))
        .route("/server", get(server))
        .route("/tunnels", get(list_tunnels).post(create_tunnel))
        .route(
            "/tunnels/{name}",
            get(get_tunnel).patch(update_tunnel).delete(delete_tunnel),
        )
        .route("/tunnels/{name}/token", get(get_token))
        .route("/tunnels/{name}/rotate-token", post(rotate_token))
        .route("/tunnels/{name}/disconnect", post(disconnect))
        .route("/tunnels/{name}/stats", get(tunnel_stats))
        .route("/stats", get(overview_stats))
        .route("/api-keys", get(list_api_keys).post(create_api_key))
        .route("/api-keys/{id}", delete(delete_api_key))
        .route("/audit-log", get(audit_log))
        .fallback(|| async { ApiError::not_found("No such API endpoint") })
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") }))
}

#[derive(Serialize)]
struct Me {
    auth: AuthMethod,
    identity: String,
    scopes: Scopes,
}

async fn me(id: Identity) -> Json<Me> {
    Json(Me {
        auth: id.method,
        identity: id.name,
        scopes: id.scopes,
    })
}

async fn server(_: Identity, State(state): State<AppState>) -> Json<serde_json::Value> {
    let c = &state.config;
    Json(json!({
        "domain": c.domain,
        "panel_domain": c.panel_domain,
        "connector_port": c.connector_port,
        "ssh_port": c.ssh_port,
        "http_port": c.http_port,
        "https_port": c.https_port,
        "version": env!("CARGO_PKG_VERSION"),
        "started_at": state.started_at,
    }))
}

#[derive(Serialize)]
struct TunnelBody {
    tunnel: Tunnel,
}

#[derive(Serialize)]
struct TokenBody {
    token: String,
}

async fn list_tunnels(id: Identity, State(state): State<AppState>) -> ApiResult<impl IntoResponse> {
    id.require(Scope::TunnelsRead)?;
    let tunnels = state.list_tunnels().await?;
    Ok(Json(json!({ "tunnels": tunnels })))
}

#[derive(Deserialize)]
struct CreateTunnel {
    name: String,
    #[serde(default)]
    description: String,
}

async fn create_tunnel(
    id: Identity,
    ClientIp(ip): ClientIp,
    State(state): State<AppState>,
    ApiJson(body): ApiJson<CreateTunnel>,
) -> ApiResult<impl IntoResponse> {
    // The response carries the new token, so creating also needs tunnels:tokens;
    // otherwise delete + create would hand out a token for any tunnel name.
    id.require(Scope::TunnelsWrite)?;
    id.require(Scope::TunnelsTokens)?;
    let (tunnel, token) = state.create_tunnel(&body.name, &body.description).await?;
    audit::record(
        &state.db,
        &id.actor(),
        Action::TunnelCreate,
        &tunnel.name,
        ip,
    )
    .await;
    let body = json!({ "tunnel": tunnel, "token": token.to_string() });
    Ok((StatusCode::CREATED, Json(body)))
}

async fn get_tunnel(
    id: Identity,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult<Json<TunnelBody>> {
    id.require(Scope::TunnelsRead)?;
    let tunnel = state.get_tunnel(&name).await?;
    Ok(Json(TunnelBody { tunnel }))
}

#[derive(Deserialize)]
struct UpdateTunnel {
    description: String,
}

async fn update_tunnel(
    id: Identity,
    ClientIp(ip): ClientIp,
    State(state): State<AppState>,
    Path(name): Path<String>,
    ApiJson(body): ApiJson<UpdateTunnel>,
) -> ApiResult<Json<TunnelBody>> {
    id.require(Scope::TunnelsWrite)?;
    let tunnel = state.update_description(&name, &body.description).await?;
    audit::record(&state.db, &id.actor(), Action::TunnelUpdate, &name, ip).await;
    Ok(Json(TunnelBody { tunnel }))
}

async fn delete_tunnel(
    id: Identity,
    ClientIp(ip): ClientIp,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    id.require(Scope::TunnelsWrite)?;
    state.delete_tunnel(&name).await?;
    audit::record(&state.db, &id.actor(), Action::TunnelDelete, &name, ip).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_token(
    id: Identity,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult<Json<TokenBody>> {
    id.require(Scope::TunnelsTokens)?;
    let token = state.tunnel_token(&name)?;
    Ok(Json(TokenBody {
        token: token.to_string(),
    }))
}

async fn rotate_token(
    id: Identity,
    ClientIp(ip): ClientIp,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult<Json<TokenBody>> {
    id.require(Scope::TunnelsTokens)?;
    let token = state.rotate_token(&name).await?;
    audit::record(&state.db, &id.actor(), Action::TunnelRotateToken, &name, ip).await;
    Ok(Json(TokenBody {
        token: token.to_string(),
    }))
}

async fn disconnect(
    id: Identity,
    ClientIp(ip): ClientIp,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    id.require(Scope::TunnelsWrite)?;
    state.disconnect(&name)?;
    audit::record(&state.db, &id.actor(), Action::TunnelDisconnect, &name, ip).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct RangeQuery {
    #[serde(default)]
    range: Range,
}

async fn tunnel_stats(
    id: Identity,
    State(state): State<AppState>,
    Path(name): Path<String>,
    ApiQuery(q): ApiQuery<RangeQuery>,
) -> ApiResult<Json<Series>> {
    id.require(Scope::StatsRead)?;
    state.tunnel_token(&name)?; // 404 for unknown tunnels
    let now = db::now();
    let series = state
        .db
        .call(move |conn| stats::query_series(conn, Some(&name), q.range, now))
        .await?;
    Ok(Json(series))
}

#[derive(Serialize)]
struct Overview {
    #[serde(flatten)]
    series: Series,
    tunnels_total: usize,
    connectors_online: usize,
    rate: Rate,
    top_tunnels: Vec<TopTunnel>,
}

async fn overview_stats(
    id: Identity,
    State(state): State<AppState>,
    ApiQuery(q): ApiQuery<RangeQuery>,
) -> ApiResult<Json<Overview>> {
    id.require(Scope::StatsRead)?;
    let now = db::now();
    let (series, top_tunnels) = state
        .db
        .call(move |conn| {
            Ok((
                stats::query_series(conn, None, q.range, now)?,
                stats::query_top_tunnels(conn, q.range, now)?,
            ))
        })
        .await?;
    let routes = state.routes();
    Ok(Json(Overview {
        series,
        tunnels_total: routes.iter().count(),
        connectors_online: routes.connectors_online(),
        rate: routes.live_rate(),
        top_tunnels,
    }))
}

async fn list_api_keys(
    id: Identity,
    State(state): State<AppState>,
) -> ApiResult<impl IntoResponse> {
    id.require(Scope::ApiKeysManage)?;
    let keys = api_keys::list(&state.db).await?;
    Ok(Json(json!({ "api_keys": keys })))
}

#[derive(Serialize)]
struct CreatedApiKey {
    api_key: ApiKey,
    key: String,
}

async fn create_api_key(
    id: Identity,
    ClientIp(ip): ClientIp,
    State(state): State<AppState>,
    ApiJson(mut body): ApiJson<NewKey>,
) -> ApiResult<impl IntoResponse> {
    id.require(Scope::ApiKeysManage)?;
    body.name = body.name.trim().to_owned();
    body.validate().map_err(ApiError::bad_request)?;
    if !may_manage(&id, body.scopes) {
        return Err(ApiError::forbidden(
            "A key can't be given scopes beyond your own",
        ));
    }
    if let Some(limit) = id.expires_at
        && body.expires_at.is_none_or(|e| e > limit)
    {
        return Err(ApiError::forbidden(
            "A key can't outlive the key that creates it",
        ));
    }

    let actor = id.actor();
    let (api_key, key) = api_keys::create(&state.db, body, &actor).await?;
    audit::record(&state.db, &actor, Action::ApiKeyCreate, &api_key.name, ip).await;
    Ok((StatusCode::CREATED, Json(CreatedApiKey { api_key, key })))
}

async fn delete_api_key(
    id: Identity,
    ClientIp(ip): ClientIp,
    State(state): State<AppState>,
    Path(key_id): Path<String>,
) -> ApiResult<StatusCode> {
    id.require(Scope::ApiKeysManage)?;
    let not_found = || ApiError::not_found(format!("API key \"{key_id}\" not found"));
    let target = api_keys::get(&state.db, &key_id)
        .await?
        .ok_or_else(not_found)?;
    if !may_manage(&id, target.scopes) {
        return Err(ApiError::forbidden(
            "Can't revoke a key with scopes beyond your own",
        ));
    }
    let name = api_keys::delete(&state.db, &key_id)
        .await?
        .ok_or_else(not_found)?;
    audit::record(&state.db, &id.actor(), Action::ApiKeyDelete, &name, ip).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Escalation guard: a key may only be created or revoked by an identity
/// holding all its scopes.
fn may_manage(id: &Identity, scopes: Scopes) -> bool {
    scopes.is_subset_of(id.scopes)
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<u32>,
    before: Option<i64>,
}

async fn audit_log(
    id: Identity,
    State(state): State<AppState>,
    ApiQuery(q): ApiQuery<AuditQuery>,
) -> ApiResult<impl IntoResponse> {
    id.require(Scope::AuditRead)?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let entries = audit::list(&state.db, limit, q.before).await?;
    Ok(Json(json!({ "entries": entries })))
}
