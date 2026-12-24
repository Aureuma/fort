use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use rand::Rng;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{AuthError, Manager};
use crate::config::Config;
use crate::github_auth::{VerifyOutcome, fingerprint_pat, fingerprint_prefix, verify_pat};
use crate::model::{AgentStatus, AgentType, AuditEvent, Binding, Operation, RunSession};
use crate::store::{Store, StoreError};
use crate::vaultbridge::{Backend, VaultError};

#[derive(Clone)]
struct AppState {
    config: Config,
    store: Arc<Store>,
    vault: Arc<Backend>,
    auth: Arc<Manager>,
    login_throttle: LoginThrottle,
}

/// Minimal in-memory throttle for the public PAT login endpoint: at most
/// `LOGIN_FAILURE_LIMIT` failures per `LOGIN_FAILURE_WINDOW` per source IP.
/// Success clears the caller's failures.
#[derive(Clone)]
struct LoginThrottle {
    inner: Arc<Mutex<HashMap<IpAddr, Vec<Instant>>>>,
}

const LOGIN_FAILURE_LIMIT: usize = 20;
const LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(5 * 60);

impl LoginThrottle {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn allowed(&self, ip: IpAddr) -> bool {
        let mut guard = self.inner.lock().expect("throttle lock poisoned");
        let now = Instant::now();
        let entries = guard.entry(ip).or_default();
        entries.retain(|at| now.duration_since(*at) < LOGIN_FAILURE_WINDOW);
        entries.len() < LOGIN_FAILURE_LIMIT
    }

    fn note_failure(&self, ip: IpAddr) {
        let mut guard = self.inner.lock().expect("throttle lock poisoned");
        let now = Instant::now();
        guard.entry(ip).or_default().push(now);
        guard.retain(|_, failures| {
            failures.retain(|at| now.duration_since(*at) < LOGIN_FAILURE_WINDOW);
            !failures.is_empty()
        });
    }

    fn note_success(&self, ip: IpAddr) {
        let mut guard = self.inner.lock().expect("throttle lock poisoned");
        guard.remove(&ip);
    }
}

#[derive(Clone, Debug)]
struct ActorContext {
    agent_id: String,
    token_jti: String,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

pub async fn run(config: Config, store: Arc<Store>) -> Result<()> {
    let vault = Arc::new(Backend::new(crate::vaultbridge::Config {
        safe_root: config.safe_root.clone(),
        keyring_path: config.keyring_path.clone(),
        extra_priv_keys: config.extra_private_keys.clone(),
    })?);
    let auth = Arc::new(Manager {
        signing_key: config.signing_key.as_bytes().to_vec(),
        issuer: None,
        store: Arc::clone(&store),
    });
    let state = AppState {
        config: config.clone(),
        store,
        vault,
        auth,
        login_throttle: LoginThrottle::new(),
    };
    let app = router(state);
    let addr = normalize_socket_addr(&config.addr)?;
    println!("fortd listening on {}", config.addr);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {}", addr))?;
    let (drain_tx, drain_rx) = tokio::sync::oneshot::channel();
    let shutdown = async move {
        shutdown_signal().await;
        let _ = drain_tx.send(());
    };
    let serve = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown);
    tokio::select! {
        result = serve => result.context("serve fortd")?,
        _ = shutdown_drain(drain_rx) => {},
    }
    Ok(())
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/health", get(handle_health))
        .route("/v1/ready", get(handle_ready))
        .route("/v1/auth/token", post(handle_auth_token))
        .route("/v1/auth/session/open", post(handle_auth_session_open))
        .route(
            "/v1/auth/session/refresh",
            post(handle_auth_session_refresh),
        )
        .route("/v1/auth/session/close", post(handle_auth_session_close))
        .route("/v1/auth/github/login", post(handle_github_login))
        .route("/v1/auth/github/enroll", post(handle_github_enroll))
        .route(
            "/v1/auth/github/fingerprints",
            get(handle_github_fingerprints),
        )
        .route(
            "/v1/auth/github/fingerprints/{agent_id}",
            delete(handle_github_unenroll),
        )
        .route("/v1/auth/whoami", get(handle_auth_whoami))
        .route("/v1/auth/list", get(handle_auth_list))
        .route("/v1/auth/revoke", post(handle_auth_revoke))
        .route("/v1/secrets/get", post(handle_secret_get))
        .route("/v1/secrets/batch-get", post(handle_secret_batch_get))
        .route("/v1/secrets/list", post(handle_secret_list))
        .route("/v1/secrets/set", post(handle_secret_set))
        .route("/v1/secrets/delete", post(handle_secret_delete))
        .route("/v1/r2/temp-credentials", post(handle_r2_temp_credentials))
        .route("/v1/gemini/keys/issue", post(handle_gemini_keys_issue))
        .route("/v1/gemini/keys/list", post(handle_gemini_keys_list))
        .route("/v1/gemini/keys/rotate", post(handle_gemini_keys_rotate))
        .route("/v1/gemini/keys/revoke", post(handle_gemini_keys_revoke))
        .route(
            "/v1/gemini/keys/validate",
            post(handle_gemini_keys_validate),
        )
        .route("/v1/scopes/ensure", post(handle_scope_ensure))
        .route("/v1/scopes/list", post(handle_scope_list))
        .route("/v1/run/session/open", post(handle_run_session_open))
        .route(
            "/v1/run/session/materialize",
            post(handle_run_session_materialize),
        )
        .route("/v1/run/session/close", post(handle_run_session_close))
        .route(
            "/v1/agents",
            get(handle_agent_list).post(handle_agent_create),
        )
        .route(
            "/v1/agents/{id}",
            get(handle_agent_get).delete(handle_agent_remove),
        )
        .route("/v1/agents/{id}/rotate", post(handle_agent_rotate))
        .route("/v1/agents/{id}/disable", post(handle_agent_disable))
        .route("/v1/agents/{id}/enable", post(handle_agent_enable))
        .route(
            "/v1/agents/{id}/policy",
            get(handle_agent_policy_get).put(handle_agent_policy_set),
        )
        .route("/v1/agents/{id}/policy/add", post(handle_agent_policy_add))
        .route(
            "/v1/agents/{id}/policy/remove",
            post(handle_agent_policy_remove),
        )
        .route(
            "/v1/agents/{id}/policy/check",
            post(handle_agent_policy_check),
        )
        .route("/v1/audit/list", post(handle_audit_list))
        .with_state(state)
}

/// How long graceful shutdown waits for requests in flight to finish
/// once a shutdown signal arrives. Kept below Docker's default 10 s
/// stop grace period, so `docker stop` exits through the drain rather
/// than being killed.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(8);

/// Resolves when the drain deadline passes or a second shutdown signal
/// arrives. `run` then returns, and connection tasks still running are
/// cancelled when the caller shuts down the runtime, each at its next
/// await point. A state write in progress is synchronous (write tmp
/// file, then rename), so its worker finishes it before stopping,
/// within the runtime's own shutdown timeout.
async fn shutdown_drain(drained: tokio::sync::oneshot::Receiver<()>) {
    // If the sender was dropped without a signal, stay pending so a
    // serve error still surfaces through the other select branch.
    if drained.await.is_err() {
        std::future::pending::<()>().await;
    }
    tokio::select! {
        _ = tokio::time::sleep(SHUTDOWN_DRAIN_TIMEOUT) => {
            println!(
                "fortd requests still in flight after {:?}; shutting down",
                SHUTDOWN_DRAIN_TIMEOUT
            );
        }
        _ = shutdown_signal() => {
            println!("fortd received a second shutdown signal; shutting down");
        }
    }
}

async fn shutdown_signal() {
    // A branch whose handler cannot be installed must never resolve:
    // resolving it would shut the server down at once. Park it forever
    // and let the other signal (if any) drive the shutdown.
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let terminate = async {
            match signal(SignalKind::terminate()) {
                Ok(mut signal) => {
                    signal.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = ctrl_c => {},
            _ = terminate => {},
        }
    }
    #[cfg(not(unix))]
    ctrl_c.await;
}

fn normalize_socket_addr(raw: &str) -> Result<SocketAddr> {
    let trimmed = raw.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Some(port) = trimmed.strip_prefix(':') {
        return Ok(format!("0.0.0.0:{port}").parse()?);
    }
    Ok(trimmed.parse()?)
}

fn require_actor(headers: &HeaderMap, state: &AppState) -> Result<ActorContext, ApiError> {
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim();
    let token = auth.strip_prefix("Bearer ").unwrap_or("").trim();
    if token.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing bearer token",
        ));
    }
    let claims = state
        .auth
        .parse(token)
        .map_err(|_| ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    Ok(ActorContext {
        agent_id: claims.agent_id,
        token_jti: claims.jti,
    })
}

fn require_admin(headers: &HeaderMap, state: &AppState) -> Result<ActorContext, ApiError> {
    let actor = require_actor(headers, state)?;
    if !is_admin_agent(state, &actor.agent_id) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "admin access required",
        ));
    }
    Ok(actor)
}

fn is_admin_agent(state: &AppState, agent_id: &str) -> bool {
    state
        .store
        .get_policy(agent_id)
        .ok()
        .map(|policy| {
            policy.bindings.iter().any(|binding| {
                binding.repo == "*" && binding.env == "*" && binding.ops.contains(&Operation::Any)
            })
        })
        .unwrap_or(false)
}

fn random_id(prefix: &str) -> String {
    let mut raw = [0u8; 12];
    rand::rng().fill_bytes(&mut raw);
    format!("{prefix}{}", hex::encode(raw))
}

#[allow(clippy::too_many_arguments)]
fn add_audit(
    state: &AppState,
    actor_id: &str,
    action: &str,
    repo: &str,
    env: &str,
    key: &str,
    decision: &str,
    reason: &str,
) {
    if action.trim().is_empty() {
        return;
    }
    let _ = state.store.add_audit(AuditEvent {
        id: random_id("aud_"),
        agent_id: actor_id.trim().to_string(),
        action: action.trim().to_string(),
        repo: repo.trim().to_string(),
        env: env.trim().to_string(),
        key: key.trim().to_string(),
        decision: decision.trim().to_string(),
        reason: reason.trim().to_string(),
        created_at: Utc::now(),
    });
}

fn parse_ttl(
    ttl: Option<&str>,
    ttl_seconds: Option<i64>,
    fallback: Duration,
) -> Result<Duration, ApiError> {
    if let Some(seconds) = ttl_seconds.filter(|value| *value > 0) {
        return Ok(Duration::from_secs(seconds as u64));
    }
    let ttl = ttl.unwrap_or("").trim();
    if ttl.is_empty() {
        return Ok(fallback);
    }
    parse_duration(ttl).ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid ttl"))
}

fn parse_duration(raw: &str) -> Option<Duration> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(seconds) = raw.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    crate::config::parse_duration_env("__unused__", Duration::from_secs(0))
        .is_zero()
        .then_some(())
        .and_then(|_| {
            let mut number = String::new();
            let mut total = Duration::from_secs(0);
            for ch in raw.chars() {
                if ch.is_ascii_digit() {
                    number.push(ch);
                    continue;
                }
                let value = number.parse::<u64>().ok()?;
                number.clear();
                total += match ch {
                    's' => Duration::from_secs(value),
                    'm' => Duration::from_secs(value * 60),
                    'h' => Duration::from_secs(value * 60 * 60),
                    'd' => Duration::from_secs(value * 60 * 60 * 24),
                    _ => return None,
                };
            }
            if number.is_empty() { Some(total) } else { None }
        })
}

fn sanitize_keys(keys: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for key in keys {
        let key = key.trim();
        if key.is_empty() || out.iter().any(|existing| existing == key) {
            continue;
        }
        out.push(key.to_string());
    }
    out
}

async fn handle_health() -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn handle_ready() -> Json<Value> {
    Json(json!({ "ok": true }))
}

#[derive(Deserialize)]
struct AuthTokenRequest {
    agent_id: String,
    #[serde(default)]
    ttl: String,
    ttl_seconds: Option<i64>,
    #[serde(default, alias = "aud")]
    audience: String,
}

async fn handle_auth_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<AuthTokenRequest>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    let agent_id = request.agent_id.trim();
    if agent_id.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "agent_id is required",
        ));
    }
    let agent = state
        .store
        .get_agent(agent_id)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "agent not found"))?;
    if agent.status != AgentStatus::Active {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "agent is disabled"));
    }
    let ttl = parse_ttl(
        Some(&request.ttl),
        request.ttl_seconds,
        state.config.token_ttl,
    )?;
    let audience = if request.audience.trim().is_empty() {
        "fort-api"
    } else {
        request.audience.trim()
    };
    let (token, record) = state
        .auth
        .issue(&agent, ttl, audience)
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "issue token failed"))?;
    Ok(Json(json!({
        "token": token,
        "token_type": "Bearer",
        "agent_id": record.agent_id,
        "jti": record.jti,
        "aud": record.audience,
        "issued_at": record.issued_at,
        "expires_at": record.expires_at
    })))
}

#[derive(Deserialize)]
struct AuthSessionOpenRequest {
    agent_id: String,
    #[serde(default, alias = "aud")]
    audience: String,
    #[serde(default)]
    access_ttl: String,
    access_ttl_seconds: Option<i64>,
    #[serde(default)]
    refresh_ttl: String,
    refresh_ttl_seconds: Option<i64>,
}

async fn handle_auth_session_open(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<AuthSessionOpenRequest>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    let agent_id = request.agent_id.trim();
    if agent_id.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "agent_id is required",
        ));
    }
    let agent = state
        .store
        .get_agent(agent_id)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "agent not found"))?;
    if agent.status != AgentStatus::Active {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "agent is disabled"));
    }
    let access_ttl = parse_ttl(
        Some(&request.access_ttl),
        request.access_ttl_seconds,
        state.config.token_ttl,
    )?;
    let refresh_ttl = parse_ttl(
        Some(&request.refresh_ttl),
        request.refresh_ttl_seconds,
        state.config.refresh_session_ttl,
    )?;
    let audience = if request.audience.trim().is_empty() {
        "fort-api"
    } else {
        request.audience.trim()
    };
    let (access_token, record, session, refresh_token) = state
        .auth
        .open_refresh_session(&agent, access_ttl, refresh_ttl, audience)
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "open session failed"))?;
    Ok(Json(json!({
        "session_id": session.id,
        "agent_id": record.agent_id,
        "aud": record.audience,
        "token_type": "Bearer",
        "access_token": access_token,
        "access_jti": record.jti,
        "access_issued_at": record.issued_at,
        "access_expires_at": record.expires_at,
        "refresh_token": refresh_token,
        "refresh_expires_at": session.refresh_expires_at,
    })))
}

#[derive(Deserialize)]
struct RefreshRequest {
    refresh_token: String,
}

async fn handle_auth_session_refresh(
    State(state): State<AppState>,
    Json(request): Json<RefreshRequest>,
) -> Result<Json<Value>, ApiError> {
    let refresh_token = request.refresh_token.trim();
    if refresh_token.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "refresh_token is required",
        ));
    }
    match state.auth.refresh_by_token(refresh_token) {
        Ok((access_token, record, session, next_refresh_token)) => {
            add_audit(
                &state,
                &record.agent_id,
                "auth_session_refresh",
                "",
                "",
                "",
                "allow",
                "",
            );
            Ok(Json(json!({
                "session_id": session.id,
                "agent_id": record.agent_id,
                "aud": record.audience,
                "token_type": "Bearer",
                "access_token": access_token,
                "access_jti": record.jti,
                "access_issued_at": record.issued_at,
                "access_expires_at": record.expires_at,
                "refresh_token": next_refresh_token,
                "refresh_expires_at": session.refresh_expires_at,
            })))
        }
        Err(AuthError::RefreshReuseDetected) | Err(AuthError::Unauthorized) => {
            add_audit(
                &state,
                "",
                "auth_session_refresh",
                "",
                "",
                "",
                "deny",
                "unauthorized",
            );
            Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized"))
        }
        Err(AuthError::Internal) => Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "refresh failed",
        )),
    }
}

#[derive(Deserialize)]
struct SessionCloseRequest {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    refresh_token: String,
}

async fn handle_auth_session_close(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SessionCloseRequest>,
) -> Result<Json<Value>, ApiError> {
    let session_id = request.session_id.trim().to_string();
    let refresh_token = request.refresh_token.trim().to_string();
    if session_id.is_empty() && refresh_token.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "session_id or refresh_token is required",
        ));
    }
    if !refresh_token.is_empty() {
        let session = state
            .auth
            .close_refresh_session_by_token(&refresh_token)
            .map_err(|_| ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized"))?;
        return Ok(Json(json!({ "ok": true, "session_id": session.id })));
    }
    let actor = require_actor(&headers, &state)?;
    let session = state
        .store
        .get_refresh_session(&session_id)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "session not found"))?;
    if actor.agent_id != session.agent_id && !is_admin_agent(&state, &actor.agent_id) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    let _ = state
        .auth
        .close_refresh_session_by_id(&session_id)
        .map_err(|_| ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    Ok(Json(json!({ "ok": true, "session_id": session_id })))
}

#[derive(Deserialize)]
struct GithubLoginRequest {
    pat: String,
    #[serde(default, alias = "aud")]
    audience: String,
    #[serde(default)]
    access_ttl: String,
    access_ttl_seconds: Option<i64>,
    #[serde(default)]
    refresh_ttl: String,
    refresh_ttl_seconds: Option<i64>,
}

async fn handle_github_login(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(request): Json<GithubLoginRequest>,
) -> Result<Json<Value>, ApiError> {
    if state.config.github_pepper.is_empty() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "github auth is not configured",
        ));
    }
    let ip = addr.ip();
    if !state.login_throttle.allowed(ip) {
        add_audit(
            &state,
            "",
            "auth_github_login",
            "",
            "",
            "",
            "deny",
            "rate_limited",
        );
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many login attempts",
        ));
    }
    let pat = request.pat.trim().to_string();
    if pat.is_empty() {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "pat is required"));
    }
    let api_base = state.config.github_api_base.clone();
    let outcome = tokio::task::spawn_blocking(move || verify_pat(&api_base, &pat))
        .await
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "login failed"))?;
    let user = match outcome {
        VerifyOutcome::Valid(user) => user,
        VerifyOutcome::Invalid => {
            state.login_throttle.note_failure(ip);
            add_audit(
                &state,
                "",
                "auth_github_login",
                "",
                "",
                "",
                "deny",
                "invalid_pat",
            );
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
        VerifyOutcome::Unavailable(detail) => {
            add_audit(
                &state,
                "",
                "auth_github_login",
                "",
                "",
                "",
                "deny",
                "github_unavailable",
            );
            let _ = detail;
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "github verification unavailable",
            ));
        }
    };
    let fingerprint = fingerprint_pat(&state.config.github_pepper, &request.pat);
    let entry = match state.store.get_pat_fingerprint(&fingerprint) {
        Ok(entry) => entry,
        Err(_) => {
            state.login_throttle.note_failure(ip);
            add_audit(
                &state,
                "",
                "auth_github_login",
                "",
                "",
                fingerprint_prefix(&fingerprint),
                "deny",
                "unknown_fingerprint",
            );
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
    };
    let agent = state
        .store
        .get_agent(&entry.agent_id)
        .map_err(|_| ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    if agent.status != AgentStatus::Active {
        state.login_throttle.note_failure(ip);
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let access_ttl = parse_ttl(
        Some(&request.access_ttl),
        request.access_ttl_seconds,
        state.config.token_ttl,
    )?;
    let refresh_ttl = parse_ttl(
        Some(&request.refresh_ttl),
        request.refresh_ttl_seconds,
        state.config.refresh_session_ttl,
    )?;
    let audience = if request.audience.trim().is_empty() {
        "fort-api"
    } else {
        request.audience.trim()
    };
    let (access_token, record, session, refresh_token) = state
        .auth
        .open_refresh_session(&agent, access_ttl, refresh_ttl, audience)
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "login failed"))?;
    state.login_throttle.note_success(ip);
    add_audit(
        &state,
        &record.agent_id,
        "auth_github_login",
        "",
        "",
        fingerprint_prefix(&fingerprint),
        "allow",
        &user.login,
    );
    Ok(Json(json!({
        "session_id": session.id,
        "agent_id": record.agent_id,
        "aud": record.audience,
        "token_type": "Bearer",
        "access_token": access_token,
        "access_jti": record.jti,
        "access_issued_at": record.issued_at,
        "access_expires_at": record.expires_at,
        "refresh_token": refresh_token,
        "refresh_expires_at": session.refresh_expires_at,
        "github_login": user.login,
    })))
}

#[derive(Deserialize)]
struct GithubEnrollRequest {
    agent_id: String,
    pat: String,
}

async fn handle_github_enroll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<GithubEnrollRequest>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    if state.config.github_pepper.is_empty() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "github auth is not configured",
        ));
    }
    let agent_id = request.agent_id.trim();
    if agent_id.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "agent_id is required",
        ));
    }
    let agent = state
        .store
        .get_agent(agent_id)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "agent not found"))?;
    if agent.status != AgentStatus::Active {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "agent is disabled"));
    }
    let pat = request.pat.trim().to_string();
    if pat.is_empty() {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "pat is required"));
    }
    let api_base = state.config.github_api_base.clone();
    let outcome = tokio::task::spawn_blocking(move || verify_pat(&api_base, &pat))
        .await
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "enroll failed"))?;
    let user = match outcome {
        VerifyOutcome::Valid(user) => user,
        VerifyOutcome::Invalid => {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, "pat is invalid"));
        }
        VerifyOutcome::Unavailable(_) => {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "github verification unavailable",
            ));
        }
    };
    let fingerprint = fingerprint_pat(&state.config.github_pepper, &request.pat);
    let entry = state
        .store
        .put_pat_fingerprint(&fingerprint, agent_id, &user.login, Utc::now())
        .map_err(|error| match error {
            StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "fingerprint is already enrolled for another agent",
            ),
            _ => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "enroll failed"),
        })?;
    add_audit(
        &state,
        agent_id,
        "auth_github_enroll",
        "",
        "",
        fingerprint_prefix(&fingerprint),
        "allow",
        &user.login,
    );
    Ok(Json(json!({
        "agent_id": entry.agent_id,
        "github_login": entry.github_login,
        "fingerprint_prefix": fingerprint_prefix(&entry.fingerprint),
        "created_at": entry.created_at,
    })))
}

async fn handle_github_fingerprints(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    let entries: Vec<Value> = state
        .store
        .list_pat_fingerprints()
        .iter()
        .map(|entry| {
            json!({
                "agent_id": entry.agent_id,
                "github_login": entry.github_login,
                "fingerprint_prefix": fingerprint_prefix(&entry.fingerprint),
                "created_at": entry.created_at,
            })
        })
        .collect();
    Ok(Json(json!({ "fingerprints": entries })))
}

async fn handle_github_unenroll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    let removed = state
        .store
        .remove_pat_fingerprints_for_agent(agent_id.trim())
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "no fingerprint enrolled"))?;
    add_audit(
        &state,
        agent_id.trim(),
        "auth_github_unenroll",
        "",
        "",
        "",
        "allow",
        "",
    );
    Ok(Json(json!({ "ok": true, "removed": removed })))
}

async fn handle_auth_whoami(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    let agent = state
        .store
        .get_agent(&actor.agent_id)
        .map_err(|_| ApiError::new(StatusCode::UNAUTHORIZED, "agent not found"))?;
    Ok(Json(
        json!({ "agent": agent, "token_jti": actor.token_jti }),
    ))
}

#[derive(Deserialize)]
struct ListTokensQuery {
    #[serde(default)]
    agent_id: String,
    #[serde(default)]
    active_only: String,
}

async fn handle_auth_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ListTokensQuery>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    let active_only = matches!(query.active_only.trim(), "1" | "true" | "yes");
    Ok(Json(json!({
        "tokens": state.auth.list(&query.agent_id, active_only)
    })))
}

#[derive(Deserialize)]
struct RevokeRequest {
    jti: String,
    #[serde(default)]
    reason: String,
}

async fn handle_auth_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RevokeRequest>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    let record = state
        .auth
        .revoke(&request.jti, &request.reason)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "token not found"))?;
    Ok(Json(json!({ "ok": true, "token": record })))
}

#[derive(Deserialize)]
struct SecretGetRequest {
    repo: String,
    env: String,
    key: String,
}

async fn handle_secret_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SecretGetRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    let repo = request.repo.trim();
    let env = request.env.trim();
    let key = request.key.trim();
    if repo.is_empty() || env.is_empty() || key.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "repo, env, key are required",
        ));
    }
    let (allowed, reason) =
        state
            .store
            .check_permission(&actor.agent_id, repo, env, Operation::Get);
    if !allowed {
        add_audit(
            &state,
            &actor.agent_id,
            "secret_get",
            repo,
            env,
            key,
            "deny",
            reason,
        );
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    let value = state
        .vault
        .get(repo, env, key)
        .map_err(|error| match error {
            VaultError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "secret not found"),
            VaultError::Invalid => ApiError::new(StatusCode::BAD_REQUEST, "invalid secret target"),
            _ => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to get secret"),
        })?;
    add_audit(
        &state,
        &actor.agent_id,
        "secret_get",
        repo,
        env,
        key,
        "allow",
        "",
    );
    Ok(Json(json!({
        "value": value,
        "ttl_seconds": state.config.secret_ttl.as_secs(),
        "version": 1,
        "retrieved_at": Utc::now(),
    })))
}

#[derive(Deserialize)]
struct R2TempCredentialsRequest {
    bucket: String,
    permission: String,
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    prefixes: Vec<String>,
    #[serde(default)]
    objects: Vec<String>,
    parent_repo: String,
    parent_env: String,
    parent_key: String,
    #[serde(default)]
    dry_run: bool,
}

async fn handle_r2_temp_credentials(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<R2TempCredentialsRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    let r2 = &state.config.r2;
    if !r2.enabled() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "r2 issuer is not configured",
        ));
    }
    let bucket = request.bucket.trim();
    let permission = request.permission.trim();
    let parent_repo = request.parent_repo.trim();
    let parent_env = request.parent_env.trim();
    let parent_key = request.parent_key.trim();
    if bucket.is_empty() || parent_repo.is_empty() || parent_env.is_empty() || parent_key.is_empty()
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bucket, parent_repo, parent_env, and parent_key are required",
        ));
    }
    if !crate::r2::is_valid_permission(permission) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "permission must be admin-read-write, admin-read-only, object-read-write, or object-read-only",
        ));
    }
    let ttl_seconds = request.ttl_seconds.unwrap_or(3600);
    if ttl_seconds == 0 || ttl_seconds > crate::r2::MAX_TEMP_CREDENTIAL_TTL_SECONDS {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "ttl_seconds must be between 1 and 604800",
        ));
    }
    for (allowed, reason) in [
        state.store.check_permission(
            &actor.agent_id,
            &r2.issuer_repo,
            &r2.issuer_env,
            Operation::Get,
        ),
        state
            .store
            .check_permission(&actor.agent_id, parent_repo, parent_env, Operation::Get),
    ] {
        if !allowed {
            add_audit(
                &state,
                &actor.agent_id,
                "r2_temp_credentials",
                bucket,
                permission,
                parent_key,
                "deny",
                reason,
            );
            return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
        }
    }
    let issuer_token = state
        .vault
        .get(&r2.issuer_repo, &r2.issuer_env, &r2.issuer_token_key)
        .map_err(|error| match error {
            VaultError::NotFound => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "r2 issuer token is not stored",
            ),
            _ => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to read r2 issuer token",
            ),
        })?
        .trim()
        .to_string();
    let parent_access_key_id = state
        .vault
        .get(parent_repo, parent_env, parent_key)
        .map_err(|error| match error {
            VaultError::NotFound => {
                ApiError::new(StatusCode::NOT_FOUND, "parent access key not found")
            }
            VaultError::Invalid => {
                ApiError::new(StatusCode::BAD_REQUEST, "invalid parent access key target")
            }
            _ => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to read parent access key",
            ),
        })?
        .trim()
        .to_string();
    let detail = format!("ttl={}s parent={}", ttl_seconds, parent_key);
    if request.dry_run {
        add_audit(
            &state,
            &actor.agent_id,
            "r2_temp_credentials",
            bucket,
            permission,
            &detail,
            "allow",
            "dry_run",
        );
        return Ok(Json(json!({
            "dry_run": true,
            "bucket": bucket,
            "permission": permission,
            "ttl_seconds": ttl_seconds,
            "parent_repo": parent_repo,
            "parent_env": parent_env,
            "parent_key": parent_key,
        })));
    }
    let api_base = state.config.r2.api_base.clone();
    let account_id = state.config.r2.account_id.clone();
    let audit_bucket = bucket.to_string();
    let audit_permission = permission.to_string();
    let bucket = bucket.to_string();
    let permission = permission.to_string();
    let prefixes = request.prefixes;
    let objects = request.objects;
    let issued = tokio::task::spawn_blocking(move || {
        let request = crate::r2::TempCredentialsRequest {
            issuer_token: &issuer_token,
            account_id: &account_id,
            parent_access_key_id: &parent_access_key_id,
            bucket: &bucket,
            permission: &permission,
            ttl_seconds,
            prefixes: &prefixes,
            objects: &objects,
        };
        crate::r2::issue_temp_credentials(&api_base, &request)
    })
    .await
    .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "r2 issuance task failed"))?;
    match issued {
        Ok(result) => {
            add_audit(
                &state,
                &actor.agent_id,
                "r2_temp_credentials",
                &audit_bucket,
                &audit_permission,
                &detail,
                "allow",
                "",
            );
            let expires_at = Utc::now() + chrono::Duration::seconds(ttl_seconds as i64);
            Ok(Json(json!({
                "access_key_id": result.access_key_id,
                "secret_access_key": result.secret_access_key,
                "session_token": result.session_token,
                "bucket": audit_bucket,
                "permission": audit_permission,
                "ttl_seconds": ttl_seconds,
                "parent_repo": parent_repo,
                "parent_env": parent_env,
                "parent_key": parent_key,
                "expires_at": expires_at,
            })))
        }
        Err(error) => {
            add_audit(
                &state,
                &actor.agent_id,
                "r2_temp_credentials",
                &audit_bucket,
                &audit_permission,
                &detail,
                "deny",
                &format!("cloudflare: {}", error.detail),
            );
            Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("cloudflare r2: {}", error.detail),
            ))
        }
    }
}

#[derive(Deserialize)]
struct GeminiKeysIssueRequest {
    key_name: String,
    #[serde(default)]
    display_name: String,
    store_repo: String,
    store_env: String,
    /// Explicit GCP project. Empty means derive `gcp-{store_repo}` when
    /// bound, else the issuer default.
    #[serde(default)]
    project: String,
    #[serde(default)]
    ttl_seconds: Option<serde_json::Value>,
    #[serde(default)]
    dry_run: bool,
}

#[derive(Deserialize)]
struct GeminiKeysRotateRequest {
    key_name: String,
    #[serde(default)]
    display_name: String,
    store_repo: String,
    store_env: String,
    /// Explicit GCP project. Empty means derive `gcp-{store_repo}` when
    /// bound, else the issuer default.
    #[serde(default)]
    project: String,
    #[serde(default)]
    ttl_seconds: Option<serde_json::Value>,
    #[serde(default)]
    dry_run: bool,
}

#[derive(Deserialize)]
struct GeminiKeysRevokeRequest {
    key_name: String,
    /// Explicit GCP project. Empty means the issuer default.
    #[serde(default)]
    project: String,
    #[serde(default)]
    dry_run: bool,
}

#[derive(Deserialize)]
struct GeminiKeysValidateRequest {
    key_name: String,
    /// Explicit GCP project. Empty means the issuer default.
    #[serde(default)]
    project: String,
}

#[derive(Deserialize)]
struct GeminiKeysListRequest {
    /// Explicit GCP project. Empty means the issuer default.
    #[serde(default)]
    project: String,
    #[serde(default)]
    dry_run: bool,
}

fn require_gemini_config(state: &AppState) -> Result<(), ApiError> {
    if state.config.gemini.enabled() {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "gemini issuer is not configured",
    ))
}

/// Resolve the per-request minter binding: an explicit `project` wins,
/// otherwise `gcp-{store_repo}` when bound, otherwise the issuer default.
/// Unknown explicit projects are 400; a missing default is 503.
fn resolve_gemini_binding(
    state: &AppState,
    project: &str,
    store_repo: &str,
) -> Result<(String, crate::config::GeminiMinter), ApiError> {
    match state.config.gemini.resolve_minter(project, store_repo) {
        Ok(resolved) => Ok(resolved),
        Err(detail) if project.trim().is_empty() => {
            Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, detail))
        }
        Err(detail) => Err(ApiError::new(StatusCode::BAD_REQUEST, detail)),
    }
}

/// Dual policy check for Gemini minting: the caller must hold `Get` on the
/// minter scope (whose SA token funds the mint) and `Set` on the store scope
/// (proving it may persist the return-once value itself via `fort set`).
/// Fort never stores the issued value.
fn check_gemini_mint_policy(
    state: &AppState,
    actor: &ActorContext,
    minter: &crate::config::GeminiMinter,
    store_repo: &str,
    store_env: &str,
) -> Result<(), ApiError> {
    for ((allowed, reason_detail), scope, repo, env) in [
        (
            state.store.check_permission(
                &actor.agent_id,
                &minter.minter_repo,
                &minter.minter_env,
                Operation::Get,
            ),
            "minter scope",
            minter.minter_repo.as_str(),
            minter.minter_env.as_str(),
        ),
        (
            state.store.check_permission(
                actor.agent_id.as_str(),
                store_repo,
                store_env,
                Operation::Set,
            ),
            "store scope",
            store_repo,
            store_env,
        ),
    ] {
        if !allowed {
            add_audit(
                state,
                &actor.agent_id,
                "gemini_keys_issue",
                repo,
                env,
                store_repo,
                "deny",
                &format!("{scope}: {reason_detail}"),
            );
            return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
        }
    }
    Ok(())
}

fn read_gemini_minter_token(
    state: &AppState,
    minter: &crate::config::GeminiMinter,
) -> Result<String, ApiError> {
    let token = state
        .vault
        .get(&minter.minter_repo, &minter.minter_env, &minter.minter_key)
        .map_err(|error| match error {
            VaultError::NotFound => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "gemini minter credential is not stored",
            ),
            _ => ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to read gemini minter credential",
            ),
        })?
        .trim()
        .to_string();
    Ok(token)
}

fn gemini_advisory(state: &AppState) -> serde_json::Value {
    json!({
        "rotation_days": state.config.gemini.rotation_days,
        "rotation_note": state.config.gemini.rotation_advisory(),
    })
}

async fn handle_gemini_keys_issue(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<GeminiKeysIssueRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    require_gemini_config(&state)?;
    crate::gemini::reject_ttl_seconds(&request.ttl_seconds, state.config.gemini.rotation_days)
        .map_err(|error| ApiError::new(StatusCode::BAD_REQUEST, error.detail))?;
    let key_name = request.key_name.trim().to_string();
    let display_name = if request.display_name.trim().is_empty() {
        key_name.clone()
    } else {
        request.display_name.trim().to_string()
    };
    let store_repo = request.store_repo.trim().to_string();
    let store_env = request.store_env.trim().to_string();
    if key_name.is_empty() || store_repo.is_empty() || store_env.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "key_name, store_repo, and store_env are required",
        ));
    }
    let (project, binding) = resolve_gemini_binding(&state, &request.project, &store_repo)?;
    check_gemini_mint_policy(&state, &actor, &binding, &store_repo, &store_env)?;
    if request.dry_run {
        add_audit(
            &state,
            &actor.agent_id,
            "gemini_keys_issue",
            &store_repo,
            &store_env,
            &key_name,
            "allow",
            "dry_run",
        );
        return Ok(Json(json!({
            "dry_run": true,
            "key_name": key_name,
            "display_name": display_name,
            "project": project,
            "store_repo": store_repo,
            "store_env": store_env,
            "rotation": gemini_advisory(&state),
        })));
    }
    let minter = read_gemini_minter_token(&state, &binding)?;
    let api_base = state.config.gemini.api_base.clone();
    let task_project = project.clone();
    let issued = tokio::task::spawn_blocking(move || {
        crate::gemini::issue_key_once(&api_base, &minter, &task_project, &display_name)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "gemini issuance task failed",
        )
    })?;
    match issued {
        Ok(key) => {
            add_audit(
                &state,
                &actor.agent_id,
                "gemini_keys_issue",
                &store_repo,
                &store_env,
                &key.name,
                "allow",
                "",
            );
            Ok(Json(json!({
                "key_name": key.name,
                "api_key": key.key_string,
                "project": project,
                "store_repo": store_repo,
                "store_env": store_env,
                "stored": false,
                "rotation": gemini_advisory(&state),
            })))
        }
        Err(error) => {
            add_audit(
                &state,
                &actor.agent_id,
                "gemini_keys_issue",
                &store_repo,
                &store_env,
                &key_name,
                "deny",
                &format!("google: {}", error.detail),
            );
            Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("google gemini: {}", error.detail),
            ))
        }
    }
}

async fn handle_gemini_keys_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<GeminiKeysListRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    require_gemini_config(&state)?;
    let (project, binding) = resolve_gemini_binding(&state, &request.project, "")?;
    let (allowed, reason) = state.store.check_permission(
        &actor.agent_id,
        &binding.minter_repo,
        &binding.minter_env,
        Operation::Get,
    );
    if !allowed {
        add_audit(
            &state,
            &actor.agent_id,
            "gemini_keys_list",
            &binding.minter_repo,
            &binding.minter_env,
            "",
            "deny",
            reason,
        );
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    if request.dry_run {
        add_audit(
            &state,
            &actor.agent_id,
            "gemini_keys_list",
            &binding.minter_repo,
            &binding.minter_env,
            "",
            "allow",
            "dry_run",
        );
        return Ok(Json(json!({
            "dry_run": true,
            "project": project,
            "rotation": gemini_advisory(&state),
        })));
    }
    let api_base = state.config.gemini.api_base.clone();
    let minter = read_gemini_minter_token(&state, &binding)?;
    let task_project = project.clone();
    let listed = tokio::task::spawn_blocking(move || {
        crate::gemini::list_keys(&api_base, &minter, &task_project)
    })
    .await
    .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "gemini list task failed"))?;
    match listed {
        Ok(keys) => {
            add_audit(
                &state,
                &actor.agent_id,
                "gemini_keys_list",
                &binding.minter_repo,
                &binding.minter_env,
                "",
                "allow",
                "",
            );
            Ok(Json(json!({
                "project": project,
                "keys": keys.iter().map(|key| json!({
                    "key_name": key.name,
                    "display_name": key.display_name,
                })).collect::<Vec<_>>(),
                "rotation": gemini_advisory(&state),
            })))
        }
        Err(error) => {
            add_audit(
                &state,
                &actor.agent_id,
                "gemini_keys_list",
                &binding.minter_repo,
                &binding.minter_env,
                "",
                "deny",
                &format!("google: {}", error.detail),
            );
            Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("google gemini: {}", error.detail),
            ))
        }
    }
}

async fn handle_gemini_keys_rotate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<GeminiKeysRotateRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    require_gemini_config(&state)?;
    crate::gemini::reject_ttl_seconds(&request.ttl_seconds, state.config.gemini.rotation_days)
        .map_err(|error| ApiError::new(StatusCode::BAD_REQUEST, error.detail))?;
    let key_name = request.key_name.trim().to_string();
    let display_name = if request.display_name.trim().is_empty() {
        key_name.clone()
    } else {
        request.display_name.trim().to_string()
    };
    let store_repo = request.store_repo.trim().to_string();
    let store_env = request.store_env.trim().to_string();
    if key_name.is_empty() || store_repo.is_empty() || store_env.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "key_name, store_repo, and store_env are required",
        ));
    }
    let (project, binding) = resolve_gemini_binding(&state, &request.project, &store_repo)?;
    check_gemini_mint_policy(&state, &actor, &binding, &store_repo, &store_env)?;
    let old_resource = crate::gemini::key_resource(&project, &key_name)
        .map_err(|error| ApiError::new(StatusCode::BAD_REQUEST, error.detail))?;
    if request.dry_run {
        add_audit(
            &state,
            &actor.agent_id,
            "gemini_keys_rotate",
            &store_repo,
            &store_env,
            &key_name,
            "allow",
            "dry_run",
        );
        return Ok(Json(json!({
            "dry_run": true,
            "key_name": old_resource,
            "display_name": display_name,
            "project": project,
            "store_repo": store_repo,
            "store_env": store_env,
            "rotation": gemini_advisory(&state),
        })));
    }
    let minter = read_gemini_minter_token(&state, &binding)?;
    let api_base = state.config.gemini.api_base.clone();
    let task_project = project.clone();
    let rotated = tokio::task::spawn_blocking(move || {
        crate::gemini::rotate_key_once(
            &api_base,
            &minter,
            &task_project,
            &old_resource,
            &display_name,
        )
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "gemini rotate task failed",
        )
    })?;
    match rotated {
        Ok(key) => {
            add_audit(
                &state,
                &actor.agent_id,
                "gemini_keys_rotate",
                &store_repo,
                &store_env,
                &key.name,
                "allow",
                "",
            );
            Ok(Json(json!({
                "key_name": key.name,
                "api_key": key.key_string,
                "rotated_from": request.key_name.trim(),
                "project": project,
                "store_repo": store_repo,
                "store_env": store_env,
                "stored": false,
                "rotation": gemini_advisory(&state),
            })))
        }
        Err(error) => {
            add_audit(
                &state,
                &actor.agent_id,
                "gemini_keys_rotate",
                &store_repo,
                &store_env,
                &key_name,
                "deny",
                &format!("google: {}", error.detail),
            );
            Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("google gemini: {}", error.detail),
            ))
        }
    }
}

async fn handle_gemini_keys_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<GeminiKeysRevokeRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    require_gemini_config(&state)?;
    let (project, binding) = resolve_gemini_binding(&state, &request.project, "")?;
    let (allowed, reason) = state.store.check_permission(
        &actor.agent_id,
        &binding.minter_repo,
        &binding.minter_env,
        Operation::Get,
    );
    if !allowed {
        add_audit(
            &state,
            &actor.agent_id,
            "gemini_keys_revoke",
            &binding.minter_repo,
            &binding.minter_env,
            request.key_name.trim(),
            "deny",
            reason,
        );
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    let resource = crate::gemini::key_resource(&project, &request.key_name)
        .map_err(|error| ApiError::new(StatusCode::BAD_REQUEST, error.detail))?;
    if request.dry_run {
        add_audit(
            &state,
            &actor.agent_id,
            "gemini_keys_revoke",
            &binding.minter_repo,
            &binding.minter_env,
            &resource,
            "allow",
            "dry_run",
        );
        return Ok(Json(json!({
            "dry_run": true,
            "key_name": resource,
            "project": project,
            "rotation": gemini_advisory(&state),
        })));
    }
    let minter = read_gemini_minter_token(&state, &binding)?;
    let api_base = state.config.gemini.api_base.clone();
    let revoked = tokio::task::spawn_blocking(move || {
        crate::gemini::delete_key(&api_base, &minter, &resource)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "gemini revoke task failed",
        )
    })?;
    match revoked {
        Ok(()) => {
            add_audit(
                &state,
                &actor.agent_id,
                "gemini_keys_revoke",
                &binding.minter_repo,
                &binding.minter_env,
                request.key_name.trim(),
                "allow",
                "",
            );
            Ok(Json(json!({
                "revoked": true,
                "key_name": request.key_name.trim(),
                "project": project,
                "rotation": gemini_advisory(&state),
            })))
        }
        Err(error) => {
            add_audit(
                &state,
                &actor.agent_id,
                "gemini_keys_revoke",
                &binding.minter_repo,
                &binding.minter_env,
                request.key_name.trim(),
                "deny",
                &format!("google: {}", error.detail),
            );
            Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("google gemini: {}", error.detail),
            ))
        }
    }
}

async fn handle_gemini_keys_validate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<GeminiKeysValidateRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    require_gemini_config(&state)?;
    let (project, binding) = resolve_gemini_binding(&state, &request.project, "")?;
    let (allowed, reason) = state.store.check_permission(
        &actor.agent_id,
        &binding.minter_repo,
        &binding.minter_env,
        Operation::Get,
    );
    if !allowed {
        add_audit(
            &state,
            &actor.agent_id,
            "gemini_keys_validate",
            &binding.minter_repo,
            &binding.minter_env,
            request.key_name.trim(),
            "deny",
            reason,
        );
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    let resource = crate::gemini::key_resource(&project, &request.key_name)
        .map_err(|error| ApiError::new(StatusCode::BAD_REQUEST, error.detail))?;
    let minter = read_gemini_minter_token(&state, &binding)?;
    let api_base = state.config.gemini.api_base.clone();
    let checked =
        tokio::task::spawn_blocking(move || crate::gemini::get_key(&api_base, &minter, &resource))
            .await
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "gemini validate task failed",
                )
            })?;
    match checked {
        Ok(summary) => {
            // A soft-deleted key still GETs fine (deleteTime instead of 404
            // until the ~30-day purge), so existence alone must not validate.
            let deleted = summary.deleted;
            add_audit(
                &state,
                &actor.agent_id,
                "gemini_keys_validate",
                &binding.minter_repo,
                &binding.minter_env,
                &summary.name,
                "allow",
                if deleted { "deleted" } else { "" },
            );
            let mut body = json!({
                "valid": !deleted,
                "deleted": deleted,
                "key_name": summary.name,
                "display_name": summary.display_name,
                "project": project,
                "rotation": gemini_advisory(&state),
            });
            if deleted {
                body["reason"] =
                    json!("key is soft-deleted (revoked; Google purges it after ~30 days)");
            }
            Ok(Json(body))
        }
        Err(error) => {
            add_audit(
                &state,
                &actor.agent_id,
                "gemini_keys_validate",
                &binding.minter_repo,
                &binding.minter_env,
                request.key_name.trim(),
                "deny",
                &format!("google: {}", error.detail),
            );
            Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("google gemini: {}", error.detail),
            ))
        }
    }
}

#[derive(Deserialize)]
struct SecretBatchGetRequest {
    repo: String,
    env: String,
    keys: Vec<String>,
}

async fn handle_secret_batch_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SecretBatchGetRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    let keys = sanitize_keys(&request.keys);
    let repo = request.repo.trim();
    let env = request.env.trim();
    if repo.is_empty() || env.is_empty() || keys.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "repo, env, keys are required",
        ));
    }
    let (allowed, reason) =
        state
            .store
            .check_permission(&actor.agent_id, repo, env, Operation::BatchGet);
    if !allowed {
        add_audit(
            &state,
            &actor.agent_id,
            "secret_batch_get",
            repo,
            env,
            "",
            "deny",
            reason,
        );
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    let values = state
        .vault
        .batch_get(repo, env, &keys)
        .map_err(|error| match error {
            VaultError::NotFound => {
                ApiError::new(StatusCode::NOT_FOUND, "one or more secrets not found")
            }
            VaultError::Invalid => ApiError::new(StatusCode::BAD_REQUEST, "invalid secret target"),
            _ => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to batch get"),
        })?;
    add_audit(
        &state,
        &actor.agent_id,
        "secret_batch_get",
        repo,
        env,
        "",
        "allow",
        "",
    );
    Ok(Json(json!({
        "values": values,
        "ttl_seconds": state.config.secret_ttl.as_secs(),
        "retrieved_at": Utc::now(),
    })))
}

#[derive(Deserialize)]
struct SecretListRequest {
    repo: String,
    env: String,
    #[serde(default)]
    prefix: String,
}

async fn handle_secret_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SecretListRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    let repo = request.repo.trim();
    let env = request.env.trim();
    let prefix = request.prefix.trim();
    if repo.is_empty() || env.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "repo and env are required",
        ));
    }
    let (allowed, reason) =
        state
            .store
            .check_permission(&actor.agent_id, repo, env, Operation::List);
    if !allowed {
        add_audit(
            &state,
            &actor.agent_id,
            "secret_list",
            repo,
            env,
            "",
            "deny",
            reason,
        );
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    let keys = state
        .vault
        .list(repo, env, prefix)
        .map_err(|error| match error {
            VaultError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "secret scope not found"),
            VaultError::Invalid => ApiError::new(StatusCode::BAD_REQUEST, "invalid secret target"),
            _ => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to list"),
        })?;
    add_audit(
        &state,
        &actor.agent_id,
        "secret_list",
        repo,
        env,
        "",
        "allow",
        "",
    );
    Ok(Json(json!({ "keys": keys })))
}

#[derive(Deserialize)]
struct SecretSetRequest {
    repo: String,
    env: String,
    key: String,
    #[serde(default)]
    value: String,
}

async fn handle_secret_set(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SecretSetRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    let repo = request.repo.trim();
    let env = request.env.trim();
    let key = request.key.trim();
    if repo.is_empty() || env.is_empty() || key.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "repo, env, key are required",
        ));
    }
    let (allowed, reason) =
        state
            .store
            .check_permission(&actor.agent_id, repo, env, Operation::Set);
    if !allowed {
        add_audit(
            &state,
            &actor.agent_id,
            "secret_set",
            repo,
            env,
            key,
            "deny",
            reason,
        );
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    state
        .vault
        .set(repo, env, key, &request.value)
        .map_err(|error| match error {
            VaultError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "secret scope not found"),
            VaultError::Invalid => ApiError::new(StatusCode::BAD_REQUEST, "invalid secret target"),
            _ => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "set failed"),
        })?;
    add_audit(
        &state,
        &actor.agent_id,
        "secret_set",
        repo,
        env,
        key,
        "allow",
        "",
    );
    Ok(Json(json!({ "ok": true, "version": 1 })))
}

#[derive(Deserialize)]
struct SecretDeleteRequest {
    repo: String,
    env: String,
    key: String,
}

async fn handle_secret_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SecretDeleteRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    let repo = request.repo.trim();
    let env = request.env.trim();
    let key = request.key.trim();
    if repo.is_empty() || env.is_empty() || key.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "repo, env, key are required",
        ));
    }
    let (allowed, reason) =
        state
            .store
            .check_permission(&actor.agent_id, repo, env, Operation::Set);
    if !allowed {
        add_audit(
            &state,
            &actor.agent_id,
            "secret_delete",
            repo,
            env,
            key,
            "deny",
            reason,
        );
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    state
        .vault
        .delete(repo, env, key)
        .map_err(|error| match error {
            VaultError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "secret not found"),
            VaultError::Invalid => ApiError::new(StatusCode::BAD_REQUEST, "invalid secret target"),
            _ => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "delete failed"),
        })?;
    add_audit(
        &state,
        &actor.agent_id,
        "secret_delete",
        repo,
        env,
        key,
        "allow",
        "",
    );
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct ScopeEnsureRequest {
    repo: String,
    env: String,
}

async fn handle_scope_ensure(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ScopeEnsureRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_admin(&headers, &state)?;
    let repo = request.repo.trim();
    let env = request.env.trim();
    if repo.is_empty() || env.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "repo and env are required",
        ));
    }
    let created = state
        .vault
        .ensure_scope(repo, env)
        .map_err(|error| match error {
            VaultError::NotFound => ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                "canonical key material is unavailable",
            ),
            VaultError::Invalid => ApiError::new(StatusCode::BAD_REQUEST, "invalid secret target"),
            VaultError::KeySprawl => ApiError::new(StatusCode::CONFLICT, "key sprawl detected"),
            VaultError::Io => {
                ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "scope ensure failed")
            }
        })?;
    add_audit(
        &state,
        &actor.agent_id,
        "scope_ensure",
        repo,
        env,
        "",
        "allow",
        if created { "created" } else { "exists" },
    );
    Ok(Json(
        json!({ "repo": repo, "env": env, "created": created }),
    ))
}

async fn handle_scope_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let actor = require_admin(&headers, &state)?;
    let scopes = state.vault.list_scopes().map_err(|error| match error {
        VaultError::Invalid => ApiError::new(StatusCode::BAD_REQUEST, "invalid secret target"),
        _ => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "scope list failed"),
    })?;
    add_audit(
        &state,
        &actor.agent_id,
        "scope_list",
        "",
        "",
        "",
        "allow",
        "",
    );
    Ok(Json(json!({
        "scopes": scopes
            .iter()
            .map(|(repo, env)| json!({ "repo": repo, "env": env }))
            .collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
struct RunSessionOpenRequest {
    repo: String,
    env: String,
    keys: Vec<String>,
    #[serde(default)]
    mode: String,
    ttl_seconds: Option<i64>,
}

async fn handle_run_session_open(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RunSessionOpenRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    let repo = request.repo.trim();
    let env = request.env.trim();
    let keys = sanitize_keys(&request.keys);
    let mode = if request.mode.trim().is_empty() {
        "files".to_string()
    } else {
        request.mode.trim().to_lowercase()
    };
    if !matches!(mode.as_str(), "files" | "env") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "mode must be files or env",
        ));
    }
    if repo.is_empty() || env.is_empty() || keys.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "repo, env, keys are required",
        ));
    }
    let (allowed, reason) =
        state
            .store
            .check_permission(&actor.agent_id, repo, env, Operation::Run);
    if !allowed {
        add_audit(
            &state,
            &actor.agent_id,
            "run_open",
            repo,
            env,
            "",
            "deny",
            reason,
        );
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    let ttl = request
        .ttl_seconds
        .filter(|value| *value > 0)
        .map(|value| Duration::from_secs(value as u64))
        .unwrap_or(state.config.run_ttl);
    let now = Utc::now();
    let session = RunSession {
        id: random_id("sess_"),
        agent_id: actor.agent_id.clone(),
        repo: repo.to_string(),
        env: env.to_string(),
        keys,
        mode: mode.clone(),
        one_time_token: random_id("wrp_"),
        expires_at: now
            + chrono::Duration::from_std(ttl).unwrap_or_else(|_| chrono::Duration::seconds(60)),
        used_at: None,
        created_at: now,
        materialized: false,
    };
    state
        .store
        .put_session(session.clone())
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to open session"))?;
    add_audit(
        &state,
        &actor.agent_id,
        "run_open",
        repo,
        env,
        "",
        "allow",
        "",
    );
    Ok(Json(json!({
        "session_id": session.id,
        "one_time_token": session.one_time_token,
        "expires_at": session.expires_at,
    })))
}

#[derive(Deserialize)]
struct RunSessionMaterializeRequest {
    session_id: String,
    one_time_token: String,
}

async fn handle_run_session_materialize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RunSessionMaterializeRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    let session_id = request.session_id.trim();
    let one_time_token = request.one_time_token.trim();
    if session_id.is_empty() || one_time_token.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "session_id and one_time_token are required",
        ));
    }
    let session = state
        .store
        .get_session(session_id)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "session not found"))?;
    if actor.agent_id != session.agent_id && !is_admin_agent(&state, &actor.agent_id) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    if Utc::now() > session.expires_at {
        add_audit(
            &state,
            &actor.agent_id,
            "run_materialize",
            &session.repo,
            &session.env,
            "",
            "deny",
            "session_expired",
        );
        return Err(ApiError::new(StatusCode::GONE, "session expired"));
    }
    if one_time_token.as_bytes() != session.one_time_token.as_bytes() {
        add_audit(
            &state,
            &actor.agent_id,
            "run_materialize",
            &session.repo,
            &session.env,
            "",
            "deny",
            "invalid_one_time_token",
        );
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid one-time token",
        ));
    }
    state
        .store
        .mark_session_used(session_id, Utc::now())
        .map_err(|error| match error {
            StoreError::Conflict => {
                ApiError::new(StatusCode::CONFLICT, "session already materialized")
            }
            _ => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "mark used failed"),
        })?;
    let values = state
        .vault
        .batch_get(&session.repo, &session.env, &session.keys)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "one or more secrets not found"))?;
    add_audit(
        &state,
        &actor.agent_id,
        "run_materialize",
        &session.repo,
        &session.env,
        "",
        "allow",
        "",
    );
    Ok(Json(json!({
        "mode": session.mode,
        "values": values,
        "expires_at": session.expires_at,
    })))
}

#[derive(Deserialize)]
struct RunSessionCloseRequest {
    session_id: String,
}

async fn handle_run_session_close(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RunSessionCloseRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    let session_id = request.session_id.trim();
    if session_id.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "session_id is required",
        ));
    }
    let session = state
        .store
        .get_session(session_id)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "session not found"))?;
    if actor.agent_id != session.agent_id && !is_admin_agent(&state, &actor.agent_id) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    state
        .store
        .close_session(session_id)
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "close failed"))?;
    add_audit(
        &state,
        &actor.agent_id,
        "run_close",
        &session.repo,
        &session.env,
        "",
        "allow",
        "",
    );
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct AgentCreateRequest {
    id: String,
    #[serde(rename = "type")]
    agent_type: Option<AgentType>,
    status: Option<AgentStatus>,
}

#[derive(Deserialize)]
struct AuditListRequest {
    since: String,
}

async fn handle_audit_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<AuditListRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_admin(&headers, &state)?;
    let since = request.since.trim().parse::<DateTime<Utc>>().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "since must be an RFC3339 timestamp",
        )
    })?;
    let events = state.store.list_audit_since(since);
    add_audit(
        &state,
        &actor.agent_id,
        "audit_list",
        "",
        "",
        "",
        "allow",
        "",
    );
    Ok(Json(json!({ "since": since, "events": events })))
}

async fn handle_agent_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<AgentCreateRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let _ = require_admin(&headers, &state)?;
    let agent = state
        .store
        .create_agent(&request.id, request.agent_type, request.status, Utc::now())
        .map_err(|error| match error {
            StoreError::Conflict => ApiError::new(StatusCode::CONFLICT, "agent already exists"),
            StoreError::Invalid => ApiError::new(StatusCode::BAD_REQUEST, "invalid agent values"),
            _ => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "create failed"),
        })?;
    Ok((StatusCode::CREATED, Json(json!(agent))))
}

#[derive(Deserialize)]
struct AgentListQuery {
    #[serde(default, rename = "type")]
    agent_type: Option<AgentType>,
    #[serde(default)]
    status: Option<AgentStatus>,
}

async fn handle_agent_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AgentListQuery>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    Ok(Json(json!({
        "agents": state.store.list_agents(query.agent_type, query.status)
    })))
}

async fn handle_agent_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    if actor.agent_id != id && !is_admin_agent(&state, &actor.agent_id) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    let agent = state
        .store
        .get_agent(&id)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "agent not found"))?;
    Ok(Json(json!(agent)))
}

async fn handle_agent_rotate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    let (agent, revoked_tokens, revoked_sessions) = state
        .store
        .rotate_agent_credentials(&id, Utc::now())
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "agent not found"))?;
    Ok(Json(json!({
        "agent": agent,
        "revoked_token_count": revoked_tokens,
        "revoked_session_count": revoked_sessions,
        "credential_version": agent.credential_version,
        "credentials_rotated_at": agent.updated_at,
    })))
}

async fn handle_agent_disable(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    handle_agent_set_status(state, headers, id, AgentStatus::Disabled).await
}

async fn handle_agent_enable(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    handle_agent_set_status(state, headers, id, AgentStatus::Active).await
}

async fn handle_agent_set_status(
    state: AppState,
    headers: HeaderMap,
    id: String,
    status: AgentStatus,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    let agent = state
        .store
        .set_agent_status(&id, status, Utc::now())
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "agent not found"))?;
    Ok(Json(json!(agent)))
}

async fn handle_agent_remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    state
        .store
        .remove_agent(&id)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "agent not found"))?;
    Ok(Json(json!({ "ok": true })))
}

async fn handle_agent_policy_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let actor = require_actor(&headers, &state)?;
    if actor.agent_id != id && !is_admin_agent(&state, &actor.agent_id) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "admin access required",
        ));
    }
    let policy = state
        .store
        .get_policy(&id)
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "policy lookup failed"))?;
    Ok(Json(json!(policy)))
}

#[derive(Deserialize)]
struct PolicySetRequest {
    bindings: Vec<Binding>,
}

async fn handle_agent_policy_set(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(request): Json<PolicySetRequest>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    let policy = state
        .store
        .set_policy(&id, &request.bindings, Utc::now())
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "agent not found"))?;
    Ok(Json(json!(policy)))
}

#[derive(Deserialize)]
struct PolicyBindingRequest {
    binding: Binding,
}

async fn handle_agent_policy_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(request): Json<PolicyBindingRequest>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    let policy = state
        .store
        .add_binding(&id, &request.binding, Utc::now())
        .map_err(|error| match error {
            StoreError::Invalid => ApiError::new(StatusCode::BAD_REQUEST, "invalid binding"),
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "agent not found"),
            _ => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "add binding failed"),
        })?;
    Ok(Json(json!(policy)))
}

async fn handle_agent_policy_remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(request): Json<PolicyBindingRequest>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    let policy = state
        .store
        .remove_binding(&id, &request.binding, Utc::now())
        .map_err(|error| match error {
            StoreError::Invalid => ApiError::new(StatusCode::BAD_REQUEST, "invalid binding"),
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "agent not found"),
            _ => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "remove binding failed"),
        })?;
    Ok(Json(json!(policy)))
}

#[derive(Deserialize)]
struct PolicyCheckRequest {
    repo: String,
    env: String,
    op: Operation,
}

async fn handle_agent_policy_check(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(request): Json<PolicyCheckRequest>,
) -> Result<Json<Value>, ApiError> {
    let _ = require_admin(&headers, &state)?;
    let (allowed, reason) =
        state
            .store
            .check_permission(&id, &request.repo, &request.env, request.op);
    Ok(Json(json!({ "allowed": allowed, "reason": reason })))
}
