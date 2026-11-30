mod handlers;
mod views;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::async_trait;
use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::{header, request::Parts, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use axum_extra::extract::CookieJar;
use sqlx::SqlitePool;
use subtle::ConstantTimeEq;

use crate::audit::{Actor, AuditLog, Event, Outcome};
use crate::auth::sessions;
use crate::roles::Permission;
use crate::snapd::SnapdApi;
use crate::users::User;

pub const SESSION_COOKIE: &str = "snapmgmt_session";
pub const CSRF_HEADER: &str = "x-csrf-token";

#[derive(Debug, Clone)]
pub struct Settings {
    /// Set the `Secure` flag on the session cookie (required behind HTTPS).
    pub cookie_secure: bool,
    pub session_ttl_secs: i64,
    /// Take the client address from `X-Forwarded-For` (only behind a trusted reverse proxy).
    pub trust_proxy: bool,
}

pub struct App {
    pub pool: SqlitePool,
    pub snapd: Arc<dyn SnapdApi>,
    pub audit: AuditLog,
    pub settings: Settings,
    /// When this process started (Unix seconds), for the About page's uptime.
    pub started_at: i64,
}

pub type AppState = Arc<App>;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(|| async { Redirect::to("/snaps") }))
        .route("/healthz", get(|| async { "ok" }))
        .route("/login", get(handlers::login_page).post(handlers::login))
        .route("/logout", post(handlers::logout))
        .route("/snaps", get(handlers::snaps_page))
        .route("/snaps/table", get(handlers::snaps_table))
        .route("/snaps/:action", post(handlers::snap_action))
        .route("/services/:action", post(handlers::service_action))
        .route("/audit", get(handlers::audit_page))
        .route(
            "/users",
            get(handlers::users_page).post(handlers::create_user),
        )
        .route("/about", get(handlers::about_page))
        .route("/about/health", get(handlers::about_health))
        .route("/users/:id/role", post(handlers::set_role))
        .route("/users/:id/disabled", post(handlers::set_disabled))
        .route("/users/:id/password", post(handlers::set_password))
        .route("/static/:file", get(handlers::static_file))
        .layer(middleware::from_fn_with_state(state.clone(), same_origin))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// Client address for the audit log.
pub struct ClientAddr(pub Option<String>);

#[async_trait]
impl FromRequestParts<AppState> for ClientAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if state.settings.trust_proxy {
            if let Some(fwd) = parts
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(',').next())
            {
                return Ok(ClientAddr(Some(fwd.trim().to_owned())));
            }
        }
        Ok(ClientAddr(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0.ip().to_string()),
        ))
    }
}

/// An authenticated request. Extracting this enforces login, and for any
/// state-changing method also enforces the per-session CSRF token.
pub struct CurrentUser {
    pub user: User,
    pub csrf_token: String,
    pub remote_addr: Option<String>,
}

impl CurrentUser {
    pub fn can(&self, p: Permission) -> bool {
        self.user.role.has(p)
    }

    pub fn actor(&self) -> Actor {
        Actor::user(&self.user, self.remote_addr.clone())
    }

    /// Check a permission; on failure, audit the denial and return 403.
    #[allow(clippy::result_large_err)] // axum idiom: the Err is the response to send
    pub async fn require(
        &self,
        state: &App,
        p: Permission,
        action: &str,
        target: Option<&str>,
    ) -> Result<(), Response> {
        if self.can(p) {
            return Ok(());
        }
        let actor = self.actor();
        if let Err(e) = state
            .audit
            .record(Event {
                actor: &actor,
                action,
                target,
                outcome: Outcome::Denied,
                detail: Some("insufficient permissions"),
            })
            .await
        {
            tracing::error!("writing audit log: {e}");
        }
        Err((
            StatusCode::FORBIDDEN,
            "You don't have permission to do that.",
        )
            .into_response())
    }
}

fn is_htmx(headers: &HeaderMap) -> bool {
    headers.contains_key("hx-request")
}

fn login_redirect(headers: &HeaderMap) -> Response {
    if is_htmx(headers) {
        // htmx performs a full-page navigation on HX-Redirect.
        (StatusCode::UNAUTHORIZED, [("hx-redirect", "/login")]).into_response()
    } else {
        Redirect::to("/login").into_response()
    }
}

#[async_trait]
impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let Some(token) = jar.get(SESSION_COOKIE).map(|c| c.value().to_owned()) else {
            return Err(login_redirect(&parts.headers));
        };
        let session = sessions::lookup(&state.pool, &token).await.map_err(|e| {
            tracing::error!("session lookup: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        })?;
        let Some(session) = session else {
            return Err(login_redirect(&parts.headers));
        };

        if !matches!(parts.method, Method::GET | Method::HEAD) {
            let sent = parts
                .headers
                .get(CSRF_HEADER)
                .map(HeaderValue::as_bytes)
                .unwrap_or_default();
            if !bool::from(sent.ct_eq(session.csrf_token.as_bytes())) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Invalid or missing CSRF token. Reload the page.",
                )
                    .into_response());
            }
        }

        let ClientAddr(remote_addr) = ClientAddr::from_request_parts(parts, state)
            .await
            .unwrap_or(ClientAddr(None));
        Ok(CurrentUser {
            user: session.user,
            csrf_token: session.csrf_token,
            remote_addr,
        })
    }
}

/// Reject cross-origin state-changing requests (defence in depth on top of
/// SameSite=Strict cookies and CSRF tokens; also covers the login form).
async fn same_origin(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        if let Some(origin) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
            let host_header =
                if state.settings.trust_proxy && req.headers().contains_key("x-forwarded-host") {
                    "x-forwarded-host"
                } else {
                    "host"
                };
            let host = req.headers().get(host_header).and_then(|v| v.to_str().ok());
            let origin_host = origin.split_once("://").map(|(_, h)| h);
            if origin_host.is_none() || origin_host != host {
                return (StatusCode::FORBIDDEN, "Cross-origin request rejected.").into_response();
            }
        }
    }
    next.run(req).await
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
        ),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    resp
}

/// Unexpected failures: log the detail, show the user something generic.
pub struct AppError(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(e: E) -> Self {
        AppError(e.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        tracing::error!("request failed: {:#}", self.0);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal error; see server logs.",
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests;
