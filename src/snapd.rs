//! Client for the snapd REST API over its Unix socket.
//!
//! API reference: https://snapcraft.io/docs/snapd-api

use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{header, Method, Request};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::UnixStream;

#[derive(Debug, thiserror::Error)]
pub enum SnapdError {
    #[error("cannot reach snapd: {0}")]
    Connect(String),
    #[error("snapd error: {0}")]
    Api(String),
    #[error("unexpected snapd response: {0}")]
    Protocol(String),
    #[error("timed out waiting for snapd change {0} (it may still complete)")]
    Timeout(String),
    /// A refresh was requested but the snap is already at the latest revision.
    #[error("{0}")]
    NoUpdateAvailable(String),
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct Snap {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub tracking_channel: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Service {
    pub snap: String,
    pub name: String,
    #[serde(default)]
    pub daemon: Option<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub active: bool,
}

impl Service {
    /// Name as snapd expects it in `/v2/apps` actions: `<snap>.<app>`.
    pub fn qualified_name(&self) -> String {
        format!("{}.{}", self.snap, self.name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceAction {
    Start,
    Stop,
}

impl ServiceAction {
    pub fn as_str(self) -> &'static str {
        match self {
            ServiceAction::Start => "start",
            ServiceAction::Stop => "stop",
        }
    }
}

/// `GET /v2/system-info`: snapd's own version and the host OS.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct SystemInfo {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub series: String,
    #[serde(default)]
    pub kernel_version: String,
    #[serde(default)]
    pub os_release: OsRelease,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct OsRelease {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub version_id: String,
}

/// Actions on a whole snap (`POST /v2/snaps/{name}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnapAction {
    Remove,
    Refresh,
}

impl SnapAction {
    pub fn as_str(self) -> &'static str {
        match self {
            SnapAction::Remove => "remove",
            SnapAction::Refresh => "refresh",
        }
    }
}

/// The operations the web layer needs. A trait so handlers can be tested
/// against a fake without a running snapd.
#[async_trait]
pub trait SnapdApi: Send + Sync {
    async fn list_snaps(&self) -> Result<Vec<Snap>, SnapdError>;
    async fn system_info(&self) -> Result<SystemInfo, SnapdError>;
    async fn list_services(&self) -> Result<Vec<Service>, SnapdError>;
    /// Run a service action and wait for snapd to finish it.
    /// `names` are snap names (all services of the snap) or `snap.app`.
    async fn service_action(
        &self,
        action: ServiceAction,
        names: &[String],
    ) -> Result<(), SnapdError>;
    /// Remove or refresh one installed snap and wait for snapd to finish.
    async fn snap_action(&self, action: SnapAction, name: &str) -> Result<(), SnapdError>;
}

pub struct SnapdClient {
    socket: PathBuf,
    service_timeout: Duration,
    /// Refreshes download from the store, so they get much longer.
    snap_timeout: Duration,
}

impl SnapdClient {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            service_timeout: Duration::from_secs(120),
            snap_timeout: Duration::from_secs(600),
        }
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Envelope, SnapdError> {
        let stream = UnixStream::connect(&self.socket)
            .await
            .map_err(|e| SnapdError::Connect(format!("{}: {e}", self.socket.display())))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| SnapdError::Connect(e.to_string()))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::debug!("snapd connection closed: {e}");
            }
        });

        let body = match body {
            Some(v) => Bytes::from(serde_json::to_vec(&v).expect("json serialises")),
            None => Bytes::new(),
        };
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(body))
            .map_err(|e| SnapdError::Protocol(e.to_string()))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| SnapdError::Connect(e.to_string()))?;
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| SnapdError::Connect(e.to_string()))?
            .to_bytes();
        parse_envelope(&bytes)
    }

    async fn wait_for_change(&self, id: &str, timeout: Duration) -> Result<(), SnapdError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let env = self
                .request(Method::GET, &format!("/v2/changes/{id}"), None)
                .await?;
            let change: Change = env.into_sync()?;
            if change.ready {
                return match change.err {
                    Some(err) if !err.is_empty() => Err(SnapdError::Api(err)),
                    _ if change.status == "Done" => Ok(()),
                    _ => Err(SnapdError::Api(format!(
                        "change {id} finished with status {}",
                        change.status
                    ))),
                };
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SnapdError::Timeout(id.to_string()));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

#[async_trait]
impl SnapdApi for SnapdClient {
    async fn list_snaps(&self) -> Result<Vec<Snap>, SnapdError> {
        self.request(Method::GET, "/v2/snaps", None)
            .await?
            .into_sync()
    }

    async fn system_info(&self) -> Result<SystemInfo, SnapdError> {
        self.request(Method::GET, "/v2/system-info", None)
            .await?
            .into_sync()
    }

    async fn list_services(&self) -> Result<Vec<Service>, SnapdError> {
        self.request(Method::GET, "/v2/apps?select=service", None)
            .await?
            .into_sync()
    }

    async fn service_action(
        &self,
        action: ServiceAction,
        names: &[String],
    ) -> Result<(), SnapdError> {
        let body = serde_json::json!({ "action": action, "names": names });
        let env = self.request(Method::POST, "/v2/apps", Some(body)).await?;
        let change = env.change_id()?;
        self.wait_for_change(&change, self.service_timeout).await
    }

    async fn snap_action(&self, action: SnapAction, name: &str) -> Result<(), SnapdError> {
        if !is_valid_snap_name(name) {
            return Err(SnapdError::Api(format!("invalid snap name: {name:?}")));
        }
        let body = serde_json::json!({ "action": action });
        let env = self
            .request(Method::POST, &format!("/v2/snaps/{name}"), Some(body))
            .await?;
        let change = env.change_id()?;
        self.wait_for_change(&change, self.snap_timeout).await
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Envelope {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    change: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Change {
    status: String,
    #[serde(default)]
    ready: bool,
    #[serde(default)]
    err: Option<String>,
}

fn parse_envelope(bytes: &[u8]) -> Result<Envelope, SnapdError> {
    let env: Envelope =
        serde_json::from_slice(bytes).map_err(|e| SnapdError::Protocol(e.to_string()))?;
    if env.kind == "error" {
        let msg = env
            .result
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error")
            .to_string();
        let kind = env.result.get("kind").and_then(Value::as_str);
        if kind == Some("snap-no-update-available") {
            return Err(SnapdError::NoUpdateAvailable(msg));
        }
        return Err(SnapdError::Api(msg));
    }
    Ok(env)
}

impl Envelope {
    fn into_sync<T: serde::de::DeserializeOwned>(self) -> Result<T, SnapdError> {
        if self.kind != "sync" {
            return Err(SnapdError::Protocol(format!(
                "expected sync response, got {}",
                self.kind
            )));
        }
        serde_json::from_value(self.result).map_err(|e| SnapdError::Protocol(e.to_string()))
    }

    fn change_id(self) -> Result<String, SnapdError> {
        match (self.kind.as_str(), self.change) {
            ("async", Some(id)) => Ok(id),
            (kind, _) => Err(SnapdError::Protocol(format!(
                "expected async response, got {kind}"
            ))),
        }
    }
}

/// Snap names: lowercase letters, digits and hyphens. App names may also
/// contain uppercase letters. snapd validates too, but we reject garbage
/// before it reaches the audit log or the socket.
pub fn is_valid_snap_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn is_valid_app_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_snap_list() {
        let raw = br#"{"type":"sync","status-code":200,"status":"OK","result":[
            {"name":"core22","version":"20240111","revision":"1122","summary":"Runtime","status":"active","tracking-channel":"latest/stable","type":"base"},
            {"name":"lxd","version":"5.21","revision":"27948","status":"active"}
        ]}"#;
        let snaps: Vec<Snap> = parse_envelope(raw).unwrap().into_sync().unwrap();
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].tracking_channel.as_deref(), Some("latest/stable"));
        assert_eq!(snaps[1].summary, "");
    }

    #[test]
    fn parses_services() {
        let raw = br#"{"type":"sync","status-code":200,"result":[
            {"snap":"lxd","name":"daemon","daemon":"simple","enabled":true,"active":true}
        ]}"#;
        let svcs: Vec<Service> = parse_envelope(raw).unwrap().into_sync().unwrap();
        assert_eq!(svcs[0].qualified_name(), "lxd.daemon");
        assert!(svcs[0].active);
    }

    #[test]
    fn parses_system_info() {
        let raw = br#"{"type":"sync","status-code":200,"result":{"series":"16","version":"2.63","kernel-version":"6.8.0-45-generic","os-release":{"id":"ubuntu","version-id":"24.04"},"on-classic":true}}"#;
        let info: SystemInfo = parse_envelope(raw).unwrap().into_sync().unwrap();
        assert_eq!(info.version, "2.63");
        assert_eq!(info.os_release.version_id, "24.04");
    }

    #[test]
    fn surfaces_error_message() {
        let raw = br#"{"type":"error","status-code":404,"result":{"message":"snap \"nope\" not found","kind":"snap-not-found"}}"#;
        match parse_envelope(raw) {
            Err(SnapdError::Api(m)) => assert!(m.contains("not found")),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn recognises_no_update_available() {
        let raw = br#"{"type":"error","status-code":400,"result":{"message":"snap \"lxd\" has no updates available","kind":"snap-no-update-available"}}"#;
        match parse_envelope(raw) {
            Err(SnapdError::NoUpdateAvailable(m)) => assert!(m.contains("no updates")),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn snap_action_serialises_lowercase() {
        let body = serde_json::json!({ "action": SnapAction::Refresh });
        assert_eq!(body.to_string(), r#"{"action":"refresh"}"#);
    }

    #[test]
    fn extracts_change_id() {
        let raw = br#"{"type":"async","status-code":202,"status":"Accepted","change":"42"}"#;
        assert_eq!(parse_envelope(raw).unwrap().change_id().unwrap(), "42");
    }

    #[test]
    fn name_validation() {
        assert!(is_valid_snap_name("lxd"));
        assert!(is_valid_snap_name("core22"));
        assert!(!is_valid_snap_name("LXD"));
        assert!(!is_valid_snap_name("a.b"));
        assert!(!is_valid_snap_name(""));
        assert!(is_valid_app_name("Daemon-1"));
        assert!(!is_valid_app_name("x y"));
    }
}
