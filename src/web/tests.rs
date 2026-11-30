//! End-to-end tests through the router, with an in-memory DB and a fake snapd.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use tower::ServiceExt;

use super::{router, App, Settings, CSRF_HEADER, SESSION_COOKIE};
use crate::audit::AuditLog;
use crate::roles::Role;
use crate::snapd::{Service, ServiceAction, Snap, SnapAction, SnapdApi, SnapdError, SystemInfo};
use crate::{db, users};

#[derive(Default)]
struct FakeSnapd {
    calls: Mutex<Vec<(ServiceAction, Vec<String>)>>,
    snap_calls: Mutex<Vec<(SnapAction, String)>>,
    fail: bool,
    /// Refreshes report "no updates available".
    up_to_date: bool,
}

#[async_trait]
impl SnapdApi for FakeSnapd {
    async fn list_snaps(&self) -> Result<Vec<Snap>, SnapdError> {
        Ok(vec![Snap {
            name: "lxd".into(),
            version: "5.21".into(),
            revision: "1".into(),
            summary: "Containers".into(),
            status: "active".into(),
            tracking_channel: Some("5.21/stable".into()),
        }])
    }

    async fn system_info(&self) -> Result<SystemInfo, SnapdError> {
        if self.fail {
            return Err(SnapdError::Connect("snapd is down".into()));
        }
        Ok(SystemInfo {
            version: "2.63".into(),
            series: "16".into(),
            ..Default::default()
        })
    }

    async fn list_services(&self) -> Result<Vec<Service>, SnapdError> {
        Ok(vec![Service {
            snap: "lxd".into(),
            name: "daemon".into(),
            daemon: Some("simple".into()),
            enabled: true,
            active: true,
        }])
    }

    async fn service_action(
        &self,
        action: ServiceAction,
        names: &[String],
    ) -> Result<(), SnapdError> {
        self.calls.lock().unwrap().push((action, names.to_vec()));
        if self.fail {
            Err(SnapdError::Api("boom".into()))
        } else {
            Ok(())
        }
    }

    async fn snap_action(&self, action: SnapAction, name: &str) -> Result<(), SnapdError> {
        self.snap_calls
            .lock()
            .unwrap()
            .push((action, name.to_string()));
        if self.fail {
            Err(SnapdError::Api("boom".into()))
        } else if self.up_to_date && action == SnapAction::Refresh {
            Err(SnapdError::NoUpdateAvailable(format!(
                "snap {name:?} has no updates available"
            )))
        } else {
            Ok(())
        }
    }
}

struct Harness {
    app: Router,
    state: Arc<App>,
    snapd: Arc<FakeSnapd>,
}

async fn harness(fail: bool) -> Harness {
    harness_with(FakeSnapd {
        fail,
        ..Default::default()
    })
    .await
}

async fn harness_with(fake: FakeSnapd) -> Harness {
    let pool = db::connect_memory().await.unwrap();
    for (name, role) in [
        ("admin", Role::Admin),
        ("op", Role::Operator),
        ("viewer", Role::Viewer),
    ] {
        users::create_local(&pool, name, "correct horse", role)
            .await
            .unwrap();
    }
    let snapd = Arc::new(fake);
    let state = Arc::new(App {
        audit: AuditLog::new(pool.clone(), false),
        pool,
        snapd: snapd.clone(),
        settings: Settings {
            cookie_secure: false,
            session_ttl_secs: 3600,
            trust_proxy: false,
        },
        started_at: db::now() - 3700,
    });
    Harness {
        app: router(state.clone()),
        state,
        snapd,
    }
}

async fn body_string(resp: axum::response::Response) -> String {
    String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
}

/// Logs in and returns (cookie header value, csrf token).
async fn login(h: &Harness, user: &str) -> (String, String) {
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::post("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username={user}&password=correct+horse"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let set_cookie = resp.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie = set_cookie.split(';').next().unwrap().to_owned();

    let page = h
        .app
        .clone()
        .oneshot(
            Request::get("/snaps")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let html = body_string(page).await;
    let marker = "X-CSRF-Token&quot;:&quot;";
    let start = html.find(marker).expect("csrf token in page") + marker.len();
    let csrf = html[start..start + 64].to_owned();
    (cookie, csrf)
}

fn post(path: &str, cookie: &str, csrf: Option<&str>, body: &str) -> Request<Body> {
    let mut b = Request::post(path)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("hx-request", "true");
    if let Some(t) = csrf {
        b = b.header(CSRF_HEADER, t);
    }
    b.body(Body::from(body.to_owned())).unwrap()
}

async fn audit_rows(h: &Harness) -> Vec<(String, String, String)> {
    let (entries, _) = h.state.audit.page(100, 0).await.unwrap();
    entries
        .into_iter()
        .map(|e| (e.username, e.action, e.outcome))
        .collect()
}

#[tokio::test]
async fn unauthenticated_requests_redirect_to_login() {
    let h = harness(false).await;
    let resp = h
        .app
        .clone()
        .oneshot(Request::get("/snaps").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/login");

    let resp = h
        .app
        .clone()
        .oneshot(
            Request::get("/snaps/table")
                .header("hx-request", "true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(resp.headers()["hx-redirect"], "/login");
}

#[tokio::test]
async fn bad_login_is_audited() {
    let h = harness(false).await;
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::post("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("username=op&password=nope"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        audit_rows(&h).await,
        vec![("op".into(), "auth.login".into(), "failure".into())]
    );
}

#[tokio::test]
async fn snaps_page_lists_snaps() {
    let h = harness(false).await;
    let (cookie, _) = login(&h, "viewer").await;
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::get("/snaps")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .contains("default-src 'self'"));
    let html = body_string(resp).await;
    assert!(html.contains("lxd"));
    assert!(html.contains("daemon"));
    // Viewers get no control buttons.
    assert!(!html.contains("/services/stop"));
    assert!(!html.contains("/snaps/refresh"));
    assert!(!html.contains("/snaps/remove"));
}

async fn snaps_html(h: &Harness, user: &str) -> String {
    let (cookie, _) = login(h, user).await;
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::get("/snaps/table")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    body_string(resp).await
}

#[tokio::test]
async fn snap_buttons_follow_permissions() {
    let h = harness(false).await;
    let op = snaps_html(&h, "op").await;
    assert!(op.contains("/snaps/refresh"));
    assert!(!op.contains("/snaps/remove"));
    let admin = snaps_html(&h, "admin").await;
    assert!(admin.contains("/snaps/refresh"));
    assert!(admin.contains("/snaps/remove"));
}

#[tokio::test]
async fn operator_can_refresh_snap_and_it_is_audited() {
    let h = harness(false).await;
    let (cookie, csrf) = login(&h, "op").await;
    let resp = h
        .app
        .clone()
        .oneshot(post("/snaps/refresh", &cookie, Some(&csrf), "name=lxd"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("Refreshed lxd"));
    assert_eq!(
        h.snapd.snap_calls.lock().unwrap().as_slice(),
        &[(SnapAction::Refresh, "lxd".to_string())]
    );
    assert_eq!(
        audit_rows(&h).await[0],
        ("op".into(), "snap.refresh".into(), "success".into())
    );
}

#[tokio::test]
async fn refresh_without_update_is_not_a_failure() {
    let h = harness_with(FakeSnapd {
        up_to_date: true,
        ..Default::default()
    })
    .await;
    let (cookie, csrf) = login(&h, "op").await;
    let resp = h
        .app
        .clone()
        .oneshot(post("/snaps/refresh", &cookie, Some(&csrf), "name=lxd"))
        .await
        .unwrap();
    let html = body_string(resp).await;
    assert!(html.contains("lxd is already up to date"));
    assert!(html.contains("flash ok"));
    let (entries, _) = h.state.audit.page(1, 0).await.unwrap();
    assert_eq!(entries[0].outcome, "success");
    assert_eq!(entries[0].detail.as_deref(), Some("already up to date"));
}

#[tokio::test]
async fn operator_cannot_remove_but_admin_can() {
    let h = harness(false).await;
    let (cookie, csrf) = login(&h, "op").await;
    let resp = h
        .app
        .clone()
        .oneshot(post("/snaps/remove", &cookie, Some(&csrf), "name=lxd"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(h.snapd.snap_calls.lock().unwrap().is_empty());
    assert_eq!(
        audit_rows(&h).await[0],
        ("op".into(), "snap.remove".into(), "denied".into())
    );

    let (cookie, csrf) = login(&h, "admin").await;
    let resp = h
        .app
        .clone()
        .oneshot(post("/snaps/remove", &cookie, Some(&csrf), "name=lxd"))
        .await
        .unwrap();
    assert!(body_string(resp).await.contains("Removed lxd"));
    assert_eq!(
        h.snapd.snap_calls.lock().unwrap().as_slice(),
        &[(SnapAction::Remove, "lxd".to_string())]
    );
    assert_eq!(
        audit_rows(&h).await[0],
        ("admin".into(), "snap.remove".into(), "success".into())
    );
}

#[tokio::test]
async fn snap_action_failure_is_audited_as_failure() {
    let h = harness(true).await;
    let (cookie, csrf) = login(&h, "admin").await;
    let resp = h
        .app
        .clone()
        .oneshot(post("/snaps/remove", &cookie, Some(&csrf), "name=lxd"))
        .await
        .unwrap();
    assert!(body_string(resp).await.contains("Could not remove lxd"));
    let (entries, _) = h.state.audit.page(1, 0).await.unwrap();
    assert_eq!(entries[0].action, "snap.remove");
    assert_eq!(entries[0].outcome, "failure");
}

#[tokio::test]
async fn unknown_or_invalid_snap_is_rejected() {
    let h = harness(false).await;
    let (cookie, csrf) = login(&h, "admin").await;
    for (path, name, status) in [
        ("/snaps/remove", "other", StatusCode::NOT_FOUND),
        ("/snaps/refresh", "../etc", StatusCode::BAD_REQUEST),
        ("/snaps/refresh", "lxd.daemon", StatusCode::BAD_REQUEST),
    ] {
        let resp = h
            .app
            .clone()
            .oneshot(post(path, &cookie, Some(&csrf), &format!("name={name}")))
            .await
            .unwrap();
        assert_eq!(resp.status(), status, "{path} {name}");
    }
    // Unknown actions don't reach snapd either.
    let resp = h
        .app
        .clone()
        .oneshot(post("/snaps/install", &cookie, Some(&csrf), "name=lxd"))
        .await
        .unwrap();
    assert!(resp.status().is_client_error());
    assert!(h.snapd.snap_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn operator_can_stop_service_and_it_is_audited() {
    let h = harness(false).await;
    let (cookie, csrf) = login(&h, "op").await;
    let resp = h
        .app
        .clone()
        .oneshot(post(
            "/services/stop",
            &cookie,
            Some(&csrf),
            "name=lxd.daemon",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("Stopped lxd.daemon"));
    assert_eq!(
        h.snapd.calls.lock().unwrap().as_slice(),
        &[(ServiceAction::Stop, vec!["lxd.daemon".to_string()])]
    );
    let rows = audit_rows(&h).await;
    assert_eq!(
        rows[0],
        ("op".into(), "service.stop".into(), "success".into())
    );
}

#[tokio::test]
async fn snapd_failure_is_audited_as_failure() {
    let h = harness(true).await;
    let (cookie, csrf) = login(&h, "op").await;
    let resp = h
        .app
        .clone()
        .oneshot(post("/services/start", &cookie, Some(&csrf), "name=lxd"))
        .await
        .unwrap();
    assert!(body_string(resp).await.contains("Could not start lxd"));
    let (entries, _) = h.state.audit.page(1, 0).await.unwrap();
    assert_eq!(entries[0].outcome, "failure");
    assert!(entries[0].detail.as_deref().unwrap().contains("boom"));
}

#[tokio::test]
async fn viewer_is_denied_and_denial_is_audited() {
    let h = harness(false).await;
    let (cookie, csrf) = login(&h, "viewer").await;
    let resp = h
        .app
        .clone()
        .oneshot(post(
            "/services/stop",
            &cookie,
            Some(&csrf),
            "name=lxd.daemon",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(h.snapd.calls.lock().unwrap().is_empty());
    assert_eq!(
        audit_rows(&h).await[0],
        ("viewer".into(), "service.stop".into(), "denied".into())
    );
}

#[tokio::test]
async fn csrf_token_is_required() {
    let h = harness(false).await;
    let (cookie, _) = login(&h, "op").await;
    for token in [None, Some("0".repeat(64))] {
        let resp = h
            .app
            .clone()
            .oneshot(post(
                "/services/stop",
                &cookie,
                token.as_deref(),
                "name=lxd.daemon",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let resp = h
            .app
            .clone()
            .oneshot(post(
                "/snaps/refresh",
                &cookie,
                token.as_deref(),
                "name=lxd",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
    assert!(h.snapd.calls.lock().unwrap().is_empty());
    assert!(h.snapd.snap_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cross_origin_post_is_rejected() {
    let h = harness(false).await;
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::post("/login")
                .header(header::HOST, "snaps.example")
                .header(header::ORIGIN, "https://evil.example")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("username=op&password=correct+horse"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn unknown_or_invalid_service_is_rejected() {
    let h = harness(false).await;
    let (cookie, csrf) = login(&h, "op").await;
    for (name, status) in [
        ("other.svc", StatusCode::NOT_FOUND),
        ("../etc", StatusCode::BAD_REQUEST),
    ] {
        let resp = h
            .app
            .clone()
            .oneshot(post(
                "/services/stop",
                &cookie,
                Some(&csrf),
                &format!("name={name}"),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), status, "{name}");
    }
    assert!(h.snapd.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn admin_manages_users_and_operator_cannot() {
    let h = harness(false).await;
    let (cookie, csrf) = login(&h, "admin").await;
    let resp = h
        .app
        .clone()
        .oneshot(post(
            "/users",
            &cookie,
            Some(&csrf),
            "username=carol&password=long+enough+pw&role=operator",
        ))
        .await
        .unwrap();
    assert!(body_string(resp).await.contains("Created carol (operator)"));
    let carol = users::find_by_username(&h.state.pool, "carol")
        .await
        .unwrap();
    assert_eq!(carol.role, Role::Operator);

    let resp = h
        .app
        .clone()
        .oneshot(post(
            &format!("/users/{}/disabled", carol.id),
            &cookie,
            Some(&csrf),
            "disabled=true",
        ))
        .await
        .unwrap();
    assert!(body_string(resp).await.contains("Disabled carol"));
    assert!(users::get(&h.state.pool, carol.id).await.unwrap().disabled);

    let (op_cookie, op_csrf) = login(&h, "op").await;
    let resp = h
        .app
        .clone()
        .oneshot(post(
            "/users",
            &op_cookie,
            Some(&op_csrf),
            "username=mallory&password=long+enough+pw&role=admin",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(users::find_by_username(&h.state.pool, "mallory")
        .await
        .is_err());
}

#[tokio::test]
async fn logout_ends_session() {
    let h = harness(false).await;
    let (cookie, csrf) = login(&h, "viewer").await;
    let resp = h
        .app
        .clone()
        .oneshot(post("/logout", &cookie, Some(&csrf), ""))
        .await
        .unwrap();
    assert_eq!(resp.headers()["hx-redirect"], "/login");
    let cleared = resp.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cleared.starts_with(&format!("{SESSION_COOKIE}=")));

    let resp = h
        .app
        .clone()
        .oneshot(
            Request::get("/snaps")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let actions: Vec<_> = audit_rows(&h).await.into_iter().map(|r| r.1).collect();
    assert_eq!(actions, vec!["auth.logout", "auth.login"]);
}

async fn get(h: &Harness, path: &str, cookie: &str) -> axum::response::Response {
    h.app
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn about_page_shows_version_and_health_to_admins() {
    let h = harness(false).await;
    let (cookie, _) = login(&h, "admin").await;
    let resp = get(&h, "/about", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_string(resp).await;
    assert!(html.contains(crate::build_info::VERSION));
    assert!(html.contains("All systems healthy"));
    assert!(html.contains("snapd 2.63"));
    assert!(html.contains("3 users"));
    assert!(html.contains("up 1h 1m"));

    let resp = get(&h, "/about/health", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("All systems healthy"));
}

#[tokio::test]
async fn about_page_reports_snapd_outage() {
    let h = harness(true).await;
    let (cookie, _) = login(&h, "admin").await;
    let html = body_string(get(&h, "/about", &cookie).await).await;
    assert!(html.contains("Degraded"));
    assert!(html.contains("snapd is down"));
}

#[tokio::test]
async fn about_page_is_admin_only_and_denials_are_audited() {
    let h = harness(false).await;
    for user in ["op", "viewer"] {
        let (cookie, _) = login(&h, user).await;
        let nav = body_string(get(&h, "/snaps", &cookie).await).await;
        assert!(!nav.contains("href=\"/about\""), "{user} sees About link");
        for path in ["/about", "/about/health"] {
            let resp = get(&h, path, &cookie).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{user} {path}");
            assert!(!body_string(resp).await.contains(crate::build_info::VERSION));
        }
    }
    let denied = audit_rows(&h)
        .await
        .into_iter()
        .filter(|r| r.1 == "about.view" && r.2 == "denied")
        .count();
    assert_eq!(denied, 4);

    let (cookie, _) = login(&h, "admin").await;
    let nav = body_string(get(&h, "/snaps", &cookie).await).await;
    assert!(nav.contains("href=\"/about\""));
}
