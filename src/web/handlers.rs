use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use axum_extra::extract::cookie::{Cookie, SameSite};
use axum_extra::extract::CookieJar;
use maud::Markup;
use serde::Deserialize;

use super::views::{self, Flash, SnapPerms};
use super::{App, AppError, AppState, ClientAddr, CurrentUser, SESSION_COOKIE};
use crate::audit::{Actor, Event, Outcome};
use crate::auth::{local, sessions};
use crate::roles::{Permission, Role};
use crate::snapd::{is_valid_app_name, is_valid_snap_name, ServiceAction, SnapAction, SnapdError};
use crate::users::{self, User, UserError};

// ---------------------------------------------------------------- auth

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
}

pub async fn login_page(cu: Option<CurrentUser>) -> Response {
    if cu.is_some() {
        return Redirect::to("/snaps").into_response();
    }
    views::login(None, "").into_response()
}

pub async fn login(
    State(st): State<AppState>,
    ClientAddr(addr): ClientAddr,
    jar: CookieJar,
    Form(f): Form<LoginForm>,
) -> Result<Response, AppError> {
    let username = f.username.trim();
    let Some(user) = local::authenticate(&st.pool, username, &f.password).await? else {
        let attempted: String = username.chars().take(64).collect();
        let actor = Actor {
            user_id: None,
            username: attempted,
            remote_addr: addr,
        };
        st.audit
            .record(Event {
                actor: &actor,
                action: "auth.login",
                target: None,
                outcome: Outcome::Failure,
                detail: Some("invalid credentials"),
            })
            .await?;
        let page = views::login(Some("Invalid username or password."), username);
        return Ok((StatusCode::UNAUTHORIZED, page).into_response());
    };

    let token = sessions::create(
        &st.pool,
        user.id,
        local::METHOD,
        st.settings.session_ttl_secs,
    )
    .await?;
    st.audit
        .record(Event {
            actor: &Actor::user(&user, addr),
            action: "auth.login",
            target: None,
            outcome: Outcome::Success,
            detail: Some(local::METHOD),
        })
        .await?;
    let cookie = Cookie::build((SESSION_COOKIE, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Strict)
        .secure(st.settings.cookie_secure);
    Ok((jar.add(cookie), Redirect::to("/snaps")).into_response())
}

pub async fn logout(
    State(st): State<AppState>,
    cu: CurrentUser,
    jar: CookieJar,
) -> Result<Response, AppError> {
    if let Some(c) = jar.get(SESSION_COOKIE) {
        sessions::delete(&st.pool, c.value()).await?;
    }
    st.audit
        .record(Event {
            actor: &cu.actor(),
            action: "auth.logout",
            target: None,
            outcome: Outcome::Success,
            detail: None,
        })
        .await?;
    let jar = jar.remove(Cookie::build(SESSION_COOKIE).path("/"));
    Ok((jar, [("hx-redirect", "/login")]).into_response())
}

// ---------------------------------------------------------------- snaps

async fn render_snaps(st: &App, cu: &CurrentUser, f: Option<Flash>) -> Markup {
    let (snaps, services) = tokio::join!(st.snapd.list_snaps(), st.snapd.list_services());
    match (snaps, services) {
        (Ok(snaps), Ok(services)) => {
            views::snaps_table(&snaps, &services, SnapPerms::of(cu), f.as_ref())
        }
        (Err(e), _) | (_, Err(e)) => {
            tracing::error!("querying snapd: {e}");
            let msg = match f {
                Some(Flash::Ok(m) | Flash::Err(m)) => {
                    format!("{m} — and the snap list could not be refreshed: {e}")
                }
                None => e.to_string(),
            };
            views::snaps_table(&[], &[], SnapPerms::default(), Some(&Flash::Err(msg)))
        }
    }
}

pub async fn snaps_page(State(st): State<AppState>, cu: CurrentUser) -> Result<Response, AppError> {
    if let Err(r) = cu
        .require(&st, Permission::ViewSnaps, "snaps.view", None)
        .await
    {
        return Ok(r);
    }
    let table = render_snaps(&st, &cu, None).await;
    Ok(views::snaps_page(&cu, table).into_response())
}

pub async fn snaps_table(
    State(st): State<AppState>,
    cu: CurrentUser,
) -> Result<Response, AppError> {
    if let Err(r) = cu
        .require(&st, Permission::ViewSnaps, "snaps.view", None)
        .await
    {
        return Ok(r);
    }
    Ok(render_snaps(&st, &cu, None).await.into_response())
}

#[derive(Deserialize)]
pub struct NameForm {
    name: String,
}

fn is_valid_target(name: &str) -> bool {
    match name.split_once('.') {
        Some((snap, app)) => is_valid_snap_name(snap) && is_valid_app_name(app),
        None => is_valid_snap_name(name),
    }
}

pub async fn service_action(
    State(st): State<AppState>,
    cu: CurrentUser,
    Path(action): Path<ServiceAction>,
    Form(f): Form<NameForm>,
) -> Result<Response, AppError> {
    let audit_action = format!("service.{}", action.as_str());
    if let Err(r) = cu
        .require(
            &st,
            Permission::ControlServices,
            &audit_action,
            Some(&f.name),
        )
        .await
    {
        return Ok(r);
    }
    if !is_valid_target(&f.name) {
        return Ok((StatusCode::BAD_REQUEST, "Invalid service name.").into_response());
    }

    // Only act on things snapd reports as services.
    let known = match st.snapd.list_services().await {
        Ok(svcs) => svcs
            .iter()
            .any(|s| s.snap == f.name || s.qualified_name() == f.name),
        Err(e) => {
            let msg = format!("Could not query snapd: {e}");
            return Ok(render_snaps(&st, &cu, Some(Flash::Err(msg)))
                .await
                .into_response());
        }
    };
    if !known {
        return Ok((StatusCode::NOT_FOUND, "No such snap service.").into_response());
    }

    let result = st
        .snapd
        .service_action(action, std::slice::from_ref(&f.name))
        .await;
    let (outcome, detail) = match &result {
        Ok(()) => (Outcome::Success, None),
        Err(e) => (Outcome::Failure, Some(e.to_string())),
    };
    st.audit
        .record(Event {
            actor: &cu.actor(),
            action: &audit_action,
            target: Some(&f.name),
            outcome,
            detail: detail.as_deref(),
        })
        .await?;

    let flash = match result {
        Ok(()) => Flash::Ok(match action {
            ServiceAction::Start => format!("Started {}.", f.name),
            ServiceAction::Stop => format!("Stopped {}.", f.name),
        }),
        Err(e) => Flash::Err(format!("Could not {} {}: {e}", action.as_str(), f.name)),
    };
    Ok(render_snaps(&st, &cu, Some(flash)).await.into_response())
}

pub async fn snap_action(
    State(st): State<AppState>,
    cu: CurrentUser,
    Path(action): Path<SnapAction>,
    Form(f): Form<NameForm>,
) -> Result<Response, AppError> {
    let audit_action = format!("snap.{}", action.as_str());
    let perm = match action {
        SnapAction::Refresh => Permission::RefreshSnaps,
        SnapAction::Remove => Permission::RemoveSnaps,
    };
    if let Err(r) = cu.require(&st, perm, &audit_action, Some(&f.name)).await {
        return Ok(r);
    }
    if !is_valid_snap_name(&f.name) {
        return Ok((StatusCode::BAD_REQUEST, "Invalid snap name.").into_response());
    }

    // Only act on snaps that are actually installed.
    let known = match st.snapd.list_snaps().await {
        Ok(snaps) => snaps.iter().any(|s| s.name == f.name),
        Err(e) => {
            let msg = format!("Could not query snapd: {e}");
            return Ok(render_snaps(&st, &cu, Some(Flash::Err(msg)))
                .await
                .into_response());
        }
    };
    if !known {
        return Ok((StatusCode::NOT_FOUND, "No such snap installed.").into_response());
    }

    let result = st.snapd.snap_action(action, &f.name).await;
    let (outcome, detail) = match &result {
        Ok(()) => (Outcome::Success, None),
        Err(SnapdError::NoUpdateAvailable(_)) => {
            (Outcome::Success, Some("already up to date".into()))
        }
        Err(e) => (Outcome::Failure, Some(e.to_string())),
    };
    st.audit
        .record(Event {
            actor: &cu.actor(),
            action: &audit_action,
            target: Some(&f.name),
            outcome,
            detail: detail.as_deref(),
        })
        .await?;

    let flash = match result {
        Ok(()) => Flash::Ok(match action {
            SnapAction::Refresh => format!("Refreshed {}.", f.name),
            SnapAction::Remove => format!("Removed {}.", f.name),
        }),
        Err(SnapdError::NoUpdateAvailable(_)) => {
            Flash::Ok(format!("{} is already up to date.", f.name))
        }
        Err(e) => Flash::Err(format!("Could not {} {}: {e}", action.as_str(), f.name)),
    };
    Ok(render_snaps(&st, &cu, Some(flash)).await.into_response())
}

// ---------------------------------------------------------------- audit

#[derive(Deserialize)]
pub struct PageQuery {
    page: Option<i64>,
}

const AUDIT_PAGE_SIZE: i64 = 50;

pub async fn audit_page(
    State(st): State<AppState>,
    cu: CurrentUser,
    Query(q): Query<PageQuery>,
) -> Result<Response, AppError> {
    if let Err(r) = cu
        .require(&st, Permission::ViewAudit, "audit.view", None)
        .await
    {
        return Ok(r);
    }
    let page = q.page.unwrap_or(0).clamp(0, 1_000_000);
    let (entries, more) = st
        .audit
        .page(AUDIT_PAGE_SIZE, page * AUDIT_PAGE_SIZE)
        .await?;
    Ok(views::audit_page(&cu, &entries, page, more).into_response())
}

// ---------------------------------------------------------------- users

async fn users_section(st: &App, me: &User, f: Option<Flash>) -> Result<Response, AppError> {
    let all = users::list(&st.pool).await?;
    Ok(views::users_section(me, &all, f.as_ref()).into_response())
}

/// Validation errors become a message in the page; anything else is a 500.
fn user_error_flash(e: UserError) -> Result<Flash, AppError> {
    match e {
        UserError::Db(e) => Err(e.into()),
        UserError::Other(e) => Err(e.into()),
        e => Ok(Flash::Err(e.to_string())),
    }
}

async fn audit_user_change(
    st: &App,
    cu: &CurrentUser,
    action: &str,
    target: &str,
    result: &Result<(), String>,
    detail_ok: Option<&str>,
) -> Result<(), AppError> {
    let (outcome, detail) = match result {
        Ok(()) => (Outcome::Success, detail_ok),
        Err(e) => (Outcome::Failure, Some(e.as_str())),
    };
    st.audit
        .record(Event {
            actor: &cu.actor(),
            action,
            target: Some(target),
            outcome,
            detail,
        })
        .await?;
    Ok(())
}

pub async fn users_page(State(st): State<AppState>, cu: CurrentUser) -> Result<Response, AppError> {
    if let Err(r) = cu
        .require(&st, Permission::ManageUsers, "users.view", None)
        .await
    {
        return Ok(r);
    }
    let all = users::list(&st.pool).await?;
    let section = views::users_section(&cu.user, &all, None);
    Ok(views::users_page(&cu, section).into_response())
}

#[derive(Deserialize)]
pub struct CreateUserForm {
    username: String,
    password: String,
    role: Role,
}

pub async fn create_user(
    State(st): State<AppState>,
    cu: CurrentUser,
    Form(f): Form<CreateUserForm>,
) -> Result<Response, AppError> {
    let username = f.username.trim();
    if let Err(r) = cu
        .require(&st, Permission::ManageUsers, "user.create", Some(username))
        .await
    {
        return Ok(r);
    }
    let result = users::create_local(&st.pool, username, &f.password, f.role).await;
    let summary = result.as_ref().map(|_| ()).map_err(|e| e.to_string());
    audit_user_change(
        &st,
        &cu,
        "user.create",
        username,
        &summary,
        Some(f.role.as_str()),
    )
    .await?;
    let flash = match result {
        Ok(u) => Flash::Ok(format!("Created {} ({}).", u.username, u.role)),
        Err(e) => user_error_flash(e)?,
    };
    users_section(&st, &cu.user, Some(flash)).await
}

#[derive(Deserialize)]
pub struct RoleForm {
    role: Role,
}

pub async fn set_role(
    State(st): State<AppState>,
    cu: CurrentUser,
    Path(id): Path<i64>,
    Form(f): Form<RoleForm>,
) -> Result<Response, AppError> {
    let target = users::get(&st.pool, id)
        .await
        .map(|u| u.username)
        .unwrap_or_else(|_| format!("#{id}"));
    if let Err(r) = cu
        .require(&st, Permission::ManageUsers, "user.role", Some(&target))
        .await
    {
        return Ok(r);
    }
    if id == cu.user.id {
        return users_section(
            &st,
            &cu.user,
            Some(Flash::Err("You can't change your own role.".into())),
        )
        .await;
    }
    let result = users::set_role(&st.pool, id, f.role).await;
    let summary = result.as_ref().map(|_| ()).map_err(|e| e.to_string());
    audit_user_change(
        &st,
        &cu,
        "user.role",
        &target,
        &summary,
        Some(f.role.as_str()),
    )
    .await?;
    let flash = match result {
        Ok(u) => Flash::Ok(format!("{} is now {}.", u.username, u.role)),
        Err(e) => user_error_flash(e)?,
    };
    users_section(&st, &cu.user, Some(flash)).await
}

#[derive(Deserialize)]
pub struct DisabledForm {
    disabled: bool,
}

pub async fn set_disabled(
    State(st): State<AppState>,
    cu: CurrentUser,
    Path(id): Path<i64>,
    Form(f): Form<DisabledForm>,
) -> Result<Response, AppError> {
    let action = if f.disabled {
        "user.disable"
    } else {
        "user.enable"
    };
    let target = users::get(&st.pool, id)
        .await
        .map(|u| u.username)
        .unwrap_or_else(|_| format!("#{id}"));
    if let Err(r) = cu
        .require(&st, Permission::ManageUsers, action, Some(&target))
        .await
    {
        return Ok(r);
    }
    if id == cu.user.id {
        return users_section(
            &st,
            &cu.user,
            Some(Flash::Err("You can't disable your own account.".into())),
        )
        .await;
    }
    let result = users::set_disabled(&st.pool, id, f.disabled).await;
    let summary = result.as_ref().map(|_| ()).map_err(|e| e.to_string());
    audit_user_change(&st, &cu, action, &target, &summary, None).await?;
    let flash = match result {
        Ok(u) if u.disabled => {
            Flash::Ok(format!("Disabled {} and ended their sessions.", u.username))
        }
        Ok(u) => Flash::Ok(format!("Enabled {}.", u.username)),
        Err(e) => user_error_flash(e)?,
    };
    users_section(&st, &cu.user, Some(flash)).await
}

#[derive(Deserialize)]
pub struct PasswordForm {
    password: String,
}

pub async fn set_password(
    State(st): State<AppState>,
    cu: CurrentUser,
    Path(id): Path<i64>,
    Form(f): Form<PasswordForm>,
) -> Result<Response, AppError> {
    let target = users::get(&st.pool, id)
        .await
        .map(|u| u.username)
        .unwrap_or_else(|_| format!("#{id}"));
    if let Err(r) = cu
        .require(&st, Permission::ManageUsers, "user.password", Some(&target))
        .await
    {
        return Ok(r);
    }
    let result = users::set_password(&st.pool, id, &f.password).await;
    let summary = result.as_ref().map(|_| ()).map_err(|e| e.to_string());
    audit_user_change(&st, &cu, "user.password", &target, &summary, None).await?;
    let flash = match result {
        Ok(()) if id == cu.user.id => {
            // Changing your own password ends your sessions, including this one.
            return Ok((StatusCode::OK, [("hx-redirect", "/login")]).into_response());
        }
        Ok(()) => Flash::Ok(format!(
            "Password for {target} updated; their sessions were ended."
        )),
        Err(e) => user_error_flash(e)?,
    };
    users_section(&st, &cu.user, Some(flash)).await
}

// ---------------------------------------------------------------- about

async fn render_health(st: &App) -> Markup {
    let report = crate::health::check(
        &st.pool,
        st.snapd.as_ref(),
        st.started_at,
        st.audit.syslog_enabled(),
    )
    .await;
    if !report.healthy() {
        tracing::warn!(
            "health check failed: database={:?} snapd={:?}",
            report.database.result.as_ref().err(),
            report.snapd.result.as_ref().err()
        );
    }
    views::health_section(&report)
}

pub async fn about_page(State(st): State<AppState>, cu: CurrentUser) -> Result<Response, AppError> {
    if let Err(r) = cu
        .require(&st, Permission::ViewSystem, "about.view", None)
        .await
    {
        return Ok(r);
    }
    let health = render_health(&st).await;
    Ok(views::about_page(&cu, &st.settings, health).into_response())
}

pub async fn about_health(
    State(st): State<AppState>,
    cu: CurrentUser,
) -> Result<Response, AppError> {
    if let Err(r) = cu
        .require(&st, Permission::ViewSystem, "about.view", None)
        .await
    {
        return Ok(r);
    }
    Ok(render_health(&st).await.into_response())
}

// ---------------------------------------------------------------- static

pub async fn static_file(Path(file): Path<String>) -> Response {
    let (body, ctype): (&'static [u8], &str) = match file.as_str() {
        "htmx.min.js" => (
            include_bytes!("../../static/htmx.min.js"),
            "text/javascript",
        ),
        "app.js" => (include_bytes!("../../static/app.js"), "text/javascript"),
        "app.css" => (include_bytes!("../../static/app.css"), "text/css"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (
        [
            (header::CONTENT_TYPE, ctype),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    )
        .into_response()
}
