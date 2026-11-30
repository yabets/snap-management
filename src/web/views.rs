//! HTML rendering. Full pages wrap partials; HTMX requests get the partials.

use std::collections::BTreeMap;

use maud::{html, Markup, DOCTYPE};

use super::{CurrentUser, Settings};
use crate::audit::Entry;
use crate::build_info;
use crate::health::{Check, Report};
use crate::roles::{Permission, Role};
use crate::snapd::{Service, Snap};
use crate::users::User;

pub enum Flash {
    Ok(String),
    Err(String),
}

fn flash(f: Option<&Flash>) -> Markup {
    html! {
        @match f {
            Some(Flash::Ok(m)) => div.flash.ok role="status" { (m) },
            Some(Flash::Err(m)) => div.flash.err role="alert" { (m) },
            None => {},
        }
    }
}

fn fmt_ts(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

const HTMX_CONFIG: &str =
    r#"{"includeIndicatorStyles":false,"allowEval":false,"allowScriptTags":false}"#;

pub fn layout(title: &str, cu: Option<&CurrentUser>, active: &str, body: Markup) -> Markup {
    let csrf = cu.map(|c| serde_json::json!({ "X-CSRF-Token": c.csrf_token }).to_string());
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="htmx-config" content=(HTMX_CONFIG);
                title { (title) " · Snap Management" }
                link rel="stylesheet" href="/static/app.css";
                script src="/static/htmx.min.js" {}
                script src="/static/app.js" {}
            }
            body hx-headers=[csrf] {
                @if let Some(cu) = cu {
                    header.top {
                        span.brand { "Snap Management" }
                        nav {
                            a.active[active == "snaps"] href="/snaps" { "Snaps" }
                            @if cu.can(Permission::ViewAudit) {
                                a.active[active == "audit"] href="/audit" { "Audit log" }
                            }
                            @if cu.can(Permission::ManageUsers) {
                                a.active[active == "users"] href="/users" { "Users" }
                            }
                            @if cu.can(Permission::ViewSystem) {
                                a.active[active == "about"] href="/about" { "About" }
                            }
                        }
                        span.who {
                            (cu.user.username) " "
                            span.badge.role { (cu.user.role) }
                            button.link hx-post="/logout" { "Sign out" }
                        }
                    }
                }
                div id="error-flash" class="flash err" hidden role="alert" {}
                main { (body) }
            }
        }
    }
}

pub fn login(error: Option<&str>, username: &str) -> Markup {
    layout(
        "Sign in",
        None,
        "",
        html! {
            form.card.login method="post" action="/login" {
                h1 { "Snap Management" }
                @if let Some(e) = error { div.flash.err role="alert" { (e) } }
                label { "Username" input name="username" value=(username) autocomplete="username" required autofocus; }
                label { "Password" input name="password" type="password" autocomplete="current-password" required; }
                button.primary type="submit" { "Sign in" }
            }
        },
    )
}

pub fn snaps_page(cu: &CurrentUser, table: Markup) -> Markup {
    layout(
        "Snaps",
        Some(cu),
        "snaps",
        html! {
            div.toolbar {
                h1 { "Installed snaps" }
                span id="snaps-busy" class="htmx-indicator" { "Working…" }
                button hx-get="/snaps/table" hx-target="#snaps" hx-indicator="#snaps-busy" { "Reload" }
            }
            div id="snaps" { (table) }
        },
    )
}

/// What the current user may do from the snaps table.
#[derive(Debug, Clone, Copy, Default)]
pub struct SnapPerms {
    pub control_services: bool,
    pub refresh: bool,
    pub remove: bool,
}

impl SnapPerms {
    pub fn of(cu: &CurrentUser) -> Self {
        Self {
            control_services: cu.can(Permission::ControlServices),
            refresh: cu.can(Permission::RefreshSnaps),
            remove: cu.can(Permission::RemoveSnaps),
        }
    }
}

pub fn snaps_table(
    snaps: &[Snap],
    services: &[Service],
    perms: SnapPerms,
    f: Option<&Flash>,
) -> Markup {
    let can_control = perms.control_services;
    let snap_actions = perms.refresh || perms.remove;
    let mut by_snap: BTreeMap<&str, Vec<&Service>> = BTreeMap::new();
    for s in services {
        by_snap.entry(s.snap.as_str()).or_default().push(s);
    }
    html! {
        (flash(f))
        @if snaps.is_empty() {
            p.empty { "No snaps installed." }
        } @else {
            div.scroll {
            table.snaps {
                thead { tr { th { "Name" } th { "Version" } th { "Rev" } th { "Channel" } th { "Services" } @if snap_actions { th { "Actions" } } } }
                tbody {
                    @for snap in snaps {
                        @let svcs = by_snap.get(snap.name.as_str()).map(Vec::as_slice).unwrap_or(&[]);
                        tr {
                            td {
                                strong { (snap.name) }
                                @if !snap.summary.is_empty() { div.muted { (snap.summary) } }
                            }
                            td { (snap.version) }
                            td { (snap.revision) }
                            td { (snap.tracking_channel.as_deref().unwrap_or("—")) }
                            td {
                                @if svcs.is_empty() {
                                    span.muted { "—" }
                                } @else {
                                    ul.services {
                                        @for svc in svcs {
                                            li {
                                                @if svc.active { span.badge.active { "active" } }
                                                @else { span.badge.inactive { "inactive" } }
                                                code { (svc.name) }
                                                @if !svc.enabled { span.muted { " (disabled at boot)" } }
                                                @if can_control {
                                                    (action_buttons(&svc.qualified_name(), svc.active, None))
                                                }
                                            }
                                        }
                                    }
                                    @if can_control && svcs.len() > 1 {
                                        div.all { "All services: " (action_buttons(&snap.name, false, Some(()))) }
                                    }
                                }
                            }
                            @if snap_actions {
                                td { (snap_buttons(&snap.name, perms)) }
                            }
                        }
                    }
                }
            }
            }
        }
    }
}

fn snap_buttons(name: &str, perms: SnapPerms) -> Markup {
    let vals = serde_json::json!({ "name": name }).to_string();
    html! {
        span.actions {
            @if perms.refresh {
                button.small hx-post="/snaps/refresh" hx-vals=(vals) hx-target="#snaps"
                    hx-indicator="#snaps-busy" hx-disabled-elt="#snaps button" { "Refresh" }
            }
            @if perms.remove {
                button.small.danger hx-post="/snaps/remove" hx-vals=(vals) hx-target="#snaps"
                    hx-indicator="#snaps-busy" hx-disabled-elt="#snaps button"
                    hx-confirm=(format!("Remove the {name} snap? Its data is kept in a snapshot.")) { "Remove" }
            }
        }
    }
}

/// `both` shows start and stop regardless of current state (used for "all services").
fn action_buttons(name: &str, active: bool, both: Option<()>) -> Markup {
    let vals = serde_json::json!({ "name": name }).to_string();
    let show_start = both.is_some() || !active;
    let show_stop = both.is_some() || active;
    html! {
        span.actions {
            @if show_start {
                button.small hx-post="/services/start" hx-vals=(vals) hx-target="#snaps"
                    hx-indicator="#snaps-busy" hx-disabled-elt="#snaps button" { "Start" }
            }
            @if show_stop {
                button.small.danger hx-post="/services/stop" hx-vals=(vals) hx-target="#snaps"
                    hx-indicator="#snaps-busy" hx-disabled-elt="#snaps button"
                    hx-confirm=(format!("Stop {name}?")) { "Stop" }
            }
        }
    }
}

pub fn audit_page(cu: &CurrentUser, entries: &[Entry], page: i64, more: bool) -> Markup {
    layout(
        "Audit log",
        Some(cu),
        "audit",
        html! {
            div.toolbar { h1 { "Audit log" } }
            @if entries.is_empty() {
                p.empty { "No events recorded yet." }
            } @else {
                div.scroll {
                table.audit {
                    thead { tr { th { "Time" } th { "User" } th { "Action" } th { "Target" } th { "Outcome" } th { "Detail" } th { "From" } } }
                    tbody {
                        @for e in entries {
                            tr {
                                td.nowrap { (fmt_ts(e.ts)) }
                                td { (e.username) }
                                td { code { (e.action) } }
                                td { (e.target.as_deref().unwrap_or("")) }
                                td { span class={ "badge " (e.outcome) } { (e.outcome) } }
                                td.detail { (e.detail.as_deref().unwrap_or("")) }
                                td.muted { (e.remote_addr.as_deref().unwrap_or("")) }
                            }
                        }
                    }
                }
                }
            }
            nav.pager {
                @if page > 0 { a href={ "/audit?page=" (page - 1) } { "← Newer" } }
                @if more { a href={ "/audit?page=" (page + 1) } { "Older →" } }
            }
        },
    )
}

pub fn users_page(cu: &CurrentUser, section: Markup) -> Markup {
    layout(
        "Users",
        Some(cu),
        "users",
        html! {
            div.toolbar { h1 { "Users" } }
            div id="users" { (section) }
        },
    )
}

fn role_options(selected: Role) -> Markup {
    html! {
        @for r in Role::ALL {
            option value=(r) selected[r == selected] { (r) }
        }
    }
}

pub fn users_section(me: &User, users: &[User], f: Option<&Flash>) -> Markup {
    html! {
        (flash(f))
        form.card.inline hx-post="/users" hx-target="#users" {
            h2 { "Add user" }
            input name="username" placeholder="username" required autocomplete="off";
            input name="password" type="password" placeholder="initial password" required autocomplete="new-password";
            select name="role" { (role_options(Role::Viewer)) }
            button.primary type="submit" { "Create" }
        }
        div.scroll {
        table.users {
            thead { tr { th { "Username" } th { "Role" } th { "Status" } th { "Created" } th { "Reset password" } } }
            tbody {
                @for u in users {
                    @let is_me = u.id == me.id;
                    tr.disabled[u.disabled] {
                        td { (u.username) @if is_me { span.muted { " (you)" } } }
                        td {
                            select name="role" hx-post={ "/users/" (u.id) "/role" } hx-trigger="change"
                                hx-target="#users" disabled[is_me] { (role_options(u.role)) }
                        }
                        td {
                            @if u.disabled { span.badge.inactive { "disabled" } } @else { span.badge.active { "enabled" } }
                            @if !is_me {
                                @let vals = serde_json::json!({ "disabled": !u.disabled }).to_string();
                                button.small hx-post={ "/users/" (u.id) "/disabled" } hx-vals=(vals) hx-target="#users" {
                                    @if u.disabled { "Enable" } @else { "Disable" }
                                }
                            }
                        }
                        td.nowrap { (fmt_ts(u.created_at)) }
                        td {
                            form.inline hx-post={ "/users/" (u.id) "/password" } hx-target="#users" {
                                input name="password" type="password" placeholder="new password" required autocomplete="new-password";
                                button.small type="submit" { "Set" }
                            }
                        }
                    }
                }
            }
        }
        }
    }
}

fn fmt_duration(secs: i64) -> String {
    let (d, h, m, s) = (secs / 86400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, _) => format!("{m}m {s}s"),
        (0, _, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h"),
    }
}

fn status_badge<T>(c: &Check<T>) -> Markup {
    html! {
        @if c.ok() { span.badge.success { "healthy" } } @else { span.badge.failure { "unavailable" } }
        span.muted { " " (format!("{} ms", c.latency.as_millis())) }
    }
}

pub fn about_page(cu: &CurrentUser, settings: &Settings, health: Markup) -> Markup {
    let commit = if build_info::GIT_COMMIT.is_empty() {
        "unknown".to_owned()
    } else if build_info::GIT_DIRTY {
        format!("{} (uncommitted changes)", build_info::GIT_COMMIT)
    } else {
        build_info::GIT_COMMIT.to_owned()
    };
    html! {
        (layout("About", Some(cu), "about", html! {
            div.toolbar { h1 { "About" } }
            section.card {
                h2 { "Deployed version" }
                p.version { code { (build_info::VERSION) } }
                dl.kv {
                    dt { "Release" } dd { (build_info::PKG_VERSION) }
                    dt { "Built" } dd { (fmt_ts(build_info::build_time())) }
                    dt { "Commit" } dd { code { (commit) } }
                    dt { "Profile" } dd { (build_info::PROFILE) }
                    dt { "Target" } dd { (build_info::TARGET) }
                    dt { "Compiler" } dd { (build_info::RUSTC) }
                }
            }
            section.card {
                div.toolbar {
                    h2 { "Health" }
                    span id="health-busy" class="htmx-indicator" { "Checking…" }
                    button.small hx-get="/about/health" hx-target="#health" hx-indicator="#health-busy" { "Recheck" }
                }
                div id="health" { (health) }
            }
            section.card {
                h2 { "Configuration" }
                dl.kv {
                    dt { "Secure cookie" } dd { (if settings.cookie_secure { "on" } else { "off" }) }
                    dt { "Trust proxy headers" } dd { (if settings.trust_proxy { "on" } else { "off" }) }
                    dt { "Session lifetime" } dd { (fmt_duration(settings.session_ttl_secs)) }
                }
            }
        }))
    }
}

pub fn health_section(r: &Report) -> Markup {
    html! {
        p {
            @if r.healthy() {
                span.badge.success { "All systems healthy" }
            } @else {
                span.badge.failure { "Degraded" }
            }
            span.muted { " checked " (fmt_ts(r.checked_at)) }
        }
        dl.kv {
            dt { "Application" }
            dd {
                span.badge.success { "running" }
                " up " (fmt_duration(r.uptime_secs()))
                span.muted { " · since " (fmt_ts(r.started_at)) " · pid " (r.pid) }
            }

            dt { "Database" }
            dd {
                (status_badge(&r.database))
                @match &r.database.result {
                    Ok(db) => div.muted {
                        "schema v" (db.schema_version.map_or("?".into(), |v| v.to_string()))
                        " · " (db.users) " users · " (db.active_sessions) " active sessions · "
                        (db.audit_events) " audit events"
                    },
                    Err(e) => div.detail { (e) },
                }
            }

            dt { "snapd" }
            dd {
                (status_badge(&r.snapd))
                @match &r.snapd.result {
                    Ok(info) => div.muted {
                        "snapd " (info.version)
                        @if !info.os_release.id.is_empty() {
                            " · " (info.os_release.id) " " (info.os_release.version_id)
                        }
                        @if !info.kernel_version.is_empty() { " · kernel " (info.kernel_version) }
                    },
                    Err(e) => div.detail { (e) },
                }
            }

            dt { "Audit syslog" }
            dd {
                @if r.syslog { span.badge.success { "connected" } }
                @else { span.badge.denied { "off" } span.muted { " (audit goes to the database only)" } }
            }
        }
    }
}
