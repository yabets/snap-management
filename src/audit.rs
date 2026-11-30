//! Audit log: every user action is written to the database and to syslog.

use std::sync::Mutex;

use sqlx::{Row, SqlitePool};
use syslog::{Facility, Formatter3164, Logger, LoggerBackend};

use crate::db::now;
use crate::users::User;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failure,
    Denied,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Success => "success",
            Outcome::Failure => "failure",
            Outcome::Denied => "denied",
        }
    }
}

/// Who performed an action.
#[derive(Debug, Clone)]
pub struct Actor {
    pub user_id: Option<i64>,
    pub username: String,
    pub remote_addr: Option<String>,
}

impl Actor {
    pub fn user(u: &User, remote_addr: Option<String>) -> Self {
        Self {
            user_id: Some(u.id),
            username: u.username.clone(),
            remote_addr,
        }
    }

    /// For actions taken through the command line on the server itself.
    pub fn cli() -> Self {
        Self {
            user_id: None,
            username: "(cli)".into(),
            remote_addr: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Event<'a> {
    pub actor: &'a Actor,
    /// Dotted action name, e.g. `service.start`, `auth.login`, `user.create`.
    pub action: &'a str,
    pub target: Option<&'a str>,
    pub outcome: Outcome,
    pub detail: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub id: i64,
    pub ts: i64,
    pub username: String,
    pub action: String,
    pub target: Option<String>,
    pub outcome: String,
    pub detail: Option<String>,
    pub remote_addr: Option<String>,
}

type Syslog = Logger<LoggerBackend, Formatter3164>;

pub struct AuditLog {
    pool: SqlitePool,
    syslog: Option<Mutex<Syslog>>,
}

fn connect_syslog() -> Option<Syslog> {
    let formatter = Formatter3164 {
        facility: Facility::LOG_DAEMON,
        hostname: None,
        process: "snap-management".into(),
        pid: std::process::id(),
    };
    match syslog::unix(formatter) {
        Ok(l) => Some(l),
        Err(e) => {
            tracing::warn!("syslog unavailable, audit events go to the database only: {e}");
            None
        }
    }
}

impl AuditLog {
    pub fn new(pool: SqlitePool, use_syslog: bool) -> Self {
        let syslog = if use_syslog {
            connect_syslog().map(Mutex::new)
        } else {
            None
        };
        Self { pool, syslog }
    }

    /// Whether audit events are also going to syslog.
    pub fn syslog_enabled(&self) -> bool {
        self.syslog.is_some()
    }

    /// Record an event. A database failure is returned so the caller can
    /// surface it; syslog failures are logged but never block the action.
    pub async fn record(&self, ev: Event<'_>) -> sqlx::Result<()> {
        let line = format_syslog(&ev);
        tracing::info!(target: "audit", "{line}");
        if let Some(sys) = &self.syslog {
            let mut sys = sys.lock().unwrap_or_else(|p| p.into_inner());
            if sys.notice(&line).is_err() {
                // The syslog socket may have been restarted; reconnect once.
                match connect_syslog() {
                    Some(fresh) => {
                        *sys = fresh;
                        if let Err(e) = sys.notice(&line) {
                            tracing::error!("writing audit event to syslog: {e}");
                        }
                    }
                    None => tracing::error!("writing audit event to syslog failed"),
                }
            }
        }

        sqlx::query(
            "INSERT INTO audit_log (ts, user_id, username, action, target, outcome, detail, remote_addr)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(now())
        .bind(ev.actor.user_id)
        .bind(&ev.actor.username)
        .bind(ev.action)
        .bind(ev.target)
        .bind(ev.outcome.as_str())
        .bind(ev.detail)
        .bind(&ev.actor.remote_addr)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Newest first. Returns one extra row's worth of information via the
    /// `bool` (true if there are older entries).
    pub async fn page(&self, limit: i64, offset: i64) -> sqlx::Result<(Vec<Entry>, bool)> {
        let rows = sqlx::query(
            "SELECT id, ts, username, action, target, outcome, detail, remote_addr
             FROM audit_log ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
        )
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let more = rows.len() as i64 > limit;
        let entries = rows
            .iter()
            .take(limit as usize)
            .map(|r| {
                Ok(Entry {
                    id: r.try_get("id")?,
                    ts: r.try_get("ts")?,
                    username: r.try_get("username")?,
                    action: r.try_get("action")?,
                    target: r.try_get("target")?,
                    outcome: r.try_get("outcome")?,
                    detail: r.try_get("detail")?,
                    remote_addr: r.try_get("remote_addr")?,
                })
            })
            .collect::<sqlx::Result<_>>()?;
        Ok((entries, more))
    }
}

/// `key="value"` pairs with quotes, backslashes and control characters
/// escaped, so user-supplied text can't forge extra log lines or fields.
fn format_syslog(ev: &Event<'_>) -> String {
    fn q(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
    let mut line = format!(
        "audit user={} action={} outcome={}",
        q(&ev.actor.username),
        q(ev.action),
        ev.outcome.as_str()
    );
    if let Some(t) = ev.target {
        line.push_str(&format!(" target={}", q(t)));
    }
    if let Some(addr) = &ev.actor.remote_addr {
        line.push_str(&format!(" remote={}", q(addr)));
    }
    if let Some(d) = ev.detail {
        line.push_str(&format!(" detail={}", q(d)));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    #[test]
    fn syslog_line_escapes_injection() {
        let actor = Actor {
            user_id: Some(1),
            username: "eve\" action=\"forged\nfake line".into(),
            remote_addr: Some("10.0.0.1".into()),
        };
        let line = format_syslog(&Event {
            actor: &actor,
            action: "service.stop",
            target: Some("lxd.daemon"),
            outcome: Outcome::Success,
            detail: None,
        });
        assert!(!line.contains('\n'));
        assert!(line.contains(r#"user="eve\" action=\"forged\u{a}fake line""#));
        assert!(line.contains(r#"target="lxd.daemon""#));
    }

    #[tokio::test]
    async fn records_and_pages() {
        let pool = db::connect_memory().await.unwrap();
        let log = AuditLog::new(pool, false);
        let actor = Actor::cli();
        for i in 0..3 {
            let target = format!("snap{i}");
            log.record(Event {
                actor: &actor,
                action: "service.start",
                target: Some(&target),
                outcome: Outcome::Success,
                detail: None,
            })
            .await
            .unwrap();
        }
        let (entries, more) = log.page(2, 0).await.unwrap();
        assert_eq!(entries.len(), 2);
        assert!(more);
        assert_eq!(entries[0].target.as_deref(), Some("snap2"));
        let (entries, more) = log.page(2, 2).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert!(!more);
    }
}
