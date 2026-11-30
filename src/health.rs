//! Health checks for the About page: database, snapd and process status.

use std::time::{Duration, Instant};

use sqlx::SqlitePool;

use crate::db::now;
use crate::snapd::{SnapdApi, SystemInfo};

const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct Check<T> {
    pub latency: Duration,
    pub result: Result<T, String>,
}

impl<T> Check<T> {
    pub fn ok(&self) -> bool {
        self.result.is_ok()
    }
}

async fn timed<T, E: std::fmt::Display>(
    fut: impl std::future::Future<Output = Result<T, E>>,
) -> Check<T> {
    let start = Instant::now();
    let result = match tokio::time::timeout(CHECK_TIMEOUT, fut).await {
        Ok(r) => r.map_err(|e| e.to_string()),
        Err(_) => Err(format!("timed out after {}s", CHECK_TIMEOUT.as_secs())),
    };
    Check {
        latency: start.elapsed(),
        result,
    }
}

#[derive(Debug, Clone)]
pub struct DbStats {
    /// Latest applied migration version.
    pub schema_version: Option<i64>,
    pub users: i64,
    pub active_sessions: i64,
    pub audit_events: i64,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub checked_at: i64,
    pub started_at: i64,
    pub pid: u32,
    pub database: Check<DbStats>,
    pub snapd: Check<SystemInfo>,
    pub syslog: bool,
}

impl Report {
    pub fn healthy(&self) -> bool {
        self.database.ok() && self.snapd.ok()
    }

    pub fn uptime_secs(&self) -> i64 {
        (self.checked_at - self.started_at).max(0)
    }
}

async fn db_stats(pool: &SqlitePool) -> sqlx::Result<DbStats> {
    let schema_version: Option<i64> =
        sqlx::query_scalar("SELECT MAX(version) FROM _sqlx_migrations WHERE success = 1")
            .fetch_one(pool)
            .await?;
    let (users, active_sessions, audit_events): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM users),
                (SELECT COUNT(*) FROM sessions WHERE expires_at > ?),
                (SELECT COUNT(*) FROM audit_log)",
    )
    .bind(now())
    .fetch_one(pool)
    .await?;
    Ok(DbStats {
        schema_version,
        users,
        active_sessions,
        audit_events,
    })
}

pub async fn check(
    pool: &SqlitePool,
    snapd: &dyn SnapdApi,
    started_at: i64,
    syslog: bool,
) -> Report {
    let (database, snapd) = tokio::join!(timed(db_stats(pool)), timed(snapd.system_info()));
    Report {
        checked_at: now(),
        started_at,
        pid: std::process::id(),
        database,
        snapd,
        syslog,
    }
}
