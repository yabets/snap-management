use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::{Args, Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use snap_management::audit::{Actor, AuditLog, Event, Outcome};
use snap_management::auth::sessions;
use snap_management::roles::Role;
use snap_management::snapd::SnapdClient;
use snap_management::web::{self, App, Settings};
use snap_management::{db, users};

#[derive(Parser)]
#[command(version = snap_management::build_info::VERSION, about = "Web UI for managing snaps via snapd")]
struct Cli {
    /// SQLite database file.
    #[arg(
        long,
        env = "SNAPMGMT_DATABASE",
        default_value = "snap-management.db",
        global = true
    )]
    database: PathBuf,

    /// Don't write audit events to syslog (database only).
    #[arg(long, env = "SNAPMGMT_NO_SYSLOG", global = true)]
    no_syslog: bool,

    #[command(flatten)]
    serve: ServeArgs,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Args)]
struct ServeArgs {
    /// Address to listen on.
    #[arg(
        long,
        env = "SNAPMGMT_BIND",
        default_value = "127.0.0.1:8080",
        global = true
    )]
    bind: SocketAddr,

    /// Path to the snapd socket.
    #[arg(
        long,
        env = "SNAPMGMT_SNAPD_SOCKET",
        default_value = "/run/snapd.socket",
        global = true
    )]
    snapd_socket: PathBuf,

    /// Mark the session cookie Secure. Enable whenever the UI is served over HTTPS.
    #[arg(long, env = "SNAPMGMT_COOKIE_SECURE", global = true)]
    cookie_secure: bool,

    /// Session lifetime in hours.
    #[arg(
        long,
        env = "SNAPMGMT_SESSION_HOURS",
        default_value_t = 12,
        global = true
    )]
    session_hours: i64,

    /// Trust X-Forwarded-For / X-Forwarded-Host (only behind your own reverse proxy).
    #[arg(long, env = "SNAPMGMT_TRUST_PROXY", global = true)]
    trust_proxy: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Run the web server (the default).
    Serve,
    /// Create a local user. The password is read from SNAPMGMT_PASSWORD or prompted for.
    CreateUser {
        username: String,
        #[arg(long, value_enum, default_value_t = Role::Viewer)]
        role: Role,
    },
    /// Set a local user's password. Read from SNAPMGMT_PASSWORD or prompted for.
    SetPassword { username: String },
    /// List users.
    ListUsers,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cli = Cli::parse();
    let pool = db::connect(&cli.database)
        .await
        .with_context(|| format!("opening database {}", cli.database.display()))?;
    let audit = AuditLog::new(pool.clone(), !cli.no_syslog);

    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => serve(cli.serve, pool, audit).await,
        Command::CreateUser { username, role } => {
            let pw = read_password()?;
            let result = users::create_local(&pool, &username, &pw, role).await;
            let summary = result.as_ref().map(|_| ()).map_err(|e| e.to_string());
            record_cli(
                &audit,
                "user.create",
                &username,
                &summary,
                Some(role.as_str()),
            )
            .await?;
            let u = result?;
            println!("created {} ({})", u.username, u.role);
            Ok(())
        }
        Command::SetPassword { username } => {
            let u = users::find_by_username(&pool, &username).await?;
            let pw = read_password()?;
            let result = users::set_password(&pool, u.id, &pw).await;
            let summary = result.as_ref().map(|_| ()).map_err(|e| e.to_string());
            record_cli(&audit, "user.password", &u.username, &summary, None).await?;
            result?;
            println!("password updated for {}", u.username);
            Ok(())
        }
        Command::ListUsers => {
            for u in users::list(&pool).await? {
                println!(
                    "{:<24} {:<9} {}",
                    u.username,
                    u.role,
                    if u.disabled { "disabled" } else { "" }
                );
            }
            Ok(())
        }
    }
}

async fn serve(args: ServeArgs, pool: sqlx::SqlitePool, audit: AuditLog) -> anyhow::Result<()> {
    if users::count(&pool).await? == 0 {
        tracing::warn!(
            "no users exist yet; create one with: snap-management create-user <name> --role admin"
        );
    }
    if !args.cookie_secure {
        tracing::warn!("session cookie is not marked Secure; set SNAPMGMT_COOKIE_SECURE=true when serving over HTTPS");
    }
    if args.session_hours <= 0 {
        bail!("--session-hours must be positive");
    }

    // Periodically drop expired sessions.
    let purge_pool = pool.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            match sessions::purge_expired(&purge_pool).await {
                Ok(0) => {}
                Ok(n) => tracing::info!("purged {n} expired sessions"),
                Err(e) => tracing::warn!("purging sessions: {e}"),
            }
        }
    });

    let state = Arc::new(App {
        pool,
        snapd: Arc::new(SnapdClient::new(&args.snapd_socket)),
        audit,
        settings: Settings {
            cookie_secure: args.cookie_secure,
            session_ttl_secs: args.session_hours * 3600,
            trust_proxy: args.trust_proxy,
        },
        started_at: snap_management::db::now(),
    });

    let listener = tokio::net::TcpListener::bind(args.bind)
        .await
        .with_context(|| format!("binding {}", args.bind))?;
    tracing::info!(
        "snap-management {} listening on http://{}",
        snap_management::build_info::VERSION,
        args.bind
    );
    axum::serve(
        listener,
        web::router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("installing SIGTERM handler");
    tokio::select! {
        _ = ctrl_c => {},
        _ = term.recv() => {},
    }
    tracing::info!("shutting down");
}

fn read_password() -> anyhow::Result<String> {
    if let Ok(pw) = std::env::var("SNAPMGMT_PASSWORD") {
        return Ok(pw);
    }
    let pw = rpassword::prompt_password("Password: ")?;
    let again = rpassword::prompt_password("Repeat password: ")?;
    if pw != again {
        bail!("passwords do not match");
    }
    Ok(pw)
}

async fn record_cli(
    audit: &AuditLog,
    action: &str,
    target: &str,
    result: &Result<(), String>,
    detail_ok: Option<&str>,
) -> anyhow::Result<()> {
    let (outcome, detail) = match result {
        Ok(()) => (Outcome::Success, detail_ok),
        Err(e) => (Outcome::Failure, Some(e.as_str())),
    };
    audit
        .record(Event {
            actor: &Actor::cli(),
            action,
            target: Some(target),
            outcome,
            detail,
        })
        .await?;
    Ok(())
}
