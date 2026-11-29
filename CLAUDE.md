# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`snap-management` is a web application deployed on Ubuntu Server that exposes snapd snap management to authenticated users via a browser UI.

- **Backend**: Rust + Axum
- **Frontend**: HTMX (server-rendered HTML)
- **Snapd integration**: Unix socket at `/run/snapd.socket`, snapd REST API at `/v2/`
- **Auth**: Local accounts in a database (v1); must be architected to support OAuth later
- **Roles**: View-only vs. start/stop permissions
- **Audit log**: Every user action (start, stop, and future commands) is stored in the DB and shown in the UI, and also written to syslog
- **v1 commands**: start, stop
- **Planned commands**: install, remove, refresh

## Architecture

```
Browser (HTMX)
    └── Axum HTTP server
            ├── Auth middleware (session/JWT, local DB accounts)
            ├── Role/permission checks
            ├── Snapd client (Unix socket → /v2/ REST API)
            └── Audit logger (DB + syslog)
```

The Axum server proxies snap commands to the snapd REST API over a Unix socket. HTMX drives the UI with partial HTML responses — no separate JSON API layer needed.

## Common Commands

```bash
cargo build
cargo build --release
cargo run
cargo test
cargo test <test_name>   # run a single test
cargo clippy
cargo fmt
cargo check
```
