# snap-management

A web UI for managing snaps on an Ubuntu server. It talks to snapd over
`/run/snapd.socket`, uses local accounts with roles, and writes every user
action to an audit log, both in the database (shown in the UI) and in syslog.

## Features

- Browse installed snaps and their services
- Start and stop services, either one service or all of a snap's services
- Refresh a snap to the latest revision on its tracking channel
- Remove a snap (snapd keeps an automatic snapshot of its data)
- Roles:
  | Role       | View snaps & audit log | Start / stop | Refresh | Remove | Manage users | About page |
  |------------|:---:|:---:|:---:|:---:|:---:|:---:|
  | `viewer`   | ✓ |   |   |   |   |   |
  | `operator` | ✓ | ✓ | ✓ |   |   |   |
  | `admin`    | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
- About page (`/about`, admins only): the deployed version and build details,
  plus live health checks for the database, snapd and syslog
- Audit log of logins (successful and failed), logouts, start/stop, refresh and
  remove (success, failure, permission denied), and user changes. Syslog lines look like:
  `snap-management[123]: audit user="alice" action="service.stop" outcome=success target="lxd.daemon" remote="10.0.0.5"`

## Build

```bash
cargo build --release
```

Every build is stamped with a new version,
`<Cargo.toml version>+<UTC build time>.g<git commit>`, with `.dirty` added when
tracked files had uncommitted changes. For example: `0.1.0+20261130.142501.g19029ed`.
Set `SNAPMGMT_BUILD_ID` to use something else (such as a CI build number) in place of the build time.
Check a binary with `snap-management --version`. The version is also logged at startup.

## First run

```bash
# Create the first admin (prompts for the password; or set SNAPMGMT_PASSWORD)
sudo snap-management --database /var/lib/snap-management/snap-management.db create-user alice --role admin

# Run
sudo snap-management serve
```

Other CLI commands: `set-password <user>`, `list-users`. Run `snap-management --help` for every flag.

## Configuration

Every flag can also be set with an environment variable:

| Env var | Default | |
|---|---|---|
| `SNAPMGMT_DATABASE` | `snap-management.db` | SQLite file (created and migrated automatically) |
| `SNAPMGMT_BIND` | `127.0.0.1:8080` | Listen address |
| `SNAPMGMT_SNAPD_SOCKET` | `/run/snapd.socket` | |
| `SNAPMGMT_COOKIE_SECURE` | `false` | Set to `true` when served over HTTPS |
| `SNAPMGMT_SESSION_HOURS` | `12` | |
| `SNAPMGMT_TRUST_PROXY` | `false` | Use `X-Forwarded-For`/`-Host` (only behind your own proxy) |
| `SNAPMGMT_NO_SYSLOG` | `false` | Audit to DB only |
| `RUST_LOG` | `info` | |

## Deploying

1. `sudo install -m755 target/release/snap-management /usr/local/bin/`
   To upgrade, run the same `install` and then `sudo systemctl restart snap-management`.
   Confirm the new version with `snap-management --version` or on the About page.
2. `sudo cp deploy/snap-management.service /etc/systemd/system/ && sudo systemctl enable --now snap-management`
3. Put an HTTPS reverse proxy (nginx, Caddy) in front, then enable
   `SNAPMGMT_COOKIE_SECURE` and `SNAPMGMT_TRUST_PROXY` in the unit.

The service runs as root because snapd only accepts start/stop/refresh/remove requests from uid 0.

Refreshes download from the store and can take minutes; the request waits for
snapd to finish (up to 10 minutes). If you use a reverse proxy, raise its read
timeout accordingly (e.g. nginx `proxy_read_timeout 600s;`).
It listens on localhost by default.

## Security notes

- Passwords are hashed with Argon2id. Session tokens are random, stored only
  as SHA-256 hashes, and sent in `HttpOnly; SameSite=Strict` cookies.
- State-changing requests require a per-session CSRF token and a same-origin `Origin` header.
- Strict CSP (`default-src 'self'`). htmx is vendored, so the UI needs no internet access.
- Disabling a user or resetting their password ends their sessions immediately.
- The last enabled admin can't be demoted or disabled.

## Adding OAuth later

Identity is separate from sessions. `users` holds identity and role, and
`local_credentials` holds password hashes. An OAuth provider adds an
`oauth_identities(provider, subject, user_id)` table plus a callback route that
resolves the user and calls `auth::sessions::create(.., "oauth:<provider>", ..)`.
The middleware, roles, and audit code don't change.

## Adding commands (e.g. install)

1. Add a method to the `SnapdApi` trait (`src/snapd.rs`).
2. Add a `Permission` variant and grant it in `Role::has` (`src/roles.rs`).
3. Add a handler that calls `cu.require(..)`, performs the action, and records
   an audit `Event`. Copy `service_action` in `src/web/handlers.rs`.
