//! Build metadata stamped in by `build.rs`. Every build gets a new [`VERSION`].

/// Full version, e.g. `0.1.0+20261130.142501.g19029ed`.
pub const VERSION: &str = env!("SNAPMGMT_VERSION");
/// The release number from Cargo.toml, e.g. `0.1.0`.
pub const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Short git commit, empty when built outside a git checkout.
pub const GIT_COMMIT: &str = env!("SNAPMGMT_GIT_COMMIT");
/// Built with uncommitted changes to tracked files.
pub const GIT_DIRTY: bool = matches!(env!("SNAPMGMT_GIT_DIRTY").as_bytes(), b"true");
/// `release` or `debug`.
pub const PROFILE: &str = env!("SNAPMGMT_PROFILE");
pub const TARGET: &str = env!("SNAPMGMT_TARGET");
pub const RUSTC: &str = env!("SNAPMGMT_RUSTC");
const BUILD_TIME: &str = env!("SNAPMGMT_BUILD_TIME");

/// Build time as a Unix timestamp.
pub fn build_time() -> i64 {
    BUILD_TIME.parse().unwrap_or(0)
}
