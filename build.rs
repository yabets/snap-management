//! Stamps every build with a unique version: `<Cargo version>+<UTC build time>.<git commit>`,
//! e.g. `0.1.0+20261130.142501.g19029ed` (with `.dirty` if there were uncommitted changes).
//!
//! The script reruns on every build (see the `rerun-if-changed` below), so each
//! `cargo build` produces a new, distinguishable version.

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn main() {
    // A path that never exists makes Cargo rerun this script on every build.
    println!("cargo:rerun-if-changed=.build-stamp-always-rerun");
    println!("cargo:rerun-if-env-changed=SNAPMGMT_BUILD_ID");

    let now = chrono::Utc::now();
    let commit = git(&["rev-parse", "--short=7", "HEAD"]);
    let dirty = commit.is_some()
        && git(&["status", "--porcelain", "--untracked-files=no"]).is_some_and(|s| !s.is_empty());

    // CI can pin the build id (e.g. a pipeline number); otherwise use the build time.
    let build_id = std::env::var("SNAPMGMT_BUILD_ID")
        .unwrap_or_else(|_| now.format("%Y%m%d.%H%M%S").to_string());
    let mut version = format!("{}+{build_id}", env!("CARGO_PKG_VERSION"));
    if let Some(c) = &commit {
        version.push_str(&format!(".g{c}"));
    }
    if dirty {
        version.push_str(".dirty");
    }

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let rustc_version = Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();

    let set = |k: &str, v: &str| println!("cargo:rustc-env={k}={v}");
    set("SNAPMGMT_VERSION", &version);
    set("SNAPMGMT_BUILD_TIME", &now.timestamp().to_string());
    set("SNAPMGMT_GIT_COMMIT", commit.as_deref().unwrap_or(""));
    set("SNAPMGMT_GIT_DIRTY", if dirty { "true" } else { "false" });
    set(
        "SNAPMGMT_PROFILE",
        &std::env::var("PROFILE").unwrap_or_default(),
    );
    set(
        "SNAPMGMT_TARGET",
        &std::env::var("TARGET").unwrap_or_default(),
    );
    set("SNAPMGMT_RUSTC", &rustc_version);
}
