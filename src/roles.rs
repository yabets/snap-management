//! Roles and the permissions they grant.
//!
//! Handlers check *permissions*, never roles, so new roles or new commands
//! (install/remove/refresh) only require touching this file.

use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Can see snaps, services and the audit log.
    Viewer,
    /// Viewer + start/stop services + refresh snaps.
    Operator,
    /// Operator + remove snaps + user management + the About page.
    Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    ViewSnaps,
    ViewAudit,
    ControlServices,
    RefreshSnaps,
    RemoveSnaps,
    ManageUsers,
    /// See the About page: deployed version and application health.
    ViewSystem,
}

impl Role {
    pub const ALL: [Role; 3] = [Role::Viewer, Role::Operator, Role::Admin];

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }

    pub fn has(self, perm: Permission) -> bool {
        use Permission::*;
        match self {
            Role::Viewer => matches!(perm, ViewSnaps | ViewAudit),
            Role::Operator => {
                matches!(perm, ViewSnaps | ViewAudit | ControlServices | RefreshSnaps)
            }
            Role::Admin => true,
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "viewer" => Ok(Role::Viewer),
            "operator" => Ok(Role::Operator),
            "admin" => Ok(Role::Admin),
            other => Err(format!("unknown role: {other}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewer_cannot_control_services() {
        assert!(Role::Viewer.has(Permission::ViewSnaps));
        assert!(!Role::Viewer.has(Permission::ControlServices));
        assert!(!Role::Viewer.has(Permission::ManageUsers));
        assert!(!Role::Viewer.has(Permission::RefreshSnaps));
        assert!(!Role::Viewer.has(Permission::RemoveSnaps));
    }

    #[test]
    fn operator_can_control_but_not_manage_users() {
        assert!(Role::Operator.has(Permission::ControlServices));
        assert!(Role::Operator.has(Permission::RefreshSnaps));
        assert!(!Role::Operator.has(Permission::RemoveSnaps));
        assert!(!Role::Operator.has(Permission::ManageUsers));
        assert!(!Role::Operator.has(Permission::ViewSystem));
        assert!(!Role::Viewer.has(Permission::ViewSystem));
    }

    #[test]
    fn admin_has_everything() {
        for p in [
            Permission::ViewSnaps,
            Permission::ViewAudit,
            Permission::ControlServices,
            Permission::RefreshSnaps,
            Permission::RemoveSnaps,
            Permission::ManageUsers,
            Permission::ViewSystem,
        ] {
            assert!(Role::Admin.has(p));
        }
    }

    #[test]
    fn role_round_trips() {
        for r in Role::ALL {
            assert_eq!(r.as_str().parse::<Role>().unwrap(), r);
        }
        assert!("root".parse::<Role>().is_err());
    }
}
