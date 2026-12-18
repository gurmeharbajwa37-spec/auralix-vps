//! Central role-based access control. Deny by default.

use serde::{Deserialize, Serialize};

/// All roles understood by the permission system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Everyone: may run public commands only.
    Public = 0,
    /// Users with at least one VPS.
    VpsUser = 1,
    /// Bot administrators.
    Admin = 2,
    /// Bot owner(s): everything.
    Owner = 3,
}

impl Role {
    /// Parse a role from config strings.
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "public" => Some(Self::Public),
            "user" | "vpsuser" | "vps_user" => Some(Self::VpsUser),
            "admin" => Some(Self::Admin),
            "owner" => Some(Self::Owner),
            _ => None,
        }
    }

    /// Display name for cards.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::VpsUser => "user",
            Self::Admin => "admin",
            Self::Owner => "owner",
        }
    }
}

/// A permission needed by a command. Commands declare one; the check is
/// central so no command can accidentally bypass RBAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    /// Anyone.
    Public,
    /// Must own a VPS (or pass an owner/admin check for other people's VPS).
    VpsUser,
    /// Administrators only.
    Admin,
    /// Owners only.
    Owner,
}

impl Permission {
    /// Minimum role required.
    pub fn min_role(self) -> Role {
        match self {
            Self::Public => Role::Public,
            Self::VpsUser => Role::VpsUser,
            Self::Admin => Role::Admin,
            Self::Owner => Role::Owner,
        }
    }
}

/// Static description of a subject for RBAC decisions.
#[derive(Debug, Clone)]
pub struct Actor {
    /// Discord user id.
    pub user_id: u64,
    /// Whether the user appears in the owner id config list.
    pub is_config_owner: bool,
    /// Whether the user has an admins row.
    pub is_db_admin: bool,
    /// Whether the user owns at least one VPS.
    pub owns_vps: bool,
}

impl Actor {
    /// Effective role of this actor.
    pub fn role(&self) -> Role {
        if self.is_config_owner {
            Role::Owner
        } else if self.is_db_admin {
            Role::Admin
        } else if self.owns_vps {
            Role::VpsUser
        } else {
            Role::Public
        }
    }

    /// Whether the actor satisfies the permission.
    pub fn satisfies(&self, permission: Permission) -> bool {
        self.role() >= permission.min_role()
    }

    /// Whether the actor may administrate a VPS owned by `owner_id`
    /// (owner or bot admin). Whitelisted users are deliberately excluded:
    /// they only get access-tool permissions via [`Self::can_manage_vps`].
    pub fn can_admin_vps(&self, owner_id: u64) -> bool {
        self.role() >= Role::Admin || self.user_id == owner_id
    }

    /// Whether the actor may use access tools on a VPS owned by `owner_id`
    /// (owner, bot admin, or whitelisted user).
    pub fn can_manage_vps(&self, owner_id: u64, is_whitelisted: bool) -> bool {
        self.can_admin_vps(owner_id) || is_whitelisted
    }
}

/// Deny reason rendered to the user.
pub fn deny_message(permission: Permission) -> String {
    match permission {
        Permission::Public => "this command is unavailable".into(),
        Permission::VpsUser => "you need an active VPS to use this command".into(),
        Permission::Admin => "this command requires bot admin permissions".into(),
        Permission::Owner => "this command requires the bot owner".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(owner: bool, admin: bool, vps: bool) -> Actor {
        Actor {
            user_id: 1,
            is_config_owner: owner,
            is_db_admin: admin,
            owns_vps: vps,
        }
    }

    #[test]
    fn roles_are_ordered() {
        assert!(Role::Owner > Role::Admin);
        assert!(Role::Admin > Role::VpsUser);
        assert!(Role::VpsUser > Role::Public);
    }

    #[test]
    fn deny_by_default() {
        let a = actor(false, false, false);
        assert!(!a.satisfies(Permission::VpsUser));
        assert!(!a.satisfies(Permission::Admin));
        assert!(a.satisfies(Permission::Public));
    }

    #[test]
    fn admin_and_owner() {
        let admin = actor(false, true, false);
        let owner = actor(true, false, false);
        assert!(admin.satisfies(Permission::Admin));
        assert!(!admin.satisfies(Permission::Owner));
        assert!(owner.satisfies(Permission::Admin));
        assert!(owner.satisfies(Permission::Owner));
    }

    #[test]
    fn vps_management() {
        let user = actor(false, false, true);
        assert!(user.can_admin_vps(1));
        assert!(!user.can_admin_vps(2));
        assert!(user.can_manage_vps(1, false));
        assert!(!user.can_manage_vps(2, false));
        assert!(user.can_manage_vps(2, true));
        let admin = actor(false, true, false);
        assert!(admin.can_admin_vps(42));
        assert!(admin.can_manage_vps(42, false));
    }

    #[test]
    fn role_parse() {
        assert_eq!(Role::parse("OWNER"), Some(Role::Owner));
        assert_eq!(Role::parse("banana"), None);
    }
}
