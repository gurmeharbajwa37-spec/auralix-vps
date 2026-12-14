//! Quota checks: per-user limits and global slot caps.

use crate::errors::{AuralixError, Result};

/// Outcome of a quota check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaDecision {
    /// Deploy allowed.
    Allowed,
    /// User hit their concurrent VPS limit.
    UserLimit(u32),
    /// Fleet hit the global slot cap.
    GlobalCap(u32),
    /// Free deploys are switched off.
    SwitchOff,
}

/// Evaluate deploy permission against quotas.
///
/// `unlimited` bypasses only the user limit, never the global cap.
pub fn check_deploy_quota(
    deploy_switch: bool,
    user_active: u32,
    user_limit: u32,
    unlimited: bool,
    global_active: u32,
    global_cap: u32,
) -> QuotaDecision {
    if !deploy_switch {
        return QuotaDecision::SwitchOff;
    }
    if !unlimited && user_active >= user_limit {
        return QuotaDecision::UserLimit(user_limit);
    }
    if global_active >= global_cap {
        return QuotaDecision::GlobalCap(global_cap);
    }
    QuotaDecision::Allowed
}

/// Convert a decision into a Result for handlers.
pub fn enforce(decision: QuotaDecision) -> Result<()> {
    match decision {
        QuotaDecision::Allowed => Ok(()),
        QuotaDecision::UserLimit(limit) => Err(AuralixError::User(format!(
            "you already have {limit} active VPS (your limit). Delete one first, or ask an admin for a higher limit"
        ))),
        QuotaDecision::GlobalCap(cap) => Err(AuralixError::User(format!(
            "the fleet is at its global slot cap ({cap}). Try again later or ask an admin"
        ))),
        QuotaDecision::SwitchOff => Err(AuralixError::User(
            "free deploys are currently disabled by the admins. Check &status for updates"
                .to_string(),
        )),
    }
}

/// Count how many more slots the user may take.
pub fn remaining_for_user(user_active: u32, user_limit: u32, unlimited: bool) -> u32 {
    if unlimited {
        return u32::MAX;
    }
    user_limit.saturating_sub(user_active)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_under_limits() {
        assert_eq!(
            check_deploy_quota(true, 0, 2, false, 3, 20),
            QuotaDecision::Allowed
        );
    }

    #[test]
    fn blocks_on_user_limit() {
        assert_eq!(
            check_deploy_quota(true, 2, 2, false, 3, 20),
            QuotaDecision::UserLimit(2)
        );
        // Unlimited bypasses the user limit.
        assert_eq!(
            check_deploy_quota(true, 2, 2, true, 3, 20),
            QuotaDecision::Allowed
        );
    }

    #[test]
    fn global_cap_always_applies() {
        assert_eq!(
            check_deploy_quota(true, 0, 2, true, 20, 20),
            QuotaDecision::GlobalCap(20)
        );
    }

    #[test]
    fn switch_off_blocks_everyone() {
        assert_eq!(
            check_deploy_quota(false, 0, 5, true, 0, 20),
            QuotaDecision::SwitchOff
        );
    }

    #[test]
    fn remaining_math() {
        assert_eq!(remaining_for_user(1, 2, false), 1);
        assert_eq!(remaining_for_user(3, 2, false), 0);
        assert_eq!(remaining_for_user(3, 2, true), u32::MAX);
    }
}
