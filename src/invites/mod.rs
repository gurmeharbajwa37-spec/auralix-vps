//! Invite tracking and rewards. Joins are credited by diffing guild invite
//! use-counts; rewards are role tiers granted at invite thresholds.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::errors::{AuralixError, Result};

/// One credited join.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct InviteJoin {
    /// Guild id.
    pub guild_id: String,
    /// Who invited.
    pub inviter_id: String,
    /// Who joined.
    pub invitee_id: String,
    /// Join ts.
    pub joined_at: i64,
    /// Leave ts (null while active).
    pub left_at: Option<i64>,
    /// Active flag.
    pub active: i64,
    /// Whether the reward was granted.
    pub rewarded: i64,
}

/// Record a credited join.
pub async fn credit_join(
    pool: &SqlitePool,
    guild_id: u64,
    inviter_id: u64,
    invitee_id: u64,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO invites (guild_id, inviter_id, invitee_id, joined_at, active) VALUES (?, ?, ?, ?, 1)
         ON CONFLICT(guild_id, invitee_id) DO UPDATE SET joined_at = excluded.joined_at, active = 1, left_at = NULL",
    )
    .bind(guild_id.to_string())
    .bind(inviter_id.to_string())
    .bind(invitee_id.to_string())
    .bind(Utc::now().timestamp())
    .execute(pool)
    .await?;
    Ok(())
}

/// Record a leave (keeps history, marks inactive).
pub async fn mark_left(pool: &SqlitePool, guild_id: u64, invitee_id: u64) -> Result<()> {
    sqlx::query("UPDATE invites SET active = 0, left_at = ? WHERE guild_id = ? AND invitee_id = ?")
        .bind(Utc::now().timestamp())
        .bind(guild_id.to_string())
        .bind(invitee_id.to_string())
        .execute(pool)
        .await?;
    Ok(())
}

/// Active (non-left) invite count for a user.
pub async fn active_count(pool: &SqlitePool, guild_id: u64, inviter_id: u64) -> Result<i64> {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM invites WHERE guild_id = ? AND inviter_id = ? AND active = 1",
    )
    .bind(guild_id.to_string())
    .bind(inviter_id.to_string())
    .fetch_one(pool)
    .await?;
    Ok(n)
}

/// Total (historical) invites for a user.
pub async fn total_count(pool: &SqlitePool, guild_id: u64, inviter_id: u64) -> Result<i64> {
    let (n,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM invites WHERE guild_id = ? AND inviter_id = ?")
            .bind(guild_id.to_string())
            .bind(inviter_id.to_string())
            .fetch_one(pool)
            .await?;
    Ok(n)
}

/// Leaderboard rows (invitee-count desc).
pub async fn leaderboard(
    pool: &SqlitePool,
    guild_id: u64,
    limit: i64,
) -> Result<Vec<(String, i64)>> {
    let rows = sqlx::query_as::<_, (String, i64)>(
        "SELECT inviter_id, COUNT(*) FROM invites WHERE guild_id = ? GROUP BY inviter_id ORDER BY COUNT(*) DESC LIMIT ?",
    )
    .bind(guild_id.to_string())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Determine which invite code was used by diffing use-counts.
///
/// `before` and `after` map invite code -> use count. The credited code is
/// the one whose count increased. Pure function: fully unit tested.
pub fn detect_used_code(before: &[(String, i64)], after: &[(String, i64)]) -> Option<String> {
    let mut best: Option<(String, i64, bool)> = None;
    for (code, uses_after) in after {
        let uses_before = before
            .iter()
            .find(|(c, _)| c == code)
            .map(|(_, u)| *u)
            .unwrap_or(0);
        let delta = uses_after - uses_before;
        if delta <= 0 {
            continue;
        }
        let is_new = !before.iter().any(|(c, _)| c == code);
        let better = match &best {
            None => true,
            Some((_, d, new)) => delta > *d || (delta == *d && is_new && !*new),
        };
        if better {
            best = Some((code.clone(), delta, is_new));
        }
    }
    best.map(|(c, _, _)| c)
}

/// Invite reward tier.
#[derive(Debug, Clone, sqlx::FromRow, Serialize, Deserialize)]
pub struct InviteReward {
    /// Row id.
    pub id: i64,
    /// Guild.
    pub guild_id: Option<String>,
    /// Role granted.
    pub role_id: String,
    /// Invites needed.
    pub invites_needed: i64,
    /// Display title.
    pub title: String,
    /// Enabled flag.
    pub enabled: i64,
    /// Created ts.
    pub created_at: i64,
}

/// List reward tiers for a guild.
pub async fn list_rewards(pool: &SqlitePool, guild_id: u64) -> Result<Vec<InviteReward>> {
    let rows = sqlx::query_as::<_, InviteReward>(
        "SELECT id, guild_id, role_id, invites_needed, title, enabled, created_at
         FROM invite_rewards WHERE guild_id = ? ORDER BY invites_needed",
    )
    .bind(guild_id.to_string())
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Add a reward tier.
pub async fn add_reward(
    pool: &SqlitePool,
    guild_id: u64,
    role_id: u64,
    invites_needed: i64,
    title: &str,
) -> Result<i64> {
    if invites_needed < 1 {
        return Err(AuralixError::validation("invites needed must be >= 1"));
    }
    let res = sqlx::query(
        "INSERT INTO invite_rewards (guild_id, role_id, invites_needed, title, enabled, created_at) VALUES (?, ?, ?, ?, 1, ?)",
    )
    .bind(guild_id.to_string())
    .bind(role_id.to_string())
    .bind(invites_needed)
    .bind(title)
    .bind(Utc::now().timestamp())
    .execute(pool)
    .await?;
    Ok(res.last_insert_rowid())
}

/// Edit a reward tier.
pub async fn edit_reward(
    pool: &SqlitePool,
    guild_id: u64,
    id: i64,
    role_id: u64,
    invites_needed: i64,
) -> Result<bool> {
    let res = sqlx::query(
        "UPDATE invite_rewards SET role_id = ?, invites_needed = ? WHERE id = ? AND guild_id = ?",
    )
    .bind(role_id.to_string())
    .bind(invites_needed)
    .bind(id)
    .bind(guild_id.to_string())
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Toggle a reward tier.
pub async fn toggle_reward(pool: &SqlitePool, guild_id: u64, id: i64) -> Result<Option<bool>> {
    let row = sqlx::query_as::<_, (i64,)>(
        "SELECT enabled FROM invite_rewards WHERE id = ? AND guild_id = ?",
    )
    .bind(id)
    .bind(guild_id.to_string())
    .fetch_optional(pool)
    .await?;
    let Some((enabled,)) = row else {
        return Ok(None);
    };
    let new_state = enabled == 0;
    sqlx::query("UPDATE invite_rewards SET enabled = ? WHERE id = ?")
        .bind(new_state as i64)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(Some(new_state))
}

/// Remove a reward tier.
pub async fn remove_reward(pool: &SqlitePool, guild_id: u64, id: i64) -> Result<bool> {
    let res = sqlx::query("DELETE FROM invite_rewards WHERE id = ? AND guild_id = ?")
        .bind(id)
        .bind(guild_id.to_string())
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

/// Which tiers a user qualifies for at `count` invites (enabled only, highest first).
pub fn qualifying_tiers(rewards: &[InviteReward], count: i64) -> Vec<&InviteReward> {
    let mut tiers: Vec<&InviteReward> = rewards
        .iter()
        .filter(|r| r.enabled != 0 && count >= r.invites_needed)
        .collect();
    tiers.sort_by_key(|r| std::cmp::Reverse(r.invites_needed));
    tiers
}

/// Reward math: roles to grant and revoke for a user at `count` invites.
pub fn reward_delta(rewards: &[InviteReward], count: i64) -> (Vec<u64>, Vec<u64>) {
    let qualifying = qualifying_tiers(rewards, count);
    let grant: Vec<u64> = qualifying
        .iter()
        .filter_map(|r| r.role_id.parse::<u64>().ok())
        .collect();
    let grant_set: std::collections::HashSet<u64> = grant.iter().copied().collect();
    let revoke: Vec<u64> = rewards
        .iter()
        .filter(|r| r.enabled != 0)
        .filter_map(|r| r.role_id.parse::<u64>().ok())
        .filter(|id| !grant_set.contains(id))
        .collect();
    (grant, revoke)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reward(id: i64, needed: i64, enabled: bool) -> InviteReward {
        InviteReward {
            id,
            guild_id: Some("1".into()),
            role_id: format!("{id}00"),
            invites_needed: needed,
            title: format!("tier-{id}"),
            enabled: enabled as i64,
            created_at: 0,
        }
    }

    #[test]
    fn detects_used_invite_code() {
        let before = vec![("abc".to_string(), 3), ("def".to_string(), 7)];
        let after = vec![("abc".to_string(), 3), ("def".to_string(), 8)];
        assert_eq!(detect_used_code(&before, &after), Some("def".into()));
        // New invite created and used immediately.
        let after2 = vec![
            ("abc".to_string(), 3),
            ("def".to_string(), 8),
            ("ghi".to_string(), 1),
        ];
        assert_eq!(detect_used_code(&before, &after2), Some("ghi".into()));
        // No change.
        assert_eq!(detect_used_code(&before, &before), None);
        // Largest delta wins.
        let after3 = vec![("abc".to_string(), 6), ("def".to_string(), 9)];
        assert_eq!(detect_used_code(&before, &after3), Some("abc".into()));
    }

    #[test]
    fn qualifying_tiers_ordered() {
        let rewards = vec![reward(1, 5, true), reward(2, 10, true), reward(3, 2, false)];
        let tiers = qualifying_tiers(&rewards, 10);
        assert_eq!(tiers.len(), 2);
        assert_eq!(tiers[0].id, 2);
        // Disabled tiers never qualify.
        assert!(qualifying_tiers(&rewards, 100).iter().all(|t| t.id != 3));
    }

    #[test]
    fn reward_delta_grants_and_revokes() {
        let rewards = vec![reward(1, 5, true), reward(2, 10, true)];
        let (grant, revoke) = reward_delta(&rewards, 12);
        assert_eq!(grant, vec![200, 100]);
        assert!(revoke.is_empty());
        let (grant2, revoke2) = reward_delta(&rewards, 6);
        assert_eq!(grant2, vec![100]);
        assert_eq!(revoke2, vec![200]);
    }

    #[tokio::test]
    async fn join_counting() {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        let p = db.pool();
        credit_join(p, 7, 100, 200).await.unwrap();
        credit_join(p, 7, 100, 201).await.unwrap();
        credit_join(p, 7, 100, 200).await.unwrap(); // rejoin same invitee
        assert_eq!(active_count(p, 7, 100).await.unwrap(), 2);
        assert_eq!(total_count(p, 7, 100).await.unwrap(), 2);
        mark_left(p, 7, 201).await.unwrap();
        assert_eq!(active_count(p, 7, 100).await.unwrap(), 1);
        let lb = leaderboard(p, 7, 10).await.unwrap();
        assert_eq!(lb[0], ("100".to_string(), 2));
    }

    #[tokio::test]
    async fn reward_crud() {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        let p = db.pool();
        let id = add_reward(p, 7, 555, 10, "VIP").await.unwrap();
        assert!(add_reward(p, 7, 555, 0, "bad").await.is_err());
        assert!(edit_reward(p, 7, id, 556, 15).await.unwrap());
        assert_eq!(toggle_reward(p, 7, id).await.unwrap(), Some(false));
        assert_eq!(toggle_reward(p, 7, id).await.unwrap(), Some(true));
        assert_eq!(toggle_reward(p, 7, 999).await.unwrap(), None);
        assert!(remove_reward(p, 7, id).await.unwrap());
        assert!(!remove_reward(p, 7, id).await.unwrap());
    }
}
