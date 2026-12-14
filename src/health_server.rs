//! Optional internal health/metrics endpoint. Off by default and bound to
//! localhost only. Exposes liveness, DB ping and fleet counters.

use std::sync::Arc;

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};

use crate::commands::Data;

/// Serve the health endpoint until the task is cancelled (process exit).
pub async fn serve(data: Arc<Data>) {
    let bind = data.config.health_bind.clone();
    let app = Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .with_state(data);
    let listener = match tokio::net::TcpListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(target: "health", "failed to bind {bind}: {e}");
            return;
        }
    };
    tracing::info!(target: "health", "listening on {bind}");
    let _ = axum::serve(listener, app).await;
}

/// Liveness + DB probe.
async fn health(State(data): State<Arc<Data>>) -> Json<serde_json::Value> {
    let db_ok = data.db.health().await.map(|h| h.ping_ok).unwrap_or(false);
    Json(serde_json::json!({
        "status": if db_ok { "ok" } else { "degraded" },
        "db": db_ok,
        "uptime_s": (chrono::Utc::now() - data.started_at).num_seconds(),
    }))
}

/// Fleet metrics snapshot.
async fn metrics(State(data): State<Arc<Data>>) -> Json<serde_json::Value> {
    let total = crate::vps::repo::count_active_global(data.db.pool())
        .await
        .unwrap_or(0);
    let running = crate::vps::repo::count_running(data.db.pool())
        .await
        .unwrap_or(0);
    Json(serde_json::json!({
        "vps_total": total,
        "vps_running": running,
        "uptime_s": (chrono::Utc::now() - data.started_at).num_seconds(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn serves_health_json() {
        let db = crate::db::Db::connect_in_memory().await.unwrap();
        db.migrate().await.unwrap();
        std::env::set_var("DISCORD_TOKEN", "test-token-1234567890");
        let cfg = Arc::new(crate::config::Config::from_env().unwrap());
        let mut reg = crate::runtime::RuntimeRegistry::new();
        reg.register("local", Arc::new(crate::runtime::mock::MockRuntime::new()));
        let data = Arc::new(crate::commands::Data {
            config: cfg,
            db,
            runtimes: Arc::new(reg),
            redactor: Arc::new(crate::security::redaction::Redactor::new()),
            started_at: chrono::Utc::now(),
            prefixes: Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
            card_authors: Arc::new(dashmap::DashMap::new()),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/health", get(health)).with_state(data);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let body = reqwest::get(format!("http://{addr}/health"))
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["db"], true);
    }
}
