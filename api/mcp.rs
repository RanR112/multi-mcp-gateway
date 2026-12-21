//! Adaptor Vercel Functions untuk Multi-MCP Gateway.
//!
//! Memakai ulang modul gateway yang sama (config/gateway/namespace/upstream), tetapi
//! dibungkus sebagai fungsi serverless:
//!   * mode stateless rmcp (tanpa sesi di memori) — setiap request berdiri sendiri;
//!   * Registry + supervisor upstream dibuat sekali per instance, lalu dipakai ulang
//!     oleh request berikutnya selama instance masih hangat;
//!   * sebelum melayani request, handler menunggu koneksi/discovery upstream selesai
//!     (dibatasi MMG_READY_TIMEOUT_SECS) supaya katalog tool tidak kosong saat cold start.
//!
//! Konfigurasi ditanam dari `mmg.vercel.toml` saat build (atau path di env MMG_CONFIG).

#[path = "../src/config.rs"]
mod config;
#[path = "../src/gateway.rs"]
mod gateway;
#[path = "../src/namespace.rs"]
mod namespace;
#[path = "../src/upstream.rs"]
mod upstream;

use std::{path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, bail};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio_util::sync::CancellationToken;
use tower::ServiceBuilder;
use vercel_runtime::{Error, axum::VercelLayer};

use crate::{
    config::Config,
    gateway::{Gateway, Registry},
    upstream::Health,
};

#[derive(Clone)]
struct App {
    registry: Arc<Registry>,
    token: Arc<Vec<u8>>,
    ready_timeout: Duration,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,rmcp=warn".into()),
        )
        .without_time()
        .init();

    // Jika startup gagal (env/config salah), jangan crash: layani pesan diagnosa supaya
    // penyebabnya terlihat dari curl, bukan hanya FUNCTION_INVOCATION_FAILED.
    let app = match build_app().await {
        Ok(app) => app,
        Err(e) => {
            let msg = format!("{e:#}");
            tracing::error!(error = %msg, "startup gagal");
            Router::new().fallback(move || {
                let msg = msg.clone();
                async move { (StatusCode::SERVICE_UNAVAILABLE, format!("MMG startup gagal: {msg}\n")) }
            })
        }
    };
    let service = ServiceBuilder::new().layer(VercelLayer::new()).service(app);
    vercel_runtime::run(service).await
}

async fn build_app() -> anyhow::Result<Router> {
    // Config ditanam ke dalam binary (tidak perlu includeFiles di vercel.json).
    // MMG_CONFIG boleh dipakai untuk menimpa dengan file lain.
    let path = match std::env::var("MMG_CONFIG") {
        Ok(p) => PathBuf::from(p),
        Err(_) => {
            let p = std::env::temp_dir().join("mmg.vercel.toml");
            std::fs::write(&p, include_str!("../mmg.vercel.toml")).context("gagal menulis config sementara")?;
            p
        }
    };
    let cfg = Arc::new(Config::load(&path)?);

    let env_name = cfg
        .server
        .auth_token_env
        .clone()
        .context("server.auth_token_env wajib diisi di deployment Vercel")?;
    let token = std::env::var(&env_name)
        .with_context(|| format!("env var '{env_name}' belum diset di Vercel (Project Settings > Environment Variables)"))?;
    if token.len() < 16 {
        bail!("token di env '{env_name}' terlalu pendek (minimal 16 karakter)");
    }

    // Registry hidup selama instance hidup; tidak pernah di-cancel.
    let shutdown = CancellationToken::new();
    let registry = Registry::new(cfg.clone());
    let _supervisors = registry.start(&shutdown);

    // Stateless: legacy_session_mode = false (default) + respons JSON langsung.
    let mut http_cfg = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_cancellation_token(shutdown.child_token())
        .with_max_request_body_bytes(cfg.server.max_request_body_bytes);
    if !cfg.server.allowed_hosts.is_empty() {
        http_cfg = http_cfg.with_allowed_hosts(cfg.server.allowed_hosts.clone());
    }
    if !cfg.server.allowed_origins.is_empty() {
        http_cfg = http_cfg.with_allowed_origins(cfg.server.allowed_origins.clone());
    }

    let reg_for_service = registry.clone();
    let mcp = StreamableHttpService::new(
        move || Ok(Gateway::new(reg_for_service.clone())),
        LocalSessionManager::default().into(),
        http_cfg,
    );

    let ready_secs = std::env::var("MMG_READY_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(10);
    let state = App {
        registry,
        token: Arc::new(token.into_bytes()),
        ready_timeout: Duration::from_secs(ready_secs),
    };

    // Rewrite di vercel.json mengarahkan /mcp, /mcp/ dan /healthz ke fungsi ini, jadi
    // semua path selain /healthz dianggap endpoint MCP.
    let guarded = Router::new()
        .fallback_service(mcp)
        .layer(middleware::from_fn_with_state(state.clone(), wait_ready))
        .layer(middleware::from_fn_with_state(state.clone(), require_bearer));

    Ok(Router::new()
        .route("/healthz", get(healthz))
        .route("/api/mcp/healthz", get(healthz))
        .with_state(state)
        .merge(guarded))
}

async fn require_bearer(State(app): State<App>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let ok = presented.is_some_and(|t| bool::from(t.as_bytes().ct_eq(app.token.as_slice())));
    if ok {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")], "unauthorized").into_response()
    }
}

/// Tunggu sampai tidak ada upstream yang masih `Connecting` (atau timeout).
async fn wait_ready(State(app): State<App>, req: Request, next: Next) -> Response {
    let deadline = tokio::time::Instant::now() + app.ready_timeout;
    while app.registry.status().iter().any(|s| s.state == Health::Connecting)
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    next.run(req).await
}

async fn healthz(State(app): State<App>) -> impl IntoResponse {
    let status = app.registry.status();
    let connected = status.iter().filter(|s| s.state == Health::Connected).count();
    Json(json!({ "status": "ok", "upstreams_connected": connected, "upstreams_total": status.len() }))
}
