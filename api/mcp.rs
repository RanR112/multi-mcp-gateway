//! Adaptor Vercel Functions untuk Multi-MCP Gateway.
//!
//! Memakai ulang modul gateway yang sama (config/gateway/namespace/upstream), tetapi
//! dibungkus sebagai fungsi serverless:
//!   * mode stateless rmcp (tanpa sesi di memori) — setiap request berdiri sendiri;
//!   * Registry + supervisor upstream dibuat sekali per instance, lalu dipakai ulang
//!     oleh request berikutnya selama instance masih hangat;
//!   * sebelum melayani request MCP, handler menunggu koneksi/discovery upstream selesai
//!     (dibatasi MMG_READY_TIMEOUT_SECS) supaya katalog tool tidak kosong saat cold start.
//!
//! Satu fungsi melayani semuanya: UI (`/`), API dashboard (`/admin/api/*`), callback
//! OAuth (`/admin/oauth/callback`), health (`/healthz`), dan endpoint MCP (`/mcp`).
//! Konfigurasi ditanam dari `mmg.vercel.toml` saat build (atau path di env MMG_CONFIG).

#[path = "../src/admin.rs"]
mod admin;
#[path = "../src/auth.rs"]
mod auth;
#[path = "../src/claude.rs"]
mod claude;
#[path = "../src/config.rs"]
mod config;
#[path = "../src/gateway.rs"]
mod gateway;
#[path = "../src/namespace.rs"]
mod namespace;
#[path = "../src/oauth.rs"]
mod oauth;
#[path = "../src/store.rs"]
mod store;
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
use tower::ServiceBuilder;
use vercel_runtime::{Error, axum::VercelLayer};

use crate::{
    admin::{AdminState, api_router, callback_router, ui_index},
    config::Config,
    gateway::{Gateway, Registry},
    store::Store,
    upstream::Health,
};

#[derive(Clone)]
struct App {
    registry: Arc<Registry>,
    token: Arc<Vec<u8>>,
    ready_timeout: Duration,
    /// Tautan akun Claude yang endpoint path-nya boleh memakai token URL
    /// sebagai kredensial, bukan bearer global `/mcp`.
    claude_accounts: Arc<Vec<claude::ClaudeAccountLink>>,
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
    let claude_links = claude::load_account_links()?;
    let identity_secret = claude::load_identity_secret()?;
    claude::ensure_identity_for_links(&claude_links, identity_secret.as_deref())?;
    let identity_arc = claude::identity_arc(identity_secret);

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
    let store = Arc::new(Store::from_env());
    let persisted = store.load().await.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "gagal memuat state; mulai dari kosong");
        Default::default()
    });
    let registry = Registry::new(cfg.clone(), store.clone());
    registry.hydrate(persisted).await;
    let _supervisors = registry.start();

    // Stateless: legacy_session_mode = false (default) + respons JSON langsung.
    let mut http_cfg = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_cancellation_token(registry.shutdown_token().child_token())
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
        http_cfg.clone(),
    );

    let mut account_routes = Router::new();
    for link in &claude_links {
        let base = claude::account_path(&link.token);
        for suffix in ["", "/"] {
            let registry_for_account = registry.clone();
            let account_id = link.account_id.to_string();
            let secret_for_account = identity_arc.clone();
            let account_http_cfg = http_cfg.clone();
            let service = StreamableHttpService::new(
                move || {
                    Ok(Gateway::with_claude(
                        registry_for_account.clone(),
                        Some(account_id.clone()),
                        secret_for_account.clone(),
                    ))
                },
                LocalSessionManager::default().into(),
                account_http_cfg,
            );
            account_routes = account_routes.route_service(&format!("{base}{suffix}"), service);
        }
    }

    let ready_secs = std::env::var("MMG_READY_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(30);
    let token_bytes = token.into_bytes();
    let state = App {
        registry: registry.clone(),
        token: Arc::new(token_bytes.clone()),
        ready_timeout: Duration::from_secs(ready_secs),
        claude_accounts: Arc::new(claude_links),
    };

    // Rute akun Claude terdaftar eksplisit; fallback melayani `/mcp` dan `/mcp/`
    // (rewrite Vercel meneruskan path asli).
    let guarded = Router::new()
        .merge(account_routes)
        .fallback_service(mcp)
        .layer(middleware::from_fn_with_state(state.clone(), guard_mcp));

    let admin_state = AdminState::new(registry.clone(), store.clone(), token_bytes);

    Ok(Router::new()
        .route("/", get(ui_index))
        .route("/healthz", get(healthz))
        .route("/api/mcp/healthz", get(healthz))
        .with_state(state)
        .merge(api_router(admin_state.clone()))
        .merge(callback_router(admin_state))
        .merge(guarded))
}

/// Guard endpoint MCP:
/// 1. cek bearer token;
/// 2. sinkronkan state dari store bersama (connector/kredensial/izin dari instance lain);
/// 3. tunggu sebentar sampai tidak ada upstream yang masih `Connecting`.
async fn guard_mcp(State(app): State<App>, req: Request, next: Next) -> Response {
    // URL akun Claude membawa token rahasia unik di path; endpoint-nya
    // didaftarkan hanya untuk token yang cocok, jadi tidak perlu bearer global.
    if !claude::matches_account_path(req.uri().path(), &app.claude_accounts) {
        let presented = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        let ok = presented.is_some_and(|t| bool::from(t.as_bytes().ct_eq(app.token.as_slice())));
        if !ok {
            return (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")], "unauthorized")
                .into_response();
        }
    }
    if let Err(e) = app.registry.sync_from_store().await {
        tracing::warn!(error = %e, "gagal sinkronisasi state dari store");
    }
    let deadline = tokio::time::Instant::now() + app.ready_timeout;
    while app.registry.status().iter().any(|s| s.state == Health::Connecting)
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    next.run(req).await
}

async fn healthz(State(app): State<App>) -> impl IntoResponse {
    let status = app.registry.status();
    let connected = status.iter().filter(|s| s.state == Health::Connected).count();
    Json(json!({ "status": "ok", "upstreams_connected": connected, "upstreams_total": status.len() }))
}
