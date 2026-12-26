mod admin;
mod auth;
mod claude;
mod config;
mod gateway;
mod namespace;
mod oauth;
mod store;
mod upstream;

use std::{path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use clap::Parser;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::json;
use subtle::ConstantTimeEq;

use crate::{
    admin::{AdminState, api_router, callback_router, ui_index},
    config::Config,
    gateway::{Gateway, Registry},
    store::Store,
    upstream::Health,
};

#[derive(Parser, Debug)]
#[command(name = "multi-mcp-gateway", version, about = "Satu endpoint MCP untuk banyak upstream MCP server")]
struct Cli {
    /// Path file konfigurasi TOML.
    #[arg(short, long, env = "MMG_CONFIG", default_value = "mmg.toml")]
    config: PathBuf,
    /// Validasi konfigurasi lalu keluar.
    #[arg(long)]
    check: bool,
    /// Cetak empat URL connector Claude 1-4 (memakai MMG_CLAUDE_LINK_SECRET).
    #[arg(long, value_name = "BASE_URL")]
    claude_urls: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,rmcp=warn".into()),
        )
        .init();

    let cli = Cli::parse();
    let cfg = Arc::new(Config::load(&cli.config)?);

    if cli.check {
        println!(
            "Konfigurasi OK: {} upstream ({} aktif).",
            cfg.upstreams.len(),
            cfg.upstreams.iter().filter(|u| u.enabled).count()
        );
        return Ok(());
    }

    let claude_links = claude::load_account_links()?;
    if let Some(base_url) = cli.claude_urls.as_deref() {
        if claude_links.is_empty() {
            bail!(
                "env '{}' belum diset; tidak ada URL akun Claude yang bisa dibuat",
                claude::LINK_SECRET_ENV
            );
        }
        for link in &claude_links {
            println!(
                "Claude {}: {}",
                link.slot,
                claude::public_url(base_url, &link.token)
            );
        }
        return Ok(());
    }
    let identity_secret = claude::load_identity_secret()?;
    claude::ensure_identity_for_links(&claude_links, identity_secret.as_deref())?;
    let identity_arc = claude::identity_arc(identity_secret);

    // Token autentikasi klien (Claude, dashboard, dsb.). Dibaca sekali dari env; tidak pernah dicatat.
    let auth_token: Option<Arc<Vec<u8>>> = match &cfg.server.auth_token_env {
        Some(name) => {
            let token = std::env::var(name)
                .with_context(|| format!("env var '{name}' (server.auth_token_env) belum diset"))?;
            if token.len() < 16 {
                bail!("token di env '{name}' terlalu pendek (minimal 16 karakter; disarankan 32+ acak)");
            }
            Some(Arc::new(token.into_bytes()))
        }
        None => {
            tracing::warn!("server berjalan TANPA autentikasi (hanya aman di loopback); dashboard UI nonaktif");
            None
        }
    };

    // State dinamis: connector tambahan, izin tool, sesi OAuth.
    let store = Arc::new(Store::from_env());
    let persisted = store.load().await.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "gagal memuat state; mulai dari kosong");
        Default::default()
    });
    let registry = Registry::new(cfg.clone(), store.clone());
    registry.hydrate(persisted).await;

    let shutdown = registry.shutdown_token();
    let supervisors = registry.start();

    // Sisi server MCP untuk Claude.
    let mut http_cfg = StreamableHttpServerConfig::default()
        .with_cancellation_token(shutdown.child_token())
        .with_max_request_body_bytes(cfg.server.max_request_body_bytes);
    if !cfg.server.allowed_hosts.is_empty() {
        http_cfg = http_cfg.with_allowed_hosts(cfg.server.allowed_hosts.clone());
    } else if !cfg.server.listen.parse::<std::net::SocketAddr>()?.ip().is_loopback() {
        tracing::warn!(
            "server.allowed_hosts kosong: hanya Host loopback yang diterima. \
             Isi dengan domain publik gateway agar permintaan dari internet lolos."
        );
    }
    if !cfg.server.allowed_origins.is_empty() {
        http_cfg = http_cfg.with_allowed_origins(cfg.server.allowed_origins.clone());
    }

    let make_service = || {
        let registry = registry.clone();
        StreamableHttpService::new(
            move || Ok(Gateway::new(registry.clone())),
            LocalSessionManager::default().into(),
            http_cfg.clone(),
        )
    };

    // Endpoint didaftarkan dengan dan tanpa trailing slash (/mcp dan /mcp/).
    let path = cfg.server.path.trim_end_matches('/').to_string();
    let mut mcp = Router::new()
        .route_service(&path, make_service())
        .route_service(&format!("{path}/"), make_service());
    if let Some(token) = auth_token.clone() {
        mcp = mcp.layer(middleware::from_fn_with_state(token, require_bearer));
    }

    // Empat endpoint akun Claude: URL unik per slot adalah kredensial konektornya,
    // jadi jalur ini tidak memakai bearer global /mcp dan tidak diberitakan tokennya.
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
    if !claude_links.is_empty() {
        tracing::info!(accounts = claude_links.len(), "endpoint akun Claude aktif");
    }

    let mut app = Router::new()
        .route("/", get(ui_index))
        .route("/healthz", get(healthz))
        .with_state(registry.clone())
        .merge(mcp)
        .merge(account_routes);

    // Dashboard hanya aktif bila bearer token dikonfigurasi.
    if let Some(token) = auth_token {
        let state = AdminState::new(registry.clone(), store.clone(), token.to_vec());
        app = app.merge(api_router(state.clone())).merge(callback_router(state));
    }

    let listener = tokio::net::TcpListener::bind(&cfg.server.listen)
        .await
        .with_context(|| format!("gagal bind {}", cfg.server.listen))?;
    tracing::info!(listen = %cfg.server.listen, path = %path, upstreams = cfg.upstreams.len(), "gateway siap");

    let signal_token = shutdown.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            wait_for_signal().await;
            tracing::info!("sinyal berhenti diterima, mematikan gateway");
            signal_token.cancel();
        })
        .await?;

    shutdown.cancel();
    for handle in supervisors {
        let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
    }
    Ok(())
}

/// Middleware bearer token dengan perbandingan waktu-konstan.
async fn require_bearer(State(token): State<Arc<Vec<u8>>>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let ok = presented.is_some_and(|t| bool::from(t.as_bytes().ct_eq(token.as_slice())));
    if ok {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")], "unauthorized").into_response()
    }
}

/// Health check untuk load balancer / uptime monitor. Tidak membocorkan detail upstream.
async fn healthz(State(registry): State<Arc<Registry>>) -> impl IntoResponse {
    let status = registry.status();
    let connected = status.iter().filter(|s| s.state == Health::Connected).count();
    Json(json!({ "status": "ok", "upstreams_connected": connected, "upstreams_total": status.len() }))
}

async fn wait_for_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("gagal memasang handler SIGTERM");
        tokio::select! { () = ctrl_c => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    ctrl_c.await;
}
