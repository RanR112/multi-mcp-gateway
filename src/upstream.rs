//! Satu upstream MCP: koneksi (stdio / Streamable HTTP), discovery tool,
//! pemantauan kesehatan, dan reconnect otomatis dengan exponential backoff.
//!
//! Setiap upstream berjalan di task supervisor sendiri, sehingga kegagalan satu
//! upstream tidak memengaruhi upstream lain maupun gateway.

use std::{
    collections::HashMap,
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use rmcp::{
    ClientHandler, ClientLifecycleMode, ClientServiceExt, RoleClient,
    model::{ClientCapabilities, ClientConfig, Implementation, ProtocolVersion, Tool},
    service::{NotificationContext, Peer, RunningService},
    transport::{
        StreamableHttpClientTransport, TokioChildProcess,
        streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde::Serialize;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::{
    auth::ConnectorAuth,
    config::{GatewaySection, Protocol, TransportKind, UpstreamConfig, redact_url},
};

/// Variabel environment dasar yang diteruskan ke child stdio. Selain ini (dan yang
/// dideklarasikan eksplisit di `env` / `env_from`) environment gateway TIDAK diwariskan,
/// supaya token gateway dan upstream lain tidak bocor ke proses child.
const BASE_ENV: &[&str] = &[
    "PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "TMP", "TEMP", "SYSTEMROOT", "USERPROFILE",
    "APPDATA", "LOCALAPPDATA", "COMSPEC", "PATHEXT", "WINDIR",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    Disabled,
    Connecting,
    Connected,
    Failed,
}

struct Inner {
    health: Health,
    peer: Option<Peer<RoleClient>>,
    tools: Vec<Tool>,
    last_error: Option<String>,
    since: Instant,
    attempts: u32,
}

/// Status ringkas untuk observability (tidak berisi secret).
#[derive(Debug, Clone, Serialize)]
pub struct UpstreamStatus {
    pub id: String,
    pub name: String,
    pub transport: &'static str,
    pub state: Health,
    pub discovered_tools: usize,
    pub seconds_in_state: u64,
    pub failed_attempts: u32,
    pub last_error: Option<String>,
}

pub struct Upstream {
    pub cfg: UpstreamConfig,
    pub call_timeout: Duration,
    /// Kredensial dinamis (bearer literal / OAuth). `None` = kredensial dari env config.
    pub auth: Option<Arc<ConnectorAuth>>,
    inner: Mutex<Inner>,
    /// Dibangunkan saat upstream memberi tahu tool berubah, atau saat pemanggilan gagal.
    kick: Arc<Notify>,
    /// Nilai secret yang pernah dibaca, untuk disamarkan dari pesan error/log.
    secrets: Mutex<Vec<String>>,
}

impl Upstream {
    pub fn new(cfg: UpstreamConfig, gateway: &GatewaySection, auth: Option<Arc<ConnectorAuth>>) -> Arc<Self> {
        let call_timeout = Duration::from_secs(cfg.call_timeout_secs.unwrap_or(gateway.call_timeout_secs));
        let health = if cfg.enabled { Health::Connecting } else { Health::Disabled };
        Arc::new(Self {
            cfg,
            call_timeout,
            auth,
            inner: Mutex::new(Inner {
                health,
                peer: None,
                tools: vec![],
                last_error: None,
                since: Instant::now(),
                attempts: 0,
            }),
            kick: Arc::new(Notify::new()),
            secrets: Mutex::new(vec![]),
        })
    }

    pub fn id(&self) -> &str {
        &self.cfg.id
    }

    /// Peer siap pakai, atau `None` bila upstream sedang tidak tersambung.
    pub fn connected_peer(&self) -> Option<Peer<RoleClient>> {
        let g = self.inner.lock().unwrap();
        (g.health == Health::Connected).then(|| g.peer.clone()).flatten()
    }

    /// Tool hasil discovery, hanya bila upstream tersambung.
    pub fn discovered_tools(&self) -> Vec<Tool> {
        let g = self.inner.lock().unwrap();
        if g.health == Health::Connected { g.tools.clone() } else { vec![] }
    }

    pub fn status(&self) -> UpstreamStatus {
        let g = self.inner.lock().unwrap();
        UpstreamStatus {
            id: self.cfg.id.clone(),
            name: self.cfg.display_name().to_string(),
            transport: match self.cfg.transport {
                TransportKind::Stdio => "stdio",
                TransportKind::StreamableHttp => "streamable_http",
            },
            state: g.health,
            discovered_tools: g.tools.len(),
            seconds_in_state: g.since.elapsed().as_secs(),
            failed_attempts: g.attempts,
            last_error: g.last_error.clone(),
        }
    }

    /// Dipanggil router saat pemanggilan ke upstream gagal di level transport,
    /// supaya supervisor segera memeriksa kesehatan koneksi.
    pub fn report_failure(&self) {
        self.kick.notify_one();
    }

    /// Samarkan nilai secret yang diketahui dari sebuah teks.
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for s in self.secrets.lock().unwrap().iter() {
            if s.len() >= 4 {
                out = out.replace(s.as_str(), "***");
            }
        }
        out
    }

    fn remember_secret(&self, value: &str) {
        let mut g = self.secrets.lock().unwrap();
        if !g.iter().any(|s| s == value) {
            g.push(value.to_string());
        }
    }

    fn set_state(&self, health: Health, peer: Option<Peer<RoleClient>>, tools: Option<Vec<Tool>>, err: Option<String>) {
        let mut g = self.inner.lock().unwrap();
        let changed = g.health != health;
        match health {
            Health::Failed => g.attempts += 1,
            Health::Connected => g.attempts = 0,
            _ => {}
        }
        g.health = health;
        g.peer = peer;
        if let Some(t) = tools {
            g.tools = t;
        } else if health != Health::Connected {
            g.tools.clear();
        }
        if err.is_some() || health == Health::Connected {
            g.last_error = err;
        }
        if changed {
            g.since = Instant::now();
        }
    }

    // ------------------------------------------------------------------ koneksi

    async fn connect(&self) -> Result<RunningService<RoleClient, UpstreamClient>> {
        let handler = UpstreamClient { kick: self.kick.clone() };
        let mode = match self.cfg.protocol {
            Protocol::Auto => ClientLifecycleMode::Auto {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
                legacy_version: Some(ProtocolVersion::V_2025_11_25),
            },
            Protocol::Legacy => ClientLifecycleMode::Initialize,
        };

        match self.cfg.transport {
            TransportKind::Stdio => {
                let program = self.cfg.command.as_deref().context("command kosong")?;
                let mut cmd = tokio::process::Command::new(program);
                cmd.args(&self.cfg.args).env_clear().kill_on_drop(true);
                for key in BASE_ENV {
                    if let Ok(v) = std::env::var(key) {
                        cmd.env(key, v);
                    }
                }
                for (k, v) in &self.cfg.env {
                    cmd.env(k, v);
                }
                for (child_key, host_key) in &self.cfg.env_from {
                    let v = std::env::var(host_key)
                        .with_context(|| format!("env var '{host_key}' (untuk '{child_key}') belum diset"))?;
                    self.remember_secret(&v);
                    cmd.env(child_key, v);
                }
                if let Some(dir) = &self.cfg.cwd {
                    cmd.current_dir(dir);
                }
                // stderr child diteruskan ke stderr gateway agar muncul di log layanan.
                let (transport, _) = TokioChildProcess::builder(cmd)
                    .stderr(Stdio::inherit())
                    .spawn()
                    .with_context(|| format!("gagal menjalankan '{program}'"))?;
                handler
                    .serve_with_lifecycle(transport, mode)
                    .await
                    .map_err(|e| anyhow!("handshake stdio gagal: {e}"))
            }
            TransportKind::StreamableHttp => {
                let url = self.cfg.url.as_deref().context("url kosong")?;
                let mut tcfg = StreamableHttpClientTransportConfig::with_uri(url.to_string());
                if let Some(auth) = &self.auth {
                    if let Some(token) = auth.bearer().await? {
                        self.remember_secret(&token);
                        tcfg = tcfg.auth_header(token);
                    }
                } else if let Some(env_name) = &self.cfg.bearer_token_env {
                    let token = std::env::var(env_name)
                        .with_context(|| format!("env var '{env_name}' (bearer token) belum diset"))?;
                    self.remember_secret(&token);
                    tcfg = tcfg.auth_header(token);
                }
                let mut headers = HashMap::new();
                for (name, env_name) in &self.cfg.headers_from_env {
                    let value = std::env::var(env_name)
                        .with_context(|| format!("env var '{env_name}' (header {name}) belum diset"))?;
                    self.remember_secret(&value);
                    let mut hv = http::HeaderValue::from_str(&value)
                        .with_context(|| format!("nilai header '{name}' tidak valid"))?;
                    hv.set_sensitive(true);
                    headers.insert(http::HeaderName::from_bytes(name.as_bytes())?, hv);
                }
                if !headers.is_empty() {
                    tcfg = tcfg.custom_headers(headers);
                }
                let transport = StreamableHttpClientTransport::from_config(tcfg);
                handler
                    .serve_with_lifecycle(transport, mode)
                    .await
                    .map_err(|e| anyhow!("handshake HTTP ke {} gagal: {e}", redact_url(url)))
            }
        }
    }

    async fn discover(peer: &Peer<RoleClient>, has_tools: bool) -> Result<Vec<Tool>> {
        if !has_tools {
            return Ok(vec![]);
        }
        peer.list_all_tools().await.map_err(|e| anyhow!("discovery tool gagal: {e}"))
    }

    // --------------------------------------------------------------- supervisor

    /// Loop supervisor: connect → discovery → pantau → (putus) → backoff → ulangi.
    /// `on_change` dipanggil setiap katalog mungkin berubah.
    pub async fn run(
        self: Arc<Self>,
        gw: GatewaySection,
        on_change: Arc<dyn Fn() + Send + Sync>,
        shutdown: CancellationToken,
    ) {
        if !self.cfg.enabled {
            tracing::info!(upstream = %self.id(), "upstream dinonaktifkan di konfigurasi");
            return;
        }
        let min = Duration::from_secs(gw.reconnect_min_secs);
        let max = Duration::from_secs(gw.reconnect_max_secs);
        let connect_timeout = Duration::from_secs(gw.connect_timeout_secs);
        let mut backoff = min;

        while !shutdown.is_cancelled() {
            self.set_state(Health::Connecting, None, None, None);
            on_change();

            let attempt = tokio::time::timeout(connect_timeout, async {
                let service = self.connect().await?;
                let has_tools = service.peer_info().is_none_or(|i| i.capabilities.tools.is_some());
                let tools = Self::discover(service.peer(), has_tools).await?;
                anyhow::Ok((service, tools, has_tools))
            })
            .await;

            match attempt {
                Ok(Ok((mut service, tools, has_tools))) => {
                    backoff = min;
                    tracing::info!(upstream = %self.id(), tools = tools.len(), "upstream tersambung");
                    self.set_state(Health::Connected, Some(service.peer().clone()), Some(tools), None);
                    on_change();

                    let reason = self.monitor(&service, has_tools, &gw, &on_change, &shutdown).await;
                    if shutdown.is_cancelled() {
                        let _ = service.close().await;
                        break;
                    }
                    tracing::warn!(upstream = %self.id(), %reason, "upstream terputus, akan mencoba lagi");
                    self.set_state(Health::Failed, None, None, Some(reason));
                    let _ = service.close().await;
                    on_change();
                }
                Ok(Err(e)) => {
                    let msg = self.redact(&format!("{e:#}"));
                    tracing::warn!(upstream = %self.id(), error = %msg, retry_in = ?backoff, "gagal terhubung");
                    self.set_state(Health::Failed, None, None, Some(msg));
                    on_change();
                }
                Err(_) => {
                    let msg = format!("timeout koneksi/discovery setelah {}s", connect_timeout.as_secs());
                    tracing::warn!(upstream = %self.id(), retry_in = ?backoff, "{msg}");
                    self.set_state(Health::Failed, None, None, Some(msg));
                    on_change();
                }
            }

            tokio::select! {
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(max);
        }
        tracing::debug!(upstream = %self.id(), "supervisor berhenti");
    }

    /// Menunggu sampai koneksi putus / shutdown. Berjalan sebagai health check aktif:
    /// tiap interval (atau saat ada `tools/list_changed` / kegagalan pemanggilan) upstream
    /// di-probe dengan `tools/list`. Probe yang berhasil sekaligus me-refresh katalog.
    async fn monitor(
        &self,
        service: &RunningService<RoleClient, UpstreamClient>,
        has_tools: bool,
        gw: &GatewaySection,
        on_change: &Arc<dyn Fn() + Send + Sync>,
        shutdown: &CancellationToken,
    ) -> String {
        let peer = service.peer().clone();
        let mut tick = tokio::time::interval(Duration::from_secs(gw.health_check_interval_secs));
        tick.tick().await; // tick pertama langsung selesai; lewati
        let probe_timeout = Duration::from_secs(gw.connect_timeout_secs.clamp(2, 15));
        let mut failures = 0u32;

        loop {
            // `kicked` = ada alasan kuat curiga (pemanggilan gagal / daftar tool berubah).
            let kicked = tokio::select! {
                () = shutdown.cancelled() => return "shutdown".into(),
                _ = tick.tick() => false,
                () = self.kick.notified() => true,
            };
            if peer.is_transport_closed() || service.is_closed() {
                return "koneksi ke upstream terputus".into();
            }

            let result = tokio::time::timeout(probe_timeout, Self::discover(&peer, has_tools)).await;
            match result {
                Ok(Ok(tools)) => {
                    failures = 0;
                    if self.replace_tools(tools) {
                        on_change();
                    }
                }
                other => {
                    failures += 1;
                    let why = match other {
                        Ok(Err(e)) => self.redact(&format!("{e:#}")),
                        _ => format!("tidak merespons dalam {}s", probe_timeout.as_secs()),
                    };
                    tracing::warn!(upstream = %self.id(), failures, error = %why, "health check gagal");
                    // Pemanggilan yang baru saja gagal + probe gagal = anggap mati, tidak perlu menunggu.
                    if kicked || failures >= gw.health_check_max_failures {
                        return format!("health check gagal: {why}");
                    }
                }
            }
        }
    }

    /// Ganti daftar tool hasil discovery. Mengembalikan `true` bila isinya berubah.
    fn replace_tools(&self, tools: Vec<Tool>) -> bool {
        let mut g = self.inner.lock().unwrap();
        if g.tools == tools {
            return false;
        }
        g.tools = tools;
        true
    }
}

/// Handler sisi client untuk satu upstream. Hanya peduli pada `tools/list_changed`.
#[derive(Clone)]
struct UpstreamClient {
    kick: Arc<Notify>,
}

impl ClientHandler for UpstreamClient {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new("multi-mcp-gateway", env!("CARGO_PKG_VERSION")),
        )
    }

    async fn on_tool_list_changed(&self, _context: NotificationContext<RoleClient>) {
        self.kick.notify_one();
    }
}
