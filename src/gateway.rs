//! Registry (katalog gabungan + pemetaan route) dan `ServerHandler` yang menghadap Claude.
//!
//! Gateway adalah *MCP protocol proxy*: ia tidak meneruskan HTTP mentah, melainkan
//! menerima `tools/call` lewat sesi MCP Server, lalu memanggil upstream lewat sesi MCP
//! Client miliknya sendiri dan mengembalikan hasilnya.

use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, RwLock},
    time::Instant,
};

use anyhow::{Result, bail};
use rmcp::{
    ErrorData as McpError, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
    },
    service::{RequestContext, RoleServer, ServiceError},
};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::{
    auth::ConnectorAuth,
    config::{Config, Protocol, TransportKind, UpstreamConfig},
    namespace::{is_exposed, public_name},
    store::{PersistedState, Store, StoredConnector},
    upstream::{Health, Upstream, UpstreamStatus},
};

pub struct Route {
    pub upstream: Arc<Upstream>,
    /// Nama tool asli di upstream.
    pub original: String,
}

/// Katalog tool publik hasil agregasi. Tidak berubah setelah dibuat (diganti utuh).
pub struct Catalog {
    pub tools: Vec<Tool>,
    pub routes: HashMap<String, Route>,
}

/// Bangun konfigurasi upstream dari connector yang disimpan di store.
pub fn upstream_config_from_record(rec: &StoredConnector) -> UpstreamConfig {
    UpstreamConfig {
        id: rec.id.clone(),
        name: Some(rec.name.clone()),
        enabled: true,
        transport: TransportKind::StreamableHttp,
        protocol: Protocol::Auto,
        prefix: None,
        command: None,
        args: vec![],
        cwd: None,
        env: BTreeMap::new(),
        env_from: BTreeMap::new(),
        url: Some(rec.url.clone()),
        bearer_token_env: None,
        bearer_token: None,
        headers_from_env: BTreeMap::new(),
        allow_insecure_http: false,
        allow_tools: vec![],
        deny_tools: vec![],
        call_timeout_secs: None,
    }
}

pub struct Registry {
    cfg: Arc<Config>,
    upstreams: RwLock<Vec<Arc<Upstream>>>,
    catalog: RwLock<Arc<Catalog>>,
    status_tool_name: String,
    shutdown: CancellationToken,
    cancels: Mutex<HashMap<String, CancellationToken>>,
    /// connector id -> (nama tool asli -> allow/ask/deny)
    permissions: RwLock<HashMap<String, BTreeMap<String, String>>>,
    store: Arc<Store>,
}

impl Registry {
    pub fn new(cfg: Arc<Config>, store: Arc<Store>) -> Arc<Self> {
        let upstreams = cfg
            .upstreams
            .iter()
            .map(|u| Upstream::new(u.clone(), &cfg.gateway, None))
            .collect();
        let status_tool_name = public_name("gateway", &cfg.gateway.separator, "status");
        let reg = Arc::new(Self {
            cfg,
            upstreams: RwLock::new(upstreams),
            catalog: RwLock::new(Arc::new(Catalog { tools: vec![], routes: HashMap::new() })),
            status_tool_name,
            shutdown: CancellationToken::new(),
            cancels: Mutex::new(HashMap::new()),
            permissions: RwLock::new(HashMap::new()),
            store,
        });
        reg.rebuild();
        reg
    }

    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    pub fn separator(&self) -> &str {
        &self.cfg.gateway.separator
    }

    /// Muat izin + connector dinamis dari state yang dipersistensikan.
    pub async fn hydrate(self: &Arc<Self>, state: PersistedState) {
        {
            let mut perms = self.permissions.write().unwrap();
            for c in &state.connectors {
                if !c.permissions.is_empty() {
                    perms.insert(c.id.clone(), c.permissions.clone());
                }
            }
            for (id, map) in &state.permissions {
                perms.insert(id.clone(), map.clone());
            }
        }
        for c in &state.connectors {
            let exists = self.upstreams.read().unwrap().iter().any(|u| u.id() == c.id);
            if exists {
                continue;
            }
            if let Err(e) = self.add_dynamic(c) {
                tracing::warn!(connector = %c.id, error = %e, "gagal memuat connector dari state");
            }
        }
    }

    /// Tambahkan connector dinamis dan langsung jalankan supervisornya.
    pub fn add_dynamic(self: &Arc<Self>, rec: &StoredConnector) -> Result<Arc<Upstream>> {
        if self.upstreams.read().unwrap().iter().any(|u| u.id() == rec.id) {
            bail!("connector '{}' sudah ada", rec.id);
        }
        let auth = ConnectorAuth::new(self.store.clone(), rec.id.clone(), rec.auth.clone());
        let ucfg = upstream_config_from_record(rec);
        let up = Upstream::new(ucfg, &self.cfg.gateway, Some(auth));
        self.upstreams.write().unwrap().push(up.clone());
        self.permissions
            .write()
            .unwrap()
            .entry(rec.id.clone())
            .or_insert_with(|| rec.permissions.clone());
        self.spawn_supervisor(up.clone());
        self.rebuild();
        Ok(up)
    }

    /// Tambahkan/ ganti upstream (dipakai setelah OAuth selesai).
    pub fn replace_dynamic(self: &Arc<Self>, rec: &StoredConnector) -> Result<()> {
        self.remove(&rec.id);
        self.add_dynamic(rec)?;
        Ok(())
    }

    pub fn remove(&self, id: &str) -> bool {
        if let Some(cancel) = self.cancels.lock().unwrap().remove(id) {
            cancel.cancel();
        }
        let mut ups = self.upstreams.write().unwrap();
        let before = ups.len();
        ups.retain(|u| u.id() != id);
        let removed = ups.len() != before;
        drop(ups);
        self.permissions.write().unwrap().remove(id);
        if removed {
            self.rebuild();
        }
        removed
    }

    /// Apakah connector berasal dari file konfigurasi (tidak bisa dihapus lewat UI).
    pub fn is_static(&self, id: &str) -> bool {
        self.cfg.upstreams.iter().any(|u| u.id == id)
    }

    pub fn upstream(&self, id: &str) -> Option<Arc<Upstream>> {
        self.upstreams
            .read()
            .unwrap()
            .iter()
            .find(|u| u.id() == id)
            .cloned()
    }

    pub fn upstream_ids(&self) -> Vec<String> {
        self.upstreams.read().unwrap().iter().map(|u| u.id().to_string()).collect()
    }

    /// Hentikan lalu jalankan ulang supervisor untuk satu upstream.
    pub fn restart(self: &Arc<Self>, id: &str) -> bool {
        let Some(up) = self.upstream(id) else { return false };
        if let Some(cancel) = self.cancels.lock().unwrap().remove(id) {
            cancel.cancel();
        }
        self.spawn_supervisor(up);
        true
    }

    /// Jalankan satu supervisor per upstream yang ada saat ini.
    pub fn start(self: &Arc<Self>) -> Vec<tokio::task::JoinHandle<()>> {
        let ups = self.upstreams.read().unwrap().clone();
        ups.into_iter().map(|up| self.spawn_supervisor(up)).collect()
    }

    fn spawn_supervisor(self: &Arc<Self>, up: Arc<Upstream>) -> tokio::task::JoinHandle<()> {
        let cancel = self.shutdown.child_token();
        self.cancels
            .lock()
            .unwrap()
            .insert(up.id().to_string(), cancel.clone());
        let reg = Arc::clone(self);
        let on_change: Arc<dyn Fn() + Send + Sync> = Arc::new(move || reg.rebuild());
        tokio::spawn(Arc::clone(&up).run(self.cfg.gateway.clone(), on_change, cancel))
    }

    pub fn catalog(&self) -> Arc<Catalog> {
        Arc::clone(&self.catalog.read().unwrap())
    }

    pub fn status(&self) -> Vec<UpstreamStatus> {
        self.upstreams.read().unwrap().iter().map(|u| u.status()).collect()
    }

    // ------------------------------------------------------------ izin tool

    /// Izin efektif untuk satu tool asli; default `allow`.
    pub fn permission(&self, connector_id: &str, tool: &str) -> String {
        self.permissions
            .read()
            .unwrap()
            .get(connector_id)
            .and_then(|m| m.get(tool))
            .cloned()
            .unwrap_or_else(|| "allow".to_string())
    }

    pub fn permissions_of(&self, connector_id: &str) -> BTreeMap<String, String> {
        self.permissions
            .read()
            .unwrap()
            .get(connector_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn set_permissions(&self, connector_id: &str, map: BTreeMap<String, String>) {
        self.permissions
            .write()
            .unwrap()
            .insert(connector_id.to_string(), map);
    }

    /// Tool asli yang ditemukan dari upstream (hanya bila tersambung).
    pub fn tools_of(&self, connector_id: &str) -> Vec<Tool> {
        self.upstream(connector_id)
            .map(|u| u.discovered_tools())
            .unwrap_or_default()
    }

    /// Cek & konsumsi persetujuan sekali pakai untuk tool berizin `ask`.
    pub async fn consume_approval(&self, connector_id: &str, tool: &str) -> bool {
        let key = format!("mmg:approve:{connector_id}:{tool}");
        self.store.take_flag(&key).await.unwrap_or(false)
    }

    /// Bangun ulang katalog dari upstream yang sedang tersambung. Tool dari upstream
    /// yang offline tidak diekspos, supaya tidak terlihat seolah siap dipanggil.
    pub fn rebuild(&self) {
        let sep = &self.cfg.gateway.separator;
        let mut tools = Vec::new();
        let mut routes: HashMap<String, Route> = HashMap::new();

        if self.cfg.gateway.status_tool {
            tools.push(self.status_tool());
        }

        for up in self.upstreams.read().unwrap().iter() {
            for tool in up.discovered_tools() {
                let original = tool.name.to_string();
                if !is_exposed(&up.cfg.allow_tools, &up.cfg.deny_tools, &original) {
                    continue;
                }
                let public = public_name(up.cfg.prefix(), sep, &original);
                if public == self.status_tool_name || routes.contains_key(&public) {
                    tracing::warn!(upstream = %up.id(), tool = %original, %public, "nama tool publik bentrok; tool dilewati");
                    continue;
                }
                let mut exposed = tool;
                exposed.name = Cow::Owned(public.clone());
                tools.push(exposed);
                routes.insert(public, Route { upstream: Arc::clone(up), original });
            }
        }

        tracing::debug!(tools = tools.len(), "katalog dibangun ulang");
        *self.catalog.write().unwrap() = Arc::new(Catalog { tools, routes });
    }

    fn status_tool(&self) -> Tool {
        let schema = json!({ "type": "object", "properties": {}, "additionalProperties": false });
        let schema = schema.as_object().cloned().unwrap_or_default();
        Tool::new(
            self.status_tool_name.clone(),
            "Status kesehatan gateway dan setiap upstream MCP (tersambung/gagal, jumlah tool, error terakhir). Tidak berisi rahasia.",
            Arc::new(schema),
        )
        .with_annotations(ToolAnnotations::new().read_only(true))
    }

    fn status_result(&self) -> CallToolResult {
        let status = self.status();
        let connected = status.iter().filter(|s| s.state == Health::Connected).count();
        let body = json!({
            "gateway": { "version": env!("CARGO_PKG_VERSION") },
            "upstreams_connected": connected,
            "upstreams_total": status.len(),
            "upstreams": status,
        });
        CallToolResult::success(vec![ContentBlock::text(
            serde_json::to_string_pretty(&body).unwrap_or_else(|_| "{}".into()),
        )])
    }
}

/// Handler per sesi klien. Murah di-clone; semua state ada di `Registry`.
#[derive(Clone)]
pub struct Gateway {
    registry: Arc<Registry>,
}

impl Gateway {
    pub fn new(registry: Arc<Registry>) -> Self {
        Self { registry }
    }
}

fn tool_error(text: impl Into<String>) -> CallToolResponse {
    CallToolResponse::Complete(CallToolResult::error(vec![ContentBlock::text(text.into())]))
}

impl ServerHandler for Gateway {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Multi-MCP Gateway: satu pintu masuk ke beberapa MCP server. Nama tool berawalan \
             ID server asal (mis. `sb__search_notes`). Panggil tool status gateway untuk melihat \
             kesehatan tiap upstream.",
        )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(self.registry.catalog().tools.clone()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let public = request.name.to_string();

        if public == self.registry.status_tool_name && self.registry.cfg.gateway.status_tool {
            return Ok(self.registry.status_result().into());
        }

        let catalog = self.registry.catalog();
        let Some(route) = catalog.routes.get(&public) else {
            // Tool tidak ada di katalog: tidak dikenal, atau upstream-nya sedang offline.
            return Err(McpError::invalid_params(
                format!("tool '{public}' tidak ditemukan atau upstream-nya sedang tidak tersedia"),
                None,
            ));
        };
        let upstream = &route.upstream;

        // Kebijakan izin per tool (diatur dari dashboard UI).
        match self.registry.permission(&upstream.cfg.id, &route.original).as_str() {
            "deny" => {
                tracing::info!(upstream = %upstream.id(), tool = %public, "ditolak kebijakan (deny)");
                return Ok(tool_error(format!(
                    "Tool '{public}' ditolak oleh kebijakan gateway (Always deny)."
                )));
            }
            "ask" => {
                if !self.registry.consume_approval(&upstream.cfg.id, &route.original).await {
                    tracing::info!(upstream = %upstream.id(), tool = %public, "menunggu persetujuan (ask)");
                    return Ok(tool_error(format!(
                        "Tool '{public}' menunggu persetujuan (Always ask). Buka dashboard MMG, pilih \
                         connector ini, lalu klik 'Setujui sekali' untuk mengizinkan panggilan berikutnya \
                         atau ubah izinnya menjadi Always allow."
                    )));
                }
            }
            _ => {}
        }

        let Some(peer) = upstream.connected_peer() else {
            return Ok(tool_error(format!(
                "Upstream '{}' sedang tidak tersambung. Coba lagi sebentar.",
                upstream.cfg.display_name()
            )));
        };

        // Teruskan apa adanya, hanya ganti nama tool. `_meta` dibuang karena token
        // progress dari klien tidak bermakna di sesi upstream.
        let mut params = request;
        params.name = Cow::Owned(route.original.clone());
        params.meta = None;

        let started = Instant::now();
        let outcome = tokio::select! {
            r = tokio::time::timeout(upstream.call_timeout, peer.call_tool_once(params)) => Some(r),
            () = context.ct.cancelled() => None,
        };
        let elapsed_ms = started.elapsed().as_millis();

        // Argumen sengaja tidak dicatat: bisa berisi data sensitif.
        match outcome {
            None => {
                tracing::info!(upstream = %upstream.id(), tool = %public, elapsed_ms, "dibatalkan klien");
                Err(McpError::internal_error("permintaan dibatalkan", None))
            }
            Some(Err(_)) => {
                tracing::warn!(upstream = %upstream.id(), tool = %public, elapsed_ms, "timeout");
                Ok(tool_error(format!(
                    "Upstream '{}' tidak merespons dalam {} detik.",
                    upstream.cfg.display_name(),
                    upstream.call_timeout.as_secs()
                )))
            }
            Some(Ok(Ok(response))) => {
                tracing::info!(upstream = %upstream.id(), tool = %public, elapsed_ms, "ok");
                Ok(response)
            }
            // Error protokol dari upstream (mis. invalid params) diteruskan apa adanya.
            Some(Ok(Err(ServiceError::McpError(e)))) => {
                tracing::info!(upstream = %upstream.id(), tool = %public, elapsed_ms, code = ?e.code, "error protokol dari upstream");
                Err(e)
            }
            Some(Ok(Err(other))) => {
                upstream.report_failure();
                let msg = upstream.redact(&other.to_string());
                tracing::warn!(upstream = %upstream.id(), tool = %public, elapsed_ms, error = %msg, "pemanggilan gagal");
                Ok(tool_error(format!(
                    "Gagal memanggil upstream '{}': {msg}",
                    upstream.cfg.display_name()
                )))
            }
        }
    }
}
