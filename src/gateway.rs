//! Registry (katalog gabungan + pemetaan route) dan `ServerHandler` yang menghadap Claude.
//!
//! Gateway adalah *MCP protocol proxy*: ia tidak meneruskan HTTP mentah, melainkan
//! menerima `tools/call` lewat sesi MCP Server, lalu memanggil upstream lewat sesi MCP
//! Client miliknya sendiri dan mengembalikan hasilnya.

use std::{
    borrow::Cow,
    collections::HashMap,
    sync::{Arc, RwLock},
    time::Instant,
};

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
    config::Config,
    namespace::{is_exposed, public_name},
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

pub struct Registry {
    cfg: Arc<Config>,
    upstreams: Vec<Arc<Upstream>>,
    catalog: RwLock<Arc<Catalog>>,
    status_tool_name: String,
}

impl Registry {
    pub fn new(cfg: Arc<Config>) -> Arc<Self> {
        let upstreams = cfg.upstreams.iter().map(|u| Upstream::new(u.clone(), &cfg.gateway)).collect();
        let status_tool_name = public_name("gateway", &cfg.gateway.separator, "status");
        let reg = Arc::new(Self {
            cfg,
            upstreams,
            catalog: RwLock::new(Arc::new(Catalog { tools: vec![], routes: HashMap::new() })),
            status_tool_name,
        });
        reg.rebuild();
        reg
    }

    /// Jalankan satu supervisor per upstream. Mengembalikan handle task-nya.
    pub fn start(self: &Arc<Self>, shutdown: &CancellationToken) -> Vec<tokio::task::JoinHandle<()>> {
        self.upstreams
            .iter()
            .map(|up| {
                let reg = Arc::clone(self);
                let on_change: Arc<dyn Fn() + Send + Sync> = Arc::new(move || reg.rebuild());
                tokio::spawn(Arc::clone(up).run(self.cfg.gateway.clone(), on_change, shutdown.clone()))
            })
            .collect()
    }

    pub fn catalog(&self) -> Arc<Catalog> {
        Arc::clone(&self.catalog.read().unwrap())
    }

    pub fn status(&self) -> Vec<UpstreamStatus> {
        self.upstreams.iter().map(|u| u.status()).collect()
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

        for up in &self.upstreams {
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
