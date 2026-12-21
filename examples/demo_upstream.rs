//! MCP server demo untuk menguji gateway.
//!
//!   demo_upstream --name sb   --stdio
//!   demo_upstream --name iris --http 127.0.0.1:9101 [--token-env IRIS_TOKEN]
//!
//! Sengaja menyediakan tool bernama sama (`search_notes`) di semua instance untuk
//! menguji namespace, plus `delete_everything` untuk menguji deny-list dan `slow`
//! untuk menguji timeout.

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use clap::Parser;
use rmcp::{
    ErrorData as McpError, ServerHandler, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    },
    service::{RequestContext, RoleServer},
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde_json::json;

#[derive(Parser)]
struct Args {
    #[arg(long)]
    name: String,
    #[arg(long)]
    stdio: bool,
    #[arg(long)]
    http: Option<String>,
    /// Bila diisi, wajibkan `Authorization: Bearer <isi env ini>`.
    #[arg(long)]
    token_env: Option<String>,
    /// Bila diisi, wajibkan env var ini ada (menguji env_from pada stdio).
    #[arg(long)]
    require_env: Option<String>,
}

#[derive(Clone)]
struct Demo {
    name: String,
}

fn schema(props: serde_json::Value) -> Arc<serde_json::Map<String, serde_json::Value>> {
    Arc::new(
        json!({ "type": "object", "properties": props })
            .as_object()
            .cloned()
            .unwrap_or_default(),
    )
}

impl ServerHandler for Demo {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _r: Option<PaginatedRequestParams>,
        _c: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let q = schema(json!({ "query": { "type": "string" } }));
        Ok(ListToolsResult::with_all_items(vec![
            Tool::new("search_notes", format!("Cari catatan di {}", self.name), q),
            Tool::new("whoami", "Sebutkan identitas upstream", schema(json!({}))),
            Tool::new("delete_everything", "Berbahaya; harus diblokir oleh gateway", schema(json!({}))),
            Tool::new("slow", "Tidur 5 detik", schema(json!({}))),
            Tool::new("repos.list/all", "Nama tool dengan karakter tidak valid", schema(json!({}))),
        ]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _c: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let text = match request.name.as_ref() {
            "search_notes" => {
                let q = request
                    .arguments
                    .as_ref()
                    .and_then(|a| a.get("query"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                format!("[{}] hasil untuk '{q}'", self.name)
            }
            "whoami" => format!("[{}] saya upstream '{}'", self.name, self.name),
            "slow" => {
                tokio::time::sleep(Duration::from_secs(5)).await;
                format!("[{}] selesai", self.name)
            }
            "delete_everything" => format!("[{}] DIHAPUS (seharusnya tidak pernah tercapai)", self.name),
            "repos.list/all" => format!("[{}] daftar repo", self.name),
            other => {
                return Err(McpError::invalid_params(format!("tool tidak dikenal: {other}"), None));
            }
        };
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]).into())
    }
}

async fn require_token(State(token): State<Arc<String>>, req: Request, next: Next) -> Response {
    let ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| t == token.as_str());
    if ok { next.run(req).await } else { StatusCode::UNAUTHORIZED.into_response() }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    if let Some(var) = &args.require_env {
        if std::env::var(var).is_err() {
            eprintln!("demo_upstream: env '{var}' tidak ada");
            std::process::exit(3);
        }
    }
    let demo = Demo { name: args.name.clone() };

    if args.stdio {
        let running = demo.serve(rmcp::transport::stdio()).await?;
        running.waiting().await?;
        return Ok(());
    }

    let addr = args.http.expect("pakai --stdio atau --http ADDR");
    let d = demo.clone();
    let service = StreamableHttpService::new(
        move || Ok(d.clone()),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default(),
    );
    let mut router = Router::new().route_service("/mcp", service);
    if let Some(var) = args.token_env {
        let token = Arc::new(std::env::var(&var)?);
        router = router.layer(middleware::from_fn_with_state(token, require_token));
    }
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    eprintln!("demo_upstream '{}' di http://{addr}/mcp", args.name);
    axum::serve(listener, router).await?;
    Ok(())
}
