//! CLI kecil untuk debugging gateway (atau MCP server HTTP apa pun).
//!
//!   mcp_cli <url> <token|-> list
//!   mcp_cli <url> <token|-> call <tool> '<json-args>'

use rmcp::{
    ClientLifecycleMode, ClientServiceExt,
    model::{CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 3 {
        eprintln!("pakai: mcp_cli <url> <token|-> list | call <tool> '<json-args>'");
        std::process::exit(2);
    }
    let mut cfg = StreamableHttpClientTransportConfig::with_uri(a[0].clone());
    if a[1] != "-" {
        cfg = cfg.auth_header(a[1].clone());
    }
    let client = ClientConfig::new(ClientCapabilities::default(), Implementation::new("mcp-cli", "0.1.0"))
        .serve_with_lifecycle(StreamableHttpClientTransport::from_config(cfg), ClientLifecycleMode::Initialize)
        .await?;
    match a[2].as_str() {
        "list" => {
            for t in client.list_all_tools().await? {
                println!("{}", t.name);
            }
        }
        "call" => {
            let mut p = CallToolRequestParams::new(a[3].clone());
            if let Some(raw) = a.get(4) {
                p = p.with_arguments(serde_json::from_str::<serde_json::Value>(raw)?.as_object().cloned().unwrap_or_default());
            }
            println!("{}", serde_json::to_string_pretty(&client.call_tool(p).await?)?);
        }
        other => anyhow::bail!("perintah tidak dikenal: {other}"),
    }
    client.cancel().await?;
    Ok(())
}
