//! Klien uji end-to-end yang berperan sebagai Claude terhadap gateway.
//!
//!   smoke_client <url-gateway> <token> [auto|initialize]
//!
//! Skenario ini mengasumsikan konfigurasi `tests/e2e.toml` (lihat scripts/e2e.sh).

use rmcp::{
    ClientLifecycleMode, ClientServiceExt,
    model::{CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation, ProtocolVersion},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};

static FAILS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn check(ok: bool, what: &str) {
    if ok {
        println!("  PASS  {what}");
    } else {
        println!("  FAIL  {what}");
        FAILS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn mode(name: &str) -> ClientLifecycleMode {
    match name {
        "initialize" => ClientLifecycleMode::Initialize,
        _ => ClientLifecycleMode::Auto {
            preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            legacy_version: Some(ProtocolVersion::V_2025_11_25),
        },
    }
}

fn info() -> ClientConfig {
    ClientConfig::new(ClientCapabilities::default(), Implementation::new("smoke-client", "0.1.0"))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let url = args.next().expect("url gateway");
    let token = args.next().expect("token");
    let lifecycle = args.next().unwrap_or_else(|| "initialize".into());
    println!("== smoke test (lifecycle={lifecycle}) ==");

    // 1. Tanpa token harus ditolak.
    let anon = StreamableHttpClientTransport::from_config(StreamableHttpClientTransportConfig::with_uri(url.clone()));
    let denied = info().serve_with_lifecycle(anon, mode(&lifecycle)).await;
    check(denied.is_err(), "koneksi tanpa token ditolak");

    // 2. Dengan token.
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(url).auth_header(token.clone()),
    );
    let client = info().serve_with_lifecycle(transport, mode(&lifecycle)).await?;

    // 3. Katalog.
    let tools = client.list_all_tools().await?;
    let names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
    println!("  tools: {names:?}");
    for want in [
        "gateway__status",
        "sb__search_notes",
        "sb__whoami",
        "iris__search_notes",
        "iris__whoami",
        "iris__slow",
        "sb__repos_list_all",
    ] {
        check(names.iter().any(|n| n == want), &format!("katalog memuat {want}"));
    }
    check(!names.iter().any(|n| n.contains("delete_everything")), "delete_everything diblokir (deny_tools/allow_tools)");
    check(!names.iter().any(|n| n.starts_with("iris__repos")), "iris__repos* tidak diekspos (allow_tools)");
    check(!names.iter().any(|n| n.starts_with("dead__")), "tool upstream offline tidak diekspos");
    let mut sorted = names.clone();
    sorted.sort();
    sorted.dedup();
    check(sorted.len() == names.len(), "tidak ada nama tool ganda");
    let desc = tools.iter().find(|t| t.name == "sb__search_notes").and_then(|t| t.description.clone());
    check(desc.as_deref() == Some("Cari catatan di sb"), "deskripsi asli dipertahankan");
    let has_query = tools
        .iter()
        .find(|t| t.name == "iris__search_notes")
        .is_some_and(|t| t.input_schema.get("properties").and_then(|p| p.get("query")).is_some());
    check(has_query, "JSON Schema asli dipertahankan");

    // 4. Routing ke upstream yang benar (nama tool asli sama persis di keduanya).
    let call = |name: &'static str, q: &str| {
        let args = serde_json::json!({ "query": q }).as_object().cloned().unwrap();
        CallToolRequestParams::new(name).with_arguments(args)
    };
    let r = serde_json::to_string(&client.call_tool(call("sb__search_notes", "halo")).await?)?;
    check(r.contains("[sb] hasil untuk 'halo'"), "sb__search_notes -> upstream stdio 'sb' (+argumen terteruskan)");
    let r = serde_json::to_string(&client.call_tool(call("iris__search_notes", "dunia")).await?)?;
    check(r.contains("[iris] hasil untuk 'dunia'"), "iris__search_notes -> upstream HTTP 'iris' (+bearer upstream)");
    let r = serde_json::to_string(&client.call_tool(CallToolRequestParams::new("sb__repos_list_all")).await?)?;
    check(r.contains("[sb] daftar repo"), "nama tool ber-karakter-tak-valid dipetakan balik ke nama asli");

    // 5. Timeout per upstream menghasilkan tool error yang terbaca, bukan crash.
    let r = client.call_tool(CallToolRequestParams::new("iris__slow")).await?;
    let text = serde_json::to_string(&r)?;
    check(r.is_error == Some(true) && text.contains("tidak merespons"), "timeout -> tool error yang jelas");

    // 6. Tool tidak dikenal -> error protokol.
    let r = client.call_tool(CallToolRequestParams::new("sb__delete_everything")).await;
    check(r.is_err(), "tool yang diblokir tidak bisa dipanggil");
    let r = client.call_tool(CallToolRequestParams::new("nope__nope")).await;
    check(r.is_err(), "tool tak dikenal -> error protokol");
    let r = client.call_tool(CallToolRequestParams::new("dead__anything")).await;
    check(r.is_err(), "tool dari upstream offline -> error");

    // 7. Status: isolasi kegagalan + tidak ada rahasia.
    let r = client.call_tool(CallToolRequestParams::new("gateway__status")).await?;
    let text = serde_json::to_string(&r)?;
    println!("  status: {}", text.replace("\\n", " ").replace("\\\"", "\""));
    check(text.contains("\\\"id\\\": \\\"sb\\\"") && text.contains("connected"), "status memuat upstream tersambung");
    check(text.contains("\\\"id\\\": \\\"dead\\\"") && text.contains("failed"), "upstream mati tercatat 'failed' tanpa menjatuhkan yang lain");
    for secret in ["iris-secret-token", "sb-secret-value", token.as_str()] {
        check(!text.contains(secret), "status tidak membocorkan rahasia");
    }

    client.cancel().await?;
    let fails = FAILS.load(std::sync::atomic::Ordering::SeqCst);
    if fails > 0 {
        println!("== {fails} pemeriksaan GAGAL ==");
        std::process::exit(1);
    }
    println!("== semua pemeriksaan lulus ==");
    Ok(())
}
