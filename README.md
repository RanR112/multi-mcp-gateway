# Multi-MCP Gateway

Satu endpoint MCP (Streamable HTTP) untuk banyak upstream MCP server. Tool diberi
namespace (`sb__search_notes`, `iris__search_notes`) dan dirutekan ke upstream asalnya.

## Menjalankan
    cargo build --release
    export MMG_AUTH_TOKEN="$(openssl rand -hex 32)"
    ./target/release/multi-mcp-gateway --config mmg.toml      # --check hanya validasi

Lihat `mmg.example.toml`. Health check: `GET /healthz`. Status upstream: tool `gateway__status`.

## Uji
    cargo test             # unit test
    ./scripts/e2e.sh       # end-to-end (2 upstream demo + 1 upstream mati)
    cargo run --example mcp_cli -- http://127.0.0.1:8080/mcp $MMG_AUTH_TOKEN list

## Batasan MVP
- Hanya tools (belum resources/prompts), belum ada rate limiting.
- Auth klien = bearer token statis; OAuth belum ada. Cek apakah Custom Connector Claude Web
  mendukung model auth ini sebelum deploy.
- Sesi di memori: jalankan satu instance (VPS/container), bukan serverless.
- Belum terbukti: pemulihan crash child stdio dan pembersihan child saat shutdown.
