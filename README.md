# Multi-MCP Gateway

Satu endpoint MCP (Streamable HTTP) untuk banyak upstream MCP server. Tool diberi
namespace (`sb__search_notes`, `iris__search_notes`) dan dirutekan ke upstream asalnya.
Tersedia juga dashboard web untuk mengelola connector, izin tool, dan login OAuth upstream.

## Menjalankan

    cargo build --release
    export MMG_AUTH_TOKEN="$(openssl rand -hex 32)"
    ./target/release/multi-mcp-gateway --config mmg.toml      # --check hanya validasi

Buka `http://127.0.0.1:8080/` lalu login dengan `MMG_AUTH_TOKEN`.
Lihat `mmg.example.toml`. Health check: `GET /healthz`. Status upstream: tool `gateway__status`.

## Akun Claude 1-4 (opsional, sinkronisasi Iris)

Untuk memberi empat akun Claude identitas tetap `claude-1`..`claude-4` tanpa
membiarkan Claude mengisi `account_id`/`provider`:

    export MMG_CLAUDE_LINK_SECRET="$(openssl rand -hex 32)"   # min. 32 karakter
    export MMG_IRIS_IDENTITY_SECRET="$(openssl rand -hex 32)" # min. 32 karakter, samakan dengan IRIS_GATEWAY_IDENTITY_SECRET di Iris Relay
    ./target/release/multi-mcp-gateway --config mmg.toml --claude-urls https://gateway.example.com

Perintah `--claude-urls` mencetak empat URL `/claude/<token-unik>/mcp` berlabel
`Claude 1`..`Claude 4` (deterministik dari `MMG_CLAUDE_LINK_SECRET`). Path akun
tersebut memakai token URL sebagai kredensial sehingga tidak memerlukan bearer
global `/mcp`; jangan tampilkan URL-nya di log atau bagikan. Untuk panggilan ke
upstream yang id-nya `iris`, gateway membuang `account_id`/`provider` dari klien,
menandatangani envelope `_iris_identity` dengan `MMG_IRIS_IDENTITY_SECRET`, dan
Iris Relay memverifikasinya. Field internal itu selalu dibuang dari panggilan klien
biasa dan tidak pernah diteruskan ke upstream non-Iris. Tanpa kedua env tersebut,
gateway berjalan seperti sebelumnya.

Panduan pemetaan profil Chrome dan skill per akun ada di repo Iris:
`docs/claude-chrome-sync.md` dan `skills/iris-claude-sync/INSTALL.md`.

## Dashboard UI

- **Login**: masukkan `MMG_AUTH_TOKEN` (bearer token yang sama dengan endpoint `/mcp`).
- **Home**: daftar connector/MCP yang terpasang beserta status dan jumlah tool.
- **Add MCP**: isi nama, URL MCP, dan autentikasi (tanpa auth / bearer token / OAuth).
  Untuk OAuth, gateway mendaftarkan diri sebagai client (Dynamic Client Registration),
  membuka tab login, lalu connector otomatis tersambung setelah callback.
- **Detail (tombol ⋯)**: info connector dan izin per tool:
  - `Always allow` — tool langsung diteruskan ke upstream.
  - `Always ask` — panggilan ditolak sampai Anda menekan **Setujui sekali** di detail
    (berlaku 5 menit untuk 1 panggilan) atau mengubah izin ke Always allow.
  - `Tolak` — tool diblokir.
  - Preset cepat: allow semua, ask semua, tolak semua, allow read-only + ask sisanya, reset.
- Upstream dari file config (`mmg.toml`) tetap tampil di UI, tetapi tidak bisa dihapus dari UI.
- `MMG_PUBLIC_BASE_URL` dapat diisi untuk memaksa base URL callback OAuth (mis. saat di
  belakang proxy atau preview deployment Vercel).

## Penyimpanan state

Connector dari UI, token OAuth/bearer, izin tool, dan sesi OAuth sementara disimpan di:

- **Vercel KV / Upstash Redis** (otomatis dipakai bila env `KV_REST_API_URL` +
  `KV_REST_API_TOKEN` atau `UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN` tersedia).
  Wajib untuk deployment Vercel agar state tidak hilang saat instance dingin.
- **File** `mmg-state.json` (atau `MMG_STATE_PATH`) untuk lokal/VPS.
- **Memori** sebagai fallback di Vercel tanpa KV; bersifat sementara dan UI menampilkan peringatan.

Token upstream disimpan di store tersebut; jaga akses ke store dan env var.

## Deployment Vercel

`vercel.json` memakai `"framework": null` agar Vercel membangun `api/mcp.rs`, dan rewrite
`/(.*)` ke `/api/mcp` supaya satu fungsi melayani UI (`/`), API dashboard (`/admin/api/*`),
callback OAuth (`/admin/oauth/callback`), health (`/healthz`), dan MCP (`/mcp`).
Env var yang diperlukan: `MMG_AUTH_TOKEN`, plus kredensial Vercel KV/Upstash Redis.
Untuk sinkronisasi Claude 1-4, tambahkan juga `MMG_CLAUDE_LINK_SECRET` dan
`MMG_IRIS_IDENTITY_SECRET` (sama dengan `IRIS_GATEWAY_IDENTITY_SECRET` di Iris Relay).
Config deployment ada di `mmg.vercel.toml` (ditanam saat build). Timeout koneksi/discovery
diset longgar (25 detik) dan `maxDuration` fungsi 60 detik karena upstream serverless bisa
cold start lebih lama. Setiap request menyinkronkan registry dari store bersama sehingga
connector, token OAuth, dan izin tool konsisten di semua instance.

## Uji

    cargo test             # unit test
    ./scripts/e2e.sh       # end-to-end (2 upstream demo + 1 upstream mati)
    cargo run --example mcp_cli -- http://127.0.0.1:8080/mcp $MMG_AUTH_TOKEN list

## Batasan MVP

- Hanya tools (belum resources/prompts), belum ada rate limiting.
- Auth klien = bearer token statis; belum ada multi-user/role untuk dashboard.
- OAuth upstream memakai authorization code + PKCE + dynamic client registration; server
  OAuth tanpa `registration_endpoint` belum didukung dari UI.
- Sesi MCP di memori: untuk lokal/VPS jalankan satu instance; di Vercel fungsi berjalan
  stateless (mode legacy session dimatikan) dan state dibagi lewat KV.
- Belum terbukti: pemulihan crash child stdio dan pembersihan child saat shutdown.
