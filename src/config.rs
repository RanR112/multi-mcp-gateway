//! Skema konfigurasi (TOML) beserta validasinya.
//!
//! Aturan penting: **rahasia tidak pernah ditulis di file konfigurasi**. Token dan
//! kredensial dirujuk lewat *nama environment variable* (`*_env`, `env_from`,
//! `headers_from_env`) dan baru dibaca saat runtime.

use std::{collections::BTreeMap, path::PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerSection,
    #[serde(default)]
    pub gateway: GatewaySection,
    #[serde(default, rename = "upstreams")]
    pub upstreams: Vec<UpstreamConfig>,
}

/// Sisi yang menghadap Claude (MCP Server).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerSection {
    /// Alamat bind, mis. `127.0.0.1:8080` atau `0.0.0.0:8080`.
    pub listen: String,
    /// Path endpoint MCP.
    pub path: String,
    /// Nama env var yang berisi bearer token untuk klien yang menyambung ke gateway.
    pub auth_token_env: Option<String>,
    /// Izinkan berjalan tanpa autentikasi di alamat non-loopback (TIDAK disarankan).
    pub allow_unauthenticated: bool,
    /// Daftar `Host` yang diterima (proteksi DNS rebinding). Wajib diisi saat
    /// di-deploy dengan domain publik, mis. `["mmg.example.com"]`.
    pub allowed_hosts: Vec<String>,
    /// Daftar `Origin` browser yang diterima. Kosong = validasi Origin dimatikan.
    pub allowed_origins: Vec<String>,
    /// Batas ukuran body request (byte).
    pub max_request_body_bytes: usize,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8080".into(),
            path: "/mcp".into(),
            auth_token_env: None,
            allow_unauthenticated: false,
            allowed_hosts: vec![],
            allowed_origins: vec![],
            max_request_body_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Perilaku gateway secara umum.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GatewaySection {
    /// Pemisah antara prefix upstream dan nama tool, mis. `sb__search_notes`.
    pub separator: String,
    /// Tampilkan tool bawaan `gateway_status` (kesehatan upstream, tanpa secret).
    pub status_tool: bool,
    /// Interval health check aktif ke tiap upstream (detik). Setiap probe memakai
    /// `tools/list`, sehingga sekaligus me-refresh katalog tool. Diperlukan karena
    /// koneksi Streamable HTTP tidak "tertutup" saat server mati.
    pub health_check_interval_secs: u64,
    /// Jumlah probe gagal berturut-turut sebelum upstream dianggap putus.
    pub health_check_max_failures: u32,
    /// Batas waktu koneksi + discovery ke upstream (detik).
    pub connect_timeout_secs: u64,
    /// Batas waktu default satu pemanggilan tool (detik).
    pub call_timeout_secs: u64,
    /// Backoff reconnect minimum / maksimum (detik).
    pub reconnect_min_secs: u64,
    pub reconnect_max_secs: u64,
}

impl Default for GatewaySection {
    fn default() -> Self {
        Self {
            separator: "__".into(),
            status_tool: true,
            health_check_interval_secs: 10,
            health_check_max_failures: 2,
            connect_timeout_secs: 30,
            call_timeout_secs: 120,
            reconnect_min_secs: 1,
            reconnect_max_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    Stdio,
    StreamableHttp,
}

/// Handshake yang dipakai ke upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// Coba protokol terbaru, jatuh ke handshake `initialize` bila upstream lama.
    #[default]
    Auto,
    /// Paksa handshake `initialize` klasik.
    Legacy,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// ID unik: huruf kecil, angka, `_`. Dipakai sebagai prefix tool jika `prefix` kosong.
    pub id: String,
    pub name: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub transport: TransportKind,
    #[serde(default)]
    pub protocol: Protocol,
    /// Prefix namespace publik (default = `id`).
    pub prefix: Option<String>,

    // ---- stdio ----
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    /// Environment literal (BUKAN untuk rahasia).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// `NAMA_DI_CHILD = "NAMA_ENV_DI_GATEWAY"` — meneruskan rahasia dari env gateway.
    #[serde(default)]
    pub env_from: BTreeMap<String, String>,

    // ---- streamable_http ----
    pub url: Option<String>,
    /// Env var berisi bearer token upstream.
    pub bearer_token_env: Option<String>,
    /// Bearer token literal (dipakai connector yang ditambahkan lewat UI).
    /// Tidak pernah dicatat ke log.
    pub bearer_token: Option<String>,
    /// `Nama-Header = "NAMA_ENV"` — header tambahan yang nilainya dari env.
    #[serde(default)]
    pub headers_from_env: BTreeMap<String, String>,
    /// Izinkan `http://` ke host non-loopback (tidak disarankan).
    #[serde(default)]
    pub allow_insecure_http: bool,

    // ---- kebijakan ----
    /// Pola nama tool asli yang boleh diekspos. Kosong = semua. Mendukung `*` di awal/akhir.
    #[serde(default)]
    pub allow_tools: Vec<String>,
    /// Pola nama tool asli yang diblokir. Menang atas `allow_tools`.
    #[serde(default)]
    pub deny_tools: Vec<String>,
    pub call_timeout_secs: Option<u64>,
}

fn default_true() -> bool {
    true
}

impl UpstreamConfig {
    pub fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.id)
    }
    pub fn prefix(&self) -> &str {
        self.prefix.as_deref().unwrap_or(&self.id)
    }
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("gagal membaca konfigurasi {}", path.display()))?;
        let cfg: Config = toml::from_str(&raw)
            .with_context(|| format!("konfigurasi {} tidak valid", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let g = &self.gateway;
        if g.separator.is_empty()
            || !g.separator.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            bail!("gateway.separator harus berisi karakter [A-Za-z0-9_-] dan tidak kosong");
        }
        if g.health_check_interval_secs == 0 || g.health_check_max_failures == 0 {
            bail!("gateway.health_check_interval_secs dan health_check_max_failures harus > 0");
        }
        if g.reconnect_min_secs == 0 || g.reconnect_max_secs < g.reconnect_min_secs {
            bail!("gateway.reconnect_min_secs harus > 0 dan <= reconnect_max_secs");
        }
        if !self.server.path.starts_with('/') {
            bail!("server.path harus diawali '/'");
        }
        self.server
            .listen
            .parse::<std::net::SocketAddr>()
            .with_context(|| format!("server.listen '{}' bukan alamat valid", self.server.listen))?;

        let mut ids = std::collections::BTreeSet::new();
        let mut prefixes = std::collections::BTreeSet::new();
        for u in &self.upstreams {
            validate_ident("id", &u.id, &g.separator)?;
            let prefix = u.prefix();
            validate_ident("prefix", prefix, &g.separator)?;
            if prefix == "gateway" {
                bail!("upstream '{}': prefix 'gateway' dicadangkan untuk tool bawaan", u.id);
            }
            if !ids.insert(u.id.clone()) {
                bail!("id upstream duplikat: '{}'", u.id);
            }
            if !prefixes.insert(prefix.to_string()) {
                bail!("prefix upstream duplikat: '{prefix}'");
            }
            match u.transport {
                TransportKind::Stdio => {
                    if u.command.as_deref().is_none_or(str::is_empty) {
                        bail!("upstream '{}': transport stdio butuh 'command'", u.id);
                    }
                    if u.url.is_some() || u.bearer_token_env.is_some() || u.bearer_token.is_some() || !u.headers_from_env.is_empty() {
                        bail!("upstream '{}': url/bearer_token_env/bearer_token/headers_from_env hanya untuk streamable_http", u.id);
                    }
                }
                TransportKind::StreamableHttp => {
                    let raw = u
                        .url
                        .as_deref()
                        .with_context(|| format!("upstream '{}': transport streamable_http butuh 'url'", u.id))?;
                    validate_upstream_url(&u.id, raw, u.allow_insecure_http)?;
                    if u.command.is_some() || !u.args.is_empty() || !u.env.is_empty() || !u.env_from.is_empty() {
                        bail!("upstream '{}': command/args/env/env_from hanya untuk stdio", u.id);
                    }
                }
            }
            for (k, v) in &u.headers_from_env {
                http::HeaderName::from_bytes(k.as_bytes())
                    .with_context(|| format!("upstream '{}': nama header '{k}' tidak valid", u.id))?;
                if v.is_empty() {
                    bail!("upstream '{}': headers_from_env['{k}'] kosong", u.id);
                }
            }
        }

        // Tanpa auth hanya boleh di loopback, kecuali diizinkan eksplisit.
        if self.server.auth_token_env.is_none() && !self.server.allow_unauthenticated {
            let addr: std::net::SocketAddr = self.server.listen.parse()?;
            if !addr.ip().is_loopback() {
                bail!(
                    "server.listen={} bukan loopback tetapi server.auth_token_env belum diisi. \
                     Isi auth_token_env, atau set allow_unauthenticated=true (tidak disarankan).",
                    self.server.listen
                );
            }
        }
        Ok(())
    }
}

fn validate_ident(what: &str, value: &str, separator: &str) -> Result<()> {
    let ok = !value.is_empty()
        && value.len() <= 24
        && value.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && value.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !ok {
        bail!("{what} '{value}' tidak valid: pakai huruf kecil/angka/_, mulai huruf, maks 24 karakter");
    }
    if value.contains(separator) {
        bail!("{what} '{value}' tidak boleh mengandung pemisah namespace '{separator}'");
    }
    Ok(())
}

pub(crate) fn validate_upstream_url(id: &str, raw: &str, allow_insecure: bool) -> Result<()> {    let url = url::Url::parse(raw).with_context(|| format!("upstream '{id}': url '{}' tidak valid", redact_url(raw)))?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("upstream '{id}': jangan taruh kredensial di dalam URL; pakai bearer_token_env");
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let loopback = match url.host() {
                Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            if loopback || allow_insecure {
                Ok(())
            } else {
                bail!("upstream '{id}': http:// hanya untuk loopback; pakai https atau set allow_insecure_http=true")
            }
        }
        other => bail!("upstream '{id}': skema '{other}' tidak didukung"),
    }
}

/// Buang query/fragment/userinfo dari URL sebelum dicatat ke log.
pub fn redact_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut u) => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.set_query(None);
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => "<url tidak valid>".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<Config> {
        let c: Config = toml::from_str(s)?;
        c.validate()?;
        Ok(c)
    }

    #[test]
    fn config_minimal_valid() {
        let c = parse(
            r#"
            [[upstreams]]
            id = "sb"
            transport = "streamable_http"
            url = "https://example.com/mcp"
        "#,
        )
        .unwrap();
        assert_eq!(c.upstreams[0].prefix(), "sb");
    }

    #[test]
    fn rejects_duplicate_ids_and_bad_ident() {
        assert!(parse("[[upstreams]]\nid='a'\ntransport='stdio'\ncommand='x'\n[[upstreams]]\nid='a'\ntransport='stdio'\ncommand='y'").is_err());
        assert!(parse("[[upstreams]]\nid='Bad-ID'\ntransport='stdio'\ncommand='x'").is_err());
        assert!(parse("[[upstreams]]\nid='a__b'\ntransport='stdio'\ncommand='x'").is_err());
        assert!(parse("[[upstreams]]\nid='gateway'\ntransport='stdio'\ncommand='x'").is_err());
    }

    #[test]
    fn rejects_insecure_and_credentialed_urls() {
        assert!(parse("[[upstreams]]\nid='a'\ntransport='streamable_http'\nurl='http://example.com/mcp'").is_err());
        assert!(parse("[[upstreams]]\nid='a'\ntransport='streamable_http'\nurl='http://127.0.0.1:3000/mcp'").is_ok());
        assert!(parse("[[upstreams]]\nid='a'\ntransport='streamable_http'\nurl='https://u:p@example.com/mcp'").is_err());
    }

    #[test]
    fn public_bind_requires_auth() {
        assert!(parse("[server]\nlisten='0.0.0.0:8080'").is_err());
        assert!(parse("[server]\nlisten='0.0.0.0:8080'\nauth_token_env='MMG_TOKEN'").is_ok());
    }

    #[test]
    fn rejects_mixed_transport_fields() {
        assert!(parse("[[upstreams]]\nid='a'\ntransport='stdio'\ncommand='x'\nurl='https://e.com'").is_err());
        assert!(parse("[[upstreams]]\nid='a'\ntransport='streamable_http'\nurl='https://e.com'\ncommand='x'").is_err());
    }

    #[test]
    fn redacts_url() {
        assert_eq!(redact_url("https://u:p@e.com/mcp?token=abc#x"), "https://e.com/mcp");
    }
}
