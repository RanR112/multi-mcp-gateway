//! Penyimpanan state dinamis (connector, izin tool, sesi OAuth sementara).
//!
//! Tiga backend:
//! * `File`   — JSON di disk (`MMG_STATE_PATH`, default `mmg-state.json`), untuk lokal/VPS.
//! * `Redis`  — Upstash/Vercel KV lewat REST (`KV_REST_API_URL`/`KV_REST_API_TOKEN` atau
//!   `UPSTASH_REDIS_REST_URL`/`UPSTASH_REDIS_REST_TOKEN`), untuk deployment serverless.
//! * `Memory` — hanya di memori (hilang saat proses/instance berhenti). Dipakai sebagai
//!   fallback di Vercel bila KV belum dikonfigurasi.
//!
//! Token upstream disimpan di backend ini. Jangan pakai backend yang bisa dibaca publik.

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// State yang dipersistensikan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedState {
    #[serde(default)]
    pub connectors: Vec<StoredConnector>,
    /// connector id -> (nama tool asli -> allow/ask/deny), berlaku juga untuk connector statis.
    #[serde(default)]
    pub permissions: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredConnector {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub auth: StoredAuth,
    /// Izin per tool asli: `allow`, `ask`, atau `deny`.
    #[serde(default)]
    pub permissions: BTreeMap<String, String>,
    #[serde(default)]
    pub created_at: u64,
}

/// Kredensial upstream. Disimpan di store, tidak pernah dikirim ke klien.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StoredAuth {
    #[default]
    None,
    Bearer {
        token: String,
    },
    OAuth {
        #[serde(default)]
        access_token: Option<String>,
        #[serde(default)]
        refresh_token: Option<String>,
        #[serde(default)]
        expires_at: Option<i64>,
        token_endpoint: String,
        client_id: String,
        #[serde(default)]
        client_secret: Option<String>,
        #[serde(default)]
        resource: Option<String>,
        #[serde(default)]
        scope: Option<String>,
    },
}

impl StoredAuth {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Bearer { .. } => "bearer",
            Self::OAuth { .. } => "oauth",
        }
    }
}

/// Store state. Dibungkus `Arc` dan dipakai bersama registry + admin API.
pub enum Store {
    File {
        path: PathBuf,
        state: Mutex<PersistedState>,
        flags: Mutex<HashMap<String, Instant>>,
        pending: Mutex<HashMap<String, (String, Instant)>>,
    },
    Redis {
        url: String,
        token: String,
        http: reqwest::Client,
    },
    Memory {
        state: Mutex<PersistedState>,
        flags: Mutex<HashMap<String, Instant>>,
        pending: Mutex<HashMap<String, (String, Instant)>>,
    },
}

impl Store {
    /// Pilih backend berdasarkan environment.
    pub fn from_env() -> Self {
        let kv = std::env::var("KV_REST_API_URL")
            .ok()
            .zip(std::env::var("KV_REST_API_TOKEN").ok())
            .or_else(|| {
                std::env::var("UPSTASH_REDIS_REST_URL")
                    .ok()
                    .zip(std::env::var("UPSTASH_REDIS_REST_TOKEN").ok())
            });
        if let Some((url, token)) = kv {
            tracing::info!("state disimpan di Redis/KV (REST)");
            return Self::Redis {
                url: url.trim_end_matches('/').to_string(),
                token,
                http: reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(10))
                    .build()
                    .unwrap_or_else(|_| reqwest::Client::new()),
            };
        }

        if std::env::var("VERCEL").is_ok() {
            tracing::warn!(
                "KV_REST_API_URL/TOKEN belum diset: state hanya di memori instance. \
                 Connector yang ditambahkan lewat UI akan hilang saat instance dingin. \
                 Pasang Vercel KV / Upstash Redis lalu set env tersebut."
            );
            return Self::Memory {
                state: Mutex::new(PersistedState::default()),
                flags: Mutex::new(HashMap::new()),
                pending: Mutex::new(HashMap::new()),
            };
        }

        let path = std::env::var("MMG_STATE_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("mmg-state.json"));
        tracing::info!(path = %path.display(), "state disimpan di file");
        Self::File {
            path,
            state: Mutex::new(PersistedState::default()),
            flags: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// Apakah state bertahan antar instance (bukan memori).
    pub fn durable(&self) -> bool {
        !matches!(self, Self::Memory { .. })
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::File { .. } => "file",
            Self::Redis { .. } => "redis",
            Self::Memory { .. } => "memory",
        }
    }

    pub async fn load(&self) -> Result<PersistedState> {
        match self {
            Self::File { path, state, .. } => {
                let raw = match std::fs::read_to_string(path) {
                    Ok(raw) => raw,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(PersistedState::default());
                    }
                    Err(e) => {
                        return Err(e).with_context(|| format!("gagal membaca {}", path.display()));
                    }
                };
                let parsed: PersistedState = serde_json::from_str(&raw)
                    .with_context(|| format!("state {} tidak valid", path.display()))?;
                *state.lock().unwrap() = parsed.clone();
                Ok(parsed)
            }
            Self::Memory { state, .. } => Ok(state.lock().unwrap().clone()),
            Self::Redis { .. } => {
                let raw = self.redis(json!(["GET", STATE_KEY])).await?;
                match raw.as_str() {
                    Some(text) if !text.is_empty() => serde_json::from_str(text)
                        .context("state di Redis bukan JSON yang valid"),
                    _ => Ok(PersistedState::default()),
                }
            }
        }
    }

    pub async fn save(&self, state: &PersistedState) -> Result<()> {
        match self {
            Self::File { path, state: cache, .. } => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).ok();
                    }
                }
                let text = serde_json::to_string_pretty(state)?;
                let tmp = path.with_extension("json.tmp");
                std::fs::write(&tmp, text)
                    .with_context(|| format!("gagal menulis {}", tmp.display()))?;
                std::fs::rename(&tmp, path)
                    .with_context(|| format!("gagal memindahkan {}", path.display()))?;
                *cache.lock().unwrap() = state.clone();
                Ok(())
            }
            Self::Memory { state: cache, .. } => {
                *cache.lock().unwrap() = state.clone();
                Ok(())
            }
            Self::Redis { .. } => {
                let text = serde_json::to_string(state)?;
                self.redis(json!(["SET", STATE_KEY, text])).await?;
                Ok(())
            }
        }
    }

    /// Baca-ubah-tulis state. Cukup untuk skala satu gateway.
    pub async fn update<F>(&self, f: F) -> Result<PersistedState>
    where
        F: FnOnce(&mut PersistedState) -> Result<()>,
    {
        let mut state = self.load().await?;
        f(&mut state)?;
        self.save(&state).await?;
        Ok(state)
    }

    // ---- flag sekali pakai (approval "ask") ----

    pub async fn set_flag(&self, key: &str, ttl: Duration) -> Result<()> {
        match self {
            Self::File { flags, .. } | Self::Memory { flags, .. } => {
                flags.lock().unwrap().insert(key.to_string(), Instant::now() + ttl);
                Ok(())
            }
            Self::Redis { .. } => {
                self.redis(json!(["SET", key, "1", "EX", ttl.as_secs().max(1)]))
                    .await?;
                Ok(())
            }
        }
    }

    /// Ambil dan hapus flag (sekali pakai).
    pub async fn take_flag(&self, key: &str) -> Result<bool> {
        match self {
            Self::File { flags, .. } | Self::Memory { flags, .. } => {
                let mut g = flags.lock().unwrap();
                match g.remove(key) {
                    Some(expiry) if expiry > Instant::now() => Ok(true),
                    _ => Ok(false),
                }
            }
            Self::Redis { .. } => {
                let n = self.redis(json!(["DEL", key])).await?;
                Ok(n.as_i64().unwrap_or(0) > 0)
            }
        }
    }

    /// Lock singkat terdistribusi (Redis `SET NX EX`). Untuk file/memori lokal
    /// dianggap selalu berhasil karena proses tunggal (diserialisasi Mutex di pemanggil).
    pub async fn try_lock(&self, key: &str, ttl: Duration) -> bool {
        match self {
            Self::Redis { .. } => {
                let r = self
                    .redis(json!(["SET", key, "1", "NX", "EX", ttl.as_secs().max(1)]))
                    .await;
                matches!(r, Ok(Value::String(ref s)) if s == "OK")
            }
            _ => true,
        }
    }

    pub async fn unlock(&self, key: &str) {
        if matches!(self, Self::Redis { .. }) {
            let _ = self.redis(json!(["DEL", key])).await;
        }
    }

    // ---- sesi OAuth sementara ----

    pub async fn put_pending(&self, key: &str, value: String, ttl: Duration) -> Result<()> {
        match self {
            Self::File { pending, .. } | Self::Memory { pending, .. } => {
                pending
                    .lock()
                    .unwrap()
                    .insert(key.to_string(), (value, Instant::now() + ttl));
                Ok(())
            }
            Self::Redis { .. } => {
                self.redis(json!(["SET", key, value, "EX", ttl.as_secs().max(1)]))
                    .await?;
                Ok(())
            }
        }
    }

    pub async fn take_pending(&self, key: &str) -> Result<Option<String>> {
        match self {
            Self::File { pending, .. } | Self::Memory { pending, .. } => {
                let mut g = pending.lock().unwrap();
                match g.remove(key) {
                    Some((v, expiry)) if expiry > Instant::now() => Ok(Some(v)),
                    _ => Ok(None),
                }
            }
            Self::Redis { .. } => {
                let v = self.redis(json!(["GET", key])).await?;
                self.redis(json!(["DEL", key])).await?;
                Ok(v.as_str().map(str::to_string))
            }
        }
    }

    async fn redis(&self, command: Value) -> Result<Value> {
        let Self::Redis { url, token, http } = self else {
            bail!("bukan store Redis");
        };
        let resp = http
            .post(url)
            .bearer_auth(token)
            .json(&command)
            .send()
            .await
            .context("gagal menghubungi Redis/KV")?;
        let status = resp.status();
        let body: Value = resp.json().await.context("respons Redis/KV bukan JSON")?;
        if !status.is_success() || body.get("error").is_some() {
            bail!("Redis/KV error: {body}");
        }
        Ok(body.get("result").cloned().unwrap_or(Value::Null))
    }
}

const STATE_KEY: &str = "mmg:state";
