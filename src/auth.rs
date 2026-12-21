//! Resolusi kredensial upstream saat runtime.
//!
//! `ConnectorAuth` selalu membaca ulang kredensial terbaru dari store sebelum
//! dipakai/refreshed (penting untuk deployment serverless multi-instance), lalu
//! menyegarkan token OAuth bila sudah kedaluwarsa dan menuliskannya kembali ke store.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use tokio::sync::RwLock;

use crate::store::{Store, StoredAuth};

pub struct ConnectorAuth {
    inner: RwLock<StoredAuth>,
    kind: &'static str,
    store: Arc<Store>,
    connector_id: String,
    http: reqwest::Client,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl ConnectorAuth {
    pub fn new(store: Arc<Store>, connector_id: String, auth: StoredAuth) -> Arc<Self> {
        let kind = auth.kind();
        Arc::new(Self {
            inner: RwLock::new(auth),
            kind,
            store,
            connector_id,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            refresh_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// Bearer token siap pakai untuk upstream, atau `None` bila tanpa auth.
    pub async fn bearer(&self) -> Result<Option<String>> {
        let mut last_err: Option<anyhow::Error> = None;
        for attempt in 0..3u32 {
            self.reload_from_store().await;
            let snapshot = self.inner.read().await.clone();
            match snapshot {
                StoredAuth::None => return Ok(None),
                StoredAuth::Bearer { token } => return Ok(Some(token)),
                StoredAuth::OAuth {
                    access_token,
                    refresh_token,
                    expires_at,
                    ..
                } => {
                    if let Some(token) = &access_token {
                        if expires_at.is_none_or(|exp| exp > now() + 60) {
                            return Ok(Some(token.clone()));
                        }
                    }
                    if refresh_token.is_none() {
                        if access_token.is_none() {
                            bail!("belum login OAuth; buka detail connector lalu klik Login OAuth");
                        }
                        bail!("sesi OAuth berakhir; buka dashboard MMG lalu login ulang");
                    }

                    // Serialisasi refresh dalam satu instance, lalu cek ulang store:
                    // mungkin request lain / instance lain sudah me-refresh token.
                    let guard = self.refresh_lock.lock().await;
                    self.reload_from_store().await;
                    let latest = self.inner.read().await.clone();
                    if let StoredAuth::OAuth {
                        access_token: Some(token),
                        expires_at,
                        ..
                    } = &latest
                    {
                        if expires_at.is_none_or(|exp| exp > now() + 60) {
                            return Ok(Some(token.clone()));
                        }
                    }

                    // Lock terdistribusi lintas instance supaya refresh token yang
                    // berotasi tidak dipakai dua instance sekaligus.
                    let lock_key = format!("mmg:lock:refresh:{}", self.connector_id);
                    let mut got_lock = false;
                    for _ in 0..10 {
                        if self.store.try_lock(&lock_key, Duration::from_secs(20)).await {
                            got_lock = true;
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        self.reload_from_store().await;
                        let latest = self.inner.read().await.clone();
                        if let StoredAuth::OAuth {
                            access_token: Some(token),
                            expires_at,
                            ..
                        } = &latest
                        {
                            if expires_at.is_none_or(|exp| exp > now() + 60) {
                                return Ok(Some(token.clone()));
                            }
                        }
                    }
                    if got_lock {
                        self.reload_from_store().await;
                        let latest = self.inner.read().await.clone();
                        if let StoredAuth::OAuth {
                            access_token: Some(token),
                            expires_at,
                            ..
                        } = &latest
                        {
                            if expires_at.is_none_or(|exp| exp > now() + 60) {
                                self.store.unlock(&lock_key).await;
                                return Ok(Some(token.clone()));
                            }
                        }
                    }

                    let refresh_result = self.refresh().await;
                    if got_lock {
                        self.store.unlock(&lock_key).await;
                    }
                    match refresh_result {
                        Ok(token) => return Ok(Some(token)),
                        Err(e) => {
                            last_err = Some(e);
                            drop(guard);
                            if attempt < 2 {
                                // Instance lain mungkin baru saja merotasi refresh token;
                                // beri kesempatan lalu muat ulang kredensial dari store.
                                tokio::time::sleep(Duration::from_millis(250 * (attempt as u64 + 1)))
                                    .await;
                            }
                        }
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("gagal menyegarkan token OAuth")))
    }

    async fn reload_from_store(&self) {
        let Ok(state) = self.store.load().await else {
            return;
        };
        let Some(conn) = state.connectors.iter().find(|c| c.id == self.connector_id) else {
            return;
        };
        let stored = conn.auth.clone();
        let mut guard = self.inner.write().await;
        let same = serde_json::to_value(&*guard).ok() == serde_json::to_value(&stored).ok();
        if !same {
            tracing::debug!(connector = %self.connector_id, "memuat kredensial terbaru dari store");
            *guard = stored;
        }
    }

    async fn refresh(&self) -> Result<String> {
        let StoredAuth::OAuth {
            refresh_token,
            token_endpoint,
            client_id,
            client_secret,
            resource,
            scope,
            ..
        } = self.inner.read().await.clone()
        else {
            bail!("connector ini tidak memakai OAuth");
        };
        let refresh_token = refresh_token.context("refresh token hilang")?;

        // Coba dengan parameter resource (RFC 8707). Bila server menolak dengan
        // error non-invalid_grant (mis. parameter tidak dikenal), ulangi tanpa resource.
        let mut attempts: Vec<Option<String>> = vec![resource.clone()];
        if resource.is_some() {
            attempts.push(None);
        }

        let mut last_err: Option<anyhow::Error> = None;
        for res in attempts {
            let mut form: Vec<(String, String)> = vec![
                ("grant_type".into(), "refresh_token".into()),
                ("refresh_token".into(), refresh_token.clone()),
                ("client_id".into(), client_id.clone()),
            ];
            if let Some(secret) = &client_secret {
                form.push(("client_secret".into(), secret.clone()));
            }
            if let Some(res) = &res {
                form.push(("resource".into(), res.clone()));
            }

            let body = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(&form)
                .finish();
            let resp = self
                .http
                .post(&token_endpoint)
                .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(body)
                .send()
                .await
                .context("gagal menghubungi token endpoint")?;
            let status = resp.status();
            let body: Value = resp.json().await.context("respons token endpoint bukan JSON")?;
            if !status.is_success() {
                let err_code = body.get("error").and_then(Value::as_str).unwrap_or("");
                let err = anyhow!(
                    "refresh token ditolak ({}): {}",
                    status.as_u16(),
                    error_text(&body)
                );
                last_err = Some(err);
                let retryable_without_resource =
                    status.is_client_error() && err_code != "invalid_grant" && res.is_some();
                if retryable_without_resource {
                    tracing::warn!(
                        connector = %self.connector_id,
                        status = status.as_u16(),
                        error = %error_text(&body),
                        "refresh dengan resource ditolak; mencoba ulang tanpa resource"
                    );
                    continue;
                }
                return Err(last_err.unwrap());
            }

            let access = body
                .get("access_token")
                .and_then(Value::as_str)
                .context("token endpoint tidak mengembalikan access_token")?
                .to_string();
            let new_refresh = body
                .get("refresh_token")
                .and_then(Value::as_str)
                .map(str::to_string);
            let expires_at = parse_expires_in(&body).map(|secs| now() + secs);

            let old_refresh =
                if let StoredAuth::OAuth { refresh_token, .. } = self.inner.read().await.clone() {
                    refresh_token
                } else {
                    None
                };
            let updated = StoredAuth::OAuth {
                access_token: Some(access.clone()),
                refresh_token: new_refresh.or(old_refresh),
                expires_at,
                token_endpoint,
                client_id,
                client_secret,
                resource,
                scope,
            };
            *self.inner.write().await = updated.clone();

            let id = self.connector_id.clone();
            if let Err(e) = self
                .store
                .update(move |state| {
                    if let Some(c) = state.connectors.iter_mut().find(|c| c.id == id) {
                        c.auth = updated;
                    }
                    Ok(())
                })
                .await
            {
                tracing::warn!(connector = %self.connector_id, error = %e, "gagal menyimpan token OAuth hasil refresh ke store");
            }
            return Ok(access);
        }
        Err(last_err.unwrap_or_else(|| anyhow!("refresh token gagal")))
    }
}

/// Parse `expires_in` yang bisa berupa angka atau string.
pub fn parse_expires_in(body: &Value) -> Option<i64> {
    let v = body.get("expires_in")?;
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
        .filter(|secs| *secs > 0)
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn error_text(body: &Value) -> String {
    body.get("error_description")
        .or_else(|| body.get("error"))
        .and_then(Value::as_str)
        .unwrap_or("unknown error")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_expires_in_number_and_string() {
        assert_eq!(parse_expires_in(&json!({ "expires_in": 3600 })), Some(3600));
        assert_eq!(parse_expires_in(&json!({ "expires_in": " 900 " })), Some(900));
        assert_eq!(parse_expires_in(&json!({ "expires_in": 0 })), None);
        assert_eq!(parse_expires_in(&json!({})), None);
    }
}
