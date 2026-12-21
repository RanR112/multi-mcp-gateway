//! Resolusi kredensial upstream saat runtime.
//!
//! `ConnectorAuth` menyimpan kredensial di memori dan menyegarkan token OAuth
//! (refresh token) bila sudah kedaluwarsa, lalu menuliskannya kembali ke store.

use std::{sync::Arc, time::{SystemTime, UNIX_EPOCH}};

use anyhow::{Context, Result, bail};
use serde_json::Value;
use tokio::sync::RwLock;

use crate::store::{Store, StoredAuth};

pub struct ConnectorAuth {
    inner: RwLock<StoredAuth>,
    kind: &'static str,
    store: Arc<Store>,
    connector_id: String,
    http: reqwest::Client,
}

impl ConnectorAuth {
    pub fn new(store: Arc<Store>, connector_id: String, auth: StoredAuth) -> Arc<Self> {
        let kind = auth.kind();
        Arc::new(Self {
            inner: RwLock::new(auth),
            kind,
            store,
            connector_id,
            http: reqwest::Client::new(),
        })
    }

    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// Bearer token siap pakai untuk upstream, atau `None` bila tanpa auth.
    pub async fn bearer(&self) -> Result<Option<String>> {
        let snapshot = self.inner.read().await.clone();
        match snapshot {
            StoredAuth::None => Ok(None),
            StoredAuth::Bearer { token } => Ok(Some(token)),
            StoredAuth::OAuth {
                access_token,
                refresh_token,
                expires_at,
                ..
            } => {
                let still_valid = access_token
                    .as_ref()
                    .is_some_and(|_| expires_at.is_none_or(|exp| exp > now() + 60));
                if still_valid {
                    return Ok(access_token);
                }
                if refresh_token.is_none() {
                    bail!("sesi OAuth berakhir; buka dashboard MMG lalu login ulang");
                }
                self.refresh().await
            }
        }
    }

    async fn refresh(&self) -> Result<Option<String>> {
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
            return Ok(None);
        };
        let refresh_token = refresh_token.context("refresh token hilang")?;

        let mut form: Vec<(String, String)> = vec![
            ("grant_type".into(), "refresh_token".into()),
            ("refresh_token".into(), refresh_token),
            ("client_id".into(), client_id.clone()),
        ];
        if let Some(secret) = &client_secret {
            form.push(("client_secret".into(), secret.clone()));
        }
        if let Some(resource) = &resource {
            form.push(("resource".into(), resource.clone()));
        }
        if let Some(scope) = &scope {
            form.push(("scope".into(), scope.clone()));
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
            bail!("refresh token ditolak ({}): {}", status.as_u16(), error_text(&body));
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
        let expires_at = body
            .get("expires_in")
            .and_then(Value::as_i64)
            .map(|secs| now() + secs);

        let old_refresh = if let StoredAuth::OAuth { refresh_token, .. } = self.inner.read().await.clone() {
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
        let _ = self
            .store
            .update(move |state| {
                if let Some(c) = state.connectors.iter_mut().find(|c| c.id == id) {
                    c.auth = updated;
                }
                Ok(())
            })
            .await;

        Ok(Some(access))
    }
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
