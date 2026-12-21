//! OAuth 2.1 (authorization code + PKCE + dynamic client registration) untuk
//! upstream MCP yang memerlukan login, mis. Second Brain MCP.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

#[derive(Debug, Clone)]
pub struct OAuthServer {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    pub scopes: Vec<String>,
    /// Resource indicator dari metadata protected-resource (RFC 8707).
    pub resource: Option<String>,
}

pub struct TokenResponse {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<i64>,
}

pub fn random_token() -> String {
    let mut buf = [0u8; 32];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// (verifier, challenge) untuk PKCE S256.
pub fn pkce_pair() -> (String, String) {
    let verifier = random_token();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

/// Cari metadata OAuth dari sebuah URL MCP.
pub async fn discover(http: &reqwest::Client, mcp_url: &str) -> Result<OAuthServer> {
    let mcp = Url::parse(mcp_url).with_context(|| format!("URL MCP tidak valid: {mcp_url}"))?;
    let origin = format!(
        "{}://{}{}",
        mcp.scheme(),
        mcp.host_str().context("URL MCP tanpa host")?,
        mcp.port().map(|p| format!(":{p}")).unwrap_or_default()
    );
    let path = mcp.path().trim_end_matches('/');

    let mut protected = None;
    for candidate in [
        format!("{origin}/.well-known/oauth-protected-resource"),
        format!("{origin}/.well-known/oauth-protected-resource{path}"),
    ] {
        if let Some(v) = fetch_json(http, &candidate).await {
            protected = Some(v);
            break;
        }
    }
    let protected = protected
        .context("upstream tidak menyediakan metadata OAuth (/.well-known/oauth-protected-resource)")?;

    let authorization_servers = protected
        .get("authorization_servers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let issuer = authorization_servers
        .first()
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| origin.clone());
    let issuer_url = Url::parse(&issuer).with_context(|| format!("authorization server tidak valid: {issuer}"))?;
    let issuer_origin = format!(
        "{}://{}{}",
        issuer_url.scheme(),
        issuer_url.host_str().context("authorization server tanpa host")?,
        issuer_url.port().map(|p| format!(":{p}")).unwrap_or_default()
    );

    let mut metadata = None;
    for candidate in [
        format!("{issuer_origin}/.well-known/oauth-authorization-server"),
        format!("{issuer_origin}/.well-known/openid-configuration"),
        format!("{issuer}/.well-known/oauth-authorization-server"),
    ] {
        if let Some(v) = fetch_json(http, &candidate).await {
            if v.get("authorization_endpoint").is_some() && v.get("token_endpoint").is_some() {
                metadata = Some(v);
                break;
            }
        }
    }
    let metadata = metadata.context("metadata authorization server tidak ditemukan")?;

    let mut scopes: Vec<String> = protected
        .get("scopes_supported")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    if scopes.is_empty() {
        scopes = metadata
            .get("scopes_supported")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
    }

    Ok(OAuthServer {
        authorization_endpoint: metadata
            .get("authorization_endpoint")
            .and_then(Value::as_str)
            .context("authorization_endpoint tidak ada")?
            .to_string(),
        token_endpoint: metadata
            .get("token_endpoint")
            .and_then(Value::as_str)
            .context("token_endpoint tidak ada")?
            .to_string(),
        registration_endpoint: metadata
            .get("registration_endpoint")
            .and_then(Value::as_str)
            .map(str::to_string),
        scopes,
        resource: protected
            .get("resource")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

/// Daftarkan gateway sebagai OAuth client (RFC 7591).
pub async fn register(
    http: &reqwest::Client,
    registration_endpoint: &str,
    redirect_uri: &str,
    scope: &str,
) -> Result<(String, Option<String>)> {
    let mut body = json!({
        "client_name": "Multi-MCP Gateway",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none"
    });
    if !scope.is_empty() {
        body["scope"] = Value::String(scope.to_string());
    }
    let resp = http
        .post(registration_endpoint)
        .json(&body)
        .send()
        .await
        .context("gagal mendaftarkan OAuth client")?;
    let status = resp.status();
    let value: Value = resp.json().await.context("respons registrasi bukan JSON")?;
    if !status.is_success() {
        bail!("registrasi OAuth client ditolak ({}): {}", status.as_u16(), error_text(&value));
    }
    let client_id = value
        .get("client_id")
        .and_then(Value::as_str)
        .context("registrasi tidak mengembalikan client_id")?
        .to_string();
    let client_secret = value
        .get("client_secret")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok((client_id, client_secret))
}

pub fn authorize_url(
    server: &OAuthServer,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    state: &str,
    challenge: &str,
    resource: &str,
) -> Result<String> {
    let mut url = Url::parse(&server.authorization_endpoint).context("authorization_endpoint tidak valid")?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("response_type", "code");
        q.append_pair("client_id", client_id);
        q.append_pair("redirect_uri", redirect_uri);
        if !scope.is_empty() {
            q.append_pair("scope", scope);
        }
        q.append_pair("state", state);
        q.append_pair("code_challenge", challenge);
        q.append_pair("code_challenge_method", "S256");
        if !resource.is_empty() {
            q.append_pair("resource", resource);
        }
    }
    Ok(url.to_string())
}

pub async fn exchange_code(
    http: &reqwest::Client,
    token_endpoint: &str,
    client_id: &str,
    client_secret: Option<&str>,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
    resource: &str,
) -> Result<TokenResponse> {
    let mut form: Vec<(String, String)> = vec![
        ("grant_type".into(), "authorization_code".into()),
        ("code".into(), code.to_string()),
        ("redirect_uri".into(), redirect_uri.to_string()),
        ("client_id".into(), client_id.to_string()),
        ("code_verifier".into(), verifier.to_string()),
    ];
    if let Some(secret) = client_secret {
        form.push(("client_secret".into(), secret.to_string()));
    }
    if !resource.is_empty() {
        form.push(("resource".into(), resource.to_string()));
    }
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(&form)
        .finish();
    let resp = http
        .post(token_endpoint)
        .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .context("gagal menukar authorization code")?;
    let status = resp.status();
    let value: Value = resp.json().await.context("respons token bukan JSON")?;
    if !status.is_success() {
        bail!("tukar token ditolak ({}): {}", status.as_u16(), error_text(&value));
    }
    let access_token = value
        .get("access_token")
        .and_then(Value::as_str)
        .context("token endpoint tidak mengembalikan access_token")?
        .to_string();
    let refresh_token = value
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::to_string);
    let expires_at = value
        .get("expires_in")
        .and_then(Value::as_i64)
        .map(|secs| now() + secs);
    Ok(TokenResponse {
        access_token,
        refresh_token,
        expires_at,
    })
}

async fn fetch_json(http: &reqwest::Client, url: &str) -> Option<Value> {
    let resp = http.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<Value>().await.ok()
}

fn now() -> i64 {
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
