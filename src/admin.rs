//! Admin API + halaman UI untuk mengelola connector MCP, izin tool, dan login OAuth.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use crate::{
    auth::now,
    config::validate_upstream_url,
    gateway::{Registry, upstream_config_from_record},
    namespace::public_name,
    oauth,
    store::{PersistedState, Store, StoredAuth, StoredConnector},
    upstream::Health,
};

pub const UI_HTML: &str = include_str!("ui/index.html");

#[derive(Clone)]
pub struct AdminState {
    pub registry: Arc<Registry>,
    pub store: Arc<Store>,
    pub token: Arc<Vec<u8>>,
    pub http: reqwest::Client,
}

impl AdminState {
    pub fn new(registry: Arc<Registry>, store: Arc<Store>, token: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            registry,
            store,
            token: Arc::new(token),
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        })
    }
}

/// Rute API yang wajib bearer token.
pub fn api_router(state: Arc<AdminState>) -> Router {
    Router::new()
        .route("/admin/api/connectors", get(list_connectors).post(create_connector))
        .route("/admin/api/connectors/{id}", get(connector_detail).delete(delete_connector))
        .route("/admin/api/connectors/{id}/permissions", put(set_permissions))
        .route("/admin/api/connectors/{id}/preset", post(apply_preset))
        .route("/admin/api/connectors/{id}/oauth/start", post(oauth_start))
        .route("/admin/api/connectors/{id}/approve", post(approve_once))
        .route("/admin/api/connectors/{id}/reconnect", post(reconnect))
        .layer(middleware::from_fn_with_state(state.clone(), admin_guard))
        .with_state(state)
}

/// Callback OAuth (tanpa bearer; keamanan dari parameter `state` sekali pakai).
pub fn callback_router(state: Arc<AdminState>) -> Router {
    Router::new()
        .route("/admin/oauth/callback", get(oauth_callback))
        .with_state(state)
}

/// Guard API dashboard: cek bearer token, lalu sinkronkan state dari store bersama
/// supaya instance mana pun melihat connector/kredensial/izin yang sama.
async fn admin_guard(State(state): State<Arc<AdminState>>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let ok = presented.is_some_and(|t| bool::from(t.as_bytes().ct_eq(state.token.as_slice())));
    if !ok {
        return (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")], "unauthorized")
            .into_response();
    }
    if let Err(e) = state.registry.sync_from_store().await {
        tracing::warn!(error = %e, "gagal sinkronisasi state dari store");
    }
    // Di serverless, instance bisa dibekukan setelah respons. Untuk request dashboard
    // (GET daftar/detail), tahan sebentar selama ada upstream yang Connecting supaya
    // proses koneksi punya waktu selesai dan status yang ditampilkan tidak menyesatkan.
    if req.method() == axum::http::Method::GET
        && req.uri().path().starts_with("/admin/api/connectors")
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while state.registry.status().iter().any(|s| s.state == Health::Connecting)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }
    next.run(req).await
}

pub async fn ui_index() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], UI_HTML)
}

// ------------------------------------------------------------------ helpers

fn bad(msg: impl Into<String>) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg.into() }))).into_response()
}

fn internal(msg: impl Into<String>) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": msg.into() }))).into_response()
}

fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut last_us = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_us = false;
        } else if !last_us && !out.is_empty() {
            out.push('_');
            last_us = true;
        }
    }
    let out = out.trim_matches('_').to_string();
    let mut out = if out.is_empty() { "mcp".to_string() } else { out };
    if !out.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
        out.insert(0, 'm');
    }
    out.truncate(24);
    out.trim_end_matches('_').to_string()
}

fn base_url(headers: &HeaderMap) -> String {
    if let Ok(v) = std::env::var("MMG_PUBLIC_BASE_URL") {
        if !v.trim().is_empty() {
            return v.trim().trim_end_matches('/').to_string();
        }
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost:8080");
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_else(|| {
            if host.starts_with("localhost") || host.starts_with("127.") {
                "http"
            } else {
                "https"
            }
        });
    format!("{proto}://{host}")
}

fn auth_kind(st: &AdminState, id: &str) -> &'static str {
    if let Some(up) = st.registry.upstream(id) {
        if let Some(auth) = &up.auth {
            return auth.kind();
        }
        if up.cfg.bearer_token_env.is_some() {
            return "bearer_env";
        }
    }
    "none"
}

fn state_label(up: &crate::upstream::Upstream) -> Value {
    let s = up.status();
    json!({
        "id": s.id,
        "name": s.name,
        "transport": s.transport,
        "state": s.state,
        "tool_count": s.discovered_tools,
        "seconds_in_state": s.seconds_in_state,
        "failed_attempts": s.failed_attempts,
        "last_error": s.last_error,
    })
}

fn connector_summary(st: &AdminState, id: &str) -> Value {
    let Some(up) = st.registry.upstream(id) else {
        return json!({ "id": id });
    };
    let s = up.status();
    let source = if st.registry.is_static(id) { "config" } else { "ui" };
    let stored_url = st.registry.upstream(id).and_then(|u| u.cfg.url.clone());
    json!({
        "id": id,
        "name": s.name,
        "url": stored_url.unwrap_or_default(),
        "transport": s.transport,
        "state": s.state,
        "tool_count": s.discovered_tools,
        "seconds_in_state": s.seconds_in_state,
        "failed_attempts": s.failed_attempts,
        "last_error": s.last_error,
        "auth": auth_kind(st, id),
        "source": source,
        "removable": source == "ui",
    })
}

async fn save_permissions(st: &AdminState, id: &str, map: BTreeMap<String, String>) -> Result<(), String> {
    st.registry.set_permissions(id, map.clone());
    let id_owned = id.to_string();
    st.store
        .update(move |state| {
            state.permissions.insert(id_owned, map);
            Ok(())
        })
        .await
        .map_err(|e| format!("gagal menyimpan izin: {e:#}"))?;
    Ok(())
}

// ------------------------------------------------------------------ handlers

async fn list_connectors(State(st): State<Arc<AdminState>>) -> Response {
    let connectors: Vec<Value> = st
        .registry
        .upstream_ids()
        .iter()
        .map(|id| connector_summary(&st, id))
        .collect();
    Json(json!({
        "connectors": connectors,
        "storage": st.store.kind(),
        "durable": st.store.durable(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct CreateConnector {
    name: String,
    url: String,
    #[serde(default)]
    auth_type: String,
    #[serde(default)]
    token: String,
}

async fn create_connector(
    State(st): State<Arc<AdminState>>,
    headers: HeaderMap,
    Json(body): Json<CreateConnector>,
) -> Response {
    let name = body.name.trim().to_string();
    if name.is_empty() {
        return bad("Nama connector wajib diisi.");
    }
    let url = body.url.trim().to_string();
    if url.is_empty() {
        return bad("URL MCP wajib diisi.");
    }

    // ID unik dari nama.
    let base_id = slugify(&name);
    let existing = st.registry.upstream_ids();
    let mut id = base_id.clone();
    let mut n = 2;
    while existing.iter().any(|e| e == &id) {
        id = format!("{}_{}", &base_id[..base_id.len().min(20)], n);
        n += 1;
    }

    if let Err(e) = validate_upstream_url(&id, &url, false) {
        return bad(format!("{e:#}"));
    }

    let auth_type = if body.auth_type.is_empty() { "none".to_string() } else { body.auth_type.to_lowercase() };
    let auth = match auth_type.as_str() {
        "none" => StoredAuth::None,
        "bearer" => {
            let token = body.token.trim().to_string();
            if token.is_empty() {
                return bad("Token wajib diisi untuk autentikasi Bearer.");
            }
            StoredAuth::Bearer { token }
        }
        "oauth" => {
            let redirect_uri = format!("{}/admin/oauth/callback", base_url(&headers));
            let server = match oauth::discover(&st.http, &url).await {
                Ok(s) => s,
                Err(e) => return bad(format!("OAuth discovery gagal: {e:#}")),
            };
            let Some(reg) = server.registration_endpoint.as_deref() else {
                return bad("Server OAuth tidak menyediakan dynamic client registration (registration_endpoint).");
            };
            let scope = server.scopes.join(" ");
            let (client_id, client_secret) = match oauth::register(&st.http, reg, &redirect_uri, &scope).await {
                Ok(v) => v,
                Err(e) => return bad(format!("Registrasi OAuth gagal: {e:#}")),
            };
            let resource = server.resource.clone().unwrap_or_else(|| url.clone());
            StoredAuth::OAuth {
                access_token: None,
                refresh_token: None,
                expires_at: None,
                token_endpoint: server.token_endpoint.clone(),
                client_id,
                client_secret,
                resource: Some(resource),
                scope: if scope.is_empty() { None } else { Some(scope) },
            }
        }
        other => return bad(format!("auth_type tidak dikenal: {other}")),
    };
    let needs_oauth = matches!(auth, StoredAuth::OAuth { .. });

    let record = StoredConnector {
        id: id.clone(),
        name,
        url,
        auth,
        permissions: BTreeMap::new(),
        created_at: now().max(0) as u64,
    };

    let rec = record.clone();
    if let Err(e) = st
        .store
        .update(move |state: &mut PersistedState| {
            state.connectors.push(rec);
            Ok(())
        })
        .await
    {
        return internal(format!("gagal menyimpan connector: {e:#}"));
    }
    if let Err(e) = st.registry.add_dynamic(&record) {
        return internal(format!("gagal menjalankan connector: {e:#}"));
    }

    Json(json!({ "id": id, "needs_oauth": needs_oauth })).into_response()
}

async fn delete_connector(State(st): State<Arc<AdminState>>, Path(id): Path<String>) -> Response {
    if st.registry.is_static(&id) {
        return bad("Connector ini didefinisikan di file konfigurasi (mmg.toml) dan tidak bisa dihapus dari UI.");
    }
    if !st.registry.remove(&id) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "connector tidak ditemukan" }))).into_response();
    }
    let _ = st
        .store
        .update(move |state| {
            state.connectors.retain(|c| c.id != id);
            state.permissions.remove(&id);
            Ok(())
        })
        .await;
    Json(json!({ "ok": true })).into_response()
}

async fn connector_detail(State(st): State<Arc<AdminState>>, Path(id): Path<String>) -> Response {
    let Some(up) = st.registry.upstream(&id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "connector tidak ditemukan" }))).into_response();
    };
    let stored_perms = st.registry.permissions_of(&id);
    let tools_raw = st.registry.tools_of(&id);
    let mut tools: Vec<Value> = tools_raw
        .iter()
        .map(|t| {
            let original = t.name.to_string();
            let public = public_name(up.cfg.prefix(), st.registry.separator(), &original);
            json!({
                "name": original,
                "public": public,
                "description": t.description,
                "permission": stored_perms.get(&original).cloned().unwrap_or_else(|| "allow".into()),
            })
        })
        .collect();
    // Izin tersimpan untuk tool yang belum ter-discovery (mis. upstream sedang offline).
    for (tool, perm) in &stored_perms {
        if !tools.iter().any(|t| t["name"] == tool.as_str()) {
            tools.push(json!({
                "name": tool,
                "public": public_name(up.cfg.prefix(), st.registry.separator(), tool),
                "description": null,
                "permission": perm,
            }));
        }
    }
    let mut summary = connector_summary(&st, &id);
    if let Some(obj) = summary.as_object_mut() {
        obj.insert("prefix".into(), Value::String(up.cfg.prefix().to_string()));
        obj.insert("separator".into(), Value::String(st.registry.separator().to_string()));
        obj.insert("status".into(), state_label(&up));
        obj.insert("permissions".into(), json!(stored_perms));
        obj.insert("auth_kind".into(), Value::String(auth_kind(&st, &id).to_string()));
    }
    Json(json!({ "connector": summary, "tools": tools })).into_response()
}

#[derive(Deserialize)]
struct PermissionsBody {
    permissions: BTreeMap<String, String>,
}

async fn set_permissions(
    State(st): State<Arc<AdminState>>,
    Path(id): Path<String>,
    Json(body): Json<PermissionsBody>,
) -> Response {
    if st.registry.upstream(&id).is_none() {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "connector tidak ditemukan" }))).into_response();
    }
    let mut clean = BTreeMap::new();
    for (tool, perm) in body.permissions {
        let p = perm.to_lowercase();
        if !matches!(p.as_str(), "allow" | "ask" | "deny") {
            return bad(format!("izin tidak valid untuk '{tool}': {perm}"));
        }
        clean.insert(tool, p);
    }
    match save_permissions(&st, &id, clean).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct PresetBody {
    preset: String,
}

async fn apply_preset(
    State(st): State<Arc<AdminState>>,
    Path(id): Path<String>,
    Json(body): Json<PresetBody>,
) -> Response {
    if st.registry.upstream(&id).is_none() {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "connector tidak ditemukan" }))).into_response();
    }
    let mut names: Vec<String> = st
        .registry
        .tools_of(&id)
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    for k in st.registry.permissions_of(&id).keys() {
        if !names.contains(k) {
            names.push(k.clone());
        }
    }

    let mut map = BTreeMap::new();
    match body.preset.as_str() {
        "allow_all" => {
            for n in names {
                map.insert(n, "allow".into());
            }
        }
        "ask_all" => {
            for n in names {
                map.insert(n, "ask".into());
            }
        }
        "deny_all" => {
            for n in names {
                map.insert(n, "deny".into());
            }
        }
        "readonly" => {
            for n in names {
                let lower = n.to_lowercase();
                let read_only = lower.starts_with("read_")
                    || lower.starts_with("get_")
                    || lower.starts_with("list_")
                    || lower.starts_with("search_")
                    || lower.starts_with("find_")
                    || lower == "whoami"
                    || lower.contains("_status");
                map.insert(n, if read_only { "allow".into() } else { "ask".into() });
            }
        }
        "reset" => {}
        other => return bad(format!("preset tidak dikenal: {other}")),
    }

    match save_permissions(&st, &id, map).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct ApproveBody {
    tool: String,
}

async fn approve_once(
    State(st): State<Arc<AdminState>>,
    Path(id): Path<String>,
    Json(body): Json<ApproveBody>,
) -> Response {
    let key = format!("mmg:approve:{id}:{}", body.tool);
    match st.store.set_flag(&key, Duration::from_secs(300)).await {
        Ok(()) => Json(json!({ "ok": true, "expires_in_secs": 300 })).into_response(),
        Err(e) => internal(format!("gagal menyimpan persetujuan: {e:#}")),
    }
}

async fn reconnect(State(st): State<Arc<AdminState>>, Path(id): Path<String>) -> Response {
    if st.registry.restart(&id) {
        Json(json!({ "ok": true })).into_response()
    } else {
        (StatusCode::NOT_FOUND, Json(json!({ "error": "connector tidak ditemukan" }))).into_response()
    }
}

async fn oauth_start(State(st): State<Arc<AdminState>>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    let state_data = match st.store.load().await {
        Ok(s) => s,
        Err(e) => return internal(format!("gagal membaca state: {e:#}")),
    };
    let Some(rec) = state_data.connectors.iter().find(|c| c.id == id) else {
        return bad("Connector ini bukan connector OAuth yang dikelola UI (mungkin berasal dari config).");
    };
    let StoredAuth::OAuth { client_id, client_secret, scope, .. } = rec.auth.clone() else {
        return bad("Connector ini tidak memakai autentikasi OAuth.");
    };
    let server = match oauth::discover(&st.http, &rec.url).await {
        Ok(s) => s,
        Err(e) => return bad(format!("OAuth discovery gagal: {e:#}")),
    };
    let redirect_uri = format!("{}/admin/oauth/callback", base_url(&headers));
    let scope = scope.unwrap_or_else(|| server.scopes.join(" "));
    let resource = server.resource.clone().unwrap_or_else(|| rec.url.clone());
    let (verifier, challenge) = oauth::pkce_pair();
    let oauth_state = oauth::random_token();
    let authorize_url = match oauth::authorize_url(
        &server,
        &client_id,
        &redirect_uri,
        &scope,
        &oauth_state,
        &challenge,
        &resource,
    ) {
        Ok(u) => u,
        Err(e) => return internal(format!("gagal membangun URL otorisasi: {e:#}")),
    };
    let pending = json!({
        "connector_id": id,
        "verifier": verifier,
        "client_id": client_id,
        "client_secret": client_secret,
        "token_endpoint": server.token_endpoint,
        "redirect_uri": redirect_uri,
        "resource": resource,
    });
    let key = format!("mmg:pending:{oauth_state}");
    if let Err(e) = st.store.put_pending(&key, pending.to_string(), Duration::from_secs(600)).await {
        return internal(format!("gagal menyimpan sesi OAuth: {e:#}"));
    }
    Json(json!({ "authorize_url": authorize_url })).into_response()
}

#[derive(Deserialize)]
struct PendingOAuth {
    connector_id: String,
    verifier: String,
    client_id: String,
    client_secret: Option<String>,
    token_endpoint: String,
    redirect_uri: String,
    resource: String,
}

async fn oauth_callback(State(st): State<Arc<AdminState>>, Query(params): Query<BTreeMap<String, String>>) -> Response {
    let page = |ok: bool, title: &str, msg: &str| -> Response {
        let color = if ok { "#16a34a" } else { "#dc2626" };
        Html(format!(
            "<!doctype html><html><head><meta charset='utf-8'><title>{title}</title>\
             <style>body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;\
             align-items:center;justify-content:center;height:100vh;margin:0}}div{{background:#1e293b;padding:32px 40px;\
             border-radius:12px;max-width:520px;text-align:center}}h1{{color:{color};font-size:20px}}a{{color:#60a5fa}}</style>\
             </head><body><div><h1>{title}</h1><p>{msg}</p><p><a href='/'>Kembali ke dashboard</a></p></div></body></html>"
        ))
        .into_response()
    };

    if let Some(err) = params.get("error") {
        let desc = params.get("error_description").cloned().unwrap_or_default();
        return page(false, "Login OAuth gagal", &format!("{err}: {desc}"));
    }
    let (Some(code), Some(oauth_state)) = (params.get("code"), params.get("state")) else {
        return page(false, "Login OAuth gagal", "Parameter code/state tidak ada.");
    };
    let key = format!("mmg:pending:{oauth_state}");
    let pending_raw = match st.store.take_pending(&key).await {
        Ok(Some(v)) => v,
        _ => return page(false, "Login OAuth gagal", "Sesi OAuth tidak ditemukan atau sudah kedaluwarsa. Ulangi dari dashboard."),
    };
    let pending: PendingOAuth = match serde_json::from_str(&pending_raw) {
        Ok(p) => p,
        Err(_) => return page(false, "Login OAuth gagal", "Sesi OAuth rusak."),
    };

    let tokens = match oauth::exchange_code(
        &st.http,
        &pending.token_endpoint,
        &pending.client_id,
        pending.client_secret.as_deref(),
        code,
        &pending.verifier,
        &pending.redirect_uri,
        &pending.resource,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => return page(false, "Login OAuth gagal", &format!("{e:#}")),
    };

    let cid = pending.connector_id.clone();
    let updated = match st
        .store
        .update(move |state| {
            if let Some(c) = state.connectors.iter_mut().find(|c| c.id == cid) {
                if let StoredAuth::OAuth { access_token, refresh_token, expires_at, .. } = &mut c.auth {
                    *access_token = Some(tokens.access_token.clone());
                    *refresh_token = tokens.refresh_token.clone();
                    *expires_at = tokens.expires_at;
                }
            }
            Ok(())
        })
        .await
    {
        Ok(s) => s,
        Err(e) => return page(false, "Login OAuth gagal", &format!("gagal menyimpan token: {e:#}")),
    };

    if let Some(rec) = updated.connectors.iter().find(|c| c.id == pending.connector_id) {
        if let Err(e) = st.registry.replace_dynamic(rec) {
            return page(false, "Login OAuth gagal", &format!("token tersimpan, tapi gagal menjalankan connector: {e:#}"));
        }
    }
    page(true, "Login OAuth berhasil", "Connector sudah tersambung. Tutup tab ini dan kembali ke dashboard MMG.")
}

// Pastikan tipe-tipe ini dipakai (menghindari warning unused) dan connector dari record
// bisa dibangun ulang dengan helper yang sama seperti saat hydrate.
#[allow(dead_code)]
fn _config_from_record(rec: &StoredConnector) -> crate::config::UpstreamConfig {
    upstream_config_from_record(rec)
}
