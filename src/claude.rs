//! Identitas akun Claude-in-Chrome yang ditetapkan server di Multi-MCP Gateway.
//!
//! Empat slot tetap (`claude-1`..`claude-4`) masing-masing mendapat token URL
//! unik yang diturunkan dari satu secret. Gateway memakai token pada path untuk
//! menentukan akun, membuang argumen identitas dari Claude, lalu menandatangani
//! envelope identitas yang hanya diteruskan ke upstream Iris. Iris Relay
//! memverifikasi tanda tangan itu dan menaruh identitas di luar argumen tool.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Secret untuk menurunkan URL/token unik tiap akun Claude di gateway.
pub const LINK_SECRET_ENV: &str = "MMG_CLAUDE_LINK_SECRET";
/// Secret bersama gateway <-> Iris Relay untuk menandatangani identitas.
pub const IDENTITY_SECRET_ENV: &str = "MMG_IRIS_IDENTITY_SECRET";
/// Nama field internal yang ditambahkan gateway hanya ke panggilan upstream Iris.
pub const IDENTITY_FIELD: &str = "_iris_identity";
const IDENTITY_VERSION: &str = "iris-claude-identity:v1";
const LINK_TOKEN_VERSION: &str = "mmg-claude-link:v1";
const IRIS_UPSTREAM_ID: &str = "iris";

#[derive(Debug, Clone)]
pub struct ClaudeAccountLink {
    pub slot: u8,
    pub account_id: &'static str,
    pub token: String,
}

pub fn account_id_for_slot(slot: u8) -> Option<&'static str> {
    match slot {
        1 => Some("claude-1"),
        2 => Some("claude-2"),
        3 => Some("claude-3"),
        4 => Some("claude-4"),
        _ => None,
    }
}

fn load_secret(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(raw) => {
            let secret = raw.trim().to_string();
            if secret.len() < 32 {
                bail!("env '{name}' terlalu pendek (minimal 32 karakter)");
            }
            Ok(Some(secret))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("env '{name}' bukan UTF-8 yang valid")
        }
    }
}

pub fn load_link_secret() -> Result<Option<String>> {
    load_secret(LINK_SECRET_ENV)
}

pub fn load_identity_secret() -> Result<Option<String>> {
    load_secret(IDENTITY_SECRET_ENV)
}

/// Bangun empat tautan akun stabil dari `MMG_CLAUDE_LINK_SECRET`.
pub fn load_account_links() -> Result<Vec<ClaudeAccountLink>> {
    let Some(secret) = load_link_secret()? else {
        return Ok(Vec::new());
    };
    Ok(account_links(&secret))
}

pub fn account_links(link_secret: &str) -> Vec<ClaudeAccountLink> {
    (1u8..=4)
        .map(|slot| ClaudeAccountLink {
            slot,
            account_id: account_id_for_slot(slot).expect("slots are 1..=4"),
            token: derive_account_token(link_secret, slot),
        })
        .collect()
}

pub fn account_path(token: &str) -> String {
    format!("/claude/{token}/mcp")
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut normalized = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        normalized[..digest.len()].copy_from_slice(&digest);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        inner_pad[i] ^= normalized[i];
        outer_pad[i] ^= normalized[i];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Token URL unik dan deterministik untuk satu slot akun. Token tidak pernah
/// dikirim ke Claude sebagai argumen tool; hanya menjadi bagian URL connector.
pub fn derive_account_token(link_secret: &str, slot: u8) -> String {
    let message = format!("{LINK_TOKEN_VERSION}:{slot}");
    hex_encode(&hmac_sha256(link_secret.as_bytes(), message.as_bytes()))
}

pub fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn identity_signature(secret: &str, account_id: &str, issued_at: u64) -> String {
    let message = format!("{IDENTITY_VERSION}\n{account_id}\n{issued_at}");
    hex_encode(&hmac_sha256(secret.as_bytes(), message.as_bytes()))
}

/// Tandatangani envelope identitas untuk satu panggilan upstream Iris.
pub fn identity_envelope(
    secret: &str,
    account_id: &str,
    issued_at: u64,
) -> Value {
    json!({
        "account_id": account_id,
        "issued_at": issued_at,
        "signature": identity_signature(secret, account_id, issued_at),
    })
}

/// Buang argumen yang tidak boleh ditentukan Claude lalu sisipkan envelope
/// identitas yang ditandatangani server. Mengembalikan `false` bila rahasia
/// belum dikonfigurasi.
pub fn attach_identity(
    arguments: &mut Option<Map<String, Value>>,
    account_id: &str,
    identity_secret: Option<&str>,
) -> bool {
    let args = arguments.get_or_insert_with(Map::new);
    args.remove(IDENTITY_FIELD);
    let Some(secret) = identity_secret else {
        return false;
    };
    args.remove("account_id");
    args.remove("provider");
    args.insert(
        IDENTITY_FIELD.to_string(),
        identity_envelope(secret, account_id, unix_seconds()),
    );
    true
}

/// Selalu buang field internal yang dikirim klien agar tidak bisa dipalsukan.
pub fn strip_identity(arguments: &mut Option<Map<String, Value>>) {
    if let Some(args) = arguments.as_mut() {
        args.remove(IDENTITY_FIELD);
    }
}

pub fn is_iris_upstream(upstream_id: &str) -> bool {
    upstream_id == IRIS_UPSTREAM_ID
}

pub fn validate_link_tokens(tokens: &[ClaudeAccountLink]) -> Result<()> {
    for (index, token) in tokens.iter().enumerate() {
        if token.token.len() != 64 || !token.token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!("token akun Claude tidak valid untuk slot {}", token.slot);
        }
        if tokens[..index]
            .iter()
            .any(|previous| bool::from(previous.token.as_bytes().ct_eq(token.token.as_bytes())))
        {
            bail!("token akun Claude harus unik untuk tiap slot");
        }
    }
    Ok(())
}

/// Cocokkan path request dengan daftar tautan akun secara waktu-konstan.
#[allow(dead_code)]
pub fn matches_account_path(path: &str, links: &[ClaudeAccountLink]) -> bool {
    for link in links {
        let base = account_path(&link.token);
        let with_slash = format!("{base}/");
        if bool::from(path.as_bytes().ct_eq(base.as_bytes()))
            || bool::from(path.as_bytes().ct_eq(with_slash.as_bytes()))
        {
            return true;
        }
    }
    false
}

/// Bangun URL siap tempel untuk ditampilkan lewat CLI/operator.
#[allow(dead_code)]
pub fn public_url(base_url: &str, token: &str) -> String {
    format!("{}{}", base_url.trim_end_matches('/'), account_path(token))
}

pub fn ensure_identity_for_links(
    links: &[ClaudeAccountLink],
    identity_secret: Option<&str>,
) -> Result<()> {
    if !links.is_empty() && identity_secret.is_none() {
        bail!(
            "env '{IDENTITY_SECRET_ENV}' wajib diset (minimal 32 karakter) saat '{LINK_SECRET_ENV}' aktif"
        );
    }
    validate_link_tokens(links)
}

pub type SharedIdentitySecret = Arc<str>;

pub fn identity_arc(secret: Option<String>) -> Option<SharedIdentitySecret> {
    secret.map(|value| Arc::<str>::from(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_slots_get_distinct_stable_tokens() {
        let links = account_links("0123456789abcdef0123456789abcdef");
        assert_eq!(links.len(), 4);
        assert_eq!(links[0].account_id, "claude-1");
        assert_eq!(links[3].account_id, "claude-4");
        validate_link_tokens(&links).unwrap();
        for (i, left) in links.iter().enumerate() {
            assert_eq!(
                left.token,
                derive_account_token("0123456789abcdef0123456789abcdef", left.slot)
            );
            for right in links.iter().skip(i + 1) {
                assert_ne!(left.token, right.token);
            }
        }
        assert_ne!(
            derive_account_token("0123456789abcdef0123456789abcdef", 1),
            derive_account_token("fedcba9876543210fedcba9876543210", 1)
        );
    }

    #[test]
    fn path_matching_is_exact() {
        let links = account_links("0123456789abcdef0123456789abcdef");
        assert!(matches_account_path(&account_path(&links[0].token), &links));
        assert!(matches_account_path(
            &format!("{}/", account_path(&links[0].token)),
            &links
        ));
        assert!(!matches_account_path("/mcp", &links));
        assert!(!matches_account_path("/claude/not-a-token/mcp", &links));
    }

    #[test]
    fn identity_envelope_strips_client_fields() {
        let mut args = Some(
            json!({
                "conversation_id": "conv_1",
                "account_id": "claude-4",
                "provider": "claude-4",
                "_iris_identity": "forged"
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        assert!(attach_identity(
            &mut args,
            "claude-1",
            Some("0123456789abcdef0123456789abcdef")
        ));
        let args = args.unwrap();
        assert!(!args.contains_key("account_id"));
        assert!(!args.contains_key("provider"));
        let envelope = args.get(IDENTITY_FIELD).unwrap();
        assert_eq!(envelope["account_id"], "claude-1");
        assert_eq!(envelope["signature"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn identity_envelope_uses_shared_hmac_message_format() {
        let envelope = identity_envelope(
            "0123456789abcdef0123456789abcdef",
            "claude-2",
            1_700_000_000,
        );
        assert_eq!(envelope["issued_at"], 1_700_000_000);
        // Cross-language vector also verified by the Node Iris Relay tests.
        assert_eq!(
            envelope["signature"].as_str().unwrap(),
            "11c135ecede2d11756c34dee5a28b1a8a4119255704209983c7e08fa81fc36e3"
        );
        let again = identity_envelope(
            "0123456789abcdef0123456789abcdef",
            "claude-2",
            1_700_000_000,
        );
        assert_eq!(envelope, again);
        assert_eq!(
            derive_account_token("0123456789abcdef0123456789abcdef", 1),
            "6eaaf867f6fb4284faa64a1c042bcfa7c644c069a205741eadcc2da37c3ede0e"
        );
    }
}
