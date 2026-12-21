//! Namespace Manager: pembentukan nama tool publik yang stabil dan unik, plus
//! pencocokan kebijakan allow/deny.

/// Batas panjang nama tool yang aman untuk klien LLM (pola `^[a-zA-Z0-9_-]{1,64}$`).
pub const MAX_TOOL_NAME_LEN: usize = 64;

/// Nama publik = `prefix + separator + nama_asli`, disanitasi ke `[A-Za-z0-9_-]`.
///
/// Deterministik: input yang sama selalu menghasilkan nama yang sama (penting agar
/// konfigurasi tool di sisi klien tidak berubah-ubah). Bila melebihi 64 karakter,
/// nama dipotong dan diberi sidik jari FNV-1a dari nama lengkap agar tetap unik.
pub fn public_name(prefix: &str, separator: &str, original: &str) -> String {
    let mut full: String = format!("{prefix}{separator}{original}")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    if full.len() > MAX_TOOL_NAME_LEN {
        let hash = fnv1a(full.as_bytes());
        full.truncate(MAX_TOOL_NAME_LEN - 9);
        full.push_str(&format!("_{hash:08x}"));
    }
    full
}

fn fnv1a(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in bytes {
        h ^= u32::from(*b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Pencocok sederhana: `*` (semua), `awalan*`, `*akhiran`, atau persis sama.
pub fn pattern_matches(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    match (pattern.strip_prefix('*'), pattern.strip_suffix('*')) {
        (Some(suffix), None) => name.ends_with(suffix),
        (None, Some(prefix)) => name.starts_with(prefix),
        _ => pattern == name,
    }
}

/// Kebijakan eksposur: `deny` menang atas `allow`; `allow` kosong berarti semua.
pub fn is_exposed(allow: &[String], deny: &[String], name: &str) -> bool {
    if deny.iter().any(|p| pattern_matches(p, name)) {
        return false;
    }
    allow.is_empty() || allow.iter().any(|p| pattern_matches(p, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_stable_prefixed_names() {
        assert_eq!(public_name("sb", "__", "search_notes"), "sb__search_notes");
        assert_eq!(public_name("sb", "__", "search_notes"), public_name("sb", "__", "search_notes"));
    }

    #[test]
    fn sanitizes_invalid_characters() {
        assert_eq!(public_name("gh", "__", "repos.list/all"), "gh__repos_list_all");
    }

    #[test]
    fn long_names_are_capped_and_distinct() {
        let a = public_name("sb", "__", &"x".repeat(80));
        let b = public_name("sb", "__", &format!("{}y", "x".repeat(79)));
        assert!(a.len() <= MAX_TOOL_NAME_LEN && b.len() <= MAX_TOOL_NAME_LEN);
        assert_ne!(a, b);
    }

    #[test]
    fn policy_matching() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(is_exposed(&[], &[], "anything"));
        assert!(is_exposed(&s(&["read_*"]), &[], "read_note"));
        assert!(!is_exposed(&s(&["read_*"]), &[], "write_note"));
        assert!(!is_exposed(&[], &s(&["delete_*"]), "delete_note"));
        assert!(!is_exposed(&s(&["*"]), &s(&["delete_note"]), "delete_note"));
        assert!(is_exposed(&s(&["*_note"]), &[], "read_note"));
    }
}
