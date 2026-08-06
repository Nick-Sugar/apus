//! ホスト名と証明書名の照合 (RFC 6125 §6.4)。
//!
//! `subjectAltName` の `dNSName` だけを見る。`commonName` へのフォールバックは
//! RFC 2818 で非推奨、主要ブラウザでも 2017 年前後に廃止されているため実装しない。
//!
//! ワイルドカードの規則:
//!
//! - `*` は最も左のラベル全体を占めるときだけ有効 (`*.example.com` は可、
//!   `w*.example.com` や `*w.example.com` は不可)。
//! - `*` は 1 ラベルだけに一致する (`*.example.com` は `a.b.example.com` に一致しない)。
//! - ラベルが 3 つ未満の名前にはワイルドカードを認めない (`*.com` を防ぐ)。

use crate::infrastructure::certificates::x509s::iterate_dns_names;

/// ワイルドカードを認めるのに必要な最小ラベル数。
const MIN_WILDCARD_LABELS: usize = 3;

/// `subjectAltName` のいずれかがホスト名に一致するかを判定する。
pub fn matches_any_name(general_names: &[u8], host: &str) -> bool {
    let Some(host) = normalize_host(host) else {
        return false;
    };
    iterate_dns_names(general_names)
        .filter_map(|name| name.ok())
        .filter_map(|name| core::str::from_utf8(name).ok())
        .filter_map(normalize_host)
        .any(|pattern| matches_normalized(&pattern, &host))
}

/// 証明書中の名前 1 つがホスト名に一致するかを判定する。
pub fn matches_name(pattern: &str, host: &str) -> bool {
    let (Some(pattern), Some(host)) = (normalize_host(pattern), normalize_host(host)) else {
        return false;
    };
    matches_normalized(&pattern, &host)
}

/// 正規化済みの名前同士を照合する。
fn matches_normalized(pattern: &str, host: &str) -> bool {
    let Some(wildcard_suffix) = pattern.strip_prefix("*.") else {
        return pattern == host;
    };
    allows_wildcard(pattern) && matches_single_label(wildcard_suffix, host)
}

/// ワイルドカードの後続部分がホストの 2 ラベル目以降と一致するかを判定する。
fn matches_single_label(suffix: &str, host: &str) -> bool {
    let Some((first_label, rest)) = host.split_once('.') else {
        return false;
    };
    // 左端ラベルが空だとホスト自体が不正。
    !first_label.is_empty() && rest == suffix
}

/// このパターンにワイルドカードを認めてよいかを判定する。
fn allows_wildcard(pattern: &str) -> bool {
    // `*` は左端ラベル全体でなければならない。`*.` で始まる時点でこれは満たす。
    // 残るのはラベル数の下限。`*.com` のような広すぎる一致を防ぐ。
    pattern.split('.').count() >= MIN_WILDCARD_LABELS
}

/// 比較のためにホスト名を正規化する。
///
/// 大文字小文字を畳み、末尾の `.` を落とす。空文字や非 ASCII は拒否する
/// (国際化ドメイン名は呼び出し側で Punycode に変換しておく)。
fn normalize_host(host: &str) -> Option<String> {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || !trimmed.is_ascii() {
        return None;
    }
    if trimmed.split('.').any(str::is_empty) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::certificates::x509s::GENERAL_NAME_DNS;

    /// DNS 名の並びを `GeneralNames` の内容として組み立てる。
    fn build_general_names(names: &[&str]) -> Vec<u8> {
        let mut encoded = Vec::new();
        for name in names {
            encoded.push(GENERAL_NAME_DNS);
            encoded.push(name.len() as u8);
            encoded.extend(name.as_bytes());
        }
        encoded
    }

    #[test]
    fn matches_an_exact_name() {
        assert!(matches_name("example.com", "example.com"));
        assert!(!matches_name("example.com", "other.com"));
    }

    #[test]
    fn ignores_case_on_both_sides() {
        assert!(matches_name("EXAMPLE.com", "example.COM"));
    }

    #[test]
    fn ignores_a_trailing_root_dot() {
        assert!(matches_name("example.com.", "example.com"));
        assert!(matches_name("example.com", "example.com."));
    }

    #[test]
    fn matches_a_wildcard_against_one_label() {
        assert!(matches_name("*.example.com", "www.example.com"));
        assert!(matches_name("*.example.com", "api.example.com"));
    }

    #[test]
    fn refuses_a_wildcard_spanning_several_labels() {
        assert!(!matches_name("*.example.com", "a.b.example.com"));
    }

    #[test]
    fn refuses_a_wildcard_matching_the_bare_domain() {
        assert!(!matches_name("*.example.com", "example.com"));
    }

    #[test]
    fn refuses_a_partial_label_wildcard() {
        // RFC 6125 は `*` が左端ラベル全体を占めることを求める。
        assert!(!matches_name("w*.example.com", "www.example.com"));
        assert!(!matches_name("*w.example.com", "www.example.com"));
    }

    #[test]
    fn refuses_a_wildcard_on_a_public_suffix_shaped_name() {
        assert!(!matches_name("*.com", "example.com"));
        assert!(!matches_name("*", "example"));
    }

    #[test]
    fn refuses_names_with_empty_labels() {
        assert!(!matches_name("", ""));
        assert!(!matches_name("example..com", "example..com"));
        assert!(!matches_name("example.com", ""));
    }

    #[test]
    fn refuses_non_ascii_names() {
        // 国際化ドメイン名は呼び出し側で Punycode に変換しておく契約。
        assert!(!matches_name("日本.example", "日本.example"));
    }

    #[test]
    fn accepts_when_any_listed_name_matches() {
        let names = build_general_names(&["other.example", "*.example.com", "third.example"]);
        assert!(matches_any_name(&names, "www.example.com"));
        assert!(!matches_any_name(&names, "www.example.net"));
    }

    #[test]
    fn rejects_an_empty_name_list() {
        assert!(!matches_any_name(&[], "example.com"));
    }
}
