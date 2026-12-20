//! Masking secret values out of text a client or page will see.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

/// What replaces a secret.
pub const MASK: &str = "[masked]";

/// Secrets shorter than this are masked only as themselves: their encodings are too short to
/// tell from ordinary text.
pub const MIN_ENCODED: usize = 4;

/// Everything but the RFC 3986 unreserved characters.
const ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Every form of each secret that is looked for: the value itself and, for values of at least
/// `MIN_ENCODED` characters, its base64 (padded and not), base64url (padded and not) and
/// percent-encoded forms (upper and lower case hex, and `+` for space). Longest first, so a form
/// that contains another is masked whole.
pub fn forms(secrets: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in secrets {
        if s.is_empty() {
            continue;
        }
        out.push(s.clone());
        if s.chars().count() < MIN_ENCODED {
            continue;
        }
        for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
            out.push(engine.encode(s.as_bytes()));
        }
        let pct = utf8_percent_encode(s, ENCODE).to_string();
        out.push(lower_hex_escapes(&pct));
        out.push(pct.replace("%20", "+"));
        out.push(pct);
    }
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
    out
}

fn lower_hex_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        out.push(c);
        if c == '%' {
            for _ in 0..2 {
                if let Some(h) = chars.next() {
                    out.push(h.to_ascii_lowercase());
                }
            }
        }
    }
    out
}

/// Replace every occurrence of each secret, and of its base64, base64url and percent-encoded
/// forms (for secrets of 4 or more characters), with `[masked]`, longest first.
pub fn mask(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for f in forms(secrets) {
        if out.contains(&f) {
            out = out.replace(&f, MASK);
        }
    }
    out
}

/// `mask`, for text that was cut short: a trailing piece that could be the start of a secret
/// (or of one of its forms) is masked too, so the cut cannot reveal a prefix of a value.
pub fn mask_cut_end(text: &str, secrets: &[String]) -> String {
    let mut out = mask(text, secrets);
    let forms = forms(secrets);
    let mut longest = 0;
    for f in &forms {
        for (i, _) in f.char_indices().skip(1) {
            if i > longest && out.ends_with(&f[..i]) {
                longest = i;
            }
        }
    }
    if longest > 0 {
        out.truncate(out.len() - longest);
        out.push_str(MASK);
    }
    out
}

/// `mask`, for text whose start was cut off (a kept tail): a leading piece that could be the end
/// of a secret (or of one of its forms) is masked too.
pub fn mask_cut_start(text: &str, secrets: &[String]) -> String {
    let mut out = mask(text, secrets);
    let forms = forms(secrets);
    let mut longest = 0;
    for f in &forms {
        for (i, _) in f.char_indices().skip(1) {
            let suffix = &f[i..];
            if suffix.len() > longest && out.starts_with(suffix) {
                longest = suffix.len();
            }
        }
    }
    if longest > 0 {
        out.replace_range(..longest, MASK);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Vec<String> {
        vec![v.to_string()]
    }

    #[test]
    fn masks_the_value_and_every_encoding() {
        let secret = "p@ss w/rd?>~";
        let secrets = s(secret);
        let b64 = STANDARD.encode(secret);
        let b64np = STANDARD_NO_PAD.encode(secret);
        let url = URL_SAFE.encode(secret);
        let urlnp = URL_SAFE_NO_PAD.encode(secret);
        let pct = utf8_percent_encode(secret, ENCODE).to_string();
        assert_eq!(pct, "p%40ss%20w%2Frd%3F%3E~");
        let lower = "p%40ss%20w%2frd%3f%3e~";
        let plus = "p%40ss+w%2Frd%3F%3E~";
        for form in [secret, &b64, &b64np, &url, &urlnp, &pct, lower, plus] {
            let text = format!("before {form} after");
            assert_eq!(mask(&text, &secrets), "before [masked] after", "{form}");
        }
        // base64 and base64url differ for this value, so both are really exercised.
        assert_ne!(b64, url);
    }

    #[test]
    fn short_secrets_are_masked_only_as_themselves() {
        let secrets = s("abc");
        assert_eq!(mask("xabcx", &secrets), "x[masked]x");
        let b64 = STANDARD.encode("abc");
        assert_eq!(mask(&b64, &secrets), b64);
        assert_eq!(forms(&secrets), vec!["abc".to_string()]);
    }

    #[test]
    fn longest_first_and_empty_ignored() {
        let secrets = vec![String::new(), "token".into(), "token-extended".into()];
        assert_eq!(
            mask("a token-extended b token", &secrets),
            "a [masked] b [masked]"
        );
        assert_eq!(mask("plain", &[String::new()]), "plain");
    }

    #[test]
    fn several_occurrences() {
        let secrets = s("hunter2!");
        assert_eq!(
            mask("hunter2! and hunter2! again", &secrets),
            "[masked] and [masked] again"
        );
    }

    #[test]
    fn cut_edges_do_not_reveal_prefixes_or_suffixes() {
        let secrets = s("correcthorse");
        assert_eq!(mask_cut_end("output: corre", &secrets), "output: [masked]");
        assert_eq!(mask_cut_end("output: plain", &secrets), "output: plain");
        assert_eq!(
            mask_cut_start("horse and more", &secrets),
            "[masked] and more"
        );
        assert_eq!(mask_cut_start("nothing here", &secrets), "nothing here");
    }
}
