//! Small string helpers shared by the channels.

/// Percent-encode everything but RFC 3986 unreserved characters (path segments and form values).
pub fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Slack's escaping for message text: only `&`, `<` and `>` are special (api.slack.com, "Formatting
/// text for app surfaces"), and left alone `<!channel>` or `<@U123>` would ping people.
pub fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Discord's markdown: a backslash before each character that formats text, so a name shows as
/// it is written (`alice_laptop`, not an italic). The mention syntax `<@id>` and `<#id>` goes the
/// same way, and `allowed_mentions` with no parse types is sent as well.
pub fn discord_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(
            c,
            '\\' | '*' | '_' | '~' | '`' | '|' | '>' | '<' | '#' | '[' | ']' | '(' | ')' | '@'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Replace control characters (newlines in a header or a log line are never wanted) and the
/// invisible characters that reorder or hide text (bidirectional overrides, zero-width marks)
/// with spaces.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
            {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// The scheme and host of a URL, for validation: `("https", "example.com")`.
pub fn scheme_host(url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        stripped.split(']').next()?
    } else {
        hostport.split(':').next()?
    };
    if host.is_empty() {
        return None;
    }
    Some((scheme, host))
}

pub fn is_loopback(host: &str) -> bool {
    host == "localhost" || host == "::1" || host.starts_with("127.")
}

/// A URL is acceptable when it is http(s) and has a host.
pub fn check_http_url(url: &str, what: &str) -> crate::Result<()> {
    match scheme_host(url) {
        Some(("http" | "https", _)) => Ok(()),
        _ => Err(gate_core::Error::Invalid(format!(
            "{what} must be an http:// or https:// URL"
        ))),
    }
}

/// A URL that carries a secret (a webhook) must be https, except to this machine.
pub fn check_secret_url(url: &str, what: &str) -> crate::Result<()> {
    match scheme_host(url) {
        Some(("https", _)) => Ok(()),
        Some(("http", h)) if is_loopback(h) => Ok(()),
        _ => Err(gate_core::Error::Invalid(format!(
            "{what} must be an https:// URL"
        ))),
    }
}

/// Replace every occurrence of a secret in a message.
pub fn redact(msg: &str, secrets: &[&str]) -> String {
    let mut out = msg.to_string();
    for s in secrets {
        if s.len() >= 4 {
            out = out.replace(s, "<redacted>");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes() {
        assert_eq!(pct_encode("!room:example.com"), "%21room%3Aexample.com");
        assert_eq!(pct_encode("a b&c"), "a%20b%26c");
        assert_eq!(pct_encode("é"), "%C3%A9");
        assert_eq!(
            html_escape("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
        assert_eq!(clean("a\nb\r\tc"), "a b  c");
        assert_eq!(clean("a\u{202e}b\u{200b}c\u{feff}"), "a b c ");
        assert_eq!(
            discord_escape("a_b*c~d`e|f>g\\h"),
            "a\\_b\\*c\\~d\\`e\\|f\\>g\\\\h"
        );
        assert_eq!(slack_escape("<!channel> a&b"), "&lt;!channel&gt; a&amp;b");
    }

    #[test]
    fn urls() {
        assert_eq!(
            scheme_host("https://u:p@example.com:8443/x?y"),
            Some(("https", "example.com"))
        );
        assert_eq!(scheme_host("http://[::1]:80/"), Some(("http", "::1")));
        assert_eq!(scheme_host("example.com"), None);
        assert_eq!(scheme_host("https:///x"), None);
        assert!(check_http_url("ftp://example.com", "url").is_err());
        assert!(check_secret_url("http://example.com/hook", "x").is_err());
        assert!(check_secret_url("http://127.0.0.1:9/hook", "x").is_ok());
        assert!(check_secret_url("https://example.com/hook", "x").is_ok());
    }

    #[test]
    fn redacts() {
        assert_eq!(
            redact("bad https://h/SECRET1 end", &["SECRET1"]),
            "bad https://h/<redacted> end"
        );
        assert_eq!(redact("abc", &["a"]), "abc");
    }
}
