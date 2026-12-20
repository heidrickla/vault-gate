//! Page building. Every value that came from a client, a store or a plug-in is passed through
//! `shown`: an allow-list renderer that keeps printable ASCII, newlines and tabs and writes every
//! other character as a visible `⟦U+XXXX⟧` mark (and invalid bytes as `⟦XX⟧`), so nothing in a
//! request can hide, reorder or imitate text; the result is then HTML-escaped. Pages carry one
//! inline script and one inline style, each allowed by a per-response CSP nonce.

/// HTML-escape text for element content and double-quoted attributes.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// The allow-list rendering of bytes: printable ASCII, `\n` and `\t` as they are; any other
/// character as `⟦U+XXXX⟧`; bytes that are not UTF-8 as `⟦XX⟧`.
pub fn render(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\n' || c == '\t' || (' '..='~').contains(&c) {
                out.push(c);
            } else {
                out.push_str(&format!("\u{27e6}U+{:04X}\u{27e7}", c as u32));
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\u{27e6}{b:02X}\u{27e7}"));
        }
    }
    out
}

/// Untrusted text for a page: rendered by allow-list, then escaped.
pub fn shown(s: &str) -> String {
    esc(&render(s.as_bytes()))
}

/// A hex digest in groups of eight, for comparing by eye.
pub fn grouped(hex: &str) -> String {
    hex.as_bytes()
        .chunks(8)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A script with every line numbered, rendered by allow-list.
pub fn numbered(bytes: &[u8]) -> String {
    let text = render(bytes);
    let lines: Vec<&str> = text.split('\n').collect();
    let count = if text.ends_with('\n') {
        lines.len() - 1
    } else {
        lines.len()
    };
    let width = count.max(1).to_string().len();
    let mut out = String::new();
    for (i, line) in lines.iter().take(count).enumerate() {
        out.push_str(&format!(
            "<span class=\"ln\">{:>width$}</span> {}\n",
            i + 1,
            esc(line)
        ));
    }
    out
}

/// Seconds since the epoch as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn time(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil(days as i64);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The Content-Security-Policy for an HTML page with this nonce.
pub fn csp(nonce: &str, allow_data_images: bool) -> String {
    let img = if allow_data_images {
        "img-src data:"
    } else {
        "img-src 'none'"
    };
    format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; \
connect-src 'self'; {img}; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    )
}

const STYLE: &str = r#"
body{font-family:system-ui,sans-serif;margin:0 auto;max-width:56rem;padding:1rem;line-height:1.4;color:#1b1b1b;background:#fafafa}
h1{font-size:1.4rem}h2{font-size:1.15rem;margin-top:1.5rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0}
th,td{text-align:left;padding:.3rem .5rem;border-bottom:1px solid #ddd;vertical-align:top;word-break:break-word}
pre{background:#f0f0f0;padding:.6rem;overflow-x:auto;white-space:pre-wrap;word-break:break-all}
.ln{color:#888;user-select:none}
.digest{font-family:monospace}
.state{font-weight:600}
.warn{color:#8a4b00}.error{color:#a00000}.ok{color:#0a6a0a}
button{font-size:1rem;padding:.5rem 1rem;margin:.25rem .5rem .25rem 0}
.approve{background:#0a6a0a;color:#fff;border:0}.reject{background:#a00000;color:#fff;border:0}
select,input,textarea{font-size:1rem;padding:.3rem;max-width:100%}
textarea{width:100%;min-height:6rem;font-family:monospace}
.hidden{display:none}
code{font-family:monospace;background:#f0f0f0;padding:0 .2rem}
"#;

/// A whole page. `body` is already-built HTML; `script` is the page's own script (trusted, from
/// this crate) or empty.
pub fn page(nonce: &str, title: &str, body: &str, script: &str) -> String {
    let script = if script.is_empty() {
        String::new()
    } else {
        format!("<script nonce=\"{nonce}\">{script}</script>")
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{}</title><style nonce=\"{nonce}\">{STYLE}</style></head>\
<body>{body}{script}</body></html>",
        esc(title)
    )
}

/// Base64url helpers and WebAuthn plumbing shared by the approval and enrollment scripts.
pub const SCRIPT_COMMON: &str = r#"
function b64uToBuf(s){s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';const b=atob(s);const u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u.buffer;}
function bufToB64u(buf){const u=new Uint8Array(buf);let s='';for(let i=0;i<u.length;i++)s+=String.fromCharCode(u[i]);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function pkOptions(data){const pk=Object.assign({},data.publicKey||data);pk.challenge=b64uToBuf(pk.challenge);
 if(pk.user&&typeof pk.user.id==='string'){pk.user=Object.assign({},pk.user,{id:b64uToBuf(pk.user.id)});}
 for(const k of ['allowCredentials','excludeCredentials']){if(Array.isArray(pk[k]))pk[k]=pk[k].map(c=>Object.assign({},c,{id:b64uToBuf(c.id)}));}
 return pk;}
function credJson(c){const r={id:c.id,rawId:bufToB64u(c.rawId),type:c.type,extensions:{},response:{clientDataJSON:bufToB64u(c.response.clientDataJSON)}};
 if(c.response.attestationObject)r.response.attestationObject=bufToB64u(c.response.attestationObject);
 if(c.response.authenticatorData)r.response.authenticatorData=bufToB64u(c.response.authenticatorData);
 if(c.response.signature)r.response.signature=bufToB64u(c.response.signature);
 if(c.response.userHandle)r.response.userHandle=bufToB64u(c.response.userHandle);
 return r;}
async function post(url,body){const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),credentials:'same-origin'});
 let j=null;try{j=await r.json();}catch(e){}
 if(!r.ok)throw new Error(j&&j.error?j.error.message:('HTTP '+r.status));return j;}
function say(el,text,cls){el.textContent=text;el.className=cls||'';}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_markup() {
        assert_eq!(
            shown("<script>alert('x')</script>&\""),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;&quot;"
        );
    }

    #[test]
    fn marks_invisible_and_reordering_characters() {
        // Right-to-left override, zero-width space, a Cyrillic letter, an escape, a bad byte.
        let s = render("a\u{202e}b\u{200b}c\u{0456}\u{1b}".as_bytes());
        assert_eq!(
            s,
            "a\u{27e6}U+202E\u{27e7}b\u{27e6}U+200B\u{27e7}c\u{27e6}U+0456\u{27e7}\u{27e6}U+001B\u{27e7}"
        );
        assert_eq!(render(b"x\xffy"), "x\u{27e6}FF\u{27e7}y");
        assert_eq!(render(b"tab\tline\n"), "tab\tline\n");
    }

    #[test]
    fn numbers_every_line() {
        let out = numbered(b"echo <a>\n\nexit 0\n");
        assert_eq!(
            out,
            "<span class=\"ln\">1</span> echo &lt;a&gt;\n<span class=\"ln\">2</span> \n<span class=\"ln\">3</span> exit 0\n"
        );
        // A last line without a newline is still shown.
        assert!(numbered(b"a\nb").contains("<span class=\"ln\">2</span> b"));
    }

    #[test]
    fn times() {
        assert_eq!(time(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(time(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(time(1_798_761_599), "2026-12-31 23:59:59 UTC");
    }

    #[test]
    fn grouping() {
        assert_eq!(grouped("0123456789abcdef01"), "01234567 89abcdef 01");
    }
}
