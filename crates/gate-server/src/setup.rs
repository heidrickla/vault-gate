//! The setup page (posture, CA fingerprint, first-approver enrollment links), the enrollment
//! pages behind one-time links, the CA download, ACME http-01 answers and the health check.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use gate_core::config::TlsSource;
use gate_core::plugin::Admit;
use gate_core::policy::MethodKind;
use gate_core::posture::{Report, Severity};
use gate_core::{Error, fsio, ids};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::app::{ApiError, App, Bucket, Enrolling, blocking, lock, parse_json};
use crate::enroll::Grant;
use crate::html::{self, esc, shown};
use crate::jsonfile::{ct_eq, token_hash};
use crate::pages::{error_page, html_response};
use crate::source::Source;

/// How long a link made on the setup page lasts.
pub const SETUP_LINK_SECS: u64 = 1800;

pub async fn healthz() -> &'static str {
    "ok\n"
}

pub async fn acme_challenge(State(app): State<Arc<App>>, Path(token): Path<String>) -> Response {
    let ok = !token.is_empty()
        && token.len() <= 256
        && token
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
    match ok.then(|| (app.deps.http01)(&token)).flatten() {
        Some(k) => ([(header::CONTENT_TYPE, "text/plain")], k).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// vault-gate's own CA certificate (self-signed TLS), PEM, if it exists.
fn ca_pem(app: &App) -> Option<String> {
    if app.deps.cfg.tls.source != TlsSource::SelfSigned {
        return None;
    }
    let b = fsio::read_capped(&app.deps.cfg.paths.tls_dir().join("ca.crt"), 1 << 16).ok()??;
    let s = String::from_utf8(b).ok()?;
    s.contains("-----BEGIN CERTIFICATE-----").then_some(s)
}

/// SHA-256 of the first certificate's DER in a PEM, as colon-separated upper-case hex.
pub fn pem_fingerprint(pem: &str) -> Option<String> {
    let start = pem.find("-----BEGIN CERTIFICATE-----")? + "-----BEGIN CERTIFICATE-----".len();
    let end = start + pem[start..].find("-----END CERTIFICATE-----")?;
    let b64: String = pem[start..end].split_whitespace().collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let hex = fsio::sha256_hex(&der).to_uppercase();
    Some(
        hex.as_bytes()
            .chunks(2)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join(":"),
    )
}

pub async fn ca_cert(State(app): State<Arc<App>>) -> Response {
    match ca_pem(&app) {
        Some(pem) => (
            [
                (header::CONTENT_TYPE, "application/x-x509-ca-cert"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"vault-gate-ca.crt\"",
                ),
            ],
            pem,
        )
            .into_response(),
        None => error_page(
            StatusCode::NOT_FOUND,
            "No CA certificate",
            "This server does not use its own certificate authority.",
        ),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct TokenQuery {
    pub token: String,
}

/// Check the setup token; None when it matches.
fn setup_refusal(app: &App, src: &Source, given: &str) -> Option<Response> {
    if !app
        .limiter
        .allow(&src.key(), Bucket::Setup, gate_core::now())
    {
        return Some(error_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many tries",
            "Wait a minute and try again.",
        ));
    }
    let path = app.deps.cfg.paths.setup_token();
    let want = match fsio::read_capped(&path, 4096) {
        Ok(Some(b)) => String::from_utf8_lossy(&b).trim().to_string(),
        _ => String::new(),
    };
    if want.is_empty() {
        return Some(error_page(
            StatusCode::NOT_FOUND,
            "The setup page is closed",
            "There is no setup token. vault-gate writes one at first start; run vault-gate doctor for the same report in a terminal.",
        ));
    }
    if !ct_eq(given.trim(), &want) {
        app.audit(
            "refuse",
            &src.key(),
            None,
            json!({ "page": "setup", "why": "wrong setup token" }),
        );
        return Some(error_page(
            StatusCode::FORBIDDEN,
            "Wrong setup token",
            "Open the setup link vault-gate printed at first start.",
        ));
    }
    None
}

fn severity(s: Severity) -> (&'static str, &'static str) {
    match s {
        Severity::Info => ("info", ""),
        Severity::Warn => ("warn", "warn"),
        Severity::Error => ("error", "error"),
    }
}

fn report_html(r: &Report) -> String {
    let mut s =
        String::from("<h2>Pieces</h2><table><tr><th>piece</th><th>level</th><th>now</th></tr>");
    for p in &r.pieces {
        s.push_str(&format!(
            "<tr><td>{}</td><td class=\"state\">{}</td><td>{}</td></tr>",
            esc(p.piece.name()),
            esc(&p.level.to_string()),
            shown(&p.summary)
        ));
    }
    s.push_str("</table><h2>Findings</h2>");
    if r.findings.is_empty() {
        s.push_str("<p>None.</p>");
        return s;
    }
    s.push_str("<table><tr><th>severity</th><th>piece</th><th>what</th><th>fix</th></tr>");
    for f in &r.findings {
        let (name, class) = severity(f.severity);
        s.push_str(&format!(
            "<tr><td class=\"{class}\">{name}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
            esc(f.piece.name()),
            shown(&f.what),
            shown(&f.fix)
        ));
    }
    s.push_str("</table>");
    s
}

pub async fn setup_page(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
    Query(q): Query<TokenQuery>,
) -> Response {
    if let Some(r) = setup_refusal(&app, &src, &q.token) {
        return r;
    }
    let posture = app.deps.posture.clone();
    let report = blocking(move || Ok(posture())).await.unwrap_or_default();
    let mut body = String::from(
        "<h1>vault-gate setup</h1><p>This page only reads. Each finding names the command that fixes or tightens it; run it on the server. <code>vault-gate doctor</code> prints the same report.</p>",
    );
    body.push_str(&format!(
        "<p>Approval URL: <code>{}</code></p>",
        shown(&app.deps.cfg.public_url())
    ));
    body.push_str(&report_html(&report));
    if let Some(pem) = ca_pem(&app) {
        body.push_str(&format!(
            "<h2>Certificate authority</h2><p>This server uses its own certificate authority. Install it on each approver's phone or browser, after checking that its SHA-256 fingerprint is the one <code>vault-gate setup</code> printed:</p><pre>{}</pre><p><a href=\"/ca.crt\">Download the CA certificate</a></p>",
            esc(&pem_fingerprint(&pem).unwrap_or_else(|| "unreadable".into()))
        ));
    }
    let enrolled = app.enrolled().await;
    body.push_str("<h2>First approver</h2>");
    if enrolled.is_empty() {
        body.push_str("<p>No approver exists yet. Add one on the server with <code>vault-gate approvers add alice</code>, then reload this page.</p>");
    } else if !first_open(&app).await {
        body.push_str("<p>A credential was already enrolled, so this page makes no more enrollment links. Add more on the server with <code>vault-gate auth add &lt;method&gt; --approver &lt;name&gt;</code>.</p>");
    } else {
        let mut who = String::new();
        for name in enrolled.keys() {
            who.push_str(&format!(
                "<option value=\"{}\">{}</option>",
                esc(name),
                shown(name)
            ));
        }
        let mut how = String::new();
        for k in LINK_METHODS {
            if app.method(k).is_some() {
                how.push_str(&format!(
                    "<option value=\"{}\">{}</option>",
                    esc(k.name()),
                    esc(k.name())
                ));
            }
        }
        body.push_str(&format!(
            "<p>Make a one-time link to enroll the first approver's method, valid for {} minutes. Open it on the device that will approve.</p>\
<form method=\"post\" action=\"/setup/enroll\"><input type=\"hidden\" name=\"token\" value=\"{}\">\
<label>Approver <select name=\"approver\">{who}</select></label> <label>Method <select name=\"method\">{how}</select></label> \
<button type=\"submit\">Make the link</button></form>",
            SETUP_LINK_SECS / 60,
            esc(q.token.trim())
        ));
    }
    let nonce = ids::nonce();
    html_response(
        StatusCode::OK,
        &nonce,
        html::page(&nonce, "vault-gate setup", &body, ""),
        false,
    )
}

/// The methods the setup page makes first-approver links for, as they are available.
const LINK_METHODS: [MethodKind; 3] = [MethodKind::Passkey, MethodKind::Totp, MethodKind::Password];

/// Whether the setup page may still offer first-approver links: the approver store's own
/// check, the one a first-approver link meets when it is made and when it installs
/// ([`gate_core::plugin::Method::first_open`]). Every method that makes links must say so; one
/// that cannot be asked closes the form.
async fn first_open(app: &Arc<App>) -> bool {
    let methods: Vec<_> = LINK_METHODS.iter().filter_map(|k| app.method(*k)).collect();
    if methods.is_empty() {
        return false;
    }
    blocking(move || {
        Ok(methods.iter().all(|m| {
            m.first_open().unwrap_or_else(|e| {
                eprintln!("vault-gate: {} first-approver check: {e}", m.kind().name());
                false
            })
        }))
    })
    .await
    .unwrap_or(false)
}

#[derive(Debug, Deserialize)]
pub struct SetupEnroll {
    pub token: String,
    pub approver: String,
    pub method: String,
}

pub async fn setup_enroll(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
    Form(f): Form<SetupEnroll>,
) -> Response {
    if let Some(r) = setup_refusal(&app, &src, &f.token) {
        return r;
    }
    let kind = match MethodKind::parse(&f.method) {
        Ok(k) if k != MethodKind::Click && app.method(k).is_some() => k,
        _ => {
            return error_page(StatusCode::BAD_REQUEST, "Unknown method", &f.method);
        }
    };
    let enrolled = app.enrolled().await;
    if !enrolled.contains_key(&f.approver) {
        return error_page(StatusCode::BAD_REQUEST, "Unknown approver", &f.approver);
    }
    let Some(method) = app.method(kind) else {
        return error_page(StatusCode::BAD_REQUEST, "Unknown method", &f.method);
    };
    let hooks = app.deps.enroll.clone();
    let who = f.approver.clone();
    // The approver store binds the link to this approver and refuses once a credential was
    // ever enrolled, whatever the page saw above.
    let made = blocking(move || {
        let id = method.invite(&who, true)?;
        hooks.create(&who, &id, kind, SETUP_LINK_SECS)
    })
    .await;
    match made {
        Ok(token) => {
            app.audit(
                "setup",
                &src.key(),
                None,
                json!({ "enroll_link": f.approver, "method": kind }),
            );
            Redirect::to(&format!("/enroll/{token}")).into_response()
        }
        Err(Error::Refused(m)) => error_page(StatusCode::FORBIDDEN, "Not the first approver", &m),
        Err(e) => error_page(StatusCode::INTERNAL_SERVER_ERROR, "No link", &e.to_string()),
    }
}

const ENROLL_SCRIPT: &str = r#"
const box=document.getElementById('enroll');
const token=box.dataset.token, m=box.dataset.method, out=document.getElementById('out');
const shown=document.getElementById('shown'), answerRow=document.getElementById('answer-row'), answer=document.getElementById('answer'), label=document.getElementById('label');
const startBtn=document.getElementById('start'), sendBtn=document.getElementById('send');
function show(data){shown.textContent='';for(const [k,v] of Object.entries(data||{})){if(typeof v!=='string')continue;
 if(v.trim().startsWith('<svg')){const img=document.createElement('img');img.alt=k;img.src='data:image/svg+xml;base64,'+btoa(unescape(encodeURIComponent(v)));img.width=240;shown.appendChild(img);}
 else{const p=document.createElement('p');p.textContent=k+':';const pre=document.createElement('pre');pre.textContent=v;shown.appendChild(p);shown.appendChild(pre);}}}
async function finish(ans){const r=await post('/enroll/'+token+'/finish',{answer:ans});say(out,'Enrolled. This link is now used up.','ok');startBtn.disabled=true;sendBtn.disabled=true;answer.value='';}
startBtn.addEventListener('click',async()=>{
 try{const b=await post('/enroll/'+token+'/begin',{label:label.value||'web'});
  if(m==='passkey'){const c=await navigator.credentials.create({publicKey:pkOptions(b.data)});await finish(credJson(c));return;}
  show(b.data);answerRow.className='';
  say(out,m==='totp'?'Add the secret to your authenticator app, then enter its current code.':m==='password'?'Choose a password of at least 12 characters.':'Paste the SSH public key (one line).');
 }catch(e){say(out,e.message||String(e),'error');}});
sendBtn.addEventListener('click',async()=>{
 try{const v=answer.value;await finish(m==='totp'?{code:v.trim()}:m==='password'?{password:v}:{public_key:v.trim()});}
 catch(e){say(out,e.message||String(e),'error');}});
"#;

fn enroll_limit(app: &App, src: &Source) -> Result<(), ApiError> {
    if app
        .limiter
        .allow(&src.key(), Bucket::Enroll, gate_core::now())
    {
        Ok(())
    } else {
        Err(ApiError::rate_limited())
    }
}

pub async fn enroll_page(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
    Path(token): Path<String>,
) -> Response {
    if enroll_limit(&app, &src).is_err() {
        return error_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many tries",
            "Wait a minute.",
        );
    }
    let (approver, kind) = match usable_link(&app, &token).await {
        Ok(g) => (g.approver, g.method),
        Err(e) if e.status == StatusCode::NOT_FOUND => {
            return error_page(
                StatusCode::NOT_FOUND,
                "This link has expired or was used",
                "Ask for a new one: vault-gate auth add <method> --approver <name> prints it.",
            );
        }
        Err(e) if e.status == StatusCode::FORBIDDEN => {
            return error_page(e.status, "This link is no longer valid", &e.message);
        }
        Err(e) => return error_page(e.status, "Not available", &e.message),
    };
    let input = match kind {
        MethodKind::Totp => {
            "<input id=\"answer\" autocomplete=\"one-time-code\" inputmode=\"numeric\">"
        }
        MethodKind::Password => {
            "<input id=\"answer\" type=\"password\" autocomplete=\"new-password\">"
        }
        _ => "<textarea id=\"answer\"></textarea>",
    };
    let body = format!(
        "<h1>Enroll {} for {}</h1><div id=\"enroll\" data-token=\"{}\" data-method=\"{}\">\
<p><label>Name for this credential <input id=\"label\" value=\"web\" maxlength=\"64\"></label></p>\
<p><button id=\"start\">Start</button></p><div id=\"shown\"></div>\
<p id=\"answer-row\" class=\"hidden\"><label>Answer {input}</label> <button id=\"send\">Confirm</button></p>\
<p id=\"out\"></p></div>",
        esc(kind.name()),
        shown(&approver),
        esc(&token),
        esc(kind.name()),
    );
    let nonce = ids::nonce();
    let script = format!("{}{}", html::SCRIPT_COMMON, ENROLL_SCRIPT);
    html_response(
        StatusCode::OK,
        &nonce,
        html::page(&nonce, "Enroll", &body, &script),
        true,
    )
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnrollBegin {
    pub label: String,
}

/// What a live link grants. Off the async threads: a redemption holds the links while it
/// installs a credential.
async fn live_link(app: &App, token: &str) -> Result<Grant, ApiError> {
    let (hooks, t) = (app.deps.enroll.clone(), token.to_string());
    blocking(move || Ok(hooks.start(&t)))
        .await?
        .ok_or_else(|| ApiError::not_found("this enrollment link has expired or was used"))
}

/// A live link the approver store would still install, for the page and the first step: a link
/// for an approver since removed, or a first-approver link once a credential was enrolled, is
/// refused with the store's reason. The store answers with the check it makes at the finish
/// ([`gate_core::plugin::Method::admits`]), and decides again then, under its lock.
async fn usable_link(app: &App, token: &str) -> Result<Grant, ApiError> {
    let g = live_link(app, token).await?;
    let method = app
        .method(g.method)
        .ok_or_else(|| ApiError::forbidden(format!("{} is not available", g.method.name())))?;
    let who = g.approver.clone();
    let admit = Admit::Link {
        approver_id: g.approver_id.clone(),
        first_only: g.bootstrap,
    };
    match blocking(move || method.admits(&who, &admit)).await {
        Ok(()) => Ok(g),
        Err(Error::Refused(m) | Error::Invalid(m)) => Err(ApiError::forbidden(m)),
        Err(e) => Err(e.into()),
    }
}

pub async fn enroll_begin(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    enroll_limit(&app, &src)?;
    let b: EnrollBegin = parse_json(&headers, &body)?;
    let Grant {
        approver,
        method: kind,
        ..
    } = usable_link(&app, &token).await?;
    let label = if b.label.trim().is_empty() {
        "web".to_string()
    } else {
        b.label.trim().to_string()
    };
    if !ids::is_name(&label) {
        return Err(ApiError::bad(
            "the credential name may use 1 to 64 of A-Z a-z 0-9 . _ -",
        ));
    }
    let method = app
        .method(kind)
        .ok_or_else(|| ApiError::forbidden(format!("{} is not available", kind.name())))?;
    let (who, l) = (approver.clone(), label.clone());
    let (public, state) = blocking(move || method.enroll_begin(&who, &l)).await?;
    lock(&app.enrolling).insert(
        token_hash(&token),
        Enrolling {
            approver,
            method: kind,
            label,
            state,
            started: gate_core::now(),
        },
    );
    Ok(Json(json!({ "method": kind, "data": public })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollFinish {
    pub answer: Value,
}

pub async fn enroll_finish(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    enroll_limit(&app, &src)?;
    let f: EnrollFinish = parse_json(&headers, &body)?;
    let Grant {
        approver,
        method: kind,
        ..
    } = live_link(&app, &token).await?;
    let pending = lock(&app.enrolling)
        .remove(&token_hash(&token))
        .ok_or_else(|| Error::Conflict("start the enrollment again".into()))?;
    if pending.approver != approver || pending.method != kind {
        return Err(Error::Conflict("start the enrollment again".into()).into());
    }
    let method = app
        .method(kind)
        .ok_or_else(|| ApiError::forbidden(format!("{} is not available", kind.name())))?;
    let (who, label, state) = (
        pending.approver.clone(),
        pending.label.clone(),
        pending.state,
    );
    let answer = f.answer;
    let (hooks, t) = (app.deps.enroll.clone(), token.clone());
    // The link is checked, spent and its credential installed as one step under the link's
    // lock: what was read above may have changed since (another tab, a revocation, expiry).
    // Whether the link's approver is still the one it was made for, and whether a
    // first-approver link may still install, is decided by the approver store under its own
    // lock, where the CLI's enrollments and approver removals commit too.
    let redeemed = blocking(move || {
        hooks.redeem(&t, &mut |g| {
            if g.approver != who || g.method != kind {
                return Err(Error::Conflict("start the enrollment again".into()).into());
            }
            let admit = Admit::Link {
                approver_id: g.approver_id.clone(),
                first_only: g.bootstrap,
            };
            method.enroll_finish(&g.approver, &label, &state, &answer, admit)
        })
    })
    .await;
    if let Err(e) = redeemed {
        app.audit(
            "refuse",
            &approver,
            None,
            json!({ "enroll": kind, "why": e.to_string() }),
        );
        return Err(match e {
            Error::Invalid(m) | Error::Refused(m) => ApiError::forbidden(m),
            other => other.into(),
        });
    }
    app.audit(
        "enroll",
        &approver,
        None,
        json!({ "method": kind, "label": pending.label, "via": "link" }),
    );
    Ok(Json(
        json!({ "enrolled": true, "approver": approver, "method": kind }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints() {
        // "hello" as a fake DER body: the fingerprint is SHA-256 of the decoded bytes.
        let pem = "-----BEGIN CERTIFICATE-----\naGVs\nbG8=\n-----END CERTIFICATE-----\n";
        let fp = pem_fingerprint(pem).unwrap();
        assert!(fp.starts_with("2C:F2:4D:BA:5F:B0:A3:0E"));
        assert_eq!(fp.split(':').count(), 32);
        assert!(pem_fingerprint("nothing").is_none());
    }
}
