//! The approval pages: the list of pending and recent requests, one request with Approve and
//! Reject, and the two ceremony steps behind them.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use gate_core::catalogue::Kind;
use gate_core::challenge::{Action, Claim, SKEW_SECS};
use gate_core::plugin::ApprovalBundle;
use gate_core::policy::{MethodKind, Policy, source_allowed};
use gate_core::request::{Approval, Grant, Request, State as RState};
use gate_core::{Error, ids};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::app::{
    ApiError, App, Bucket, Ceremony, MAX_CEREMONIES, blocking, follow_root, lock, parse_json,
    spawn_run,
};
use crate::html::{self, esc, grouped, numbered, shown};
use crate::source::Source;

/// An HTML response with its own nonce CSP.
pub fn html_response(status: StatusCode, nonce: &str, body: String, data_images: bool) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (
                header::CONTENT_SECURITY_POLICY,
                html::csp(nonce, data_images),
            ),
        ],
        body,
    )
        .into_response()
}

/// A page that only says something went wrong.
pub fn error_page(status: StatusCode, title: &str, message: &str) -> Response {
    let nonce = ids::nonce();
    let body = format!(
        "<h1>{}</h1><p>{}</p><p><a href=\"/\">All requests</a></p>",
        esc(title),
        shown(message)
    );
    html_response(status, &nonce, html::page(&nonce, title, &body, ""), false)
}

fn page_error(e: Error) -> Response {
    let api = ApiError::from(e);
    error_page(api.status, "Not available", &api.message)
}

fn state_name(s: RState) -> &'static str {
    match s {
        RState::Pending => "pending",
        RState::Approved => "approved",
        RState::Running => "running",
        RState::Done => "done",
        RState::Failed => "failed",
        RState::Rejected => "rejected",
        RState::Withdrawn => "withdrawn",
        RState::Expired => "expired",
    }
}

pub async fn index(State(app): State<Arc<App>>) -> Response {
    let store = app.deps.store.clone();
    let all = match blocking(move || store.list()).await {
        Ok(a) => a,
        Err(e) => return page_error(e),
    };
    let mut body = String::from("<h1>vault-gate</h1>");
    let open: Vec<&Request> = all.iter().filter(|r| !r.state.is_terminal()).collect();
    body.push_str(&format!("<h2>Waiting ({})</h2>", open.len()));
    if open.is_empty() {
        body.push_str("<p>No request is waiting.</p>");
    } else {
        body.push_str(
            "<table><tr><th>request</th><th>operation</th><th>client</th><th>state</th><th>expires</th></tr>",
        );
        for r in &open {
            body.push_str(&format!(
                "<tr><td><a href=\"/r/{id}\">{id}</a></td><td>{}</td><td>{}</td><td class=\"state\">{}</td><td>{}</td></tr>",
                shown(&r.operation),
                shown(&r.client),
                state_name(r.state),
                esc(&html::time(r.expires)),
                id = esc(&r.id),
            ));
        }
        body.push_str("</table>");
    }
    body.push_str("<h2>Recent results</h2>");
    let done: Vec<&Request> = all
        .iter()
        .filter(|r| r.state.is_terminal())
        .take(20)
        .collect();
    if done.is_empty() {
        body.push_str("<p>Nothing yet.</p>");
    } else {
        body.push_str(
            "<table><tr><th>request</th><th>operation</th><th>client</th><th>state</th><th>summary</th></tr>",
        );
        for r in done {
            body.push_str(&format!(
                "<tr><td><a href=\"/r/{id}\">{id}</a></td><td>{}</td><td>{}</td><td class=\"state\">{}</td><td>{}</td></tr>",
                shown(&r.operation),
                shown(&r.client),
                state_name(r.state),
                shown(r.outcome.as_ref().map(|o| o.summary.as_str()).unwrap_or("")),
                id = esc(&r.id),
            ));
        }
        body.push_str("</table>");
    }
    let nonce = ids::nonce();
    let script = "setTimeout(()=>location.reload(),15000);";
    html_response(
        StatusCode::OK,
        &nonce,
        html::page(&nonce, "vault-gate", &body, script),
        false,
    )
}

const REQUEST_SCRIPT: &str = r#"
const box=document.getElementById('decide');
if(box){
 const id=box.dataset.request, out=document.getElementById('out'), sel=document.getElementById('who');
 const secretRow=document.getElementById('secret-row'), secret=document.getElementById('secret'), secretLabel=document.getElementById('secret-label');
 const sshRow=document.getElementById('ssh-row'), sshText=document.getElementById('ssh-text'), sig=document.getElementById('sig'), sigSend=document.getElementById('sig-send');
 function method(){return sel.value.split('|')[1];}
 function shape(){const m=method();secretRow.className=(m==='password'||m==='totp')?'':'hidden';
  secretLabel.textContent=m==='totp'?'Code from your authenticator app':'Password';secret.type=m==='totp'?'text':'password';
  secret.autocomplete=m==='totp'?'one-time-code':'current-password';sshRow.className='hidden';}
 sel.addEventListener('change',shape);shape();
 function waitSignature(data){sshText.textContent='';for(const [k,v] of Object.entries(data||{})){if(typeof v==='string'){const p=document.createElement('p');p.textContent=k+':';const pre=document.createElement('pre');pre.textContent=v;sshText.appendChild(p);sshText.appendChild(pre);}}
  sshRow.className='';sig.value='';return new Promise(res=>{sigSend.onclick=()=>res(sig.value);});}
 async function decide(action){
  const [approver,m]=sel.value.split('|');
  say(out,'Starting...');
  try{
   const b=await post('/r/'+id+'/begin',{approver:approver,method:m,action:action});
   let proof;
   if(m==='click')proof={approver:approver};
   else if(m==='password')proof={password:secret.value};
   else if(m==='totp')proof={code:secret.value.trim()};
   else if(m==='passkey'){const c=await navigator.credentials.get({publicKey:pkOptions(b.ceremony.data)});proof=credJson(c);}
   else if(m==='ssh-sign'){say(out,'Sign the text below and paste the signature.');proof={signature:await waitSignature(b.ceremony.data)};}
   const f=await post('/r/'+id+'/finish',{nonce:b.nonce,proof:proof});
   secret.value='';
   say(out,(action==='approve'?'Approved':'Rejected')+'. The request is now '+f.state+'.','ok');
   setTimeout(()=>location.reload(),1500);
  }catch(e){say(out,e.message||String(e),'error');}
 }
 for(const a of ['approve','reject']){const b=document.getElementById(a);if(b)b.addEventListener('click',()=>decide(a));}
}
const main=document.getElementById('request');
if(main){const id=main.dataset.request,st=main.dataset.state;
 setInterval(async()=>{try{const r=await fetch('/r/'+id+'/status');if(r.ok){const j=await r.json();if(j.state!==st)location.reload();}}catch(e){}},4000);}
"#;

pub async fn request_page(State(app): State<Arc<App>>, Path(id): Path<String>) -> Response {
    if !ids::is_request_id(&id) {
        return error_page(
            StatusCode::NOT_FOUND,
            "No such request",
            "That is not a request id.",
        );
    }
    let a = app.clone();
    let rid = id.clone();
    let r = match blocking(move || a.get(&rid)).await {
        Ok(r) => r,
        Err(e) => return page_error(e),
    };
    let op = app.operation(&r.operation);
    let mut body = format!(
        "<h1>Request {}</h1><section id=\"request\" data-request=\"{}\" data-state=\"{}\">",
        esc(&r.id),
        esc(&r.id),
        state_name(r.state)
    );
    body.push_str("<table>");
    let mut row = |k: &str, v: String| body.push_str(&format!("<tr><th>{k}</th><td>{v}</td></tr>"));
    row("operation", shown(&r.operation));
    if let Ok((op, _)) = &op
        && !op.description.is_empty()
    {
        row("description", shown(&op.description));
    }
    row("kind", esc(r.kind.name()));
    row(
        "client",
        format!("{} (tier {})", shown(&r.client), shown(&r.tier)),
    );
    row(
        "reason",
        if r.reason.is_empty() {
            "<em>none given</em>".into()
        } else {
            shown(&r.reason)
        },
    );
    if let Some(h) = &r.host {
        row("runs as root on", shown(h));
    }
    row("filed", esc(&html::time(r.created)));
    row("expires", esc(&html::time(r.expires)));
    row(
        "state",
        format!("<span class=\"state\">{}</span>", state_name(r.state)),
    );
    row(
        "digest",
        format!("<span class=\"digest\">{}</span>", esc(&grouped(&r.digest))),
    );
    body.push_str("</table>");
    if !r.args.is_empty() {
        body.push_str("<h2>Arguments</h2><table><tr><th>name</th><th>value</th></tr>");
        for (k, v) in &r.args {
            body.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td></tr>",
                shown(k),
                shown(v)
            ));
        }
        body.push_str("</table>");
    }
    if !r.payloads.is_empty() {
        body.push_str(
            "<h2>Attached</h2><table><tr><th>name</th><th>bytes</th><th>sha256</th></tr>",
        );
        for p in &r.payloads {
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td class=\"digest\">{}</td></tr>",
                shown(&p.name),
                p.size,
                esc(&grouped(&p.sha256))
            ));
        }
        body.push_str("</table>");
    }
    if r.kind == Kind::RootRun {
        let store = app.deps.store.clone();
        let rid = r.id.clone();
        match blocking(move || store.payload(&rid, "script")).await {
            Ok(script) => body.push_str(&format!(
                "<h2>Script (every line, run as root with bash -euo pipefail)</h2><pre class=\"script\">{}</pre>",
                numbered(&script)
            )),
            Err(e) => body.push_str(&format!(
                "<p class=\"error\">The script cannot be shown: {}</p>",
                shown(&e.to_string())
            )),
        }
    }
    if !r.approvals.is_empty() {
        body.push_str("<h2>Approvals</h2><ul>");
        for a in &r.approvals {
            body.push_str(&format!(
                "<li>{} with {} at {}</li>",
                shown(&a.approver),
                esc(a.method.name()),
                esc(&html::time(a.at))
            ));
        }
        body.push_str("</ul>");
    }
    if let Some(who) = &r.rejected_by {
        body.push_str(&format!(
            "<p class=\"error\">Rejected by {}.</p>",
            shown(who)
        ));
    }
    if let Some(o) = &r.outcome {
        body.push_str(&format!(
            "<h2>Outcome</h2><p>{}{}</p>",
            shown(&o.summary),
            o.exit.map(|e| format!(" (exit {e})")).unwrap_or_default()
        ));
    }
    body.push_str("</section>");
    if r.state == RState::Pending {
        // Approving needs the plan the request was filed under to hold still; rejecting needs
        // only a proof from a method of the policy it was filed under.
        let release = app.release(&r);
        let policy = match &release {
            Ok(plan) => &plan.policy,
            Err(_) => &r.policy,
        };
        let enrolled = app.enrolled().await;
        let mut options = String::new();
        for (who, kinds) in &enrolled {
            for k in kinds {
                if policy.accepts(*k) && app.method(*k).is_some() {
                    options.push_str(&format!(
                        "<option value=\"{}|{}\">{} with {}</option>",
                        esc(who),
                        esc(k.name()),
                        shown(who),
                        esc(k.name())
                    ));
                }
            }
        }
        let needed = format!(
            "{} of {} approval{} with {}",
            r.approvals.len(),
            policy.approvals,
            if policy.approvals == 1 { "" } else { "s" },
            policy
                .methods
                .iter()
                .map(|m| m.name())
                .collect::<Vec<_>>()
                .join(" or ")
        );
        body.push_str(&format!("<h2>Decide</h2><p>{}</p>", esc(&needed)));
        let approve = match &release {
            Ok(_) => "<button id=\"approve\" class=\"approve\">Approve</button>",
            Err(e) => {
                body.push_str(&format!(
                    "<p class=\"error\">{} It can still be rejected.</p>",
                    shown(&e.to_string())
                ));
                ""
            }
        };
        if options.is_empty() {
            body.push_str(
                "<p class=\"warn\">No approver has a method this request's policy accepts. Enroll one with <code>vault-gate auth add &lt;method&gt; --approver &lt;name&gt;</code>.</p>",
            );
        } else {
            body.push_str(&format!(
                "<div id=\"decide\" data-request=\"{}\"><p><label>Approver and method <select id=\"who\">{options}</select></label></p>\
<p id=\"secret-row\" class=\"hidden\"><label><span id=\"secret-label\">Password</span> <input id=\"secret\" type=\"password\" autocomplete=\"off\"></label></p>\
<div id=\"ssh-row\" class=\"hidden\"><div id=\"ssh-text\"></div><p><label>Signature <textarea id=\"sig\"></textarea></label></p><button id=\"sig-send\">Send signature</button></div>\
<p>{approve}<button id=\"reject\" class=\"reject\">Reject</button></p><p id=\"out\"></p></div>",
                esc(&r.id)
            ));
        }
    }
    body.push_str("<p><a href=\"/\">All requests</a></p>");
    let nonce = ids::nonce();
    let script = format!("{}{}", html::SCRIPT_COMMON, REQUEST_SCRIPT);
    html_response(
        StatusCode::OK,
        &nonce,
        html::page(&nonce, &format!("Request {}", r.id), &body, &script),
        false,
    )
}

/// The state of one request, for the page's polling. Approval pages show the same to anyone on
/// an allowed network.
pub async fn page_status(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !ids::is_request_id(&id) {
        return Err(ApiError::not_found("no such request"));
    }
    let r = app.get(&id)?;
    Ok(Json(
        json!({ "id": r.id, "state": r.state, "approvals": r.approvals.len() }),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Begin {
    pub approver: String,
    pub method: String,
    pub action: Action,
}

fn ceremony_limit(app: &App, src: &Source) -> Result<(), ApiError> {
    if app
        .limiter
        .allow(&src.key(), Bucket::Ceremony, gate_core::now())
    {
        Ok(())
    } else {
        Err(ApiError::rate_limited())
    }
}

/// Click proves only presence on an allowed network, so it is refused from anywhere else.
fn click_allowed(app: &App, src: &Source) -> Result<(), ApiError> {
    match src.ip {
        Some(ip) if source_allowed(&app.deps.cfg.server.allowed_sources, ip) => Ok(()),
        _ => Err(ApiError::forbidden(
            "click approvals are only accepted from server.allowed_sources",
        )),
    }
}

/// The policy an answer is checked against: an approval, the plan's, while the plan the request
/// was filed under still holds (`App::release`); a rejection, the one the request was filed
/// under, whatever changed since. Rejecting is its own transition: it releases nothing.
fn answer_policy(app: &App, r: &Request, action: Action) -> gate_core::Result<Policy> {
    match action {
        Action::Approve => Ok(app.release(r)?.policy),
        Action::Reject => Ok(r.policy.clone()),
    }
}

pub async fn begin(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    ceremony_limit(&app, &src)?;
    let b: Begin = parse_json(&headers, &body)?;
    if !ids::is_request_id(&id) {
        return Err(ApiError::not_found("no such request"));
    }
    let r = app.get(&id)?;
    if r.state != RState::Pending {
        return Err(Error::Conflict(format!("request {id} is {}", state_name(r.state))).into());
    }
    if !r.digest_ok() {
        return Err(Error::Conflict(
            "the request record changed after it was filed; it cannot be approved".into(),
        )
        .into());
    }
    let policy = answer_policy(&app, &r, b.action)?;
    let kind = MethodKind::parse(&b.method)?;
    if !policy.accepts(kind) {
        return Err(ApiError::forbidden(format!(
            "this request's policy does not accept {}",
            kind.name()
        )));
    }
    if kind == MethodKind::Click {
        click_allowed(&app, &src)?;
    }
    let method = app
        .method(kind)
        .ok_or_else(|| ApiError::forbidden(format!("{} is not available", kind.name())))?;
    let m = method.clone();
    let enrolled = blocking(move || m.enrolled()).await?;
    if !enrolled.contains(&b.approver) {
        return Err(ApiError::forbidden(format!(
            "{} has no {} enrolled",
            b.approver,
            kind.name()
        )));
    }
    if b.action == Action::Approve && r.approvals.iter().any(|a| a.approver == b.approver) {
        return Err(
            Error::Conflict(format!("{} has already approved this request", b.approver)).into(),
        );
    }
    let claim = Claim::new(b.action, &r.id, &r.digest, app.now());
    let (who, c) = (b.approver.clone(), claim.clone());
    let (ceremony, state) = blocking(move || method.begin(&who, &c)).await?;
    {
        let mut all = lock(&app.ceremonies);
        if all.len() >= MAX_CEREMONIES {
            let now = gate_core::now();
            all.retain(|_, c| now <= c.claim.expiry + SKEW_SECS);
        }
        if all.len() >= MAX_CEREMONIES {
            return Err(ApiError::rate_limited());
        }
        all.insert(
            claim.nonce.clone(),
            Ceremony {
                claim: claim.clone(),
                approver: b.approver.clone(),
                method: kind,
                state,
            },
        );
    }
    Ok(Json(json!({
        "nonce": claim.nonce,
        "action": claim.action,
        "request_id": claim.request_id,
        "digest": claim.digest,
        "expiry": claim.expiry,
        "ceremony": ceremony,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finish {
    pub nonce: String,
    pub proof: Value,
}

pub async fn finish(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    ceremony_limit(&app, &src)?;
    let f: Finish = parse_json(&headers, &body)?;
    // A ceremony is answered once, right or wrong.
    let c = lock(&app.ceremonies)
        .remove(&f.nonce)
        .ok_or_else(|| ApiError::forbidden("unknown or used challenge; start again"))?;
    let refuse = |why: String| {
        app.audit(
            "refuse",
            &c.approver,
            Some(&id),
            json!({ "method": c.method, "action": c.claim.action, "why": why }),
        );
        ApiError::forbidden(why)
    };
    if c.claim.request_id != id {
        return Err(refuse(
            "this approval was started for another request".into(),
        ));
    }
    if let Err(e) = c.claim.check_time(app.now()) {
        return Err(refuse(e.to_string()));
    }
    let r = app.get(&id)?;
    if r.state != RState::Pending {
        return Err(Error::Conflict(format!("request {id} is {}", state_name(r.state))).into());
    }
    if !r.digest_ok() || r.digest != c.claim.digest {
        return Err(refuse(
            "the request changed after the approval started; it cannot be approved".into(),
        ));
    }
    let policy = match answer_policy(&app, &r, c.claim.action) {
        Ok(p) => p,
        Err(e) => {
            app.audit(
                "refuse",
                &c.approver,
                Some(&id),
                json!({ "method": c.method, "action": c.claim.action, "why": e.to_string() }),
            );
            return Err(e.into());
        }
    };
    if !policy.accepts(c.method) {
        return Err(refuse(format!(
            "this request's policy no longer accepts {}",
            c.method.name()
        )));
    }
    if c.method == MethodKind::Click {
        click_allowed(&app, &src)?;
    }
    // An approval releases the request: the same gate as every release (the plan, then the DNS
    // pin). A rejection releases nothing and needs neither.
    if c.claim.action == Action::Approve
        && let Err(e) = app.release_gate(&r).await
    {
        return Err(refuse(match e {
            Error::Refused(m) | Error::Conflict(m) => m,
            other => other.to_string(),
        }));
    }
    if r.kind == Kind::RootRun {
        return finish_root(&app, r, c, f.proof).await;
    }
    let method = app
        .method(c.method)
        .ok_or_else(|| ApiError::forbidden(format!("{} is not available", c.method.name())))?;
    let (who, claim, state, proof) = (
        c.approver.clone(),
        c.claim.clone(),
        c.state.clone(),
        f.proof,
    );
    let verified = blocking(move || {
        // What the approver holds for the method, the same before and after the proof.
        let held = method.holders()?.get(&who).cloned();
        let proved = method.verify(&who, &claim, &state, &proof)?;
        match (held, method.holders()?.get(&proved)) {
            (Some(before), Some(after)) if &before == after => Ok((proved, before)),
            _ => Err(Error::Refused(format!(
                "{proved}'s credentials changed during the approval; start again"
            ))),
        }
    })
    .await;
    let (who, holder) = match verified {
        Ok((w, h)) if w == c.approver => (w, h),
        Ok((w, _)) => return Err(refuse(format!("the proof is {w}'s, not {}'s", c.approver))),
        Err(e) => return Err(refuse(e.to_string())),
    };
    if let Err(e) = app.deps.ledger.spend(&c.claim.nonce) {
        return Err(refuse(e.to_string()));
    }
    let action = c.claim.action;
    let digest = c.claim.digest.clone();
    let (method_kind, approver) = (c.method, who.clone());
    let now = app.now();
    let after = app.deps.store.update(&id, |r| {
        if r.digest != digest || !r.digest_ok() {
            return Err(Error::Refused("the request changed".into()));
        }
        if r.state != RState::Pending {
            return Err(Error::Conflict(format!(
                "request {} is {}",
                r.id,
                state_name(r.state)
            )));
        }
        match action {
            Action::Reject => {
                r.rejected_by = Some(approver.clone());
                r.transition(RState::Rejected)?;
            }
            Action::Approve => {
                // The plan is checked again in the step that records the approval.
                app.release(r)?;
                if r.approvals.iter().any(|a| a.approver == approver) {
                    return Err(Error::Conflict(format!("{approver} has already approved")));
                }
                r.approvals.push(Approval {
                    approver: approver.clone(),
                    method: method_kind,
                    at: now,
                    holder: holder.clone(),
                });
                if let Some(q) = policy.quorum(&r.approvals) {
                    r.transition(RState::Approved)?;
                    // Under a reuse policy, a person's approval is a grant over this plan and
                    // exactly the approvals that made the quorum, timed from them.
                    let window = policy.reuse_secs().unwrap_or(0);
                    if window > 0 && !q.evidence.is_empty() {
                        r.grant = Some(Grant {
                            plan: r.plan.clone(),
                            until: q.at.saturating_add(window),
                            at: q.at,
                            evidence: q.evidence,
                        });
                    }
                }
            }
        }
        Ok(r.clone())
    })?;
    let event = match action {
        Action::Approve => "approve",
        Action::Reject => "reject",
    };
    app.audit(
        event,
        &who,
        Some(&id),
        json!({ "method": c.method, "digest": after.digest }),
    );
    match after.state {
        RState::Approved => {
            app.notify(&after, "approved");
            spawn_run(app.clone(), id.clone());
        }
        RState::Rejected => app.notify(&after, "rejected"),
        _ => {}
    }
    app.signal();
    Ok(Json(json!({
        "id": after.id,
        "state": after.state,
        "approvals": after.approvals.len(),
        "needed": policy.approvals,
    })))
}

/// A root run's approval: the helper verifies the proof and spends the nonce itself; the
/// service only passes the bundle on, notes who answered, and follows the state the helper
/// then reports (also when the call failed, since the helper may have acted before it did).
async fn finish_root(
    app: &Arc<App>,
    r: Request,
    c: Ceremony,
    proof: Value,
) -> Result<Json<Value>, ApiError> {
    let root = app
        .deps
        .root
        .clone()
        .ok_or_else(|| ApiError::forbidden("root runs are turned off"))?;
    let bundle = ApprovalBundle {
        approver: c.approver.clone(),
        method: c.method,
        claim: c.claim.clone(),
        state: c.state.clone(),
        proof,
    };
    let id = r.id.clone();
    let action = c.claim.action;
    let rid = id.clone();
    let res = blocking(move || match action {
        Action::Approve => root.approve(&rid, &bundle).map(Some),
        Action::Reject => root.reject(&rid, &bundle).map(|_| None),
    })
    .await;
    if let Err(e) = res {
        app.audit(
            "refuse",
            &c.approver,
            Some(&id),
            json!({ "method": c.method, "action": action, "why": e.to_string(), "by": "root helper" }),
        );
        follow_root(app, &id).await;
        return Err(e.into());
    }
    // Who answered, for the page; the state is the helper's, followed below. The helper
    // verified the proof against root's own copy of the approvers, so the holder here is only
    // what the service's copy says (root runs are never reused).
    let approver = c.approver.clone();
    let method_kind = c.method;
    let holder = app
        .holders()
        .await
        .get(&method_kind)
        .and_then(|h| h.get(&approver).cloned())
        .unwrap_or_default();
    let now = app.now();
    let noted = app.deps.store.update(&id, |r| {
        match action {
            Action::Reject => r.rejected_by = Some(approver.clone()),
            Action::Approve => {
                if !r.approvals.iter().any(|a| a.approver == approver) {
                    r.approvals.push(Approval {
                        approver: approver.clone(),
                        method: method_kind,
                        at: now,
                        holder,
                    });
                }
            }
        }
        Ok(r.digest.clone())
    })?;
    let event = match action {
        Action::Reject => "reject",
        Action::Approve => "approve",
    };
    app.audit(
        event,
        &c.approver,
        Some(&id),
        json!({ "method": c.method, "digest": noted, "verified_by": "root helper" }),
    );
    follow_root(app, &id).await;
    let after = app.get(&id)?;
    app.signal();
    Ok(Json(json!({
        "id": after.id,
        "state": after.state,
        "approvals": after.approvals.len(),
        "needed": after.policy.approvals,
    })))
}
