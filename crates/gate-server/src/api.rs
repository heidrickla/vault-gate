//! The client API (JSON): list operations, file a request, read its state, collect its result
//! once, withdraw it. See docs/API.md.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use base64::Engine;
use gate_core::catalogue::Kind;
use gate_core::policy::MethodKind;
use gate_core::request::{Grant, MAX_REASON, Request, State as RState};
use gate_core::{Error, ids};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::app::{ApiError, App, Bucket, blocking, follow_root, lock, parse_json, spawn_run};
use crate::clients::Client;
use crate::source::{Source, identify};

/// The largest root-run script.
pub const MAX_SCRIPT_BYTES: usize = 256 * 1024;
/// The largest total of a root run's files, decoded.
pub const MAX_FILES_BYTES: usize = 16 << 20;
/// The body limit of `POST /api/v1/requests`: the script and files base64-encoded, plus room.
pub const MAX_FILE_BODY: usize = (MAX_SCRIPT_BYTES + MAX_FILES_BYTES) / 3 * 4 + (1 << 20);
/// The longest a result call waits.
pub const MAX_WAIT_SECS: u64 = 300;
/// Files a root run may carry.
pub const MAX_FILES: usize = 64;

/// What a client sends to file a request.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileRequest {
    pub operation: String,
    pub args: BTreeMap<String, String>,
    pub reason: String,
    pub host: Option<String>,
    /// Root runs: the bash script.
    pub script: Option<String>,
    /// Root runs: extra files by name, base64.
    pub files: BTreeMap<String, String>,
}

async fn caller(app: &App, src: &Source, headers: &HeaderMap) -> Result<Client, ApiError> {
    if !app.limiter.allow(&src.key(), Bucket::Api, gate_core::now()) {
        return Err(ApiError::rate_limited());
    }
    identify(app, src, headers)
}

pub async fn operations(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let client = caller(&app, &src, &headers).await?;
    let cat = app
        .deps
        .catalogue
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let root_on = app.deps.cfg.root_runs.enabled && app.deps.root.is_some();
    let mut ops = Vec::new();
    for op in &cat.operations {
        if !op.enabled || !op.allows_tier(&client.tier) || (op.kind == Kind::RootRun && !root_on) {
            continue;
        }
        let Ok(policy) = cat.policy_for(op) else {
            continue;
        };
        let args: BTreeMap<&str, Value> = op
            .args
            .iter()
            .map(|(k, a)| {
                (
                    k.as_str(),
                    json!({ "pattern": a.pattern, "required": a.required, "description": a.description }),
                )
            })
            .collect();
        ops.push(json!({
            "name": op.name,
            "description": op.description,
            "kind": op.kind.name(),
            "args": args,
            "hosts": op.hosts,
            "policy": {
                "methods": policy.methods,
                "approvals": policy.approvals,
                "ttl": policy.ttl,
                "reuse": policy.reuse,
                "auto": policy.auto,
            },
        }));
    }
    Ok(Json(
        json!({ "client": client.name, "tier": client.tier, "operations": ops }),
    ))
}

fn decode_files(files: &BTreeMap<String, String>) -> Result<Vec<(String, Vec<u8>)>, ApiError> {
    if files.len() > MAX_FILES {
        return Err(ApiError::too_large(format!(
            "a root run carries at most {MAX_FILES} files"
        )));
    }
    let mut total = 0usize;
    let mut out = Vec::new();
    for (name, b64) in files {
        if !ids::is_name(name) || name == "script" {
            return Err(ApiError::bad(format!(
                "bad file name {name:?}: use 1 to 64 of A-Z a-z 0-9 . _ - (and not \"script\")"
            )));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|_| ApiError::bad(format!("file {name} is not base64")))?;
        total += bytes.len();
        if total > MAX_FILES_BYTES {
            return Err(ApiError::too_large(format!(
                "the files total more than {MAX_FILES_BYTES} bytes"
            )));
        }
        out.push((name.clone(), bytes));
    }
    Ok(out)
}

/// The grant `r` may reuse: one a person's approval made for a request that ran to the end
/// (`Done`), under the same plan (so the same client registration, operation definition and
/// policy, arguments, and where it acts), whose time has not run out, and every approval of
/// whose quorum is still held by the one who gave it (`holders`, by method and approver).
fn reusable<'a>(
    all: &'a [Request],
    r: &Request,
    holders: &BTreeMap<MethodKind, BTreeMap<String, String>>,
    now: u64,
) -> Option<(&'a Request, &'a Grant)> {
    let held = |g: &Grant| {
        !g.evidence.is_empty()
            && g.evidence.iter().all(|a| {
                holders
                    .get(&a.method)
                    .and_then(|h| h.get(&a.approver))
                    .is_some_and(|h| *h == a.holder)
            })
    };
    all.iter()
        .filter(|o| o.id != r.id && o.state == RState::Done)
        .filter_map(|o| o.grant.as_ref().map(|g| (o, g)))
        .find(|(_, g)| g.plan == r.plan && now < g.until && held(g))
}

pub async fn file(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let client = caller(&app, &src, &headers).await?;
    let fr: FileRequest = parse_json(&headers, &body)?;
    let refuse = |why: String| {
        app.audit(
            "refuse",
            &client.name,
            None,
            json!({ "operation": fr.operation, "why": why }),
        );
        ApiError::from(Error::Refused(why))
    };
    let (op, _) = app.operation(&fr.operation)?;
    if !op.enabled {
        return Err(ApiError::not_found(format!(
            "operation {} is disabled",
            op.name
        )));
    }
    if let Err(e) = op.check_args(&fr.args) {
        return Err(refuse(match e {
            Error::Refused(m) | Error::Invalid(m) => m,
            other => other.to_string(),
        }));
    }
    if fr.reason.len() > MAX_REASON {
        return Err(ApiError::bad(format!(
            "the reason is longer than {MAX_REASON} bytes"
        )));
    }
    let mut payloads = Vec::new();
    let host = if op.kind == Kind::RootRun {
        let script = fr.script.clone().unwrap_or_default();
        if script.trim().is_empty() {
            return Err(ApiError::bad("a root run needs a script"));
        }
        if script.len() > MAX_SCRIPT_BYTES {
            return Err(ApiError::too_large(format!(
                "the script is longer than {MAX_SCRIPT_BYTES} bytes"
            )));
        }
        payloads.push(("script".to_string(), script.into_bytes()));
        payloads.extend(decode_files(&fr.files)?);
        Some(fr.host.clone().unwrap_or_else(|| "local".into()))
    } else {
        if fr.script.is_some() || !fr.files.is_empty() || fr.host.is_some() {
            return Err(ApiError::bad(
                "script, files and host are only for root runs",
            ));
        }
        None
    };
    let now = app.now();
    let mut draft = Request {
        id: ids::request_id(),
        operation: op.name.clone(),
        kind: op.kind,
        client: client.name.clone(),
        registration: client.id.clone(),
        tier: client.tier.clone(),
        args: fr.args.clone(),
        reason: fr.reason.clone(),
        host,
        plan: String::new(),
        policy: Default::default(),
        payloads: Vec::new(),
        created: now,
        expires: now,
        state: RState::Pending,
        approvals: Vec::new(),
        rejected_by: None,
        outcome: None,
        digest: String::new(),
        delivery: None,
        grant: None,
    };
    // The plan is resolved once, here, and every later step releases the request against it.
    let plan = match app.resolve(&draft) {
        Ok(p) => p,
        Err(Error::Refused(m) | Error::Invalid(m)) => return Err(refuse(m)),
        Err(e) => return Err(e.into()),
    };
    if draft.kind == Kind::RootRun && app.deps.root.is_none() {
        return Err(refuse("this service has no root helper".into()));
    }
    draft.plan = plan.hash();
    draft.expires = now + plan.policy.ttl_secs();
    draft.policy = plan.policy;
    let policy = draft.policy.clone();
    let store = app.deps.store.clone();
    let pl = payloads.clone();
    let mut r = blocking(move || store.create(draft, &pl)).await?;
    let filed = app.deps.audit.log(
        "request",
        &client.name,
        Some(&r.id),
        json!({
            "operation": r.operation,
            "registration": r.registration,
            "kind": r.kind.name(),
            "host": r.host,
            "digest": r.digest,
            "payloads": r.payloads.iter().map(|p| json!({"name": p.name, "sha256": p.sha256, "size": p.size})).collect::<Vec<_>>(),
        }),
    );
    if let Err(e) = filed {
        let _ = app
            .deps
            .store
            .update(&r.id, |r| r.transition(RState::Withdrawn));
        return Err(e.into());
    }
    if r.kind == Kind::RootRun {
        let root = app
            .deps
            .root
            .clone()
            .ok_or_else(|| refuse("root runs are turned off".into()))?;
        let copy = r.clone();
        let map: BTreeMap<String, Vec<u8>> = payloads.into_iter().collect();
        let helper = root.clone();
        if let Err(e) = blocking(move || root.file(&copy, &map)).await {
            // The helper may have kept its copy before the call failed: withdraw that too.
            let rid = r.id.clone();
            let _ = blocking(move || helper.withdraw(&rid)).await;
            let _ = app
                .deps
                .store
                .update(&r.id, |r| r.transition(RState::Withdrawn));
            app.audit(
                "withdraw",
                "system",
                Some(&r.id),
                json!({ "why": format!("the root helper did not take it: {e}") }),
            );
            return Err(e.into());
        }
    } else if policy.auto || policy.reuse_secs().unwrap_or(0) > 0 {
        let by = if policy.auto {
            Some(json!({ "auto": true }))
        } else {
            let store = app.deps.store.clone();
            let all = blocking(move || store.list()).await?;
            let holders = app.holders().await;
            reusable(&all, &r, &holders, now).map(
                |(from, g)| json!({ "reuse": from.id, "window": policy.reuse, "until": g.until }),
            )
        };
        let actor = if policy.auto { "auto" } else { "reuse" };
        if let Some(detail) = by {
            // The same gate as a person's approval: a request that fails it stays pending.
            match app.release_gate(&r).await {
                Err(e) => app.audit(
                    "refuse",
                    actor,
                    Some(&r.id),
                    json!({ "why": e.to_string(), "approval": detail }),
                ),
                Ok(_) => {
                    r = app.deps.store.update(&r.id, |r| {
                        r.transition(RState::Approved)?;
                        Ok(r.clone())
                    })?;
                    app.audit("approve", actor, Some(&r.id), detail);
                    app.signal();
                    spawn_run(app.clone(), r.id.clone());
                }
            }
        }
    }
    if r.state == RState::Pending {
        app.notify(&r, "new");
    }
    app.signal();
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": r.id, "state": r.state, "url": app.url(&r.id) })),
    ))
}

/// A request the caller filed, while the caller's registration is still in force; not found
/// otherwise (another client's request is not found either, nor one filed by an earlier client
/// of the same name).
fn owned(app: &App, client: &Client, id: &str) -> Result<Request, ApiError> {
    if !ids::is_request_id(id) {
        return Err(ApiError::not_found(format!("no request {id:?}")));
    }
    if !app.client_current(client)? {
        return Err(ApiError::unauthorized(
            "this client's registration was removed",
        ));
    }
    match app.get(id) {
        Ok(r) if r.client == client.name && r.registration == client.id => Ok(r),
        Ok(_) | Err(Error::NotFound(_)) => Err(ApiError::not_found(format!("no request {id}"))),
        Err(e) => Err(e.into()),
    }
}

fn status_json(app: &App, r: &Request) -> Value {
    json!({
        "id": r.id,
        "operation": r.operation,
        "state": r.state,
        "created": r.created,
        "expires": r.expires,
        "approvals": r.approvals.len(),
        "needed": r.policy.approvals,
        "delivery": app.delivery(r),
        "url": app.url(&r.id),
    })
}

pub async fn status(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let client = caller(&app, &src, &headers).await?;
    let r = owned(&app, &client, &id)?;
    Ok(Json(status_json(&app, &r)))
}

/// The body of a collection call.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Collect {
    /// Seconds to wait for the request to finish; at most `MAX_WAIT_SECS`.
    pub wait: Option<u64>,
}

/// `POST /api/v1/requests/{id}/result`: wait for the request to finish, then collect its
/// output, which is handed out once.
pub async fn result(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let client = caller(&app, &src, &headers).await?;
    let q: Collect = parse_json(&headers, &body)?;
    let wait = q.wait.unwrap_or(0).min(MAX_WAIT_SECS);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
    let mut rx = app.changed.subscribe();
    let mut first = true;
    loop {
        let mut r = owned(&app, &client, &id)?;
        // A root run is where the helper has it: ask at the first look, then while it runs.
        if r.kind == Kind::RootRun
            && !r.state.is_terminal()
            && (first || r.state == RState::Running)
        {
            follow_root(&app, &id).await;
            r = owned(&app, &client, &id)?;
        }
        first = false;
        if r.state.is_terminal() {
            // The claim reads the registration again under the store's lock: a client removed
            // while it waited collects nothing.
            let (r, output) = app.collect(&id, &client).await.map_err(|e| match e {
                Error::NotFound(_) => {
                    ApiError::unauthorized("this client's registration was removed")
                }
                other => other.into(),
            })?;
            if output.is_some() {
                app.audit("collect", &client.name, Some(&id), json!({}));
            }
            return Ok(Json(json!({
                "id": r.id,
                "state": r.state,
                "outcome": r.outcome,
                "delivery": app.delivery(&r),
                "output": output,
            })));
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(Json(json!({
                "id": r.id,
                "state": r.state,
                "outcome": null,
                "delivery": app.delivery(&r),
                "output": null,
            })));
        }
        let mut step = deadline - now;
        if r.kind == Kind::RootRun && r.state == RState::Running {
            step = step.min(Duration::from_secs(2));
        }
        if tokio::time::timeout(step, rx.changed())
            .await
            .is_ok_and(|r| r.is_err())
        {
            // The sender is gone (shutting down): stop waiting.
            tokio::time::sleep(step).await;
        }
    }
}

/// `GET /internal/dns-pin`, on the unix socket only: whether the DNS pin holds now. The root
/// helper's worker asks this right before a root run starts, since the pin's records and the
/// provider's credentials are the service's.
pub async fn dns_pin(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
) -> Result<Json<Value>, ApiError> {
    if !src.unix {
        return Err(ApiError::not_found("no such path"));
    }
    if !app.limiter.allow(&src.key(), Bucket::Api, app.now()) {
        return Err(ApiError::rate_limited());
    }
    match app.pin_holds().await {
        Ok(()) => Ok(Json(json!({ "holds": true }))),
        Err(e) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "pin_changed",
            e.to_string(),
        )),
    }
}

pub async fn withdraw(
    State(app): State<Arc<App>>,
    axum::Extension(src): axum::Extension<Source>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let client = caller(&app, &src, &headers).await?;
    let r = owned(&app, &client, &id)?;
    if !r.state.can_become(RState::Withdrawn) {
        return Err(Error::Conflict(format!(
            "request {id} is {:?} and can no longer be withdrawn",
            r.state
        ))
        .into());
    }
    if r.kind == Kind::RootRun
        && let Some(root) = app.deps.root.clone()
    {
        let rid = id.clone();
        blocking(move || root.withdraw(&rid)).await?;
    }
    let r = app.deps.store.update(&id, |r| {
        r.transition(RState::Withdrawn)?;
        Ok(r.clone())
    })?;
    lock(&app.ceremonies).retain(|_, c| c.claim.request_id != id);
    app.audit("withdraw", &client.name, Some(&id), json!({}));
    app.signal();
    Ok(Json(status_json(&app, &r)))
}

#[cfg(test)]
mod tests {
    use super::*;

    use gate_core::request::Approval;

    fn req(id: &str, state: RState, grant: Option<Grant>) -> Request {
        Request {
            id: id.into(),
            operation: "secret.get".into(),
            kind: Kind::SecretRead,
            client: "ci".into(),
            registration: "0123456789abcdef".into(),
            tier: "agent".into(),
            args: [("item".to_string(), "github".to_string())].into(),
            reason: String::new(),
            host: None,
            plan: "0".repeat(64),
            policy: Default::default(),
            payloads: vec![],
            created: 0,
            expires: 0,
            state,
            approvals: grant
                .as_ref()
                .map(|g| g.evidence.clone())
                .unwrap_or_default(),
            rejected_by: None,
            outcome: None,
            digest: String::new(),
            delivery: None,
            grant,
        }
    }

    fn approval(who: &str, at: u64) -> Approval {
        Approval {
            approver: who.into(),
            method: MethodKind::Click,
            at,
            holder: format!("{who}-1"),
        }
    }

    fn grant(at: u64, evidence: Vec<Approval>) -> Grant {
        Grant {
            plan: "0".repeat(64),
            evidence,
            at,
            until: at + 900,
        }
    }

    #[test]
    fn reuse_is_a_grant_over_the_plan_and_its_evidence() {
        let holders: BTreeMap<MethodKind, BTreeMap<String, String>> = [(
            MethodKind::Click,
            [
                ("alice".to_string(), "alice-1".to_string()),
                ("bob".to_string(), "bob-1".to_string()),
            ]
            .into(),
        )]
        .into();
        let new = req("0000000000000001", RState::Pending, None);
        let done = req(
            "0000000000000002",
            RState::Done,
            Some(grant(1000, vec![approval("alice", 1000)])),
        );
        let reuse = |all: &[Request], h: &BTreeMap<_, _>, now| {
            reusable(all, &new, h, now).map(|(o, _)| o.id.clone())
        };
        assert_eq!(
            reuse(std::slice::from_ref(&done), &holders, 1899),
            Some(done.id.clone())
        );
        assert_eq!(reuse(std::slice::from_ref(&done), &holders, 1900), None);
        // Reuse- or auto-approved requests carry no grant and never extend a window.
        let chained = req("0000000000000003", RState::Done, None);
        assert_eq!(reuse(&[chained], &holders, 1000), None);
        // Another plan (other arguments, client, operation or policy), or a request that
        // failed, does not count.
        let mut other = done.clone();
        other.grant.as_mut().unwrap().plan = "1".repeat(64);
        assert_eq!(reuse(&[other], &holders, 1000), None);
        let mut failed = done.clone();
        failed.state = RState::Failed;
        assert_eq!(reuse(&[failed], &holders, 1000), None);
        // An approver who no longer holds what they approved with does not vouch for it: one
        // removed, or one enrolled again under the same name.
        let two = req(
            "0000000000000005",
            RState::Done,
            Some(grant(
                1000,
                vec![approval("alice", 900), approval("bob", 1000)],
            )),
        );
        assert!(reuse(std::slice::from_ref(&two), &holders, 1000).is_some());
        let mut again = holders.clone();
        again
            .get_mut(&MethodKind::Click)
            .unwrap()
            .insert("bob".into(), "bob-2".into());
        assert_eq!(reuse(std::slice::from_ref(&two), &again, 1000), None);
        assert_eq!(reuse(&[two], &BTreeMap::new(), 1000), None);
    }

    #[test]
    fn files_are_checked() {
        let ok: BTreeMap<_, _> = [("a.conf".to_string(), "aGk=".to_string())].into();
        assert_eq!(decode_files(&ok).unwrap()[0].1, b"hi");
        let script: BTreeMap<_, _> = [("script".to_string(), "aGk=".to_string())].into();
        assert!(decode_files(&script).is_err());
        let path: BTreeMap<_, _> = [("../x".to_string(), "aGk=".to_string())].into();
        assert!(decode_files(&path).is_err());
        let junk: BTreeMap<_, _> = [("x".to_string(), "!!".to_string())].into();
        assert!(decode_files(&junk).is_err());
    }
}
