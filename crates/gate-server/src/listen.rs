//! Routes and listeners: TLS or plain HTTP on each `server.listen` address, plain HTTP on port 80
//! for ACME http-01 when TLS is on, and the unix socket for `vault-gate ssh-entry`.

use std::future::Future;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::http::Uri;
use axum::middleware::{AddExtension, from_fn_with_state};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use axum_server::accept::{Accept, DefaultAcceptor};
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use gate_core::config::TlsSource;
use gate_core::{Error, Result, fsio};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tower::Layer;

use crate::app::{ApiError, App, maintain};
use crate::source::{ListenerInfo, PeerCert, headers_mw, source_mw};
use crate::{Deps, api, pages, setup};

/// The default body limit; the request-filing route allows root-run scripts and files.
const BODY_LIMIT: usize = 64 * 1024;

fn api_routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/v1/operations", get(api::operations))
        .route(
            "/api/v1/requests",
            post(api::file).layer(DefaultBodyLimit::max(api::MAX_FILE_BODY)),
        )
        .route(
            "/api/v1/requests/{id}",
            get(api::status).delete(api::withdraw),
        )
        // Collecting spends the output, so it is a POST: a GET or HEAD probe gets 405 and
        // reads nothing, and a cross-site form cannot send the JSON body it needs.
        .route("/api/v1/requests/{id}/result", post(api::result))
        .route("/healthz", get(setup::healthz))
}

/// The unix socket's routes: the client API for `vault-gate ssh-entry`, and the DNS pin's
/// state for the root helper's worker, which asks it right before a root run starts.
pub(crate) fn socket_routes() -> Router<Arc<App>> {
    api_routes().route("/internal/dns-pin", get(api::dns_pin))
}

/// Every route a TCP listener serves.
pub(crate) fn full_routes() -> Router<Arc<App>> {
    api_routes()
        .route("/", get(pages::index))
        .route("/r/{id}", get(pages::request_page))
        .route("/r/{id}/status", get(pages::page_status))
        .route("/r/{id}/begin", post(pages::begin))
        .route("/r/{id}/finish", post(pages::finish))
        .route("/enroll/{token}", get(setup::enroll_page))
        .route("/enroll/{token}/begin", post(setup::enroll_begin))
        .route("/enroll/{token}/finish", post(setup::enroll_finish))
        .route("/setup", get(setup::setup_page))
        .route("/setup/enroll", post(setup::setup_enroll))
        .route("/ca.crt", get(setup::ca_cert))
        .route(
            "/.well-known/acme-challenge/{token}",
            get(setup::acme_challenge),
        )
}

/// Port 80 next to TLS: ACME http-01 answers, and a redirect to the approval URL for the rest.
fn acme_routes() -> Router<Arc<App>> {
    Router::new()
        .route(
            "/.well-known/acme-challenge/{token}",
            get(setup::acme_challenge),
        )
        .route("/healthz", get(setup::healthz))
        .fallback(redirect_to_https)
}

async fn redirect_to_https(
    axum::extract::State(app): axum::extract::State<Arc<App>>,
    uri: Uri,
) -> Response {
    let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    Redirect::permanent(&format!("{}{path}", app.deps.cfg.public_url())).into_response()
}

/// Wrap routes with the source check, the security headers and the body limit, for one kind of
/// listener.
pub(crate) fn finish(routes: Router<Arc<App>>, app: Arc<App>, info: ListenerInfo) -> Router {
    routes
        .method_not_allowed_fallback(method_not_allowed)
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(from_fn_with_state(app.clone(), source_mw))
        .layer(from_fn_with_state(app.clone(), headers_mw))
        .layer(Extension(info))
        .with_state(app)
}

/// A known path called with a method it does not take, as the API's other errors are shaped.
async fn method_not_allowed() -> ApiError {
    ApiError::new(
        axum::http::StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "this path does not take that method",
    )
}

/// A TLS acceptor that hands the client certificate, if any, to the routes.
#[derive(Clone)]
struct CertAcceptor {
    inner: RustlsAcceptor<DefaultAcceptor>,
}

impl<S: Send + 'static> Accept<TcpStream, S> for CertAcceptor {
    type Stream = TlsStream<TcpStream>;
    type Service = AddExtension<S, PeerCert>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let inner = self.inner.clone();
        Box::pin(async move {
            let (stream, service) = inner.accept(stream, service).await?;
            let der = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| Arc::new(c.as_ref().to_vec()));
            Ok((stream, Extension(PeerCert(der)).layer(service)))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tls,
    Plain,
    AcmeOnly,
}

/// What each listen address serves.
fn plan(deps: &Deps) -> Result<Vec<(SocketAddr, Kind)>> {
    let mut out = Vec::new();
    for l in &deps.cfg.server.listen {
        let addrs: Vec<SocketAddr> = l
            .to_socket_addrs()
            .map_err(|e| Error::Invalid(format!("server.listen {l:?}: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err(Error::Invalid(format!(
                "server.listen {l:?} resolves to nothing"
            )));
        }
        for a in addrs {
            let kind = match (&deps.tls, a.port()) {
                (Some(_), 80) => Kind::AcmeOnly,
                (Some(_), _) => Kind::Tls,
                (None, _) => {
                    if !a.ip().is_loopback() && deps.cfg.tls.source != TlsSource::Proxy {
                        return Err(Error::Refused(format!(
                            "{a} is not a loopback address, and plain HTTP is only served on loopback \
                             unless tls.source = \"proxy\"; configure TLS or listen on 127.0.0.1"
                        )));
                    }
                    Kind::Plain
                }
            };
            out.push((a, kind));
        }
    }
    Ok(out)
}

fn bind_socket(path: &Path) -> Result<tokio::net::UnixListener> {
    if let Some(dir) = path.parent() {
        fsio::ensure_dir(dir, 0o750)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|e| Error::io(path.display(), e))?;
        }
        Ok(_) => {
            return Err(Error::Refused(format!(
                "{} exists and is not a socket; remove it",
                path.display()
            )));
        }
        Err(_) => {}
    }
    let l = tokio::net::UnixListener::bind(path).map_err(|e| Error::io(path.display(), e))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| Error::io(path.display(), e))?;
    Ok(l)
}

/// The state directory, owned by this process for as long as it holds this: an exclusive
/// `flock` on the directory, which the kernel releases however the process ends. One serving
/// process owns the request store, the outputs of its runs, the unix socket and the TLS
/// upkeep; take it first, before anything else is started for that directory.
pub struct StateOwner {
    _lock: std::fs::File,
    dir: std::path::PathBuf,
}

/// Take `dir` for this process. A second service started on the same directory gets a
/// Conflict here, before it changes anything.
pub fn own_state_dir(dir: &Path) -> Result<StateOwner> {
    let f = std::fs::File::open(dir).map_err(|e| Error::io(dir.display(), e))?;
    match f.try_lock() {
        Ok(()) => Ok(StateOwner {
            _lock: f,
            dir: dir.to_path_buf(),
        }),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::Conflict(format!(
            "another vault-gate service is serving {}; this one stops without changing anything",
            dir.display()
        ))),
        Err(std::fs::TryLockError::Error(e)) => Err(Error::io(dir.display(), e)),
    }
}

/// Serve until a listener fails. Listens on every `server.listen` address (TLS when `deps.tls`
/// is set; plain HTTP otherwise, which is refused off loopback unless `tls.source = "proxy"`;
/// port 80 beside TLS serves only ACME http-01 and a redirect) and on `<state_dir>/api.sock`
/// (mode 0660) for `vault-gate ssh-entry` and the root helper. It needs the state directory's
/// [`StateOwner`], taken before the dependencies were built.
pub async fn serve(deps: Deps, owner: StateOwner) -> Result<()> {
    if owner.dir != deps.cfg.paths.state_dir {
        return Err(Error::Invalid(format!(
            "serving {} needs that directory's owner, not {}'s",
            deps.cfg.paths.state_dir.display(),
            owner.dir.display()
        )));
    }
    let plan = plan(&deps)?;
    let sock = crate::socket_path(&deps.cfg);
    let tls = deps.tls.clone();
    let app = App::new(deps)?;
    let mut tasks = tokio::task::JoinSet::new();
    for (addr, kind) in plan {
        let app = app.clone();
        match kind {
            Kind::Tls => {
                let Some(cfg) = tls.clone() else { continue };
                let router = finish(
                    full_routes(),
                    app,
                    ListenerInfo {
                        tls: true,
                        unix: false,
                    },
                );
                let acceptor = CertAcceptor {
                    inner: RustlsAcceptor::new(RustlsConfig::from_config(cfg)),
                };
                tasks.spawn(async move {
                    axum_server::bind(addr)
                        .acceptor(acceptor)
                        .serve(router.into_make_service_with_connect_info::<SocketAddr>())
                        .await
                        .map_err(|e| Error::io(addr, e))
                });
            }
            Kind::Plain | Kind::AcmeOnly => {
                let routes = if kind == Kind::Plain {
                    full_routes()
                } else {
                    acme_routes()
                };
                let router = finish(routes, app, ListenerInfo::default());
                tasks.spawn(async move {
                    axum_server::bind(addr)
                        .serve(router.into_make_service_with_connect_info::<SocketAddr>())
                        .await
                        .map_err(|e| Error::io(addr, e))
                });
            }
        }
    }
    let unix = bind_socket(&sock)?;
    let router = finish(
        socket_routes(),
        app.clone(),
        ListenerInfo {
            tls: false,
            unix: true,
        },
    );
    tasks.spawn(async move {
        axum::serve(unix, router.into_make_service())
            .await
            .map_err(|e| Error::io(sock.display(), e))
    });
    let a = app.clone();
    tasks.spawn(async move {
        maintain(a).await;
        Ok(())
    });
    while let Some(done) = tasks.join_next().await {
        match done {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(e) => return Err(Error::Backend(format!("a listener stopped: {e}"))),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_socket_mode_and_stale_socket() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("api.sock");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let l = bind_socket(&p).unwrap();
            drop(l);
            // A stale socket from an earlier run is replaced.
            let _l = bind_socket(&p).unwrap();
        });
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        let file = d.path().join("plain");
        std::fs::write(&file, b"x").unwrap();
        rt.block_on(async { assert!(bind_socket(&file).is_err()) });
    }
}
