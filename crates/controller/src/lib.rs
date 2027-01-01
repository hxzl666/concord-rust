//! The Clash REST and WebSocket API (the "external controller") for dashboards.
//! Every route calls the same `concord_api::Control` a host calls and converts
//! the answer to the JSON mihomo's controller writes; the controller keeps no
//! state beyond its listeners and the sessions on them. The plain, TLS and Unix
//! listeners coexist as mihomo's do, each serving the same routes; the Unix
//! socket takes no secret, as mihomo's does not, and the `external-doh-server`
//! path answers DNS-over-HTTPS on each listener without the secret.

mod http;
mod patch;
mod routes;
mod shapes;
mod stream;
mod ui;

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use concord_api::{Control, ControllerCors, ControllerSettings};
use concord_common::{Guarded, Tasks};
use concord_tls::server::{
    Certs, ClientAuth, EchCerts, EchKeys, ServerOptions, TcpCerts, TlsServer,
};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::routes::Routes;

/// After an accept error that is not about one connection, such as running out of file
/// descriptors, the wait starts here and doubles up to the cap.
const FIRST_ACCEPT_BACKOFF: Duration = Duration::from_millis(5);
const MAX_ACCEPT_BACKOFF: Duration = Duration::from_secs(1);
/// Connections served at once across every listener, WebSockets included; more wait
/// to be accepted.
const MAX_SESSIONS: usize = 256;
/// For a request's head, an idle keep-alive wait, a request's body and a TLS handshake.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound on draining in-flight HTTP responses when the listeners reload.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// Opt-in for serving an unauthenticated controller on a non-loopback address.
const ALLOW_INSECURE_ENV: &str = "CONCORD_ALLOW_INSECURE_CONTROLLER";

/// Serves the controller wherever `Control::external_controller` says, and
/// moves it when that changes. With no address it opens nothing. Returns once `stop`
/// is cancelled and every session it served has ended.
pub async fn serve(control: Arc<Control>, stop: CancellationToken) {
    let mut settings = control.external_controller();
    loop {
        let current = settings.borrow_and_update().clone();
        let mut bound = bind_all(&current).await;
        if !bound.listeners.is_empty() {
            let listeners = std::mem::take(&mut bound.listeners);
            let tracker = TaskTracker::new();
            let draining = stop.child_token();
            let _draining_on_drop = draining.clone().drop_guard();
            let ended = stop.child_token();
            let _ended_on_drop = ended.clone().drop_guard();
            let sessions = Tasks::current(tracker.clone(), ended.clone());
            let moved = tokio::select! {
                never = run(control.clone(), listeners, &current, sessions, draining.clone()) => match never {},
                changed = settings.changed() => changed.is_ok(),
                () = stop.cancelled() => false,
            };
            draining.cancel();
            tracker.close();
            if moved {
                let _ = tokio::time::timeout(DRAIN_TIMEOUT, tracker.wait()).await;
            }
            ended.cancel();
            tracker.wait().await;
            bound.cleanup();
            if moved {
                continue;
            }
            return;
        }
        bound.cleanup();
        tokio::select! {
            changed = settings.changed() => if changed.is_err() {
                return;
            },
            () = stop.cancelled() => return,
        }
    }
}

/// One bound controller listener and the secret its sessions must present; the Unix
/// socket's is empty, as mihomo serves it without authentication.
enum Listener {
    Plain(TcpListener),
    Tls(TcpListener, Arc<TlsServer>),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
}

struct Bound {
    listeners: Vec<(Listener, Arc<str>)>,
    /// The Unix socket file this generation created, removed when it ends if it is
    /// still the same file.
    #[cfg(unix)]
    unix_socket: Option<(PathBuf, u64, u64)>,
}

impl Bound {
    fn cleanup(&self) {
        #[cfg(unix)]
        if let Some((path, dev, ino)) = &self.unix_socket {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = std::fs::symlink_metadata(path)
                && meta.dev() == *dev
                && meta.ino() == *ino
            {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

/// Binds every listener the settings name; one that fails is logged and left out,
/// the others still serve, as mihomo starts each in its own goroutine.
async fn bind_all(settings: &ControllerSettings) -> Bound {
    let secret: Arc<str> = Arc::from(settings.secret.as_str());
    let mut bound = Bound {
        listeners: Vec::new(),
        #[cfg(unix)]
        unix_socket: None,
    };
    if !settings.address.is_empty() {
        match bind_tcp(&settings.address, settings, false).await {
            Ok(listener) => {
                log_tcp("RESTful API listening at", &listener, settings, false);
                bound
                    .listeners
                    .push((Listener::Plain(listener), secret.clone()));
            }
            Err(err) => tracing::error!("External controller listen error: {err}"),
        }
    }
    // mihomo opens the TLS listener only alongside the plain one: a profile
    // naming `external-controller-tls` alone gets no TLS listener there.
    if !settings.tls_address.is_empty() && settings.address.is_empty() {
        tracing::error!(
            "External controller tls listen error: external-controller-tls needs \
             external-controller to also be set; not listening"
        );
    } else if !settings.tls_address.is_empty() {
        match tls_server(settings) {
            Ok((server, authenticated)) => {
                match bind_tcp(&settings.tls_address, settings, authenticated).await {
                    Ok(listener) => {
                        log_tcp(
                            "RESTful API tls listening at",
                            &listener,
                            settings,
                            authenticated,
                        );
                        bound
                            .listeners
                            .push((Listener::Tls(listener, Arc::new(server)), secret.clone()));
                    }
                    Err(err) => tracing::error!("External controller tls listen error: {err}"),
                }
            }
            Err(err) => tracing::error!("External controller tls listen error: {err}"),
        }
    }
    if !settings.unix_address.is_empty() {
        #[cfg(unix)]
        match bind_unix(settings).await {
            Ok((listener, socket)) => {
                tracing::info!("RESTful API unix listening at: {}", socket.0.display());
                bound.unix_socket = Some(socket);
                bound
                    .listeners
                    .push((Listener::Unix(listener), Arc::from("")));
            }
            Err(err) => tracing::error!("External controller unix listen error: {err}"),
        }
        #[cfg(not(unix))]
        tracing::error!(
            "External controller unix listen error: external-controller-unix is not \
             supported on this platform; not listening"
        );
    }
    bound
}

fn log_tcp(what: &str, listener: &TcpListener, settings: &ControllerSettings, authenticated: bool) {
    if let Ok(local) = listener.local_addr() {
        tracing::info!("{what}: {local}");
        if settings.secret.is_empty() && !authenticated && !local.ip().is_loopback() {
            tracing::warn!(
                "the external controller at {local} has no secret, so anyone who can reach it controls the core"
            );
        }
    }
}

/// Binds one TCP controller address, carrying `external-controller-routing-mark`
/// as the listening socket's `SO_MARK` on Linux, as mihomo's does.
async fn bind_tcp(
    address: &str,
    settings: &ControllerSettings,
    authenticated: bool,
) -> io::Result<TcpListener> {
    let targets = bind_target(address, &settings.secret, authenticated)
        .await
        .map_err(|err| match err {
            BindError::Insecure(exposed) => io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "external controller at {exposed} has no secret and no required client \
                     certificate, refusing a non-loopback address; set a secret or \
                     {ALLOW_INSECURE_ENV}=1 to allow it"
                ),
            ),
            BindError::Unresolvable(address) => io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("external controller address {address:?} could not be resolved"),
            ),
        })?;
    let mut last = None;
    for target in targets {
        match concord_platform::bind_tcp_listener(target, settings.routing_mark) {
            Ok(listener) => return TcpListener::from_std(listener),
            Err(err) => last = Some(err),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable)))
}

/// The TLS identity `external-controller-tls` presents, from the profile's `tls`
/// section. Each field is inline PEM or a file under the home directory, tried as
/// mihomo tries them: the certificate/key pair inline first, then as paths.
/// The server and whether it requires a verified client certificate, which
/// authenticates the listener where a secret would.
fn tls_server(settings: &ControllerSettings) -> io::Result<(TlsServer, bool)> {
    let tls = &settings.tls;
    if tls.certificate.is_empty() != tls.private_key.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "external-controller-tls needs tls.certificate and tls.private-key together",
        ));
    }
    // Neither named: mihomo's key pair loader makes an ephemeral self-signed
    // identity rather than refusing the listener.
    let (cert_pem, key_pem) = if tls.certificate.is_empty() {
        let (cert, key) = concord_tls::server::self_signed_pem()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        (cert.into_bytes(), key.into_bytes())
    } else {
        match Certs::new(tls.certificate.as_bytes(), tls.private_key.as_bytes()) {
            Ok(_) => (
                tls.certificate.clone().into_bytes(),
                tls.private_key.clone().into_bytes(),
            ),
            Err(_) => (
                read_material(settings, &tls.certificate, "certificate")?,
                read_material(settings, &tls.private_key, "private-key")?,
            ),
        }
    };
    let certs: TcpCerts = if tls.ech_key.is_empty() {
        Arc::new(
            Certs::new(&cert_pem, &key_pem)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?,
        )
        .into()
    } else {
        let keys = match EchKeys::new(tls.ech_key.as_bytes()) {
            Ok(keys) => keys,
            Err(_) => EchKeys::new(&read_material(settings, &tls.ech_key, "ech-key")?)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?,
        };
        Arc::new(
            EchCerts::new(&cert_pem, &key_pem, Arc::new(keys))
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?,
        )
        .into()
    };
    // An unknown type is refused, never read as no client auth: a typo in a
    // setting meant to require client certificates must not drop them.
    let mut client_auth = match tls.client_auth_type.as_str() {
        "" | "none" => ClientAuth::None,
        "request" => ClientAuth::Request,
        "require-any" => ClientAuth::RequireAny,
        "verify-if-given" => ClientAuth::VerifyIfGiven,
        "require-and-verify" => ClientAuth::RequireAndVerify,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("tls.client-auth-type {other:?} is not a known client auth type"),
            ));
        }
    };
    if client_auth == ClientAuth::None && !tls.client_auth_cert.is_empty() {
        client_auth = ClientAuth::RequireAndVerify;
    }
    // Only the verifying modes load the CA, as mihomo loads it: a
    // `client-auth-cert` beside `request`/`require-any` is not read.
    let verifies = matches!(
        client_auth,
        ClientAuth::VerifyIfGiven | ClientAuth::RequireAndVerify
    );
    let client_ca = if !verifies || tls.client_auth_cert.is_empty() {
        None
    } else if concord_tls::has_certificate_pem(tls.client_auth_cert.as_bytes()) {
        Some(tls.client_auth_cert.clone().into_bytes())
    } else {
        Some(read_material(
            settings,
            &tls.client_auth_cert,
            "client-auth-cert",
        )?)
    };
    let server = TlsServer::new(&ServerOptions {
        certs,
        client_auth,
        client_ca_pem: client_ca.as_deref(),
        // HTTP/1.1 only: this controller serves no h2, so it does not offer it.
        alpn: vec![b"http/1.1".to_vec()],
    })
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    Ok((server, client_auth == ClientAuth::RequireAndVerify))
}

/// Reads one TLS material file, confined to the home directory (or a `SAFE_PATHS`
/// root) as a listener's certificate file is.
fn read_material(settings: &ControllerSettings, text: &str, field: &str) -> io::Result<Vec<u8>> {
    if settings.home.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("tls.{field} names a file but no home directory is known"),
        ));
    }
    let home = concord_platform::HomeDir::new(&settings.home);
    let path = home
        .confine_profile_file_read(text)
        .map_err(|err| io::Error::new(err.kind(), format!("tls.{field}: {err}")))?;
    home.read_bounded_safe(&path, concord_common::budget::DEFAULT_RESOURCE_LIMIT)
        .map_err(|err| io::Error::new(err.kind(), format!("tls.{field}: {err}")))
}

/// Binds the Unix controller socket: a relative path resolves under the home
/// directory, missing parents are created, and a stale socket file is reclaimed.
/// A live socket or a non-socket file at the path is refused, never unlinked, and
/// the socket is owner-only (`0600`) where mihomo chmods `0666`.
#[cfg(unix)]
async fn bind_unix(
    settings: &ControllerSettings,
) -> io::Result<(tokio::net::UnixListener, (PathBuf, u64, u64))> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let named = Path::new(&settings.unix_address);
    let path = if named.is_absolute() {
        named.to_path_buf()
    } else {
        settings.home.join(named)
    };
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if !meta.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "external-controller-unix path {} exists and is not a socket",
                    path.display()
                ),
            ));
        }
        // The probe is async with a deadline: a live owner whose backlog is
        // full must not stall the runtime, and a probe that times out is a
        // live socket, never a stale one.
        let probe = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::UnixStream::connect(&path),
        )
        .await;
        match probe {
            Ok(Ok(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "external-controller-unix path {} is already served",
                        path.display()
                    ),
                ));
            }
            // Only a refused connection proves the socket stale. Any other
            // error (permission, a full backlog) may belong to a live owner,
            // whose path is left alone.
            Ok(Err(err)) if err.kind() == io::ErrorKind::ConnectionRefused => {
                let same = std::fs::symlink_metadata(&path)
                    .is_ok_and(|now| now.dev() == meta.dev() && now.ino() == meta.ino());
                if !same {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "external-controller-unix path {} changed while probing it",
                            path.display()
                        ),
                    ));
                }
                std::fs::remove_file(&path)?;
            }
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "external-controller-unix path {} is already served",
                        path.display()
                    ),
                ));
            }
        }
    }
    let listener = tokio::net::UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let meta = std::fs::symlink_metadata(&path)?;
    Ok((listener, (path, meta.dev(), meta.ino())))
}

/// Whether the controller refuses `address` with `secret`: a non-loopback bind with no
/// secret exposes unauthenticated control to anyone who can reach it.
fn refuses_insecure(address: SocketAddr, secret: &str, allow_insecure: bool) -> bool {
    secret.trim().is_empty() && !allow_insecure && !address.ip().is_loopback()
}

fn allow_insecure() -> bool {
    std::env::var(ALLOW_INSECURE_ENV).is_ok_and(|value| value == "1")
}

#[derive(Debug, PartialEq, Eq)]
enum BindError {
    Insecure(SocketAddr),
    Unresolvable(String),
}

fn check_bind_targets(
    query: &str,
    resolved: Vec<SocketAddr>,
    secret: &str,
    allow_insecure: bool,
) -> Result<Vec<SocketAddr>, BindError> {
    if let Some(exposed) = resolved
        .iter()
        .copied()
        .find(|a| refuses_insecure(*a, secret, allow_insecure))
    {
        return Err(BindError::Insecure(exposed));
    }
    if resolved.is_empty() {
        return Err(BindError::Unresolvable(query.to_string()));
    }
    Ok(resolved)
}

/// All validated addresses to bind, resolved and checked once so the listener cannot land on an
/// address that was not validated, while still falling back across dual-stack results.
async fn bind_target(
    address: &str,
    secret: &str,
    authenticated: bool,
) -> Result<Vec<SocketAddr>, BindError> {
    let allow = allow_insecure() || authenticated;
    let query = listen_address(address);
    let resolved: Vec<SocketAddr> = match query.parse::<SocketAddr>() {
        Ok(address) => vec![address],
        Err(_) => {
            #[allow(
                clippy::disallowed_methods,
                reason = "resolving the local external-controller bind address once before binding"
            )]
            let addrs = tokio::net::lookup_host(&query)
                .await
                .map(|addrs| addrs.collect())
                .unwrap_or_default();
            addrs
        }
    };
    check_bind_targets(&query, resolved, secret, allow)
}

/// Go reads `:9090` as every interface.
fn listen_address(address: &str) -> String {
    if address.starts_with(':') {
        format!("0.0.0.0{address}")
    } else {
        address.to_string()
    }
}

/// A connection a session serves, whatever listener accepted it.
trait Conn: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Conn for T {}
type BoxConn = Pin<Box<dyn Conn>>;

/// Accepts on every listener until dropped; the sessions run on `sessions`, and
/// `draining` asks HTTP/1.1 connections to finish their in-flight response and close.
async fn run(
    control: Arc<Control>,
    listeners: Vec<(Listener, Arc<str>)>,
    settings: &ControllerSettings,
    sessions: Tasks,
    draining: CancellationToken,
) -> Infallible {
    let doh_path = match settings.doh_path.as_str() {
        "" => None,
        path if path.starts_with('/') => Some(path.to_string()),
        path => {
            tracing::error!(
                "external-doh-server {path:?} does not start with '/'; the DoH endpoint is not served"
            );
            None
        }
    };
    let routes = Arc::new(Routes {
        control,
        sessions: sessions.with_stop(draining.clone()),
        external_ui: settings.external_ui.clone(),
        external_ui_name: settings.external_ui_name.clone(),
        doh_path,
    });
    let cors = Arc::new(settings.cors.clone());
    // Each accept loop holds one permit while it waits for a connection, so
    // the pool carries one extra per listener for MAX_SESSIONS live sessions.
    let slots = Arc::new(Semaphore::new(MAX_SESSIONS + listeners.len()));
    let loops: Vec<Pin<Box<dyn Future<Output = Infallible> + Send>>> = listeners
        .into_iter()
        .map(|(listener, secret)| {
            Box::pin(accept_loop(
                listener,
                routes.clone(),
                secret,
                cors.clone(),
                sessions.clone(),
                draining.clone(),
                slots.clone(),
            )) as Pin<Box<dyn Future<Output = Infallible> + Send>>
        })
        .collect();
    futures_util::future::join_all(loops).await;
    unreachable!("an accept loop never ends")
}

async fn accept_loop(
    listener: Listener,
    routes: Arc<Routes>,
    secret: Arc<str>,
    cors: Arc<ControllerCors>,
    sessions: Tasks,
    draining: CancellationToken,
    slots: Arc<Semaphore>,
) -> Infallible {
    let mut backoff = Duration::ZERO;
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            unreachable!("the semaphore is never closed");
        };
        let accepted = match &listener {
            Listener::Plain(tcp) => tcp
                .accept()
                .await
                .map(|(socket, _)| Accepted::Ready(Box::pin(socket) as BoxConn)),
            Listener::Tls(tcp, server) => tcp
                .accept()
                .await
                .map(|(socket, _)| Accepted::Tls(socket, server.clone())),
            #[cfg(unix)]
            Listener::Unix(unix) => unix
                .accept()
                .await
                .map(|(socket, _)| Accepted::Ready(Box::pin(socket) as BoxConn)),
        };
        let accepted = match accepted {
            Ok(accepted) => accepted,
            Err(err) if connection_error(&err) => continue,
            Err(err) => {
                backoff = (backoff * 2).clamp(FIRST_ACCEPT_BACKOFF, MAX_ACCEPT_BACKOFF);
                tracing::warn!("external controller accept: {err}; retrying in {backoff:?}");
                tokio::time::sleep(backoff).await;
                continue;
            }
        };
        backoff = Duration::ZERO;
        let (routes, secret, cors, draining) = (
            routes.clone(),
            secret.clone(),
            cors.clone(),
            draining.clone(),
        );
        sessions.spawn(async move {
            let socket: BoxConn = match accepted {
                Accepted::Ready(socket) => socket,
                Accepted::Tls(socket, server) => {
                    match tokio::time::timeout(CLIENT_TIMEOUT, server.accept(socket)).await {
                        Ok(Ok(stream)) => Box::pin(stream),
                        Ok(Err(err)) => {
                            tracing::debug!("external controller tls handshake: {err}");
                            return;
                        }
                        Err(_) => return,
                    }
                }
            };
            let socket = Guarded::new(socket, Arc::new(slot));
            let service = service_fn(move |request| {
                let (routes, secret, cors) = (routes.clone(), secret.clone(), cors.clone());
                async move { Ok::<_, Infallible>(answer(&routes, &secret, &cors, request).await) }
            });
            let mut connection = std::pin::pin!(
                http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(CLIENT_TIMEOUT)
                    .serve_connection(TokioIo::new(socket), service)
                    .with_upgrades()
            );
            tokio::select! {
                _ = connection.as_mut() => {}
                () = draining.cancelled() => {
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            }
        });
    }
}

enum Accepted {
    Ready(BoxConn),
    Tls(TcpStream, Arc<TlsServer>),
}

fn connection_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

async fn answer(
    routes: &Routes,
    secret: &str,
    cors: &ControllerCors,
    request: ::http::Request<hyper::body::Incoming>,
) -> ::http::Response<http::Body> {
    let method = request.method().clone();
    let headers = request.headers().clone();
    if http::is_preflight(&method, &headers) {
        return http::preflight(&headers, cors);
    }
    // mihomo mounts the DoH endpoint outside the authenticated group: the secret
    // does not protect it, on any listener.
    if let Some(doh_path) = &routes.doh_path
        && is_doh_path(request.uri().path(), doh_path)
    {
        let mut response = routes.doh(request).await;
        http::cors(&headers, &method, cors, &mut response);
        return response;
    }
    let is_ui_public = matches!(method, ::http::Method::GET | ::http::Method::HEAD)
        && (request.uri().path() == "/ui" || request.uri().path().starts_with("/ui/"));
    let mut response = if is_ui_public || http::authorized(secret, &headers, request.uri()) {
        routes.handle(request).await
    } else {
        http::unauthorized()
    };
    http::cors(&headers, &method, cors, &mut response);
    response
}

/// mihomo mounts the DoH handler at the path, so the path and anything under it
/// answer as DoH.
fn is_doh_path(path: &str, doh_path: &str) -> bool {
    // A trailing slash names the same mount; the root mount covers every path.
    let mount = doh_path.trim_end_matches('/');
    mount.is_empty()
        || path == mount
        || path
            .strip_prefix(mount)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_non_loopback_controller_without_a_secret_is_refused() {
        let address = |text: &str| text.parse::<SocketAddr>().unwrap();
        for text in ["0.0.0.0:9090", "[::]:9090", "192.168.1.5:9090"] {
            assert!(refuses_insecure(address(text), "", false), "{text}");
        }
        assert!(!refuses_insecure(address("0.0.0.0:9090"), "secret", false));
        assert!(!refuses_insecure(address("127.0.0.1:9090"), "", false));
        assert!(!refuses_insecure(address("[::1]:9090"), "", false));
        assert!(!refuses_insecure(address("0.0.0.0:9090"), "", true));
    }

    #[test]
    fn the_wildcard_shorthand_expands_to_every_ipv4_interface() {
        assert_eq!(listen_address(":9090"), "0.0.0.0:9090");
        assert_eq!(listen_address("127.0.0.1:9090"), "127.0.0.1:9090");
    }

    #[test]
    fn the_doh_mount_covers_its_path_and_below() {
        assert!(is_doh_path("/dns-query", "/dns-query"));
        assert!(is_doh_path("/dns-query/", "/dns-query"));
        assert!(!is_doh_path("/dns-queryx", "/dns-query"));
        assert!(!is_doh_path("/version", "/dns-query"));
        assert!(is_doh_path("/dns-query", "/dns-query/"));
        assert!(is_doh_path("/dns-query/example", "/dns-query/"));
        assert!(!is_doh_path("/dns-queryx", "/dns-query/"));
        assert!(is_doh_path("/anything", "/"));
    }

    #[test]
    fn bind_targets_preserve_all_validated_addresses_and_distinguish_errors() {
        let v6: SocketAddr = "[::1]:9090".parse().unwrap();
        let v4: SocketAddr = "127.0.0.1:9090".parse().unwrap();
        let lan: SocketAddr = "192.168.1.5:9090".parse().unwrap();

        assert_eq!(
            check_bind_targets("localhost:9090", vec![v6, v4], "", false),
            Ok(vec![v6, v4])
        );
        assert_eq!(
            check_bind_targets("dual.test:9090", vec![v6, lan], "", false),
            Err(BindError::Insecure(lan))
        );
        assert_eq!(
            check_bind_targets("bad:port", Vec::new(), "secret", true),
            Err(BindError::Unresolvable("bad:port".to_string()))
        );
    }

    #[tokio::test]
    async fn bind_target_returns_unresolvable_separately_from_insecure() {
        assert_eq!(
            bind_target(":not-a-port", "secret", false).await,
            Err(BindError::Unresolvable("0.0.0.0:not-a-port".to_string()))
        );
        assert_eq!(
            bind_target("127.0.0.1:9090", "", false).await,
            Ok(vec!["127.0.0.1:9090".parse().unwrap()])
        );
    }
}
