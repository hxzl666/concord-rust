//! The Clash REST and WebSocket API (the "external controller") for dashboards.
//! Every route calls the same `concord_api::Control` a host calls and converts
//! the answer to the JSON mihomo's controller writes; the controller keeps no
//! state beyond its listener and the sessions on it.

mod http;
mod patch;
mod routes;
mod shapes;
mod stream;
mod ui;

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_api::{Control, ControllerCors, ControllerSettings};
use concord_common::{Guarded, Tasks};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::routes::Routes;

/// After an accept error that is not about one connection, such as running out of file
/// descriptors, the wait starts here and doubles up to the cap.
const FIRST_ACCEPT_BACKOFF: Duration = Duration::from_millis(5);
const MAX_ACCEPT_BACKOFF: Duration = Duration::from_secs(1);
/// Connections served at once, WebSockets included; more wait to be accepted.
const MAX_SESSIONS: usize = 256;
/// For a request's head, an idle keep-alive wait and a request's body.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound on draining in-flight HTTP responses when the listener reloads.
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
        if !current.address.is_empty() {
            match bind_target(&current).await {
                Err(BindError::Insecure(exposed)) => {
                    tracing::error!(
                        "External controller at {exposed} has no secret, refusing a non-loopback address; \
                         set a secret or {ALLOW_INSECURE_ENV}=1 to allow it"
                    );
                }
                Err(BindError::Unresolvable(address)) => {
                    tracing::error!(
                        "External controller address {address:?} could not be resolved; not listening"
                    );
                }
                Ok(targets) => match TcpListener::bind(&targets[..]).await {
                    Ok(listener) => {
                        let tracker = TaskTracker::new();
                        let draining = stop.child_token();
                        let _draining_on_drop = draining.clone().drop_guard();
                        let ended = stop.child_token();
                        let _ended_on_drop = ended.clone().drop_guard();
                        let sessions = Tasks::current(tracker.clone(), ended.clone());
                        let moved = tokio::select! {
                            never = run(control.clone(), listener, &current, sessions, draining.clone()) => match never {},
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
                        if moved {
                            continue;
                        }
                        return;
                    }
                    Err(err) => tracing::error!("External controller listen error: {err}"),
                },
            }
        }
        tokio::select! {
            changed = settings.changed() => if changed.is_err() {
                return;
            },
            () = stop.cancelled() => return,
        }
    }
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
async fn bind_target(settings: &ControllerSettings) -> Result<Vec<SocketAddr>, BindError> {
    let allow = allow_insecure();
    let query = listen_address(&settings.address);
    let resolved: Vec<SocketAddr> = match query.parse::<SocketAddr>() {
        Ok(address) => vec![address],
        Err(_) => {
            #[allow(
                clippy::disallowed_methods,
                reason = "resolving the local external-controller bind address once before TcpListener::bind"
            )]
            let addrs = tokio::net::lookup_host(&query)
                .await
                .map(|addrs| addrs.collect())
                .unwrap_or_default();
            addrs
        }
    };
    check_bind_targets(&query, resolved, &settings.secret, allow)
}

/// Go reads `:9090` as every interface.
fn listen_address(address: &str) -> String {
    if address.starts_with(':') {
        format!("0.0.0.0{address}")
    } else {
        address.to_string()
    }
}

/// Accepts until it is dropped; the sessions run on `sessions`, and `draining` asks
/// HTTP/1.1 connections to finish their in-flight response and close.
async fn run(
    control: Arc<Control>,
    listener: TcpListener,
    settings: &ControllerSettings,
    sessions: Tasks,
    draining: CancellationToken,
) -> Infallible {
    let local = listener.local_addr().ok();
    if let Some(local) = local {
        tracing::info!("RESTful API listening at: {local}");
        if settings.secret.is_empty() && !local.ip().is_loopback() {
            tracing::warn!(
                "the external controller at {local} has no secret, so anyone who can reach it controls the core"
            );
        }
    }
    let routes = Arc::new(Routes {
        control,
        sessions: sessions.with_stop(draining.clone()),
        external_ui: settings.external_ui.clone(),
        external_ui_name: settings.external_ui_name.clone(),
    });
    let secret: Arc<str> = Arc::from(settings.secret.as_str());
    let cors = Arc::new(settings.cors.clone());
    let mut backoff = Duration::ZERO;
    let slots = Arc::new(Semaphore::new(MAX_SESSIONS));
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            unreachable!("the semaphore is never closed");
        };
        let (socket, _) = match listener.accept().await {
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
        let invalid = ControllerSettings {
            address: ":not-a-port".to_string(),
            secret: "secret".to_string(),
            ..ControllerSettings::default()
        };
        assert_eq!(
            bind_target(&invalid).await,
            Err(BindError::Unresolvable("0.0.0.0:not-a-port".to_string()))
        );

        let loopback = ControllerSettings {
            address: "127.0.0.1:9090".to_string(),
            ..ControllerSettings::default()
        };
        assert_eq!(
            bind_target(&loopback).await,
            Ok(vec!["127.0.0.1:9090".parse().unwrap()])
        );
    }
}
