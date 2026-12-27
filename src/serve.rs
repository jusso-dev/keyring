//! The HTTP server loop.
//!
//! Like `axum::serve`, plus limits on slow or greedy clients:
//! - request headers must arrive within [`HEADER_READ_TIMEOUT`], so a client
//!   trickling headers, or sending nothing, can't hold a connection open;
//! - a connection carries one request. Were it kept for the next one, the
//!   limit above would close it after ten quiet seconds, and a proxy that
//!   sent a request on it at that moment would show a gateway error in place
//!   of the answer. App Service and Container Apps keep theirs for minutes,
//!   with no setting for it. A new connection from the proxy beside it costs
//!   nothing next to a call to Azure, and its place under the cap is free as
//!   soon as the answer is sent;
//! - at most [`MAX_CONNECTIONS`] connections are open at once. Past that,
//!   new ones wait in the listen backlog instead of using up file handles;
//! - a connection is asked to close after [`MAX_CONNECTION_AGE`], and is cut
//!   off [`CLOSE_GRACE`] later. A client that sends a request and never
//!   reads the answer can't hold a socket for longer than that.

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::response::IntoResponse;
use hyper::body::Incoming;
use hyper::server::conn::http1::Builder;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tower::ServiceExt;

/// Time a client has to send the request line and headers.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// How long shutdown waits for requests in flight.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(20);
/// Most connections open at once.
pub const MAX_CONNECTIONS: usize = 512;
/// After this long a connection finishes its current request and closes.
pub const MAX_CONNECTION_AGE: Duration = Duration::from_secs(5 * 60);
/// How long a closing connection gets to finish. Longer than the 90 second
/// request limit, so a slow page in progress still completes.
pub const CLOSE_GRACE: Duration = Duration::from_secs(2 * 60);
/// How often to log that connections can't be accepted, while it lasts.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// Set once Keyring is asked to stop, so that work of many steps, such as an
/// import, starts no more of them and can answer inside [`SHUTDOWN_GRACE`].
#[derive(Clone, Default)]
pub struct Stopping(Arc<watch::Sender<bool>>);

impl Stopping {
    pub fn begin(&self) {
        self.0.send_replace(true);
    }

    pub fn has_begun(&self) -> bool {
        *self.0.borrow()
    }

    /// Until [`Self::begin`].
    pub async fn wait(&self) {
        let mut rx = self.0.subscribe();
        // The sender is `self.0`, so it can't have gone.
        let _ = rx.wait_for(|begun| *begun).await;
    }
}

pub async fn serve(
    listener: TcpListener,
    app: Router,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    serve_with(listener, app, shutdown, Limits::default()).await
}

/// Connection limits, so tests can use small ones.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_connections: usize,
    pub max_age: Duration,
    pub close_grace: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: MAX_CONNECTIONS,
            max_age: MAX_CONNECTION_AGE,
            close_grace: CLOSE_GRACE,
        }
    }
}

pub async fn serve_with(
    listener: TcpListener,
    app: Router,
    shutdown: impl Future<Output = ()>,
    limits: Limits,
) -> std::io::Result<()> {
    let mut builder = Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .keep_alive(false)
        .max_buf_size(64 * 1024);
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    // Flips to true when shutdown starts, telling every connection to close.
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::pin!(shutdown);
    // When a refused connection was last logged, and how many since.
    let (mut warned, mut failed) = (None::<tokio::time::Instant>, 0u32);
    loop {
        // Wait for a free slot before accepting, so extra clients queue in
        // the backlog rather than being accepted and dropped.
        let slot = tokio::select! {
            s = slots.clone().acquire_owned() => s.expect("the semaphore is never closed"),
            () = &mut shutdown => break,
        };
        let stream = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    // Usually too many open files. Back off briefly, and say
                    // so once a minute rather than at each try.
                    failed += 1;
                    if warned.is_none_or(|at| at.elapsed() >= WARN_EVERY) {
                        tracing::warn!(error = %e, tries = failed, "couldn't take a new connection");
                        warned = Some(tokio::time::Instant::now());
                        failed = 0;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let (stream, peer) = stream;
        let _ = stream.set_nodelay(true);
        let app = app.clone();
        // Shared with this connection's requests, so a request that outlives
        // its connection still counts against the connection limit.
        let slot = Arc::new(slot);
        let request_slot = slot.clone();
        let service = TowerToHyperService::new(tower::service_fn(move |req: Request<Incoming>| {
            let app = app.clone();
            let slot = request_slot.clone();
            async move {
                // The socket peer, for Keyring's audit events. Behind a
                // proxy this is the proxy (see KEYRING_TRUSTED_PROXY_HOPS).
                let mut req = req.map(axum::body::Body::new);
                req.extensions_mut()
                    .insert(axum::extract::ConnectInfo(peer));
                // Run the request in its own task, so a client that hangs up
                // doesn't cancel it halfway through a Key Vault write. It
                // still ends at the 90 second request limit.
                let handled = tokio::spawn(async move {
                    let _slot = slot;
                    app.oneshot(req).await.unwrap_or_else(|e| match e {})
                });
                Ok::<_, Infallible>(handled.await.unwrap_or_else(|_| {
                    // Handlers' panics are caught inside the router; this
                    // is only reached if one escapes it.
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }))
            }
        }));
        let conn = builder.serve_connection(TokioIo::new(stream), service);
        let mut stop = stop_rx.clone();
        tokio::spawn(async move {
            // Held until the connection ends, freeing the slot.
            let _slot = slot;
            tokio::pin!(conn);
            let closing_at = tokio::time::sleep(limits.max_age);
            tokio::pin!(closing_at);
            let mut closing = false;
            let result = loop {
                let start_closing = tokio::select! {
                    r = conn.as_mut() => break Some(r),
                    () = &mut closing_at => {
                        if closing {
                            // Didn't finish in time; drop it.
                            break None;
                        }
                        true
                    }
                    _ = stop.wait_for(|stopping| *stopping), if !closing => true,
                };
                if start_closing {
                    conn.as_mut().graceful_shutdown();
                    closing = true;
                    closing_at
                        .as_mut()
                        .reset(tokio::time::Instant::now() + limits.close_grace);
                }
            };
            match result {
                // Connection errors (client went away, header timeout)
                // are routine; nothing to log at info.
                Some(Err(e)) => tracing::debug!(error = %e, "connection ended with an error"),
                Some(Ok(())) => {}
                None => tracing::debug!("connection cut off after its close grace period"),
            }
        });
    }
    drop(listener);
    let _ = stop_tx.send(true);
    // Every connection holds a slot, so all slots free means all done.
    let all = u32::try_from(limits.max_connections).unwrap_or(u32::MAX);
    tokio::select! {
        _ = slots.acquire_many(all) => {},
        () = tokio::time::sleep(SHUTDOWN_GRACE) => tracing::warn!("shutdown grace period ran out"),
    }
    Ok(())
}
