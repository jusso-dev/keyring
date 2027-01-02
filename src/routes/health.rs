use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;

use crate::AppState;

/// Liveness probe. Does no work and calls nothing.
pub(super) async fn healthz() -> impl IntoResponse {
    ([(header::CACHE_CONTROL, "no-store")], "ok")
}

fn health_response(degraded: Option<bool>, body: String) -> impl IntoResponse {
    let status = if degraded == Some(true) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
        ],
        body,
    )
}

/// The audit sink's state, for a probe or alert: `ok` or `degraded` and
/// counts since start, nothing else. No sign-in. 503 while degraded, so a
/// plain HTTP check can alert on it. Without the sink set, `off`.
pub(super) async fn audit(State(state): State<AppState>) -> impl IntoResponse {
    match &state.audit_sink {
        None => health_response(None, "status=off\n".to_owned()),
        Some(sink) => {
            let h = sink.health();
            let last = h
                .last_confirmed
                .map(crate::audit::rfc3339_millis)
                .unwrap_or_else(|| "unknown".into());
            health_response(
                Some(h.degraded),
                format!(
                    "status={}\nqueued={}\nin_flight={}\nlast_confirmed={}\nsent={}\ndropped_queue_full={}\ndropped_rejected={}\ndropped_protected={}\ndropped_at_shutdown={}\nfailed_attempts={}\n",
                    if h.degraded { "degraded" } else { "ok" },
                    h.queued,
                    h.in_flight,
                    last,
                    h.sent,
                    h.dropped_queue_full,
                    h.dropped_rejected,
                    h.dropped_protected,
                    h.dropped_at_shutdown,
                    h.failed_attempts,
                ),
            )
        }
    }
}

/// The email sender's state, like [`audit`]: `ok`, `degraded` or `off` and
/// counts since start, nothing else. No addresses. No sign-in. 503 while
/// degraded.
pub(super) async fn notify(State(state): State<AppState>) -> impl IntoResponse {
    match &state.notifier {
        None => health_response(None, "status=off\n".to_owned()),
        Some(n) => {
            let h = n.health();
            health_response(
                Some(h.degraded),
                format!(
                    "status={}\nqueued={}\ndelivered={}\nfailed={}\nunknown={}\ndropped_queue_full={}\ndropped_at_shutdown={}\nrate_limited={}\nnot_allowed={}\ninvalid={}\nfailed_attempts={}\n",
                    if h.degraded { "degraded" } else { "ok" },
                    h.queued,
                    h.delivered,
                    h.failed,
                    h.unknown,
                    h.dropped_queue_full,
                    h.dropped_at_shutdown,
                    h.rate_limited,
                    h.not_allowed,
                    h.invalid,
                    h.failed_attempts,
                ),
            )
        }
    }
}
