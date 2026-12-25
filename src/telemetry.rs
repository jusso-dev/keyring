//! Structured logging setup and the request log.
//!
//! Each request gets one line with its method, path (never the query
//! string), status and duration. Headers, bodies and query strings are never
//! logged, because they can carry secret values or tokens.
//!
//! Keyring's own audit events (see [`crate::audit`]) are log lines too,
//! under the `keyring::audit` target. With `KEYRING_LOG_FORMAT=json` every
//! line is one JSON object, and audit events have `"kind":"audit"`.

use std::io::IsTerminal;
use std::time::Instant;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

use crate::config::LogFormat;

/// Start the global `tracing` subscriber at the given level and format.
/// The level was checked by [`crate::config::Config`]; anything else falls
/// back to info.
pub fn init(level: &str, format: LogFormat) {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let level = level.parse::<LevelFilter>().unwrap_or(LevelFilter::INFO);
    let registry = tracing_subscriber::registry().with(filter(level));
    match format {
        LogFormat::Text => registry
            .with(
                tracing_subscriber::fmt::layer()
                    .with_target(false)
                    .with_ansi(std::io::stdout().is_terminal()),
            )
            .init(),
        LogFormat::Json => registry
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .event_format(JsonLines),
            )
            .init(),
    }
}

/// The image's version or commit, from `KEYRING_VERSION` or
/// `KEYRING_VCS_REF` (set by the Dockerfile from its build arguments), for
/// the start-up line. `None` when unset, empty or the Dockerfile's
/// `unknown`. Only letters, digits and `.-_+` are kept, at most 64, so a
/// stray value can't forge another log line.
pub fn build_label(raw: Option<&str>) -> Option<String> {
    let v = raw?.trim();
    if v.is_empty() || v == "unknown" {
        return None;
    }
    let clean: String = v
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        .take(64)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

/// Lines at `level` and above, plus Keyring's audit events whatever the
/// level, so `KEYRING_LOG_LEVEL=warn` can't drop the record of a reveal.
pub fn filter(level: LevelFilter) -> tracing_subscriber::filter::Targets {
    tracing_subscriber::filter::Targets::new()
        .with_default(level)
        .with_target(crate::audit::TARGET, LevelFilter::INFO.max(level))
}

/// Writes each event as one JSON object on one line: `time`, `level`,
/// `kind` (`audit` for Keyring's audit events, `log` for the rest),
/// `message`, then the event's own fields. JSON encoding escapes every
/// string, so nothing in a field can start a new line.
///
/// Small and hand-written over `tracing-subscriber`'s `fmt`, so the `json`
/// feature and its extra crates aren't needed.
#[derive(Debug, Clone, Copy, Default)]
pub struct JsonLines;

impl<S, N> FormatEvent<S, N> for JsonLines
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> std::fmt::Result {
        let meta = event.metadata();
        let mut obj = serde_json::Map::new();
        obj.insert(
            "time".into(),
            crate::audit::rfc3339_millis(std::time::SystemTime::now()).into(),
        );
        let level = match *meta.level() {
            tracing::Level::ERROR => "error",
            tracing::Level::WARN => "warn",
            tracing::Level::INFO => "info",
            tracing::Level::DEBUG => "debug",
            tracing::Level::TRACE => "trace",
        };
        obj.insert("level".into(), level.into());
        obj.insert("kind".into(), "log".into());
        // An audit event's own fields, including its `time`, win.
        event.record(&mut JsonVisitor(&mut obj));
        let line = serde_json::to_string(&obj).map_err(|_| std::fmt::Error)?;
        writeln!(writer, "{line}")
    }
}

struct JsonVisitor<'a>(&'a mut serde_json::Map<String, serde_json::Value>);

impl Visit for JsonVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().into(), format!("{value:?}").into());
    }
}

/// Middleware: log one line per request. The path is taken before the
/// handler runs and has no query string.
pub async fn request_log(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = shown_path(req.uri().path());
    let started = Instant::now();
    let res = next.run(req).await;
    let status = res.status().as_u16();
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if res.status().is_server_error() {
        tracing::warn!(%method, %path, status, ms, "request");
    } else {
        tracing::info!(%method, %path, status, ms, "request");
    }
    res
}

/// A request's path for a log line. Anyone who can connect chooses it, and an
/// HTTP server takes raw bytes in one, so whatever isn't plain ASCII is
/// written as `%XX`: no terminal codes, and no other line breaks.
pub fn shown_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_graphic() {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Replace the default panic hook, which prints the panic message to
/// stderr. The message can hold request data (an `expect` with a formatted
/// value, a serde error quoting input), so log only where it happened.
pub fn quiet_panics() {
    std::panic::set_hook(Box::new(|info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        tracing::error!(%location, "panicked");
    }));
}

#[cfg(test)]
mod tests {
    use super::{build_label, shown_path};

    #[test]
    fn a_logged_path_is_plain_ascii_on_one_line() {
        assert_eq!(
            shown_path("/v/kv-prod/secrets/a%20b"),
            "/v/kv-prod/secrets/a%20b"
        );
        // A terminal control code, two line breaks and a text-direction mark.
        assert_eq!(
            shown_path("/a\u{9b}31m\u{85}\u{2028}\u{202e}b c"),
            "/a%C2%9B31m%C2%85%E2%80%A8%E2%80%AEb%20c"
        );
    }

    #[test]
    fn build_label_keeps_a_version_or_commit_and_drops_the_rest() {
        assert_eq!(build_label(Some("1.0.0")).as_deref(), Some("1.0.0"));
        assert_eq!(
            build_label(Some("598606d0c1")).as_deref(),
            Some("598606d0c1")
        );
        for unset in [None, Some(""), Some("  "), Some("unknown")] {
            assert_eq!(build_label(unset), None, "{unset:?}");
        }
        // No line breaks or quotes, so it can't start another log line.
        assert_eq!(
            build_label(Some("1.0\n\"level\":\"error\"")).as_deref(),
            Some("1.0levelerror")
        );
        assert_eq!(build_label(Some(&"a".repeat(200))).unwrap().len(), 64);
    }
}
