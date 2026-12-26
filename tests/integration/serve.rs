//! The real server loop: normal requests work, slow headers are cut off,
//! and shutdown is graceful.

use crate::support;

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn start() -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = keyring::app(keyring::AppState::new(support::config()));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        keyring::serve::serve(listener, app, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    (addr, tx, handle)
}

#[tokio::test]
async fn serves_requests() {
    let (addr, tx, handle) = start().await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(out.ends_with("ok"));
    tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn slow_headers_are_cut_off() {
    let (addr, _tx, _handle) = start().await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    // Start a request but never finish the headers.
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    let started = Instant::now();
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(
        keyring::serve::HEADER_READ_TIMEOUT + Duration::from_secs(5),
        s.read(&mut buf),
    )
    .await
    .expect("server should close the connection")
    .unwrap_or(0);
    let took = started.elapsed();
    assert!(
        took >= keyring::serve::HEADER_READ_TIMEOUT - Duration::from_secs(1),
        "closed too early: {took:?}"
    );
    // Either closed with no reply or a 408.
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(n == 0 || text.starts_with("HTTP/1.1 408"), "{text}");
}

/// A proxy that keeps its connections would now and then send a request on
/// one just as Keyring closed it, and show a gateway error. So no connection
/// is kept: the answer says so, and the end comes with it.
#[tokio::test]
async fn a_connection_carries_one_request() {
    let (addr, _tx, _handle) = start().await;
    for path in ["/healthz", "/static/style.css", "/", "/nowhere"] {
        let mut s = TcpStream::connect(addr).await.unwrap();
        // Nothing here asks for the connection to be closed.
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
            .await
            .expect("still open")
            .unwrap();
        let text = String::from_utf8_lossy(&out);
        let (head, body) = text.split_once("\r\n\r\n").expect("a whole answer");
        assert!(head.contains("connection: close"), "{path}: {head}");
        assert!(!body.is_empty() || head.contains("location: "), "{path}");
    }
}

/// One that sends nothing at all has as long as one that sends its headers
/// slowly.
#[tokio::test]
async fn idle_connections_are_closed() {
    let (addr, _tx, _handle) = start().await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let idle = Instant::now();
    let limit = keyring::serve::HEADER_READ_TIMEOUT;
    let mut buf = [0u8; 1];
    let closed = tokio::time::timeout(limit + Duration::from_secs(5), s.read(&mut buf)).await;
    assert_eq!(closed.expect("still open").unwrap_or(0), 0);
    assert!(idle.elapsed() >= limit - Duration::from_secs(1));
}

async fn start_with(
    limits: keyring::serve::Limits,
) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = keyring::app(keyring::AppState::new(support::config()));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        keyring::serve::serve_with(
            listener,
            app,
            async {
                let _ = rx.await;
            },
            limits,
        )
        .await
        .unwrap();
    });
    (addr, tx)
}

/// A connection that has begun a request, and holds its place until
/// [`finish`].
async fn begin(addr: std::net::SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    s
}

/// Send the rest of the request, and read the answer up to its body ("ok").
async fn finish(s: &mut TcpStream) -> String {
    s.write_all(b"\r\n").await.unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while !out.ends_with(b"ok") {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "closed early");
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(out).unwrap()
}

#[tokio::test]
async fn connections_past_the_cap_wait_their_turn() {
    let (addr, _tx) = start_with(keyring::serve::Limits {
        max_connections: 1,
        ..Default::default()
    })
    .await;
    let mut first = begin(addr).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The second connection isn't served while the first holds the slot.
    let mut second = begin(addr).await;
    {
        let served = finish(&mut second);
        tokio::pin!(served);
        let waiting = tokio::time::timeout(Duration::from_millis(300), &mut served).await;
        assert!(waiting.is_err(), "served past the cap");
        // The first one's answer frees the slot, with its client still there.
        assert!(finish(&mut first).await.starts_with("HTTP/1.1 200"));
        let out = tokio::time::timeout(Duration::from_secs(5), served)
            .await
            .expect("served after a slot freed");
        assert!(out.starts_with("HTTP/1.1 200"));
    }
}

#[tokio::test]
async fn old_connections_are_closed() {
    let (addr, _tx) = start_with(keyring::serve::Limits {
        max_connections: 4,
        max_age: Duration::from_millis(200),
        close_grace: Duration::from_millis(200),
    })
    .await;
    // One that is still sending its headers is closed once it's too old.
    let mut s = begin(addr).await;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .expect("connection should be closed")
        .unwrap_or(0);
    assert_eq!(n, 0);
}

/// Whatever comes down the wire, the server answers what it can, closes the
/// rest, never fails, and has every connection's place back afterwards.
#[tokio::test]
async fn broken_requests_cost_nothing_and_break_nothing() {
    const PLACES: usize = 4;
    let (addr, _tx) = start_with(keyring::serve::Limits {
        max_connections: PLACES,
        ..Default::default()
    })
    .await;
    let form = "POST /auth/sign-out HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n";
    let long = "a".repeat(9_000);
    let whole: Vec<String> = vec![
        "GET / HTTP/1.1\r\nHost: x\r\n\r\n".into(),
        "GET /healthz HTTP/1.0\r\n\r\n".into(),
        "GET http://other.example/v/kv/secrets HTTP/1.1\r\nHost: x\r\n\r\n".into(),
        "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n".into(),
        "CONNECT other.example:443 HTTP/1.1\r\nHost: x\r\n\r\n".into(),
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".into(),
        format!("GET /v/%00%ff/../secrets?{long} HTTP/1.1\r\nHost: x\r\nCookie: a={long}\r\n\r\n"),
        format!("GET /{} HTTP/1.1\r\nHost: x\r\n\r\n", "a".repeat(70_000)),
        format!(
            "GET / HTTP/1.1\r\nHost: x\r\n{}\r\n",
            "X-A: b\r\n".repeat(200)
        ),
        format!("{form}Content-Length: 7\r\n\r\ncsrf=ab"),
        format!("{form}Content-Length: 900\r\n\r\ncsrf=ab"),
        format!("{form}Content-Length: 5\r\nContent-Length: 6\r\n\r\ncsrf=ab"),
        format!("{form}Content-Length: -1\r\n\r\n"),
        format!("{form}Transfer-Encoding: chunked\r\n\r\n7\r\ncsrf=ab\r\n0\r\n\r\n"),
        format!("{form}Transfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nx"),
        format!(
            "{form}Transfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n0\r\n\r\nGET / HTTP/1.1\r\n\r\n"
        ),
        format!("{form}Expect: 100-continue\r\nContent-Length: 7\r\n\r\n"),
        "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n".repeat(20),
    ];
    let mut rng = crate::bug_history_props::Rng::from_env(0x5eed_0007);
    let mut answered = 0;
    for n in 0..crate::bug_history_props::cases().max(whole.len()) {
        let mut sent = whole[n % whole.len()].clone().into_bytes();
        // Each once as it is, then with bytes changed, lost or cut short.
        if n >= whole.len() {
            for _ in 0..=rng.usize(3) {
                if sent.len() < 2 {
                    break;
                }
                let at = rng.usize(sent.len().min(400));
                match rng.usize(4) {
                    0 => sent[at] = rng.next_u64() as u8,
                    1 => drop(sent.remove(at)),
                    2 => sent.insert(at, rng.next_u64() as u8),
                    _ => sent.truncate(at.max(1)),
                }
            }
        }
        let what = format!(
            "{n}: {:?}",
            String::from_utf8_lossy(&sent[..sent.len().min(200)])
        );
        let mut s = TcpStream::connect(addr).await.unwrap();
        // It may stop listening before the end, which is its right.
        let _ = s.write_all(&sent).await;
        let _ = s.shutdown().await;
        let mut out = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut out)).await;
        assert!(read.is_ok(), "never closed: {what}");
        let text = String::from_utf8_lossy(&out);
        if !text.is_empty() {
            answered += 1;
            assert!(text.starts_with("HTTP/1."), "{what}: {text}");
            assert!(!text.contains("HTTP/1.1 5"), "{what}: {text}");
        }
    }
    assert!(answered > 20, "only {answered} were answered");
    // Every place is free again, all at once: the last to come is served
    // while the others hold theirs.
    let mut open = Vec::new();
    for _ in 0..PLACES {
        open.push(begin(addr).await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for mut s in open.into_iter().rev() {
        let ok = tokio::time::timeout(Duration::from_secs(5), finish(&mut s)).await;
        assert!(
            ok.expect("a place is still held")
                .starts_with("HTTP/1.1 200")
        );
    }
}

/// With no proxy in front, an event has the address that the connection came
/// from.
#[tokio::test]
async fn an_event_has_the_address_of_the_connection() {
    use crate::audit_sink::sink_settings;
    let ingest = support::ingestion::start().await;
    let identity = support::start_identity().await;
    let w = support::world_configured(sink_settings(&ingest, &identity), |c| {
        c.audit_sink.as_mut().unwrap().tuning.flush_every = Duration::from_millis(5);
    })
    .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(keyring::serve::serve(
        listener,
        w.app.clone(),
        std::future::pending(),
    ));
    let form = format!("csrf={}", w.csrf);
    let request = format!(
        "POST /v/kv-test/secrets/gone/reveal HTTP/1.1\r\nHost: x\r\nOrigin: http://localhost:3000\r\n\
         Cookie: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
        w.cookie,
        form.len()
    );
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let rows = crate::audit_truth::events(&w, &ingest, 0, 1).await;
    assert_eq!(rows[0]["Action"], "secret.reveal", "{rows:#?}");
    assert_eq!(rows[0]["ClientIp"], "127.0.0.1", "{rows:#?}");
}
