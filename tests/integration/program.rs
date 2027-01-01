//! The program itself, `src/main.rs`: started with real environment
//! variables, asked over a real connection, and stopped with a real signal.
//! Everything else in these tests builds the app inside the test.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::Duration;

use serde_json::Value;

use crate::audit_sink::sink_settings;
use crate::support::{self, ingestion};

const SESSION_SECRET: &str = "program-session-secret-program-session-secret";
const CLIENT_SECRET: &str = "program-client-secret";

/// Killed if the test ends first.
struct Running {
    child: Child,
    lines: Receiver<String>,
    /// Its log so far.
    log: Vec<String>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Running {
    /// Start it with these settings and no others.
    fn start(settings: &[(&str, String)]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_keyring"))
            .env_clear()
            .envs(settings.iter().map(|(k, v)| (k, v)))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            out.lines()
                .map_while(Result::ok)
                .try_for_each(|l| tx.send(l))
        });
        Self {
            child,
            lines,
            log: Vec::new(),
        }
    }

    /// The next line it logs. `None` once it has ended.
    fn next(&mut self) -> Option<&str> {
        match self.lines.recv_timeout(Duration::from_secs(20)) {
            Ok(line) => self.log.push(line),
            Err(RecvTimeoutError::Disconnected) => return None,
            Err(RecvTimeoutError::Timeout) => panic!("neither a word nor an end: {:?}", self.log),
        }
        self.log.last().map(String::as_str)
    }

    /// Where it listens, once it does. Its log is JSON.
    fn address(&mut self) -> SocketAddr {
        loop {
            let line = self.next().expect("it listens");
            let line: Value = serde_json::from_str(line).expect(line);
            if line["message"] == "keyring listening" {
                return line["addr"].as_str().unwrap().parse().unwrap();
            }
        }
    }

    /// Wait for it to end by itself: its exit code, log and last words.
    fn end(mut self) -> (Option<i32>, String, String) {
        while self.next().is_some() {}
        let code = self.child.wait().unwrap().code();
        let mut words = String::new();
        let mut stderr = self.child.stderr.take().unwrap();
        stderr.read_to_string(&mut words).unwrap();
        (code, self.log.join("\n"), words)
    }
}

fn settings(listen: SocketAddr) -> Vec<(&'static str, String)> {
    let id = "00000000-0000-0000-0000-000000000000";
    vec![
        ("ENTRA_TENANT_ID", id.into()),
        ("ENTRA_CLIENT_ID", id.into()),
        ("ENTRA_CLIENT_SECRET", CLIENT_SECRET.into()),
        ("APP_BASE_URL", format!("http://{listen}")),
        ("SESSION_SECRET", SESSION_SECRET.into()),
        ("KEYRING_LISTEN", listen.to_string()),
    ]
}

/// Its answer to one request.
fn ask(to: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(to).unwrap();
    let request = format!("{request}Host: {to}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

#[test]
fn it_says_why_it_cant_start() {
    // Nothing set at all: each setting it needs is named.
    let (code, _, said) = Running::start(&[]).end();
    assert_eq!(code, Some(1));
    assert!(said.starts_with("Keyring can't start: "), "{said}");
    let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let listen = taken.local_addr().unwrap();
    for (name, _) in &settings(listen)[..5] {
        assert!(said.contains(name), "{name}: {said}");
    }
    // Something else has the port.
    let (code, log, said) = Running::start(&settings(listen)).end();
    assert_eq!(code, Some(1));
    assert!(log.contains("could not bind listen address"), "{log}");
    assert!(log.contains(&listen.to_string()), "{log}");
    for secret in [SESSION_SECRET, CLIENT_SECRET] {
        assert!(!log.contains(secret) && !said.contains(secret));
    }
}

/// What happened just before it was told to stop is still in Log Analytics.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn told_to_stop_it_sends_its_last_events_and_ends_well() {
    let ingest = ingestion::start().await;
    let identity = support::start_identity().await;
    let mut settings = settings((Ipv4Addr::LOCALHOST, 0).into());
    settings.retain(|(k, _)| *k != "ENTRA_CLIENT_SECRET");
    settings.extend(sink_settings(&ingest, &identity));
    settings.push(("KEYRING_LOG_FORMAT", "json".into()));
    settings.push(("KEYRING_AUDIT_MINIMISE", "true".into()));
    settings.push(("KEYRING_ALOW_PURGE", "true".into()));
    let mut keyring = Running::start(&settings);
    let at = keyring.address();
    let health = ask(at, "GET /healthz HTTP/1.1\r\n");
    assert!(health.starts_with("HTTP/1.1 200 "), "{health}");
    assert!(health.ends_with("\r\n\r\nok"), "{health}");
    let home = ask(at, "GET / HTTP/1.1\r\n");
    assert!(home.starts_with("HTTP/1.1 303 "), "{home}");
    // From nowhere it knows, so this is refused, and that is an event.
    let delete = "POST /v/kv-test/secrets/db/delete HTTP/1.1\r\nUser-Agent: private-agent\r\nContent-Length: 0\r\n";
    let refused = ask(at, delete);
    assert!(refused.starts_with("HTTP/1.1 403 "), "{refused}");

    let pid = keyring.child.id().to_string();
    let kill = Command::new("kill").args(["-TERM", &pid]).status();
    assert!(kill.unwrap().success());
    let (code, log, said) = keyring.end();
    assert_eq!((code, said.as_str()), (Some(0), ""), "{log}");
    let sent = ingest.state.rows();
    assert_eq!(sent.len(), 2, "{log}");
    assert_eq!(sent[0]["Action"], "settings.applied");
    assert_eq!(sent[0]["ActorKind"], "service");
    assert!(
        sent[0]["AuditTarget"]
            .as_str()
            .unwrap()
            .contains("idle_minutes=60 max_minutes=720")
    );
    assert_eq!(sent[1]["Action"], "request.refused");
    assert!(sent[1].get("UserAgent").is_none());
    assert!(!log.contains("private-agent"));
    assert!(sent[1]["EventSequence"].as_u64() > sent[0]["EventSequence"].as_u64());
    assert!(ingest.state.violations().is_empty());
    // Every line is JSON, and the mistyped setting is named.
    for line in log.lines() {
        serde_json::from_str::<Value>(line).expect(line);
    }
    for words in ["shutting down", "Did you mean KEYRING_ALLOW_PURGE?"] {
        assert!(log.contains(words), "{words}: {log}");
    }
    assert!(!log.contains(SESSION_SECRET), "{log}");
}
