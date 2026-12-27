//! Which calls go through a proxy named in the environment.
//!
//! The proxy settings are read from the environment when a client is made,
//! so each case runs in a process of its own: this test starts the test
//! program again, asking for the same test, with the proxy set.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

const TARGET: &str = "KEYRING_TEST_PROXY_TARGET";
const SECRET: &str = "the-identity-header";

/// Answers 200 to everything, and sends on the head of each request.
fn listen() -> (SocketAddr, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut s = stream.unwrap();
            let (mut head, mut buf) = (Vec::new(), [0; 1024]);
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
        }
    });
    (at, rx)
}

/// docs/architecture.md, "Proxies": Azure is reached through the proxy the
/// environment names. The managed identity's local token service never is,
/// because its request carries a secret header.
#[test]
fn azure_goes_through_the_proxy_and_the_local_token_service_never_does() {
    if let Ok(target) = std::env::var(TARGET) {
        return in_the_child(&target);
    }
    for var in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        let (proxy, proxied) = listen();
        let (target, direct) = listen();
        let mut child = Command::new(std::env::current_exe().unwrap());
        for v in ["HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "REQUEST_METHOD"] {
            child.env_remove(v).env_remove(v.to_lowercase());
        }
        let out = child
            .args(["--exact", "--nocapture"])
            .arg("proxy::azure_goes_through_the_proxy_and_the_local_token_service_never_does")
            .env(TARGET, target.to_string())
            .env(var, format!("http://{proxy}"))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && said.contains("1 passed"),
            "{var}: {said}"
        );
        let wait = Duration::from_secs(30);
        let through = proxied.recv_timeout(wait).expect("one through the proxy");
        assert!(
            through.starts_with(&format!("GET http://{target}/azure ")),
            "{var}: {through}"
        );
        assert!(!through.contains(SECRET), "{var}");
        let straight = direct.recv_timeout(wait).expect("one straight there");
        assert!(straight.starts_with("GET /token "), "{var}: {straight}");
        assert!(straight.contains(SECRET), "{var}");
        assert!(proxied.try_recv().is_err(), "{var}: only one");
        assert!(direct.try_recv().is_err(), "{var}: only one");
    }
}

fn in_the_child(target: &str) {
    let get = async |http: reqwest::Client, path: &str| {
        let res = http
            .get(format!("http://{target}/{path}"))
            .header(
                "x-identity-header",
                if path == "token" { SECRET } else { "" },
            )
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            get(keyring::http::client(false).unwrap(), "azure").await;
            get(keyring::http::local_client().unwrap(), "token").await;
        });
}
