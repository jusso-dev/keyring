//! `infra/vm/scripts/fetch-config-secrets.sh`, which gets Keyring's own
//! secrets on a VM before it starts, run with a stand-in for `curl`.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

const SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/infra/vm/scripts/fetch-config-secrets.sh"
);

/// Answers as the identity service and the vault do, writes down what it was
/// asked, and refuses a vault request with no token on standard input.
const CURL: &str = r#"#!/bin/sh
echo "$*" >> "$TEST_DIR/asked"
if [ -n "$TEST_REFUSED" ]; then
  case "$*" in *"$TEST_REFUSED"*) echo "curl: (22) error: 403" >&2; exit 22 ;; esac
fi
case "$*" in
  *169.254.169.254*) echo '{"access_token":"T0KEN"}' ;;
  *"-H @-"*)
    read -r header
    [ "$header" = "Authorization: Bearer T0KEN" ] || exit 22
    case "$*" in
      *session-secret*) cat "$TEST_DIR/${TEST_ANSWER:-session.json}" ;;
      *entra-client-secret*) echo '{"value":"client~secret"}' ;;
      *) exit 22 ;;
    esac ;;
  *) exit 22 ;;
esac
"#;

struct Vm(PathBuf);

impl Vm {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("keyring-vm-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let curl = dir.join("curl");
        std::fs::write(&curl, CURL).unwrap();
        std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self(dir)
    }

    fn run(&self, session_secret: &str, settings: &[(&str, &str)]) -> Output {
        let body = serde_json::json!({"value": session_secret}).to_string();
        std::fs::write(self.0.join("session.json"), body).unwrap();
        let path = format!("{}:{}", self.0.display(), std::env::var("PATH").unwrap());
        Command::new("bash")
            .arg(SCRIPT)
            .env("PATH", path)
            .env("TEST_DIR", &self.0)
            .env("RUNTIME_DIRECTORY", &self.0)
            .env(
                "KEYRING_CONFIG_VAULT_URI",
                "https://kv-config.vault.azure.net/",
            )
            .env("KEYRING_MANAGED_IDENTITY_CLIENT_ID", "id")
            .env_remove("KEYRING_USE_FEDERATED_CREDENTIAL")
            .envs(settings.iter().copied())
            .output()
            .unwrap()
    }

    fn file(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.0.join(name)).ok()
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One line of an EnvironmentFile as systemd reads it: in double quotes, a
/// backslash goes with the character after it.
fn as_systemd_reads(line: &str) -> (String, String) {
    let (name, value) = line.split_once('=').unwrap();
    let inner = value.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        assert!(!matches!(c, '"' | '$' | '`'), "not escaped: {line}");
        out.push(if c == '\\' { chars.next().unwrap() } else { c });
    }
    (name.to_owned(), out)
}

#[test]
fn secrets_are_fetched_whole_and_the_token_isnt_an_argument() {
    let vm = Vm::new("fetch");
    for secret in [
        "plain0123",
        r#"q"uote\back$dollar`tick #hash 'x' "#,
        "\u{e9}\u{65e5}",
    ] {
        for (federated, count) in [(None, 2), (Some("false"), 2), (Some("True"), 1)] {
            let setting = federated.map(|v| ("KEYRING_USE_FEDERATED_CREDENTIAL", v));
            let out = vm.run(secret, setting.as_slice());
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "{said}");
            assert!(out.stdout.is_empty() && said.is_empty(), "{said}");
            let file = vm.file("secrets.env").unwrap();
            let read: Vec<_> = file.lines().map(as_systemd_reads).collect();
            assert_eq!(read[0], ("SESSION_SECRET".into(), secret.to_owned()));
            assert_eq!(read.len(), count, "{federated:?}");
            let mode = std::fs::metadata(vm.0.join("secrets.env")).unwrap();
            assert_eq!(mode.permissions().mode() & 0o777, 0o600);
        }
    }
    assert!(!vm.file("asked").unwrap().contains("T0KEN"));
}

/// On a first run the secrets aren't there yet, and systemd runs the script
/// again every few seconds: the log says what it waits for, in a line or two.
#[test]
fn it_says_what_it_waits_for() {
    let vm = Vm::new("wait");
    for (refused, says) in [
        ("169.254.169.254", "the VM's managed identity"),
        ("session-secret", "session-secret from https://kv-config"),
        ("entra-client-secret", "entra-client-secret from https://"),
    ] {
        let out = vm.run("plain0123", &[("TEST_REFUSED", refused)]);
        assert!(!out.status.success(), "{refused}");
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(said.contains(says), "{said}");
        assert!(said.lines().count() <= 3, "{said}");
        assert!(vm.file("secrets.env").is_none(), "{refused}");
    }
    // Something other than Key Vault answered.
    for odd in ["<html>sign in to the network</html>", "[]", "{}"] {
        std::fs::write(vm.0.join("odd"), odd).unwrap();
        let out = vm.run("plain0123", &[("TEST_ANSWER", "odd")]);
        assert!(!out.status.success(), "{odd}");
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(said.contains("holds no secret"), "{said}");
        assert!(!said.contains("Traceback"), "{said}");
    }
}

#[test]
fn a_secret_systemd_cant_hold_stops_it_without_being_shown() {
    let vm = Vm::new("refuse");
    for bad in ["", "two\nLINES=1", "bell\u{7}"] {
        let out = vm.run(bad, &[]);
        assert!(!out.status.success(), "{bad:?}");
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(said.contains("the secret is empty, or has"), "{said}");
        assert!(!said.contains("LINES"), "{said}");
        assert!(vm.file("secrets.env").is_none(), "{bad:?}");
    }
    for uri in [
        "http://kv-config.vault.azure.net",
        "https://evil.example/x.vault.azure.net",
    ] {
        let out = vm.run("plain", &[("KEYRING_CONFIG_VAULT_URI", uri)]);
        assert!(!out.status.success(), "{uri}");
    }
}

#[test]
fn federated_credential_flag_accepts_common_booleans_and_rejects_invalid() {
    let vm = Vm::new("bools");
    for (val, want_count) in [
        ("1", 1),
        ("yes", 1),
        ("TRUE", 1),
        ("0", 2),
        ("no", 2),
        ("FALSE", 2),
    ] {
        let out = vm.run("plain0123", &[("KEYRING_USE_FEDERATED_CREDENTIAL", val)]);
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{val}: {said}");
        let file = vm.file("secrets.env").unwrap();
        assert_eq!(file.lines().count(), want_count, "{val}: {file}");
    }
    let out = vm.run(
        "plain0123",
        &[("KEYRING_USE_FEDERATED_CREDENTIAL", "maybe")],
    );
    assert!(!out.status.success(), "invalid boolean must fail");
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(said.contains("KEYRING_USE_FEDERATED_CREDENTIAL"), "{said}");
}
