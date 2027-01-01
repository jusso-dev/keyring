"""Local destructive rehearsal. Only creates and removes its own disposable guests."""

import json
import os
import re
import secrets
import socket
import subprocess
import sys
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException
from http.cookies import SimpleCookie
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
from urllib.parse import parse_qs, urlencode, urlsplit

from standins import BASE, CLIENT, TENANT, Lab, openssl

ORIGIN = "http://127.0.0.1:3000"
SECRETS = "/v/kv-test/secrets"
IMPORT = SECRETS + "/-/import"
HOST = "127.0.0.1"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def configure():
    os.umask(0o077)
    env = {
        "ENTRA_TENANT_ID": TENANT,
        "ENTRA_CLIENT_ID": CLIENT,
        "ENTRA_AUTHORITY_HOST": BASE,
        "SESSION_SECRET": secrets.token_hex(32),
        "APP_BASE_URL": ORIGIN,
        "KEYRING_LISTEN": "127.0.0.1:3000",
        "KEYRING_LOG_FORMAT": "json",
        "KEYRING_MANAGED_IDENTITY_CLIENT_ID": "44444444-4444-4444-8444-444444444444",
        "IDENTITY_ENDPOINT": BASE + "/identity",
        "IDENTITY_HEADER": secrets.token_hex(),
        "KEYRING_NOTIFY_ACS_ENDPOINT": "https://keyring-mail.australia.communication.azure.com",
        "KEYRING_NOTIFY_SENDER": "DoNotReply@mail.example.com",
        "KEYRING_NOTIFY_TYPES": "destructive",
        "KEYRING_NOTIFY_ADMINS": "ops@example.com",
        "KEYRING_AUDIT_DCR_ID": "dcr-00112233445566778899aabbccddeeff",
        "KEYRING_AUDIT_INGESTION_ENDPOINT": "https://keyring-audit.australiaeast-1.ingest.monitor.azure.com",
        "KEYRING_TEST_AUDIT_INGESTION_URL": "http://127.0.0.1:18082",
    }
    for service in ("KEYVAULT", "NOTIFY_ACS", "MANAGEMENT", "GRAPH", "LOGANALYTICS"):
        env[f"KEYRING_TEST_{service}_URL"] = BASE
    for name, idle in [("previous", 20), ("current", 15)]:
        env["KEYRING_SESSION_IDLE_MINUTES"] = idle
        with open(name + ".env", "x") as f:
            for key, value in env.items():
                print(f"{key}={value}", file=f)


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def until(predicate, label, seconds=15):
    end = monotonic() + seconds
    while monotonic() < end:
        if predicate():
            return
        sleep(0.05)
    raise RuntimeError("timeout waiting for " + label)


class Browser:
    def __init__(self, port):
        self.port = port
        self.cookies = SimpleCookie()

    def request(self, path, status=200, body=None, content="application/x-www-form-urlencoded"):
        headers = {"Host": "127.0.0.1:3000", "Cookie": self.cookies.output(header="", sep=";").strip()}
        if body:
            headers.update({"Origin": ORIGIN, "Content-Type": content})
        conn = HTTPConnection(HOST, self.port, timeout=15)
        try:
            conn.request("POST" if body else "GET", path, body, headers)
            response = conn.getresponse()
            data = response.read().decode()
            require(
                response.status == status,
                f"{path.split('?')[0]} returned {response.status}, expected {status}",
            )
            for key, value in response.getheaders():
                if key.lower() == "set-cookie":
                    self.cookies.load(value.split(";", 1)[0])
            return response.getheader("Location") if status == 303 else data
        finally:
            conn.close()

    def login(self, lab):
        auth = self.request("/auth/start?return_to=%2F", 303)
        params = parse_qs(urlsplit(auth).query)
        lab.nonce = params["nonce"][0]
        self.request("/auth/callback?" + urlencode({"code": "lab", "state": params["state"][0]}), 303)
        require("keyring_session" in self.cookies, "no signed-in session")

    def read(self, idle=15):
        page = self.request(SECRETS)
        require(
            "seed" in page and f'data-idle-seconds="{idle * 60}"' in page,
            "vault list or config mismatch",
        )
        self.csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]

    def preview(self, *names):
        rows = "".join(f"{name},{secrets.token_hex()}\r\n" for name in names)
        data = (
            '--lab\r\nContent-Disposition: form-data; name="csrf"\r\n\r\n'
            + self.csrf
            + '\r\n--lab\r\nContent-Disposition: form-data; name="file"; '
            'filename="drill.csv"\r\nContent-Type: text/csv\r\n\r\nname,value\r\n'
            + rows
            + "\r\n--lab--\r\n"
        )
        page = self.request(IMPORT, 200, data, "multipart/form-data; boundary=lab")
        match = re.search(r'name="import_id" value="([^"]+)"', page)
        require(match, "no pending import")
        return match[1]

    def confirm(self, preview, status=200):
        self.request(IMPORT + "/confirm", status, urlencode({"csrf": self.csrf, "import_id": preview}))

    def counters(self):
        return dict(line.split("=") for line in self.request("/healthz/audit").splitlines())


def mark(start, label):
    print(f"{label} {monotonic() - start:.2f}s", flush=True)


class Guest:
    def __init__(self, profile, config, lab):
        self.context = "colima-" + profile
        self.profile = profile
        self.lab = lab
        self.ssh = ["ssh", "-S", "none", "-F", str(config), "-o", "ExitOnForwardFailure=yes"]
        self.tunnels = []
        self.app = None

    def docker(self, *args):
        return run("docker", "--context", self.context, *args)

    def tunnel(self, *flags):
        proc = subprocess.Popen([*self.ssh, "-N", *flags, self.context])
        self.tunnels.append(proc)
        return proc

    def connect(self):
        # No guest ports exposed. Forward only the lab's two loopback origins.
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            self.port = sock.getsockname()[1]
        self.tunnel(
            "-L",
            f"{HOST}:{self.port}:{HOST}:3000",
            "-R",
            f"{HOST}:18081:{HOST}:{self.lab.server.server_port}",
        )
        self.audit = self.tunnel("-R", f"{HOST}:18082:{HOST}:{self.lab.server.server_port}")

    def start(self, name="current"):
        rev, image = Path(name + ".id").read_text().splitlines()
        self.docker("load", "-i", name + ".tar")
        label = self.docker(
            "image",
            "inspect",
            image,
            "--format",
            '{{index .Config.Labels "org.opencontainers.image.revision"}}',
        )
        require(label == rev, "staged revision mismatch")
        self.app = self.docker(
            "create",
            "--network",
            "host",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--env-file",
            name + ".env",
            "--pull",
            "never",
            image,
        )
        self.docker("start", self.app)
        browser = Browser(self.port)

        def ready():
            require(all(t.poll() is None for t in self.tunnels), "loopback tunnel stopped")
            try:
                return browser.request("/healthz") == "ok"
            except (OSError, HTTPException):
                require(
                    self.docker("inspect", "-f", "{{.State.Running}}", self.app) == "true",
                    "Keyring did not start",
                )
                return False

        until(ready, "health")
        return browser

    def loss(self, phase):
        events = [json.loads(line) for line in self.docker("logs", self.app).splitlines()]
        emitted = {e["event_id"] for e in events if e.get("kind") == "audit"}
        accepted = {r["EventId"] for r in self.lab.rows}
        require(emitted, "no process audit records")
        print(f"{phase} emitted {len(emitted)}, missing at sink {len(emitted - accepted)}")

    def stop(self, crash=None):
        if crash:
            self.docker("kill", "--signal", "KILL", self.app)
        else:
            self.docker("stop", "--timeout", "75", self.app)
        expected = "137" if crash else "0"
        require(self.docker("wait", self.app) == expected, "unexpected process exit")
        if crash:
            self.loss(crash)
        self.docker("rm", self.app)
        self.app = None

    def prove(self, start, label, name="current"):
        b = self.start(name)
        mark(start, label + " health")
        b.login(self.lab)
        mark(start, label + " sign-in")
        b.read(20 if name == "previous" else 15)
        mark(start, label + " vault read")
        b.confirm(b.preview(label))
        require(len(self.lab.items.get(label, [])) == 1, "expected one committed version")
        mark(start, label + " write")
        until(lambda: received(self.lab, label), "audit receipt")
        mark(start, label + " audit")
        return b

    def fresh(self):
        b = self.start()
        b.login(self.lab)
        b.read()
        return b

    def failures(self, b):
        lab = self.lab
        # Stop with one accepted row and one unanswered PUT. The mock holds
        # the latter before committing it. A real service may commit either.
        preview = b.preview("bulk-a", "bulk-b")
        disconnected = Event()

        def submit():
            try:
                b.confirm(preview)
            except (OSError, HTTPException):
                disconnected.set()

        thread = Thread(target=submit)
        thread.start()
        until(lambda: "bulk-a" in lab.items and lab.bulk_pending.is_set(), "two bulk requests")
        self.stop(crash="bulk")
        lab.release.set()
        thread.join(16)
        require(disconnected.is_set() and "bulk-b" not in lab.items, "bulk interruption missed")
        print("Bulk interrupted with one of two versions stored")
        current = self.fresh()
        require("/auth/" in b.request(SECRETS, 303), "old session still accepted")
        current.confirm(current.preview("bulk-b"))
        require(all(len(lab.items.get(n, [])) == 1 for n in ["bulk-a", "bulk-b"]), "duplicate retry")
        print("Old session refused, missing row retried once")

        until(lambda: received(lab, "bulk-b"), "retry receipt")
        current.confirm(current.preview("queued"))
        pending = current.preview("unconfirmed")
        queued = int(current.counters()["queued"])
        require(queued > 0, "missed queue window")
        self.stop(crash="queued")
        current = self.fresh()
        current.confirm(pending, 410)
        require("unconfirmed" not in lab.items and "queued" in lab.items, "unexpected preview state")
        print(f"Queue at kill {queued}, preview refused with 410")

        lab.release.clear()
        current.request(
            SECRETS + "/retire/delete", 303, urlencode({"csrf": current.csrf, "confirm_name": "retire"})
        )
        require(lab.mail_pending.wait(12) and "retire" not in lab.items, "no pending mail")
        self.stop(crash="mail")
        lab.release.set()
        print("Delete committed, one mail submission awaiting response")

        # Exhaust a dedicated 16 MiB ext4 log disk in the disposable VM.
        # Test the log copy explicitly. Docker's own log remains independent.
        current = self.fresh()
        run(
            *self.ssh,
            self.context,
            """set -eu
            mkdir /tmp/lab-logs
            truncate -s 16M /tmp/lab.disk
            mkfs.ext4 -q -m 0 /tmp/lab.disk
            sudo -n mount -o loop /tmp/lab.disk /tmp/lab-logs
            sudo -n chown "$(id -u)" /tmp/lab-logs
            cd /tmp/lab-logs
            touch copy
            LC_ALL=C dd if=/dev/zero of=fill bs=64K count=300 2>/tmp/lab-error && exit 1
            grep -q 'No space left on device' /tmp/lab-error""",
        )
        current.confirm(current.preview("full"))
        subprocess.run(
            [
                *self.ssh,
                self.context,
                """set -eu
            cat > /tmp/lab-copy
            test -s /tmp/lab-copy
            LC_ALL=C cat /tmp/lab-copy > /tmp/lab-logs/copy 2>/tmp/lab-error && exit 1
            grep -q 'No space left on device' /tmp/lab-error""",
            ],
            input=self.docker("logs", self.app),
            text=True,
            check=True,
        )
        require("full" in lab.items and current.request("/healthz") == "ok", "full disk probe failed")
        self.stop(crash="disk")
        print("Log copy failed with ENOSPC, vault write committed, health still ok")

        # Remove only the audit tunnel. Wait for a real failed send before
        # cutting power. No lost record may spontaneously return on rebuild.
        current = self.fresh()
        self.audit.terminate()
        self.audit.wait(timeout=5)
        current.confirm(current.preview("outage"))
        until(lambda: int(current.counters()["failed_attempts"]) > 0, "audit failure")
        require("outage" in lab.items and not received(lab, "outage"), "outage missed")
        print("Audit target unreachable, write committed, send failed")
        self.loss("outage before power cut")
        run("colima", "stop", self.profile, "--force")
        return current


def received(lab, name):
    return any(
        r["Action"] == "secret.import" and r.get("ItemName") == name and r["Outcome"] == "success"
        for r in lab.rows
    )


@contextmanager
def machine(tmp, lab):
    profile = "kr-" + secrets.token_hex(5)
    require(
        all(json.loads(line)["name"] != profile for line in run("colima", "list", "--json").splitlines()),
        "profile collision",
    )
    config = tmp / profile
    guest = Guest(profile, config, lab)
    print("Disposable profile", profile, flush=True)
    try:
        run(
            "colima",
            "start",
            profile,
            "--activate=false",
            "--mount",
            "none",
            "--ssh-config=false",
            "--port-forwarder",
            "none",
            "--cpus",
            "2",
            "--memory",
            "2",
            "--disk",
            "10",
        )
        config.write_text(run("colima", "ssh-config", profile) + "\n")
        require(f"Host {guest.context}\n" in config.read_text(), "wrong SSH target")
        require(not guest.docker("image", "ls", "-aq"), "expected empty Docker store")
        print(
            guest.docker(
                "info",
                "--format",
                "{{.OperatingSystem}} {{.KernelVersion}} {{.Architecture}} {{.NCPU}} {{.MemTotal}}",
            )
        )
        guest.connect()
        yield guest
    finally:
        for proc in guest.tunnels:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
        run("colima", "delete", profile, "--data", "--force")
        print("Removed", profile, flush=True)


def drill(tmp):
    run("shasum", "-a", "256", "-c", "SHA256SUMS")
    key = tmp / "ephemeral"
    key.write_bytes(openssl("genrsa 2048"))
    lab = Lab(key)
    try:
        start = monotonic()
        with machine(tmp, lab) as guest:
            stale = guest.failures(guest.prove(start, "install"))
        start = monotonic()
        with machine(tmp, lab) as guest:
            guest.prove(start, "rebuild")
            stale.port = guest.port
            require("/auth/" in stale.request(SECRETS, 303), "session survived power loss")
            require(
                all(
                    len(lab.items[n]) == 1
                    for n in ("install", "bulk-a", "bulk-b", "queued", "full", "outage")
                ),
                "external vault versions changed",
            )
            guest.stop()
            guest.prove(monotonic(), "previous", "previous")
            t = monotonic()
            guest.stop()
            guest.prove(t, "upgrade")
            t = monotonic()
            guest.stop()
            guest.prove(t, "rollback", "previous")
            guest.stop()
            guest.start()
            guest.stop(crash="interruption")  # New image ready, cut over before acceptance.
            guest.prove(monotonic(), "interrupted", "previous")
            guest.stop()
            require(lab.mail == [True], "unexpected mail count")
            missing = [
                n
                for n in ("bulk-a", "queued", "retire", "full", "outage")
                if not any(r.get("ItemName") == n and r["Outcome"] == "success" for r in lab.rows)
            ]
            require("queued" in missing and "outage" in missing, "unexpected audit replay")
            print("Missing success rows:", ", ".join(missing))
            print("Mail submissions", len(lab.mail))
    finally:
        lab.release.set()
        lab.server.shutdown()
        lab.server.server_close()
    print("PASS recovery rehearsal")


if __name__ == "__main__":
    if sys.argv[1:] == ["configure"]:
        configure()
    elif sys.argv[1:] == ["run"]:
        os.umask(0o077)
        with TemporaryDirectory() as path:
            drill(Path(path))
    else:
        sys.exit("use configure or run")
