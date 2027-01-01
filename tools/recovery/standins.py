"""Loopback-only fake dependencies for the disposable recovery drill."""

import base64
import gzip
import json
import secrets
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event, Thread
from urllib.parse import parse_qs, urlsplit

TENANT = "11111111-1111-4111-8111-111111111111"
CLIENT = "22222222-2222-4222-8222-222222222222"
BASE = "http://127.0.0.1:18081"
VAULT = "/kv-test/secrets"


def encoded(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def openssl(args, data=b""):
    return subprocess.check_output(["openssl", *args.split()], input=data, stderr=subprocess.DEVNULL)


class Lab:
    def __init__(self, key):
        self.key = key
        modulus = openssl("rsa -noout -modulus", key.read_bytes()).decode().split("=")[1]
        self.jwk = {
            "kty": "RSA",
            "kid": "lab",
            "alg": "RS256",
            "use": "sig",
            "n": encoded(bytes.fromhex(modulus)),
            "e": "AQAB",
        }
        self.issuer = BASE + "/" + TENANT + "/v2.0"
        self.items = {"seed": [secrets.token_hex()], "retire": [secrets.token_hex()]}
        self.rows = []
        self.mail = []
        self.bulk_pending = Event()
        self.mail_pending = Event()
        self.release = Event()
        self.nonce = None
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.lab = self
        Thread(target=self.server.serve_forever, daemon=True).start()

    def identity(self):
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "aud": CLIENT,
            "exp": now + 3600,
            "iat": now,
            "sub": "test",
            "preferred_username": "operator@example.invalid",
            "name": "Operator",
            "oid": "33333333-3333-4333-8333-333333333333",
            "tid": TENANT,
            "nonce": self.nonce,
        }
        payload = ".".join(
            encoded(json.dumps(obj).encode())
            for obj in [{"alg": "RS256", "typ": "JWT", "kid": "lab"}, claims]
        )
        signature = subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", self.key], input=payload.encode()
        )
        return payload + "." + encoded(signature)

    def item(self, name, detail=False):
        versions = self.items[name]
        item = {
            "id": f"{BASE}{VAULT}/{name}",
            "tags": {},
            "attributes": {"enabled": True, "created": 1700000000, "updated": 1700000000},
        }
        if detail:
            item["id"] += f"/{len(versions):032x}"
            item["value"] = versions[-1]
        return item

    def request(self, method, path, body, query):
        if path.endswith("/.well-known/openid-configuration"):
            return 200, {
                "issuer": self.issuer,
                "authorization_endpoint": BASE + "/authorize",
                "token_endpoint": BASE + f"/{TENANT}/oauth2/v2.0/token",
                "jwks_uri": BASE + "/keys",
            }
        if path == "/keys":
            return 200, {"keys": [self.jwk]}
        if path == "/identity":
            return 200, {
                "access_token": secrets.token_hex(),
                "token_type": "Bearer",
                "expires_on": str(int(time.time()) + 3600),
                "resource": query["resource"][0],
            }
        if path == f"/{TENANT}/oauth2/v2.0/token":
            token = {
                "access_token": secrets.token_hex(),
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": secrets.token_hex(),
            }
            if parse_qs(body)[b"grant_type"] == [b"authorization_code"]:
                token["id_token"] = self.identity()
            return 200, token
        if path.startswith("/dataCollectionRules/"):
            self.rows.extend(json.loads(body))
            return 204, None
        if path == "/emails:send":
            self.mail.append(json.loads(body).get("senderAddress") is not None)
            self.mail_pending.set()
            self.release.wait(30)  # Service received the request, no answer yet.
            return 202, {}
        if path == VAULT:
            return 200, {"value": [self.item(n) for n in self.items]}
        if path.startswith(VAULT + "/"):
            name = path.split("/")[3]
            if method == "PUT":
                if name == "bulk-b" and not self.release.is_set():
                    self.bulk_pending.set()
                    self.release.wait(30)
                    return 503, {}  # No commit for this simulated outstanding request.
                self.items.setdefault(name, []).append(json.loads(body)["value"])
            if name in self.items:
                if method == "DELETE":
                    del self.items[name]
                    return 200, {}
                if path.endswith("/versions"):
                    return 200, {"value": [self.item(name, True)]}
                return 200, self.item(name, True)
        if path in ("/kv-test/deletedsecrets", "/subscriptions") or "Microsoft.Resources" in path:
            return 200, {"value": []}
        return 404, {"error": {"code": "SecretNotFound"}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Never log credentials, callbacks or request bodies.

    def handle_request(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        status, result = self.server.lab.request(self.command, url.path, body, parse_qs(url.query))
        data = json.dumps(result).encode() if result is not None else b""
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass  # Expected when the server dies before the response.

    do_GET = do_POST = do_PUT = do_DELETE = handle_request
