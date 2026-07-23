"""A minimal key-distribution + store-and-forward server.

X3DH/PQXDH exist so you can message someone who is **offline**. That only
works if there's somewhere to (a) look up a peer's prekey bundle by name and
(b) drop a message for them to collect later. That's what a real messenger's
server does, and this is a tiny, readable version of it.

It is deliberately dumb and trusted with *nothing secret*: it only ever sees
public prekeys and already-encrypted ciphertext. It does two jobs:

* **Directory** -- ``register`` a bundle under a name; ``fetch`` a peer's
  bundle by name, handing out a fresh one-time prekey each time (and never
  the same one twice, per X3DH).
* **Inbox** -- ``send`` an (encrypted) envelope to a name; ``poll`` to collect
  and clear your queued envelopes.

Both an HTTP server and a client live here; they speak JSON with hex-encoded
binary so the wire is easy to eyeball. No third-party dependencies.
"""
from __future__ import annotations

import json
import threading
import urllib.request
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .handshake.keys import IdentityKeyPair, PreKeyBundle, PreKeyRecord, publish_prekeys


# --- shared state -----------------------------------------------------------

class _Directory:
    """In-memory store behind the HTTP handler (thread-safe)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.base_bundle: dict[str, bytes] = {}          # name -> bundle (no opk)
        self.opks: dict[str, deque] = defaultdict(deque)  # name -> (id, pub)
        self.inboxes: dict[str, deque] = defaultdict(deque)

    def register(self, name: str, bundle: bytes, opks: list) -> None:
        with self._lock:
            self.base_bundle[name] = bundle
            self.opks[name] = deque((i, bytes.fromhex(p)) for i, p in opks)

    def fetch(self, name: str) -> bytes | None:
        with self._lock:
            base = self.base_bundle.get(name)
            if base is None:
                return None
            bundle = PreKeyBundle.from_bytes(base)
            if self.opks[name]:
                opk_id, opk_pub = self.opks[name].popleft()  # consume one-time prekey
                bundle = PreKeyBundle(
                    ik=bundle.ik, spk=bundle.spk, spk_sig=bundle.spk_sig,
                    opk_id=opk_id, opk=opk_pub,
                    pqspk=bundle.pqspk, pqspk_sig=bundle.pqspk_sig,
                )
            return bundle.to_bytes()

    def send(self, name: str, message: bytes) -> None:
        with self._lock:
            self.inboxes[name].append(message)

    def poll(self, name: str) -> list:
        with self._lock:
            msgs = list(self.inboxes[name])
            self.inboxes[name].clear()
            return msgs


# --- HTTP server ------------------------------------------------------------

def _make_handler(directory: _Directory):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # silence default stderr logging
            pass

        def _json(self, code: int, obj) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read(self):
            n = int(self.headers.get("Content-Length", 0))
            return json.loads(self.rfile.read(n) or b"{}")

        def do_POST(self):
            path = urlparse(self.path).path
            data = self._read()
            if path == "/register":
                directory.register(data["name"], bytes.fromhex(data["bundle"]), data["opks"])
                return self._json(200, {"ok": True})
            if path == "/send":
                directory.send(data["name"], bytes.fromhex(data["message"]))
                return self._json(200, {"ok": True})
            self._json(404, {"error": "not found"})

        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            name = q.get("name", [None])[0]
            if u.path == "/bundle":
                bundle = directory.fetch(name)
                if bundle is None:
                    return self._json(404, {"error": "unknown name"})
                return self._json(200, {"bundle": bundle.hex()})
            if u.path == "/inbox":
                msgs = directory.poll(name)
                return self._json(200, {"messages": [m.hex() for m in msgs]})
            self._json(404, {"error": "not found"})

    return Handler


class KeyServer:
    """Run the directory + inbox over HTTP."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8888) -> None:
        self.directory = _Directory()
        self._httpd = ThreadingHTTPServer((host, port), _make_handler(self.directory))
        self.host, self.port = self._httpd.server_address

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def serve_forever(self) -> None:
        self._httpd.serve_forever()

    def start_background(self) -> "KeyServer":
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self

    def shutdown(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


# --- client -----------------------------------------------------------------

class KeyServerClient:
    """Talk to a :class:`KeyServer`."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")

    def _post(self, path: str, obj) -> dict:
        req = urllib.request.Request(
            self.base_url + path, data=json.dumps(obj).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 (localhost)
            return json.loads(r.read())

    def _get(self, path: str) -> tuple[int, dict]:
        try:
            with urllib.request.urlopen(self.base_url + path, timeout=10) as r:  # noqa: S310
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def register(self, name: str, record: PreKeyRecord, bundle: PreKeyBundle) -> None:
        # Register the bundle WITHOUT a one-time prekey; upload the OPKs
        # separately so the server can hand out a fresh one per fetch.
        base = PreKeyBundle(
            ik=bundle.ik, spk=bundle.spk, spk_sig=bundle.spk_sig,
            opk_id=None, opk=None, pqspk=bundle.pqspk, pqspk_sig=bundle.pqspk_sig,
        )
        opks = [[i, p.hex()] for i, p in record.opk_publics().items()]
        self._post("/register", {"name": name, "bundle": base.to_bytes().hex(), "opks": opks})

    def fetch_bundle(self, name: str) -> PreKeyBundle | None:
        code, body = self._get(f"/bundle?name={name}")
        if code != 200:
            return None
        return PreKeyBundle.from_bytes(bytes.fromhex(body["bundle"]))

    def send(self, name: str, envelope: bytes) -> None:
        self._post("/send", {"name": name, "message": envelope.hex()})

    def poll(self, name: str) -> list:
        _, body = self._get(f"/inbox?name={name}")
        return [bytes.fromhex(m) for m in body["messages"]]
