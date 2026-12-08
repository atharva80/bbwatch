"""Reference queue server (stdlib http.server). The Cloudflare Worker in
worker/src/index.js mirrors these routes against D1 + R2.

  POST /claim            {"worker","kinds","max","lease_sec","boot_id"} -> {"units"}
  POST /result           {"unit_id","worker","status","counts","artifact","error"}
  POST /renew            {"unit_id","worker","lease_sec","boot_id"}
  POST /enqueue          {"units":[...]} (ids recomputed server-side)
  POST /worker/register  {"worker","boot_id","kinds"} -> {"requeued"}
  POST /worker/heartbeat {"worker","boot_id","stats"}
  POST /worker/offline   {"worker","boot_id"} -> {"released"}
  POST /upload           {"key","unit_id","worker","size"} -> presigned PUT
  PUT  /artifact/<key>?exp&sig     (presigned; no bearer)
  GET  /artifact/<key>?exp&sig     (presigned; no bearer)
  GET  /artifacts?after=&limit=    -> keys + presigned GET urls
  GET  /scope?program=   -> scope rows (bearer)
  POST /scope            HMAC: X-Timestamp + X-Signature over '<ts>.'+body
  GET  /stats, GET /healthz

Bearer token: MASRECON_QUEUE_TOKEN (or --token). Scope HMAC secret:
MASRECON_SCOPE_SECRET (falls back to the bearer token for local dev).
"""
import hashlib
import hmac
import json
import os
import re
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .queue import LocalQueue, verify
from .units import KINDS, SIZES, Unit

MAX_JSON = 8 * 1024 * 1024
MAX_ARTIFACT = 64 * 1024 * 1024
KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,200}$")
PRESIGN_TTL = 900


def _presign(secret, method, key, exp):
    msg = f"{method}\n{key}\n{exp}".encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


class App:
    def __init__(self, queue, token, scope_secret=None, log=True):
        self.q = queue
        self.token = token
        self.scope_secret = scope_secret or token
        self.log = log

    def presigned(self, base, method, key):
        exp = int(time.time()) + PRESIGN_TTL
        sig = _presign(self.token, method, key, exp)
        return (f"{base}/artifact/{urllib.parse.quote(key)}"
                f"?exp={exp}&sig={sig}")

    def check_presigned(self, method, key, qs):
        try:
            exp = int(qs.get("exp", ["0"])[0])
        except ValueError:
            return False
        sig = qs.get("sig", [""])[0]
        return exp >= time.time() and hmac.compare_digest(
            _presign(self.token, method, key, exp), sig)


def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        server_version = "massrecon-queue/1"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            if app.log:
                super().log_message(fmt, *args)

        # -- helpers -------------------------------------------------------
        def _send(self, code, obj=None, raw=None, ctype="application/json"):
            body = raw if raw is not None else json.dumps(obj or {}).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self, limit):
            n = int(self.headers.get("Content-Length") or 0)
            if n > limit:
                raise ValueError("body too large")
            return self.rfile.read(n) if n else b""

        def _json(self, raw):
            try:
                return json.loads(raw or b"{}")
            except ValueError:
                return None

        def _authed(self):
            got = self.headers.get("Authorization", "")
            return bool(app.token) and hmac.compare_digest(
                got, "Bearer " + app.token)

        def _base(self):
            return "http://" + (self.headers.get("Host") or "127.0.0.1")

        # -- routes --------------------------------------------------------
        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(u.query)
            if u.path == "/healthz":
                return self._send(200, {"ok": True})
            if u.path.startswith("/artifact/"):
                key = urllib.parse.unquote(u.path[len("/artifact/"):])
                if not KEY_RE.match(key) or not app.check_presigned("GET", key, qs):
                    return self._send(403, {"error": "bad signature"})
                data = app.q.get_artifact(key)
                if data is None:
                    return self._send(404, {"error": "not found"})
                return self._send(200, raw=data, ctype="application/gzip")
            if not self._authed():
                return self._send(401, {"error": "unauthorized"})
            if u.path == "/stats":
                return self._send(200, app.q.stats())
            if u.path == "/scope":
                program = (qs.get("program") or [""])[0]
                if not program:
                    return self._send(400, {"error": "program required"})
                return self._send(200, app.q.scope_entries(program))
            if u.path == "/artifacts":
                after = (qs.get("after") or [""])[0]
                limit = min(1000, int((qs.get("limit") or ["200"])[0]))
                items = app.q.list_artifacts(after, limit)
                for it in items:
                    it["url"] = app.presigned(self._base(), "GET", it["key"])
                return self._send(200, {"artifacts": items})
            return self._send(404, {"error": "not found"})

        def do_PUT(self):
            u = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(u.query)
            if not u.path.startswith("/artifact/"):
                return self._send(404, {"error": "not found"})
            key = urllib.parse.unquote(u.path[len("/artifact/"):])
            if not KEY_RE.match(key) or not app.check_presigned("PUT", key, qs):
                return self._send(403, {"error": "bad signature"})
            try:
                data = self._body(MAX_ARTIFACT)
            except ValueError:
                return self._send(413, {"error": "too large"})
            # listed for merge only once /result names it (upload finished)
            app.q.put_artifact(key, data, record=False)
            return self._send(200, {"ok": True, "key": key})

        def do_POST(self):
            u = urllib.parse.urlsplit(self.path)
            try:
                raw = self._body(MAX_JSON)
            except ValueError:
                return self._send(413, {"error": "too large"})
            if u.path == "/scope":
                if not verify(app.scope_secret, self.headers.get("X-Timestamp"),
                              self.headers.get("X-Signature"), raw):
                    return self._send(401, {"error": "bad signature"})
                d = self._json(raw)
                if not d or not d.get("program"):
                    return self._send(400, {"error": "program required"})
                return self._send(200, app.q.scope_delta(
                    d["program"], d.get("added") or [], d.get("removed") or [],
                    d.get("version") or "", enqueue=d.get("enqueue", True)))
            if not self._authed():
                return self._send(401, {"error": "unauthorized"})
            d = self._json(raw)
            if d is None:
                return self._send(400, {"error": "bad json"})
            w = d.get("worker") or ""
            if u.path == "/claim":
                kinds = [k for k in d.get("kinds") or [] if k in KINDS]
                if not w or not kinds:
                    return self._send(400, {"error": "worker and kinds required"})
                units = app.q.claim(w, kinds, min(int(d.get("max") or 1), 50),
                                    int(d.get("lease_sec") or 900),
                                    boot_id=d.get("boot_id"))
                return self._send(200, {"units": [x.to_dict() for x in units]})
            if u.path == "/result":
                if not d.get("unit_id") or not w:
                    return self._send(400, {"error": "unit_id and worker required"})
                return self._send(200, app.q.complete(
                    d["unit_id"], w, d.get("status") or "done", d.get("counts"),
                    d.get("artifact"), d.get("error")))
            if u.path == "/renew":
                ok = app.q.renew(d.get("unit_id"), w, int(d.get("lease_sec") or 900),
                                 boot_id=d.get("boot_id"))
                return self._send(200, {"ok": ok})
            if u.path == "/enqueue":
                units = []
                for x in d.get("units") or []:
                    try:
                        if len(x.get("targets") or []) > SIZES.get(x.get("kind"), 0):
                            continue
                        units.append(Unit.make(
                            x["kind"], x["targets"], x["program"],
                            root=x.get("root", ""), priority=x.get("priority", 50),
                            scope_version=x.get("scope_version", "")))
                    except (KeyError, ValueError, TypeError):
                        continue
                return self._send(200, {"inserted": app.q.enqueue_many(units),
                                        "accepted": len(units)})
            if u.path == "/upload":
                key = d.get("key") or ""
                if not KEY_RE.match(key) or int(d.get("size") or 0) > MAX_ARTIFACT:
                    return self._send(400, {"error": "bad key or size"})
                return self._send(200, {"key": key, "auth": False,
                                        "url": app.presigned(self._base(), "PUT", key)})
            if u.path == "/worker/register":
                if not w or not d.get("boot_id"):
                    return self._send(400, {"error": "worker and boot_id required"})
                return self._send(200, app.q.register(w, d["boot_id"],
                                                      d.get("kinds") or []))
            if u.path == "/worker/heartbeat":
                return self._send(200, app.q.heartbeat(w, d.get("boot_id") or "",
                                                       d.get("stats")))
            if u.path == "/worker/offline":
                if not w:
                    return self._send(400, {"error": "worker required"})
                return self._send(200, app.q.offline(w, d.get("boot_id") or "", d.get("unit_ids")))
            return self._send(404, {"error": "not found"})

    return Handler


def make_server(queue_path, host="127.0.0.1", port=8787, token=None,
                scope_secret=None, log=True):
    token = token or os.environ.get("MASRECON_QUEUE_TOKEN")
    if not token:
        raise SystemExit("set MASRECON_QUEUE_TOKEN (or --token)")
    scope_secret = scope_secret or os.environ.get("MASRECON_SCOPE_SECRET")
    q = LocalQueue(queue_path)
    app = App(q, token, scope_secret, log=log)
    httpd = ThreadingHTTPServer((host, port), make_handler(app))
    httpd.daemon_threads = True
    return httpd, q


def serve(queue_path, host="127.0.0.1", port=8787, token=None,
          scope_secret=None, log=True, expire_every=60):
    httpd, q = make_server(queue_path, host, port, token, scope_secret, log)
    stop = threading.Event()

    def expirer():
        # mirrors the Worker's 5-min cron: requeue/fail expired leases
        while not stop.wait(expire_every):
            try:
                r = q.expire_leases()
                if r["expired"] and log:
                    print(f"expire: {json.dumps(r)}", flush=True)
            except Exception as exc:
                print(f"expire error: {exc}", flush=True)

    threading.Thread(target=expirer, daemon=True).start()
    print(f"massrecon queue on http://{host}:{port} db={queue_path}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        httpd.server_close()
        q.close()
    return 0
