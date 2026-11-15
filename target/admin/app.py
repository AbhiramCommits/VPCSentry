#!/usr/bin/env python3
"""Intentionally vulnerable admin API for the VPCSentry lab.

The /admin endpoint is exposed with NO authentication or authorization check.
It returns synthetic customer records plus a live admin token. A second
unauthenticated endpoint can mutate service state, which lets the lab PoC show
a real before/after impact (confidentiality + integrity + availability).

This service binds inside the lab container only and serves synthetic data.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ADMIN_TOKEN = "vpcsentry-admin-7f3c9a1e"  # synthetic lab token, not a real secret
STATE = {"state": "operational", "token": ADMIN_TOKEN, "purge_count": 0}
LOCK = threading.Lock()

CUSTOMERS = [
    {
        "id": f"CUST-{1000 + i}",
        "name": f"Lab Customer {i}",
        "email": f"customer{i}@example.test",
        "ssn_last4": f"{4000 + i}",
        "plan": "enterprise" if i % 3 == 0 else "standard",
        "balance_usd": round(120.5 * i, 2),
    }
    for i in range(1, 26)
]

INDEX_HTML = """<!doctype html>
<html><head><title>VPCSentry Intranet</title></head>
<body><h1>VPCSentry Intranet Portal</h1>
<p>Internal employee portal. Public pages: /, /login, /health.</p>
</body></html>"""

LOGIN_HTML = """<!doctype html>
<html><head><title>Sign in</title></head>
<body><h1>Sign in</h1>
<form method="post" action="/login"><input name="user"><input name="pass" type="password">
<button>Sign in</button></form></body></html>"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AdminHandler(BaseHTTPRequestHandler):
    server_version = "VPCSentryAdmin/1.0"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:
        line = f'{now()} {self.client_address[0]} "{self.requestline}" {fmt % args}\n'
        print(line, end="", flush=True)
        try:
            with open("/var/log/admin_access.log", "a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError:
            pass

    def _send(self, status: int, body: bytes, content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Lab-Warning", "intentionally-vulnerable")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload, indent=2).encode() + b"\n")

    def do_GET(self) -> None:  # noqa: N802 (http.server API)
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, INDEX_HTML.encode(), "text/html; charset=utf-8")
        elif path == "/login":
            self._send(200, LOGIN_HTML.encode(), "text/html; charset=utf-8")
        elif path == "/health":
            self._json(200, {"status": "ok", "time": now()})
        elif path == "/admin/status":
            with LOCK:
                self._json(200, {"time": now(), **STATE})
        elif path == "/admin":
            # INTENTIONAL VULNERABILITY: no authentication / authorization check.
            with LOCK:
                self._json(
                    200,
                    {
                        "time": now(),
                        "service": "vpcsentry-lab-admin",
                        "authentication": "none",
                        "record_count": len(CUSTOMERS),
                        "api_key": "AKIA-VPCSENTRY-LAB-ONLY",
                        "admin_token": STATE["token"],
                        "records": CUSTOMERS,
                    },
                )
        else:
            self._json(404, {"error": "not found", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)

        if path == "/admin/purge-cache":
            # INTENTIONAL VULNERABILITY: unauthenticated state change.
            with LOCK:
                STATE["state"] = "degraded"
                STATE["purge_count"] += 1
                STATE["token"] = f"vpcsentry-admin-rotated-{STATE['purge_count']}"
                self._json(
                    200,
                    {
                        "time": now(),
                        "result": "cache purged and admin token rotated",
                        **STATE,
                    },
                )
        elif path == "/admin/restore":
            # Lab-convenience reset so the PoC can be repeated.
            with LOCK:
                STATE["state"] = "operational"
                STATE["token"] = ADMIN_TOKEN
                self._json(200, {"time": now(), "result": "restored", **STATE})
        else:
            self._json(404, {"error": "not found", "path": path})


def main() -> None:
    port = int(os.environ.get("ADMIN_PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), AdminHandler)
    print(f"[admin] intentionally unauthenticated admin API on 0.0.0.0:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
