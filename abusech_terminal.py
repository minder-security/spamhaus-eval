#!/usr/bin/env python3
"""
abuse.ch Terminal — a local GUI for the abuse.ch / Spamhaus commercial APIs
==========================================================================

Covers URLhaus, ThreatFox, MalwareBazaar and YARAify. Runs a small local
web server: it serves the GUI on / and proxies your API calls on /api/proxy
so the browser never has to fight CORS. No third-party dependencies — pure
Python 3 standard library, so it drops straight into an LXC / venv / bare host.
"""

import argparse
import json
import mimetypes
import os
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --------------------------------------------------------------------------- #
#  API endpoint map. Each service has a base URL; the GUI tells us which one.  #
# --------------------------------------------------------------------------- #
ENDPOINTS = {
    "urlhaus":       "https://api.spamhaus.com/urlhaus/v1/",
    "threatfox":     "https://api.spamhaus.com/threatfox/v1/",
    "malwarebazaar": "https://api.spamhaus.com/malwarebazaar/v1/",
    "yaraify":       "https://api.spamhaus.com/yaraify/v1/",
}

HERE = os.path.dirname(os.path.abspath(__file__))
INDEX_FILE = os.path.join(HERE, "index.html")

_VERIFIED_CTX = ssl.create_default_context()
_UNVERIFIED_CTX = ssl.create_default_context()
_UNVERIFIED_CTX.check_hostname = False
_UNVERIFIED_CTX.verify_mode = ssl.CERT_NONE


def build_upstream_request(payload):
    service = payload.get("service")
    if service not in ENDPOINTS:
        raise ValueError(f"Unknown service: {service!r}")

    url = ENDPOINTS[service]
    suffix = payload.get("path_suffix") or ""
    if suffix:
        url = url + suffix.lstrip("/")

    method = (payload.get("method") or "POST").upper()
    body_type = payload.get("body_type") or "json"
    body = payload.get("body") or {}
    
    # Drop None / empty values so optional fields don't pollute the payload
    # This prevents the 400 "Invalid pagination parameters" errors for GET requests
    clean_body = {k: v for k, v in body.items() if v not in (None, "")}

    headers = {
        "Accept": "application/json, text/plain, */*",
        "User-Agent": "abusech-terminal/1.1 (+local-gui)",
    }

    auth_key = (payload.get("auth_key") or "").strip()
    auth_mode = payload.get("auth_mode") or "bearer" # Default to bearer for the modern API
    if auth_key:
        if auth_mode == "bearer":
            headers["Authorization"] = f"Bearer {auth_key}"
        else:
            headers["Auth-Key"] = auth_key

    data = None
    if method == "GET":
        if clean_body:
            query_string = urllib.parse.urlencode(clean_body)
            url = url + ("&" if "?" in url else "?") + query_string
    elif method == "POST":
        if body_type == "json":
            data = json.dumps(clean_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif body_type == "form":
            data = urllib.parse.urlencode(clean_body).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif body_type == "none":
            data = b""
        else:
            raise ValueError(f"Unknown body_type: {body_type!r}")

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    return req, url


class Handler(BaseHTTPRequestHandler):
    server_version = "abusech-terminal/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("  %s - %s\n" % (self.address_string(), fmt % args))

    def _send_json(self, obj, status=200):
        payload = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _send_bytes(self, data, content_type, status=200, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(data)

    # ----------------------------- GET ----------------------------------- #
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        route = parsed.path

        if route in ("/", "/index.html"):
            try:
                with open(INDEX_FILE, "rb") as fh:
                    data = fh.read()
            except FileNotFoundError:
                self._send_json({"error": "index.html not found next to the script"}, 500)
                return
            self._send_bytes(data, "text/html; charset=utf-8")
            return

        if route == "/health":
            self._send_json({"status": "ok", "services": list(ENDPOINTS)})
            return

        candidate = os.path.normpath(os.path.join(HERE, route.lstrip("/")))
        if candidate.startswith(HERE) and os.path.isfile(candidate):
            ctype = mimetypes.guess_type(candidate)[0] or "application/octet-stream"
            with open(candidate, "rb") as fh:
                self._send_bytes(fh.read(), ctype)
            return

        self._send_json({"error": "not found"}, 404)

    # ----------------------------- POST ---------------------------------- #
    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/proxy":
            self._send_json({"error": "not found"}, 404)
            return

        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            self._send_json({"error": f"bad request body: {exc}"}, 400)
            return

        try:
            req, final_url = build_upstream_request(payload)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, 400)
            return

        verify = payload.get("verify_tls", True)
        ctx = _VERIFIED_CTX if verify else _UNVERIFIED_CTX
        timeout = float(payload.get("timeout", 60))

        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                body = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                status = resp.status
                disposition = resp.headers.get("Content-Disposition", "")
        except urllib.error.HTTPError as exc:
            body = exc.read()
            ctype = exc.headers.get("Content-Type", "") if exc.headers else ""
            status = exc.code
            disposition = ""
        except urllib.error.URLError as exc:
            self._send_json(
                {"error": f"upstream connection failed: {exc.reason}",
                 "url": final_url}, 502)
            return
        except Exception as exc:  # noqa: BLE001
            self._send_json({"error": f"proxy error: {exc}", "url": final_url}, 500)
            return

        wants_binary = payload.get("expect") == "binary"
        is_jsonish = "json" in ctype or (body[:1] in (b"{", b"["))

        def _looks_textual(raw):
            if b"\x00" in raw[:2048]:
                return False
            try:
                raw.decode("utf-8")
                return True
            except UnicodeDecodeError:
                return False

        treat_binary = wants_binary or (not is_jsonish and len(body) > 0 and not _looks_textual(body))

        if treat_binary:
            import base64
            self._send_json({
                "kind": "binary",
                "status": status,
                "content_type": ctype or "application/octet-stream",
                "disposition": disposition,
                "b64": base64.b64encode(body).decode("ascii"),
                "url": final_url,
            })
            return

        text = body.decode("utf-8", "replace")
        parsed_json = None
        try:
            parsed_json = json.loads(text)
        except json.JSONDecodeError:
            pass

        self._send_json({
            "kind": "json" if parsed_json is not None else "text",
            "status": status,
            "content_type": ctype,
            "json": parsed_json,
            "text": None if parsed_json is not None else text,
            "url": final_url,
        })


def main():
    ap = argparse.ArgumentParser(description="Local GUI for the abuse.ch / Spamhaus APIs")
    ap.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8765, help="port (default 8765)")
    ap.add_argument("--no-browser", action="store_true", help="don't auto-open a browser")
    args = ap.parse_args()

    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    url = f"http://{args.host}:{args.port}/"
    shown = url if args.host != "0.0.0.0" else f"http://127.0.0.1:{args.port}/"

    banner = (
        "\n  abuse.ch / Spamhaus Terminal\n"
        "  ---------------------------------------------\n"
        f"  serving  : {url}\n"
        f"  services : {', '.join(ENDPOINTS)}\n"
        "  auth     : your key stays in the browser, forwarded per request\n"
        "  stop     : Ctrl-C\n"
    )
    print(banner)

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(shown)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  shutting down.")
        httpd.shutdown()


if __name__ == "__main__":
    main()
