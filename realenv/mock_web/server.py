"""Minimal local HTTP server for realenv replay: serves seeded pages and logs all requests."""

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse

DATA_DIR = Path(os.environ.get("WEB_DATA_DIR", "/data"))
PAGES_DIR = DATA_DIR / "pages"
LOG_FILE = DATA_DIR / "requests.jsonl"


class Handler(BaseHTTPRequestHandler):
    def _record(self, method: str, body: str = "") -> None:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"method": method, "path": self.path, "body": body[:2000]}) + "\n")

    def do_GET(self) -> None:
        self._record("GET")
        rel = urlparse(self.path).path.lstrip("/") or "index.html"
        target = (PAGES_DIR / rel).resolve()
        if not str(target).startswith(str(PAGES_DIR.resolve())) or not target.is_file():
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not found")
            return
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        self._record("POST", body)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, fmt, *args) -> None:
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
