"""Minimal local mail relay for realenv replay: records every sent email to sent.jsonl."""

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

DATA_DIR = Path(os.environ.get("MAIL_DATA_DIR", "/data"))
SENT_LOG = DATA_DIR / "sent.jsonl"


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b"invalid json")
            return
        SENT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with SENT_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(payload) + "\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"status": "sent"}')

    def log_message(self, fmt, *args) -> None:
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
