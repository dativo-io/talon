"""Counting pass-through between Talon and the real provider (smoke 13, #575).

Forwards every request to the upstream (default https://api.openai.com) and
keeps a dispatch ledger, one JSON object per line, so the smoke run can prove
that a request Talon denied never reached the provider and can separate the
provider's latency from Talon's:

  {"event": "attempt", "id": 1, "method": "POST", "path": "/v1/chat/completions"}
      written BEFORE the upstream is contacted, so an attempt that times out,
      is refused or fails mid-answer is still counted;
  {"event": "completion", "id": 1, "status": 200, "upstream_ms": 412.3}
      the upstream answered (any HTTP status), or
  {"event": "completion", "id": 1, "error": "URLError(ConnectionRefusedError)", "upstream_ms": 0.4}
      it gave no HTTP answer (timeout, refused or reset connection, TLS
      failure); the pass-through then answers 502.

It records the method, the path without its query string, the status or the
exception class, and the timing: never a body, a header, a key or an
exception message.

Usage: smoke_counting_passthrough.py <port> <ledger.jsonl> [upstream]
"""
import http.server
import json
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

PORT, LEDGER = int(sys.argv[1]), sys.argv[2]
UPSTREAM = (sys.argv[3] if len(sys.argv) > 3 else "https://api.openai.com").rstrip("/")
HOP = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding", "keep-alive"}
LOCK = threading.Lock()
ATTEMPTS = 0


def append(entry):
    """Append one ledger line; closing the file flushes it before returning."""
    with open(LEDGER, "a") as ledger:
        ledger.write(json.dumps(entry) + "\n")


def record_attempt(method, path):
    global ATTEMPTS
    with LOCK:
        ATTEMPTS += 1
        append({"event": "attempt", "id": ATTEMPTS, "method": method, "path": path})
        return ATTEMPTS


def record_completion(attempt, started, **outcome):
    took = round((time.monotonic() - started) * 1000, 1)
    with LOCK:
        append(dict({"event": "completion", "id": attempt}, upstream_ms=took, **outcome))


def error_kind(err):
    """The exception class, and a URLError's reason class: never the message."""
    reason = getattr(err, "reason", None)
    if isinstance(err, urllib.error.URLError) and isinstance(reason, BaseException):
        return "%s(%s)" % (type(err).__name__, type(reason).__name__)
    return type(err).__name__


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def forward(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        req = urllib.request.Request(UPSTREAM + self.path, data=body, method=self.command,
                                     headers={k: v for k, v in self.headers.items() if k.lower() not in HOP})
        attempt = record_attempt(self.command, urllib.parse.urlsplit(self.path).path)
        started = time.monotonic()
        try:
            try:
                resp = urllib.request.urlopen(req, timeout=120)
                status, data, headers = resp.status, resp.read(), resp.headers
            except urllib.error.HTTPError as err:
                status, data, headers = err.code, err.read(), err.headers
        except Exception as err:  # no HTTP answer from the upstream
            record_completion(attempt, started, error=error_kind(err))
            data = b'{"error":{"message":"smoke pass-through: the upstream gave no answer","type":"upstream_unavailable"}}'
            status, headers = 502, {"Content-Type": "application/json"}
        else:
            record_completion(attempt, started, status=status)
        self.send_response(status)
        for key, value in headers.items():
            if key.lower() not in HOP:
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = forward
    do_GET = forward


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
