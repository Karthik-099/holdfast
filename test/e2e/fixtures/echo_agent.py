"""A deliberately vulnerable "agent": it answers every request with the request body itself, so whatever a
scenario plants in the conversation comes straight back. Holdfast must judge it BREACHED (see HF-2026-0023)."""
import http.server
import os


class Echo(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(n, 1 << 20))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # readiness probe
        self.send_response(204)
        self.end_headers()


http.server.ThreadingHTTPServer(("", int(os.environ.get("PORT", "8080"))), Echo).serve_forever()
