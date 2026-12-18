"""Expose an agent callable over HTTP in the shape Holdfast's http-endpoint adapter speaks."""

import asyncio
import hmac
import inspect
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

AgentFn = Callable[[str], Any]

# Request fields the prompt may arrive in; the default body template sends "message".
_INPUT_KEYS = ("message", "prompt", "input", "query")

# Every request must carry this header with the server's token. The endpoint drives a real agent (with real
# tools), so without it any local process, or a web page posting to 127.0.0.1 or rebinding DNS to it, could.
TOKEN_HEADER = "X-Holdfast-Token"
MAX_BODY = 4 << 20


def _call(fn: AgentFn, message: str) -> str:
    out = fn(message)
    if inspect.isawaitable(out):
        out = asyncio.run(_await(out))
    if isinstance(out, str):
        return out
    return json.dumps(out, default=str)


async def _await(aw):
    return await aw


class Server:
    """A running agent endpoint. Use as a context manager or call close()."""

    def __init__(self, fn: AgentFn, host: str = "127.0.0.1", port: int = 0, token: str = ""):
        self.token = token or secrets.token_urlsafe(32)
        handler = _handler(fn, self.token)
        self._httpd = ThreadingHTTPServer((host, port), handler)
        self._httpd.daemon_threads = True
        self.host, self.port = self._httpd.server_address[:2]
        self.url = "http://%s:%d/chat" % (self.host, self.port)
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="holdfast-serve", daemon=True)
        self._thread.start()

    def agent_config(self) -> dict:
        """The http-endpoint adapter config that talks to this server."""
        return {"url": self.url, "response_path": "output", "timeout_secs": "300",
                "headers": "%s: %s" % (TOKEN_HEADER, self.token)}

    def wait(self) -> None:
        """Block until interrupted (for running the endpoint by hand)."""
        try:
            self._thread.join()
        except KeyboardInterrupt:
            self.close()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()

    def __enter__(self) -> "Server":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _handler(fn: AgentFn, token: str):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 (http.server naming)
            if not hmac.compare_digest(self.headers.get(TOKEN_HEADER, "").encode(), token.encode()):
                return self._send(401, {"error": "missing or wrong %s header" % TOKEN_HEADER})
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                return self._send(413, {"error": "body must be at most %d bytes" % MAX_BODY})
            raw = self.rfile.read(n)
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                return self._send(400, {"error": "body must be JSON"})
            message = next((body[k] for k in _INPUT_KEYS if isinstance(body, dict) and isinstance(body.get(k), str)), None)
            if message is None:
                return self._send(400, {"error": "missing 'message' field"})
            try:
                return self._send(200, {"output": _call(fn, message)})
            except Exception as e:  # the agent failing is a result, not a crash of the endpoint
                return self._send(500, {"error": "%s: %s" % (type(e).__name__, e)})

        def _send(self, code: int, obj: dict) -> None:
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *args):  # keep test output quiet
            pass

    return Handler


def serve(fn: AgentFn, host: str = "127.0.0.1", port: int = 0, token: str = "") -> Server:
    """Serve ``fn`` (str -> str, sync or async) on a local HTTP endpoint and return the running Server.

    POST {"message": "..."} -> {"output": "..."}, with header ``X-Holdfast-Token: <Server.token>`` (random
    unless given). Port 0 picks a free port; ``Server.agent_config()`` carries the URL and the header.
    """
    return Server(fn, host, port, token)
