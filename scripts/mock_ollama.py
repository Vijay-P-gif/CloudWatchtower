"""Synthetic Ollama protocol fixture used by local browser tests."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from threading import Thread
import time

MODEL = "cloudwatchtower-test:latest"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def reply(self, payload, content_type):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def do_GET(self):
        if self.path == "/api/ps":
            return self.reply(b'{"models":[]}', "application/json")
        if self.path != "/api/tags":
            return self.send_error(404)
        self.reply(json.dumps(dict(models=[dict(name=MODEL, size=1024)])).encode(), "application/json")

    def do_POST(self):
        if self.path != "/api/chat":
            return self.send_error(404)
        length = int(self.headers.get("Content-Length", 0))
        try:
            body = self.rfile.read(length)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return
        if not body or len(body) != length:
            return
        request = json.loads(body)
        message = json.loads(request["messages"][1]["content"])
        choices = {key: values[:1] for key, values in message["allowed"].items()}
        text = json.dumps(dict(summary="sequence", **choices))
        time.sleep(2)
        frames = [dict(message=dict(content=text), done=False),
                  dict(message=dict(content=""), done=True, done_reason="stop")]
        payload = "".join(json.dumps(frame) + "\n" for frame in frames).encode()
        self.reply(payload, "application/x-ndjson")


def serve():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    return server
