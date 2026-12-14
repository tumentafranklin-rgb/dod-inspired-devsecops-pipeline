import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


def route(path, version):
    if path == "/healthz":
        return 200, {"status": "ok"}
    if path == "/version":
        return 200, {"version": version}
    return 404, {"error": "not found"}


class AppHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        status, payload = route(path, os.getenv("APP_VERSION", "dev"))
        body = json.dumps(payload).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    with ThreadingHTTPServer(("0.0.0.0", 8080), AppHandler) as server:
        server.serve_forever()
