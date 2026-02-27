import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

_triggered_tokens = set()
_lock = threading.Lock()


class OOBRequestHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        global _triggered_tokens

        token = self.path.strip("/")

        with _lock:
            _triggered_tokens.add(token)

        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, format, *args):
        # Disable default logging
        return


def start_listener(host="0.0.0.0", port=8000):

    server = HTTPServer((host, port), OOBRequestHandler)

    thread = threading.Thread(target=server.serve_forever)
    thread.daemon = True
    thread.start()

    return server


# ============================================================
# REQUIRED MODULE-LEVEL EXPORT FOR SSRF IMPORT
# ============================================================

def check_token_hit(token):
    """
    Required for:
    from core.oob.http_listener import check_token_hit
    """
    with _lock:
        return token in _triggered_tokens