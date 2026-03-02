# core/oob/oob_listener.py

from flask import Flask
from core.oob.oob_registry import registry

app = Flask(__name__)


@app.route("/<token>", methods=["GET", "POST"])
def receive(token):
    registry.confirm(token)
    print(f"[OOB CALLBACK RECEIVED] Token: {token}")
    return "OK", 200


def start_listener(host="0.0.0.0", port=8000):
    app.run(host=host, port=port)


# ==========================================================
# Run directly
# ==========================================================

if __name__ == "__main__":
    print("[OOB Listener] Starting on port 8000...")
    start_listener()