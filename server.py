
import os
import time
from collections import defaultdict
from threading import Lock

from flask import Flask, request, jsonify

app = Flask(__name__)

# Configuration
SIGNAL_SECRET = os.environ.get("SIGNAL_SECRET")
ALLOWED_ORIGIN = "https://drsphere.pythonanywhere.com"

if not SIGNAL_SECRET:
    raise RuntimeError("SIGNAL_SECRET environment variable is required.")

# Temporary signaling message storage
messages = defaultdict(list)
lock = Lock()

# Authentication
def authorized():
    return request.headers.get("X-Signal-Secret") == SIGNAL_SECRET


# Browser CORS support
@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin")

    if origin == ALLOWED_ORIGIN:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Headers"] = (
            "Content-Type, X-Signal-Secret"
        )
        response.headers["Access-Control-Allow-Methods"] = (
            "GET, POST, OPTIONS"
        )
        response.headers["Vary"] = "Origin"

    return response


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "service": "SociChat Signaling Server",
        "status": "online"
    })


@app.route("/relay", methods=["POST", "OPTIONS"])
def relay():
    if request.method == "OPTIONS":
        return "", 204

    if not authorized():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}

    recipient = str(data.get("recipient", ""))
    sender = str(data.get("sender", ""))
    payload = data.get("payload")

    if not recipient or not sender or not isinstance(payload, dict):
        return jsonify({"error": "Invalid request"}), 400

    if len(str(payload)) > 200000:
        return jsonify({"error": "Payload too large"}), 413

    with lock:
        messages[recipient].append({
            "sender": sender,
            "payload": payload,
            "time": time.time()
        })

    return jsonify({"success": True})


@app.route("/poll", methods=["POST", "OPTIONS"])
def poll():
    if request.method == "OPTIONS":
        return "", 204

    if not authorized():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    recipient = str(data.get("recipient", ""))

    if not recipient:
        return jsonify({"error": "Missing recipient"}), 400

    with lock:
        received = messages.pop(recipient, [])

    return jsonify({"messages": received})


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "healthy"})


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 10000))
    )
