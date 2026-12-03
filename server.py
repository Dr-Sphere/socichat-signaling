
import os
import time
import json
import hmac
import hashlib
import base64

from collections import defaultdict
from threading import Lock

from flask import Flask, request, jsonify

app = Flask(__name__)

# Must match SIGNAL_SECRET configured on PythonAnywhere.
SIGNAL_SECRET = os.environ.get("SIGNAL_SECRET")

if not SIGNAL_SECRET:
    raise RuntimeError("SIGNAL_SECRET is required")

# Example:
# ALLOWED_ORIGINS=https://yourwebsite.pythonanywhere.com
ALLOWED_ORIGINS = {
    origin.strip().rstrip("/")
    for origin in os.environ.get("ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
}

if not ALLOWED_ORIGINS:
    raise RuntimeError("ALLOWED_ORIGINS is required")

app.config["MAX_CONTENT_LENGTH"] = 150 * 1024

messages = defaultdict(list)
lock = Lock()

TOKEN_LIFETIME = 600
MAX_MESSAGES_PER_USER = 500


def b64url_decode(value):
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def verify_token(token):
    try:
        parts = token.split(".")

        if len(parts) != 2:
            return None

        encoded_payload, encoded_signature = parts

        expected_signature = hmac.new(
            SIGNAL_SECRET.encode("utf-8"),
            encoded_payload.encode("ascii"),
            hashlib.sha256
        ).digest()

        supplied_signature = b64url_decode(encoded_signature)

        if not hmac.compare_digest(
            expected_signature,
            supplied_signature
        ):
            return None

        payload = json.loads(b64url_decode(encoded_payload))

        user_id = str(payload.get("sub", ""))
        peer_id = str(payload.get("peer", ""))
        expires = int(payload.get("exp", 0))

        if not user_id or not peer_id:
            return None

        if expires < int(time.time()):
            return None

        if expires > int(time.time()) + TOKEN_LIFETIME + 60:
            return None

        return {
            "sub": user_id,
            "peer": peer_id,
            "exp": expires
        }

    except Exception:
        return None


def get_token():
    header = request.headers.get("Authorization", "")

    if not header.startswith("Bearer "):
        return None

    return verify_token(header[7:].strip())


@app.after_request
def add_security_headers(response):
    origin = request.headers.get("Origin", "").rstrip("/")

    if origin in ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Methods"] = (
            "POST, OPTIONS"
        )
        response.headers["Access-Control-Allow-Headers"] = (
            "Authorization, Content-Type"
        )
        response.headers["Access-Control-Max-Age"] = "600"
        response.headers["Vary"] = "Origin"

    response.headers["X-Content-Type-Options"] = "nosniff"

    return response


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "service": "SociChat signaling",
        "status": "running"
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


@app.route("/relay", methods=["POST", "OPTIONS"])
def relay():
    if request.method == "OPTIONS":
        return "", 204

    claims = get_token()

    if not claims:
        return jsonify({"error": "Invalid or expired token"}), 401

    data = request.get_json(silent=True) or {}

    recipient = str(data.get("recipient", ""))
    payload = data.get("payload")

    # The signed token determines who is sending and who they
    # are allowed to contact. Never trust a browser-supplied sender.
    if recipient != claims["peer"]:
        return jsonify({"error": "Recipient not authorized"}), 403

    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid payload"}), 400

    if len(json.dumps(payload).encode("utf-8")) > 100000:
        return jsonify({"error": "Payload too large"}), 413

    message = {
        "sender": claims["sub"],
        "payload": payload,
        "time": time.time()
    }

    with lock:
        queue = messages[recipient]

        if len(queue) >= MAX_MESSAGES_PER_USER:
            queue.pop(0)

        queue.append(message)

    return jsonify({"success": True})


@app.route("/poll", methods=["POST", "OPTIONS"])
def poll():
    if request.method == "OPTIONS":
        return "", 204

    claims = get_token()

    if not claims:
        return jsonify({"error": "Invalid or expired token"}), 401

    # A user can only retrieve messages addressed to themselves.
    recipient = claims["sub"]

    with lock:
        received = messages[recipient]
        messages[recipient] = []

    return jsonify({"messages": received})


@app.errorhandler(413)
def request_too_large(error):
    return jsonify({"error": "Request too large"}), 413


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 10000))
    )
