
import os
import time
from collections import defaultdict
from threading import Lock

from flask import Flask, request, jsonify

app = Flask(__name__)

SIGNAL_SECRET = os.environ.get("SIGNAL_SECRET")
if not SIGNAL_SECRET:
    raise RuntimeError("SIGNAL_SECRET is required")

messages = defaultdict(list)
lock = Lock()


def authorized():
    return request.headers.get("X-Signal-Secret") == SIGNAL_SECRET


@app.route("/")
def home():
    return "SociChat signaling service is running."


@app.route("/relay", methods=["POST"])
def relay():
    if not authorized():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}

    recipient = str(data.get("recipient", ""))
    sender = str(data.get("sender", ""))
    payload = data.get("payload")

    if not recipient or not sender or not isinstance(payload, dict):
        return jsonify({"error": "Invalid request"}), 400

    with lock:
        messages[recipient].append({
            "sender": sender,
            "payload": payload,
            "time": time.time()
        })

    return jsonify({"success": True})


@app.route("/poll", methods=["POST"])
def poll():
    if not authorized():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    recipient = str(data.get("recipient", ""))

    if not recipient:
        return jsonify({"error": "Missing recipient"}), 400

    with lock:
        received = messages[recipient]
        messages[recipient] = []

    return jsonify({"messages": received})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 10000)))
