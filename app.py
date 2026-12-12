"""Intentionally vulnerable, loopback-only teaching app. Never deploy."""
import base64
import json
import os
import pickle
from pathlib import Path
from flask import Flask, jsonify, request, render_template_string

app = Flask(__name__)
MARKER_DIR = Path(os.environ.get("LAB_MARKER_DIR", ".lab-markers")).resolve()
MARKER_DIR.mkdir(parents=True, exist_ok=True)

@app.get("/")
def index():
    return jsonify({
        "lab": "quantum-security-investigations",
        "warning": "Local training only. Do not expose this service.",
        "routes": ["/vuln/pickle", "/fixed/pickle", "/vuln/ssti", "/fixed/ssti"]
    })

@app.post("/vuln/pickle")
def vulnerable_pickle():
    """Unsafe by design: deserializes caller-controlled bytes."""
    encoded = request.get_json(force=True).get("payload", "")
    raw = base64.b64decode(encoded, validate=True)
    value = pickle.loads(raw)  # VULNERABLE SINK: never do this with untrusted data
    return jsonify({"status": "deserialized", "type": type(value).__name__})

@app.post("/fixed/pickle")
def fixed_pickle():
    """Accept a constrained JSON object instead of executable serialization."""
    data = request.get_json(force=True)
    if not isinstance(data, dict) or set(data) != {"name", "count"}:
        return jsonify({"error": "expected name and count"}), 400
    if not isinstance(data["name"], str) or not isinstance(data["count"], int):
        return jsonify({"error": "invalid field types"}), 400
    return jsonify({"name": data["name"], "count": data["count"]})

@app.get("/vuln/ssti")
def vulnerable_ssti():
    name = request.args.get("name", "visitor")
    # VULNERABLE SINK: untrusted input becomes template source.
    return render_template_string("Hello " + name)

@app.get("/fixed/ssti")
def fixed_ssti():
    name = request.args.get("name", "visitor")
    # Safe pattern: template is static; input is data.
    return render_template_string("Hello {{ name }}", name=name)

if __name__ == "__main__":
    # Loopback-only by default. For container use, explicitly set LAB_BIND_HOST.
    app.run(host=os.environ.get("LAB_BIND_HOST", "127.0.0.1"), port=5000, debug=False)
