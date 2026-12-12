"""Security investigation lab. Remediated routes are the default; vulnerable routes are opt-in."""
import base64, os, pickle
from pathlib import Path
from flask import Flask, jsonify, request, render_template_string

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
MARKER_DIR = Path(os.environ.get("LAB_MARKER_DIR", ".lab-markers")).resolve()
MARKER_DIR.mkdir(parents=True, exist_ok=True)
ENABLE_VULNERABLE_LABS = os.environ.get("ENABLE_VULNERABLE_LABS") == "1"

@app.get("/")
def index():
    routes = ["/fixed/pickle", "/fixed/ssti"]
    if ENABLE_VULNERABLE_LABS:
        routes += ["/vuln/pickle", "/vuln/ssti"]
    return jsonify({
        "lab": "quantum-security-investigations",
        "mode": "isolated-vulnerability-lab" if ENABLE_VULNERABLE_LABS else "remediated-default",
        "warning": "Vulnerable routes are for isolated testing only." if ENABLE_VULNERABLE_LABS else "Vulnerable demonstrations are disabled.",
        "routes": routes,
    })

def read_json_object():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None

@app.post("/fixed/pickle")
def fixed_pickle():
    """Accept constrained JSON data; never deserialize executable objects."""
    data = read_json_object()
    if data is None or set(data) != {"name", "count"}:
        return jsonify({"error": "expected name and count"}), 400
    if not isinstance(data["name"], str) or not 1 <= len(data["name"]) <= 120:
        return jsonify({"error": "name must be 1 to 120 characters"}), 400
    if isinstance(data["count"], bool) or not isinstance(data["count"], int):
        return jsonify({"error": "count must be an integer"}), 400
    if not 0 <= data["count"] <= 1_000_000:
        return jsonify({"error": "count outside permitted range"}), 400
    return jsonify({"name": data["name"], "count": data["count"]})

@app.get("/fixed/ssti")
def fixed_ssti():
    """Keep template source static; pass user input as data."""
    name = request.args.get("name", "visitor")
    return render_template_string("Hello {{ name }}", name=name)

if ENABLE_VULNERABLE_LABS:
    @app.post("/vuln/pickle")
    def vulnerable_pickle():
        """Intentionally unsafe demonstration; isolated testing only."""
        data = read_json_object()
        if data is None or not isinstance(data.get("payload"), str):
            return jsonify({"error": "payload must be a Base64 string"}), 400
        try:
            raw = base64.b64decode(data["payload"], validate=True)
        except (ValueError, TypeError):
            return jsonify({"error": "invalid Base64 payload"}), 400
        if len(raw) > 8 * 1024:
            return jsonify({"error": "payload too large"}), 413
        value = pickle.loads(raw)  # INTENTIONALLY VULNERABLE SINK
        return jsonify({"status": "deserialized", "type": type(value).__name__})

    @app.get("/vuln/ssti")
    def vulnerable_ssti():
        """Intentionally unsafe demonstration; isolated testing only."""
        name = request.args.get("name", "visitor")
        return render_template_string("Hello " + name)  # INTENTIONALLY VULNERABLE SINK

if __name__ == "__main__":
    app.run(host=os.environ.get("LAB_BIND_HOST", "127.0.0.1"), port=5000, debug=False)
