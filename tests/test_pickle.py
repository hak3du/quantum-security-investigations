import base64
import pickle

class Marker:
    def __init__(self, path):
        self.path = str(path)
    def __reduce__(self):
        # Harmless proof: writes one fixed marker file in pytest's temp directory.
        return (open, (self.path, "w"))

def test_vulnerable_pickle_executes_controlled_marker(client, tmp_path):
    marker = tmp_path / "pickle-proof.txt"
    payload = base64.b64encode(pickle.dumps(Marker(marker))).decode()
    response = client.post("/vuln/pickle", json={"payload": payload})
    assert response.status_code == 200
    assert marker.exists()

def test_fixed_json_endpoint_does_not_create_marker(client, tmp_path):
    marker = tmp_path / "must-not-exist.txt"
    response = client.post("/fixed/pickle", json={"name": str(marker), "count": 1})
    assert response.status_code == 200
    assert not marker.exists()

def test_fixed_json_rejects_unexpected_fields(client):
    response = client.post("/fixed/pickle", json={"payload": "not accepted"})
    assert response.status_code == 400

def test_fixed_pickle_rejects_boolean_count(client):
    response = client.post("/fixed/pickle", json={"name": "sample", "count": True})
    assert response.status_code == 400


def test_fixed_pickle_rejects_out_of_range_count(client):
    response = client.post("/fixed/pickle", json={"name": "sample", "count": 1_000_001})
    assert response.status_code == 400


def test_fixed_pickle_rejects_oversized_name(client):
    response = client.post("/fixed/pickle", json={"name": "x" * 121, "count": 1})
    assert response.status_code == 400
