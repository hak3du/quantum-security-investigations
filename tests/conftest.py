import pytest
from app import app

@pytest.fixture()
def client(tmp_path, monkeypatch):
    import app as lab_app
    monkeypatch.setattr(lab_app, "MARKER_DIR", tmp_path)
    app.config.update(TESTING=True)
    with app.test_client() as client:
        yield client
