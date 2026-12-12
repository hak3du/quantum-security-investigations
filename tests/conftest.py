"""Enable vulnerable demonstrations only inside the isolated pytest process."""
import os
os.environ["ENABLE_VULNERABLE_LABS"] = "1"

import pytest
from app import app

@pytest.fixture()
def client(tmp_path, monkeypatch):
    import app as lab_app
    monkeypatch.setattr(lab_app, "MARKER_DIR", tmp_path)
    app.config.update(TESTING=True)
    with app.test_client() as test_client:
        yield test_client
