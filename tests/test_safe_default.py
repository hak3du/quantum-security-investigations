import os
import subprocess
import sys

def test_vulnerable_routes_are_absent_by_default():
    env = os.environ.copy()
    env.pop("ENABLE_VULNERABLE_LABS", None)
    result = subprocess.run(
        [sys.executable, "-c", "from app import app; print('\\n'.join(sorted(rule.rule for rule in app.url_map.iter_rules())))"],
        check=True, capture_output=True, text=True, env=env,
    )
    routes = result.stdout.splitlines()
    assert "/fixed/pickle" in routes
    assert "/fixed/ssti" in routes
    assert "/vuln/pickle" not in routes
    assert "/vuln/ssti" not in routes
