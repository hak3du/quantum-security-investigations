import json
import pytest
from remediation.engine import FIXTURE, apply_remediations

def test_engine_applies_both_patches_and_emits_report(tmp_path):
    target = tmp_path / "target.py"
    report = tmp_path / "report.json"
    result = apply_remediations(target, report)
    source = target.read_text(encoding="utf-8")
    assert result["overall_status"] == "remediated_and_verified"
    assert [item["status"] for item in result["findings"]] == ["applied", "applied"]
    assert "pickle.loads" not in source
    assert "json.loads" in source
    assert 'return "Hello " + html.escape(name)' in source
    assert "render_template_string" not in source
    assert target.with_suffix(".py.bak").exists()
    assert json.loads(report.read_text(encoding="utf-8"))["after_sha256"] == result["after_sha256"]
    assert report.with_suffix(".md").exists()

def test_engine_is_idempotent(tmp_path):
    target = tmp_path / "target.py"
    report = tmp_path / "report.json"
    first = apply_remediations(target, report)
    second = apply_remediations(target, report)
    assert first["after_sha256"] == second["after_sha256"]
    assert second["source_changed"] is False
    assert [item["status"] for item in second["findings"]] == ["already_remediated"] * 2

def test_engine_fails_closed_on_unknown_source(tmp_path):
    target = tmp_path / "target.py"
    target.write_text("def unknown():\n    return True\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Fail-closed"):
        apply_remediations(target, tmp_path / "report.json")
    assert target.read_text(encoding="utf-8").startswith("def unknown")

def test_fixture_is_intentionally_vulnerable_training_source():
    source = FIXTURE.read_text(encoding="utf-8")
    assert "pickle.loads" in source
    assert '"Hello " + name' in source


def test_remediated_target_behaves_safely_at_runtime(tmp_path):
    import importlib.util
    import json

    target = tmp_path / "runtime_target.py"
    apply_remediations(target, tmp_path / "report.json")
    spec = importlib.util.spec_from_file_location("remediated_training_target", target)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert module.decode_payload(json.dumps({"name": "sample", "count": 3}).encode()) == {
        "name": "sample", "count": 3
    }
    with pytest.raises(ValueError):
        module.decode_payload(json.dumps({"name": "sample", "count": True}).encode())
    assert module.greet("{{7*7}}") == "Hello {{7*7}}"
    assert module.greet("<script>alert(1)</script>") == "Hello &lt;script&gt;alert(1)&lt;/script&gt;"
