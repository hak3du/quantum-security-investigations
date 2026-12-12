"""Fail-closed, exact-match remediation for the bundled training fixture."""
import argparse
import hashlib
import json
import os
import py_compile
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "targets" / "vulnerable_service.py"
DEFAULT_TARGET = ROOT / ".artifacts" / "remediation-target.py"
DEFAULT_REPORT = ROOT / ".artifacts" / "remediation-report.json"

RULES = [
    {
        "id": "PY-PICKLE-001",
        "title": "Unsafe deserialization of untrusted bytes",
        "before": "import pickle\nfrom flask import render_template_string\n\ndef decode_payload(payload: bytes):\n    return pickle.loads(payload)\n",
        "after": "import json\nfrom flask import render_template_string\n\ndef decode_payload(payload: bytes):\n    value = json.loads(payload)\n    if not isinstance(value, dict) or set(value) != {\"name\", \"count\"}:\n        raise ValueError(\"invalid payload schema\")\n    if not isinstance(value[\"name\"], str) or not 1 <= len(value[\"name\"]) <= 120:\n        raise ValueError(\"invalid name\")\n    if type(value[\"count\"]) is not int or not 0 <= value[\"count\"] <= 1000000:\n        raise ValueError(\"invalid count\")\n    return value\n",
        "verification": "No pickle import or pickle.loads sink remains; JSON schema and primitive types are constrained.",
    },
    {
        "id": "PY-SSTI-001",
        "title": "User input concatenated into template source",
        "before": 'def greet(name: str):\n    return render_template_string("Hello " + name)\n',
        "after": 'def greet(name: str):\n    return render_template_string("Hello {{ name }}", name=name)\n',
        "verification": "Template source is constant; user input is supplied as context data.",
    },
]

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def apply_remediations(target, report_path):
    target = Path(target).resolve()
    report_path = Path(report_path).resolve()
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(FIXTURE, target)
    original = target.read_bytes()
    source = original.decode("utf-8")
    findings = []
    for rule in RULES:
        old_count = source.count(rule["before"])
        new_count = source.count(rule["after"])
        if old_count == 1:
            source = source.replace(rule["before"], rule["after"], 1)
            status = "applied"
        elif old_count == 0 and new_count == 1:
            status = "already_remediated"
        else:
            raise ValueError(
                f"Fail-closed: {rule['id']} expected one exact vulnerable or remediated block; "
                f"found vulnerable={old_count}, remediated={new_count}."
            )
        findings.append({
            "id": rule["id"], "title": rule["title"], "status": status,
            "verification": rule["verification"],
        })

    updated = source.encode("utf-8")
    backup = target.with_suffix(target.suffix + ".bak")
    if updated != original:
        shutil.copy2(target, backup)
        fd, temporary = tempfile.mkstemp(prefix=target.name + ".", dir=target.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(updated)
            os.replace(temporary, target)
            py_compile.compile(str(target), doraise=True)
        except Exception:
            if os.path.exists(temporary):
                os.unlink(temporary)
            shutil.copy2(backup, target)
            raise

    final_source = target.read_text(encoding="utf-8")
    for rule in RULES:
        if rule["before"] in final_source or final_source.count(rule["after"]) != 1:
            raise RuntimeError(f"Postcondition failed for {rule['id']}.")
    py_compile.compile(str(target), doraise=True)

    report = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "engine": "quantum-security-investigations deterministic remediation engine",
        "scope": "Exact reviewed transformations for the bundled fixture only; not arbitrary repository scanning.",
        "target": str(target),
        "backup": str(backup) if backup.exists() else None,
        "before_sha256": sha256(original),
        "after_sha256": sha256(target.read_bytes()),
        "source_changed": updated != original,
        "syntax_verification": "passed",
        "findings": findings,
        "overall_status": "remediated_and_verified",
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    markdown = [
        "# Automated remediation report", "",
        f"- Status: {report['overall_status']}",
        f"- Target: {target}",
        f"- Before SHA-256: {report['before_sha256']}",
        f"- After SHA-256: {report['after_sha256']}",
        "- Python syntax verification: passed", "", "## Findings", "",
    ]
    for finding in findings:
        markdown.extend([
            f"### {finding['id']} — {finding['title']}",
            f"- Patch status: {finding['status']}",
            f"- Verification: {finding['verification']}", "",
        ])
    markdown.extend([
        "## Scope and limitations", "",
        report["scope"],
        "The engine does not execute untrusted code, guess at unfamiliar source, or continue when expected blocks are missing, duplicated, or modified.",
        "",
    ])
    report_path.with_suffix(".md").write_text("\n".join(markdown), encoding="utf-8")
    return report

def main():
    parser = argparse.ArgumentParser(description="Apply approved remediations to the bundled fixture.")
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args()
    result = apply_remediations(args.target, args.report)
    print(f"{result['overall_status']}: {len(result['findings'])} rules verified")
    print(f"Report: {args.report.with_suffix('.md')}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
