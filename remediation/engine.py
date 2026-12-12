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
        "cwe": "CWE-502",
        "severity": "High",
        "root_cause": "The application reconstructs Python objects from attacker-controlled bytes. Pickle deserialization can invoke object-reduction callables during loading.",
        "remediation": "Replace object deserialization with JSON parsing and enforce an exact object schema, bounded string length, integer-only count, and permitted numeric range.",
        "evidence_before": "return pickle.loads(payload)",
        "evidence_after": "value = json.loads(payload)",
        "before": "import pickle\nfrom flask import render_template_string\n\ndef decode_payload(payload: bytes):\n    return pickle.loads(payload)\n",
        "after": "import json\nfrom flask import render_template_string\n\ndef decode_payload(payload: bytes):\n    value = json.loads(payload)\n    if not isinstance(value, dict) or set(value) != {\"name\", \"count\"}:\n        raise ValueError(\"invalid payload schema\")\n    if not isinstance(value[\"name\"], str) or not 1 <= len(value[\"name\"]) <= 120:\n        raise ValueError(\"invalid name\")\n    if type(value[\"count\"]) is not int or not 0 <= value[\"count\"] <= 1000000:\n        raise ValueError(\"invalid count\")\n    return value\n",
        "verification": "No pickle import or pickle.loads sink remains; JSON schema and primitive types are constrained.",
    },
    {
        "id": "PY-SSTI-001",
        "title": "User input concatenated into template source",
        "cwe": "CWE-1336",
        "severity": "High",
        "root_cause": "Untrusted input is concatenated into the Jinja2 template program before rendering, so attacker-controlled text is parsed as template syntax.",
        "remediation": "Remove user input from template source and HTML-escape it before returning the greeting.",
        "evidence_before": 'return render_template_string("Hello " + name)',
        "evidence_after": 'return "Hello " + html.escape(name)',
        "before": 'from flask import render_template_string\n\ndef greet(name: str):\n    return render_template_string("Hello " + name)\n',
        "after": 'import html\n\ndef greet(name: str):\n    return "Hello " + html.escape(name)\n',
        "verification": "No user-controlled template is rendered; greeting input is HTML-escaped as data.",
    },
]

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def line_numbers(source, fragment):
    return [index for index, line in enumerate(source.splitlines(), start=1) if fragment in line]

def apply_remediations(target, report_path):
    target = Path(target).resolve()
    report_path = Path(report_path).resolve()
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(FIXTURE, target)
    original = target.read_bytes()
    # Normalize checkout line endings before exact matching (Windows may use CRLF).
    original_source = original.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    source = original_source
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
            "cwe": rule["cwe"], "severity": rule["severity"],
            "source_fixture": "targets/vulnerable_service.py",
            "vulnerable_line": line_numbers(source if status == "already_remediated" else original_source, rule["evidence_before"]),
            "remediated_line": line_numbers(source, rule["evidence_after"]) if status == "already_remediated" else [],
            "root_cause": rule["root_cause"], "remediation": rule["remediation"],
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

    for finding, rule in zip(findings, RULES):
        finding["remediated_line"] = line_numbers(final_source, rule["evidence_after"])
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
            f"- Severity / CWE: {finding['severity']} / {finding['cwe']}",
            f"- Vulnerable source: {finding['source_fixture']}:{finding['vulnerable_line']}",
            f"- Remediated target line: {finding['remediated_line']}",
            f"- Root cause: {finding['root_cause']}",
            f"- Remediation: {finding['remediation']}",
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
