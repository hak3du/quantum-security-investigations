"""Run remediation, regression tests, and produce an audit report + integrity manifest."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from remediation.branding import print_banner, print_safety_notice
from remediation.engine import ROOT, apply_remediations


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    print_banner()
    parser = argparse.ArgumentParser(description="End-to-end remediation and verification pipeline.")
    parser.add_argument("--target", type=Path, default=ROOT / ".artifacts" / "remediation-target.py")
    parser.add_argument("--report", type=Path, default=ROOT / ".artifacts" / "remediation-report.json")
    parser.add_argument("--junit", type=Path, default=ROOT / ".artifacts" / "junit.xml")
    parser.add_argument("--log", type=Path, default=ROOT / ".artifacts" / "pytest-run.txt")
    parser.add_argument("--manifest", type=Path, default=ROOT / ".artifacts" / "integrity-manifest.json")
    args = parser.parse_args()

    report_path = args.report if args.report.is_absolute() else ROOT / args.report
    junit_path = args.junit if args.junit.is_absolute() else ROOT / args.junit
    log_path = args.log if args.log.is_absolute() else ROOT / args.log
    target_path = args.target if args.target.is_absolute() else ROOT / args.target
    manifest_path = args.manifest if args.manifest.is_absolute() else ROOT / args.manifest

    result = apply_remediations(target_path, report_path)
    junit_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["ENABLE_VULNERABLE_LABS"] = "1"
    command = [
        sys.executable, "-m", "pytest", "-v",
        f"--junitxml={junit_path}",
    ]
    completed = subprocess.run(command, cwd=ROOT, env=environment, text=True, capture_output=True)
    output = completed.stdout + completed.stderr
    log_path.write_text(output, encoding="utf-8")

    result["regression_tests"] = {
        "status": "passed" if completed.returncode == 0 else "failed",
        "exit_code": completed.returncode,
        "command": "python -m pytest -v",
        "log_path": str(log_path),
        "log_sha256": sha256(log_path),
        "junit_path": str(junit_path) if junit_path.exists() else None,
        "junit_sha256": sha256(junit_path) if junit_path.exists() else None,
        "summary": output.strip().splitlines()[-1] if output.strip() else "No test output captured.",
    }
    result["overall_status"] = (
        "remediated_and_verified" if completed.returncode == 0
        else "remediated_but_regression_tests_failed"
    )
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    markdown_path = report_path.with_suffix(".md")
    markdown = markdown_path.read_text(encoding="utf-8")
    markdown += "\n## Regression verification\n\n"
    markdown += f"- Test suite status: **{result['regression_tests']['status']}**\n"
    markdown += f"- Test summary: {result['regression_tests']['summary']}\n"
    markdown += f"- JUnit XML: {result['regression_tests']['junit_path']}\n"
    markdown += f"- Test log SHA-256: {result['regression_tests']['log_sha256']}\n"
    markdown_path.write_text(markdown, encoding="utf-8")

    manifest_files = []
    for label, path in (
        ("remediated_target", target_path),
        ("remediation_report_json", report_path),
        ("remediation_report_markdown", markdown_path),
        ("pytest_log", log_path),
        ("junit_xml", junit_path),
    ):
        if path.is_file():
            manifest_files.append({
                "artifact": label,
                "path": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
                "size_bytes": path.stat().st_size,
                "sha256": sha256(path),
            })

    manifest = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "algorithm": "SHA-256",
        "assurance": "integrity_recorded_not_cleanliness_verified",
        "malware_scan": {
            "status": "not_performed",
            "notice": "Hashes identify artifact content; they do not establish that software is malware-free or trustworthy.",
        },
        "artifacts": manifest_files,
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print(output, end="")
    print(f"\nPipeline result: {result['overall_status']}")
    print(f"Recruiter report: {markdown_path}")
    print(f"Integrity manifest: {manifest_path}")
    print(f"Manifest SHA-256: {sha256(manifest_path)}")
    print_safety_notice()
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
