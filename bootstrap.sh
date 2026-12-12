#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m remediation.engine
.venv/bin/python -m pytest -v
echo "Remediation report: .artifacts/remediation-report.md"
echo "Verification passed. Starting remediated application at http://127.0.0.1:5000"
exec .venv/bin/python run.py
