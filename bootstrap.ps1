$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (Get-Command py -ErrorAction SilentlyContinue) { & py -3 -m venv .venv } else { & python -m venv .venv }
if ($LASTEXITCODE -ne 0) { throw "Virtual environment creation failed." }
$Python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
& $Python -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed." }
& $Python -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }
& $Python -m remediation.engine
if ($LASTEXITCODE -ne 0) { throw "Automated remediation failed; application will not start." }
& $Python -m pytest -v
if ($LASTEXITCODE -ne 0) { throw "Verification failed; application will not start." }
Write-Host "Remediation report: .artifacts\remediation-report.md"
Write-Host "Verification passed. Starting remediated application at http://127.0.0.1:5000"
& $Python run.py
