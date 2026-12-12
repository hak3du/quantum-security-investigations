# Quantum Security Investigations

An evidence-led security research portfolio focused on vulnerability root-cause analysis, safe reproduction, remediation, and independent verification.

**Start here:** [Investigation index](investigations/README.md). It identifies the exact vulnerable operations, explains why they are unsafe, shows the remediation pattern, and links to the controlled tests and full reports.

## What a reviewer can inspect

| Investigation | Exact weakness | Remediation demonstrated |
|---|---|---|
| Python pickle deserialization | `pickle.loads(raw)` on caller-controlled serialized bytes | Replace executable object deserialization with constrained JSON data and schema validation |
| Jinja2 SSTI | User input concatenated into `render_template_string` template source | Keep template source static; pass untrusted input as context data |
| Langflow CVE-2026-93674 | Static source/advisory investigation | Patch analysis pending authoritative source cross-check |
| AWS Bedrock AgentCore CVE-2026-12530 / CVE-2026-16796 | Static command-construction and validation analysis | Patch analysis pending authoritative source cross-check |

## Reproduce the local demonstrations

Use an isolated local environment. The deliberately vulnerable Flask application binds to loopback by default.

```bash
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -v
python run.py
```

Open `http://127.0.0.1:5000`. **Never expose the intentionally vulnerable lab to an untrusted network.**

## Automated verification and evidence

The GitHub Actions workflow at `.github/workflows/investigation-verification.yml` is configured to run on pushes to `main`, pull requests targeting `main`, and manual dispatch.

Each run executes the tests and attempts to publish:
- verbose pytest output;
- JUnit XML results;
- a JSON manifest recording the commit, run, runtime and SHA-256 hashes of evidence files;
- a downloadable evidence artifact retained for 90 days.

Reviewers can inspect workflow status and run artefacts in the repository's **Actions** tab. A workflow configuration is not itself proof of a successful run: use the recorded run result and artefacts as the evidence.

## Safety and research boundaries

- The pickle proof creates only a controlled marker inside pytest's temporary directory.
- The SSTI proof uses only the harmless arithmetic expression `{{7*7}}`.
- CVE investigations are static research worksheets, not weaponized exploit code.
- No credential access, data exfiltration, persistence, scanning, or third-party targeting is included.
- The vulnerable routes are intentionally unsafe and must remain isolated.
- A passing test proves only the behaviour that the test exercises.
- Static analysis must not be described as a reproduced vulnerability.
- Vendor-specific CVE claims remain subject to verification against the exact advisory and patch.

## Current status

The repository contains the initial local lab, two controlled vulnerability demonstrations, two remediation examples, tests, and static CVE research worksheets. Automated GitHub verification and evidence capture have now been added to the default branch. The workflow's first run must complete successfully before its automation can be described as operationally verified.

See the [investigation index](investigations/README.md) for the technical case studies.
