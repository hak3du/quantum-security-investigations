# Quantum Security Investigations

A compact, evidence-led security research repository. It contains two local-only Python vulnerability demonstrations and two static CVE patch analyses.

## Scope

1. Python `pickle` deserialization: controlled marker-file proof and JSON-based remediation.
2. Jinja2 server-side template injection: arithmetic-only proof and safe context rendering.
3. Langflow CVE-2026-93674: version, root-cause and patch analysis; no remote exploit implementation.
4. AWS Bedrock AgentCore CVE-2026-12530 and CVE-2026-16796: static command-construction and patch analysis; no live command execution.

## Run the local demonstrations

Use an isolated local environment. The Flask app binds to loopback by default.

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
pytest -q -p no:cacheprovider
python run.py
```

Open `http://127.0.0.1:5000`. Do not expose this intentionally vulnerable lab to a network.

## Safety boundaries

- Demonstrations are local and owner-controlled.
- The pickle proof writes only a harmless marker in a temporary directory.
- The SSTI proof evaluates only `7 * 7`.
- CVE investigations are documentation and patch-analysis exercises, not weaponized exploit code.
- No credential access, data exfiltration, persistence, scanning, or third-party targeting is included.

## Evidence standard

Each investigation should state the vulnerable sink, trust boundary, impact, remediation, and verification. Distinguish reproduced behaviour from static analysis and vendor-confirmed facts. Do not claim a CVE was reproduced unless the exact affected version and controlled reproduction are documented.

## Current validation status

The local lab scaffold is provided for review. Run the tests in your own environment before treating the demonstrations as validated. The CVE write-ups require source/advisory cross-checking before publication.
