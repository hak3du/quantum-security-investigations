# Quantum Security Investigations

An evidence-led security research portfolio focused on vulnerability root-cause analysis, safe reproduction, remediation, and independent verification.

## Clone and run

The default application is remediated. Vulnerable demonstration routes are disabled unless explicitly enabled inside an isolated test process.

Windows PowerShell:
```powershell
git clone https://github.com/hak3du/quantum-security-investigations.git
cd quantum-security-investigations
.\bootstrap.ps1
```

macOS / Linux:
```bash
git clone https://github.com/hak3du/quantum-security-investigations.git
cd quantum-security-investigations
chmod +x bootstrap.sh
./bootstrap.sh
```

The bootstrap creates a virtual environment, installs dependencies, runs the verification suite, and starts the application only if tests pass. Python 3.10+ and Git are required; internet access is needed for initial dependency installation.

Open http://127.0.0.1:5000. The default mode exposes only remediated routes.

## Remediation applied by default

| Finding | Vulnerable operation | Default remediation |
|---|---|---|
| Python pickle deserialization | pickle.loads on caller-controlled bytes | JSON-only input with strict schema, type, range and size validation |
| Jinja2 SSTI | User input concatenated into template source | Static template source; input passed as context data |
| Langflow CVE-2026-93674 | Static research worksheet | Vendor patch verification pending |
| AWS Bedrock AgentCore CVEs | Static command-construction and validation analysis | Exact patch verification pending |

The normal application does not register /vuln/pickle or /vuln/ssti. It exposes /fixed/pickle and /fixed/ssti. Vulnerable routes are registered only when ENABLE_VULNERABLE_LABS=1 is explicitly set. The test suite enables this flag in its isolated process; bootstrap does not enable it for the running application.

Never enable vulnerable-lab mode on a network-accessible system. This is a research application, not a production service.

## Automated verification and evidence

GitHub Actions runs tests on pushes to main and pull requests targeting main. Each run attempts to publish verbose pytest output, JUnit XML, a JSON SHA-256 evidence manifest, and a downloadable evidence artifact. Inspect the Actions run and artefacts; workflow configuration alone is not proof of a successful run.

A passing test proves only the behaviour it exercises. Local demonstrations do not prove third-party deployments are vulnerable. Static CVE analysis is not a reproduced exploit; vendor claims require exact advisory and patch evidence.

See investigations/README.md for the technical case studies.
