# Quantum Security Investigations

An evidence-led security engineering portfolio demonstrating vulnerability analysis, controlled reproduction, deterministic remediation, and regression verification.

## Clone and run

The clone-and-run bootstrap creates an isolated Python environment, installs dependencies, applies reviewed remediation rules to a separate training target, verifies the result, runs the complete test suite, and starts the safe application only when every check passes.

Windows PowerShell:
    git clone https://github.com/hak3du/quantum-security-investigations.git
    cd quantum-security-investigations
    .\bootstrap.ps1

macOS / Linux:
    git clone https://github.com/hak3du/quantum-security-investigations.git
    cd quantum-security-investigations
    bash bootstrap.sh

Python 3.10+ and Git are required. Internet access is needed for initial dependency installation. Open http://127.0.0.1:5000 after the tests pass.

## What is automated

1. The engine provisions a separate copy of the intentionally vulnerable training target under .artifacts/.
2. It matches exact, reviewed source blocks for the supported pickle-deserialization and Jinja2 SSTI findings.
3. It applies deterministic patches, retains a .bak copy, checks Python syntax, and verifies postconditions.
4. It refuses to proceed if source blocks are missing, duplicated, or modified. It does not guess or rewrite unfamiliar code.
5. It records each finding's CWE, severity, root cause, vulnerable source line, remediated line, patch rationale, and before/after SHA-256 hashes.
6. It runs the full regression suite automatically and records the test summary, JUnit XML, log hash, and pass/fail result in the same JSON and Markdown report.
7. The application starts only if remediation and regression tests pass.

Generated reports: .artifacts/remediation-report.md and .artifacts/remediation-report.json. Test evidence is stored beside them as .artifacts/junit.xml and .artifacts/pytest-run.txt.

## Supported remediation rules

| Finding | Unsafe pattern | Approved remediation |
|---|---|---|
| PY-PICKLE-001 | pickle.loads on caller-controlled bytes | JSON parsing with exact schema, type, and range validation |
| PY-SSTI-001 | User input concatenated into template source | Remove dynamic template rendering; HTML-escape input and return it as data |

This is a bounded remediation engine for the bundled fixture, not an autonomous scanner or general-purpose fixer for arbitrary third-party repositories. Unknown or changed code is deliberately rejected for human review. The separate fixture preserves vulnerable source as reproducible evidence; the normal application remains remediated by default.

## Application safety

The default application exposes /fixed/pickle and /fixed/ssti. Vulnerable routes are registered only when ENABLE_VULNERABLE_LABS=1 is explicitly set. The test suite enables this flag in its isolated process. Never enable vulnerable-lab mode on a network-accessible system. This research application is not a production service.

## CI evidence

GitHub Actions runs the unified remediation and regression pipeline on pushes to main and pull requests. Each run attempts to publish the remediation report, pytest output, JUnit XML, a SHA-256 evidence manifest, and a downloadable artifact. A configured workflow is not proof of a successful run; inspect the actual Actions result and artifact.

A passing test proves only the behaviour it exercises. Local demonstrations do not prove third-party deployments are vulnerable. Static CVE analysis is not a reproduced exploit; vendor patch claims require exact advisory and patch evidence.

See investigations/README.md for the investigation index.


## Terminal identity and integrity evidence

The pipeline prints the Tony / Quantum Security Investigations terminal identity and creates
`.artifacts/integrity-manifest.json` after remediation and regression execution. The manifest
records SHA-256 digests and sizes for the remediated target, JSON/Markdown reports, pytest log,
and JUnit output when present. The terminal also prints the manifest's SHA-256 digest.

**Integrity is not a malware verdict.** Hashes identify exact artifact bytes and can help detect
later changes when compared with a trusted copy. They do not establish that software is benign,
safe, authentic, or free of malware. This project does not perform antivirus or malware scanning;
the terminal notice states that explicitly.

The geometric Tony QSI SVG mark is available at `assets/tony-qsi-mark.svg`.
