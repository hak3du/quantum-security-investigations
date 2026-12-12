# Security investigation index

This repository contains two controlled vulnerability demonstrations and their remediations. The application is **remediated by default**: the vulnerable routes are not registered during normal startup. The isolated pytest suite explicitly enables them to reproduce the documented behaviour.

## Investigation 01 — Python pickle deserialization

**Weakness:** CWE-502, deserialization of untrusted data.

**Exact vulnerable operation:** in app.py, route POST /vuln/pickle, caller-controlled Base64 data is passed to:

```python
value = pickle.loads(raw)
```

**Why it is vulnerable:** pickle is an object reconstruction protocol. Loading attacker-controlled pickle data can invoke callables encoded in the serialized stream, with the privileges of the application process.

**Remediation applied by default:** the normal application does not register /vuln/pickle. Its /fixed/pickle route accepts only a JSON object with an exact schema, bounded name length, integer count (excluding bool), and an allowed numeric range. Request size is capped.

**Controlled proof:** tests/test_pickle.py uses a constrained marker-file side effect under pytest's temporary directory. It is not a general-purpose payload and does not access the network, credentials, or arbitrary host paths.

Read the full [pickle investigation](01-pickle-deserialization.md).

## Investigation 02 — Jinja2 server-side template injection

**Weakness:** CWE-1336, improper neutralization of special elements used in a template engine.

**Exact vulnerable operation:** in app.py, route GET /vuln/ssti, untrusted query data is concatenated into template source:

```python
return render_template_string("Hello " + name)
```

**Why it is vulnerable:** the application treats user-controlled text as Jinja2 template instructions rather than data. The harmless proof expression {{7*7}} is evaluated by the template engine.

**Safe application route:** the normal application does not register /vuln/ssti. Its /fixed/ssti route uses constant template source and passes the name as a context value:

```python
return render_template_string("Hello {{ name }}", name=name)
```

**Remediation-pipeline transformation:** the separate bounded engine operates on the bundled training fixture. Its approved PY-SSTI-001 transformation removes dynamic template rendering and returns an HTML-escaped greeting:

```python
return "Hello " + html.escape(name)
```

These are two distinct safe implementations. The pipeline report describes the HTML-escaping transformation; the Flask application's /fixed/ssti route demonstrates static template source with a context variable.

**Controlled proof:** tests compare arithmetic evaluation on the explicitly enabled vulnerable route with safe handling on the default route. No filesystem or command execution is demonstrated.

Read the full [SSTI investigation](02-jinja2-ssti.md).

## Investigation 03 — Langflow CVE-2026-93674

Static source/advisory investigation worksheet. Affected and fixed versions remain subject to exact vendor-advisory and upstream-patch verification. No remote exploit implementation is included.

Read the [Langflow investigation](03-langflow-cve-2026-93674.md).

## Investigation 04 — AWS Bedrock AgentCore CVE-2026-12530 and CVE-2026-16796

Static patch-analysis worksheet. Vendor-specific implementation claims must be supported by the exact advisory or patch. No live command execution or exploit payloads are included.

Read the [AgentCore investigation](04-agentcore-cves.md).

## Clone-and-run remediation pipeline

Windows PowerShell: run .\bootstrap.ps1 after cloning.
macOS/Linux: run bash bootstrap.sh after cloning.

Both scripts call the same Python pipeline: remediation, regression tests, report generation, then safe application startup. Vulnerable routes are never enabled in the normal application process.

The bounded remediation engine operates on a separate copy of targets/vulnerable_service.py. It supports two reviewed transformations:
- PY-PICKLE-001 (CWE-502): replace pickle object deserialization with JSON parsing and strict schema/type/range validation.
- PY-SSTI-001 (CWE-1336): replace dynamic template-source concatenation with a static template and context variable.

The engine is exact-match and fail-closed. It retains a backup, checks syntax and postconditions, and refuses unknown, duplicated, or modified source blocks. It does not claim to fix arbitrary repositories.

The unified report includes severity, CWE, root cause, vulnerable and remediated source-line references, patch rationale, before/after SHA-256 hashes, regression status, JUnit location, and test-log hash. Local outputs are written under .artifacts/.

## Automated verification

GitHub Actions runs the same remediation and regression pipeline on pushes to main and pull requests targeting main. Each run is intended to publish the report, verbose test output, JUnit XML, a JSON evidence manifest with commit/run metadata and SHA-256 hashes, and a downloadable evidence artifact. Inspect the Actions tab for actual run results.

## Evidence and claim discipline

- A passing test proves only the behaviour exercised by that test.
- Local lab demonstrations are not evidence that a third-party deployment is vulnerable.
- Static CVE analysis is not a reproduced exploit.
- Vendor-specific CVE claims require the exact advisory or patch.
- Vulnerable routes are intentionally unsafe, opt-in, and for isolated local research only.
