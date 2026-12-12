# Security investigation index

This repository is an evidence-led security research portfolio. Each investigation is designed to let a reviewer move from the vulnerable operation to the security consequence, the remediation, and the verification evidence without relying on a live explanation from the author.

## Investigation 01 — Python pickle deserialization

**Weakness:** CWE-502, deserialization of untrusted data.

**Exact vulnerable operation:** in `app.py`, route `POST /vuln/pickle`, the application decodes caller-supplied Base64 and passes the resulting bytes to:

```python
value = pickle.loads(raw)
```

**Why it is vulnerable:** pickle is an object reconstruction protocol. Loading attacker-controlled pickle data can invoke callables encoded in the serialized stream, with the privileges of the application process.

**Remediation:** do not deserialize untrusted pickle data. Use a data-only interchange format such as JSON and validate its schema, field types, ranges, and size. The companion route `POST /fixed/pickle` demonstrates the JSON alternative.

**Controlled proof:** `tests/test_pickle.py` uses a deliberately constrained marker-file side effect under pytest's temporary directory. It is not a general-purpose payload and does not access the network, credentials, or arbitrary host paths.

Read the full [pickle investigation](01-pickle-deserialization.md).

## Investigation 02 — Jinja2 server-side template injection

**Weakness:** CWE-1336, improper neutralization of special elements used in a template engine.

**Exact vulnerable operation:** in `app.py`, route `GET /vuln/ssti`, untrusted query data is concatenated into template source:

```python
return render_template_string("Hello " + name)
```

**Why it is vulnerable:** the application treats user-controlled text as Jinja2 template instructions rather than data. The harmless proof expression `{{7*7}}` is evaluated by the template engine.

**Remediation:** keep the template source constant and pass user input as a context variable:

```python
return render_template_string("Hello {{ name }}", name=name)
```

**Controlled proof:** the tests compare arithmetic evaluation on the vulnerable route with literal rendering on the fixed route. No filesystem or command execution is demonstrated.

Read the full [SSTI investigation](02-jinja2-ssti.md).

## Investigation 03 — Langflow CVE-2026-93674

Static source/advisory investigation worksheet. Affected and fixed versions remain subject to exact vendor-advisory and upstream-patch verification. No remote exploit implementation is included.

Read the [Langflow investigation](03-langflow-cve-2026-93674.md).

## Investigation 04 — AWS Bedrock AgentCore CVE-2026-12530 and CVE-2026-16796

Static patch-analysis worksheet. Vendor-specific implementation claims must be supported by the exact advisory or patch. No live command execution or exploit payloads are included.

Read the [AgentCore investigation](04-agentcore-cves.md).

## Automated verification

GitHub Actions runs the controlled test suite on pushes to `main` and pull requests targeting `main`. Each run is intended to publish:

- verbose test output;
- a JUnit XML test report;
- a JSON evidence manifest with commit/run metadata and SHA-256 hashes;
- a downloadable evidence artifact.

See the [Investigation verification workflow](../.github/workflows/investigation-verification.yml) and the repository's **Actions** tab for run status and evidence.

## Evidence and claim discipline

- A passing test proves only the behaviour exercised by that test.
- Local lab demonstrations are not evidence that a third-party deployment is vulnerable.
- Static CVE analysis is not a reproduced exploit.
- AI-generated analysis, if added later, must be labelled as interpretation and linked to underlying source evidence.
- The deliberately vulnerable routes are for isolated local research only and must never be exposed to untrusted networks.
