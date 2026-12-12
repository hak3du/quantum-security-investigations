# 02 — Jinja2 server-side template injection

## Finding
SSTI occurs when untrusted input is interpreted as template source rather than ordinary data.

## Lab proof
The vulnerable route concatenates a query parameter into a string passed to `render_template_string`. The proof expression is arithmetic only: `{{7*7}}`. The fixed route uses a constant template and passes the input as a context variable.

## Impact
Template evaluation may expose application data or enable more serious server-side effects depending on engine configuration, available objects, and process privileges. This lab does not demonstrate filesystem or command access.

## Remediation
Keep templates static and pass untrusted values through the template context. Apply contextual output encoding and avoid building template source from user input.

## Verification
Run `pytest -q -p no:cacheprovider`. The vulnerable route renders `49`; the fixed route returns the expression literally.

## Scope limitation
Only a harmless arithmetic expression is used. No payload escalation is included.
