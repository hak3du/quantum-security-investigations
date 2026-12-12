# 02 — Jinja2 server-side template injection

## Finding

SSTI occurs when untrusted input is interpreted as template source rather than ordinary data.

## Vulnerable implementation

The intentionally vulnerable Flask route concatenates a query parameter into a string passed to `render_template_string`:

```python
return render_template_string("Hello " + name)
```

The harmless proof expression is arithmetic only: `{{7*7}}`. In the isolated lab, the template engine evaluates it.

## Two safe implementations in this repository

This repository demonstrates two distinct safe implementations; they should not be conflated:

1. **Default Flask application route:** `/fixed/ssti` uses constant template source and passes the user value as a context variable:

   ```python
   return render_template_string("Hello {{ name }}", name=name)
   ```

   The template source is not constructed from user input, so the arithmetic expression is rendered as data rather than evaluated as template instructions.

2. **Bounded remediation-pipeline target:** the reviewed `PY-SSTI-001` transformation removes dynamic template rendering from the training target and returns an HTML-escaped greeting:

   ```python
   return "Hello " + html.escape(name)
   ```

   This is the transformation reported and verified by the remediation pipeline. It applies only to the exact bundled training fixture.

## Impact

Template evaluation may expose application data or enable more serious server-side effects depending on engine configuration, available objects, and process privileges. This lab demonstrates only harmless arithmetic evaluation; it does not demonstrate filesystem or command access.

## Verification

Run `python -m remediation.pipeline` from the repository root to apply the bounded transformation and execute the regression suite. The tests verify that the vulnerable expression is evaluated in the isolated fixture and that the remediated behaviour treats input as data.

The Flask application is remediated by default. Vulnerable routes are registered only when `ENABLE_VULNERABLE_LABS=1` is explicitly set; never enable them on a network-accessible system.

## Scope limitation

This is a controlled demonstration, not a general-purpose SSTI scanner or arbitrary-code remediation tool. No payload escalation is included.
