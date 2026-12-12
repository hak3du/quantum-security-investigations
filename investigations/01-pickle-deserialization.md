# 01 — Insecure Python pickle deserialization

## Finding
Python's pickle format is an object reconstruction protocol, not a safe interchange format for untrusted input. Deserialization can invoke callables encoded in the stream.

## Lab proof
The local Flask route `POST /vuln/pickle` calls `pickle.loads` on a supplied Base64 payload. The pytest proof uses a deliberately constrained reducer that creates a marker file only inside pytest's temporary directory. It does not access the network, credentials, or arbitrary host paths.

## Impact
If an application deserializes attacker-controlled pickle data, the deserialization process may execute attacker-selected Python callables with the application's privileges.

## Remediation
Do not deserialize untrusted pickle data. Use a data-only format such as JSON with explicit schema and type validation. If object serialization is required internally, enforce a trusted, authenticated boundary and do not treat signing alone as a substitute for safe design.

## Verification
Run `pytest -q -p no:cacheprovider`. The vulnerable test proves the marker side effect; fixed-endpoint tests prove JSON validation and absence of the marker side effect.

## Scope limitation
This is a local educational demonstration, not a test against a deployed service.
