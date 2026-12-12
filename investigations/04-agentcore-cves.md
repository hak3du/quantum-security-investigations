# 04 — AWS Bedrock AgentCore CVE-2026-12530 and CVE-2026-16796

## Research status
This is a static patch-analysis exercise. Do not run command-injection payloads against a live service.

## CVE-2026-12530
AWS advisory reporting identifies a newline-handling weakness in package-install command validation and a fix in AgentCore version 1.6.1. Verify the affected-version range and exact package path against the current AWS bulletin before publication.

## CVE-2026-16796
AWS advisory reporting identifies an additional package-install validation issue, with a fix reported in version 1.18.1. Confirm the affected range and release details against the vendor bulletin.

## Patch-analysis questions
- How is the package-install command constructed?
- Which characters and argument forms are accepted or rejected?
- Is validation performed on a parsed argument structure or by filtering a raw string?
- Does the patch use shell-safe argument handling such as `shlex.quote`?
- Is the extras/dependency allowlist explicit and restrictive?
- What regression tests demonstrate that the bypass is closed?

## Safe method
Diff the vendor's vulnerable and fixed source versions. Trace validation and command construction without executing the command. Capture source URLs, commit IDs, package versions, and test names.

## Publication gate
Do not claim that a particular implementation detail is vendor-confirmed until the exact patch or advisory supports it. No executable payloads are included here.
