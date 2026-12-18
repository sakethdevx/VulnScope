# Security policy

VulnScope is a research tool whose safety properties matter: it is designed so that it cannot test an
unauthorised target, submit a report on its own, or advance a finding without evidence and human verification.
Weaknesses in those properties are security vulnerabilities even if no data is exposed.

## Status

VulnScope is **pre-release (Phase 0)** and the repository is currently **private**. There are no supported releases yet.

## Reporting a vulnerability in VulnScope

> **ACTION REQUIRED (maintainer): the private reporting channel has not been decided.**
> No contact address is listed because none has been chosen. Do not rely on this file as a working
> reporting channel until the placeholder below is replaced.
>
> Contact: `TO BE PROVIDED BY THE MAINTAINER`
> (Options to decide: a dedicated security mailbox, or GitHub private vulnerability reporting once the repository is public.)

Until a channel exists, contact the maintainer directly through the GitHub account that owns the repository, and **do not open a public
issue or pull request describing the vulnerability.**

Please include: what you found, the affected module or commit, steps to reproduce, and the impact you expect. Do not include real
credentials, third-party data, or unpublished vulnerabilities in other software.

## What counts as a vulnerability in VulnScope

Examples, in rough order of severity:

- Any path that lets the tool reach or analyse a target without a valid, unexpired scope manifest (ScopeGuard bypass, redirect or DNS escape, path traversal in manifest handling).
- Any path that submits or sends a report automatically.
- Any path that advances a finding past evidence or human-verification gates, or lets an automated or AI actor act as a human verifier.
- Execution of untrusted repository content on the host, or command injection through repository data (file names, branch names, commit messages, advisory text).
- Prompt injection that causes the tool to change state, call tools, or leak data.
- Leakage of secrets, unpublished findings, or evidence (including via logs, prompts or git).
- Recognition scores or organisation data influencing scope, scanning or target selection.

## Out of scope

- Vulnerabilities in third-party software that VulnScope analyses (report those to the affected organisation under *its* policy, after authorisation and verification).
- Issues requiring a malicious maintainer or a compromised local machine.

## What to expect

These targets are **proposals pending the maintainer's confirmation**:

- Acknowledgement within a few days; fix timeline depends on severity.
- Reporters are credited unless they prefer otherwise.

## Information still needed from the maintainer

| Item | Status |
|---|---|
| Private security contact (email or GitHub private reporting) | **Not provided** |
| Response-time commitments | **Not confirmed** |
| Recognition/credit wording | **Not confirmed** |
| Supported versions policy | None until the first release |
