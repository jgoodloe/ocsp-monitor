# Accepted security findings

This is the authoritative register of static-analysis findings that have been
**reviewed and accepted** — either as false positives or as deliberate,
low-risk design choices. Each entry explains *why* the finding is not being
fixed now and what (if anything) would make us revisit it.

Why this file exists: the suppressions in the code (`# nosec`, `# nosemgrep`)
silence a finding but don't explain it. This register is the explanation, so a
future reader or auditor doesn't have to re-litigate a decision that was already
made deliberately.

## How this works

- **Suppression lives at the call site.** Bandit findings are suppressed with
  `# nosec <ID>`; Semgrep findings with `# nosemgrep` (bare `# nosemgrep`
  precedes `# nosec <ID>` on the same line so both tools parse cleanly).
- **Scope is narrow.** Only the specific lines listed below are suppressed.
  Any *new* finding anywhere else still blocks (Bandit) or surfaces
  (Semgrep log / CodeQL Security tab) as normal.
- **Each entry is mirrored by a GitHub issue** labeled `accepted-risk` for
  visibility in the tracker.
- **Reviewed every release.** When cutting a release, confirm each entry's
  rationale still holds and its line reference is still accurate.

## Tooling that produced these

| Tool | Role | Blocks? |
|------|------|---------|
| Bandit | SAST of our Python (`sast` job) | **Yes** — medium+ severity/confidence |
| Semgrep (`p/python`, `p/flask`, `p/secrets`) | SAST, advisory (`sast` job log) | No |
| CodeQL default setup (Python + Actions) | Dataflow SAST → Security tab | No (unless required in branch protection) |
| pip-audit | Dependency CVEs (`security` job) | **Yes** |
| Secret scanning | Committed credentials | n/a |

## Register

Line numbers are accurate as of commit `41dbba6`; use the symbol/context column
if lines have since shifted.

### SEC-ACCEPT-001 — SHA-1 in OCSP CertID
- **Tool / rule:** Bandit `B303`; Semgrep `insecure-hash-algorithm-sha1`
- **Location:** `app/app.py:813` — OCSP request builder, `hashes.SHA1()`
- **Classification:** Accepted (by design) + possible future enhancement
- **Rationale:** RFC 6960 defines the `CertID` hash (over the issuer name and
  issuer public key) as an **identifier** telling the responder which
  certificate is being queried. It is not a signature or integrity primitive,
  and SHA-1 is the interoperable default responders expect.
- **Possible future action:** optionally support SHA-256 `CertID`s for
  responders that accept them, keeping SHA-1 as the default.
- **Revisit trigger:** a monitored responder begins requiring SHA-256 `CertID`s.
- **Issue:** #31

### SEC-ACCEPT-002 — Dev server binds 0.0.0.0
- **Tool / rule:** Bandit `B104`; Semgrep `avoid_app_run_with_bad_host`
- **Location:** `app/app.py:1949` — `app.run(host="0.0.0.0")` inside
  `if __name__ == "__main__"`
- **Classification:** Accepted (by design)
- **Rationale:** runs only when the module is executed directly for local
  development. Production serves via **gunicorn** (see Dockerfile/entrypoint),
  so this bind never applies in production.
- **Optional hardening:** bind `127.0.0.1` for local dev.
- **Revisit trigger:** the `__main__` entrypoint is ever used to serve traffic
  externally.
- **Issue:** #32

### SEC-ACCEPT-003 — B608 on parameterized UPDATE (false positive)
- **Tool / rule:** Bandit `B608`
- **Location:** `app/app.py:1762` — `update_history_comment()`
- **Classification:** False positive (no action required)
- **Rationale:** the interpolated `SET` fragments are **hardcoded column names**
  (`comment=?`, `excluded=?`); every value is a **bound parameter**. There is no
  user-controlled SQL. (Does not even fire at the gate threshold of medium
  severity/confidence.)
- **Revisit trigger:** none — recorded for traceability so it is not re-flagged.
- **Issue:** #33
