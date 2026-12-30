# Hourglass

[![CI](https://github.com/LittleJeter/hourglass/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/hourglass/actions/workflows/ci.yml)

**Just-in-Time (JIT) cloud privilege broker and temporal SOC drift monitor — brokers dual-control time-boxed AWS access leases, reconciles CloudTrail API calls against active lease windows and scopes, and invalidates lingering STS tokens when sessions drift out of bounds.**

Static IAM analyzers tell you who *could* escalate privileges, and SIEMs alert on noisy IAM mutations—but neither tells a SOC analyst whether a `kms:Decrypt` or `rds:CreateDBSnapshot` call at `15:23 UTC` was covered by an approved 60-minute incident lease or executed **23 minutes after that lease expired**. **Hourglass** closes the temporal privilege gap:

- **Brokers dual-control, scope-pinned JIT leases & SEV-1 break-glass overrides.** Engineers request time-boxed access (`15m`–`4h`) tied to an incident or change ticket (`INC-*` / `CHG-*`), explicit IAM action patterns, resource ARNs, and optional source CIDRs (plus co-signed `+15m` extensions). Approvers cannot self-approve Tier-0 leases; `SEV-1` emergency break-glass overrides cap TTL at `15m`, inject explicit anti-tampering `Deny` guardrails into the **AWS `sts:AssumeRole` Session Policy JSON**, and enforce mandatory dual-control post-incident retro-audit.
- **Records per-pass Flight Recorders & right-sizes unused scope.** Every boarding pass logs chronological CloudTrail calls, observed source IPs, and **Granted vs. Actually Invoked** action patterns to flag over-scoped or unused break-glass passes, paired with **Identity Temporal Trust Profiles** for co-signer due diligence.
- **Reconciles every privileged CloudTrail call into 7 deterministic states (with delivery-lag & clock-skew grace).** Grades events by AWS `eventTime` (recording `ingested_at` delivery lag separately so S3/EventBridge batch delay never causes false alerts) into `COVERED_BY_LEASE`, `BOUNDARY_CLOCK_SKEW` (sub-60s post-expiry grace on unrevoked leases — logged, non-paging), `POST_EXPIRY_DRIFT` (lingering STS token after lease expiry or early revocation), `PRE_ACTIVATION_CALL`, `SCOPE_VIOLATION` (valid window, unauthorized action/ARN), `CONTEXT_DRIFT` (unapproved IP/CIDR or missing MFA), or `UNAPPROVED_SHADOW_ADMIN` (zero JIT lease on record).
- **Maintains a tamper-evident SHA-256 hash-chained audit ledger & signed ChatOps/SOAR webhooks.** Every lease lifecycle transition appends a cryptographically linked block (`SHA256(seq|prev_hash|lease_id|action|actor|recorded_at|scope_digest|note)`) verifiable via `/api/v1/audit/verify`, and emits replay-protected `HMAC-SHA256` (`v0:<timestamp>:<raw_body>`, 300s window) Slack Block Kit and PagerDuty/SOAR webhook payloads.
- **Evaluates 10 Temporal Detection-as-Code YAML rules.** Ships 10 MITRE ATT&CK-mapped rules (`HG-DET-001`..`HG-DET-010`) with positive/negative test fixtures, Sigma transpilation, and an anti-forensic invariant (`cloudtrail:StopLogging` / `DeleteTrail` alerts even under an active administrative lease).
- **Slams shut active or lingering sessions.** Emergency revocation cuts off lease validity immediately, mints an exact **`AWSRevokeOlderSessions`** (`DateLessThan` `aws:TokenIssueTime`) inline IAM policy to invalidate pre-existing STS tokens, and leaves triggered SOC alerts open for human disposition.
- **Tracks Zero-Standing-Privilege (ZSP) migration with trust & Terraform diffs.** Audits roles across the environment to surface standing human assignments that can still bypass the JIT broker, generating Before/After `AssumeRolePolicyDocument` JSON and Terraform HCL to convert roles to broker-only ZSP.

---

## Invariants enforced in code

| Invariant | How it's enforced |
|---|---|
| **Deterministic temporal & scope engine** | Timestamp window matching, `ipaddress` CIDR checks, wildcard action/ARN intersection, session policy generation, and YAML detection evaluation run deterministically with zero LLM dependency. |
| **Dual-control separation of duties** | `approve_lease` rejects `approver == requester` on Tier-0 / production roles (`ValueError` enforced at domain & API layers). |
| **Missing telemetry never fakes assurance** | CloudTrail records lacking `mfaAuthenticated` or network CIDR fields are flagged `unverified_context` rather than assumed MFA-verified. |
| **Revocation never auto-closes alerts** | `revoke_lease` invalidates future calls and generates `AWSRevokeOlderSessions`, while existing `ViolationAlert` records remain `open` until an analyst dispositions them. |
| **Anti-forensic tampering cannot be whitelisted** | `HG-DET-010` triggers on audit-disabling actions (`StopLogging`, `DeleteTrail`, `DeleteDetector`) regardless of lease status. |
| **Tamper-evident SHA-256 hash-chained ledger** | Every lease lifecycle event is linked to `prev_hash` (`audit_chain.py`); out-of-band SQLite row mutation or deletion fails `/api/v1/audit/verify` at the exact tampered sequence number. |
| **CloudTrail delivery lag vs. clock-skew grace** | Reconciliation evaluates AWS `eventTime` separately from `ingested_at` lag and grants a 60s `BOUNDARY_CLOCK_SKEW` grace window only on unrevoked, in-scope calls. |
| **Replay-protected HMAC-SHA256 webhooks** | Slack ChatOps and SOAR payloads sign `v0:<unix_timestamp>:<raw_body>` into `X-Hourglass-Signature-256` with `hmac.compare_digest` and a `300s` replay window. |

---

## Architecture

```mermaid
flowchart LR
    REQ["JIT Lease Requests\n(Role · TTL · Ticket · Action/ARN Scope)"] --> BROKER["Dual-Control Lease Broker &\nSTS Session Policy Synthesizer"]
    CT["AWS CloudTrail Telemetry\n(eventTime vs ingested_at · 4 Scenarios)"] --> RECON["7-State Temporal, Skew &\nScope Reconciler"]
    BROKER --> CHAIN["SHA-256 Hash-Chained\nAudit Ledger & HMAC Webhooks"]
    BROKER --> RECON --> DAC["10 YAML Temporal Rules\n(HG-DET-001..010 + Sigma)"]
    BROKER --> REVOKE["Kill-Switch Revoker &\nAWSRevokeOlderSessions"]
    DAC & BROKER & REVOKE & CHAIN <--> UI["300° Chronometer Dial + Boarding-Pass UI\n(React 19 · TypeScript · ⌘K)"]
```

---

## Quickstart (Docker Compose — Isolated)

```bash
docker compose up --build
```

- **Hourglass Console:** http://localhost:3020
- **OpenAPI Docs:** http://localhost:8020/docs

### Local Development & Verification

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m app.detections.validate_rules
pytest -v
ruff check app tests
```

---

## What has not been exercised

- **Live AWS IAM Identity Center / STS API mutation:** Hourglass synthesizes exact `sts:AssumeRole` session policies, `AWSRevokeOlderSessions` inline policies, and AWS CLI commands locally rather than mutating a live AWS account.
- **Cross-account STS `AssumeRole` chaining across multiple org accounts:** Lease reconciliation currently matches `(principal, role_arn)` within a single normalized account/role namespace.
- **IdP WebAuthn hardware assertion verification:** Approval actions model dual-control identity separation locally without an external OIDC/WebAuthn step-up token exchange.
