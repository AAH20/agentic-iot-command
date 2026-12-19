# AWS Marketplace — ready-to-paste listing fields: Agentic IoT Command

Use with `AWS_MARKETPLACE_LISTING.md` (dossier). Counts shown are against AWS Partner Central limits.
NOTE: dossier §8 — private-offer / design-partner path only until production readiness gates pass.

## Title

Agentic IoT Command — Governed Infrastructure Operations Control Center

## Short description (615 / 1,000 chars)

Agentic IoT Command is a governed control center for infrastructure operations. Agents and MCP clients observe through read-only adapters, propose typed plans, and must pass policy gates plus explicit human authorization before anything moves. Approvals are signed (Ed25519 grants), worker boundaries use mTLS, and every step lands in a hash-chained evidence ledger. Execution is disabled by default: the system fails closed until a narrow, independently validated mutation path is enabled. Built for data-center, virtualization, Kubernetes and cloud operations that need agent autonomy without giving away control.

## Product highlights (3 × ≤500 chars)

1. Fail-closed by default — execution is disabled until a narrow, independently validated mutation path is enabled; agents observe through read-only adapters and must pass deny-by-default policy plus explicit human authorization.

2. Signed approvals and hash-chained evidence — approvals are Ed25519-signed grants binding the authorization mode and evidence digest; every step is written to a tenant-scoped, replayable evidence ledger.

3. Hardened worker boundary — certificate-scoped mTLS worker API, one-shot permits, fenced leases, and a skill supply-chain gate that treats third-party agent skills as untrusted input.

## Long description (≤5,000 chars)

## What Agentic IoT Command is
Agentic IoT Command is a governed command center for infrastructure operations: observe first, plan with evidence, require policy and human authorization, and keep execution explicitly disabled until independently validated. It is an early-stage source prototype — non-executing by default; no worker is deployed.

## Core capabilities
- **Deny-by-default policy core** — local policy evaluation with a simulated approval lifecycle; agent tool-call authorization, workload identity evaluation, session open/close, break-glass evaluation.
- **Typed plans and durable workflows** — plan records, plan evaluations, task-bound approval queueing, fenced lease state.
- **Signed approval contract** — Ed25519 grant issuance and verification (execution-grant v2) binding authorization mode and evidence digests; confined Unix-socket signer with a dedicated non-root identity.
- **Worker boundary** — certificate-scoped mTLS worker API, one-shot permit consumer, runner-receipt signing, and a narrow VirtualBox demo-metadata mutation adapter (fixed UUID-scoped plan, exact pre/postconditions).
- **Hash-chained evidence ledger** — every step recorded, replayable, tenant-scoped.
- **Read-only inventory and connectors** — asset graph, integration catalog, allowlisted read-only REST/OpenAPI/MCP/Redfish probes.
- **Skill supply-chain gate** — third-party agent skills treated as untrusted input (NVIDIA SkillSpector scans before install/upgrade and in CI), with runtime isolation policy.
- **Tenant-scoped PostgreSQL** with forced RLS when `A2Z_DATABASE_URL` is set; in-memory state otherwise.
- **Operator console UI** — served at `/` by the loopback API (127.0.0.1:8794); `GET /healthz`, `GET /readyz`, `/v1/*`.

## Safety boundary
The published implementation is non-executing by default. No worker is deployed and no live infrastructure control is enabled. Provider mutation adapters, JIT credential brokers and production access remain implementation targets.

## Deployment
Loopback-only deployment: systemd service/socket units (worker API, grant signer, postcondition API) plus staged installers. `GET /readyz` returns 503 in in-memory mode; it requires PostgreSQL connectivity, core schema and forced RLS. No Dockerfile or Helm chart ships in the repository.

## Pricing (proposal — private offers only)
- **Design-partner pilot** — fixed-fee, quote via private offer: deployment, onboarding and joint validation of one narrow workflow.
- **Professional** — $2,999/month or $29,990/year: managed control plane, single tenant.
- **Enterprise** — $9,999/month or $99,990/year: multi-tenant, premium connectors, assurance engine, board reporting, support portal.
Annual = 10× monthly. Billing via AWS Marketplace private offer / contract pricing. Refunds within 14 days via aah@a2zsoc.com.

## Prerequisites
Python ≥3.11 (stdlib-only core); optional PostgreSQL via `psycopg[binary]==3.3.6`, `psycopg_pool==3.3.3`; `A2Z_DATABASE_URL` set for PostgreSQL/RLS mode; systemd on Linux for the worker/grant units.

## Evaluation path
Local synthetic walkthrough documented in `README.md`; architecture in `ARCHITECTURE_HANDOFF.md`; threat model in `THREAT_MODEL.md`; governance in `GOVERNANCE.md`; API in `docs/LOCAL_API.md`; integrations in `docs/LOCAL_INTEGRATIONS.md`.

## Support and SLAs
Email support at aah@a2zsoc.com; first response within 1 business day for Professional, 2 business hours for Enterprise. Escalation: email aah@a2zsoc.com with subject "ESCALATION — <account>".

## Start a design-partner pilot
Email aah@a2zsoc.com to scope a design-partner pilot of one narrow, read-only or simulated workflow.

## Support details (≤2,000 chars)

Email support at aah@a2zsoc.com. Professional: first response within 1 business day. Enterprise: first response within 2 business hours, named support. Escalation path: email aah@a2zsoc.com with subject "ESCALATION — <account>". For refunds or billing questions about your AWS Marketplace subscription, contact AWS Marketplace Customer Support.

## Pricing dimensions (private offer path — illustrative)
| Dimension API name | Display name | Monthly | Annual (12-month) |
|---|---|---|---|
| `iot_pro` | Professional | $2,999 | $29,990 |
| `iot_enterprise` | Enterprise | $9,999 | $99,990 |

Design-partner pilot: fixed-fee, quoted via private offer (no public dimension).
