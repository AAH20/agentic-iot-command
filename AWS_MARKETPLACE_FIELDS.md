# AWS Marketplace — ready-to-paste listing fields: Agentic IoT Command

Use with `AWS_MARKETPLACE_LISTING.md` (dossier). Counts shown are against AWS Partner Central limits.
NOTE: dossier §8 — private-offer / design-partner path only until production readiness gates pass.

## Title

Agentic IoT Command — Governed Infrastructure Operations Control Center

## Short description (615 / 1,000 chars)

Agentic IoT Command is a governed control center for infrastructure operations. Agents and MCP clients observe through read-only adapters, propose typed plans, and must pass policy gates plus explicit human authorization before anything moves. Approvals are signed (Ed25519 grants), worker boundaries use mTLS, and every step lands in a hash-chained evidence ledger. Execution is disabled by default: the system fails closed until a narrow, independently validated mutation path is enabled. Built for data-center, virtualization, Kubernetes and cloud operations that need agent autonomy without giving away control.

## Product highlights (3 × ≤500 chars)

1. Approve-first automation — where agents usually act first and log later, every tool call is blocked until policy and a person say yes; 246 tests cover the gate (>1M decisions/s measured).

2. Evidence that verifies itself — instead of screenshots and spreadsheets, every step is SHA-256 hash-chained so a reviewer can re-verify 20,000 records in one pass (~38,000 appends/s measured).

3. Least-privilege execution — instead of handing agents wide credentials, one-shot permits and fenced leases tie each action to one approved scope; forced row-level security isolates tenants across 33 PostgreSQL tables.

## Long description (4981 / 5,000 chars)

## From agent suggestion to approved action

Agentic IoT Command gives data-center, virtualization, Kubernetes and cloud operations teams a controlled way to let AI agents observe and propose infrastructure changes without handing over control. Agents and MCP clients read through allowlisted, read-only adapters, propose typed plans, and must clear deny-by-default policy plus explicit human authorization before anything can move. Approvals are Ed25519-signed grants, the worker boundary is certificate-scoped mTLS, and every step lands in a hash-chained evidence ledger. Execution is disabled by default, so the system fails closed.

## Outcomes you can measure

**Nothing runs without a recorded decision.** Every agent tool call, workload identity, session and break-glass request gets an explicit policy answer before it can advance. In our benchmark a single process answered over 1.1 million decisions per second, and 246 unit tests cover the policy, grant and ledger paths.

**Approvals you can prove.** Each approval is an Ed25519-signed grant binding the authorization mode and evidence digest. Every step is SHA-256 hash-chained into a tenant-scoped, replayable ledger: the benchmark wrote about 38,000 chained records per second and verified a 20,000-record chain.

**Contained execution.** The worker API is certificate-scoped mTLS with one-shot permits and fenced leases. A fixed VirtualBox demo-metadata adapter enforces exact preconditions and postconditions, and third-party agent skills are scanned with NVIDIA SkillSpector before install, before upgrade and in CI.

**Read-only visibility first.** Inventory and connectors use allowlisted read-only REST, OpenAPI, MCP and Redfish probes, so a team can see an estate before granting change rights. Tenant-scoped PostgreSQL holds 33 tables with forced row-level security when A2Z_DATABASE_URL is set; the operator console runs on 127.0.0.1:8794. Reproduce: PYTHONPATH=src python3 scripts/benchmark_local.py (20,000 iterations, laptop CPU; results vary).

## Who it is for

Platform and SRE teams running data-center, virtualization, Kubernetes or cloud estates that want AI agents to help without granting unattended change rights. A typical first workflow is a read-only fleet audit: inventory hosts, propose a plan, require human approval, keep the evidence chain.

## Scope and safety boundary

The published implementation is non-executing by default: no worker is deployed and no live infrastructure control is enabled. Provider mutation adapters, JIT credential brokers and production access remain implementation targets needing independent validation.

## Pricing and plan boundaries

- **Professional — $2,999/month or $29,990/year:** managed control plane for a single tenant. Right-sized for one estate and one operating team validating a narrow workflow.
- **Enterprise — $9,999/month or $99,990/year:** multi-tenant, premium connectors, assurance engine, board reporting and support portal. Right-sized for groups running several estates or tenants.
- Contracts run 1 or 12 months (annual = 10× monthly) through AWS Marketplace contract pricing; refunds within 14 days via aah@a2zsoc.com. A fixed-fee design-partner pilot is quoted by private offer.

## Deployment steps and time to value

1. Clone the public repository and run the unit suite (PYTHONPATH=src python3 -m unittest discover -s tests/unit) — about 5 minutes.
2. Start the loopback API and operator console on 127.0.0.1:8794 and walk the synthetic demo — under 30 minutes end to end.
3. Set A2Z_DATABASE_URL to enable the 33-table PostgreSQL schema with forced RLS.
4. Install the systemd service and socket units (worker API, grant signer, postcondition API) on a Linux host.
5. Connect read-only adapters and validate one narrow workflow with your team.

Time-to-value estimate: one day for the local walkthrough, and 2–4 weeks for a design-partner pilot of one workflow.

## Evaluation path and downloadable artifacts

README.md, ARCHITECTURE_HANDOFF.md, THREAT_MODEL.md, GOVERNANCE.md, docs/LOCAL_API.md, docs/LOCAL_INTEGRATIONS.md, scripts/benchmark_local.py, and docs/listing-assets/ (five published screenshots).

## Partners and verifiable signals

Apex Growth Systems LLC (Arizona, USA) is an NVIDIA Inception member and an AWS Activate portfolio company. Listed on AWS Marketplace as Software → SaaS (prod-rjgxqy3agu27u). The source is public at github.com/AAH20/agentic-iot-command (AGPL-3.0, tags v0.1.0 and v0.2.0, 21 commits) with 246 unit tests. No customer deployments are claimed.

## Support and SLAs

Email support at aah@a2zsoc.com. Professional: first response within 1 business day. Enterprise: first response within 2 business hours, named support. Escalation: email aah@a2zsoc.com with subject "ESCALATION — <account>".

## Start a design-partner pilot

Book a scoping call at https://a2zsoc.com/consultation?source=aws-marketplace-iot or email aah@a2zsoc.com to scope one narrow, read-only or simulated workflow.

## From agent suggestion to approved action

Agentic IoT Command gives data-center, virtualization, Kubernetes and cloud operations teams a controlled way to let AI agents observe and propose infrastructure changes without handing over control. Agents and MCP clients read through allowlisted, read-only adapters, propose typed plans, and must clear deny-by-default policy plus explicit human authorization before anything can move. Approvals are Ed25519-signed grants, the worker boundary is certificate-scoped mTLS, and every step lands in a hash-chained evidence ledger. Execution is disabled by default, so the system fails closed until a narrow, independently validated mutation path is enabled.

## Core capabilities

**Policy and approval.** The deny-by-default policy core evaluates every agent tool call, workload identity, session and break-glass request locally; 246 unit tests cover the policy, grant and ledger paths. Typed plans carry SHA-256 plan digests, evaluation records, task-bound approval queueing and fenced leases. Ed25519 execution grants (v2) bind the authorization mode and evidence digest, and the signing key lives in a confined Unix-socket signer.

**Worker boundary and evidence.** The worker API is certificate-scoped mTLS with a one-shot permit consumer, runner-receipt signing and one fixed VirtualBox demo-metadata adapter with exact preconditions and postconditions. Every step is recorded in a tenant-scoped, replayable ledger with SHA-256 hash chaining.

**Read-only connections.** An asset graph, integration catalog and allowlisted read-only REST, OpenAPI, MCP and Redfish probes feed the planners. Third-party agent skills are treated as untrusted input and scanned with NVIDIA SkillSpector before install, before upgrade and in CI.

**Platform.** Tenant-scoped PostgreSQL holds 33 tables with forced row-level security when A2Z_DATABASE_URL is set; in-memory state otherwise. The operator console is served at / by the loopback API on 127.0.0.1:8794, with /healthz, /readyz and /v1/*.

## Who it is for

Platform, SRE and infrastructure-operations teams running data-center, virtualization, Kubernetes or cloud estates that want AI agents to help without granting unattended change rights. A typical first workflow is a read-only fleet audit: inventory a set of hosts, propose a plan, require human approval,.

## Scope and safety boundary

The published implementation is non-executing by default. No worker is deployed and no live infrastructure control is enabled. Provider mutation adapters, JIT credential brokers and production access remain implementation targets and need independent validation first.

## Pricing and plan boundaries

- **Professional — $2,999/month or $29,990/year:** managed control plane for a single tenant. Right-sized for one estate and one operating team validating a narrow workflow.
- **Enterprise — $9,999/month or $99,990/year:** multi-tenant, premium connectors, assurance engine, board reporting and support portal. Right-sized for groups running several estates or tenants.
- Contracts run 1 or 12 months (annual = 10× monthly) through AWS Marketplace contract pricing; refunds within 14 days via aah@a2zsoc.com. A fixed-fee design-partner pilot is quoted by private offer.

## Deployment steps and time to value

1. Clone the public repository and run the unit suite (PYTHONPATH=src python3 -m unittest discover -s tests/unit) — about 5 minutes.
2. Start the loopback API and operator console on 127.0.0.1:8794 and walk the synthetic demo — under 30 minutes end to end.
3. Set A2Z_DATABASE_URL to enable the 33-table PostgreSQL schema with forced RLS.
4. Install the systemd service and socket units (worker API, grant signer, postcondition API) on a Linux host.
5. Connect read-only adapters and validate one narrow workflow with your team.

Time-to-value estimate: one day for the local walkthrough, and 2–4 weeks for a design-partner pilot of one workflow.

## Evaluation path and downloadable artifacts

README.md, ARCHITECTURE_HANDOFF.md, THREAT_MODEL.md, GOVERNANCE.md, docs/LOCAL_API.md, docs/LOCAL_INTEGRATIONS.md and docs/listing-assets/ (five published screenshots).

## Company background and validation

Built by Apex Growth Systems LLC (Arizona, USA), an NVIDIA Inception member and AWS Activate portfolio company. The source is open under AGPL-3.0 and the repository carries 246 unit tests. No customer deployments are claimed.

## Support and SLAs

Email support at aah@a2zsoc.com. Professional: first response within 1 business day. Enterprise: first response within 2 business hours, named support. Escalation: email aah@a2zsoc.com with subject "ESCALATION — <account>". For refunds or billing questions about your AWS Marketplace subscription, contact AWS Marketplace Customer Support.

## Start a design-partner pilot

Book a scoping call at https://a2zsoc.com/consultation?source=aws-marketplace-iot or email aah@a2zsoc.com to scope one narrow, read-only or simulated workflow.

## Support details (≤2,000 chars)

Email support at aah@a2zsoc.com. Professional: first response within 1 business day. Enterprise: first response within 2 business hours, named support. Escalation path: email aah@a2zsoc.com with subject "ESCALATION — <account>". For refunds or billing questions about your AWS Marketplace subscription, contact AWS Marketplace Customer Support.

## Pricing dimensions (private offer path — illustrative)
| Dimension API name | Display name | Monthly | Annual (12-month) |
|---|---|---|---|
| `iot_pro` | Professional | $2,999 | $29,990 |
| `iot_enterprise` | Enterprise | $9,999 | $99,990 |

Design-partner pilot: fixed-fee, quoted via private offer (no public dimension).
