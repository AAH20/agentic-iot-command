# AWS Marketplace Listing — Agentic IoT Command (Agentic_IoT_Command)

**Product:** Agentic IoT Command — governed infrastructure operations control center  
**Seller:** Apex Growth Systems LLC (Arizona, ACC 25121151; EIN 61-2391219)  
**Offering type:** SaaS — **private offer / design-partner only**; public listing gated on production readiness (see §8) + self-hosted source deployment  
**Category:** Infrastructure → Cloud Operations / AIOps (alternate: Internet of Things)  
**Sub-category:** Agent governance, infrastructure operations, approval workflows, evidence & audit  
**Region:** Global; primary GTM MENA + emerging markets  
**Source:** https://github.com/AAH20/agentic-iot-command (AGPL-3.0, tag `v0.2.0`) · Commercial terms: `LICENSE-COMMERCIAL.md`  
**Package:** `a2z-control-plane-core` `0.1.0` (Python ≥ 3.11)

---

## 1. Product Description

### Short description (≤ 100 words)

Agentic IoT Command is a governed control center for infrastructure operations. Agents and MCP clients observe through read-only adapters, propose typed plans, and must pass policy gates plus explicit human authorization before anything moves. Approvals are signed (Ed25519 grants), worker boundaries use mTLS, and every step lands in a hash-chained evidence ledger. Execution is disabled by default: the system fails closed until a narrow, independently validated mutation path is enabled. Built for data-center, virtualization, Kubernetes and cloud operations that need agent autonomy without giving away control.

### Long description

Agentic IoT Command is a governed command center for infrastructure operations: observe first, plan with evidence, require policy and human authorization, and keep execution explicitly disabled until independently validated.

**Core capabilities (as implemented in the source prototype)**
- **Deny-by-default policy core** — local policy evaluation with a simulated approval lifecycle; agent tool-call authorization, workload identity evaluation, session open/close, break-glass evaluation.
- **Typed plans and durable workflows** — plan records, plan evaluations, task-bound approval queueing, fenced lease state.
- **Signed approval contract** — Ed25519 grant issuance and verification (execution-grant v2) binding authorization mode and evidence digests; confined Unix-socket signer with a dedicated non-root identity.
- **Worker boundary** — certificate-scoped mTLS worker API, one-shot permit consumer, runner-receipt signing, plus a narrow VirtualBox demo-metadata mutation adapter (fixed UUID-scoped plan, exact pre/postconditions).
- **Hash-chained evidence ledger** — every step recorded, replayable, tenant-scoped.
- **Read-only inventory and connectors** — asset graph, integration catalog, allowlisted read-only REST/OpenAPI/MCP/Redfish probes.
- **Skill supply-chain gate** — every third-party agent skill treated as untrusted input (NVIDIA SkillSpector scans before install/upgrade and in CI), with runtime isolation policy.
- **Tenant-scoped PostgreSQL** with RLS when `A2Z_DATABASE_URL` is set; in-memory state otherwise.
- **Operator console UI** — served at `/` by the loopback API.

**Safety boundary:** the published implementation is non-executing by default. No worker is deployed, no live infrastructure control is enabled, and provider mutation adapters / JIT credential brokers / production access remain unimplemented design targets.

**Target architecture (design targets, not deployed features):** macOS and Ubuntu hosts, datacenters, virtualization, Kubernetes/OpenShift, Terraform/OpenTofu, IAM/PAM, agent governance and public-cloud integrations.

**Commercial packages (design):** managed service, assurance engine, board risk console, deployment operator, enterprise control plane, premium connectors, agent governance, support portal.

---

## 2. Pricing

> **Illustrative only — not yet configured as AWS Marketplace offers.** This product is offered via private offers / design-partner engagements only until the §8 gates pass.

| Motion | Price (USD) | Notes |
|---|---|---|
| **Design-partner pilot** | Fixed-fee, quote via private offer | Deployment + onboarding + joint validation of one narrow workflow |
| **Professional** | $2,999 / month · $29,990 / year | Managed control plane, single tenant |
| **Enterprise** | $9,999 / month · $99,990 / year | Multi-tenant, premium connectors, assurance engine, board reporting, support portal |

**Annual discount:** 2 months free. **Billing:** AWS Marketplace private offer / contract pricing. **Refunds:** 14 days via aah@a2zsoc.com.

---

## 3. Technical Details

| Attribute | Value |
|---|---|
| Runtime | Python ≥ 3.11; stdlib-only core (`dependencies = []`) |
| Optional database | PostgreSQL via `psycopg[binary]==3.3.6`, `psycopg_pool==3.3.3` |
| API | Loopback HTTP API, default `127.0.0.1:8794`; `GET /healthz`, `GET /readyz`; `/v1/*` endpoints |
| UI | Operator console served at `/` |
| State | In-memory by default; PostgreSQL with forced tenant RLS when `A2Z_DATABASE_URL` is set |
| AuthN/Z | Deny-by-default policy core; agent tool-call authorization; workload identity; sessions; break-glass |
| Crypto | Ed25519 grant signing/verification; mTLS worker API; hash-chained evidence ledger |
| Deployment | systemd service/socket units (worker API, grant signer, postcondition API) + staged installers; loopback-only |
| Containers | No Dockerfile / Helm chart ships in the repository |
| Readiness | `GET /readyz` returns `503` in in-memory mode; requires PostgreSQL connectivity, core schema and forced RLS |

---

## 4. Target Verticals

1. Data-center / infrastructure operations teams adopting agentic operations
2. Regulated and air-gapped environments needing approval + evidence trails
3. NOC / SOC / AIOps functions
4. Utilities and critical-infrastructure operators
5. MENA sovereign infrastructure programs

---

## 5. Key Differentiators

| Differentiator | Agentic IoT Command | Typical AIOps / RMM agents |
|---|---|---|
| Agent action authorization | Deny-by-default policy + signed human approvals | Broad standing credentials |
| Execution default | Disabled — fail-closed | Always-on automation |
| Evidence | Hash-chained ledger + signed grants | Logs |
| Worker boundary | mTLS, one-shot permit, fenced leases | Shared secrets |
| Supply-chain gate | Untrusted-skill ingestion gate (SkillSpector) | Plugin marketplaces |
| Licensing | AGPL-3.0 core, dual commercial license | Proprietary |

---

## 6. AWS Marketplace Categories & Keywords

**Primary category:** Infrastructure → Cloud Operations (alternate: Internet of Things)  
**Keywords:** AIOps, agentic AI, agent governance, infrastructure operations, approval workflow, evidence ledger, MCP, Kubernetes operations, data center operations, human-in-the-loop

---

## 7. Listing Assets Required

- **Product name:** Agentic IoT Command
- **Logo:** `docs/listing-assets/logo-mark-{120,300,600}.png` (1:1, white background — prepared)
- **Listing images (780×439 PNG):** `docs/listing-assets/01..05-*.png` — uploaded 2026-12-19 to the listing as Assets 1–5
- **Ready-to-paste copy + pricing dimensions:** `AWS_MARKETPLACE_FIELDS.md`
- **Screenshots:** 15 exist in `docs/media/` (`command-picture.png`, `energy-facilities.png`, `fleet-inventory.png`, `goals-plans.png`, `approvals.png`, `evidence-audit.png`, `agents-models.png`, `governance-masterkeys.png`, `iam-pam.png`, `sizing-economics.png`, `placement-tradeoffs.png`, `suggested-workloads.png`, `topology-drift.png`, `integrations.png`, `critical-grc.png`) plus `docs/media/overview.gif`
- **Video demo:** 2–3 minute walkthrough (to record) — local synthetic walkthrough documented in `README.md`
- **Documentation:** `README.md`, `ARCHITECTURE_HANDOFF.md`, `THREAT_MODEL.md`, `GOVERNANCE.md`, `docs/LOCAL_API.md`, `docs/LOCAL_INTEGRATIONS.md`
- **Support contact:** aah@a2zsoc.com
- **EULA:** `LICENSE-COMMERCIAL.md`

---

## 8. Pre-Submission Gaps (blockers to any public listing)

| Gap | Status |
|---|---|
| **Production readiness** | README states early-stage source prototype — not production-ready; execution disabled; no worker deployed; provider integrations are design targets. A public listing needs a production statement you can stand behind. |
| Partner Central product record | Created — `prod-rjgxqy3agu27u` (type Software → SaaS) |
| Step 2 delivery configuration | Complete — SaaS delivery option, Fulfillment URL `https://a2zsoc.com/api/marketplace/onboard?product=iot` |
| Step 3 procurement — public offer | **Created & Active** — `offer-s3l47npm7me2q`; contract pricing; 1-month $2,999/$9,999 · 12-month $29,990/$99,990 (`iot_pro`, `iot_enterprise`); SCMP; all countries |
| Listing strength | **Excellent 4 of 4** — product details 25/27, promotional media 1/1 (5 overview images uploaded, titles 01–05), free trial 0/1, contact 0/2 |
| Hosted SaaS endpoint + fulfillment (ResolveCustomer, GetEntitlements, license lifecycle events) | Shared a2z-soc route live (ResolveCustomer/GetEntitlements); IoT SaaS app not hosted — private-offer path only |
| Commercial license / EULA | ← written now: `LICENSE-COMMERCIAL.md` |
| Pricing approval | Figures in §2 are a proposal |
| Logo | Prepared: `docs/listing-assets/logo-mark-*.png` |
| Demo video | Not recorded |
| Local clone sync | Local clone at `25b25ba` is 3 commits behind `origin/main` (`aa02bab`) — pull before any doc work is merged |

**Recommended path:** private offers to design partners first (SaaS delivery with a manual onboarding flow), then a public SaaS listing once a hosted, production-gated deployment exists.

---

## 9. Go-to-Market Notes

- Lead with the fail-closed safety model and the evidence ledger — the pitch is "agent autonomy with an audit trail", not "automation".
- Design-partner motion: one narrow, read-only or simulated workflow per pilot (VirtualBox demo adapter boundary).
- Do not claim production-ready infrastructure control, uptime or customer metrics.

---

**Evidence level:** Capability statements are taken from `README.md` and `docs/` at commit `25b25ba` (mainline `aa02bab`), checked against the repository's own status statements: early-stage source prototype, non-executing by default. Pricing figures are illustrative pending approval and AWS Marketplace configuration.
