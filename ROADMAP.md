# SentinelHunter Revenue & Production Roadmap

## Roadmap status

The core engineering roadmap is complete through Phase 11. Current focus is now Post-Phase-11 Accuracy, Discovery & Business Logic Hardening before wider tester/customer rollout. Service delivery remains the business objective, but report trust, discovery quality, auth quality, and workflow-rule validation come first.

Ongoing access and distribution work remains tracked separately in the [Key & Access Roadmap](docs/key_access_roadmap.md) for tester keys, licensing UX, and future paid access.

## 1. Current proven capabilities

- Authenticated scan pipeline works end-to-end
- Multi-context auth support (Unauthenticated, User A, User B)
- User A vs User B differential comparison is working
- BOLA/IDOR-style auth findings are being produced
- Crawler + parameter discovery works and feeds the scan pipeline
- Auth-diff fallback findings are reconstructed from strong `[DIFF]` events when analyzer findings are insufficient
- Auth findings now map to real endpoint URLs and use supported broken-access-control finding types
- Auth report severity is split between moderate evidence (`High`) and confirmed/strong BOLA evidence (`Critical`)
- Auth findings include richer evidence fields such as per-user status, response lengths, length delta, similarity, and auth-context validation
- JSON and HTML report generation produce client-ready auth/BOLA/IDOR output only when strong auth context and ownership/protected-content proof exist
- Deep crawl/runtime budgets are bounded and no longer allowed to hang indefinitely
- Weak auth-diff/BOLA signals are now gated to prevent client-ready false positives
- Reports now distinguish validated auth findings from internal-review/weak evidence
- Discovery degradation is logged when rate limits or seed-only fallback reduce coverage
- Business logic bug scanning is not yet complete and requires workflow modeling before client-ready claims
- Latest self-test result: 18 passed, 0 failed

## 2. Immediate business objective

The fastest path to revenue is selling API broken-access-control testing as a service first. SentinelHunter should be positioned around BOLA/IDOR and broken access control. The software product can follow after service validation and early cashflow.

## 3. Product positioning

SentinelHunter is an API access-control testing platform specialized in broken access control, BOLA, and IDOR. It is differentiated by multi-user auth differential analysis.

### Why this stands out

- Multi-user differential testing exposes access-control flaws that generic scanners miss
- Auth-aware replay produces evidence that is easier to validate and explain

## 4. Phase order

### Phase 1 — Sellable report output
Goal:
- convert scanner findings into client-ready security reports

Deliverables:
- [x] human-readable BOLA/IDOR titles
- [x] business impact
- [x] remediation guidance
- [x] clean HTML/JSON output
- [x] deterministic auth severity formatting
- [x] moderate vs strong auth evidence classification
- [x] richer auth evidence summary fields
- [x] one generated demo report from a real multi-context auth scan
- [x] reproduction steps polished enough for external client delivery
- [x] request/response evidence presentation polished for external client delivery

Definition of done:
- [x] a non-technical stakeholder can understand the issue
- [x] a developer can reproduce the issue from the report alone
- [x] one demo report is strong enough to show prospects internally

### Phase 2 — Service launch
Goal:
- start generating revenue before full productization

Deliverables:
- [x] service offer definition
- [x] scan scope template
- [x] engagement workflow
- [x] pricing starter tiers
- [x] outreach message templates
- [x] sample deliverable pack
- [x] operator playbook
- [x] Phase 2 index

Definition of done:
- [x] SentinelHunter can be offered as a paid API security testing service
- [x] one prospect can be onboarded and delivered a result without ad hoc chaos

### Phase 3 — Operator trust & production stability
Goal:
- make scans predictable and trustworthy in front of clients

Deliverables:
- [x] remove misleading auth log noise
- [x] improve runtime observability
- [x] configurable auth-diff replay limits by mode
- [x] stable output formatting
- [x] repeatable scan behavior

Definition of done:
- [x] logs are readable
- [x] runtime is explainable
- [x] balanced mode behaves consistently
- [x] no obvious confusion during live demos

### Phase 4 — Product packaging
Goal:
- turn the internal scanner into a usable repeatable product

Deliverables:
- [x] stable CLI contract
- [x] configuration file support
- [x] exportable findings bundle
- [x] reproducible scan session packaging
- [x] installation/setup guide
- [x] demo-friendly default workflows
- [x] Phase 4 product packaging index

Definition of done:
- [x] another operator can run it reliably
- [x] the tool can be handed to an early customer or partner

### Phase 5 — Go-to-market assets
Goal:
- create the minimum assets needed to win paying customers

Deliverables:
- [x] landing page copy
- [x] one-page capability sheet
- [x] short demo script
- [x] outreach copy
- [x] case-study format
- [x] sample findings screenshot-ready guidance
- [x] Phase 5 GTM index

Definition of done:
- [x] there is a simple but credible way to present SentinelHunter publicly
- [x] a prospect can understand what SentinelHunter does, why it matters, what they receive, and how to book or start a pilot
- [x] an operator can run a short demo without improvising the story

### Phase 6 — Product expansion later
Goal:
- defer non-essential expansion until after revenue validation

Lower-priority future items:
- dashboard / web UI
- CI/CD packaging
- headless browser support
- team features
- multi-tenancy / SaaS

These are not the immediate priority.

## 5. Revenue-first execution order

1. polish one real BOLA report
2. define service offer
3. test delivery workflow end-to-end
4. outreach to prospects
5. onboard first paying client
6. reinvest into product polish
7. expand product surface only after early revenue

## 6. What we will not do first

- We will not build a dashboard first
- We will not build SaaS first
- We will not chase random scanner features first
- We will not optimize for “enterprise” cosmetics before client-deliverable value
- We will not delay selling until the product feels perfect
- We will not treat business logic testing as generic payload fuzzing; it requires workflow rules and safe state validation
- We will not automate payment, coupon, refund, or account-state abuse without explicit authorization and controlled test inputs

## 7. Production readiness checklist

- [x] report quality is client-ready and consistent for auth/BOLA findings
- [x] reproduction steps are deterministic
- [x] auth behavior is stable across contexts in the baseline self-test
- [x] logs are understandable during live demos
- [x] scans are repeatable with the same inputs
- [x] findings output is clean and complete for the current auth-reporting path
- [x] operator workflow is simple and documented
- [x] basic documentation exists for setup and delivery
- [x] stable CLI contract is documented
- [x] config-driven scan execution works
- [x] findings/session bundle export works
- [x] controlled real-target-safe execution is available for narrow endpoint validation
- [x] validated findings carry client-usable evidence and remediation context
- [x] delivery bundles include repeatable service handoff artifacts
- [x] engagement manifests, review states, package integrity, and bundle inspection support disciplined service operations
- [x] product run registry and run navigation commands support multi-run operations
- [x] product profiles, registry export/import, local run index, and conservative cleanup support scale-ready operator workflow
- [x] portable workspace export/import supports cross-environment bundle rehydration and integrity validation

## 8. Completed implementation notes

- Added auth-diff fallback generation from `[DIFF]` log events when analyzer output is insufficient.
- Lowered fallback signal threshold to retain moderate but useful auth-diff evidence.
- Kept promotion stricter so only strong auth diffs become confirmed BOLA candidates.
- Allowed broken-access-control fallback findings to flow through auth promotion.
- Added final auth severity correction in report output so moderate auth diffs do not remain Critical.
- Added client-ready BOLA/IDOR title, summary, description, impact, remediation, OWASP, and CWE formatting.
- Added per-user auth evidence enrichment for fallback and active-stage auth-diff findings.
- Added deterministic reproduction steps and request/response examples for auth, BOLA, and IDOR report output.
- Added Phase 2 service launch package covering offer, scope, workflow, pricing, outreach, delivery, retest, and operator playbook assets.
- Added Phase 3 operator stability improvements: auth log spam reduction, structured stage/runtime summaries, explicit auth-diff replay limits by mode, deterministic final/report finding ordering, and operator demo notes.
- Added Phase 4 product packaging: stable CLI contract docs, JSON config-file scan loading, example configs, findings/session bundle exporter, setup guides, demo workflows, troubleshooting, and operator handoff docs.
- Added Phase 5 go-to-market assets: landing page copy, capability sheet, demo script, outreach copy, pilot offer, buyer objections, case-study template, screenshot guidance, and GTM index.
- Added Phase 6 real-world hardening: controlled endpoint-safe execution, validation-oriented auth-diff gating, false-positive suppression, report hardening, and safe runtime signals.
- Added Phase 7 client delivery layer: cleaner evidence packaging, improved remediation guidance, final finding consolidation, clearer report summaries, and delivery-readiness logging.
- Added Phase 8 service packaging: engagement presets, delivery bundle generation, run metadata, operator workflow summaries, organized evidence exports, and handoff-ready bundle notes.
- Added Phase 9 monetization/service operations: engagement manifests, conservative review states, client handoff package discipline, executive/technical summaries, service runbooks, commercial metadata, zip export, checksums, and bundle inspection.
- Added Phase 10 productization foundation: persistent run registry, run list/detail/filter/export/import commands, product profiles, local run index generation, conservative registry cleanup, and an internal product registry service layer for future UI/API work.
- Added Phase 11 portable workspaces: selected/full workspace zip export, bundle-inclusive archive structure, checksum validation, safe extraction, path rehydration into new registries, workspace inspection, and tamper detection.
- Added bounded deep crawl/runtime behavior so deep scans cannot run indefinitely.
- Added report timestamp clarity with UTC and local generated times.
- Added conservative auth-diff false-positive gating so weak 200/404 status deltas without ownership/protected-content proof are downgraded to manual review.
- Added access-bypass validator foundation for conservative 401/403/404 classification and future external-tool extension.
- Validated the pipeline with `python tools\self_test.py --target http://localhost:3000 --user-a-cookies user_a.json --user-b-cookies user_b.json`.
- Latest validation result: `18 passed, 0 failed`.

## 9. First-money milestone

SentinelHunter reaches the first-money milestone when:

- one real or pilot client is onboarded
- one delivered report exists
- one paid engagement or equivalent paid validation is completed
- one testimonial or case-study-ready result is produced

## 10. Next immediate task

The next immediate task is to complete Post-Phase-11 Accuracy, Discovery & Business Logic Hardening Step 1: Discovery Recovery & Coverage Quality. After discovery quality, auth context preflight, access-bypass validation, business-logic workflow modeling, and report confidence gates are stable, the roadmap returns to the Phase 9 service-operations workflow for a real or pilot prospect.

## 10A. Post-Phase-11 Accuracy, Discovery & Business Logic Hardening Roadmap

### Why this track exists

The core product roadmap is complete through Phase 11, but real-target validation showed that wider tester/customer rollout needs stronger discovery recovery, evidence gating, auth-context quality checks, business-logic workflow modeling, and report confidence scoring.

This track does not replace the revenue roadmap. It protects it by making SentinelHunter more accurate, more honest, and more powerful before broader use.

### Current observed gaps

- Deep crawl can be bounded, but discovery may degrade to seed-only when the seed is rate-limited.
- A URL cap is a maximum, not a guarantee; reports must clearly explain when coverage is limited.
- Auth-diff/BOLA findings require strong User A/User B context validation before being client-ready.
- 401/403/404 and 200/404 status differences can be normal authorization behavior unless protected-content or ownership proof exists.
- API/JS endpoint discovery needs to improve so active scanning has better inputs.
- Business logic vulnerabilities require workflow rules, state tracking, and before/after validation; they cannot be safely detected from status code changes alone.
- Reports need a clear scan quality/confidence score.

### Step 1 — Discovery Recovery & Coverage Quality

Goal:
- recover useful crawl inputs when root/seed discovery is rate-limited or degraded.

Deliverables:
- [ ] sitemap.xml discovery fallback
- [ ] robots.txt path discovery fallback
- [ ] www/non-www canonical variant probe
- [ ] optional operator-provided seed list support
- [ ] known safe public-path fallback list
- [ ] discovery_quality field: strong / normal / degraded / seed_only
- [ ] report metadata explaining why URL count is below cap
- [ ] lead generation disabled when discovery is seed-only

Definition of done:
- [ ] rate-limited seed scans no longer silently look like broad coverage
- [ ] reports clearly say when coverage is incomplete
- [ ] at least one degraded target produces useful alternative seeds or honest seed-only output

### Step 2 — Auth Context Preflight

Goal:
- prevent BOLA/auth-diff scans from running or reporting as strong unless User A and User B contexts are valid and distinct.

Deliverables:
- [ ] User A session validity check
- [ ] User B session validity check
- [ ] User A vs User B distinctness check
- [ ] authenticated-page proof check
- [ ] user-specific content marker comparison
- [ ] auth_quality field: none / weak / partial / strong
- [ ] BOLA workflow blocked or downgraded when auth_quality is weak

Definition of done:
- [ ] BOLA/IDOR audit cannot produce client-ready auth findings with weak or identical contexts
- [ ] reports explain exactly why auth validation was skipped, degraded, or trusted

### Step 3 — 401/403/404 Access Bypass Validator

Goal:
- build a controlled internal validator for access-control bypass candidates without blindly trusting status-code changes.

Deliverables:
- [ ] classify 401, 403, 404, 2xx/3xx, 5xx responses
- [ ] soft-404/default-denial suppression
- [ ] safe header/path mutation set for authorized testing only
- [ ] verdicts: normal_auth_behavior, soft_404_or_default_error, interesting_variation, likely_access_bypass, confirmed_access_bypass
- [ ] confirmed access bypass requires protected content or ownership proof
- [ ] optional future extension point for external tools such as nomore403, disabled by default

Definition of done:
- [ ] 401/403/404 changes are not reported as vulnerabilities without strong proof
- [ ] confirmed bypass findings include replayable evidence and clear suppression of false positives

### Step 4 — API / JS / Parameter Discovery Upgrade

Goal:
- improve useful scan inputs before active testing.

Deliverables:
- [ ] parse inline JavaScript endpoints more reliably
- [ ] parse hydration JSON / Next.js / React-style data blobs where present
- [ ] extract form actions and hidden fields
- [ ] detect API-looking paths and query templates
- [ ] detect OpenAPI/Swagger/GraphQL hints
- [ ] rank discovered endpoints by actionability
- [ ] avoid aggressive crawling or scope expansion

Definition of done:
- [ ] scans produce more actionable API/parameter candidates without increasing false positives
- [ ] active scanning spends less time on low-value pages and more time on useful surfaces

### Step 5 — Business Logic Bugs Scan

Goal:
- add controlled workflow-aware testing for application rules that can be abused even when traditional technical controls appear normal.

Definition:
- A business logic bug happens when an application behaves in a way that breaks its own intended rule.
- Example: a site allows one coupon per user, but the same user can apply it multiple times. This is discount abuse and should be treated as a business logic vulnerability only when safely proven with controlled evidence.

Deliverables:
- [ ] business_logic workflow profile
- [ ] operator-provided rule manifest support
- [ ] safe workflow replay engine for authorized test accounts
- [ ] before/after state capture for workflow actions
- [ ] idempotency/replay detection for one-time actions
- [ ] coupon/discount reuse validation in test-safe mode
- [ ] quantity/price tampering validation in test-safe mode
- [ ] workflow step-order validation
- [ ] approval/state transition validation
- [ ] trial/plan/limit abuse validation
- [ ] finding verdicts: expected_behavior, interesting_variation, likely_business_logic_bug, confirmed_business_logic_bug
- [ ] client-reportable business logic findings require rule definition, controlled reproduction, and state-change proof
- [ ] default behavior must be passive/manual-review unless a test manifest explicitly authorizes replay

Definition of done:
- [ ] SentinelHunter can model at least one simple business rule from a manifest
- [ ] a controlled test proves or rejects one-time coupon reuse without unsafe real-world abuse
- [ ] confirmed business logic findings include intended rule, observed violation, reproduction steps, before/after evidence, impact, and safe remediation guidance
- [ ] weak workflow anomalies are marked internal_review, not client_reportable

Safety rules:
- [ ] no real payment abuse
- [ ] no destructive account changes without explicit authorization
- [ ] no production purchases or refunds unless the engagement explicitly allows test transactions
- [ ] no brute forcing coupons, discounts, gift cards, or reward balances
- [ ] test only with authorized accounts, staging systems, test coupons, or approved bug bounty scope
- [ ] default mode must not perform business-logic replay automatically

Example future manifest:

```json
{
  "workflow": "coupon_reuse_check",
  "rule": "one_coupon_use_per_user",
  "target": "https://example.com/cart/apply-coupon",
  "method": "POST",
  "test_accounts": ["user_a"],
  "safe_test_coupon": "TEST10",
  "expected_behavior": "second_use_rejected",
  "evidence_required": [
    "first_use_success",
    "second_use_rejected_or_no_discount_change",
    "cart_total_before",
    "cart_total_after"
  ]
}
```

### Step 6 — Report Quality / Confidence Scoring

Goal:
- make every report honest about coverage and confidence.

Deliverables:
- [ ] discovery_quality in JSON/HTML
- [ ] auth_quality in JSON/HTML
- [ ] input_quality in JSON/HTML
- [ ] business_logic_quality in JSON/HTML
- [ ] report_confidence: low / medium / high
- [ ] client_ready_reason or client_ready_blockers
- [ ] clear warning when scan is seed-only, unauthenticated, low-input, or missing business-rule manifests

Definition of done:
- [ ] clients/operators can immediately understand whether a report is strong evidence or limited reconnaissance
- [ ] delivery_ready=false always includes clear reasons

### Step 7 — Release Baseline / EXE Packaging

Goal:
- freeze a tester-safe release after accuracy hardening is validated.

Deliverables:
- [ ] stable scanner tag after Steps 1–6
- [ ] GUI image/runtime-log fixes separated from scanner logic
- [ ] EXE rebuild from validated source
- [ ] smoke test for CLI EXE
- [ ] smoke test for GUI EXE
- [ ] sample report and delivery bundle generated from the frozen build

Definition of done:
- [ ] one tester-ready build exists
- [ ] scanner accuracy gates are validated
- [ ] GUI/EXE packaging does not affect core scanner behavior

### What we will not do during this track

- We will not add random vulnerability classes before discovery/auth/report trust are stable.
- We will not treat 401/403/404 status changes as vulnerabilities by themselves.
- We will not mark weak auth-diff findings as client-ready BOLA.
- We will not claim business logic bugs without an intended-rule definition and before/after proof.
- We will not automate coupon, checkout, refund, payment, reward, or account-state abuse without explicit authorization and safe test controls.
- We will not mix GUI polish with scanner accuracy patches.
- We will not ship wider tester/customer builds from an unvalidated scanner baseline.

### Execution order

1. Discovery Recovery & Coverage Quality
2. Auth Context Preflight
3. 401/403/404 Access Bypass Validator
4. API / JS / Parameter Discovery Upgrade
5. Business Logic Bugs Scan
6. Report Quality / Confidence Scoring
7. Release Baseline / EXE Packaging

## 11. Separate access roadmap

The [Key & Access Roadmap](docs/key_access_roadmap.md) tracks licensing, private tester access, key issuance, access-tier policy, and future paid distribution readiness.

This roadmap is intentionally separate from the completed engineering phases. It acknowledges the existing offline license manager, active CLI license commands, scan-path license gating, module-runner free/pro behavior, and private paid-release docs, then defines how those pieces should evolve into a tester-friendly and commercially usable access model.

Access documentation is split by audience:

- private testers: [Tester Access](docs/tester_access.md)
- paid/private customers: [Paid / Private Access](docs/paid_private_access.md) and [Private Install Guide](PRIVATE_INSTALL.md)
- release operators: [Private Release Guide](PRIVATE_RELEASE.md) and [Paid Release Checklist](PAID_RELEASE_CHECKLIST.md)
