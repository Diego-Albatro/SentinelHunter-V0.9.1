# SentinelHunter Revenue & Production Roadmap

## Roadmap status

The core engineering roadmap is complete through Phase 11. Ongoing work now splits into post-engineering execution tracks, including service delivery, first-money operations, and the separate [Key & Access Roadmap](docs/key_access_roadmap.md) for tester keys, licensing UX, and future paid access.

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
- JSON and HTML report generation produce client-ready BOLA/IDOR output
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
- Validated the pipeline with `python tools\self_test.py --target http://localhost:3000 --user-a-cookies user_a.json --user-b-cookies user_b.json`.
- Latest validation result: `18 passed, 0 failed`.

## 9. First-money milestone

SentinelHunter reaches the first-money milestone when:

- one real or pilot client is onboarded
- one delivered report exists
- one paid engagement or equivalent paid validation is completed
- one testimonial or case-study-ready result is produced

## 10. Next immediate task

The next task is to use the Phase 9 service-operations workflow with one real or pilot prospect: collect an authorized engagement manifest, run a safe preset-driven endpoint scan, generate a reviewed handoff package, inspect/export the bundle, deliver the primary artifact, and capture feedback for the first-money milestone.

## 11. Separate access roadmap

The [Key & Access Roadmap](docs/key_access_roadmap.md) tracks licensing, private tester access, key issuance, access-tier policy, and future paid distribution readiness.

This roadmap is intentionally separate from the completed engineering phases. It acknowledges the existing offline license manager, active CLI license commands, scan-path license gating, module-runner free/pro behavior, and private paid-release docs, then defines how those pieces should evolve into a tester-friendly and commercially usable access model.

Access documentation is split by audience:

- private testers: [Tester Access](docs/tester_access.md)
- paid/private customers: [Paid / Private Access](docs/paid_private_access.md) and [Private Install Guide](PRIVATE_INSTALL.md)
- release operators: [Private Release Guide](PRIVATE_RELEASE.md) and [Paid Release Checklist](PAID_RELEASE_CHECKLIST.md)
