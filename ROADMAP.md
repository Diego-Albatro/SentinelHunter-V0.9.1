# SentinelHunter - Professional Product Roadmap

Version: 0.9 (Pre-Commercial Phase)
Author: Diego Albatro
Goal: Build a sellable, specialized security testing product for multi-user access-control and logic flaws

---

# Vision

SentinelHunter is being built as:

A specialized multi-user security testing engine focused on access control and logic flaws.

Its value is not broad vulnerability coverage for its own sake. Its value is finding the class of bugs that are easiest to miss in manual testing and least reliably surfaced by generic scanners:

- multi-user access control flaws
- IDOR/BOLA conditions
- cross-user state inconsistencies
- user-context-specific server anomalies
- business logic failures that require differential comparison

The product direction is to make this engine reliable, explainable, and operator-usable before expanding interface or platform layers.

---

# Product Positioning

SentinelHunter is not a generic scanner.

It is a focused testing engine designed to identify bugs that depend on:

- multiple authenticated users
- comparison across user contexts
- object-level authorization failures
- logic flaws that appear only when workflow state changes

Best-fit users:

- bug bounty hunters
- penetration testers
- small security teams

The product should be strongest where common scanners are weakest:

- proving cross-user access issues
- surfacing logic anomalies with reproducible evidence
- reducing noisy auth-diff output into actionable findings

---

# Build Rules

- No random features.
- Every feature must strengthen auth testing, logic bug detection, or operator proof.
- Stability before expansion.
- Ship only what improves core differentiation.
- Preserve working logic unless a verified regression or accuracy issue requires change.
- Keep patches minimal, targeted, and reversible.
- Prefer reproducible findings over speculative detections.
- Do not prioritize platform, SaaS, or UI expansion before the core engine is clearly useful on real targets.

---

# Development Phases

---

# PHASE 1 - Core Reliability & Auth Foundation

Status: In Progress

Objective:
Stabilize the current scan pipeline and make multi-context authentication dependable.

### Deliverables

- [ ] Harden auth context injection reliability across all request paths
- [ ] Support bearer-token and cookie-based auth contexts equally well
- [ ] Ensure Unauthenticated, User A, and User B contexts remain distinct in practice
- [ ] Improve auth validation heuristics so weak or invalid contexts are detected early
- [ ] Preserve self-test coverage for crawl, selection, auth diff, and auth sanity
- [ ] Continue reducing auth-context regressions without broad rewrites
- [ ] Keep scan orchestration stable while auth features evolve

### Result

The scanner can reliably operate with multiple real user contexts and trust the responses it compares.

---

# PHASE 2 - Access Control Detection Core

Objective:
Make auth differential analysis and cross-user access-control detection reliable enough to be product-defining.

### Deliverables

- [ ] Reliable auth differential analysis across Unauthenticated, User A, and User B
- [ ] Robust IDOR/BOLA detection based on cross-user response comparison
- [ ] Object-id pattern extraction for user-scoped API/object responses
- [ ] Public-endpoint filtering to suppress catalog and generic content noise
- [ ] False-positive reduction for auth mismatch and public-page comparison cases
- [ ] Clear distinction between auth bypass, access-control mismatch, and cross-user object leakage
- [ ] Repeatable auth-diff findings that survive self-test and real-target validation

### Result

SentinelHunter consistently surfaces meaningful access-control candidates instead of generic response differences.

---

# PHASE 3 - Logic Bug & Anomaly Engine

Objective:
Expand beyond basic access-control mismatches into user-state and workflow-driven logic flaw detection.

### Deliverables

- [ ] User-state anomaly clustering across repeated affected endpoints
- [ ] Business logic inconsistency detection across user contexts
- [ ] Protected-content heuristics for stronger auth-diff confidence
- [ ] Cross-user workflow mismatch detection
- [ ] Detection of user-specific server-side failures that indicate logic flaws
- [ ] Better separation between exploitable anomalies and low-value instability

### Result

The engine becomes capable of identifying logic flaws that emerge only under multi-user or stateful comparison.

---

# PHASE 4 - Verification & Operator Output

Objective:
Turn detections into findings an operator can validate, explain, and use.

### Deliverables

- [ ] Clean findings output for auth and logic-bug findings
- [ ] Confidence scoring that reflects signal quality, not generic severity defaults
- [ ] Client-ready auth report summaries
- [ ] Reproducible PoC and curl generation for auth and IDOR findings
- [ ] JSON and Markdown export
- [ ] Deduplicated evidence blocks with representative comparisons
- [ ] Clear proof artifacts for multi-user findings

### Result

Findings become easier to validate, easier to communicate, and more useful in real engagements.

---

# PHASE 5 - Auth Automation

Objective:
Reduce manual auth setup while keeping the product focused on its niche.

### Deliverables

- [ ] JSON login support
- [ ] Bearer token extraction
- [ ] Session validation
- [ ] Optional registration support for test accounts
- [ ] Future form/cookie auth automation where it strengthens multi-user testing
- [ ] Safer auth setup validation before expensive scan stages begin

### Result

Operators can get into a valid multi-user testing state faster, with less manual session handling.

---

# PHASE 6 - Product Readiness

Objective:
Polish the core engine into a usable, efficient, and distributable product after the niche value is proven.

### Deliverables

- [ ] CLI polish for repeatable operator workflows
- [ ] Stable report export
- [ ] Performance optimization for auth-diff-heavy runs
- [ ] Packaging and installability
- [ ] Minimal desktop usability improvements where they support the operator workflow
- [ ] Documentation for multi-context setup and finding validation

### Result

SentinelHunter becomes operationally usable as a focused product, not just a prototype.

---

# PHASE 7 - Optional Expansion

Objective:
Evaluate expansion only after the core differentiated product is stable and useful.

### Deliverables

- [ ] Limited GUI expansion after core workflow is proven
- [ ] Team workflow features where they help review and validation
- [ ] Deferred exploration of SaaS as an optional long-term path
- [ ] Deferred exploration of advanced clustering or ML-assisted analysis only if core signal quality justifies it

### Deferred Items

- License key system
- Trial mode
- Code obfuscation
- Billing integration
- SaaS platform build-out
- Heavy desktop polish beyond minimal usability
- ML-assisted clustering as a near-term priority

### Result

Expansion remains optional and does not distract from the product’s core strength.

---

# Current Focus

Current focus:
Harden multi-context auth execution and make access-control findings reliable, explainable, and reproducible.

## Progress Snapshot

- [x] Stable crawl and discovery foundation
- [x] URL selection and parameterized target handling
- [x] Parameter diffing foundation
- [x] Multi-context auth foundations
- [x] Auth differential engine foundation
- [x] User-state anomaly clustering foundation
- [x] IDOR detection foundation
- [x] Self-test coverage for core multi-context flow
- [ ] Auth injection reliability still being hardened
- [ ] Auth context validation still needs stronger guarantees
- [ ] IDOR/BOLA confidence tuning still needs real-target validation
- [ ] Reproducible operator output still needs deeper PoC support

Next milestone:
Reach a stable minimum sellable version for multi-user access-control and logic-bug testing.

---

# Minimum Sellable Version

SentinelHunter reaches a minimum sellable version when all of the following are true:

- [ ] Multi-context auth works reliably with Unauthenticated, User A, and User B
- [ ] Cookie-based and bearer-token-based auth contexts both work in practice
- [ ] Auth differential analysis is reliable and low-noise
- [ ] IDOR/BOLA detection is reliable enough to be useful on real targets
- [ ] User-state anomalies are clustered and presented cleanly
- [ ] Findings include clean evidence and reproducible PoC output
- [ ] Output is understandable to both operators and clients
- [ ] Performance is acceptable for multi-context scans
- [ ] Self-test and regression coverage are strong enough to protect the core workflow

This milestone is milestone-based, not calendar-based.

---

# Operating Principles

- Differential analysis is the core product capability.
- Auth reliability is a prerequisite, not a side feature.
- False-positive control is part of the product, not cleanup work.
- Reporting quality matters because proof is part of the value.
- Product expansion happens only after the core niche is working well.

---

# End State

SentinelHunter v1 should be recognized as:

A focused engine for multi-user access-control and logic-bug testing that helps operators reliably find, validate, and explain the bugs generic scanners usually miss.
