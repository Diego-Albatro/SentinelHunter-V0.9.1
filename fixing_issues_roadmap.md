# SentinelHunter Fixing Issues Roadmap

## 1. Current confirmed state

- Main scan still logs repeated `[AUTH CTX] Applied headers: NO AUTH`
- Auth diff still starts with a large tail after final `Enrichment -> 100%`
- `user_a=VALID_AUTH_CONTEXT`
- `user_b=VALID_AUTH_CONTEXT`
- `user_a_vs_user_b_distinct=True`
- `/api/Addresss` is producing cross-user differential behavior
- `/api/Cards` is producing cross-user differential behavior
- `/api/BasketItems` is not a reliable ownership signal on this target
- Current scanner is capable of surfacing BOLA / IDOR-style findings
- Headless browser support is not the current bottleneck

## 2. What is now considered fixed enough

- User A vs User B comparison is now functioning
- Weak hash/similarity-only A/B collapse is no longer the primary blocker
- The software can now produce meaningful access-control findings on suitable endpoints

## 3. What is still unstable

1. Auth context consistency / misleading `NO AUTH` spam
2. Long tail before auth diff starts
3. Reporting quality / client-ready output
4. Endpoint signal quality tuning
5. Operator usability and scan readability

## 4. Revised priority order

### Phase 1 — Stabilize auth context behavior
Target file:
- `core/request_engine.py`

Goal:
- suppress or correctly scope repetitive `NO AUTH` logging
- ensure auth-context diagnostics reflect actual request context
- keep replay/auth-diff diagnostics visible

Acceptance:
- logs are readable
- auth/no-auth behavior is not misleading during scans

### Phase 2 — Reduce tail before auth diff
Target file:
- `core/scan_controller.py`

Goal:
- continue narrowing the true source of pre-auth-diff delay
- stabilize runtime so auth diff starts promptly enough for practical use

Acceptance:
- delay between final `Enrichment -> 100%` and `[AUTH_DIFF] Starting auth differential analysis` is materially reduced

### Phase 3 — Improve reporting / client output
Target files:
- reporting-related code and/or output layer only after Phase 1 and 2
- `tools/self_test.py` only if validation output is insufficient

Goal:
- make findings easy to hand to a security team or manager
- ensure BOLA/IDOR findings are clearly presented with evidence

Acceptance:
- client-ready report output exists for validated findings

### Phase 4 — Tune endpoint signal quality
Target file:
- `core/auth_diff.py`

Goal:
- reduce noisy shared/global endpoints in auth sanity and findings
- keep ownership-sensitive endpoints prioritized

Acceptance:
- signal quality improves without losing valid findings like `/api/Addresss` and `/api/Cards`

### Phase 5 — Optional future expansion
Items:
- headless browser support
- dashboard / head
- CI/CD packaging
- SaaS / multi-tenancy

Rule:
- these are explicitly lower priority than stabilization

## 5. Immediate next step

The next task is NOT headless browsing.
The next task is Phase 1: stabilize auth context behavior and clean up misleading `NO AUTH` logging in `core/request_engine.py`.

## 6. What NOT to do

- Do not prioritize Playwright/Puppeteer next
- Do not rewrite the crawler first
- Do not revisit A/B comparison logic unless regression appears
- Do not expand product surface before stabilization
- Do not patch multiple unrelated files at once

## 7. Execution rule

Patch one file at a time.
Re-test after each patch.
If behavior does not change, inspect the live code path before proposing another fix.
