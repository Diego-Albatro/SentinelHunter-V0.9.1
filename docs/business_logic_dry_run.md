# Business Logic Dry-Run

Business logic bugs happen when an application breaks its own intended rule. A coupon rule might say one use per account, but controlled evidence may show the same account received the discount twice.

This feature is dry-run and offline only. The templates and tool do not perform HTTP requests, do not replay workflows, and do not mutate remote state. No live replay is performed or implemented in this step.

## Safety Rules

- Use only authorized testing, staging, local labs, approved test accounts, or explicit bug bounty scope.
- Do not automate real coupon abuse, gift card abuse, balance abuse, token guessing, account ID guessing, purchases, refunds, checkout, payment actions, account deletion, or destructive state changes.
- Do not brute force coupons, discounts, gift cards, balances, tokens, or account IDs.
- Evidence JSON must come from controlled, approved testing and safe inputs.
- Templates are examples only and use a placeholder local lab target.

## Run The Tool

```bat
.\.venv_license\Scripts\python.exe tools\business_logic_dry_run.py --manifest configs\business_logic\coupon_reuse_manifest.example.json --evidence configs\business_logic\coupon_reuse_evidence_confirmed.example.json --pretty
```

The command reads local JSON files, validates the manifest, evaluates the supplied evidence, and prints JSON to stdout. It does not call the scanner, crawler, report writer, browser, Docker, or any HTTP/network client.

## Expected Status Values

- `confirmed`: supplied evidence validates a client-ready business logic bug and includes a finding object.
- `internal_review` or `not_confirmed`: supplied evidence is interesting, incomplete, or expected behavior and is not client-reportable.
- `manifest_invalid`: the manifest is missing required fields or contains invalid values.
- `input_error`: a JSON file cannot be read or parsed.

## Template Files

- `configs\business_logic\coupon_reuse_manifest.example.json`
- `configs\business_logic\coupon_reuse_evidence_confirmed.example.json`
- `configs\business_logic\coupon_reuse_evidence_expected.example.json`
- `configs\business_logic\coupon_reuse_evidence_insufficient.example.json`

Real coupon, payment, refund, checkout, or account abuse must not be automated without explicit written authorization, isolated test controls, and safe non-production data.
