# Service Delivery Workflow

Use this workflow when preparing a SentinelHunter scan for operator review or client handoff.

## 1. Pick A Preset

- Use `client-delivery` for a narrow authorized real-target endpoint.
- Use `api-endpoint-review` for a narrow endpoint review with focused core/misconfig coverage.
- Use `auth-validation` for a multi-context BOLA/IDOR validation run in an authorized scoped environment.
- Use `local-lab` for quick localhost smoke validation.

## 2. Run The Scan

Endpoint-safe client delivery:

```powershell
python -m core.scanner scan -u https://api.example.com/v1/users/123 --preset client-delivery
```

Config-driven delivery:

```powershell
python -m core.scanner scan --config configs/client_delivery_endpoint.json
```

Local smoke bundle:

```powershell
python -m core.scanner scan -u http://localhost:3000/api/Users?id=2 --preset api-endpoint-review --out-dir reports/phase8_demo --bundle-dir delivery_bundles/phase8_demo
```

## 3. Confirm Operator Summary

At the end of bundle-capable runs, check for:

- `[Delivery] Client-ready summary: ...`
- `[Delivery] Bundle ready: ...`
- `[Delivery] Primary artifact: ...`

These lines tell the operator how many findings are reportable, how many are validated, and where the handoff bundle was written.

## 4. Review The Bundle

Open:

- `delivery_bundles/<run>/README.md`
- `delivery_bundles/<run>/reports/report_<scan_id>.html`
- `delivery_bundles/<run>/summaries/operator_summary.md`
- `delivery_bundles/<run>/evidence/auth_diff_evidence.json`
- `delivery_bundles/<run>/run_metadata/metadata.json`

## 5. Handoff Readiness Check

Before external delivery:

- Confirm `delivery_ready` is true in `run_metadata/metadata.json`.
- Confirm reports contain no real bearer tokens, cookies, or client secrets.
- Confirm auth findings include User A/User B status and length deltas when applicable.
- Confirm the bundle includes JSON and HTML reports when both were requested.
- Confirm the target and scope match the authorized engagement.

## 6. What Not To Include

Do not add raw cookies, bearer tokens, browser profiles, unsanitized traffic captures, or unrelated local logs to the bundle.
