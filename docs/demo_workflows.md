# Demo-Friendly Default Workflows

Phase 4 keeps demos simple: use balanced mode, generate reports, package the session, and show only the signals that help the audience understand auth/BOLA/IDOR risk.

## Recommended Demo Path

1. Confirm authorization and test target readiness.
2. Confirm User A and User B accounts are valid and distinct.
3. Run the baseline self-test or a scoped config-driven scan.
4. Show readable runtime sections.
5. Open the HTML report.
6. Package the session bundle.
7. Explain retest workflow if the audience asks about remediation.

## Local Baseline Demo

```powershell
python tools\self_test.py --target http://localhost:3000 --user-a-cookies user_a.json --user-b-cookies user_b.json
```

Show:

- `Scan context: Multi-context (Auth enabled)`
- `[AUTH_DIFF] Replay target selection`
- `[AUTH_DIFF] Auth context sanity checked`
- `[DIFF]` lines
- `[Results] Findings by severity`
- generated JSON and HTML report paths

## Config-Driven Product Demo

```powershell
python -m core.scanner scan --config configs/demo_localhost_scan.json
```

This validates config loading and report generation without real tokens.

## Client-Style Balanced Run

Use a copied config with real authorized target details outside committed example files:

```powershell
python -m core.scanner scan --config configs/client_scan.local.json
```

Then package the output:

```powershell
python tools\package_scan_session.py --report-json reports\report_<scan_id>.json --out-dir bundles --config configs/client_scan.local.json --zip
```

## What To Show

- The command that was run.
- Replay limit and selected replay target count.
- Auth context sanity.
- JSON/HTML report files.
- BOLA/IDOR reproduction steps.
- Request and response examples using `<USER_A_TOKEN>` and `<USER_B_TOKEN>`.
- Session bundle manifest.

## What Not To Show

- Real bearer tokens.
- Real session cookies.
- Raw client credentials.
- Unapproved customer data.
- Internal logs unrelated to the scan.
- Experimental features outside the agreed scope.

## Default Recommendation

Use `balanced` mode unless the scope explicitly requires a faster smoke test or broader deep run. Balanced mode is the default general-purpose workflow because it keeps URL count, auth-diff replay, runtime, and report output predictable.
