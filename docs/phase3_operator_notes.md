# SentinelHunter Phase 3 Operator Notes

Use this note during demos or client-facing dry runs to explain what the scanner is doing without reading raw implementation details.

## Effective Auth-Diff Replay Limits

SentinelHunter bounds final auth-differential replay by scan mode:

- `quick`: replays up to 5 prioritized targets.
- `balanced`: replays up to 10 prioritized targets.
- `deep`: replays up to 20 prioritized targets.

The console states the active limit at scan setup and then logs the final replay target selection:

```text
[AUTH_DIFF] Replay limit for mode 'balanced': 10
[AUTH_DIFF] Replay target selection: mode=balanced limit=10 prioritized=14 remaining=6 selected=10
```

## Intended Console Flow

Normal non-verbose console output should be readable in this order:

- Scan setup: scan ID, target, mode, auth context, and auth-diff replay limit.
- Baseline timing: average latency, request scaling, and stage timeout choices.
- Crawl discovery: crawl start, discovery buckets, URL totals, and selected batch size.
- Stage execution: URL progress plus stage completion summaries.
- Auth differential replay: target selection, replay start, auth sanity, comparison summary, and replay result.
- Final result assembly: auth context usage summary, duration, finding count, severity summary, and type summary.
- Report generation: JSON and HTML output paths.

## Signals To Watch During Demos

- `[DIFF]` lines indicate active response differentials worth reviewing.
- `[AUTH_DIFF] Auth context sanity checked ... VALID_AUTH_CONTEXT` confirms User A and User B contexts were usable and distinct.
- `[AUTH_DIFF] Replay target selection ... selected=N` confirms replay was bounded by the active mode.
- `[AUTH_DIFF] Final replay completed ... findings=N ... compared_endpoints=N` summarizes the auth-diff replay outcome.
- `[Results] Findings by severity ...` and `[Results] Findings by type ...` provide the end-of-run operator summary.

## Noise Policy

Normal console output suppresses repeated per-request auth header application and detailed JWT diagnostics. Detailed diagnostic logs remain available in `logs/sentinel.log` for troubleshooting.

Meaningful security signals remain visible:

- `[DIFF]` response differential signals.
- Stage completion markers.
- Auth context sanity results.
- Final finding summaries.

## Demo Safety Notes

- Never paste real bearer tokens into docs, screenshots, or client-visible examples.
- Report examples should use `<USER_A_TOKEN>` and `<USER_B_TOKEN>`.
- If discovery is marked degraded, explain that the target seed response limited crawl quality and review the discovered URL count before continuing a live demo.
- If auth context sanity is not valid for both users, stop and fix client-provided credentials before trusting BOLA/IDOR output.
