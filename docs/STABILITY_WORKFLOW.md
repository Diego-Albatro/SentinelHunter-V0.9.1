# Stability Workflow

Use the baseline self-test to freeze current scanner quality before making another patch.

## Command

Run from the repository root:

```powershell
python tools/self_test.py --target https://your-homepage-target.example
```

The script uses the current working tree through `python -m core.scanner`, so it validates the code you are about to change.

## Safe Patch Loop

1. Run the self-test before any code change and record the PASS/FAIL summary.
2. Apply one small, targeted patch only.
3. Run the same self-test again against the same target.
4. Roll back immediately if any baseline check fails.
5. Do not batch multiple crawler fixes into one round.

## Baseline Rules

- Thresholds live in [tools/baseline_expected.json](/F:/Codex/SentinelHunter/tools/baseline_expected.json).
- The baseline is threshold-based, not exact-count based.
- Failures should be treated as regressions until proven otherwise.
