# SentinelHunter Bounty Mode

Bounty Mode is a low-noise workflow for authorized bug bounty and VDP testing. It keeps SentinelHunter focused on narrow endpoint validation, multi-user auth differential analysis, and reproducible proof artifacts instead of broad crawl-heavy scanner behavior.

## When To Use It

Use Bounty Mode when a program expects careful endpoint-oriented testing, conservative request volume, and clean proof-of-concept output.

Good targets:
- `https://api.example.com/v1/users/123`
- `https://app.example.com/account/profile`
- `https://auth.example.com/oauth/profile`

Avoid broad targets:
- `https://example.com/`
- bare domains or homepage-style URLs
- targets outside the program's approved scope

## CLI Usage

```powershell
python core\scanner.py scan `
  --bounty-mode `
  --url https://api.example.com/v1/users/123 `
  --bounty-scope api.example.com `
  --bounty-header "X-HackerOne-Research: <researcher_username>" `
  --auth-header "Authorization: Bearer <USER_A_TOKEN>" `
  --report `
  --delivery-bundle
```

Bounty Mode forces compatible low-noise defaults:
- quick mode
- no crawl
- exact target only
- one URL maximum
- real-target-safe guardrails
- optional delivery bundle with sanitized evidence

## Config Usage

Use [configs/bounty_mode.example.json](../configs/bounty_mode.example.json) as the starting point.

```powershell
python core\scanner.py scan --config configs\bounty_mode.example.json
```

## Scope Rules

`--bounty-scope` accepts:
- exact hostnames such as `api.example.com`
- wildcard hostnames such as `*.example.com`
- approved roots such as `https://api.example.com/v1`

If scope rules are configured, out-of-scope targets are blocked before scanning.

## Researcher Header

Some programs request an identification header, for example:

```text
X-HackerOne-Research: <researcher_username>
```

Pass this with `--bounty-header` or the `bounty_header` config field. Do not place real bearer tokens, cookies, or private customer data in templates.

## Proof Output

When validated findings are reportable, JSON/HTML reports include sanitized bounty-oriented proof context:
- exact affected endpoint
- minimal request example
- response comparison summary
- deterministic reproduction steps
- placeholder-based curl replay example

PoC output uses placeholders such as `<USER_A_TOKEN>` and redacts authorization/cookie-like secrets.
