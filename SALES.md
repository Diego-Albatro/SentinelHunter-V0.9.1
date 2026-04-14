# SentinelHunter

## Validation-first scanning for bug bounty hunters and security researchers

SentinelHunter is a private web security scanner built for researchers who want better signal, fewer false positives, and cleaner findings they can act on quickly.

It combines passive analysis, active validation, and enrichment into one workflow so you spend less time filtering noise and more time reviewing issues that matter.

## Why SentinelHunter

- Low false positives so you waste less time chasing weak leads
- Validation-driven scanning so findings carry better confidence
- Faster triage because the output is built for practical review
- Better signal-to-noise for bug bounty, pentest, and research workflows

## Feature Highlights

- Passive, active, and enrichment scanning in a single workflow
- Validation-first detection designed to reduce noisy results
- WAF-aware retry behavior on selected validation paths
- Clean terminal output with JSON and HTML reporting
- License-based usage for private paid distribution
- Separate tester access path for controlled private evaluation

## Who It Is For

- Bug bounty hunters
- Pentesters
- Independent security researchers
- Small teams that want a practical private scanner without heavy platform overhead

## Typical Workflow

1. Install the private release artifact
2. Activate your license key
3. Run a scan against an authorized target
4. Review findings and export reports if needed

Example:

```bash
python -m pip install sentinelhunter-0.9.1-py3-none-any.whl
sentinelhunter license activate "<your-license-key>"
sentinelhunter scan -u https://example.com -m balanced
```

## What You Get

- A private SentinelHunter package
- A customer install guide
- A license key for activation
- Ongoing updates for the duration of your active plan

## Pricing

Suggested launch pricing:

- Monthly access: $12/month
- Optional early-access lifetime offer: $79 one time

Adjust pricing to match your current sales channel and support commitment.

## Access Tiers

Paid/private delivery should use one of the paid tiers documented in `docs/paid_private_access.md`:

- `pro`
- `private`
- `commercial`
- `enterprise`

Tester access remains a separate evaluation path and should not be presented as paid entitlement.

## Practical Positioning

SentinelHunter is built for practical usage on real authorized targets. The focus is not on generating the largest number of alerts. The focus is on producing cleaner, more useful output with validation-driven scanning and lower false-positive noise.

If your current workflow involves losing time to noisy scanner output, SentinelHunter is designed to help tighten that loop.

## Get Access

To purchase paid/private access, use your current private sales or contact channel and provide:

- your preferred plan
- your delivery email or secure contact method
- whether you need wheel-only delivery or source delivery as well

After purchase, the delivery package should include the release artifact, install guide, and license key.

Private tester access is a separate evaluation path and should use the tester onboarding instructions in `docs/tester_access.md`.
