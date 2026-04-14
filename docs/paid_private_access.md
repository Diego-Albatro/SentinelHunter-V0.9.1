# SentinelHunter Paid / Private Access

This guide defines the future-ready paid/private access path for SentinelHunter while keeping the current licensing model offline and operator-controlled.

It is separate from private tester onboarding. Testers should use `docs/tester_access.md`.

## Access Model

SentinelHunter currently uses offline license keys. There is no online activation server, payment processor, subscription backend, CRM integration, or remote license check.

Paid/private customer access should use one of these tiers:

| Tier | Intended use | Access behavior |
| --- | --- | --- |
| `pro` | standard paid/private customer access | full optional module set |
| `private` | private customer or partner delivery | full optional module set |
| `commercial` | commercial-use delivery | full optional module set |
| `enterprise` | larger private/enterprise delivery | full optional module set |

Evaluation/internal tiers remain separate:

| Tier / mode | Intended use | Access behavior |
| --- | --- | --- |
| `tester` | controlled private evaluation | core + selected safe modules |
| `dev` | internal development validation | full optional module set |

## Issue A Paid / Private Key

Use `license issue-paid` for customer delivery keys:

```bash
sentinelhunter license issue-paid \
  --customer "Example Customer" \
  --tier pro \
  --duration 365d \
  --output issued/example-customer-pro.json
```

Use `--plain` when you need only the key on stdout for copy/paste or scripting:

```bash
sentinelhunter license issue-paid --customer "Example Customer" --tier pro --duration 365d --plain
```

Supported paid/private tiers:

- `pro`
- `private`
- `commercial`
- `enterprise`

Duration accepts either plain days or a day suffix, such as `90`, `90d`, or `365d`.

## Activation Check

After generating a paid/private key, verify it in a clean environment before delivery:

```bash
sentinelhunter license activate "<customer-license-key>"
sentinelhunter license status
```

Expected status:

- `Status: VALID`
- `Mode: Licensed`
- tier matches the issued paid/private tier
- `Module access: Full optional module set`

## Delivery Rules

- Send package artifacts and license keys through separate channels when possible.
- Do not include raw keys in reports, delivery bundles, registries, workspace exports, screenshots, logs, or committed files.
- Do not use tester keys for paid customer delivery.
- Do not use development keys for paid customer delivery except for internal validation before release.
- Keep generated issuance metadata outside the repository unless it has been intentionally sanitized.

## Related Docs

- Customer install path: `PRIVATE_INSTALL.md`
- Release packaging path: `PRIVATE_RELEASE.md`
- Paid release checklist: `PAID_RELEASE_CHECKLIST.md`
- Tester path: `docs/tester_access.md`
- Tier policy: `docs/access_tiers.md`
