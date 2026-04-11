# Retest Template

## Retest details

- Client:
- Original report:
- Retest date:
- Operator:
- Target:
- Environment:

## Preconditions

- [ ] Client confirms fixes deployed.
- [ ] Same scope approved.
- [ ] Same or equivalent test accounts available.
- [ ] Rate limits still approved.
- [ ] Emergency contact available.

## Retest command

```powershell
python tools\self_test.py --target https://api.client-example.test --user-a-cookies path\to\user_a_context.json --user-b-cookies path\to\user_b_context.json
```

## Retest results

| Finding ID | Endpoint | Original severity | Result | Notes |
| --- | --- | --- | --- | --- |
| SH-001 | `[Endpoint]` | High | Fixed / Still present / Changed / Not retested | `[Notes]` |

## Result definitions

- Fixed: the original reproduction no longer works.
- Still present: the original issue is still reproducible.
- Changed: behavior changed but still needs review.
- Not retested: scope, access, or environment prevented validation.

## Retest closeout

- [ ] Retest report sent.
- [ ] Remaining issues documented.
- [ ] Client confirms receipt.
- [ ] Next retest or closure agreed.

