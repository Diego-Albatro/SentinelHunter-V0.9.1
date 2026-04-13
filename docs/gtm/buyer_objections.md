# Buyer Objections And Responses

Use these responses as plain-language guidance during sales calls. Keep them honest and avoid overstating capabilities.

## "We already have authentication."

Authentication confirms identity. BOLA and IDOR issues are authorization failures: the user is logged in, but the server does not enforce whether they own the requested object.

## "We already run a scanner."

Generic scanners are useful, but many access-control flaws require comparing behavior across multiple user contexts. SentinelHunter focuses specifically on that gap.

## "Is this a full penetration test?"

No. It is a focused API broken-access-control engagement. That is useful when the immediate concern is whether users can access other users' API resources.

## "Can you test production?"

Only with written authorization, safe accounts, confirmed rate limits, and agreed testing windows. A staging or production-like environment is preferred when it contains representative ownership boundaries.

## "Will this expose customer data?"

The pilot should use safe test data. The goal is to validate authorization behavior without collecting sensitive customer data.

## "What do our developers get?"

They receive affected endpoints, request examples, response comparison evidence, reproduction steps, impact, and remediation guidance.

## "What if there are no findings?"

The report still documents the tested scope and observed behavior. No finding is not a guarantee that every access-control issue is absent, but it can provide useful assurance for the tested endpoints and contexts.

## "How much setup is needed?"

The minimum setup is written scope, a target API host, two safe test accounts, and any rate limits or testing restrictions.

## "Can we retest after fixes?"

Yes, if retesting is included in the engagement. The operator reruns the scoped checks and provides a retest note.
