# SentinelHunter Repository Working Rules

- Preserve working logic unless explicitly approved.
- No broad rewrites.
- No random fixes.
- Work one block at a time.
- After each code block, stop and wait for my manual test result.
- Passive stage = informational findings only.
- Active stage = validated exploit findings only.
- Reflection alone must never become confirmed XSS.
- OOB attempt alone must never become confirmed RCE.
- Every patch must be minimal, targeted, and reversible.
- Always show:
  1) exact problem
  2) exact file(s)
  3) exact replacement block(s)
  4) why the patch is safe
  5) exact test command
  6) expected good result
- Do not revisit already-fixed work unless a new test proves regression.
