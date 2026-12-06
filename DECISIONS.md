# Decisions — P2

## Approved GSC aggregate admission

PRD-v4, CEO Option A (`record_32ed6e613e91405c`), supersedes P1 R11. Individual Google responses retain transport/wire/depth/reflection/deadline checks. Only the trusted Search Console paging helper uses separate assembled-row admission, at 25,000 rows per call or 250,000 for internal `fetch_all`.

The router exposes a distinct paging method, but delegates through the existing execution path. Fresh property membership, credential generation, identity locking and deadline checks still apply. Normal Google operations retain whole-result admission. Hosted outgoing chunk scanning is enabled by request-local evidence that the real GSC paging executor succeeded, not by the tool name or a caller argument.

## Scanner execution cost

Initial real hosted integration exceeded the unchanged deadline because identical lexical origins were repeatedly decoded. Options considered: cache completed identical checks; use compact cap-test rows while independently testing long output; or report large-cap acceptance blocked. Selected: bounded request-local/credential-local completed-check caching and compact cap fixtures, retaining distinct hosted >2 MiB and encoded boundary-reflection tests. No persistent caches or changed scanner rejection thresholds. Coordinator reviews this choice with the branch.

## Public source and work isolation

No raw PRD is committed because it contains real client identifiers, forbidden in this public repository. The approved local PRD remains the contract; this redacted record gives takeover context. No new runtime dependency is introduced. The P3 working tree remains outside P2's write scope. Coordinator owns merge overlap, PR creation/review, and subsequent staging.
