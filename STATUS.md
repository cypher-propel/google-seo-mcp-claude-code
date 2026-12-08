# Integration status

## P14-R1 — PASS; review fixes verified (2026-12-08)

Both FR-2/FR-10 findings are fixed in 4d60c76: Compose forwards the optional
path list; release and rollback use production's exact proven Compose v2 command.
No production Compose hand edit. Saved v2 renders prove unset/empty -> no files,
configured -> /run/secrets/bing-webmaster-2.json, and every other rendered value
identical to GitHub main 1dea5c0. Synthetic inputs only; no deploy.env/key read.

Full unchanged Python 3.12 suite: 5,364 passed, 2 skipped, zero failures;
5,366 identities retained, 607.33 seconds. Work-folder basetemp, not /tmp.
Evidence: out/P14-R1-final.{log,xml}, P14-R1-compose-summary.json,
P14-R1-verification.json, P14-R1-state-{before,after}.json, P14-report.md.
All runtime/build Git objects equal 1980919 and candidate source e3045cf;
no image rebuild. p14-cand unchanged and healthy; all 16 container IDs/images/
start times/restarts/health equal before/after. No production/key/vault/timer,
prior-candidate/off-limits, merge, force-push or branch-deletion change.

Coordinator owns review/merge, CEO release approval, release and AC-6.
Memory Bank thread_3382b37af29b495e; final evidence/readback linked in external
out/P14-report.md. This session carries signals. No consumer Skill/package update
or gateway restart. Existing P14 artifact handoff/expiry remains 2026-12-28.
Started 02:55 UTC; acceptance/readback 03:08 UTC, within the 60-minute budget.


## P14-R1 — revision in progress (2026-12-08)

PRD readiness: PASS; approved PRD-v1 / record_9daa678b37df43db remains in force.
Direct / Production internal service; in-scope FR-2/FR-10 fixes. Budget 60 minutes
from 02:55 UTC. Plan: save Compose v2 unset/empty/configured comparisons against
GitHub main; correct release/rollback; run the full unchanged Python 3.12 suite
with work-mount basetemp; prove runtime/build/candidate unchanged; push branch,
update reports and one Memory Bank evidence record. No production/key/vault,
timer, prior-candidate or off-limits change.


## P14 — PASS; two-account candidate ready for review

AC-1–AC-5 pass under approved Bing PRD-v1; AC-6 remains after release.
Full frozen Python 3.12 suite: 5,364 passed, two deliberate skips, zero failures.
All 5,290 baseline identities retained; 76 new. Exact installed-runtime case
passes separately; root-only ownership behavior passes in a fake-only container.
Existing eight Bing test files remain unchanged. Focused: 307 passed, one skip.

Candidate p14-cand healthy on propel-mcp loopback 127.0.0.1:13077; image
sha256:3a9c0222962db9ddbeb5d6337f5e0a786d6f1af3629a1741f69b6b044fa1fa49,
built from e3045cf. All 86 app members and 75 distributions match source/lock.
Live single-account listing (32 sites) and one sitemap read (one row) equal
production apart from timestamps and added account_1. Invalid fake account_2:
healthy listing/read succeed; warning account_2_provider_error; unknown-site error
provider_error, never site_denied. Final local readiness available; no probe API calls.

Compose-v1 force-recreate failed after stopping/renaming only P14. Removed only
that verified task-owned stopped container and clean-created it; production calls
not repeated. Runbook uses named-service stop/remove/create with retained volumes.
Final census: production and 14 other pre-existing container IDs/images/start times
unchanged. No production env/secret-file change, vault access, merge or PR opened.
No real second key installed; no live two-real-account or signed-in continuity claim.

Branch feat/bing-two-accounts pushed; final doc-only head and evidence in
out/P14-report.md and out/P14-pr-description.md (base main). Memory Bank thread
thread_3382b37af29b495e, Two Bing Webmaster accounts. Coordinator owns review,
CEO release approval and AC-6. No consumer Skill/package update or gateway restart.
P14 worktree/validation/remote build/candidate/volume handed off, expiry 2026-12-28.
Started 2026-12-08 01:42 UTC; live acceptance/readback by 02:41 UTC, within four hours.
This session carries coordination signals. Earlier intake block is historical and
resolved by record_9daa678b37df43db; its original report is preserved separately.

## P14 — implementation and acceptance in progress

PRD readiness: PASS. PRD-v1 SHA-256 matches APPROVAL.md; CEO approval
record_9daa678b37df43db supersedes intake block record_e5cd988996624e14.
Direct / Production internal service. Approved separate Bing scope FR-1–FR-10;
AC-1–AC-5 here, AC-6 after approved release. Four-hour budget from 01:42 UTC.

Increments: (1) whole-set local custody/config/routing, existing Bing regression
and new fake transport cases (AC-1/2); (2) operator helper/runbook (AC-3);
(3) frozen full suite, pushed branch and reproducible candidate; isolated live
single-account parity and fake-second-account partial failure (AC-4/5);
(4) report, PR description and Memory Bank evidence/readback.
No production change. Four total accounts, not four additional files (PRD wins).
This dispatch session carries started/progress signals; no Agents target supplied.

## P12 — ISSUES_FOUND; branch/candidate delivered, decision required

Bounded attribution and Bing custody correction complete under PRD-v5 observability
and privacy controls, Direct / Production internal service. Branch
feat/transport-audit-attribution from main 47f4422 is pushed. No PR opened/merged.
Final full suite: 5,289 passed / one deliberate installed-runtime skip; that exact
case passes separately. All 5,290 unique identities have passing execution,
including all 5,171 baseline identities. Focused attribution: 119 passed.

Candidate p12-cand is healthy on propel-mcp, loopback 127.0.0.1:13076, image ID
sha256:b2e583719943024e9de296b17226eb7fa251c2946562bb102f4bd8be9899402e
from branch commit e8021e8. Later commits change tests/project records only;
all runtime/build inputs are identical. All 86 installed members and 75 locked
application/dependency distributions match. Network-none preflight passes.
Real SDK gsc_list_sites succeeds (four provider requests); no response data exported.

DR-P12-01: all-4xx session acceptance is incompatible with stateless production.
Actual GET/no-session 200, DELETE/unknown-session 405, stale-session POST after
candidate restart 200, unsupported protocol 400, wrong Accept 406. Correct reasons
are emitted; no protocol change or acceptance waiver. Supplemental real stateful
SDK fixtures prove the missing/unknown-session classifiers, not production behavior.
Coordinator/CEO resolves the criterion before acceptance; historical 400s remain
unknown until a future approved release and real connector observation.

Runbook fixes all nonexistent vault-project references and agent-fetch language;
CEO installs the existing Bing key from service-credentials / prod / /google-seo-mcp /
BING_WEBMASTER_API_KEY. No vault read or production credential/configuration change.
Production/P4 candidates and other service identities/images/start times unchanged.
One staging parser failure on inherited dependency FutureWarnings was recovered
read-only; all requests had completed, no provider call/recreate was repeated.

Report out/P12-report.md; PR description out/P12-pr-description.md, base main.
No fresh vulnerability scan/release qualification or actual signed-in Claude run
claimed. No consumer Skill/package/config change or gateway restart required.
Coordinator owns review/release decision and P12 artifact/container/volume disposal
through 2026-12-21. Started 18:56 UTC on 2026-12-07; verified staging/recovery by
19:36 UTC, within three hours. This dispatch session carries coordination signals.
Memory Bank thread thread_d5f3e776c28b44f3; final evidence linked in report.


## P11 — PASS; public client fixtures removed, no runtime release

Completed the bounded PRD-v5 public-source privacy correction, Direct /
Production internal service, on chore/redact-client-fixtures from e3be7b5.
Client domains and client-name prose now use reserved examples or generic
property labels. The wider inventory also identified two captured fixture
properties and historical name references; those are anonymized. Upstream tool
mentions and agency/provider/service domains remain intact.

The Bing smoke requires --site (or compatible --pilot), with no live default.
The exact supplied site must match the receipt and verified discovery; selector,
reflection, target and call-budget gates remain. No live smoke was performed.

Final full suite: 5,170 passed / one deliberate installed-runtime skip, zero
failures/errors, 607.114 seconds; that exact identity passes separately.
All 5,171 unique suite identities have passing execution, retaining all 5,167
P9 identities after identifier-only parameter renaming. Focused suite: 631 passed.
The initial order-dependent fixture failure and correction are in DECISIONS.md.

All 174 tracked text files pass the known-marker zero check, except the two
unchanged upstream product mentions. All 92 runtime/build inputs, including
src/, Dockerfile, production lock, Compose, packaging metadata, README and
LICENSE, are byte-identical to the base. Existing strict runtime’s 86 package/
data members still match. No build, deployment or consumer Skill/package update.

Evidence is outside Git: the work package’s out/P11-report.md,
P11-classification{,-final}.md, P11-public-audit.{py,json,log},
P11-full.{log,xml}, P11-runtime.{log,xml} and P11-test-summary.json.
The Coordinator owns PR creation/review/merge; no PR is opened here.
Current-tree cleanup only: history is neither rewritten nor certified clean.


## P9 — ISSUES_FOUND; close-out changes verified

Readiness PASS for the bounded package under approved PRD-v5, Direct / Production
internal service; branch chore/close-out from e8807a1, two-hour budget. Completed
repository cleanup and redacted PRD filing (Phase 6), candidate-only transport
diagnosis (FR-7) and full regression verification (AC-5.4). Only documentation and
two file removals change; application/tests/scripts/build recipes are unchanged.

Filed [the public PRD](docs/planning/v1/PRD.md). Removed tracked ORIGIN.md and
unused deploy/image-build/google_seo_mcp-0.8.5-py3-none-any.whl. The Dockerfile
already builds from current source. Local ignored worktree custody remains.
Full source suite: 5,166 passed, 1 intentional installed-runtime skip, zero
failures/errors in 629.40 seconds. That exact identity passes separately; all
5,167 full-suite identities have passing execution. All 86 existing qualified
installed application/data members equal this branch. Counts are not summed.

[Transport diagnosis](docs/mcp-transport-diagnostics.md): SDK initialize/list/ping
succeeds; GET stream 200, DELETE 405 and stale-session POST 200. Unsupported
version POST returns 400, but the historical requests' method/route/cause remain
unverified. DR-P9-01 requests a small separately scoped diagnostic follow-up;
no client-impacting fault or harmless explanation is established.
DR-P9-02 requests separate sanitization/disposition of inherited client markers
in legacy docs/scripts/tests; P9 adds none. See [decisions](DECISIONS.md).

No production change, image build, server-code change, merge, force push or
branch deletion. Production/new-candidate IDs/images/start times remain unchanged
and healthy; candidate-only synthetic authentication fixture removed/read back.
No live GitHub/Google calls. No consumer skill/package update or reconnect needed.
Coordinator reviews out/P9-pr-description.md with base feat/gsc-team-integration,
resolves the two findings and owns Phase 6 merge/equivalence/closure. Prior
acceptance records and the independent P10 disposition are not re-certified here.
Local report/evidence: out/P9-report.md, P9-test-summary.json, P9-full.{log,xml},
P9-runtime.{log,xml}, P9-candidate-probe.json, P9-readback.json, P9-public-audit.json.
Task-owned worktree/test roots handed off through 2026-12-21; no runtime logs in Git.


## P8 — registration compatibility PASS; ready for Coordinator review

Readiness PASS: CEO-approved PRD-v5 FR-7 / AC-7.7; Direct / Production internal
service. Coordinator dispatch from integration 3cb1d66, branch feat/dcr-compat;
two-hour budget. Reproduced confidential-method and claudeai-scope registration
400s offline before changes. Completed compatibility, safe refusal audits, offline
regressions and candidate qualification. No production change authorized or made.

Source implementation 74cceeb: full source suite 5,166 passed / one deliberate
installed-wheel qualification skip, 580.11 seconds; that exact case passes
separately against the candidate wheel. Focused suite 191 passed; installed-wheel
OAuth/hosted-GSC/integration subset 171 passed. Overlapping subsets are not added.
Public/confidential clients, unknown scopes to actual tools, every-client login
gate, secret/method binding and hash-only durable storage, exact redirect, PKCE,
resource/replay/refresh and private route/reason audit tests pass offline.

Candidate: all five dispatched registration bodies plus Basic return 201;
confidential missing/wrong secrets 401; non-Claude redirect 400; 401 MCP challenge
and bearer gsc_list_sites pass. All 86 application members and 74 locked dependencies
match. Production and every sibling ID/image/start remain unchanged and healthy.
Only p4-cand-new is recreated, using its existing isolated OAuth volume. No live
GitHub OAuth, merge, PR creation, consumer/profile/gateway or dependency change.

Final immutable image/head, complete-suite and candidate receipts, limitations,
release delta and PR copy: /home/propel/work/google-seo-large-queries/out/P8-report.md.
This documentation-only close-out preserves all tested application/test/build bytes;
the exact pushed head is rebuilt and read back on the authorized candidate.
Coordinator owns review/promotion under the existing CEO release approval; actual
Claude Desktop AC-7.7 and signed-in continuity remain post-promotion checks.
No consumer skill/package update; reconnect the failed connector after promotion.
Task artifacts/worktree are handed off through 2026-12-21. No open decision request.

## P7 — sign-in correction: source acceptance PASS

Readiness PASS: approved PRD-v5 FR-7, Direct / Production internal service;
base bb79dd6, branch feat/oauth-allowlist-dcr, four-hour budget. CEO decision
record_14e4fa819f8e447b supersedes the historical shared-client-only gate below.

Implementation d9661a0 plus exact configuration-field census correction ad16b20:
full suite **5,089 passed, 1 intentional runtime skip**, zero failures/errors;
that exact skipped identity passes separately against the installed candidate
wheel. Installed-wheel OAuth/paging subset **103 passed**; focused OAuth **68
passed**. All 5,090 current unique identities have passing execution across runs;
overlapping subsets are not summed. Source/build inputs remain unchanged by this
status-only handoff. No new runtime dependency or build-file change.

SDK public DCR, sole Claude redirect, every-client callback allowlist and fail-closed
empty/missing configuration pass offline with fake GitHub. Team secrets remain
required; client binding, PKCE, resource checks and refresh rotation remain. The
candidate proves DCR metadata/registration/refusal/challenge and bearer gsc_list_sites.
Immutable final image/build/readback receipts, counts and release instructions:
/home/propel/work/google-seo-large-queries/out/P7-report.md and P7-promotion.md.

Only p4-cand-new is replaced; production and p4-cand-old remain unchanged. No
live GitHub OAuth, main merge, PR creation, profile/gateway or production change.
AC-7.7 and real signed-in AC-7.5 continuity remain CEO post-promotion checks.
No open implementation decision request. Coordinator opens/reviews the PR with
base feat/gsc-team-integration and obtains release approval. No consumer skill/
package update; reconnect the failed Claude connector to refresh OAuth metadata.
Task-owned validation artifacts and candidate custody are handed off through
2026-12-21; original P4 state/custody retain their existing Coordinator expiry.

## P4b — staging gaps PASS; promotion custody handoff unresolved

The approved before/after comparison returns 2,099 identical ordered rows.
The one-day paging case returns 5,000 unique keys and directly observed batches
(offset/requested/returned) 0/5,000/5,000 then 5,000/5,000/0. The two-day case
returns 7,977 unique keys, with batches 0/5,000/5,000 then 5,000/5,000/2,977.
Both audit records for the large test property report `google_requests=6`; that counter includes
Google routing/discovery sends and is not just the two analytics batches.

This package changes documentation only. The runbook now names the approved
`service-credentials` / `prod` / `/google-seo-mcp` OAuth custody, vault-first
team-pair generation and root-owned protected materialization. Historical Bing
instructions are untouched; their nonexistent `cypher` project needs a separate
operator correction. No product code, tests, dependencies or image changed.

Release is still gated on an identified approved materializer, verified exact
folder-scoped reader and root installation path, protected-main/source-image
qualification and CEO approval. Historical `cypher-agent` Bing approval is not
proof of the new folder grant. No secret value was read from the vault. AC-7.5
live signed-in continuity follows AC-7.7 on production, per the Coordinator.

Report and executable nonsecret release procedure:
`/home/propel/work/google-seo-large-queries/out/P4b-report.md` and
`P4b-promotion.md`. Evidence: `p4b-summary.json`, `p4b-batch-audit.json` and the
private per-call responses in the same directory. Both candidates remain healthy
on their unchanged images; the temporary test observer was removed and original
launch restored. Production ID/image/start stayed unchanged and healthy. No new
full-suite run is claimed; accepted PI tests and P4 audit disposition carry forward.
No consumer skill/package update; approved promotion changes the image/metadata.

## PI — PASS, integration ready for Coordinator review

Verified implementation: `3ddbdabb74bde177a168c0f2f86b125526349bea`. Real merge commits: `b858380` (P2) then `3ddbdab` (P3); both accepted tips are ancestors. Only `feat/gsc-team-integration` is pushed; main remains `36f6ba8`.

- Complete merged suite: **5,064 passed, 1 skipped**, zero failures/errors, 599.09 seconds. The exact skipped installed-runtime inventory case passes separately. All 5,065 collected identities have passing execution across the runs; overlapping subsets are not added to the total.
- Installed-wheel subset: **78 passed** (43 OAuth, 34 P2 hosted-path, one PI cross-feature case), zero skips/failures. All 86 installed application files match merged source; Python 3.12.13, MCP 1.30.0, unchanged runtime lock.
- New PI test signs in through offline GitHub responses, makes two multi-batch GSC paging calls through actual HTTP admission/SDK/router/guarded transport, and checks exact per-call counts and `github:invented-person` audits in the actual safe sink. One shared counter object, no cumulative leakage.
- Eight conflicted files resolved without dropping behavior or weakening tests. One audit code union and one counter owner (`consumer_auth`); P2 output scanning/error propagation and P3 OAuth admission/routes/buckets remain.
- GitHub reports zero check runs/status contexts (empty combined pending), not hosted CI success. No workflow is declared. One inherited Starlette TestClient deprecation warning. No open decision request.

Evidence: `/home/propel/work/google-seo-large-queries/out/PI-report.md`, `PI-test-summary.json`, `PI-full.{log,xml}`, `PI-wheel.{log,xml}`, `PI-runtime.{log,xml}`, and `PI-installed-provenance.json`. PR description: `PI-pr-description.md`; explicitly supersedes PRs #12 and #13. Final documentation commit does not change tested code/tests/build inputs.

Next: Coordinator opens/reviews the integration PR, then dispatches Phase 4. No production/container/live Google/live GitHub OAuth checks were run; staging, real sign-in, Windows and promotion acceptance remain later phases. No consumer skill update; rebuild the server package/image for authorized staging and refresh cached tool metadata at approved promotion. Worktree retained per dispatch; task validation artifacts handed off with expiry 2026-12-21.

## PI — plan and readiness

Readiness PASS for this bounded Direct / Production internal service package: approved PRD-v4 and accepted P2/P3 branches. No new scope or deployment authority.

Plan (four-hour budget): merge P2 then P3 preserving history; unify counter and audit schema while retaining all paging/OAuth controls (AC-1–6, AC-11, offline AC-7); add OAuth-user paging/audit coverage; run complete source suite with executable task-owned basetemp plus installed-wheel OAuth and hosted paging; push only the integration branch and hand off evidence. Live staging/production checks are excluded.

Historical package results follow; the PI result above is the current integration state.

# P2 — PASS, ready for Coordinator review

P2 implements PRD-v4 FR-1–FR-6 and FR-11 on `feat/gsc-large-queries`, from `36f6ba8f583a936c1c18b64922d17248a3f14cb7`. Direct / Production internal service. Readiness PASS: CEO Option A (`record_32ed6e613e91405c`) resolves P1's aggregate admission gap.

## Verified result

- Full suite on implementation `a75aca0e3d9eec65a90a636e232bf20e86eb8837`: **5,020 passed, 1 skipped**, zero failures/errors. All 4,881 existing cases and 140 new P2 cases were included. The inherited skip requires a separately qualified production-wheel interpreter; no wheel/image qualification is claimed here.
- All 23 P2 exit criteria pass: AC-1.1–1.4, 2.1–2.2, 3.1–3.3, 4.1–4.4, 5.1–5.4, 6.1 (unit), 11.1–11.5.
- Actual hosted `gsc_search_analytics` returns 25,000 rows with output over 2 MiB. Actual `gsc_quick_wins` returns 60,000 rows and stops at 250,000 of 300,000 available rows. Real handlers, SDK, property/account executors and guarded transport run; the final HTTP adapter is fake.
- Safe errors, full credential scanning, unchanged per-response bounds, strict paging and validated audit fields are pinned by tests. No open decision request.

## Evidence and handoff

Full report and PR description: `/home/propel/work/google-seo-large-queries/out/P2-report.md` and `P2-pr-description.md`. Machine evidence: `P2-release-suite.log` and `P2-release-suite.xml` in that directory. Python 3.12.13, MCP 1.30.0, production locked dependencies plus scoped test extras. Use an executable task-owned `pytest --basetemp` if `/tmp` is `noexec`.

Architecture and numeric-limit audit: `docs/gsc-large-queries.md`. Decisions and failed-proof corrections: `DECISIONS.md`.

Coordinator opens/reviews the PR and resolves P3 overlap; do not merge from P2. No production change, live Google calls, production-host build/container, new runtime dependency or consumer/profile change. Live property, schema, timing and memory checks remain Phase 4. Release must rebuild the package/image; consumers should refresh cached tool metadata after promotion. No consumer skill update is required.

# Project status

## P3 — team access: offline build complete

FR-7/FR-8 are ready for Coordinator pull-request review on `feat/team-access-oauth`.
No merge or production deployment has occurred. The base remains `36f6ba8`.

- AC-7.1, AC-7.2, AC-7.4 and AC-7.6 pass offline with fake GitHub responses.
- AC-7.3 bearer authentication/SDK behavior passes offline with invented credentials;
  the live incumbent connection is not certified by these tests.
- The full existing suite passed 4,922 tests with one installed-runtime qualification
  skip. That exact case passed separately. The final test-only PKCE addendum passed
  in the 43-case installed OAuth subset. All 4,924 final collected case identities
  have a passing execution across these runs; overlapping subsets are not summed.
- All 86 application source/data files match the installed wheel. Failed setup and
  preliminary qualification attempts are retained outside the repository, not passes.
- The approved 52-tool production manifest, bearer registry and provider controls
  remain. No new runtime dependency or framework migration was introduced.
- The accepted build/release procedure and personal-key lifecycle are installed in
  [the production runbook](docs/production-runbook.md), along with OAuth custody,
  configuration, exact callbacks and isolated state-volume preparation.

Next: the Coordinator opens/reviews the PR and reconciles the parallel large-query
branch. The operator prepares the two distinct credential pairs and candidate state;
real container recreation, ingress, live connector and Windows acceptance remain at
Phases 4/5. No consumer skill/configuration update is required for existing bearer
users. The server image must still be built and qualified under separate authority.
