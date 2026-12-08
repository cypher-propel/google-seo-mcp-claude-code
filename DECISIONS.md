# Decisions — integration

## P14-R1 — acceptance confirms no runtime rebuild

Saved v2 rendering and load_runtime_config checks pass; full suite passes 5,364
cases with two existing skips and no failures. Tests are unchanged. Runtime/build
Git objects equal both original P14 head and candidate source. Keep p14-cand as-is;
all 16 containers have unchanged ID/image/start/restart/health metadata. Release
is not performed or re-proven here; production's command authority is the
Coordinator's dispatch. Existing post-approval release/AC-6 gates remain.

## P14-R1 — correct Compose forwarding and production release procedure

Coordinator review confirms two FR-2/FR-10 defects. Ship the additional-file
mapping in Git; do not ask the operator to edit production Compose. Empty/unset
means no extra files. Compare rendered configuration with origin/main at
1dea5c036f6f9462803a16adb3930e6253ffa1ec; local main is stale and is not the
review base. Use synthetic values only; never open production deploy.env.

Use the exact Coordinator-provided Compose v2 plugin command for release and
rollback, with explicit project/file/service, --no-build --no-deps --pull never
--force-recreate. This supersedes P14's v1-derived release recommendation below;
retain that observation only as historical staging evidence and a short fallback.
Keep the reviewed mapping on rollback; remove/empty only the setting and restore
the previous image. Name protected deploy.env by role, not location.
No image rebuild: src, Dockerfile and requirements-production.lock must remain
identical to both 1980919 and candidate source e3045cf. Keep p14-cand untouched.



## P14 — staging recovery and handoff

Single-account real-provider comparison completed and was persisted before the
Compose-v1 force-recreate failed. Readback found only P14 stopped/renamed. Verify
its owner/source/expiry/image/stopped state, remove only that artifact, and use
clean-create with the same image, configuration and retained state volume. Do not
repeat production calls or touch an earlier candidate. The second-account proof
uses actual installed tool functions in the candidate; hosted SDK was exercised
by the single-account proof. All required provider outcomes pass.

Use service-only stop/remove/create in the release runbook to avoid the observed
Compose recreate path. No production recreation was tested or authorized here.
No new dependency/base-image change or current vulnerability-feed clearance is
claimed. Existing release qualification and CEO approval remain with Coordinator.
Hand off P14 artifacts, candidate and volume through ORIGIN expiry 2026-12-28;
one-shot and failed-recreate containers are removed, earlier work remains untouched.

## P14 — validation environment and error-code compatibility

Default `/tmp` is mounted noexec. Real executable-fixture audit tests fail there
before their intended assertions. Options: use existing executable work-mount
pytest basetemp (chosen, matches P12); change host mount controls (unnecessary and
outside scope); weaken/mock executable assertions (rejected). All 50 affected
audit-path tests pass on the work mount. Earlier default-temp runs are diagnostic
only, not final acceptance; no project source fix is needed for this environment.

Bing already maps HTTP 400/JSON provider faults, including some rejected keys, to
opaque provider_error. Preserve this single-account contract and permit bounded
account_N_provider_error warnings/partial discovery; never infer undocumented
ErrorCode meanings. Fake tests cover HTTP 400 and HTTP 200 fault bodies as well as
403, 429 and transport timeout. A healthy empty inventory remains empty plus a
failed-account warning, not a false overall account failure.

## P14 — approved scope and bounded design

Approval hash verified against immutable PRD-v1. Cap is three additional files,
four accounts total. Preserve primary path/version/file and single-file tests.
Whole-set local custody fails closed; only upstream rejected/rate-limited/timed-out
accounts permit partial discovery. Verified ties use lowest position. Existing
request deadline/rate/slot gates remain. No new dependency or protocol inputs.
AC-6 remains Coordinator-owned after CEO-approved release and second-key install.
No credentials/vault access, production mutation, earlier candidate or timer change.

### P12 final verification and staging recovery

Final complete frozen-source run: 5,289 passed, one deliberate installed-runtime
skip, no failures/errors, 940.618 seconds; exact runtime case passes separately.
All 5,290 identities have passing execution, retaining all 5,171 baseline cases.
The source suite's new helper import is package-qualified, not tests-PYTHONPATH
specific. Earlier full diagnostic/census/import failures are retained, not accepted.
The final image has identical runtime/build bytes to the final branch and matches
all 86 installed application members plus 75 distributions (74 dependencies/app).

Candidate requests and real MCP SDK tool success completed before the driver's
JSON-only log parser encountered dependency FutureWarnings. Stop request replay:
read-only recovery admits only the known warning categories, verifies all emitted
audit records and unchanged siblings, and persists the recovered receipt. No
provider call or recreate is repeated. The corrected driver parser was not rerun.
This is an evidence-reader correction, not a product/logging-policy relaxation.
Only p12-cand remains, healthy with separate state and process-only bearer hash;
one-shot task containers were removed. No current vulnerability scan/disposition
or actual Claude acceptance is claimed; later promotion retains those gates.


## P12 — bounded attribution, no protocol change

DR-P12-01 (Coordinator decision requested): the requested all-4xx session matrix
conflicts with the production stateless composition. Real local SDK/socket
requests return GET/no-session 200, DELETE/unknown-session 405 and stale-session
POST 200. Alternatives: accept diagnostic evidence of existing stateless behavior
(recommended); test a separate stateful SDK fixture as supplemental classification
proof; or request CEO-approved transport/session redesign. The supplemental real
stateful SDK fixture proves missing/unknown session classifiers, but is not a
production-equivalent app or acceptance substitute. No criterion is silently waived.
Continue independent fields, runbook, regression and candidate work.

Preserve all admission and OAuth route rules. Add method/path_class/presence/
header-version/refusal enums only; inspect at most 512 response bytes for an MCP
4xx and emit no response text. Use exact edge rejection codes. SDK INVALID_REQUEST
is shared, so distinguish fixed SDK message prefixes without storing suffixes.
Keep constant auxiliary space for header diagnostics; scan for truthful presence
even beyond the admission count limit, without copying large names/values.

Two offline successful-tool attempts using the shared fake LiveServer returned
provider_unavailable despite valid HTTP/SDK exchange. Do not expand that fixture:
options were repair its provider fake, use SDK initialize/list/ping locally, or
prove real tool success on the required candidate. Choose the latter two. Retain
failed focused outputs; live tool acceptance remains candidate-only. Extend only
the explicit audit-field censuses in existing logging tests; preserve all privacy
and exact-type assertions. Initial full runs started before final source freeze
are diagnostic only, not final acceptance.

Correct Bing custody to service-credentials / prod / /google-seo-mcp /
BING_WEBMASTER_API_KEY; CEO enrolls/installs the existing key. Never fetch the vault,
rotate credentials, modify production or reuse an earlier candidate's writable state.
P12-owned artifacts/candidate are handed to Coordinator through 2026-12-21.


## P11 — current-tree client privacy; no runtime release

Apply the Coordinator’s bounded follow-up under the approved PRD public-source
privacy control. Replace a client domain and client-name prose with reserved
examples or generic property descriptions. The wider inventory also found two
business-property domains in captured PageSpeed data; anonymize those, fixture
keys and branded asset basenames without changing any audit measurements.
Keep upstream tool names and agency/provider/third-party service hosts intact.

Retain --pilot compatibility and add --site as its alias. Both require an
explicit operator value, without a live default. Bind qualification receipt,
verified discovery and selectors to that exact value. The built-in example
constant serves synthetic fixtures only. Keep fixed hosted target, receipt,
credential-reflection, no-retry and call-budget checks. No live smoke is run.

Full-suite verification initially exposed one fixture-order dependency: changing
the example hostname changes its lexical position relative to the unchanged
decoy. Update the exact expected order, preserving deterministic-sort behavior;
do not change product sorting or weaken the assertion. Initial run: 5,169 passed,
one failure, one intentional runtime skip, 632.51 seconds; retained as rejected
evidence in out/P11-full-initial.{log,xml}. The corrected focused suite passes
631 cases. The complete final rerun passes 5,170 cases with one deliberate
installed-runtime skip; that exact case passes separately. All 5,171 unique
identities have passing execution, including all P9 cases after identifier-only
parameter renaming. No assertion or product sorting was weakened.

This corrects the current tracked tree, not public Git history. Do not rewrite
history or deploy: all runtime source, packaging/build inputs and Compose remain
identical to the approved base. Keep inventory/check scripts and raw execution
output outside the repository. Coordinator owns review, PR creation and merge.


## P9 — public filing, repository cleanup and transport uncertainty

File the approved PRD-v5 content at docs/planning/v1/PRD.md per the close-out
brief. Replace the CEO's real GitHub login with "the CEO's GitHub login" and
replace client names/domain/URL selectors with generic client descriptions.
Replace the CEO's first name with the role in credential-blocker prose. Retain
all opaque Memory Bank references; none contains a client name. Preserve the
approved requirements and historical chronology, including the AC-8.1 wording;
the later CEO drop decision is tracked separately, not silently rewritten into
this filed version. Later requirement changes require a new version folder.

Remove ORIGIN.md from Git while preserving an ignored local worktree-custody
note. Also remove deploy/image-build/google_seo_mcp-0.8.5-py3-none-any.whl: it is
an obsolete generated artifact, not a current build input. Dockerfile lines
29–45 already build and verify the application from src. No build recipe changes.
No other tracked work-folder, runtime log or evidence output was found to remove.

DR-P9-01 (OPEN, Coordinator): choose a small separately scoped privacy-safe
method/route/refusal audit follow-up, a controlled ingress observation, or accept
the unresolved minor diagnostic risk. Recommend the first. Candidate SDK traffic
and explicit GET/DELETE/stale-session probes do not reproduce the reported 400s.
Unsupported protocol versions do, but historical request headers/routes are not
available. Do not call an unobserved cause harmless or prescribe a protocol fix.
Full details: [transport diagnosis](docs/mcp-transport-diagnostics.md).

DR-P9-02 (OPEN, Coordinator): dispatch a separate public-repository sanitization
of inherited client-name/domain literals, or obtain the CEO's explicit disposition.
A targeted baseline scan found known client markers already present in README,
STATUS, the runbook, slideshow, the Bing smoke script and legacy tests. P9's new
content introduces none. Recommend a bounded follow-up replacing fixtures with
invented identifiers while preserving exact matching/admission tests, followed by
the full suite. Do not alter scripts/tests or rewrite Git history in this
otherwise documentation/file-removal package. No secret value was identified by
this targeted marker check; it is not a whole-history secret scan.

Use a short-lived synthetic access-record fixture only in the existing isolated
candidate database to exercise the actual hosted transport without a recreate,
key-registry rotation or real GitHub/Google calls. Keep plaintext in the probe
process, remove its exact hash row in finally, and read back its absence. This
fixture is not live OAuth acceptance. No auth configuration or server code changes.

Phase 6 merge and main/production equivalence belong to the Coordinator after
P9 review and the independent P10 result. P9 does not close the scope or thread.

## P8 — supersedes P7's public-only registration restriction

Coordinator dispatch under approved PRD-v5 FR-7 / AC-7.7: accept public and
confidential DCR plus unknown scope labels; the configured GitHub account gate
is unchanged. Reproduced both registration refusals offline at 3cb1d66 before
fixing them. The actual failed Claude request was not captured; neither hypothesis
is asserted as the exclusive cause of the CEO's failure.

Reuse the pinned SDK RegistrationHandler for secret issuance, and adapt existing
authentication to compare only the stored confidential-secret digest. Bind each
dynamic client to its requested Basic/Post method for code and refresh exchanges;
retain the pre-registered client's existing Basic/Post compatibility. Omitted
registration method remains public. Normalize unknown scopes to the service's
single mcp capability only after bounds/duplicate checks; no new permission or
upstream GitHub scope. Preserve allowlist, epoch, PKCE/resource, lifetime and count
controls. Check literal token redirect before SDK URL canonicalization too.

Use the existing marked audit sink, bounded OAuth route/code enums and no consumer
identity for refusals. The HTTP edge records admission/method/outer failures;
route adapters supply safe protocol reason codes without request/error descriptions.
No new dependencies, build-input changes or logging subsystem.

Current Anthropic documentation says DCR registers Claude as public, confirms the
hosted callback and JSON registration/form token encoding, refresh rotation and
10-second OAuth endpoint timeout (30 seconds refresh). It does not publish an
exact DCR/authorize/token payload or promise a claudeai scope. Thus P8 tolerates the
dispatched observed probes rather than claiming documentation proves that Claude
sent them. The MCP specification supports public and confidential clients and
requires resource binding; it does not reserve the claudeai scope. No CIMD,
loopback redirect, new grant or broader scope support is added.
Sources: https://claude.com/docs/connectors/building/authentication and
https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization .

Security review scope: changed registration/authentication/audit paths and SDK
composition, existing approved dependency locks. No new third-party code adopted;
no fresh repo-wide vulnerability or image-feed scan claimed. Only p4-cand-new may
be replaced; production, p4-cand-old, credentials and agent runtimes stay unchanged.

## P8 — verification and candidate-custody correction

Source full suite and focused acceptance pass; the exact installed-runtime skip
passes separately and 171 installed-wheel OAuth/GSC/integration cases pass. The
candidate accepts all dispatched bodies and Basic, enforces confidential secrets,
logs safe refusal reasons, and runs bearer gsc_list_sites. Final exact-head image
and full receipts are external in out/P8-report.md, not runtime logs in Git.

The first candidate setup attempted an ordinary copy of prior synthetic credential
files; their private service-only permissions correctly refused it before any
container mutation. Do not bypass custody permissions. Preserve the existing
read-only synthetic mount and OAuth volume; add a separate task-owned hash-registry
mount. No identity material is read, reminted or exposed. The corrected setup
passes. An installed-wheel test invocation used the wrong hosted-test filename;
it collected nothing and is retained as rejected evidence, followed by the passing
actual module run. Neither setup attempt is counted as acceptance.

## P7 — approved gate correction (supersedes P3's shared-client-only gate)

Apply CEO decision record_14e4fa819f8e447b / PRD-v5 FR-7: automatic
registration and a configured GitHub login allowlist on every callback, including
the pre-registered team client. Missing/empty configuration refuses everyone.
The unredacted local PRD contains real identifiers and is not copied to this public
repository; public source, tests and guidance contain invented identities only.

Use pinned MCP SDK RegistrationHandler, with a bounded JSON/duplicate-key/exact
redirect adapter. Select public DCR clients (token_endpoint_auth_method=none), not
SDK's confidential default: Anthropic's connector authentication documentation
explicitly says DCR registers Claude as a public client. Default omitted method to
none and refuse other methods for DCR. Advertise none in SDK metadata alongside
existing confidential Basic/Post. The team client always requires its secret;
public registration cannot downgrade it. S256 PKCE, exact resource binding,
single-use codes, short access lifetime and refresh rotation remain unchanged.
Sources: https://claude.com/docs/connectors/building/authentication and
https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization .

Persist registrations in the existing private hash-indexed SQLite store (no client
secret issued): 1,024 clients, <=4,096 encoded metadata bytes each, 90-day lifetime.
These allow generous light-team reconnections while bounding unauthenticated
registration storage. Expired clients must register again; new requests reclaim
expired/old-epoch rows. The existing 10,000-record/64-MiB global ceilings remain.
Client IDs bind every state/code/token/refresh path; no cross-client exchange.

Bind the normalized allowlist into the existing epoch. A change invalidates old
OAuth grants and registrations, including pre-P7 grants, rather than letting an
account removed from the list continue via old tokens. Bearer keys are unaffected.
This is the fail-closed migration; the CEO reconnects the desktop connector after
promotion. Case/order-only equivalent lists keep the same epoch.

Reuse the accepted source-suite interpreter and locked runtime dependencies;
no new third-party code, dependency or image build input. Review is scoped to the
changed auth/config/registration execution paths, not a fresh whole-repo security
scan. Stage only p4-cand-new with candidate-owned custody and state; leave production,
p4-cand-old, their images and all agent/gateway profiles unchanged.

P7 review/verification correction: retain the existing 4,096-character team-client
ID admission limit (a first draft incorrectly capped lookup at 256). The new
regression pins compatibility. The first full run found only the exact runtime
field census missing github_allowed_logins; extend that explicit expected set,
not the validator or the test's strict equality. The final full suite passes
5,089 cases with one intentional installed-runtime skip; that exact identity
passes separately. Installed-wheel OAuth/paging subset passes 103 cases.

## P4b — Coordinator disposition and documentation boundary

Apply `record_559b8b10b7354169`: use the explicitly approved domain selector for
AC-1.8; prove the empty second analytics batch for AC-3.5; carry the accepted
shared-image audit disposition; run real AC-7.5 continuity after AC-7.7 in Phase 5.
No product fix or extra Google business call is authorized in P4b.

Use a temporary candidate-only Python line observer to emit offset/requested/
returned cardinalities after real guarded SDK responses. Do not alter installed
code, response handling or security checks. Restore the original launch and
remove the observer after collecting the four authorized hosted reads. Both
candidates remain running; their plaintext test tokens exist only in the caller
process and only hashes persist.

Correct current OAuth custody instructions to `service-credentials` / `prod` /
`/google-seo-mcp`; no current OAuth-specific `cypher` project reference existed,
so add the missing authoritative location and vault-first team generation order.
Keep historical Bing paragraphs byte-identical. Their `cypher` project cannot
be a valid current retrieval target; the actual Bing location is unverified and
must not be inferred from OAuth custody.

No approved executable materializer/target-folder reader was established.
Considered: invent a new injector; borrow a broader identity or Docker host
access; retain the explicit operator handoff and finish independent work.
Choose the third: it respects credential custody and does not hold up the live
paging proof or documentation push. The Coordinator obtains the existing helper,
its exact machine identity and the CEO/vault administrator's scoped read grant
(if absent), plus the root-capable production installation step. Historical
`cypher-agent` approval alone is insufficient; current folder access is
unverified, not a proven denial. No grant or secret value was changed/read.

## PI — preserve both packages

Own the single Google request ContextVar in consumer_auth; clients re-exports that same object for existing callers. Count once immediately before each admitted requests transport send. Keep P2's one set/reset pair and paging context; remove P3's duplicate reset. Use one SAFE_AUDIT_CODES union, including credentials_changed, and P2's 0–2**63-1 integer audit envelope (an audit scalar bound, not permission to send that many requests). Retain P2 safe errors/piecewise output scanning and all P3 admission/routes/buckets. Preserve stricter P3 audit value assertions; no existing test is weakened. Keep both historical project records below.

## PI — qualification and handoff

Merged implementation `3ddbdab` passed 5,064 source cases with one intentional installed-runtime skip; the exact skip passes in the isolated exact-lock runtime. The installed-wheel OAuth/hosted/PI subset passes 78 cases. Fresh collection has 5,065 unique cases and every identity has passing execution. No test was removed, relaxed or bypassed; P2's three acceptance files and P3's three OAuth/admission files are byte-identical to their accepted branches. No runtime dependency, lock or Dockerfile change. No new third-party code was adopted; accepted execution paths and the merge diff were reviewed, not a new repository-wide vulnerability audit.

Use source-suite mode with executable task-owned basetemp, plus independent installed-wheel subset and strict runtime inventory as accepted for P3. Source tests require checkout imports; installed proof excludes src from PYTHONPATH. The installed package and wheel each match all 86 source/data files. Host Python 3.12.13 is not final production-image qualification. CI has no declared workflow and GitHub returns no check contexts; do not call empty pending a pass.

No open decision request. Coordinator reviews this evidence composition and opens the integration PR superseding #12/#13. Neither old PR is closed and main is not merged here. All live staging and promotion criteria retain their existing phase and authority. Validation artifacts are handed off until expiry 2026-12-21; worktrees/branches are not deleted.

## PI — proof composition

The new combined test initially failed because fixture setup replaced the registry before ASGI construction, then because it assumed structuredContent although this registered handler returns TextContent. Considered three paths: reuse the established fixtures with correct setup order and parse the existing text response; construct an independent app/provider harness; or split identity and paging proof into separate tests. Choose the first: it is the smallest real end-to-end test and retains OAuth admission, SDK, router, transport and actual audit sink. No application change or weakened acceptance is needed; rejected runs remain in external logs for Coordinator review.

# Decisions — P2

## Approved GSC aggregate admission

PRD-v4, CEO Option A (`record_32ed6e613e91405c`), supersedes P1 R11. Individual Google responses retain transport/wire/depth/reflection/deadline checks. Only the trusted Search Console paging helper uses separate assembled-row admission, at 25,000 rows per call or 250,000 for internal `fetch_all`.

The router exposes a distinct paging method, but delegates through the existing execution path. Fresh property membership, credential generation, identity locking and deadline checks still apply. Normal Google operations retain whole-result admission. Hosted outgoing chunk scanning is enabled by request-local evidence that the real GSC paging executor succeeded, not by the tool name or a caller argument.

## Scanner execution cost

Initial real hosted integration exceeded the unchanged deadline because identical lexical origins were repeatedly decoded. Options considered: cache completed identical checks; use compact cap-test rows while independently testing long output; or report large-cap acceptance blocked. Selected: bounded request-local/credential-local completed-check caching and compact cap fixtures, retaining distinct hosted >2 MiB and encoded boundary-reflection tests. No persistent caches or changed scanner rejection thresholds. Coordinator reviews this choice with the branch.

## Verification corrections, without weaker controls

The first complete run exposed 28 executable-fixture failures on `/tmp` mounted `noexec`, three stale audit-field assertions, and two registration-compatibility assertions. Use an executable task-owned `--basetemp` under `work/`; do not change executable admission or install Docker/audit tools. Extend the remaining audit-field census explicitly. Inspection of the pinned MCP SDK showed its pre-parser retains scalar JSON strings, so `StrictInt` already enforces the paging contract; remove the unnecessary metadata override and preserve incumbent list pre-parsing. The original registration tests pass unchanged. All 198 focused correction/hosted checks pass before the final complete rerun.

## Encoded-origin alignment

The final scan review reproduced an encoded-origin boundary escape: a base64 origin longer than one piece could have an invalid one-character tail at the correct decoding alignment. The red test missed its planted synthetic credential. Scan each bounded piece both whole and one character shorter; all ten long-output/alignment cases then pass, without changing individual-response limits or decoder budgets. The safe single-long-origin case still succeeds. This is an FR-11 credential-detection defect fixed in scope, not a new requirement.

## Public source and work isolation

No raw PRD is committed because it contains real client identifiers, forbidden in this public repository. The approved local PRD remains the contract; this redacted record gives takeover context. No new runtime dependency is introduced. The P3 working tree remains outside P2's write scope. Coordinator owns merge overlap, PR creation/review, and subsequent staging.

## Final qualification

Implementation a75aca0e3d9eec65a90a636e232bf20e86eb8837 passed the complete suite: 5,020 passed, one inherited production-wheel qualification skip, zero failures/errors. The executable task-owned pytest base directory fixes the environment issue without changing production checks. All 140 P2 cases and all 4,881 existing cases were included. No open decision request; live staging and promotion remain outside P2.

# Decisions

## P3 — team OAuth and personal keys

Use the existing MCP SDK-1 authorization/token handlers and Starlette composition,
not external FastMCP. Keep one confidential pre-registered downstream client, S256
PKCE, exact Claude redirect and resource binding. Disable DCR and client-metadata/
public-client alternatives. Keep upstream GitHub App credentials server-side and
separate from the downstream pair entered in Claude. No named-user allowlist.

Use verified GitHub logins in the reserved `github:` namespace; bearer registry IDs
cannot enter that namespace. Allocate consumer buckets lazily, bound their count,
and reclaim only expired idle history. Keep the existing per-consumer concurrency
and rolling-rate limits and the approved production manifest for both auth paths.

Persist opaque token hashes and atomic single-use grants in SQLite on a private,
writable named volume. A persistent random key binds the credential epoch, so a
credential change plus recreation invalidates prior OAuth grants. Do not retain
GitHub access tokens. Keep the root filesystem and secret mount read-only. A
candidate must use a distinct volume name even under a separate Compose project.

Keep the existing personal-key registry and its planned batched-recreate process.
Document operator mint/enable/disable steps rather than adding another key service.

## P3 — verification composition

Use isolated Python 3.12 with the unchanged hash lock for offline qualification.
The available older Python 3.11 emits dependency warnings that break existing strict
subprocess checks; Python 3.13 exposes an inherited private logging API removal.
The production image/Python pin is unchanged and still needs image qualification.

Use the existing source-suite mode and an owned executable pytest base directory:
the sandbox's `/tmp` is noexec and the historical HTTP wrapper assumes the same
parent/child interpreter. Qualify the explicit installed-runtime case separately
against an exact-lock wheel environment, and execute OAuth tests against installed
code as well. Alternatives were extending historical harness support or deferring
verification; neither is needed. No provenance, warning or executable guard was
weakened. Exact audit schemas were deliberately extended with the required safe
code and Google-request count, including assertions for their values.

The full existing run passed at `db00120`. The final implementation-test commit
`58c07a8` adds only an explicit omitted-PKCE regression, passed separately within the
installed OAuth subset. Fresh collection equals the union of passing case identities.
Application bytes have not changed since `87745de`. Evidence remains outside this
public checkout. The Coordinator reviews this composition and resolves parallel
branch overlap; no acceptance criterion or production gate is waived.
