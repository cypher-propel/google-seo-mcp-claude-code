# Restricted hosted production service

This runbook describes the release and operator acceptance procedure. It does not
assert that an image, deployment, public route, credential enrollment or canary
has completed. The parent release operator uses an authorized release builder;
build and deployment follow a reviewed, protected merge to `main`. Keep
qualification evidence and operator configuration outside
the public repository. Never copy secret values into a command line, transcript,
record, expanded Compose output or image.

## Active build and release path

Use this procedure for the next release. It supersedes older clean-checkout,
registry-transfer and builder-selection instructions below. The archived recipes
remain historical evidence, not active commands. This source-only update grants
no authority to build on the deployment host, retrieve secrets or promote now.
The Coordinator owns qualification; production promotion needs separate CEO approval.

1. Build on `propel-mcp`, through the approved `propel-mcp-server` route, as
   `devagent` using its existing Docker access, only after build authorization.
   Do not build from the unreconciled protected operator checkout. The existing
   production image was built in a separate historical builder context; do not
   reuse or overlay that context.
2. Obtain the exact reviewed, protected merged-main commit from the Coordinator.
   Fetch and verify its full 40-character SHA against `origin/main`; a mutable
   branch name or an uncommitted working tree is not a release input.
3. Create a fresh owned directory under
   `/home/devagent/work/google-seo-large-queries/`, with `ORIGIN.md` and an expiry.
   Export `git archive` of that exact SHA into a new empty build context. Compare
   the complete source/archive inventory before building. Keep qualification
   receipts outside the repository. Do not copy an operator environment or secrets
   into the context.
4. Build `linux/amd64` using the committed `Dockerfile` and
   `requirements-production.lock`. Pass `GOOGLE_SEO_REVISION` as the verified SHA
   and `SOURCE_DATE_EPOCH` as that commit's timestamp. Verify application
   source/archive/installed bytes, installed dependency versions, OCI revision and
   image ID. Complete the required final-image audit and staging acceptance;
   source tests or an older audit do not qualify the candidate image. Missing,
   unknown or nonzero scanner results STOP for disposition; retain raw evidence
   privately, without inherited waivers or global suppressions. Keep audit tools
   outside the production image and preserve the existing container hardening.
5. Retain the previous production image ID for rollback. Builder and production
   use the same Docker daemon: hand the release operator the qualified exact
   `sha256` image ID and its evidence. No registry push, pull or transfer is needed;
   do not invent a registry RepoDigest. A tag is only a human label. An off-host
   builder needs separately approved transport and receiving-ID verification.
6. After CEO promotion approval, select that exact image ID through the existing
   protected Compose environment mechanism. Compare scoped deployed configuration
   with the approved baseline before mutation; STOP on unexplained drift. Preserve
   existing secrets, Vector's keys, revocations, ingress and sibling services.
   Recreate only `google-seo-mcp`, using `--no-deps --no-build --pull never` and
   `--force-recreate`; never rebuild at deployment, prune or change sibling services.
   Do not print resolved environment values or full Compose/container configuration.
7. Read back the running image ID and revision, `/healthz`, local `/readyz`,
   unauthenticated `/mcp` 401 and its OAuth discovery challenge when enabled,
   authenticated exact 52-tool catalog and approved provider smoke. Use injected
   existing Vector credentials for its separately approved `gsc_list_sites` check;
   provider checks require their own exact selectors and call budget. Verify
   siblings and observe the required canary before claiming acceptance.
8. If acceptance fails, restore only the retained qualified own-service image and
   compatible scoped configuration, then repeat health/auth/catalog checks.
   Preserve registry revocations and OAuth security state; never restore an older
   state database to revive spent codes or revoked tokens. Unknown effects require
   read-only reconciliation before replay. Do not delete the OAuth volume on rollback.

The historical agency-union enrollment/SA-cutover requirements below still govern
any *new* upstream Google enrollment or cutover. They do not require re-enrolling
existing Google accounts for this additive team-access release. Google, Bing,
PageSpeed and SERP provider contracts remain unchanged.

## Team OAuth — operator setup and acceptance

Keep `GOOGLE_SEO_TEAM_OAUTH_ENABLED=false` (the source/runtime default) until the
operator completes custody and state setup and has approval to enable it. Existing
personal/agent bearer keys remain supported. Claude connects through automatic
dynamic client registration (DCR) as a public or confidential OAuth client. Every GitHub sign-in
must pass the configured login allowlist; registration alone grants no access.
Keep the upstream App and retained pre-registered confidential client separate:

| Setting | Fixed container path | Custody and purpose |
| --- | --- | --- |
| `GOOGLE_SEO_GITHUB_APP_FILE` | `/run/secrets/github-oauth-app.json` | Upstream GitHub OAuth App credentials; server only, never given to Claude or team members. |
| `GOOGLE_SEO_TEAM_CLIENT_FILE` | `/run/secrets/team-oauth-client.json` | Retained downstream pre-registered confidential MCP client; not required in Claude's automatic DCR settings and never downgraded to public authentication. |
| `GOOGLE_SEO_OAUTH_STATE_DIR` | `/var/lib/google-seo/oauth` | Writable named-volume state, not a secret-directory override. |

Each credential document is a strict JSON object with exactly `client_id` and
`client_secret`. Materialize them through the approved secrets mechanism into the
existing protected read-only `/run/secrets` mount. Do not put real client identifiers,
secrets, GitHub logins or client domains into Git, examples or qualification copy.
No GitHub access token is retained or accepted as an MCP bearer token.

The authoritative vault location is Infisical project `service-credentials`,
environment `prod`, folder `/google-seo-mcp` (CEO, 2026-12-07). Use this location
for this section's two OAuth pairs and the existing Bing key named
`BING_WEBMASTER_API_KEY` below.

The CEO has enrolled `GOOGLE_SEO_GITHUB_CLIENT_ID` and
`GOOGLE_SEO_GITHUB_CLIENT_SECRET` there; the approved operator materializes them
as `github-oauth-app.json`. At release, generate a separate cryptographically
random `GOOGLE_SEO_TEAM_CLIENT_ID` / `GOOGLE_SEO_TEAM_CLIENT_SECRET` pair through
the approved operator path into that same vault folder **first**, then materialize
it as `team-oauth-client.json`. Never print either pair or pass values on a command
line. These names are not runtime value-bearing environment settings.

Write both documents into `/home/propel/google-seo-secrets-oauth`, mounted
read-only at `/run/secrets`. Keep that directory `10001:10001`, mode `0700`, and
both documents root:10001, mode `0640`, regular, single-link and not symlinks.
The runtime reads paths only. Root is needed for protected host-directory traversal
and atomic installation/chown; do not loosen directory permissions or run the
service as root. Verify ownership, mode, strict two-field JSON shape and service
UID readability without showing contents, lengths, hashes or values.

Before retrieval, verify that the existing approved materializing identity can
read these four names at `service-credentials` / `prod` / `/google-seo-mcp`.
If no approved helper and folder-scoped reader are established, stop and ask the
Coordinator to obtain the CEO/vault administrator's approval for that exact read
scope and the production operator's root installation step. Do not build a new
injector, borrow another identity or fetch values to test access.

1. Have the CEO create the GitHub OAuth App with the exact **upstream** callback
   `https://google-seo.mcp.propel.marketing/auth/callback`. This is not Claude's
   callback. Keep the App pair server-side.
2. Retain the separate pre-registered confidential team-client pair through approved
   custody. Use automatic DCR for Claude; do not enter that shared pair as a
   prerequisite for connecting. Permit only the **downstream** redirect
   `https://claude.ai/api/mcp/auth_callback` for both Claude.ai and Claude Desktop.
   No wildcards, desktop origins or Claude Code loopback redirects are needed.
3. Initialize the named volume `google-seo-oauth-state` **before service start**:
   set its target directory owner to `10001:10001` and mode to `0700` through the
   approved operator volume-initialization mechanism. The source template does not
   initialize it. A newly created root-owned volume is not ready. Verify service-UID
   read/write access without printing state contents. Do not run the service as
   root, loosen permissions, write into `/run/secrets`, or make the root filesystem
   writable. Mount only this state volume writable at `/var/lib/google-seo/oauth`.
4. Preserve the hash-only SQLite OAuth durable state and persistent random epoch
   material in that volume across recreates. Treat both as protected security
   state; do not copy contents to logs or Git. No GitHub tokens are stored there.
   Candidate fixtures must use separate state, never production's live volume.
   Set the Compose-only `GOOGLE_SEO_OAUTH_VOLUME_NAME` to a distinct candidate
   volume name; its production default is `google-seo-oauth-state`. Do not point
   candidate and production at the same volume, even with different project names.
5. Set `GOOGLE_SEO_GITHUB_ALLOWED_LOGINS` in the protected operator `deploy.env`
   to a comma-separated list of approved GitHub logins. Matching is
   case-insensitive and exact, not a prefix, wildcard, organization or domain
   match. A missing or empty list refuses all GitHub sign-ins. Check the verified
   GitHub login against this list on every sign-in, including repeat sign-ins;
   neither DCR nor possession of the retained confidential client secret bypasses
   this gate. Keep actual login values outside Git and qualification copy.
   Set the enable flag to `true` only when ready. Add only the exact origin
   `https://claude.ai` to the existing `GOOGLE_SEO_ACCEPTED_ORIGINS` list as shown in
   the env template. Preserve Host/Origin validation and existing approved origins;
   do not infer a GitHub origin from the upstream redirect. Verify actual edge
   routing for discovery and OAuth endpoints before public acceptance.
6. Confirm public, bounded Host/Origin-checked routes when enabled:
   `GET /.well-known/oauth-authorization-server`,
   `GET /.well-known/oauth-protected-resource/mcp`, `GET`/`POST /authorize`,
   `GET /auth/callback`, `POST /token` and `POST /register`. Authorization-server
   metadata advertises `registration_endpoint`. Use the SDK registration handler,
   with the sole allowed redirect `https://claude.ai/api/mcp/auth_callback`.
   Accept `token_endpoint_auth_method=none` (also the omitted-method default),
   `client_secret_post`, or `client_secret_basic`. Public clients receive no secret;
   the SDK issues a secret once for confidential clients and only its hash persists.
   Require that secret using the registered method at code exchange and refresh.
   Unknown scope names, including `claudeai`, normalize to the sole `mcp` scope
   at registration, authorization and token exchange; they grant no extra access.
   Request/metadata bounds and exact redirect checks still apply before normalization.
   Every refused OAuth route writes an enum-only route/reason audit, with no
   request bodies, credentials, codes, tokens or GitHub login. MCP methods still authenticate.
7. Verify S256 PKCE, the exact downstream redirect and resource
   `https://google-seo.mcp.propel.marketing/mcp`, unchanged for both client types.
   The pre-registered team client still requires its secret using
   `client_secret_basic` or `client_secret_post`; a blank or wrong secret must
   fail, and registration cannot downgrade it to `none`. Unknown clients fail.
   Verify allowed-login acceptance and denied-login refusal on every sign-in,
   including missing/empty allowlist refusal. Sign-in maps each allowed, verified
   GitHub login to a separate consumer for the existing
   two-concurrent/60-per-minute limits and safe audit identity. Both auth paths
   expose the same unchanged 52 production tools, not the legacy catalog.
8. In separately authorized staging, verify negative client/registration cases,
   separate user limits, bearer compatibility, exact catalog equality, and session
   persistence after service recreation using the same protected state volume.
   Include public DCR, confidential-client downgrade refusal, allowlist changes,
   registration limits and expiry/re-registration in acceptance. Documentation is
   not live connector acceptance. After approved promotion, the CEO connects
   Claude to the existing MCP URL using automatic DCR, signs in through GitHub
   with an approved login and runs the approved `gsc_list_sites` acceptance check.

The operator owns custody, volume preparation and ingress checks; the CEO owns
live Claude Desktop/Claude.ai and Windows acceptance. These steps describe future
acceptance, not checks performed by this source-only update.

OAuth state files are `oauth.sqlite3` and `epoch.key` under the state directory.
The latter is generated privately on first initialization and reused, not enrolled
into `/run/secrets`. Credential changes take effect only after recreation; changing
either credential pair or the configured login allowlist changes the keyed epoch
and invalidates existing OAuth grants, registrations, tokens and pending sign-ins.
Re-register and sign in again after an allowlist change. This does not invalidate
personal/agent bearer keys. Keep
current security state on code rollback, and do not roll credentials back to revive
an old epoch. Refresh tokens rotate on use; an access token expires after one hour.

Persist DCR registrations in the same protected OAuth state volume, not process
memory or the image. DCR admits at most 1,024 clients, with at most 4,096 bytes of
metadata per client and a 16,384-byte registration request limit. Registrations
expire after 90 days; clients must re-register after expiry. These registrations
share the SQLite capacity with other OAuth security state, not a separate store.
The OAuth store holds at most 10,000 live records and a 16,384-page SQLite database
(normally 64 MiB, plus a bounded-by-transaction rollback journal), with expired
records reclaimed on writes. State/cookie lasts 600 seconds, a code 120 seconds,
an access token 3,600 seconds and a refresh token 2,592,000 seconds. Each token or
state uses 32 random bytes. Credential files and OAuth requests/queries are bounded
to 16,384 bytes; credential fields to 4,096 ASCII characters; GitHub responses to
65,536 bytes with a 10-second total exchange deadline. PKCE uses a 43-character
S256 challenge and a 43–128-character verifier. Consumer buckets are allocated only
on authenticated use, capped at 4,096 active/recent identities and reclaimed after
60 idle seconds without in-flight work; a full table rejects new identities rather
than evicting a live user's rate history. Bearer and `github:` identities cannot
collide. Audit tool records add an allowlisted safe `code` and `google_requests`
attempt count, including Google token refresh sends but excluding refused URLs;
zero means no admitted Google send, not a claim of a live provider result.

Protocol references: [Claude connector authentication](https://claude.com/docs/connectors/building/authentication)
describes DCR clients as public clients; [MCP authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization)
defines discovery, registration, PKCE and resource authorization. The sole callback
and capacity limits above are this service's admission policy, not broader client
support. S256, resource validation and rotating refresh-token behavior are unchanged.

## Personal keys — planned registry changes

1. Mint a separate random key per approved person or agent through the approved
   secrets mechanism, using at least 32 random bytes. Give each entry distinct
   `consumer_id` and `key_id` values under the existing schema below. Store only
   the lowercase SHA-256 digest in `consumer-keys.json`; deliver the plaintext
   once through approved custody, never a repository file or transcript.
2. Batch additions and enable/disable changes in an atomic protected registry
   replacement at a planned own-service recreate. Validate the existing strict
   hash-only schema, preserve Vector's entries and all revocations, and retain a
   nonempty active set. The process does not hot-reload the registry. Notify the
   existing consumer before the planned interruption; no other agent wiring is
   authorized by this procedure.
3. Recreate only the assigned service after approval. Verify new-key acceptance,
   disabled-key 401 and unchanged Vector acceptance. In staging, AC-8.2 disables
   only the test personal key, then verifies Vector's key still works; never
   disable a production key merely to manufacture test evidence.
4. For AC-8.1, the CEO uses this exact redacted command on the Windows PC and runs
   `gsc_list_sites` after connecting:

   ```sh
   claude mcp add --transport http google-seo https://google-seo.mcp.propel.marketing/mcp --header "Authorization: Bearer ***"
   ```

   `***` is a redaction, not a usable key. The CEO enters the real key only through
   approved secret custody; no literal value may be saved in shell history,
   transcripts, screenshots or committed configuration. Do not run the example
   with a pasted secret in a logged shell. Keep client-side stored credentials
   protected under the approved local custody mechanism.

## Active agency-union release authority

This is the current dual-user-OAuth/provider-discovery release contract. Historical
Step 5.2/5.3/5.4 deployment sequences explicitly archived below are not current
authority. Source completion, offline qualification and Coordinator acceptance are
different gates; this document grants no enrollment, provider call, merge or deploy.

**ENROLL BEFORE FIRST START**, after Stage C disposition. The enrollment helper
`scripts/enroll_google_accounts.py` was implemented and offline-qualified; it does
not still need to be built. Actual desktop-native synthetic dry-pass qualification
and Chris's real consents/enrollment remain pending. Do not infer native-platform
qualification from offline fixtures or a source banner. Review the approved
Desktop custody path and complete the native dry pass before real consent. Keep
credential documents at rest in the approved vault until gated deployment. Do not
start a pending production service and then enroll as a final-release workaround.
Optional/pending readiness remains an offline/isolated-fixture diagnostic, not a
replacement for this release ordering.

Before consent, the operator inventories and approves the agency-owned OAuth
project/client, Desktop client type, External audience, In-production publication,
branding/support/privacy and verification disposition, and enables Search Console,
Analytics Admin and Analytics Data APIs. Actual approved client/project identifiers
are operator facts, not examples to invent. External/Testing refresh expiry is not
an unattended-production solution. Use exactly the two read-only scopes below,
offline access, `prompt=consent select_account`, `include_granted_scopes=false`,
single-use state, PKCE S256 and bounded `127.0.0.1` ephemeral loopback callback.
Reject missing/extra scopes or absent refresh material. No codes or token files in
chat; no auth URL, callback query, token, secret or token-derived fingerprint in
receipts. Chris checks the chooser/consent screen and explicitly attests each slot:
`propel-dms` = `propel.dms@gmail.com`, `addourteam99` = `addourteam99@gmail.com`.
The scopes do not cryptographically verify email; login hints/property inventory
are not identity proof. Distinct enrollments are required. Use only the approved
human-controlled enrollment interface; never improvise a vault connector.

Coordinator release gates remain: independent source and isolated installed-wheel
qualification, packaging disposition, protected merge, exact clean merged-source
wheel/image byte and digest proof, final-image audit/hardening, actual native
interface qualification, protected materialization and only the assigned service
recreation. The historical Dockerfile wheel digest/member counts and SA defaults
are **not qualified for this release**. G3/G4 must disposition the new qualified
wheel/image/config and any exact-path reconciliation; do not regenerate the old
archive or weaken byte checks. No packaging/native-interface gate is claimed done.

Before deploy the Coordinator records first approved cutover time and an absolute
SA rollback-snapshot expiry: seven calendar days from that cutover, never from
later acceptance. Timing changes require explicit predeploy disposition; there is
no silent extension. Keep the old SA key/config in a separately protected operator
snapshot, absent from the active OAuth mount/config. Rollback restores explicitly
old SA-limited visibility, not union acceptance. Existing SA grants/key remain
unchanged during build/enrollment. At expiry, separate Coordinator/human clearance
must confirm other-service use before removing this service's grants and retiring
its key/snapshots. No automatic retirement, project/principal deletion or rotation.

Live acceptance is Coordinator-only: obtain exact GSC and GA4 pilot identifiers
from the Coordinator's source-validated inventories, not the first result, display
name or guessed domain/resource. Independently compare both account inventories
with the complete union; confirm the test property’s exact identifiers and budget each read.
Cross-provider legs may select different eligible accounts. Bing inventory/agency
ownership attestation is separate from Google consent. Missing facts block live
acceptance. Preserve all existing consumer keys; no rotation/re-enrollment to pass.
Persist attempted/unknown operator effects and STOP for read-only reconciliation
before replay; a missing receipt is not proof of zero effects.

## Runtime contract

`google-seo-mcp` defaults to legacy stdio, with the 113-tool catalog
and protocol-only stdout. `--transport streamable-http` selects the restricted
production profile: SDK 1 FastMCP, stateless JSON HTTP, one worker/replica,
`/mcp` and `/mcp/`. There are no legacy `/sse` or `/messages` endpoints. CLI
transport/host/port options override their environment settings.

The exact hosted catalog is derived from the names in the packaged
[`production_tools.json`](../src/google_seo_mcp/production_tools.json): the unchanged
35 GSC/GA4/cross-platform/SERP reads (including `serp_check`, `serp_aio_monitor`,
`serp_paa_extractor` and `serp_competitor_intersect`) plus exactly the eleven
isolated Bing reads below and exactly six PageSpeed-backed reads:
`lighthouse_audit`, `lighthouse_core_web_vitals`, `lighthouse_lcp_opportunities`,
`lighthouse_compare_mobile_desktop`, `lighthouse_seo_score` and `crux_current`.
The exact hosted total is 52. Catalog presence does not certify live provider readiness.
Hosted Lighthouse and CrUX read their shared API key lazily from the fixed
`/run/secrets/pagespeed-api-key` file. They do not use OAuth custody or export the
value to `PAGESPEED_API_KEY`; a missing key returns `provider_not_configured`.
Provider failures return `provider_unavailable` without upstream text or request URLs.
Registration and direct dispatch both enforce the manifest. Arbitrary fetch,
crawl/browser, local file, logs/history, metadata/credential reload, Google
Indexing, sitemap writes and IndexNow are excluded. Future names require review
and a manifest change. The production package has no crawl/SSR/stats/dev extras;
advertools, Scrapy and Twisted must be absent. Local optional crawling uses the
separate `crawl` extra. Legacy stdio IndexNow writes now require the independent
`GOOGLE_SEO_ALLOW_INDEXNOW=true` opt-in; production always refuses that gate.

Consumer bearer keys provide authentication and attribution. Every consumer uses
the same server-side two-account Google union and upstream property grants. Keys do
not provide property or tenant isolation. Stop onboarding if that isolation is
required; it needs a separate authorization design.

## Configuration and readiness

Use [`deploy/production.env.example`](../deploy/production.env.example) as a
nonsecret reference. The deployed Compose project/service is `google-seo-mcp`.
Supply `GOOGLE_SEO_IMAGE` as the qualified immutable local `sha256` image ID and
`GOOGLE_SEO_SECRETS_DIR` as an existing protected directory. Compose consumes the
qualified image without building it. It publishes host port 3006 to container
port 8000;
the operator selects the approved bind interface and ingress ACL before launch.
The current publication default is `0.0.0.0`; it is not an ingress authorization.

Container identity is UID/GID 10001, root filesystem read-only, `/tmp` a bounded
64 MiB tmpfs, capabilities dropped, no-new-privileges, memory/swap 512 MiB,
CPU 1, pids 128. There is no host HOME, Docker socket or unrelated data mount.
The additional OAuth state volume is the only persistent writable mount; its
owner/mode must be initialized as described above. `/run/secrets` stays read-only.
Health probes run every 30 seconds with 5-second timeout, 20-second start period
and three retries. `unless-stopped` restarts exited containers; unhealthy status
alone does not restart them. JSON container logs rotate at 10 MiB, three files.
The graceful stop timeout is 30 seconds.

Set exact comma-separated `GOOGLE_SEO_ACCEPTED_HOSTS` authorities and
`GOOGLE_SEO_ACCEPTED_ORIGINS` origins; no wildcards. Preserve loopback port 8000
for the container healthcheck and port 3006 for host smoke. Add only approved
exact LAN/tailnet host:port entries when needed. Configure the proxy to preserve
the approved public Host. Forwarded headers cannot make a remote peer local.
Public URL is `https://google-seo.mcp.propel.marketing/mcp`; TLS terminates at
the operator-managed edge. Do not disable Host/Origin checks or TLS verification.

All MCP paths, aliases and methods authenticate before SDK dispatch. Missing,
unknown, malformed, disabled or duplicate authorization yields 401 with Bearer
challenge. Authenticated hostile Host/Origin yields 403. Requests are bounded to
4 MiB, two concurrent requests and 60 requests per minute per consumer; keys for
one consumer share those limits. Admission rejection is 413/429 as appropriate.
Minimal liveness and local-peer readiness bypass bearer authentication. When team
OAuth is enabled, its discovery and protocol routes listed above are deliberately
public, while retaining Host/Origin and request bounds; they do not grant MCP access.

| Endpoint/state | Meaning |
| --- | --- |
| `GET /healthz`, 200 `{"status":"ok"}` | Minimal process liveness; no credential or provider check. |
| Local `GET /readyz`, 200, `transport_ready=true`, `status=credential-pending` | Optional fixture/diagnostic mode with absent OAuth material; not final-release start authority. |
| Local `/readyz`, `credentials-invalid` | Local file/schema invalid; investigate without printing it. Optional mode can still return 200. |
| Local `/readyz`, `transport-ready`, credentials `available` | Offline local file/schema availability only; Google grants/token refresh remain unverified. |
| Local `/readyz`, 503 | Transport not ready, or required credentials missing/invalid. |

Readiness is based on the actual loopback peer, not forwarding headers; remote
requests receive 403. Use operator host-local smoke over enrolled SSH rather
than opening readiness externally. Neither health, initialization nor tool
listing constructs/refreshes Google credentials or contacts a business API.
`GOOGLE_SEO_REQUIRE_GOOGLE_CREDENTIALS=false` is the credential-pending mode.
Final release requires both slots locally ready and separate authorized provider
acceptance; the optional default is not an enroll-after-start procedure.

`GOOGLE_SEO_REVISION` is baked by the image build and copied into the OCI revision
label. Supply the exact reviewed 40-character lowercase Git SHA. Unknown/absent
revision falls back to the installed package version in readiness; a version
fallback is not immutable release evidence. Compare the image label, local
readiness SHA and protected merged-main SHA for release acceptance.

## Operator secrets and registry

Operators generate/enroll consumer material through the approved secrets
mechanism; this repository provides no enrollment or plaintext key-generation
commands. The smoke consumer's key is referenced by `GOOGLE_SEO_SMOKE_KEY` and
injected into that smoke process only. Never put it into this env example, URL,
shell argument or published artifact. Do not enable shell tracing or environment
dumps. Presence is established by successful authenticated behavior.

The protected directory is mounted read-only at `/run/secrets`, with
`create_host_path:false`. It must already exist. It contains the required
`consumer-keys.json` and, at gated deployment, the three fixed Google OAuth documents
listed below. Enabled team OAuth additionally needs the two separate credential
documents listed above. No active SA document belongs in that mount. Optional absent-file
fixtures must not be confused with final-release enrollment ordering.

The registry schema is JSON `version` integer 1 and `consumers`, a nonempty
array of entries containing exactly `consumer_id`, `key_id`, `sha256`, `enabled`.
Identifiers match `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`; `sha256` is 64 lowercase
hexadecimal characters, and `enabled` is a JSON boolean. Only hashes are stored.
No unknown fields, duplicate JSON object keys, duplicate key IDs or digests
(including disabled entries), or empty active set are accepted. The registry
has a 1 MiB read bound and at most 4096 entries. Missing/unreadable/corrupt
registry fails startup with a sanitized error. Comparison traverses all active
digests using constant-time digest comparison.

Keep the directory operator-owned and restricted, with traversal and file-read
permissions only for the operator/service group used by UID/GID 10001 (for
example directory 0750 and files 0640 with the correct group). Verify permissions
and presence without reading contents into output. These registry/Google
instructions do not replace Bing's enforced custody checks below. No consumer
rotation is authorized for this release. Separately authorized rotation uses
atomic registry replacement and recreation of only this service; the in-memory
registry does not hot-reload.
Verify revoked-key denial and new-key acceptance after recreation using approved
injection. Preserve revocations through code rollback. Any overlap needs approval.

Hosted production uses only `GOOGLE_SEO_AUTH_MODE=dual-user-oauth`; SA or mixed
configuration is rejected. The exact source-derived fields and direct-process
environment names are:

| Runtime field | Environment name | Fixed protected container path / binding |
| --- | --- | --- |
| `google_oauth_client_file` | `GOOGLE_SEO_OAUTH_CLIENT_FILE` | `/run/secrets/google-seo-oauth-client.json` |
| `google_oauth_propel_dms_file` | `GOOGLE_SEO_OAUTH_PROPEL_DMS_FILE` | `/run/secrets/google-seo-oauth-propel-dms.json` |
| `google_oauth_addourteam99_file` | `GOOGLE_SEO_OAUTH_ADDOURTEAM99_FILE` | `/run/secrets/google-seo-oauth-addourteam99.json` |
| `google_approved_client_id` | `GOOGLE_SEO_APPROVED_CLIENT_ID` | Operator-approved client ID; no invented default |
| `google_approved_project_id` | `GOOGLE_SEO_APPROVED_PROJECT_ID` | Operator-approved project ID; no invented default |
| `require_google_credentials` | `GOOGLE_SEO_REQUIRE_GOOGLE_CREDENTIALS` | Source default `false`; final-release readiness requires both slots |

Compose fixes container paths; the env example is not a path override. Confirm
protected directory traversal, owner/mode, no-follow leaf/parent and bounded
strict-JSON custody under the approved service identity **before** retrieving
documents. Use only the existing approved materializer; if it cannot deliver the
exact paths, STOP before fetch, never widen permissions. No SA, ADC, metadata,
gcloud/HOME cache or runtime browser fallback exists. Both accounts request exactly:

- `https://www.googleapis.com/auth/webmasters.readonly`
- `https://www.googleapis.com/auth/analytics.readonly`

Enrollment is before first release start as gated above. No owner/editor, indexing
scope or domain-wide delegation is needed. Listings expose a deterministic exact
union, not a one-working-account subset. Incomplete discovery returns explicit
`agency_discovery_incomplete`. GSC domain and URL-prefix identifiers stay distinct;
GA4 deduplicates canonical `properties/<digits>`, not display names. Unverified GSC
rows cannot authorize reads. Every property read (including cache hits) requires
fresh discovery/generation admission; prefer `propel-dms` only among eligible
accounts, with no alternate-account retry after provider failure. Discovery and
business share one 60-second deadline; local 10,000-property/1,000-page ceilings
fail incomplete, not truncated success. Production rejects write/private/local/
debug gates even when given a truthy override.

DataForSEO uses server-side injected `DATAFORSEO_LOGIN` and
`DATAFORSEO_PASSWORD`, fixed vendor endpoints and bounded requests. Missing
credentials fail without DNS/request. The vendor is billable. No Google business
or paid vendor tool is part of this transport smoke; operational provider testing
and consumer wiring require their separate gate. Do not use `get_capabilities`
as a smoke substitute. Google credential enrollment, property grants and live
Google/DataForSEO verification remain separately gated operator work.

Hosted SERP responses must contain a coherent successful task/result with an
explicit list of items. An explicit empty list is a qualified empty observation;
missing, null, malformed or errored observations yield sanitized
`vendor_unavailable`. Batch results count only qualified observations and retain
explicit per-item errors. Inspect those payload errors before interpreting a
negative finding or a completed call as a provider result.

## Bing Webmaster provider — active discovery contract

This section describes provider-backed admission, not a claim of live acceptance.
Preserve the existing Bing key, DataForSEO injection, consumer registry, ingress/
auth design and all Compose hardening/resources. Google changes only through the
explicit dual-OAuth cutover above; historical additive-release instructions below
cannot authorize a different sequence.

### Exact path-only configuration and readiness

These path-only Bing runtime fields/environment names are supported:

| Runtime field | Environment name | Default |
| --- | --- | --- |
| `bing_credentials_file` | `GOOGLE_SEO_BING_CREDENTIALS_FILE` | `/run/secrets/bing-webmaster.json` |
| `bing_additional_credentials_files` | `GOOGLE_SEO_BING_ADDITIONAL_CREDENTIALS_FILES` | empty (primary only) |
| `require_bing_credentials` | `GOOGLE_SEO_REQUIRE_BING_CREDENTIALS` | `false` |

Compose fixes the credential container path, like its Google/registry paths; the env
example documents them for direct processes, not Compose path overrides. Its Bing-required boolean is forwarded. For multiple accounts, add the additional-file
setting to the Compose environment mapping as shown below. There is no policy field, API-key env
fallback, HOME lookup, OAuth/browser/Google credential fallback, caller key/path,
account selector or configurable upstream endpoint. The source default is **false**;
any change requires separate operator authorization. A credential-pending fixture
or flipping the boolean is not grant qualification or release-start authority.

Reuse the existing protected directory bind at `/run/secrets`, read-only with
`create_host_path:false`. No additional mount, individual-file placeholder,
service or secret materializer is introduced. Preserve existing enrolled key
custody; any new materialization must await the active HOLD/resume gate below.
The template's `/etc/propel-mcp/google-seo` source directory
is a documented example, **not a verified live path**. The parent operator must
inspect the approved deployed layout, mirror the existing DataForSEO deployment
custody pattern outside Git, and reconcile its actual protected directory/mount
before any later wiring. Do not invent an actual host path or move existing files
to match the example.

Local `/readyz` adds only `bing_credentials_state`:

- `pending`: key document absent.
- `invalid`: malformed/unreadable/unprotected key or observed custody change.
- `available`: every configured key document passes local schema/custody, **not** current
  Bing grants, verification, token validity, API access or business usefulness.

With optional Bing, all existing Google readiness/status decisions are unchanged:
healthy Google remains ready when Bing is missing or invalid. Required Bing makes
pending/invalid return 503, subject also to the independent Google/transport gate.
`/healthz` stays minimal HTTP200. Probes never contact Bing. Missing configuration
returns explicit `unavailable` / `provider_not_configured` before DNS/client
construction; invalid files fail closed, never empty business success. Catalog
listing and successful HTTP dispatch are not provider qualification.

### Operator key-only custody and fresh provider admission

The CEO operator enrolls the **EXISTING** Bing Webmaster key in Infisical project
`service-credentials`, environment `prod`, folder `/google-seo-mcp`, named
`BING_WEBMASTER_API_KEY`. Do not generate, delete or regenerate a key: it is
user-wide and may serve other integrations.
This is a vault name, not a runtime env-key contract. Agents/consumers never
receive the value. No secret value belongs in Git, Compose, `.env`, image layers,
CLI arguments, logs, transcripts, task records or qualification artifacts.

Only after the resume gate does the CEO operator install the credentials through
the approved secrets mechanism as a strict JSON document: exactly `version`
(integer `1`) and `api_key` (bounded, nonempty string; no control characters),
maximum **16 KiB** file size. Do not
paste a literal key or a placeholder credential document into this runbook.
The key document rejects unknown fields, duplicate JSON keys and invalid schemas.
The retired policy document is not read or an authorizer; leftover-file retirement
needs a separate approved operator change. No hardcoded site allowlist filters
discovery. All consumers share all configured agency Bing accounts, not tenant
isolation. Listing includes valid strict `is_verified=false` entries and omits
verification codes; provider completeness remains unknown. Business reads require
exact membership with strict `IsVerified=true` in fresh validated `GetUserSites`
discovery. Missing/unverified sites deny the business call; malformed/conflicting/
dropped discovery rows cannot authorize. Typed discovery faults remain faults, not
empty inventory or site denial. Provider grants remain authoritative; discovery
and business are not an atomic authorization snapshot. Up to four agency accounts are supported under the two-account PRD. Never
substitute a key through tool inputs or bypass local custody.

For the **key** file verify metadata without emitting contents: regular file,
owner root or the service UID **10001**, service-readable (for example root:10001
or 10001:10001, mode **0640**), exactly one hardlink, no symlink at the leaf or
any parent component. The immediate parent must be root/service-owned and not
group- or other-writable (for example root:10001 mode 0750); UID10001 must be able
to traverse the entire no-follow directory chain. No world access, execute bits
or group/other write on the files. Do not relax permissions to bypass an invalid
state. The loader enforces bounded no-follow reads and rechecks configured-path
custody; these instructions do not certify filesystem atomicity between checks.

Composition captures paths, and the first local inspection pins custody state.
Any key replacement, permissions/ownership change, addition after absence
or rotation requires **explicit service recreation** and a fresh loader; no
hot-reload or stale-key fallback. Invalid custody latches fail-closed even if the
file is restored. Rotation/revocation requires separate operator approval and
coordination with existing integrations; this increment authorizes no generation,
deletion or regeneration. Never restore a revoked key on code rollback and never
alter/re-enroll a consumer to make a smoke test pass.

### Two accounts: install, release and rollback

The primary file and its version-1 format stay unchanged. The optional setting
`GOOGLE_SEO_BING_ADDITIONAL_CREDENTIALS_FILES` is an ordered comma-separated list
of absolute container paths: at most three additional files (four accounts total).
Empty entries, relative paths and duplicate paths are refused. Each file has the
same 16 KiB, ownership/mode, no-follow and pinned-fingerprint checks as the primary.
A bad or changed local file fails closed for the whole set; recreating the service
is required after any file change. Readiness uses worst state: invalid, then pending,
then available. It makes no provider request and is available only if all files are.

Labels are positional: primary `account_1`, first additional `account_2`, through
`account_4`. Each merged `bing_list_sites` row adds `account`; labels never use a
login, email or filename. Each request freshly discovers every account. An exact
site URL routes to the lowest-numbered account where it is verified; an unverified
copy cannot override a verified copy. Inputs are unchanged and never choose a key.
Each upstream request carries one key; response checks cover all configured keys.

If discovery rejects a key, rate-limits or times out, healthy-account sites remain
readable. Listing returns healthy rows with bounded warnings such as
`account_2_access_denied`, `account_2_provider_error`, `account_2_rate_limited` or
`account_2_timeout`. Bing HTTP 400/JSON faults retain the existing opaque
`provider_error` code; no undocumented provider-code meaning is inferred. A site not
verified in any healthy inventory returns the first failed account's error in
account order, not `site_denied`. If all discovery succeeds, unknown/unverified
sites still return `site_denied`. Existing process-wide rate/worker and 60-second
request budgets remain; a stalled in-flight worker retains its slot until exit.

The CEO creates the second account's key and stores it as
`BING_WEBMASTER_API_KEY_2` in Infisical `service-credentials` / `prod` /
`/google-seo-mcp`. Only the CEO installs it. Agents never retrieve the vault value.
The helper accepts a hidden terminal prompt, strips surrounding whitespace and
line breaks, and refuses only an empty normalized key. It never prints the key,
never reads the primary key bytes, preserves its owner/mode and publishes a new
version-1 file atomically. Existing destination files are refused, not overwritten.
Runtime schema/size checks still apply to the resulting document.

Release (Coordinator only after CEO approval; do not run as part of staging):

1. Confirm Vector is idle and record the current production image ID and configuration.
   Back up the existing `deploy.env` and Compose file outside Git with restricted mode.
2. Have the CEO run from the approved release checkout on `propel-mcp`:
   `sudo python3 scripts/install_bing_additional_key.py --primary /home/propel/google-seo-secrets-oauth/bing-webmaster.json --output /home/propel/google-seo-secrets-oauth/bing-webmaster-2.json`
   Enter the second key only at the hidden prompt; never use argv or an environment
   variable. Verify owner/mode metadata without printing contents.
3. Add this path-only line to protected `deploy.env`:
   `GOOGLE_SEO_BING_ADDITIONAL_CREDENTIALS_FILES=/run/secrets/bing-webmaster-2.json`
   The reviewed `docker-compose.yml` already forwards this variable into the
   container; do not hand-edit the deployed Compose mapping.
   Preserve the existing read-only directory mapping
   `/home/propel/google-seo-secrets-oauth:/run/secrets:ro` (long-form deployments
   retain `create_host_path: false`). The new file is already covered by that
   directory bind; do not add an overlapping individual-file mount or rewrite the
   existing primary file. Keep `GOOGLE_SEO_REQUIRE_BING_CREDENTIALS=true`.
4. Set `GOOGLE_SEO_IMAGE` in protected `deploy.env` to the approved immutable image
   ID. From the production Compose directory, replace only the named service:
   `/home/propel/.docker/cli-plugins/docker-compose --env-file <deploy.env> -p google-seo-mcp -f docker-compose.yml up -d --no-build --no-deps --pull never --force-recreate google-seo-mcp`
   Here `<deploy.env>` means the protected production deployment environment
   file, not a literal filename; substitute its operator-held location. Use the
   proven production Compose v2 plugin command above for release and rollback.
   Keep the existing OAuth-state volume. Never run `down` or use `-v`.
   Stop if recreation fails; inspect state before choosing rollback, never retry
   the whole stack.

   Compose v1 note (from P14 staging): if only Compose v1 is available, use stop,
   rm, then up for the named service; never `down` and never `-v`.
5. Read back image, read-only mount, health and `/readyz`; run AC-6: merged listing,
   one verified second-account read, Google smoke and signed-in connector continuity.
   No tool input or consumer Skill/package update is required; no gateway restart
   is expected. Refresh a connector's cached output schema if needed.

Rollback: remove or empty the additional-file setting in the protected production
`deploy.env` (keep the reviewed Compose mapping), and select the previously
recorded image ID. From the production Compose directory run:

`/home/propel/.docker/cli-plugins/docker-compose --env-file <deploy.env> -p google-seo-mcp -f docker-compose.yml up -d --no-build --no-deps --pull never --force-recreate google-seo-mcp`

Read back primary-only readiness and Bing/Google smoke. Leave both key files and
vault entries unchanged; never restore a revoked key or delete a key to roll back code.

### Exact eleven read tools and interpretation limits

| Tool | Fixed Bing operation |
| --- | --- |
| `bing_list_sites` | `GetUserSites` |
| `bing_rank_traffic_stats` | `GetRankAndTrafficStats` |
| `bing_query_stats` | `GetQueryStats` |
| `bing_page_stats` | `GetPageStats` |
| `bing_page_query_stats` | `GetPageQueryStats` |
| `bing_query_page_stats` | `GetQueryPageStats` |
| `bing_crawl_stats` | `GetCrawlStats` |
| `bing_crawl_issues` | `GetCrawlIssues` |
| `bing_url_info` | `GetUrlInfo` |
| `bing_list_sitemaps` | `GetFeeds` |
| `bing_sitemap_details` | `GetFeedDetails` |

No mutations/admin calls, submission, FetchUrl, IndexNow, generic method proxy,
deferred tools, automatic fan-out/pagination or cross-platform fusion are added.
The upstream is fixed HTTPS `ssl.bing.com:443` JSON GET with redirects and ambient
proxies refused; never log authenticated query URLs or raw provider exceptions.
Application read-only enforcement does not make the user-wide API key scoped
read-only at Bing.

Query/page data updates **weekly**, with top-N selection and unknown coverage,
not an exhaustive daily series. Site traffic/crawl stats have daily cadence;
six-month retention is documented only for crawl stats. Analytics dates must be
supplied together (ordered span at most 366 days); strict integer limit 1..1000,
default 100. Dates/limits filter one response **locally**, not provider date
parameters or pagination. Preserve raw dates, requested/observed periods, cadence,
source/returned row counts, local truncation, warnings and
`provider_completeness=unknown`. UTC-date filtering is a local convention, not
qualified Bing reporting-day/GSC timezone parity. Never sum mixed weekly/top-N
buckets into site totals or infer zero traffic from no matching rows.

Keep raw `AvgClickPosition` and `AvgImpressionPosition` **unscaled**;
`position_scale=undocumented`, normalized `average_position=null`. No guessed
rank divisor, quick-win scoring or fusion with Google rank. CTR requires valid
counts; zero denominator is null. Preserve raw query/selector-context caveats and
crawl-issue masks/unknown bits. `GetUrlInfo`/`UrlInfo` is narrower than GSC URL
inspection: no live fetch, indexed boolean synthesis, canonical/rich-result or
GSC-parity claim; `IsPage` is not proof of indexing. Sitemaps return feed metadata,
not full sitemap URL enumeration. Empty/partial/deferred/denied/provider-error
outcomes must stay distinct from positive data and business qualification.

### Active smoke accounting and operator handoff

`scripts/smoke_http.py` is catalog-only and makes zero `tools/call` requests; it
selects no Google property. Both smoke helpers derive the catalog from the
installed packaged manifest and retain independent OLD/BING/PAGESPEED guard sets
for the exact 52-tool catalog. `scripts/audit_production.py` independently pins the
same catalog. The Bing helper's business-call scope remains exactly eleven Bing
reads; admitting six PageSpeed names does not add provider calls to either smoke.
Do not treat a source import or an old installed manifest as new-image proof.

`scripts/smoke_bing.py` keeps its closed eleven names and fixed hosted origin.
The operator must supply the approved verified pilot site with `--site "$BING_SMOKE_SITE"`
(or `--pilot`); there is no default site. Confirm the exact site for this invocation
with the Coordinator. The qualification receipt must bind the same site. Never
select the first discovered site or substitute another property. Live mode requires the
trusted parent qualification receipt before bearer lookup/network, parent readback
of exact qualified image/revision/composition and explicit live-budget authority.
The receipt is not cryptographic authorization. Preserve HOLD and a subsequent
Coordinator key-enrolled/resume record for Bing wiring; do not fetch/materialize
the existing key merely because a source task completed. Reuse existing consumer
and provider keys, never rotate them to satisfy smoke.

One attempt per named MCP call means at most eleven SDK calls, no replay. The
theoretical full-success zero-retry upstream upper bound is **21**:
**1 listing + 10*(fresh discovery + business)**. It is not an observed attempt
counter or permission to spend 21 calls. Per-tool upstream attempts remain
`unobservable_from_hosted_protocol`; deferred names make no call. The receipt's
`qualified_upstream_attempts_upper_bound` records that composition bound and
`attempt_bound_basis` names listing/fresh-discovery/business, not SDK-call equality.
Synthetic eleven-call fixtures are not real upstream counts or live-budget proof.

Keep the existing local safeguards: **12 attempts per rolling 60 seconds, one
in-flight attempt, 15-second attempt ceiling, 60-second shared caller deadline**,
2 MiB bound and zero retries. Each fresh discovery consumes the same rate budget
as business; the eleven-name sequence is not guaranteed to fit the rolling window.
No automatic sleeps, pacing, retries or quota expansion are authorized. A typed
fault, including a non-null error on a partial result or rate refusal, is a visible
STOP; preserve sanitized status/error/source/returned/dropped/truncation/warnings,
consume that attempted name and do not continue or silently call it empty success.
Unknown outcomes require parent read-only reconciliation, not replay. Preserve
precredential zero-call refusal, redirect/proxy/privacy/selector controls and
fixed origin. No live or synthetic smoke is executed by this source-only row.

### ARCHIVE — original Step 5.4 staged deployment (not active authority)

The entire sequence through its rollback paragraph below is retained historical
context only. Its pending-first deployment, static policy wiring and original
single-discovery accounting are superseded above. Do not execute it for the
agency-union release; it cannot waive enroll-before-first-start or grant calls.

The following numbered sequence is **historical only**, not future authorization:

1. Complete independent offline source/fresh-wheel qualification and triage.
   GitHub-first protected PR/merge; verify qualified-head/merged-tree equality.
   Build exact clean merged `main` and qualify the actual immutable final image
   with pip-audit, SBOM and OS scans. **Any findings or unknown scan result STOP**;
   retain raw evidence, no inherited old OS/advisory waiver or global suppression.
2. Before mutation capture the approved own-service resolved Compose config hash
   and compare with running config (STOP on drift); capture previous immutable
   image, protected registry digest/metadata and sibling IDs/images/start times/
   restarts/health. Preserve all unrelated config bytes, resource/security fields,
   registry/revocations, Google/DataForSEO custody and sibling services.
3. Deploy only the existing google-seo service, whose repository Compose service
   key is `google-seo-mcp` (confirm the actual deployed key). Recreate only that
   service using the qualified immutable image, `--no-deps --no-build --pull never`;
   no sibling restart, proxy/auth redesign, package install, prune or host change.
   Keep Bing files absent and required=false. Verify health200, no-key/bad-key401,
   exact46 catalog, denied fences, Bing provider_not_configured, incumbent35
   unchanged/healthy, byte-identical consumer registry and unchanged siblings.
4. **Phase 5: POST HOLD in the assignment thread and WAIT.** No key retrieval,
   materialization, wiring or live Bing call yet. Automatic completion notices,
   technical PASS, premature enrollment or general approval do not resume work.
5. **Only a subsequent Coordinator key-enrolled record after that HOLD** permits
   phase 6. Validate that exact authority/qualified digest/config first. The CEO
   operator installs the existing `BING_WEBMASTER_API_KEY` from Infisical project
   `service-credentials`, environment `prod`, folder `/google-seo-mcp`, through
   the approved secrets mechanism into the protected outside-Git credential file.
   Wire that file and exact policy in the confirmed deployed layout, and explicitly
   recreate only google-seo. Do not change the hash-only consumer registry;
   read back **byte identity** plus metadata
   and unchanged sibling state after wiring/recreation. Keep required=false until
   separately authorized grant/provider qualification; local available is not it.
6. Phase 7 live budget: sequential, **at most one call per Bing tool (11 total),
   no retries**, plus exactly one `gsc_site_snapshot` and one `serp_check` incumbent
   check under this gate. Pin `https://google-seo.mcp.propel.marketing/mcp`, reject
   redirects/proxies and validate target before process-only smoke bearer injection.
   Require the operator-supplied pilot site (`--site "$BING_SMOKE_SITE"`), exactly
   as approved and recorded in the qualification receipt, to be verified in
   the single discovery call; never select the first discovered site. Abort if
   absent/unverified. Use approved page/query/sitemap selectors; unavailable
   selectors mean deferred checks, not writes or extra calls to manufacture data.
   Retain only sanitized receipts, actual attempts, image/SHA and per-tool outcomes.
   Positive data/portal comparison is needed for business usefulness, not merely
   successful transport. A failed auth/read contract STOPs; no account/OAuth/site
   substitution, synthetic live results or undocumented scaling experiments.
7. Phase 8 evidence/report and Coordinator independent public re-smoke remain
   distinct gates. Offline PASS, pending deployment and HOLD are not live Bing
   acceptance or assignment completion. Skill/consumer-package changes and
   promotion require a **separate assignment**; do not promote partial/deferred
   functionality as qualified. Consumers reconnect/restart after authorized catalog
   promotion to clear cached catalogs; they never need upstream keys.

Rollback restores the previously qualified immutable own-service image and only
compatible scoped config, then reruns auth/catalog/health/fence checks. Preserve
current consumer registry bytes, revocations, provider revocations and siblings;
never roll back credential security state, repair unrelated services or broaden
exposure. Unknown mutation outcomes require read-only reconciliation before retry.
Final-image findings, credential exposure, registry drift, incumbent behavior
change or sibling disturbance are STOP conditions, not reasons to bypass gates.

## Protected Python logging and audit meaning

Hosted logging guards standard Python `Logger.callHandlers` delivery before
handler, formatter or fallback dispatch. Only application-emitted audit records
with private provenance and validated scalar fields reach the private JSON sink;
logger names and safe-looking JSON alone do not qualify a record. The sink
reconstructs selected request ID, validated consumer, known tool/denied label,
outcome, duration and optional HTTP status without formatting untrusted arguments,
exceptions or extra fields. Raw third-party records are suppressed while genuine
request/tool audits remain available. Debug/access logging stays disabled.

Offline regressions exercise actual GA4 Data/Admin and GSC client constructors,
deferred SDK logging configuration, root/new/nonpropagating loggers, late handlers
and `lastResort`, including configured Google logging scopes. This is a tested
standard Python logging boundary. Arbitrary native C output, `print`, direct
file-descriptor writes, direct handler calls or trusted code replacing that
implementation are outside its protection. Legacy stdio logging and protocol-only
stdout remain intact; one selected transport per process is supported.

A tool audit `outcome=success` means the handler and result serialization completed
normally. It does not establish provider availability, complete observations or
business success: a returned payload can contain explicit errors, including
partial batch errors. Check the payload and its provenance separately. Request
status and audit outcome likewise describe transport/dispatch behavior.

## ARCHIVE — original release build recipe (not current packaging approval)

The recipe below preserves the earlier release procedure, not approval to use the
historical pinned wheel/Dockerfile for dual OAuth. New G3/G4 disposition and exact
qualified wheel/image digest/member verification are required before adaptation.

Use an authorized linux/amd64 build environment with Docker Buildx and approved
standard packaged Syft/Trivy tooling. Record tool provenance/checksums, versions
and current feed timestamps. The approved scoped release-build variance permits
the parent release operator to build on the designated deployment machine from
the **exact protected merged-main SHA**. This permits only the release build and
qualification followed by the new service on port 3006; it authorizes no sibling
restart, image/volume prune, global tool install or unrelated host change. An
authorized off-host release builder is also suitable.

The local implementation environment's historical lack of an image engine and
denied user namespaces do not block local code completion. Source tests and
installed-wheel qualification remain distinct from final-image qualification,
container acceptance and provider readiness. The actual image, OS/Python scans,
hardened container smoke and deployment remain required parent-pending gates
until their evidence exists; no clean image is inferred from local results.

After local CI and protected merge, obtain `REVIEWED_MAIN_SHA` from the protected
merge readback and verify a current `origin/main` readback on the release builder.
Use a clean checkout at that exact SHA and nonsecret identifiers/paths; keep
`QUALIFICATION_DIR` outside the checkout and use a new directory for each audit:

```sh
set -eu
test -n "$REVIEWED_MAIN_SHA"
test "$(git rev-parse --verify "$REVIEWED_MAIN_SHA^{commit}")" = "$REVIEWED_MAIN_SHA"
test "$(git rev-parse refs/remotes/origin/main)" = "$REVIEWED_MAIN_SHA"
test "$(git rev-parse HEAD)" = "$REVIEWED_MAIN_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
RELEASE_TAG="google-seo-mcp:step54-$REVIEWED_MAIN_SHA"
mkdir -p "$QUALIFICATION_DIR"
docker buildx build --platform linux/amd64 --pull --load \
  --build-arg "GOOGLE_SEO_REVISION=$REVIEWED_MAIN_SHA" \
  --metadata-file "$QUALIFICATION_DIR/build-metadata.json" \
  --tag "$RELEASE_TAG" .
IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$RELEASE_TAG")"
test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$IMAGE_ID")" = "$REVIEWED_MAIN_SHA"
docker image inspect --format '{{.Id}} {{.Config.User}} {{index .Config.Labels "org.opencontainers.image.revision"}}' \
  "$IMAGE_ID" > "$QUALIFICATION_DIR/image-identity.txt"
python scripts/audit_production.py image \
  --image "$IMAGE_ID" --audit-python "$AUDIT_PYTHON" \
  --output "$QUALIFICATION_DIR/final-image"
```

`AUDIT_PYTHON` belongs to a separate audit-tool environment containing approved
`pip-audit`; it must never be the production interpreter. The helper requires
preinstalled approved Docker, Syft and Trivy. Without path options it searches
only `/usr/local/bin:/usr/bin:/bin`, independent of ambient `PATH`. For already
verified scoped executables, use the image-only options below; these nonsecret
variables name existing executable paths, not shell commands:

```sh
python scripts/audit_production.py image \
  --image "$IMAGE_ID" --audit-python "$AUDIT_PYTHON" \
  --docker-path "$DOCKER_PATH" --syft-path "$SYFT_PATH" --trivy-path "$TRIVY_PATH" \
  --output "$QUALIFICATION_DIR/final-image-scoped"
```

Select either image invocation for a qualification run. Each supplied path must
resolve to an existing regular executable file; omitted options retain fixed
system lookup. The helper resolves explicit paths before changing child working
directory and records exact resolved argv. Path validation does not verify binary
provenance: the operator must verify source/version/checksum separately. Children
use an allowlisted environment with initially empty private HOME and fixed PATH,
without inherited cloud credentials or proxies. These flags do not apply to
`runtime` mode. The helper performs no tool install, download, daemon startup or
deployment. Its image interface accepts an immutable reference or SHA256 image
ID, records projected identity, exact runtime pip check/freeze/inspect, Python
audit from the separate interpreter, and OS/Python SBOM/Trivy results. For an
already installed noneditable wheel environment, the matching command is:

```sh
python scripts/audit_production.py runtime \
  --runtime-python "$RUNTIME_PYTHON" --audit-python "$AUDIT_PYTHON" \
  --output "$QUALIFICATION_DIR/wheel-runtime"
```

Both use repository `requirements-production.lock` by default (`--lock PATH`
overrides it). They audit installed state and do not implicitly build/install.
Retain `summary.json`, raw command/stdout/stderr/exit/date, scanner versions,
feed metadata and exact installed inventory privately. Inspect artifacts for
secret-bearing scanner output before sharing. A nonzero/missing tool/feed result
or unknown scan result is blocked, never clean. A successful pip check proves
metadata consistency only. Assert no advertools/Scrapy/Twisted, dev/audit/build
extras or editable application in the exact runtime, including separately audited
bootstrap pip. Compare image inventory to the locked production wheel evidence.
Audit the builder's exact pip/setuptools/wheel/packaging versions separately with
`pip-audit` in that audit environment; never install audit tools into the image.
No global vulnerability suppression or historical Twisted exception applies.
For Step 5.4, any final-image pip-audit, SBOM or OS finding is **STOP**: retain raw
evidence and return for disposition. Do not reuse an old advisory/applicability
waiver, suppress findings or continue deployment on a prior release's acceptance.

After qualification, publish/transfer the qualified image using the approved
release mechanism and retain the immutable registry digest. Configure Compose
with that digest, never a mutable `latest`-only tag. Verify the pulled image
matches the qualified SHA/digest and preserve candidate/rollback artifacts.

## Archived fixture procedure — hardened image and transport smoke

These are isolated synthetic pending-mode fixtures only, not production startup
or enrollment ordering. Run only under separate operator qualification authority.
Current helpers use the packaged manifest rather than an invented catalog count.

Before release acceptance, test the final image on the authorized release builder
with the actual Compose security/resource settings. If this is the deployment
machine, use only the new project/service and approved port 3006 after its
collision/capacity checks; do not disturb siblings. An isolated fixture process
may supply process-local synthetic keys and a hash-only fixture registry in a protected
temporary directory, readable by UID 10001. These are test fixtures, never
enrolled consumer material. No provider credential is required. Use loopback
publication, an immutable `GOOGLE_SEO_IMAGE`, the fixture secrets directory and
an untracked operator env file. Validate without expanding secrets:

```sh
set -eu
docker compose --env-file "$OPERATOR_ENV_FILE" config --quiet
docker compose --env-file "$OPERATOR_ENV_FILE" up -d --no-build --no-deps google-seo-mcp
python scripts/smoke_http.py --url http://127.0.0.1:3006/mcp \
  --allow-http-host 127.0.0.1:3006
docker compose --env-file "$OPERATOR_ENV_FILE" stop google-seo-mcp
docker compose --env-file "$OPERATOR_ENV_FILE" up -d --no-build --no-deps --force-recreate google-seo-mcp
python scripts/smoke_http.py --url http://127.0.0.1:3006/mcp \
  --allow-http-host 127.0.0.1:3006
```

The approved injector wraps only each smoke process to provide
`GOOGLE_SEO_SMOKE_KEY`; the commands reference no value. For host-local published
ports Docker NAT may report a nonloopback peer to `/readyz`. After each startup
above, check pending-mode readiness and the exact release SHA inside the
container over loopback, without weakening local-peer enforcement:

```sh
docker compose --env-file "$OPERATOR_ENV_FILE" exec -T google-seo-mcp python -c \
  'import json,sys,urllib.request; d=json.load(urllib.request.urlopen("http://127.0.0.1:8000/readyz",timeout=3)); assert d["transport_ready"] is True and d["status"]=="credential-pending" and d["revision"]==sys.argv[1]; print(json.dumps({"status":d["status"],"revision":d["revision"]}))' \
  "$REVIEWED_MAIN_SHA"
```

This command projects only safe status/revision and fails rather than printing an
unexpected response. For a host process server bound directly to loopback, the
smoke helper can instead use `--check-local-readiness --expected-revision
"$REVIEWED_MAIN_SHA"`. Retain image identity and runtime revision readbacks together.

The helper validates TLS by default, ignores ambient proxy/CA environment,
refuses every redirect, checks no-key 401 and minimal health, then uses the real
SDK to initialize and exhaust `tools/list` pagination. It compares all unique
names with the installed packaged manifest. It makes no `tools/call` request.
Its only output is sanitized status/count/revision; public smoke reports revision
`unavailable` because readiness is local-only. Cleartext is allowed only when
`--allow-http-host` exactly matches an approved literal loopback/RFC1918/ULA/
tailnet authority (or `localhost`); no metadata/link-local or arbitrary DNS host.
This option is for approved internal smoke, never a public TLS bypass. Test both
`/mcp` aliases. Public smoke uses only:

```sh
python scripts/smoke_http.py
```

The helper is a discovery smoke, not the full security matrix. Final-image
qualification must also exercise malformed/unknown/revoked keys, both consumer
identities, methods/aliases, hostile Host/Origin, duplicate auth, body/concurrency/
rate limits, denied direct calls before network/open, redacted logs, missing/
corrupt registry startup, missing provider credentials, graceful SIGTERM and
recreation. Confirm stdout is protocol-only in stdio. Capture actual termination
and health/restart/resource state; Uvicorn may re-raise SIGTERM after graceful
cleanup, so retain the observed signal result plus shutdown evidence. Check
read-only mounts, no socket/HOME, user, caps, limits and logging with narrowly
projected inspect output; never dump full container environment/configuration.

## Transport audit attribution

Every HTTP transport record keeps its existing request ID, authenticated consumer,
null tool, outcome, status and duration. Tool records and the OAuth-only `route`
field retain their existing rules. Transport records add only these bounded fields:

- `method`: `GET`, `POST`, `DELETE`, `HEAD`, `OPTIONS`, `PUT`, `PATCH`, or `other`.
- `path_class`: `mcp` (both aliases), `healthz`, `well_known` (the
  `/.well-known/` namespace), `/register`, `/authorize`, `/token`,
  `/auth/callback`, or `other`. `/readyz` is `other`. No raw path or query is logged.
- `session_id_present`: JSON boolean for header presence, including an empty header.
  Never the session ID. Duplicate protocol headers classify as `other`.
- `protocol_version`: `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`,
  `absent`, or `other`, from the protocol header only, not initialize parameters.
- `refusal_reason`: `none` for non-4xx; otherwise the exact edge rejection code,
  an existing bounded OAuth refusal code, one SDK classification below, or
  `app_other` for a non-MCP application refusal.

Edge codes: `headers_too_large`, `invalid_request`, `unauthorized`,
`untrusted_request`, `local_only`, `invalid_body_size`, `consumer_capacity`,
`concurrency_limit`, `rate_limit`, `body_too_large`.

SDK classes: `sdk_missing_session`, `sdk_unknown_session`, `sdk_protocol_version`,
`sdk_accept`, `sdk_content_type`, `sdk_invalid_json`, `sdk_invalid_jsonrpc`,
`sdk_method_not_allowed`, `sdk_other`.

OAuth classes: `oauth_invalid_request`, `oauth_invalid_client`,
`oauth_invalid_client_metadata`, `oauth_invalid_redirect_uri`,
`oauth_invalid_target`, `oauth_invalid_grant`, `oauth_unsupported_grant_type`,
`oauth_access_denied`, `oauth_temporarily_unavailable`, `oauth_admission_denied`,
`oauth_method_not_allowed`, `oauth_outer_error`.

The observer inspects at most 512 bytes of an MCP 4xx response in memory, across
all response chunks, and discards the prefix before emitting the record. It maps
only SDK status/code/fixed message prefixes; no body, raw error, header value,
token, session ID, query or unauthenticated GitHub identity enters the audit.
Unrecognized SDK failures are `sdk_other`, not a guessed cause. The logger's
strict schema rejects unknown enum values and wrong scalar types.

Example (all identifying and timing values invented):

```json
{"request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","consumer":"example-consumer","tool":null,"outcome":"denied","status":400,"duration_ms":2.5,"method":"POST","path_class":"mcp","session_id_present":false,"protocol_version":"other","refusal_reason":"sdk_protocol_version"}
```

The production composition remains stateless. A valid GET without a session may
open a 200 event stream; an unknown-session DELETE returns 405 because termination
is unsupported; a stale-session POST may succeed. Do not interpret session-header
presence as session validity, or change to stateful mode to manufacture refusals.
After an approved release, inspect the next real connector run and group by these
fields. These diagnostics cannot recover the cause of historical pre-release 400s.

A tool line may also carry `skipped_properties`: how many entries of the Search
Console site list were not websites (for example `sc-creator-profile:`) and were
left out. It is only a count; it is absent when nothing was skipped. A failed
account, or a malformed website entry, still refuses with
`agency_discovery_incomplete`.

## ARCHIVE — initial rollout, canary and rollback sequence

The initial new-route/pending-first sequence below is historical, not active
agency-union deployment authority. Preserve its safety/canary/unknown-outcome
constraints where applicable; current enrollment ordering, cutover authorization
and absolute SA rollback expiry above take precedence. No initial-route operation
is authorized to be repeated by this document.

The parent release operator owns GitHub commit/PR/protected merge, release build,
final-image audit, deployment, secret enrollment, public edge/TLS routing and
final reporting. Local code/tests
do not complete those gates. Before mutation confirm port collision, approved
edge upstream/bind/ACL, DNS/TLS owner, current capacity and protected config
backup/snapshot paths. Retain sanitized sibling-health baselines and disposition
pre-existing unhealthy state without trying to repair it. Capacity must cover
candidate/rollback images, at least 20% free disk and the approved RAM budget
(at least 768 MiB available before admission), with no ongoing swap growth.

Start only the new project from the exact protected merged-main SHA using the
qualified immutable image. No sibling restart, prune or unrelated host change is
in scope. Keep the new public route disabled until host-local
auth/health/catalog smoke passes. The public HTTPS route and its smoke are the
sole operator-deferred Step 5.2 gate; record that pending status explicitly while
the remaining build, scan, container and deployment gates stay mandatory.

When the operator provides the approved new route/TLS change, validate it, reload
only its authorized owner and read back the exact route. Run injected public
HTTPS smoke before asserting public acceptance. Observe a full 10-minute canary
for deployment acceptance: container healthy, no OOM/restart loop, bounded
memory/log/disk and no swap-growth or sibling regression. Record
image digest/SHA, projected security settings, redacted consumer attribution,
local smoke, public smoke or its explicit deferral, and sibling readbacks. A failed
required gate is no-go, never partial deployment success. The public deferral
does not waive the host-local canary. Google/vendor live verification,
credential/property-grant acceptance and operational readiness remain Step 5.3;
consumer client promotion remains separately gated.

Rollback triggers include failed auth/catalog/health/security, wrong revision,
credential fallback, broken TLS/proxy, audit failure, OOM/restart loop, capacity
breach or sibling degradation. Disable only the new route/exposure, then stop
only the new Compose service. Initial release rollback removes/disables the new
service and route; it never exposes an unauthenticated upstream. Later releases
may restore the last qualified immutable image and compatible config, then rerun
acceptance. Restore only the exact backed-up route change, validate/read back it
and verify siblings. Preserve revocations and write fences. Never restart other
projects, prune images/volumes, reset repositories or revert secret revocation.
If an outcome is unknown, inspect read-only before retrying. No business-data
write is part of this procedure, so no Google/IndexNow data migration is reversed.
