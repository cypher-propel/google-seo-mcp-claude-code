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
