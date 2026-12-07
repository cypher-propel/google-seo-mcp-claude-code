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
