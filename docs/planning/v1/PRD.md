# Google SEO MCP: large queries and team access — Product Requirements Document

| Field | Value |
|---|---|
| Version | v5. Replaces v1 to v4 in full. To be filed in the server repository at `docs/planning/v1/PRD.md`. |
| Status | Approved (CEO, 2026-12-06: "You can proceed with implementation"; aggregate-result decision "Option A", `record_32ed6e613e91405c`). |
| Execution mode | Direct — CEO decision, 2026-12-06 |
| Size tier | Production internal service — CEO decision, 2026-12-06 |
| Work type | Agent tool (the hosted Google SEO MCP server), plus one knowledge-base row |
| Coordinator | Claude Code session in the Hermes Agents workspace. Orchestrates all work through Cypher (CEO, 2026-12-06). |
| Builder | Cypher (Coding Agent), one fresh session per package |
| Repository | `github.com/cypher-propel/google-seo-mcp-claude-code`; production runs revision `36f6ba8f583a936c1c18b64922d17248a3f14cb7` |
| Memory Bank | Hermes Agentic Workforce Planning `project_13674c1f3bb84953`, topic Google SEO MCP Large Queries and Team Access `topic_f0b5c6f633f74e83`, thread `thread_0f338b04bbb54a2a`. All coordination, Cypher status, evidence and decisions go there. The outcome is also added to Vector Feedback Log thread `thread_c95eaf2b60664b00`. |

## 1. Project overview

Propel's hosted Google SEO MCP server (`google-seo.mcp.propel.marketing`) gives read access to the agency's Google Search Console, GA4, Bing, PageSpeed and SERP data. Today only Vector uses it.

This project does four things:

1. **Reconciles the code.** GitHub `main` must exactly match what production runs, before any change. Leftover work found in the repository is reported to the CEO with a keep-or-drop recommendation.
2. **Fixes large Search Console pulls.** Requests for many query rows fail as `agency_discovery_incomplete`. The server rejects any single Google response over 2 MiB or with more than 100,000 JSON values, and reports it under the wrong name. The tool also cannot page past 25,000 rows. This blocked a the legal client request on 2026-12-06 (Vector feedback `record_ba38f78269fa47f2`).
3. **Opens the server to the team.** Team members connect from the Claude desktop app and Claude.ai, and other agents and tools connect, the same way they connect to the Freedcamp MCP.
4. **Updates the agent guidance** so Vector knows how to page large pulls.

## 2. Objectives

| ID | Objective | Measure |
|---|---|---|
| G-1 | The repository is the truth. | GitHub `main` matches production's code and build files exactly; stale host checkouts are updated or removed; every unmerged branch and stray file has a CEO keep-or-drop decision. |
| G-2 | Requests of up to 25,000 rows succeed. | The requests that failed on 2026-12-01 (the retail client) and 2026-12-06 (the legal client) return rows. |
| G-3 | Vector can retrieve more than 25,000 rows. | Repeating a request with `start_row` returns the next rows until Google has none left. |
| G-4 | Oversized responses are reported truthfully. | They return `response_too_large`, never `agency_discovery_incomplete`. |
| G-5 | The team can connect. | Signed in as the allowlisted GitHub account, a user adds the server as a custom connector in the Claude desktop app with the URL only and runs any tool. A personal key works in Claude Code and in other agents. |
| G-6 | Nothing else regresses. | The full test suite passes; Vector's existing connection works unchanged; the security limits and checks are unchanged. |

## 3. Problem evidence

All read on 2026-12-06, read-only.

### Code and repository state

1. **Production code matches GitHub `main`.** All 85 files of the `google_seo_mcp` package inside the running container are byte-identical (SHA-256) to `main` at `36f6ba8`. The container's `GOOGLE_SEO_REVISION` is `36f6ba8…`. `main` was last pushed 2026-11-23 02:15 UTC; the container was created at 02:26 UTC.
2. **Not yet compared:** the installed dependency versions in the image against `requirements-production.lock` at `36f6ba8`, and the image's build files.
3. **Stale or stray copies:**
   - The checkout the container is run from, `propel-mcp:/home/propel/google-seo-mcp-claude-code`, is at `becea1c` (2026-10-21). It does not contain `36f6ba8`. Its `docker-compose.yml` matches `main`. Its `Dockerfile` and `requirements-production.lock` do not. It also has a `deploy/image-build` folder. The image was evidently built elsewhere.
   - Cypher's checkout on hermes, `/home/propel/projects/cypher/google-seo-mcp-claude-code`, is at `becea1c` with one untracked file not in GitHub: `tests/test_ga4_discovery_defaults.py` (2026-10-21, synthetic GA4 discovery test cases).
4. **Repository work not in production:** two GitHub branches each hold one commit that is not in `main`:
   - `feat/step52-hosted-production` `c98a778` (2026-10-16, "qualify fenced hosted MCP production deployment", 36 files);
   - `fix/step52-base-packaging` `7f8dc22` (2026-10-16, Dockerfile build-artifact cleanup).

   The other 12 branches are fully merged. No pull requests are open.

### Large-query failures

5. **The failure.** Vector session `20261206_202522_96d22a68`: `gsc_list_sites` succeeded at 20:30:48 UTC. Then `gsc_search_analytics` for `the legal client domain property` and `the legal client URL-prefix property`, dimension `query`, 2026-06-06 to 2026-12-05, `row_limit` 25,000, returned `agency_discovery_incomplete` twice.
6. **Pattern.** 53 such failures since 2026-11-23, all on large requests (25,000 rows by query, or 10,000+ by query and page).
   - Every 1,000- and 5,000-row request succeeded.
   - On 2026-12-01, the same property and dates failed at 25,000 rows four times and succeeded at 5,000.
   - Most affected: `the retail client URL-prefix property` (22 failures).
7. **Cause in the code** (identical between `73e64ed`, which was read, and `36f6ba8`):
   - `google_accounts/clients.py`, transport `send`: fails past 2,097,152 bytes.
   - `google_accounts/models.py`, `_validate_wire`: fails past 100,000 JSON values or 2,097,152 bytes of strings.
   - Both raise `agency_discovery_incomplete`.
   - `gsc/analytics.py`, `query_search_analytics`: one Google request of up to 25,000 rows.
   - `gsc/tools/analytics.py`, `search_analytics`: no `start_row`.
8. **Google's method** ([Getting your performance data](https://developers.google.com/webmaster-tools/v1/how-tos/all-your-data)): page with `startRow` in steps of 25,000 until an empty response; at most 50,000 rows per day per search type; query and page detail drops some rows; one query per day is recommended.
9. **Memory is not the cause.** The container's 512 MiB limit has a peak of 174 MiB since 2026-11-23, with 0 limit events and 0 out-of-memory kills.

### Team access

10. **The Google SEO server accepts only per-consumer bearer keys** (`consumer_auth.py`, a hashed registry in `consumer-keys.json`). The registry does not reload while running; a new key needs a container recreate. It has no sign-in endpoint: `/.well-known/oauth-protected-resource` returns 401.
11. **Freedcamp's server supports both** (`readme.md`, "Connecting to Claude.ai", in `/home/propel/projects/freedcamp-mcp-per-consumer-credentials`), through FastMCP `MultiAuth`:
    - Claude.ai signs in with GitHub OAuth, using dynamic client registration and an allowlist of GitHub users, which fails closed when empty;
    - Hermes and scripts use per-consumer bearer tokens.

    Its `/.well-known/oauth-authorization-server` returns 200 publicly. Claude.ai custom connectors have no API-key field; they rely on OAuth.

## 4. Solution choice

- **Approach (CEO, 2026-12-06):**
  1. Reconcile first, through Cypher, and report the leftover work to the CEO.
  2. Fetch from Google in batches of at most 5,000 rows, add `start_row`, and add `response_too_large` ("Yes, add both").
  3. Team access: add GitHub OAuth sign-in for Claude.ai and the Claude desktop app, reusing Freedcamp's proven pattern, and keep per-consumer bearer keys for agents and Claude Code. The gate is the CEO's GitHub account, through a GitHub login allowlist, as on the agency's other MCPs (CEO, 2026-12-07, `record_14e4fa819f8e447b`). Every tool is available to every consumer (CEO: "all tools MUST be available").
- **Rejected:**
  - raising the 2 MiB and 100,000-value limits: loosens a control that passed security review, on guesswork;
  - raising container memory: no evidence it is involved;
  - a file-export tool: new scope, not needed yet;
  - a new sign-in method for team access: Freedcamp's is already proven with Claude.ai.

## 5. Non-goals

- No change to the per-response checks: the 2 MiB transport bound, the 100,000-value and 2 MiB wire bounds, depth 64, the credential-reflection scan, and the 60-second request deadline. The only change to bounds is FR-11: the assembled Search Console result gets its own explicit bounds (CEO, "Option A").
- No new tool, and no file export.
- No change to Google OAuth accounts, scopes, or what data the server can read.
- No per-user restriction of which client properties a person can see. Everyone who connects sees the agency's full set, as Vector does now.
- No connection guide in the knowledge base (CEO, 2026-12-06: not necessary).
- No change to the 512 MiB container limit.
- No change to Vector's `SOUL.md`, `config.yaml` or skills.
- No wiring of other Hermes agents to the server now (CEO, 2026-12-06).
- No fix for the near-full `mattermost-mcp` and `google-drive-mcp` containers (scope README).

## 6. Users and consumers

- **Today:** Vector only, through one bearer key. About 140 `gsc_search_analytics` calls from 2026-11-23 to 2026-12-06.
- **After:**
  - Vector, unchanged;
  - users signed in as an allowlisted GitHub account, through Claude.ai and the Claude desktop app;
  - team members and other agents with personal keys (Claude Code, Hermes, scripts).
  - Expected: a few people, light use.

## 7. Sizing and proportionality

- **Tier:** Production internal service (recommended). Agents depend on it daily; it already has a runbook, deploy procedure and rollback. Team-only access keeps it internal.
- **Deployment context:**
  - one container on `propel-mcp` (192.168.1.195), published at `google-seo.mcp.propel.marketing` through the existing edge;
  - each consumer limited to 2 concurrent requests and 60 a minute.
- **Existing controls relied on:**
  - per-consumer bearer keys;
  - Host and Origin checks;
  - read-only Google scopes;
  - exact-property routing;
  - the response bounds and the credential-reflection scan;
  - the 60-second deadline;
  - per-consumer limits and the audit log;
  - the container's resource limits.
- **Required controls (never traded away):**
  - every bound and scan stays in force on every Google response, including each batch; the assembled result is bounded by FR-11 and still scanned for credentials in full;
  - no credential, token or raw provider error leaves the server;
  - no partial result presented as complete;
  - reads only;
  - sign-in fails closed: a GitHub login not on the allowlist, or an empty or missing allowlist, gets no token through any client;
  - every consumer, by key or by sign-in, is identified separately in limits and the audit log.
- **Explicitly excluded:** load testing beyond section 12, per-property permissions, per-user tool restrictions, a public staging hostname (CEO, 2026-12-06), and changes to the GA4, Bing, PageSpeed or SERP providers.

## 8. Detailed requirements

### FR-0 — Reconcile the repository with production

Done by Cypher before any change; the Coordinator verifies.

1. Compare the image's installed dependency versions with `requirements-production.lock` at `36f6ba8`, and identify the build path of the running image.
2. Bring every host checkout of this repository to `main`, or remove it if nothing runs from it. Before removing, check for local changes and running units.
3. For each leftover item (the two unmerged commits and the untracked test file), report what it does, whether production needs it, and a keep-or-drop recommendation.

| ID | Acceptance criterion | Verification |
|---|---|---|
| AC-0.1 | Every file in the running container's `google_seo_mcp` package matches `main` (SHA-256), and the installed dependency versions match `main`'s lock file, or each difference is listed with its cause. | Script output, re-run by the Coordinator |
| AC-0.2 | The checkout the production container is run from is at `main`, with no local changes; `docker-compose.yml`, `Dockerfile` and `requirements-production.lock` there match `main`. | `git -C … rev-parse HEAD`, `git status`, hashes |
| AC-0.3 | Cypher's checkout on hermes is at `main` with no untracked files, or holds only items the CEO chose to keep on a pushed branch. | `git status` |
| AC-0.4 | The CEO has a keep-or-drop decision on `c98a778`, `7f8dc22` and `tests/test_ga4_discovery_defaults.py`. Kept items are merged through a reviewed pull request and released, so that `main` still equals production. Dropped branches are deleted only after the decision. | Decision record; `git branch -r --no-merged origin/main` is empty |
| AC-0.5 | The build-and-release path is written into `docs/production-runbook.md`, so the next release builds from `main` on a known host. | Read-back |

### FR-1 — Fetch in batches of at most 5,000 rows

`query_search_analytics` asks Google for at most 5,000 rows per request, sending `startRow` and `rowLimit` for each batch. It joins the batches in order until it has `row_limit` rows or a batch comes back short. This applies to every caller, including the `fetch_all=True` callers, whose 250,000-row cap stays.

| ID | Acceptance criterion | Verification | Test data |
|---|---|---|---|
| AC-1.1 | With 30,000 fake rows, `row_limit` 25,000 and `start_row` 0 send exactly 5 requests (`startRow` 0, 5,000, 10,000, 15,000, 20,000; `rowLimit` 5,000), and the result holds rows 0 to 24,999 in order. | Unit | Fake client |
| AC-1.2 | With 1,200 rows: 1 request, 1,200 rows returned. | Unit | Fake client |
| AC-1.3 | With exactly 10,000 rows and `row_limit` 25,000: 10,000 rows returned; requests stop at the first short or empty batch. | Unit | Fake client |
| AC-1.4 | A `fetch_all=True` caller gets all 60,000 of 60,000 rows in 5,000-row batches, and stops at 250,000 of 300,000. | Unit | Fake client |
| AC-1.5 | `the baseline client domain property`, query, 2026-11-01 to 2026-11-28, `row_limit` 1,000 returns identical rows before and after. | Staging, live read-only | That property |
| AC-1.6 | `the retail client URL-prefix property`, query, 2026-11-01 to 2026-11-29, `row_limit` 25,000 returns rows and no error. | Staging, live read-only | That property |
| AC-1.7 | `the legal client domain property`, query, 2026-06-06 to 2026-12-05, `row_limit` 25,000 returns rows and no error. | Staging, live read-only | That property |
| AC-1.8 | `the construction client URL-prefix property`, page, last 90 days, `row_limit` 25,000 returns the same row count as production that day. | Staging, live read-only | That property |

### FR-2 — Shrink a batch that is still too large

A batch rejected by the size or value-count bound is re-read with half as many rows, down to 500. If 500 rows are still too large, the call fails with `response_too_large`.

| ID | Acceptance criterion | Verification |
|---|---|---|
| AC-2.1 | If a fake rejects batches over 2,500 rows, a 10,000-row call retries at 2,500 and returns all 10,000 rows in order, with no gaps or duplicates. | Unit |
| AC-2.2 | If a fake rejects every batch, the call tries 5,000, 2,500, 1,250, 625 and 500 rows, then fails with `response_too_large` and returns no rows. | Unit |

### FR-3 — `start_row` parameter

`gsc_search_analytics` accepts `start_row` (integer, 0 or more, default 0). `row_limit` must be 1 or more; values above 25,000 are reduced to 25,000, as today.

`_meta` adds `start_row`, `row_limit` (as used), `rows_returned` and `next_start_row`. `next_start_row` is `start_row + rows_returned` when the call filled `row_limit`, otherwise `null`. Existing fields and the `data` rows are unchanged.

| ID | Acceptance criterion | Verification | Test data |
|---|---|---|---|
| AC-3.1 | With 30,000 rows, `start_row` 25,000 and `row_limit` 25,000: first request `startRow` 25,000; result is rows 25,000 to 29,999; `rows_returned` 5,000; `next_start_row` `null`. | Unit | Fake client |
| AC-3.2 | With 60,000 rows, three calls from `start_row` 0 give `next_start_row` 25,000, then 50,000, then `null` with 10,000 rows. | Unit | Fake client |
| AC-3.3 | `start_row` -1, 1.5, `true`, `"10"` or `null`, or `row_limit` 0 or -5, fail with `invalid_tool_arguments` and make no Google request. | Unit | None |
| AC-3.4 | `tools/list` shows `start_row` (integer, default 0) and the description in section 9. | Staging and production | `tools/list` |
| AC-3.5 | `the retail client URL-prefix property`, query, 2026-11-15 only, paged with `next_start_row` until `null`: 50,000 rows or fewer in total, with no duplicate `keys`. | Staging, live read-only | That property |

### FR-4 — `response_too_large` error

Responses rejected by the size or value-count bound raise `response_too_large`. The code passes both safe-code allowlists in `server.py` (`_safe_tool_error` and the hosted handler) and the list of codes `GoogleAccountError` accepts. Discovery failures still report `agency_discovery_incomplete`.

| ID | Acceptance criterion | Verification |
|---|---|---|
| AC-4.1 | A Google response over 2,097,152 bytes makes the hosted call fail with exactly `response_too_large`. | Unit, through the hosted handler |
| AC-4.2 | A response with 100,001 JSON values fails with exactly `response_too_large`. | Unit |
| AC-4.3 | An incomplete discovery still fails with `agency_discovery_incomplete`. | Unit |
| AC-4.4 | An unreadable property still fails with `site_denied`. | Unit |

### FR-5 — Per-response security bounds and scans unchanged

| ID | Acceptance criterion | Verification |
|---|---|---|
| AC-5.1 | On every individual Google response, the 2,097,152-byte transport bound, the 100,000-value and 2,097,152-byte wire bounds and depth 64 apply unchanged, and the 60-second deadline is unchanged, each pinned by a test. | Unit; Coordinator reads the diff |
| AC-5.2 | The credential-reflection scan runs on every batch and on the final result; existing reflection tests pass unchanged. | Unit |
| AC-5.3 | Batches that together exceed 60 seconds fail with `deadline_exceeded` and return no rows. | Unit |
| AC-5.4 | The full existing suite passes (GSL-02 baseline: 4,861 passed, 1 skipped, `record_aed93706ed804727`). | Full run |

### FR-11 — Assembled Search Console results (CEO, "Option A", `record_32ed6e613e91405c`)

Today the whole assembled result is checked again against the per-response limits (`google_accounts/clients.py` about line 730; `server.py` about lines 238–253 with `clients.py` 109–153 for the final scan). That makes a 25,000-row result (about 175,001 values, more than 2 MiB of text) fail.

For the Search Console paging path only:
- Every individual Google response still passes the unchanged per-response checks.
- The assembled list of already-checked rows is admitted under its own explicit bounds:
  - at most 25,000 rows for a tool call;
  - at most 250,000 rows for internal `fetch_all` callers (their existing cap);
  - depth and type checks on every row.
- The credential scan still covers every value in the assembled result and the final outgoing text. Text over 2 MiB is scanned in bounded overlapping pieces, so a secret split across a piece boundary is still caught, instead of the text being refused.
- Other providers (GA4, Bing, PageSpeed, SERP) keep today's whole-result checks.

| ID | Acceptance criterion | Verification |
|---|---|---|
| AC-11.1 | Through the real hosted executor and handler (not a helper fake), a 25,000-row query result returns all 25,000 rows with no error. | Integration with a fake Google client |
| AC-11.2 | Through the hosted path, an internal `fetch_all` tool returns 60,000 rows; at 300,000 available rows it stops at 250,000. | Integration |
| AC-11.3 | A planted credential in any row value, and one placed across a scanning-piece boundary in output over 2 MiB, is detected and the call fails with the existing reflection outcome. | Unit |
| AC-11.4 | A single Google response over the per-response limits still fails (and triggers FR-2 shrinking); the assembled-result path does not relax it. | Unit |
| AC-11.5 | A non-Search-Console tool whose result exceeds 100,000 values still fails as today. | Unit |
| AC-11.6 | In staging, `memory.peak` stays under 384 MiB while AC-1.6 and AC-1.7 run; any higher reading goes to the CEO. | Staging |

### FR-6 — Tool description

The `gsc_search_analytics` description is replaced with the text in section 9 (approved by the CEO, 2026-12-06).

| ID | Acceptance criterion | Verification |
|---|---|---|
| AC-6.1 | The description from `tools/list` equals the section 9 text, followed by the server's existing "IMPORTANT: Use ONLY the data…" suffix. | Unit and staging |

### FR-7 — Sign-in for Claude.ai and the Claude desktop app

The server offers OAuth 2.1 sign-in through GitHub, on the same pattern as the Freedcamp MCP (FastMCP `MultiAuth` or the equivalent for this server's ASGI stack; the builder chooses and records why).

- **The gate is the CEO's GitHub account** (CEO, 2026-12-07, `record_14e4fa819f8e447b`; the same as the Freedcamp, Hubstaff and GridPane MCPs).
  - Dynamic client registration is ON. Claude.ai and Claude desktop connect with the URL only ("Automatic registration (DCR)"). Registered clients may use only the redirect `https://claude.ai/api/mcp/auth_callback`.
  - A GitHub login allowlist from configuration (`GOOGLE_SEO_GITHUB_ALLOWED_LOGINS`, comma-separated, not hard-coded) holds exactly `the CEO's GitHub login` in production. The match is case-insensitive and exact; an empty or missing list refuses everyone.
  - The allowlist applies to every OAuth sign-in, whether the client registered dynamically or is the pre-registered team client, so no client path bypasses it.
  - The pre-registered team client stays available and is subject to the same allowlist.
- Every tool in the production manifest is available to signed-in users, exactly as to Vector (CEO: "all tools MUST be available").
- Bearer keys keep working unchanged.
- Each signed-in user is a separate consumer for limits and the audit log, identified by GitHub login.
- Sign-in state survives a container recreate (a named volume, per the Freedcamp lesson in its readme, "Durable OAuth storage").
- Host and Origin checks are kept, with only the origins Claude.ai needs added.

| ID | Acceptance criterion | Verification |
|---|---|---|
| AC-7.1 | Without a token, `/.well-known/oauth-protected-resource/mcp` and `/.well-known/oauth-authorization-server` return valid metadata; `/mcp` returns 401 with a challenge that points to them. | Integration; staging |
| AC-7.2 | A dynamically registered client signing in as an allowlisted login reaches the tools. A login not on the list, an empty list or a missing list gets no token and no tool call, through both the dynamically registered client and the pre-registered team client. Registration with any redirect other than Claude's is refused. A wrong client secret on the pre-registered client is refused. | Integration with fake GitHub responses; staging |
| AC-7.3 | Vector's existing key still connects and runs `gsc_list_sites`, unchanged. | Staging; production smoke test |
| AC-7.4 | Two signed-in users have separate 2-concurrent / 60-a-minute limits and separate audit-log identities. | Integration |
| AC-7.5 | After a container recreate, a signed-in client keeps working without signing in again. | Staging |
| AC-7.6 | A signed-in user's `tools/list` shows the same tool names as Vector's. | Integration; staging |
| AC-7.7 | The CEO adds the server as a custom connector in the Claude desktop app with the URL `https://google-seo.mcp.propel.marketing/mcp` only (automatic registration), signs in with GitHub as `the CEO's GitHub login`, and runs `gsc_list_sites` from chat. | Production, after promotion |

### FR-8 — Personal keys for agents and Claude Code

The operator mints a key per person or agent under the existing registry rules, for tools that send a header (Claude Code, Hermes, scripts). Because the registry does not reload while running, new keys are added in batches at a planned container recreate.

| ID | Acceptance criterion | Verification |
|---|---|---|
| AC-8.1 | With a personal key, Claude Code on the CEO's Windows PC connects (`claude mcp add --transport http google-seo https://google-seo.mcp.propel.marketing/mcp --header "Authorization: Bearer <key>"`, the key entered by the CEO) and runs `gsc_list_sites`. | Production |
| AC-8.2 | Disabling that key in the registry and recreating the container makes it fail with 401, while Vector's key still works. | Staging |

### FR-9 — Vector uses the large-query change

| ID | Acceptance criterion | Verification |
|---|---|---|
| AC-9.1 | A fresh Vector session's `tool_describe` shows `start_row`. If not, the Coordinator checks that Vector is idle and restarts `hermes-gateway-vector.service` (CEO approved, 2026-12-06), then re-checks. | Production, read-only |
| AC-9.2 | From a plain request in the Agents channel, "Pull the legal client's Search Console queries for the last six months and build the client-specific regex", Vector retrieves the queries without error, states the property, dates and row count, and delivers the regex. | Production scenario |
| AC-9.3 | From "Pull every query the retail client got in November from Search Console, as complete as GSC allows", Vector pages past 25,000 rows, reports the total, and states GSC's 50,000-rows-a-day cap and privacy omissions. | Production scenario |

### FR-10 — Knowledge base

The edit in section 10 is installed.

| ID | Acceptance criterion | Verification |
|---|---|---|
| AC-10.1 | The note holds the approved row on hermes and in the PC vault; a backup of the previous file exists outside the vault; sizes match on both sides. | Read-back |

## 9. Interfaces

### `gsc_search_analytics`

| Input | Type | Default | Rule |
|---|---|---|---|
| `site_url` | string | required | Unchanged |
| `start_date`, `end_date` | `YYYY-MM-DD` | required | Unchanged |
| `dimensions` | list or null | null | Unchanged |
| `row_limit` | integer | 1,000 | 1 or more; above 25,000 is reduced to 25,000 |
| `start_row` | integer | 0 | **New.** 0 or more |
| `search_type` | string | `"web"` | Unchanged |
| `country`, `device` | string or null | null | Unchanged |

**Output:** the `data` rows are unchanged. `_meta` adds `start_row`, `row_limit`, `rows_returned` and `next_start_row`.

**Errors:** existing codes; new `response_too_large`; `invalid_tool_arguments` for a bad `start_row` or `row_limit`.

**Description (CEO approved the recommendation, 2026-12-06, to be direct and brief):**

```
Search Analytics query. Rows are sorted by clicks, highest first.

    Args:
        site_url: Property exactly as gsc_list_sites returns it.
        start_date / end_date: YYYY-MM-DD.
        dimensions: e.g. ["query"], ["page"], ["query","page"], ["country"], ["device"].
        row_limit: Rows per call, 1-25000 (default 1000).
        start_row: Rows to skip (default 0). For more rows, repeat the call
            with start_row = _meta.next_start_row until it is null.
        search_type: "web" | "image" | "video" | "news".
        country: ISO-3166 alpha-3 filter, e.g. "esp". Lowercased automatically.
        device: "DESKTOP" | "MOBILE" | "TABLET".

    Google returns at most 50,000 rows a day per search type and omits some
    rows for privacy. For the fullest data, query one day at a time.
    response_too_large: lower row_limit or narrow the dates.
```

### Authentication

- **Bearer keys:** `Authorization: Bearer <key>`, unchanged.
- **OAuth 2.1:**
  - discovery at `/.well-known/oauth-protected-resource/mcp` and `/.well-known/oauth-authorization-server`;
  - registration at `POST /register`;
  - dynamic client registration on (redirect fixed to Claude's callback), plus the existing pre-registered team client;
  - GitHub as the identity provider, with an allowlist of GitHub logins (`the CEO's GitHub login`) enforced on every sign-in.

### External APIs

- Google Search Console `searchanalytics.query`: unchanged.
- GitHub OAuth: new; it needs a GitHub OAuth App (section 12, blockers).

## 10. Agent-specific modifications

### Protected agent instructions

- **Vector `SOUL.md`: no change.** Its only Search Console reference is rule 1, which ranks Search Console first among evidence sources. How to page belongs in the tool description, which every session receives.
- **Vector `config.yaml` and skills: no change.** The tool keeps its name. No skill mentions it.
- **Other agents: no change** (CEO, 2026-12-06: no other agent for now). Wiring an agent means adding the server to its `config.yaml` with its own key; that is a separate, approved config change.

### Knowledge base (Obsidian)

All published notes were searched on 2026-12-06 for `gsc_search_analytics`, `row_limit` and `agency_discovery_incomplete`.

1. **Change: `services/seo/full-technical-audit-tools.md`, the `gsc_search_analytics` row** (CEO approved the recommendation, 2026-12-06).

   Current:

   ```
   | Google SEO `gsc_search_analytics` | Clicks and impressions by page or by query | The default row limit is low. Set `row_limit` as high as needed, up to 25,000. |
   ```

   New:

   ```
   | Google SEO `gsc_search_analytics` | Clicks and impressions by page or by query | Default `row_limit` is 1,000; set up to 25,000 a call. For more, repeat with `start_row` = `_meta.next_start_row` until empty. Google caps rows at 50,000 a day per search type: for the fullest data, query one day at a time. |
   ```

2. **No connection guide** (CEO, 2026-12-06: not necessary).
3. **No change:**
   - `full-technical-audit-briefs/section-08.md` line 53 and `full-technical-audit-checks/crawling.md` line 463 ("row_limit must be raised to 25,000") are still correct;
   - `processes/research/keyword-research.md` line 15 names the tool only.

### Install rules

- The CEO approves exact wording before install (working rule 11).
- Back up the changed note outside the vault (rule 16).
- Write it in the PC vault, then check it on hermes after sync.

## 11. Non-functional requirements

- **Limits (Generous Limits).**
  - Introduced: a 5,000-row batch and a 500-row floor.
  - Unchanged by CEO decision, on every Google response: 2 MiB transport, 100,000 values, 2 MiB wire, depth 64. Also unchanged: 60 seconds, 25,000 rows a call, 250,000 for `fetch_all`, 2 concurrent / 60 a minute per consumer, 4 MiB per request.
  - New by CEO decision (FR-11): assembled Search Console results bounded at 25,000 rows per tool call and 250,000 rows for `fetch_all`; the final credential scan works in bounded pieces.
  - The builder lists each one as kept or introduced, with the reason.
- **Timing.** A 25,000-row call becomes 5 Google requests. Staging records the time of AC-1.6 and AC-1.7. Over 30 seconds goes to the Coordinator as a decision request.
- **Memory.** The builder records `memory.peak` before and after staging. A peak over 384 MiB goes to the CEO.
- **Reliability.** A failed batch fails the whole call with a code. Re-reading a batch after a size rejection is the only repeat.
- **Error contract.**
  - Codes only.
  - New: `response_too_large` ("lower row_limit or narrow the dates").
  - Unchanged: `agency_discovery_incomplete`, `site_denied`, `deadline_exceeded`, `provider_unavailable`, `credentials_*`, `invalid_tool_arguments`.
  - Sign-in failures return 401 with no detail about the reason.
- **Threat model.**
  - In scope:
    - oversized, nested or credential-reflecting Google responses;
    - any GitHub account not on the allowlist trying to sign in, through any client;
    - a leaked personal key, contained by disabling that key alone.
  - Out of scope, accepted by the CEO: anyone who can sign in to the allowlisted GitHub account can connect (CEO: "The access to the Github credentials IS the gate"). The remedy is securing or changing that GitHub account and rotating the epoch. Also out of scope: a malicious Google API, and an attacker on the `propel-mcp` host.
- **Observability.** The audit log records consumer (key ID or GitHub login), tool, outcome, code, and the number of Google requests. It never records rows, query text, tokens, keys or OAuth codes.

## 12. Implementation plan

### Environments and access

- **Staging.** A candidate container of the new image on `propel-mcp`, beside production on another port, with the same read-only Google custody and a test consumer key. Cypher runs it and calls it directly. There is no `vector-staging` profile; agent scenarios run on production Vector after promotion (CEO approved, 2026-12-06).
- **Sign-in testing.** The OAuth flow is tested offline with fake GitHub responses. The live Claude.ai sign-in (AC-7.7) runs on production after promotion, because Claude.ai needs the public hostname (CEO approved, 2026-12-06).
- **Builder access.** Cypher works on its own on branches, tests, the candidate container, and host checkouts once each is checked. Production promotion and branch deletion need CEO approval.
- **Promotion.** CEO approves. Cypher follows `docs/production-runbook.md`, as corrected in FR-0, with a planned recreate of the `google-seo-mcp` service.
  - Smoke test: `/health` healthy; unauthenticated `/mcp` returns 401 with the OAuth challenge; Vector's key runs `gsc_list_sites`; AC-1.5 passes.
  - Rollback: recreate from the previous image (`36f6ba8…`) and re-run the smoke test.

### Pre-build blockers

| Blocker | Owner |
|---|---|
| Before Phase 4: a GitHub OAuth App for this server, with the callback URL Cypher supplies. The CEO creates it and enters its secret into the server's secret custody. | CEO; Cypher supplies the callback |
| Before Phase 5: the shared client ID and secret for the team's connectors (generated by the server's operator path; the CEO holds and shares them). | CEO |
| A test consumer key for the candidate container, and personal keys for the AC-8 checks. | Operator; CEO enters secrets |

### Phases

| Phase | Scope | Exit criteria | Budget | Deliverable |
|---|---|---|---|---|
| 0. Reconcile | FR-0 | AC-0.1 to AC-0.3 and AC-0.5 pass. Leftover report sent to the CEO; AC-0.4 decided. | 4 hours, plus CEO decision time | Reconciliation report; host checkouts at `main` |
| 1. Intake | Cypher's readiness review of this PRD | Readiness PASS recorded in the Cypher topic | 2 hours | Readiness record |
| 2. Build: large queries | FR-1 to FR-6, FR-11 | AC-1.1 to 1.4, 2.1, 2.2, 3.1 to 3.3, 4.1 to 4.4, 5.1 to 5.4, 6.1, 11.1 to 11.5 | 1 day | Pull request, test report |
| 3. Build: team access | FR-7, FR-8 | AC-7.1, 7.2, 7.4, 7.6 offline; connector support for a pre-registered client confirmed | 1 day | Pull request, test report |
| 4. Staging | Candidate container | AC-1.5 to 1.8, 3.4, 3.5, 7.1, 7.3, 7.5, 7.6, 8.2; timings and memory recorded | 4 hours | Staging evidence; promotion runbook; GitHub callback URL |
| 5. Promotion | CEO-approved release; FR-9; FR-10 | Smoke test; AC-7.7, 8.1, 9.1 to 9.3, 10.1 | 4 hours | Release; KB install record |
| 6. Close | Records | Merged to `main`; `main` equals production (re-run AC-0.1); PRD filed; resolution added to `thread_c95eaf2b60664b00`; README and Memory Bank thread updated | 1 hour | Closed scope |

Each package runs in a fresh Cypher session. If a phase passes its budget, the Coordinator tells the CEO the same day.

## 13. Tests that must pass

**Phase 0, reconciliation:** AC-0.1 to AC-0.5.

**Unit and integration (offline):**
1. Batching: AC-1.1 to AC-1.4.
2. Batch shrinking: AC-2.1, AC-2.2.
2a. Assembled results through the hosted path: AC-11.1 to AC-11.5 (AC-11.6 in staging).
3. Paging and arguments: AC-3.1 to AC-3.3.
4. Error names: AC-4.1 to AC-4.4.
5. Bounds, scans and deadline unchanged: AC-5.1 to AC-5.3.
6. Full suite: AC-5.4.
7. Tool description: AC-6.1.
8. Sign-in metadata, the client-credential gate, separate limits, same tools as Vector: AC-7.1, AC-7.2, AC-7.4, AC-7.6.

**Staging (candidate container, live read-only):**
1. Small request unchanged: AC-1.5.
2. Previously failing requests: AC-1.6, AC-1.7.
3. Page request unchanged: AC-1.8.
4. Schema: AC-3.4.
5. One day paged to the end: AC-3.5.
6. Sign-in metadata: AC-7.1.
7. Vector's key unchanged: AC-7.3.
8. Sign-in survives a recreate: AC-7.5.
9. A disabled key is refused: AC-8.2.

**Production (after CEO approval):**
1. Smoke test.
2. Claude desktop connector: AC-7.7.
3. Claude Code with a personal key: AC-8.1.
4. Vector sees `start_row`: AC-9.1.
5. Vector scenarios: AC-9.2, AC-9.3.
6. Knowledge base: AC-10.1.
7. `main` equals production after release: AC-0.1 re-run.

## 14. Fixed constraints

- The repository, Python, the `propel-mcp` host and the existing Compose service stay.
- Changes go through Cypher (CEO, 2026-11-22, `record_9b23bcb89e814ad1`); the Coordinator orchestrates (CEO, 2026-12-06).
- The repository is public: no secrets, keys, client identifiers or GitHub logins in commits. Fixtures use made-up data.
- GitHub `main` equals production at the start (FR-0) and at the end (Phase 6).

## 15. Decisions

| ID | Question | Status |
|---|---|---|
All decided by the CEO on 2026-12-06 (Memory Bank `record_e515e0c4ca9e4e9a`).

| ID | Question | Decision |
|---|---|---|
| OQ-1 | Execution mode and size tier | Direct; Production internal service |
| OQ-2 | `vector-staging` profile? | None; agent scenarios on production Vector after promotion |
| OQ-3 | Vector gateway restart if needed | Approved, after checking Vector is idle |
| OQ-4 | Wording of the tool description and KB row | The recommendation, direct and brief (sections 9 and 10) |
| OQ-5 | Who may sign in? | The GitHub account `the CEO's GitHub login` only, via an allowlist, as on the other agency MCPs (CEO, 2026-12-07, correcting 2026-12-06) |
| OQ-6 | Paid SERP tools for team users? | Yes: "all tools MUST be available" |
| OQ-7 | Live Claude.ai sign-in test on production after release? | Yes |
| OQ-8 | Wire other Hermes agents now? | No |
| — | Knowledge-base connection guide? | Not needed |

## 16. Risks

| Risk | Mitigation or accepted residual |
|---|---|
| Five Google requests per 25,000-row call approach the 60-second deadline. | Timed in staging; a slow call fails cleanly with `deadline_exceeded`. |
| More users mean more Google API quota and more paid SERP calls. | Per-consumer limits and the audit log; all tools available by CEO decision. |
| Anyone who can sign in to the allowlisted GitHub account can connect and read every client's data. | Accepted by the CEO as the gate, as on the other agency MCPs. |
| Long query strings make a 5,000-row batch too large. | FR-2 halves down to 500 rows. |
| Adding OAuth touches the authentication layer of a server that passed a security review. | Reuse Freedcamp's proven pattern; the bearer path is tested unchanged (AC-7.3); the allowlist applies to every client and fails closed (AC-7.2). |
| Adding a personal key needs a container recreate. | Keys added in batches at planned recreates; Vector told before each. |
| Reconciliation finds more drift. | Phase 0 stops the project until `main` equals production. |
| Vector's working memory clears results over 20,000 characters. | Not changed here; known limit. |

## 17. Change log

| Version | Date | Change | Approved by |
|---|---|---|---|
| v1 | 2026-12-06 | First version. | Not approved; replaced by v2 |
| v2 | 2026-12-06 | Added FR-0 reconciliation, team access, CEO decisions OQ-2 to OQ-4, shorter wording, OQ-5 to OQ-8. | Replaced by v3 |
| v3 | 2026-12-06 | All CEO decisions recorded. The sign-in gate is the shared OAuth client credentials (no list of named users; dynamic registration off). All tools for every consumer. Connection guide dropped. AC-7.6 (same tools) and AC-7.7 (live connector) added. Work tracked in Memory Bank topic `topic_f0b5c6f633f74e83`. | CEO, 2026-12-06 |
| v5 | 2026-12-07 | Sign-in gate corrected (CEO, `record_14e4fa819f8e447b`): dynamic registration on and a GitHub login allowlist (`the CEO's GitHub login`) on every sign-in, matching the Freedcamp, Hubstaff and GridPane MCPs. AC-7.2 and AC-7.7 rewritten. | CEO, 2026-12-07 |
| v4 | 2026-12-06 | Readiness gap R11 (Cypher P1, `record_03773dd310594045`): the assembled result was re-checked against per-response limits. CEO chose Option A (`record_32ed6e613e91405c`): new FR-11 with its own bounds for assembled Search Console results; per-response checks unchanged. FR-5 and section 11 reworded to match. | CEO, 2026-12-06 |
