# P2 — large Search Console queries

P2 implements PRD-v4 FR-1–FR-6 and FR-11 on `feat/gsc-large-queries`, from `36f6ba8f583a936c1c18b64922d17248a3f14cb7`. Direct / Production internal service. Readiness PASS: CEO Option A (`record_32ed6e613e91405c`) resolves P1's aggregate admission gap.

## Plan and current evidence

1. Ordered 5,000-row paging, shrink-only-on-size errors, strict paging arguments and metadata: implemented. New paging and boundary tests plus existing GSC/hosted reflection tests: 138 passed (Python 3.12). Commit `bb50b01`.
2. Hosted safe errors, request-count audit, strict MCP argument parsing, bounded outgoing scanning: implemented; hosted error scenarios 31 passed, including actual discovery refusal/property denial and cumulative deadline exhaustion.
3. Real hosted large-result integration and the full existing suite: validation running. No final acceptance claimed until the final report records these runs.
4. Review, branch-only push and Coordinator handoff: pending validation.

Runtime evidence and report are outside the public repository at `/home/propel/work/google-seo-large-queries/out/`, with final deliverables `P2-report.md` and `P2-pr-description.md`. Full live/staging criteria belong to Phase 4. No live Google calls, production changes, builds on the production host, merge or changes to the parallel P3 worktree.
