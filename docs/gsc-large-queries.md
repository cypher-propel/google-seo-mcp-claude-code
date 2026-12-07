# Search Console paging and result admission

Large Search Console reads use up to 5,000 rows per Google request. A size/count refusal retries the same offset with half the rows, down to 500. Other failures are not retried. The helper stops at the requested row count or the first short/empty page; failed calls return no partial rows.

`gsc_search_analytics` accepts strict integer `start_row` and `row_limit`. Booleans, numeric strings, nulls and fractional values are refused before routing. `start_row` is nonnegative. `row_limit` is positive and clamped to 25,000. Its `_meta` includes both effective arguments, `rows_returned`, and `next_start_row` (null after a short result).

## Boundaries

Individual Google responses retain the existing transport, wire, depth, type and credential-reflection checks. Only the exact Search Console paging helper uses `execute_gsc_paging`. This delegates through the existing property executor: fresh membership, credential generation, identity locking and the original deadline remain mandatory. The account executor admits the assembled plain list under a row cap and validates every row's JSON types/depth. Other operations still use whole-result wire validation.

A request-local capability records successful GSC paging. Only this path enables bounded overlapping scans of large final text. All loaded provider credentials participate, including retained Google access tokens. Both the decoded source result and serialized MCP content are checked. Each window is also checked one character shorter so a clipped base64 tail cannot hide a credential at its correct start alignment. Completed identical lexical checks may be cached only within the same credential scan; a cache hit never authorizes a different credential or another request.

Audit tool records add `google_requests` and `code`. The count covers send attempts through the guarded Google transport, including discovery, refresh and rejected responses, not just successful analytics batches. Count/code fields are explicitly validated; raw provider details and unknown fields remain excluded. A failed call records its safe code, and a successful call records null.

## Numeric-limit audit (Generous Limits rule 4)

| Limit | Disposition and reason |
|---|---|
| 5,000 rows per Google request | Introduced by CEO decision; keeps ordinary pages below per-response budgets. |
| Retry halves (integer division by 2), floor 500 | Introduced by CEO decision; same offset, no gaps. A remainder already below 500 is never enlarged. |
| Default 1,000 rows, minimum 1, maximum 25,000 per call | Kept interface policy; effective cap also bounds assembled tool rows. |
| Default offset 0, minimum 0 | Introduced paging interface; no arbitrary upper offset limit. |
| 250,000 assembled rows for internal fetch_all | Kept existing safety cap, explicitly approved aggregate bound. Counts returned rows rather than absolute offset. |
| 2,097,152 transport bytes | Kept on every Google response, before SDK parsing. |
| 65,536-byte transport read chunks | Kept bounded streaming read allocation. |
| 100,000 visited JSON values | Kept per-response and ordinary whole-result budget; rejection code is now response_too_large. Root/list containers count as values. |
| 2,097,152 UTF-8 bytes in wire keys/strings | Kept per-response and ordinary whole-result budget; distinct from transport's complete JSON bytes. |
| Depth 64, integer bit length 64, finite floating-point numbers | Kept on individual responses and on every assembled row. No aggregate depth/type bypass. |
| 60-second Google operation deadline | Kept across all pages, retries, discovery and identity work. No fresh deadline per batch. |
| 15-second individual blocking-I/O ceiling | Kept; never exceeds remaining operation time. |
| 2,097,152 characters per final scanning piece; 1,048,576-character stride/overlap | Introduced bounded scan windows, with enough overlap for credential forms and boundary detection. At most 8 MiB UTF-8 per piece for non-ASCII text; ordinary serialized JSON is ASCII. Intermediate long encoding origins are scanned intact when they fit a piece. Longer runs use bounded pieces and the existing hex/base64 alignment checks, not a size-only refusal. |
| 4,096 cached strings and 4,096 cached lexical origins; cache only strings/origins of at most 4,096 characters | Introduced optional memoization, not admission limits. Each set retains at most 16,777,216 characters, then new values are scanned without caching. Scope is one credential scan; no cross-request retention. |
| 8 decoding passes / nesting depth 8 | Kept reflection decoding guards; failed/ambiguous decoding fails closed. |
| Lexical minimum 4; minimum scale 64; work budget 128×scale; at most 128 decoded variants; retained text 16×scale | Kept per-lexical-origin reflection frontier limits. Hex tries 2 nibble alignments; base64 tries 4 alignments. Repeated completed checks do not change these decisions. |
| Audit Google count 0 through 2^63−1 | Introduced broad scalar bound, not a quota; rejects booleans and strings. |
| Audit record 2,048 characters; duration 0–86,400,000 ms; request ID 32 hex characters; consumer ID at most 64 characters | Kept scalar/log bounds; new fields fit without increasing them. |
| 8 synchronous hosted worker slots | Kept process admission bound. |
| 2 concurrent / 60 requests per minute per consumer | Kept existing consumer policy. |
| 4 MiB incoming body; 16 KiB headers; 1 KiB bearer token; 1 MiB registry / 4,096 keys | Kept HTTP/credential admission controls, untouched by paging. |
| 512 MiB container; 384 MiB staging escalation threshold | Kept PRD resource policy. No container/memory change; live peak measurement remains staging work. |
| 30-second staging timing escalation line | Kept PRD policy; offline timings are not live staging acceptance. |
| Google 50,000 rows/day/search type | Kept external limit described to consumers, not a new local cap. |

No new runtime dependency, export tool, quota expansion, production deployment or consumer configuration change is part of this package. Rebuild the reviewed package/image during the separately approved release. Consumers must refresh cached tool metadata after promotion to see `start_row` and the new description. No consumer skill update is required.
