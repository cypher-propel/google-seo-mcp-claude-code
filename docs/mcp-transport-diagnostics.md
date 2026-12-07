# Signed-in connector transport responses

The reported five HTTP 400 responses remain unexplained. Do not classify them as
harmless optional-stream probes, or as failed tools, from the audit status alone.
The existing connector acceptance evidence shows successful tool calls and a
working connection after recreation. No server code change is included here.

## Candidate reproduction (2026-12-07)

The installed MCP SDK 1.30.0 client exercised the existing candidate on the same
application image as production. Authentication used a short-lived synthetic
access-record fixture in the candidate's isolated OAuth database. Its plaintext
stayed in the test process; its hash record was removed and absence read back.
This is transport evidence, not proof of a new GitHub sign-in. No business-provider
API was called. No container was recreated or image built.

| Request | Observed response |
| --- | --- |
| SDK initialize, tools/list and ping: POST /mcp | 200; 52 tools; negotiated 2025-11-25 |
| SDK initialized notification: POST /mcp | 202 |
| GET /mcp with SSE Accept header | 200, text/event-stream |
| DELETE /mcp | 405, session termination not supported |
| POST /mcp tools/list with an invented stale session ID | 200 |
| POST /mcp tools/list with unsupported version 2099-01-01 | 400, unsupported protocol version |

No session ID was issued. The normal SDK lifecycle sent only POST requests and
produced no 400. These results rule out the simple GET, DELETE and stale-session
examples as explanations under the tested headers. The deliberately unsupported
version is one demonstrated way to obtain a tool-less transport 400; it is not
evidence that the real connector sent that version.

## Why the historical request cannot be identified

The MCP request audit records status, consumer, tool and duration but not method,
route or transport refusal reason. OAuth endpoint refusal records have separate
route/reason fields; MCP transport records do not. The pre-recreation container
is no longer present, and the running replacement's Docker logs start after the
reported requests. Conventional nginx, Caddy and Traefik log directories are
absent on the inspected host. No historical ingress request trace was recovered.

Consequently the exact method, route, headers and body of those five requests
are not verified. Matching a fast 400 duration would not establish causality.
See [the HTTP composition](../src/google_seo_mcp/http_app.py) for enforced stateless
JSON transport and [the request audit](../src/google_seo_mcp/consumer_auth.py) for
the current audit field boundary.

## Decision request DR-P9-01

Coordinator: should a separately scoped follow-up add bounded method/route and
transport-refusal enums, then observe the next real connector reproduction?

- Recommended: approve that small diagnostic follow-up, with existing privacy
  guarantees. Record only admitted method/route enums, safe reason codes, status
  and request ID. Do not log URLs with query strings, bodies, tokens, session IDs,
  arbitrary headers, or raw provider errors. Keep current behavior unchanged.
- Alternative: arrange a controlled live connector reproduction with an approved
  ingress observer instead of changing the audit schema.
- Alternative: accept the unresolved minor diagnostic risk, since the connector
  works, and reopen if a user-visible failure occurs.

No client-impacting defect was reproduced, so no protocol fix is justified yet.
Do not disable version validation, enable stateful sessions, or suppress all 400s
on this evidence. The Coordinator owns the follow-up decision; this package does
not authorize a production observation change or establish full release acceptance.
