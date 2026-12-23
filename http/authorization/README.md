# Authorization HTTP

This opt-in contribution serves `GET /v1/admin/permission-check`. Base HTTP
does not import it.

The actor is the current original session's verified user, read from the
configured session cookie on a host-mapped HTTPS tenant. Authorization
headers, request keys and request bodies are refused. Each request charges
the shared administrative quota (`Rate.AdmitAuthorizationAdministration`)
before the native owner runs; a known limit returns `429` with
`Retry-After`, anything else fails closed.

The query names one hypothetical question: `subject_kind`, `subject_id`,
`action`, `resource_type`, an optional `resource_id` and an optional
`revision`. Groups and attributes are not accepted; the facts are evaluated
as written, not looked up. Without `revision` the question is asked at the
catalog's current revision, which the answer echoes, so an allowed caller can
read the current revision this way. The native owner authorizes the actor
first, so a refused actor learns nothing about the question or the revision.

The response is only `{"decision":{"outcome":"allow"|"deny","revision":N}}`.
Errors are `{"error":code}` with `invalid_request` (400), `forbidden` (403),
`misdirected_request` (421), `rate_limited` (429) or `unavailable` (503).
