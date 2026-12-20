# SCIM protocol limit metadata

`StoreSet.SCIMProtocolLimitsMetadata()` reads an immutable graph's retained
numeric resource and Bulk settings into caller-owned values. It performs no
request, storage, network, authorization or provisioning operation. It does not
assert readiness or install an HTTP route.

| Profile | Available metadata | Meaning of absence |
| --- | --- | --- |
| Managed resources | Retained page, filter, path, resource, PATCH, body, response, snapshot and error-detail bounds | A nil profile is unselected. |
| Managed Groups | Member ceiling, including an explicit zero | A nil ceiling is unselected; zero permits only empty Groups. |
| Managed Bulk | Request operation count, payload bytes, per-operation bytes, response bytes, error-detail bytes | A nil Bulk value is unselected. The selected managed Bulk variants all use their exact Group policy. |
| Preprovisioned Bulk-only | Effective Bulk policy and the page maximum used by discovery | A nil profile is unselected; nil individual fields on a selected profile mean unavailable. |

Managed Bulk settings are retained at store composition. The subsequent HTTP
feature constructor validates the request/response ranges and their compatibility
with the resource and network limits, so the snapshot alone cannot certify that
the retained managed Bulk policy is admissible at the HTTP boundary.

The returned boolean distinguishes a zero store handle from a composed graph
without an ordinary SCIM selection. The metadata remains available after
closing the graph. Changes to a returned snapshot do not affect the graph.

The preprovisioned Bulk executor does not expose a page default, full resource
limits or Group member ceiling through its native metadata methods. Managed
resource limits cannot fill those gaps, even if both profiles share a protocol
quota. Managed connection administration is a separate surface; its settings
are not ordinary SCIM resource or Bulk limits.

The snapshot deliberately does not include credentials, service identities,
connection IDs, documentation URIs, raw configuration, requests, retention or
authorization settings. This is a partial metadata source, not a complete
Reference effective-configuration manifest.
