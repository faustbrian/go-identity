# Reference HTTP transport limit metadata

An operator that already owns a successfully constructed `reference.Server`
may call `server.HTTPTransportLimitsMetadata()` to inspect immutable numeric
limits from the validated shared router configuration. The returned value is a
detached copy; the boolean is false on a nil or zero server. It remains available
after the composed graph closes. Reading it does not initialize the graph,
invoke callbacks, probe services, or publish a diagnostic endpoint.

| Configuration manifest field | Reference metadata |
| --- | --- |
| `http.body_bytes` | `MaximumBodyBytes` (ordinary request body) |
| `http.header_bytes` | `MaximumParsedHeaderBytes` (parsed request headers) |
| `http.url_bytes` | `MaximumURLBytes` (represented URI and URL components) |
| `http.json_elements` | `MaximumFields` (ordinary decoder; JSON object members and array elements together across all nesting levels) |
| `http.json_depth` | `MaximumDepth` (ordinary JSON nesting) |
| `http.handler_timeout` | `HandlerTimeout` (router context timeout, not the probe budget) |

`MaximumDecodedBytes` also reports the separate validated ordinary decoder
byte bound. These values reflect the exact shared policy supplied to the
successfully constructed router, not a reconstruction from defaults.

The Reference graph does not own the underlying HTTP listener. Raw header
limits, connection limits and read/write/idle deadlines belong to the outer
HTTP server. The parsed header ceiling is not its raw header limit. Feature
decoders and protocol-specific streams (including SCIM Bulk) may apply
different bounds; this view does not describe the effective limit of an
individual route. A handler's inherited deadline may be shorter than the
router timeout, and the router cannot guarantee that a callback completes.

The projection contains only these numbers. It excludes host, tenant, origin,
proxy, rate, credential, policy and other configuration details. It is not a
complete effective configuration manifest, readiness result or admission decision.
