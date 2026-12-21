# Selected configuration metadata through diagnostics

Use the existing `Server.ReferenceDiagnostics` operation to collect selected
configuration metadata in one detached `DiagnosticsSummary`. Select only the
sections needed by the operator. Existing deployment, lifecycle, migration,
PostgreSQL and delivery-worker selections remain independent.

The diagnostic result reads the existing metadata owners; it is not another
configuration schema, validator or source of defaults. No database or provider
request, dependency probe, credential operation or worker execution is performed.
It introduces no HTTP route. Closing a graph does not erase its retained
configuration metadata.

| Selector | Summary accessor | Existing owner and limits |
| --- | --- | --- |
| `DiagnosticHTTPTransportLimits` | `HTTPTransportLimits()` | Server's constructed router; ordinary parsed-request bounds, not raw server or protocol-specific limits. |
| `DiagnosticOrganizationLimits` | `OrganizationLimits()` | StoreSet organization metadata; a present zero value means organizations are unselected. Invitation quota and TTL remain unavailable. |
| `DiagnosticHTTPPreAuthSessionLifetime` | `HTTPPreAuthSessionLifetime()` | StoreSet's retained HTTP pre-auth policy before lifetime resolution; `RememberDefault=false` is a valid selected value. |
| `DiagnosticHTTPEnterpriseSAMLSessionLifetime` | `HTTPEnterpriseSAMLSessionLifetime()` | The separate HTTP SAML policy, not inherited from pre-auth or native-only issuance. |
| `DiagnosticSCIMProtocolLimits` | `SCIMProtocolLimits()` | StoreSet ordinary SCIM resource/Bulk metadata; nil nested profiles remain absent, while selected zero limits stay zero. Every returned pointer is caller-owned. |
| `DiagnosticDomainProofPolicy` | `DomainProofPolicy()` | FeatureSet's retained initial DNS policy; evidence maximum age and challenge lifetime have independent owners. |
| `DiagnosticDeliveryConfiguration` | `DeliveryConfiguration()` | FeatureSet's exact native delivery owner; all retained versioned policies and normalized optional signed callback body budget, not graph-wide sender capacity. Policy and backoff slices are caller-owned on every read. |

An accessor's `false` result means the section was not requested or its existing
owner could not supply metadata. Do not treat it as a default value. Organization
and SCIM getters distinguish a composed graph with an unselected profile from a
missing observation. Session lifetimes and domain policy instead report absent
owners with `false`, preserving their existing getter contracts.
Delivery configuration likewise reports an absent or incomplete owner with
`false`; zero callback bytes within a present policy inventory means signed
callbacks are unselected. See the [delivery configuration contract](delivery_configuration_metadata.md).

Select any nonempty combination with `NewDiagnosticsContext`; duplicates and
unknown selectors are invalid. Cancellation or an expired deadline returns no
partial summary. Copies of a summary retain their observation, and changing a
returned value cannot modify that summary or the live graph.

The [public consumer example](configuration_metadata_example_test.go) demonstrates
one call for router limits, organization limits and pre-auth lifetime metadata.
This profile does not establish readiness, session validity, permissions, a
graph-wide lifetime default, or completeness of the configuration manifest.
