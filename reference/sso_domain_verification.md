# Selected native SSO domain verification

`StoreConfiguration.SSODomainVerification` opts into initial DNS verification
for one actual installed, disabled static OIDC provider and one organization's
current requested domain claim. The zero configuration changes no routes or
organization domain policy. Registration remains the existing provider owner;
Organization remains the only claim and proof writer.

## Prerequisites and selection

Register the disabled provider through the existing native or selected browser
registration owner. Retain its actual provider ID and metadata version. Its
configuration must request exactly the claim's canonical domain. Reserve that
domain through the native Organization claim service; reservation is not proof.

Select the existing cookie password session, OTP/request-key coordinator,
Organization and shared PostgreSQL HTTP rate owners. Set
`Organization.Core.Domains` to Version 1 with explicit `MaximumClaims` and
`EvidenceMaximumAge` (15 minutes to 48 hours). A nonzero domain policy is
rejected without the explicit `SSODomainVerification` selection.

Supply these `SSODomainVerificationConfiguration` values:

| Field | Custody |
| --- | --- |
| `TenantID`, `OrganizationID`, `ProviderID` | Trusted installed selection, never an invented rate identity. |
| `PolicyID`, `Authorization` | Current `org:sso-write` policy with the independently observed native actor epoch and a bounded decision deadline. |
| `KeyReference`, `Issuer`, `Preparation` | Existing native envelope, signed one-use issuer and retained original-output preparation keys; retain them for recovery. |
| `Engine` | Concrete `go-sso/domain-verification` bounded DNS engine with a trusted numeric resolver endpoint. It observes publication, not authority. |
| `ObservationPolicy`, `ObservationKey` | Fail-closed bounded admission on this graph's shared rate backend, keyed by the exact tenant, organization, domain and network. |
| `ObservationCounters` | Optional deployment-owned `sso.DomainObservationCounters`; retains only method/result-class aggregate counts of returned engine observations. |
| `ChallengeTTL` | Initial challenge lifetime, 15 minutes to 24 hours in whole seconds. |

`FeatureSet.SSODomains()` returns the graph-lifetime native service. Calls
require the original cookie, CSRF synchronizer and trusted resolved network.
It has no raw capability, ciphertext or historical secret getter.

When selected, the optional counter set is borrowed for the graph's lifetime
and can be read concurrently by its deployment owner with `Count(method, result)`.
No identifiers or raw diagnostics are retained, and the graph invokes no
telemetry callback or exporter. These process-local counts do not record
pre-observation rejections or recoveries that skip the engine. A matching
publication is not a committed proof; Organization still owns the durable audit.

Before use, apply the selected Reference migration plan and initialize the
graph. It retains the existing Organization credential/domain, static provider,
capability and shared admission histories. The separate
`identity_sso_domain_verification` history adds challenge, generation and optional
provider binding in that order. Apply these additive schemas before serving
the selected reader/writer. The provider pair CHECK is `NOT VALID` for retained
old history and still constrains new writes.

## Separately selected HTTPS routes

`HTTPSSODomainVerification` supplies allowed HTTPS origins and the shared admin
quota namespace, key and denial auditor, or reuses a compatible already selected
admin owner. It does not activate a provider or a third-party integration.

Both operations require the original same-origin password cookie,
`X-CSRF-Token`, current primary session and current organization authority.
Bearer substitution, query parameters, extra JSON fields and mixed credential
transports are rejected.

| Operation | Route | Key and rate contract |
| --- | --- | --- |
| `identity.sso.domain-challenge` | `POST /v1/sso/domain-challenge` | No `Idempotency-Key`; shared `rate.admin`. |
| `identity.sso.domain-verify` | `POST /v1/sso/domain-verify` | Exactly one `Idempotency-Key`; shared `rate.provider` for the actual configured provider and trusted IP. There is no OAuth transaction in this profile. |

Challenge JSON contains `providerID`, `providerVersion`, `claimID`, `domain`,
`expectedOwnershipVersion` and `claimVersion`. Verify adds `challengeVersion`.
This profile accepts claim version 1 and initial challenge generation 1 only.
The provider/version and requested claim must match the installed selection.

Challenge returns public DNS owner/value and immutable issuance times only
after the native issuance commits. Publish that exact TXT value. Verification
observes it and commits the Organization proof, original one-use grant
consumption, audit and event in the same original proof Work. Wrong publication,
stale claim/provider/generation and consumed grants cannot create proof.

Keep the original verification key and semantic input for retries. Matching
historical keys recover the same original committed snapshot without DNS or a
second execution, including after later normal provider enablement. Recovery
does not renew proof expiry and its response is not present routing authority.
Changed semantic input conflicts rather than becoming another attempt.

Provider enablement remains the existing explicit operation: it independently
requires current Organization proof and a real installed credential. This
selection does not exchange with the provider, enable routing, rotate a
challenge, take over another claim or select named OAuth integration drivers.

## Focused proof

The tagged `TestReferencePostgresSSODomainVerificationHTTPS` exercises the
canonical routes through genuine signup/session custody, actual native disabled
registration and Organization reservation, a task-local DNS resolver and the
selected Reference graph. The separate native
`TestDomainProviderBoundRegistrationVerificationAndEnablement` covers normal
credential installation and enablement after that proof. Execute only with an
authorized isolated PostgreSQL fixture; neither test needs a network provider.
