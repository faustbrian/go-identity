# Explicit shared OAuth2 role-bearing snapshot

This optional generic profile consumes a trusted configured identity-endpoint
contract: one exact top-level field identifies the snapshot time of the same
role-bearing, stable-subject-bound authenticated response. The consumer must
establish that guarantee. Merely choosing a field name or contract identifier
does not establish any real provider support, authenticate a response or select
role/membership policy. No named driver is claimed to supply this guarantee.

## Select explicitly

Construct `OAuth2RoleSnapshotPolicy` from its scalar spec. Supply an exact
versioned `EndpointContractID` using 1..128 non-space printable ASCII bytes,
`SnapshotClaim` using the existing scalar claim-name grammar, and an explicit
`MaximumAge` of 1..20 whole seconds. A dotted field is a literal top-level key,
not a nested path. No maximum age or field is defaulted.

Pass the selection to
`NewSharedOAuth2UserInfoProviderWithRoleSnapshot(config, claimNames, policy)`.
It reuses the ordinary shared provider's construction, secret/transport
ownership, response bounds, original callback/state/S256 admission and one-code
exchange. The timestamp field must differ from the stable subject and selected
string/bool projection fields. Zero policy is rejected by this constructor;
ordinary `NewSharedOAuth2UserInfoProvider` retains its existing behavior.

`RoleSnapshotPolicy()` returns the immutable retained selection. The existing
`OAuth2UserInfoConfig`, `OAuth2UserInfoDetails` and `ProviderProfile` shapes and
profile JSON bytes are unchanged. Consumers must retain and compare this new
selection separately from those legacy projections; a legacy profile alone
does not record it. No distinct-route or named provider constructor selects it.

## Same response, original deadlines

The existing protected identity-response owner performs its same bounded read,
status/media checks, strict duplicate-free/depth-bounded JSON decode and stable
subject/selected scalar projection. Only then can that owner create the neutral
`ProviderIdentity.OAuth2RoleSnapshot()` value from the exact selected field in
that same response. Selected role claims remain attached to that unchanged
subject and identity result. There is no public arbitrary-response evidence
constructor, second fetch or new retry path.

The field must be an actual canonical positive JSON integer representing Unix
seconds, from 1 through 253402300799. Missing, null, quoted numbers, fractions,
exponents, zero and noncanonical or out-of-calendar values fail as
`InvalidProof`. Nested or differently cased fields are not substitutes.

`SnapshotAt()` returns the exact original UTC whole-second provider instant.
`ObservedAt` remains the existing resource-read start observation. A snapshot
later than that observation is rejected without skew allowance; a timestamp
created during the read is not silently moved backwards or substituted.
The original resource cutoff is observation plus `ProofLifetime`, capped by
the original access expiry when present. Selected `ValidUntil` is the earlier
of that cutoff and snapshot plus `MaximumAge`. The existing completion clock
must precede it, so a response that becomes stale during the read also fails.
`ProviderIdentity.EvidenceExpiresAt()` is capped to that same selected cutoff.

The immutable evidence `Spec()` retains exact policy, provider/profile version,
issuer, identity endpoint, provider subject, original numeric text and all
original read/snapshot cutoffs. `ValidateAt(trustedNow)` rechecks exclusive
freshness and rejects clocks before the original observation. Copies and
projections cannot change the retained original. Formatting/logging redact the
policy and evidence; implicit JSON/text serialization is refused.

## Authority limits

OAuth2 `AuthenticationTime`, `IDTokenIssuedAt` and `IDTokenExpiresAt` remain
absent. Neither callback time nor an arbitrary issuer/profile-update time is
relabelled as provider snapshot evidence. Ordinary OAuth2 and OIDC identities
return zero snapshot evidence. Unselected responses do not parse or require
the field, and their previous identity and resource deadlines remain unchanged.

This leaf imports no SSO contract and grants no account, callback, role,
membership, session or persistence authority. A later consuming owner must
compare its retained current policy and original provider/subject/profile,
recheck freshness and cap any derived result by its original callback/native
deadline as well. This profile does not renew, replace or persist that authority.
