# Selected domain proof policy metadata

Deployment code holding a composed `FeatureSet` may call
`DomainProofPolicyMetadata()` to inspect the selected Reference domain proof
policy as a detached value. It returns `(metadata, true)` only for the
explicitly selected native domain verification and Organization owners, and
the zero value with `false` when that profile is unavailable. The read does not
require HTTP selection or graph initialization, and closure does not erase the
retained configuration.

The fields describe three distinct configuration facts:

- `Method` is `sso.DomainProofDNS`: this Reference profile selects DNS TXT,
  not the optional native HTTPS proof profile.
- `EvidenceMaximumAge` is Organization's validated original observation
  lifetime ceiling (`sso.domain_proof.ttl`), not the expiry of an individual
  observation or proof.
- `ChallengeTTL` is the separately configured initial challenge lifetime,
  retained by the native SSO Reference owner. It must not be interpreted as
  Organization's evidence maximum.

The accessor exposes neither a complete configuration report nor a readiness
or verification result. It performs no service operations or network requests
and gives no access to the selected identities, claim data, engine or custody.
It does not report `sso.domain_proof.token_bytes` or a universal default.
