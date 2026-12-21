# Public pairwise issuer and client updates

Select `ComposeStoresWithOAuthPublicOIDCPairwise` for the public `openid`-only
issuer with an exact `PublicPairwiseRegistrations` ceiling and the matching
encrypted `oidc.SubjectPolicyConfig`. Existing Reference keyring, native subject
keys/bindings, signing lifecycle and bearer-only UserInfo own issuance and reads.
Install the selected public issuer and independent pairwise migration history,
then use `OAuthPublicOIDCAdministration.InstallPairwiseSubjectKey` and
`ActivatePairwiseSubjectKey` for the configured native custody. Signing custody
retains its existing separate installation and activation procedure.

For `POST /v1/oauth-server/client-update`, select
`ComposeStoresWithOAuthServerPublicPairwiseClientUpdates` instead. Set the
protocol's `PublicOIDCUpdates` and `PublicPairwiseUpdates` flags explicitly and
retain the same exact registration/subject policy. Supply the existing
`OAuthOIDCClientCreateConfiguration` shared administrative quota selection;
leave it unset when another selected feature owns the same quota. Keep the
existing public HTTPS, password sign-in and shared rate configuration, and apply
the existing client-update and shared atomic rate histories before traffic.

Send the genuine password-session cookie, synchronizer, exact Origin, original
request key and current client/version. Keep `public=true`, `scopes=["openid"]`
and supply the complete redirect replacement within the trusted ceiling and
original registered sector. Do not send a subject registration: the original
registration, policy/key version, owner, resource and `none` authentication are
immutable. The client never receives or requires a secret. Creation/deletion
routes, additional claims, dynamic registration, logout and account selection
are not enabled by these compositions.

A committed update advances client authority exactly once and invalidates old
consent, code, access and refresh authority. Fresh explicit consent and S256 at
the new redirect retain the independently verified pairwise subject. Original
keyed replay returns the same historical metadata and completion, not a new
grant or secret; current management permission is still required. Explicit
refresh-family revocation denies bearer UserInfo before token expiry. Ordinary
browser signout retains the existing independent approved-grant policy.

The public root and native module versions must include both public pairwise
metadata replacement and the public pairwise bearer reader. No local workspace,
per-application UserInfo shim, new signing/subject engine or replacement command
owner is needed. Ordinary default-subject and confidential compositions remain
separate and unchanged.
