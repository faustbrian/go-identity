# Selected modern revision migration

`ConfigurationRevisionPolicy` is a pure, explicit selector for one current
active modern configuration and optionally one older revision of the same ID.
It is not a store, configuration authority, authenticator or implicit fallback.
Native adapters must separately adopt/fence stored history through their real
configuration owner; constructing this root policy alone does not activate a
durable adapter or Reference profile.

Construct the retained configuration with `ConfigurationVerifyOnly` or
`ConfigurationDeprecated`, then pass it and an absolute exclusive deadline to
`NewConfigurationRevisionPolicy(current, retained, verifyUntil)`. A zero retained
value plus zero deadline selects current only. This finite selector holds one
older revision, not a configurable or inferred history collection.

All profile fields except state/revision must exactly match: algorithm, stored
ID, issuer/environment/audience, permission-reduction policy, lifetime/read/clock
budgets, quota/refill and cache policy. The selector deliberately rejects even
apparently stricter changed policy rather than inventing compatibility rules.
Legacy bare SHA-256 import/verify-only and optional absent expiry are unchanged
and cannot enter this modern migration selector.

New issuance uses only `IssuanceConfiguration()`. Verification resolves the exact
stored ID/revision through `ResolveVerification(storedID, storedRevision, now)`.
The caller supplies actual authoritative now, not a proof's old verification
timestamp. Missing, disabled, wrong-ID, newer/unknown or expired retained
selections deny; token prefix never chooses another profile. A bare modern
verify-only/deprecated configuration cannot authenticate without resolution.

Resolution preserves the retained `Spec()` and digest/fingerprint framing, and
privately binds the original absolute deadline. Copies and `Validate` do not
retime or renew it; reconstructing `NewConfiguration(resolved.Spec())` loses the
selection and denies verification. Passing a resolved profile into a new policy
is rejected, so a copy cannot accidentally rearm its deadline.

`AllowsVerification()` is structural eligibility, not freshness. Actual use must
check `AllowsVerificationAt(now)`. Existing `ScopePolicy`,
`VerificationResult.ValidateAt`, source construction and source-observation
validation enforce that clock. A later fresh primary observation cannot bridge
an expired migration. Durable owners must cap original result/source
`ValidUntil` at `VerificationDeadline()`; an overlong claim is rejected rather
than silently extending or resetting timestamps. Credential expiry, current
owner/tenant/policy and immutable grant checks still apply independently.

Retained/disabled profiles cannot attach a fresh committed reveal secret through
`NewIssuanceResult`. Code-free original status recovery remains available;
unknown/noncommit outcomes still discard transient secret input and preserve
their original outcome rather than becoming success or a second issuance.
