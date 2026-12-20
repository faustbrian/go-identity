# Administrative password replacement

`StoreConfiguration.AdminPasswordSet` opts into the genuine native keyed
`identity.admin.user-password-set` owner. Its optional `HTTP` field selects
`POST /v1/admin/user-password-set`; omission leaves this route unmounted.
It requires the selected password signin, genuine password/TOTP completion,
registration password owner, session primary, durable counters, required audit
and transactional outbox dependencies. No application callback supplies an
administrator session, factor, current target authority or password hash.

Supply a stable `ConfigurationID`, native `PolicyID`, retained `RequestKeys`,
independent `IntentKey` and `ActiveEnvelopeKeyID`. The graph borrows its existing
local envelope-key provider. `Screening` must include mandatory HIBP for this
exact operation, use the same password primitive as signin, and leave `Now`
unset. `Counters` must select the matching durable native policy.
`MaximumSessions` is an explicit 1..100000 bound: exceeding it denies atomically,
without a partial revocation. Select the same policy revision for HTTP and
native query/admission policy. HTTP uses the shared administrative budget;
leave quota identity empty when another selected feature already owns it.

After the selected migrations and graph initialization, `features.AdminPasswordSet()`
returns the portable native service. Obtaining the handle performs no IO.
Calls remain tenant-bound and stop with the graph; retained closed handles deny.

## HTTP request

Send exactly one original `Idempotency-Key`, the original secure administrator
session cookie, its `X-CSRF-Token` and the exact trusted HTTPS `Origin`.
The strict JSON body has exactly these fields:

```json
{
  "userID": "AAAAAAAAAAAAAAAAAAAAAQ",
  "newPassword": "application-owned replacement password",
  "forceChange": false,
  "sessionDisposition": "revoke-all",
  "reason": "verified helpdesk recovery"
}
```

`userID` is the canonical explicitly authorized target, not the current actor.
The native owner requires a different target and independently authenticates
the current genuine password/TOTP administrator and original synchronizer on
every call, including exact retries. The primary proof and completed TOTP are
each younger than fifteen minutes. Owned session/CSRF issuance follows those
proofs, so this preserves the canonical fifteen-minute token maximum age;
there is no independently renewed transport token or Referer fallback.

`reason` is immutable, 1..1024 UTF8 bytes, and participates in the original
command fingerprint and required audit. Password bytes are never normalized
or retained. The transport destroys only the secret it owns. Native callers
retain ownership and must destroy their `NewPassword` after the bounded call.

Original-key preparation freezes the real target predecessors before password
work. The original Work replaces the password and revokes all target sessions
with required audit/outbox evidence. It does not change the administrator,
return a password, issue a replacement session or clear target MFA factors.
An error-free committed response includes the original command, credential
successor and completed authoritative session-revocation version.

Retry the exact original submission only when the application chooses to do so.
Every HTTP attempt charges the shared administrative quota. A terminal exact
retry recovers the original receipt without password comparison, hashing,
HIBP, protected-counter charging or another session effect. Changed input
under the same key conflicts. Metadata never authorizes recovery or proves
rollback after ambiguity. No separate HTTP recovery endpoint is selected.

## Required remaining profile

`forceChange` must be explicitly present and **false**. True is rejected before
effects; it is not ignored, approximated by disabling a credential, or silently
treated as false. Required forced-change generation and bounded change-only
admission/continuation are a separate unfinished W2 profile. This non-forced
profile is not completion of the full administrative password catalog.
