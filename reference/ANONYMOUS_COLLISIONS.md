# Anonymous upgrade with permanent-account collisions

This is the existing opt-in password-target upgrade, not account discovery or
credential linking. Select `Anonymous.Upgrade` and `HTTPAnonymous.Upgrade`
together with the password signin, password verification and permanent session
read/signout owners described in the [anonymous walkthrough](README.md#optional-anonymous-browser-workflows).
Leaving the upgrade flag off exposes no upgrade route.

Apply the selected reference histories before initialization. The upgrade graph
appends `UpgradeCollisionMigrationSource` after the original upgrade journal;
installed empty/single-field records remain unchanged and recoverable.

1. Sign in as a guest and retain its cookie, signed device and synchronizer.
2. Sign in to the existing permanent account in that browser. Obtain a fresh
   password verification proof for action `identity.anonymous.upgrade`.
3. POST `/v1/anonymous/upgrade` with both cookies, the same signed device,
   guest `X-CSRF-Token`, permanent `X-Target-CSRF-Token` and one retained
   `Idempotency-Key`. Supply the guest ID/version, the genuine proof ID and
   explicit conflict decisions, for example:

```json
{
  "guestID": "AgICAgICAgICAgICAgICAg",
  "expectedVersion": 1,
  "proofID": "AQEBAQEBAQEBAQEBAQEBAQ",
  "conflicts": [
    {"field": "profile.display_name", "disposition": "keep_target"},
    {"field": "identifier.email", "disposition": "keep_target"},
    {"field": "identifier.phone", "disposition": "keep_target"},
    {"field": "identifier.username", "disposition": "keep_target"}
  ]
}
```

Use the real IDs from the preceding responses, not these illustrative values.
The decisions preserve the permanent target unchanged, including verified
identifiers, account links and credentials; they do not prove ownership or
authorize transferring guest data. The server canonicalizes order and retains
every decision in the atomic upgrade journal. Duplicate/unknown fields and
`keep_source`, `merge` or `reject` deny before native mutation.

A fresh committed response clears the guest cookie and delivers one permanent
session with unchanged remember policy. Replays and recovery return original
metadata only. Retain both command correlations if the outcome is unknown;
do not choose a new retry key or expect another credential from recovery.

`TestReferencePostgresAnonymousCollisionPreservationHTTP` exercises this exact
opt-in HTTPS journey against PostgreSQL, including custody denial, required-
effect rollback, four retained decisions, unchanged target state, replay,
credential-free recovery and permanent-session signout.
