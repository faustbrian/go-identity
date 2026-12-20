# Native administrative password set

`NewAdminPasswordSetService` selects one explicit native profile:

- an active target with an existing enabled password and exact expected user,
  credential and credential-authority predecessor versions;
- a different, currently authorized administrator using a genuine completed
  password/TOTP browser session, original stored synchronizer, and primary and
  TOTP authentication less than fifteen minutes old;
- the configured HIBP and protected velocity policy, current-password reuse
  denial, and complete target-session revocation capped by `MaximumSessions`;
- required audit, credential/material successors, session effect evidence and
  original lifecycle persistence in the existing coordinator transaction.

The actor source retains its original, shorter authoritative observation cutoff.
Hash preparation and protected work never renew that cutoff or provider facts.
Original actor/target/factor/session locks remain held through final admission.
The administrator's own unrelated session is not continued or revoked.

Install `postgres.AdminPasswordSetMigrationSource` after the selected kernel
history, `password/postgres.AdminPasswordSetMigrationSource` after all selected
password history, and `session/postgres.AdminPasswordSetMigrationSource` in the
configured session schema. Allocate permanent suffix versions after installed
entries. Legacy SQL/checksums are unchanged. The two retained-table constraint
suffixes use bounded lock acquisition and `NOT VALID` rather than scanning
existing history under the DDL lock; new writes are still checked. All earlier
selected password/reset operation names remain admitted. The outbox contributor
must include its exact administrative-operation envelope case.

The first native API is **explicit-command**, not a keyed transport adapter.
Allocate a command ID before one `Set`, retain its exact `RecoveryQuery`, and
destroy the borrowed `primitive.Secret` after the call. Inspect both error and
outcome; unknown never means rollback. Never resubmit the password to recover.
`Recover` accepts original non-secret scope and a currently authorized caller;
it returns metadata only, without hashing, screening, charging or replaying effects.
Reusing an existing explicit command through `Set` conflicts instead of executing.
No old or new password, verifier, session or reusable clearance is returned.

`ForcedChange=true` fails closed before work. Self-target, provider-only initial
password, disabled-password restoration, preservation and other authentication
methods are not selected. This constructor does not mount HTTP or expose a
Reference feature handle. Keyed exact-retry/HTTP/Reference composition is the
next profile. Persisted forced-change generation plus fail-closed ordinary
authentication, bounded change-only admission and atomic clearing remain a
separate **required W2 profile**, not an optional feature or a completion claim.

The dedicated `TestReferencePostgresNativeAdminPasswordSet` consumer creates
administrator/unauthorized administrator/target through genuine registration,
verification, TOTP enrollment and authentication owners. It proves the selected
native mutation, new-password signin, target revocation, unaffected administrator,
metadata recovery and the principal forced-change/CSRF/admin/tenant/stale denials.
Only outbound HIBP response IO is synthetic; no security authority is fabricated.
