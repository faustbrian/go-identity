# Selected email OTP recovery session owner

This slice uses normal public module dependencies: root and Kernel contracts at
`v0.0.0-20261221042534-2424635a6519`, and session core at
`v0.0.0-20261221041125-02065ce261ec`. The incoming delivery and native lifecycle
outbox dependency floors are retained. No workspace replacement is required.

The existing pre-auth owner can encode, decode and map
`session.PreAuthEmailOTPPasswordRecovery` without introducing a second record
or journal. It preserves the original mailbox commitment, cookie digest,
policy, command and timeline. The profile has zero Remember and no redirect;
its sole consuming action is `identity.otp.password-reset`. `PreAuthUse` admits
only the exact root `OTPPasswordResetOperation()` binding, not another schema
version or OTP signin. These are structural checks, not mailbox authentication
or permission to replace a password.

The native issuance constructor selects the same explicit profile as the core
issuer. The existing `PasswordResetEffect` recognizes only the generated typed
OTP reset command, under the existing registered `identity/password/postgres`
credential-reset owner and its sealed Kernel Work. It adds no new query, pool,
transaction or independent revocation authority. Original link/phone reset
selection and the complete session-set effect are retained.

## Schema before selected traffic

This library does not run migrations at publication or choose an application's
deploy order. Its existing migration source/runner owner must install this
suffix before selected completion traffic is enabled:

1. Install `PasswordResetMigrationSource` and, when selected,
   `PhonePasswordResetMigrationSource` through the application's existing runner.
2. Allocate two unused consecutive versions to
   `EmailOTPPasswordResetMigrationSource` in that same schema/history.
3. Apply the expansion step: one atomic `ALTER TABLE` replaces the existing
   purpose CHECK with a superset `NOT VALID` constraint. It scans no existing
   rows; waiting for its ACCESS EXCLUSIVE lock is limited by a five-second
   `lock_timeout`.
4. Commit that step, then apply its separate validation step. The existing
   `go-migrations/v3` incremental runner applies each migration separately;
   validation takes SHARE UPDATE EXCLUSIVE, allowing ordinary reads/writes.
5. Keep the selected writer disabled if either step fails. No backfill is needed
   and existing migration SQL, checksums and rows are unchanged.

The expansion preserves both original purpose values and the constraint name.
Reverting code leaves this additive schema in place; no destructive downgrade
is supplied. Older binaries reject new-purpose pre-auth records rather than
reinterpreting them as login records, so already-issued selected flows must not
be expected to continue through an older owner.

## Remaining execution boundary

Kernel's selected native preparation, consuming OTP admission and generated
execution gates remain closed by its public prerequisite contract. This slice
does not change those gates or wire an OTP/password/HTTP workflow. Current
recipient/credential/factor authority, original code/browser verification and
the complete original-work password/session commit remain their native owners'
responsibilities.

Offline tests prove the selected codec/mapping round trip, exact structural
effect selection, and the migration source's forward SQL/allocation contract.
They do not prove an applied PostgreSQL migration, lock behavior, persisted
pre-auth issuance/consumption, complete-session revocation or end-to-end reset.
Those checks require separately coordinated task-owned PostgreSQL acceptance.
