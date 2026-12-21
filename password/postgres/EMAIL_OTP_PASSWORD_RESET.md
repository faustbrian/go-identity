# Selected native email-code password recovery

`NewEmailOTPResetService(reset, config)` borrows an existing native
`ResetService` with request and completion enabled. It implements
`otp.PasswordResetService`; select it separately from ordinary emailed-link
reset, phone reset and OTP signin. The service owns no new transaction, journal,
password store or background lifetime.

`EmailOTPResetConfig.Issuance` selects the actual native OTP codec, digest and
attempt keys, consuming code policy and encrypted code template. Leave its
`Delivery` nil: the original reset owner's delivery participant is reused.
Its directory, user-policy namespace, pre-auth schema and retained browser keys
must match the reset owner. The callback is trusted hidden-capability intent,
not an additional public credential or redirect. The selected lifetime cannot
exceed ten minutes or the original browser/code policy.

Issue the original session-owned `PreAuthEmailOTPPasswordRecovery` browser
through its native issuer, binding `PasswordResetIdentifierBinding` and
`session.EmailOTPPasswordRecoveryAction`. Pass that browser to `Send`, using
email, `otp.PurposePasswordReset` and that exact target action. Accepted sends
are enumeration-safe. Original acknowledged generation creates the code and
genuine hidden one-use capability; the existing Work stages both with encrypted
delivery. Matching keyed retries restore the original output without issuing
or rendering again.

`PasswordReset` takes the original send ID/browser, submitted code and borrowed
new password. It authenticates committed issuance, current primary recipient,
credential, browser and known-empty MFA before password preparation. HIBP still
precedes hashing. The actual code contributor and capability participant consume
with the existing password replacement, full session invalidation, protected
audit and lifecycle effects in the same Work. Neither proof nor hash is exposed.
Destroy the borrowed password after the call.

After an unknown outcome, retain the returned `Recovery` and use
`RecoverPasswordReset` with the original browser. Recovery observes the same
command/attempt; it does not compare the code, decrypt the hidden proof, hash,
redeliver, renew freshness or allocate another submission. Do not retry
`PasswordReset` to resolve ambiguity.

## Installation and current boundary

Keep the complete installed password, OTP/send-family/consuming, capability,
session/pre-auth, MFA, audit/outbox and request-key histories. Append
`EmailOTPPasswordResetMigrationSource` after the selected ordinary, phone and
administrative password material suffixes, with two unused consecutive versions.
The first migration widens the existing purpose CHECK with `NOT VALID` and a
five-second lock timeout; the separate validation allows normal reads/writes.
It preserves existing migration bytes and rows, needs no backfill and supplies
no destructive downgrade. Apply both migrations before selecting traffic;
reverting code leaves the compatible expansion installed. The corresponding
session-owned email-code reset suffix must also be installed before use.

Call `Initialize` with a bounded context after those histories to bind the
existing OTP digest/lockout namespace. It issues no code or proof.

The public Kernel pin still deliberately denies selected request preparation
and compound reset execution. This password owner does not open those gates.
Activation must admit only the exact registered native request/completion,
actual OTP/capability owners and full consumption declaration. Real PostgreSQL
happy, denial, rollback and receipt-recovery acceptance, plus Reference/HTTP
selection, remain separate integration work; local material/generation tests
do not establish those durable outcomes.
