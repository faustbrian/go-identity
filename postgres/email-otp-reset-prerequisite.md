# Email OTP reset Kernel prerequisite

This slice consumes the public root custody contract at
`v0.0.0-20261221040248-6f6d3c406c7f` through the module's normal dependency.
It does not enable a reset workflow or use a local workspace replacement.

The existing command-intent owner binds every borrowed original input:
password or generated verifier, hidden reset proof, submitted email code and
original browser cookie. Input and generated states remain separate domains;
changing any input changes intent, while retained-key replay preserves it.
Only bounded digests of protected inputs enter canonical intent; safe journal
scope retains no such custody. Metadata-only fallback,
destroyed password input and transferred proof custody are rejected. A bound
command does not prove code validity, browser possession or current authority.

The selected completion is the exact root `OTPPasswordResetOperation()`.
Its structural plan uses the existing `identity-email-otp-password-reset-proof-v1`
wrapper, with one `identity.otp.password-reset` capability limited to one use,
the existing consuming OTP owner, the canonical password writer, protected
audits and `password.reset.v1`. Ordinary emailed-link and phone-reset plans
retain their original grammar and cannot substitute for this profile. Missing
or altered custody, owners, purposes and schemas are rejected; declaration
decoding never grants reservation or execution authority.

Both selected completion and request schemas are reserved to the exact
`identity/password/postgres`, `identity.password`, version 1 contributor.
The `identity/otp` catalog namespace does not transfer password replacement
authority to an ordinary OTP adapter. Structural credential-reset intent can
name the existing password credential without relabelling its owner.

Private successor projection recognizes only the exact Kernel-created receipt
in the same Work. It advances the credential reference and credential-security
epoch from their original predecessors; user-security and identifier-security
epochs are not replaced with the separate aggregate-user version. A foreign,
missing or skipped successor is rejected. This pure projection is not a primary
read, persisted mutation or authentication result.

## Explicitly closed downstream boundary

Generic command preparation, native feature preparation, consuming OTP
reservation and restored generated execution remain closed to this selected
profile, even with synthetic owners registered. `credentialResetSelected`
does not select this operation. No runtime OTP/preparation/mutation exceptions
or database migration are enabled by this prerequisite.

## Selected request issuance metadata

The exact `OTPPasswordResetRequestOperation()` has a separate anonymous request
declaration, `otp.password-reset.requested.v1` at 0→0, and a single one-use
`identity.otp.password-reset` grant. The existing issuer and optional outer
delivery wrappers retain their encoding; the delivery target remains the
original anonymous flow, not the selected recipient. Ordinary emailed-link,
phone, OTP-send, privacy and historical classifications are unchanged.

Only the existing Work's exact password-owner invocation may select the primary
verified email/password reference and fence its recipient/current credential.
Staging compares that same invocation's recipient, credential, original request,
flow, policy and verification versions against the selected payload. Browser
and factor metadata are bounded, not authenticated by this structural check;
their native owners must still establish possession and current authority.
The existing active-recipient retention and neutral-suppression path also
recognizes only this exact selected request, without a new query or journal.

Selected request preparation remains explicitly denied at its entry point
until the native password, OTP and capability owners are integrated. Metadata
round trips and synthetic Work tests do not establish persisted issuance,
delivery, code validity or reset execution.

Native integration still needs the selected `email-otp-reset` pre-auth method
and original browser custody; password request/completion and generated-output
owners; and composition of the existing known-empty MFA generation fences
(`RequireEmailOTPResetRequestPreparation` and `RequireEmailOTPResetPreparation`),
OTP/capability protocol, password replacement and complete session invalidation
in one Work.
The retained expansion/validation suffixes must be integrated and verified
before their native writers can run. Those adapters, migrations, runtime
admission and end-to-end/real-PostgreSQL proof are separate downstream work.
