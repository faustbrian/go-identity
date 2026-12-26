# Password/security-key session storage

This opt-in storage profile retains the original password primary and a
separately enrolled security-key factor as canonical record schemas 23 and 24
(without and with CSRF). TOTP, OTP, recovery-code, primary passkey and trusted
device records keep their historical schemas. Unknown methods fail closed.

`MFASecurityKeyCompletionSessionFields` and
`MFASecurityKeyCompletionSession` map the exhaustive secret-free session
projection for `identity.mfa.security-key-assert-verify`, schema
`mfa-security-key-assert-verify` version 1. They preserve primary, enrollment,
factor/continuation generations, original RememberPolicy and optional CSRF.
They neither verify an assertion nor authenticate a cookie, child or session.
The original native MFA owner must retain the public WebAuthn owner's opaque
verified transition and atomically complete every effect in the same Work.
The new storage branch compares the original UTC nanosecond timeline exactly,
including exclusive continuation expiry; it does not round fractional timestamps
or change the clock semantics of any installed legacy predicate.

## Install before selection

Upgrade session readers first. Select `SecurityKeyMFARecordMigrationSource`
with the dedicated schema, its actual installed record constraint and three
permanently allocated consecutive versions. Supported predecessor pairs are
the native MFA v6-v9, passkey-MFA, trusted-device or staged password-MFA
record histories. The source reads the actual validated checks rather than
guessing which optional profiles are installed. Unsupported or changed
predecessor/replacement custody denies.

With password MFA, install security-key MFA after it: the password MFA source
does not accept the security-key record check, so the reverse order is
unsupported. Install phone OTP MFA, organization password MFA and OAuth MFA records
after security-key MFA: each accepts the security-key record check as its
predecessor, while this source accepts none of theirs.

The existing migration Runner owns these three transactions:

1. Expansion briefly takes `ACCESS EXCLUSIVE` and adds `NOT VALID` replacements
   while retaining the original checks. It does not scan or rewrite sessions.
2. Validation takes `SHARE UPDATE EXCLUSIVE` and validates both replacements.
   This scans existing rows but permits ordinary reads and writes.
3. Cutover briefly takes `ACCESS EXCLUSIVE`, verifies the validated replacement
   pair still matches its captured predecessor, then drops the old checks.

Every stage limits lock acquisition to two seconds. New records remain denied
until all three stages complete. No row backfill is required; unrelated
constraints, retained records and historical migrations stay unchanged.
Reverting application code does not remove forward history or erase records;
older readers must not be reintroduced after selecting the new profile.

`SecurityKeySessionFactorReader` (in mfa/postgres) validates an issued
security-key session against the confirmed factor's row version and the
account factor generation, and `RequireSecurityKeySessionFactor` fences them
in revoke-one, in rotation (`RotationExecutorConfig.PasswordSecurityKey`)
and in the session owner's audit export.
Security-key sessions are not admitted to MFA management actions, which
refuse them.

The email, username and verified-phone password primaries all store this
profile: each records the `identity.password.mfa-primary` proof.
`NewMFAPasswordSecurityKeyCompletionEffect` serves the email and username
primaries; `NewMFAPhonePasswordSecurityKeyCompletionEffect` requires the
original `identity.phone.password-signin` flow and the verified phone
recipient.

These mappings and storage histories do not enable a session service or
authenticate a security-key factor. Current factor-specific authority and the
real password/browser/capability/WebAuthn/session completion remain required
before credential delivery.
