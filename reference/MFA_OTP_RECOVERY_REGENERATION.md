# Email-OTP recovery-code regeneration

This opt-in native Go profile replaces recovery codes using a freshly delivered
and verified confirmed email-OTP factor. It adds no HTTP route, fallback factor,
factor-management operation, recovery authorization or new session.

Select ordinary `MFAOTPEnrollment`, authenticated `ActiveStepUp`, and include
`identity.mfa.recovery-regenerate` in `ActiveStepUp.Native.AllowedPurposes`.
Set `ActiveStepUp.RecoveryRegeneration` to a `mfapostgres.RecoveryRegenerationConfig`
with `CodeCount` in 1..64 and `MaximumAge` positive and at most five minutes.
Leave `Primary` and `Sessions` nil; the Reference graph supplies its actual owners.
Empty purpose selection remains factor-update only and does not enable this profile.

Apply the selected Reference migration plan before initialization. The existing
OTP proof, management, removal and disable schema prefix is retained so a later
disable selection cannot narrow the installed proof-use constraint; those schema
steps do not expose management or disable. The independent permanent
`identity_mfa_otp_regeneration` history expands proof use at version 26 and validates
it at version 27. The existing Reference runner commits each step independently.
Both use a five-second lock timeout; expansion uses `NOT VALID`, with no backfill
or table rewrite. Install the schema before serving the selected profile.
Reverting code can leave this additive schema in place; no destructive downgrade
is supplied, and the constraint must not be narrowed after new-purpose use exists.

Use the real current session and CSRF synchronizer with
`features.MFAOTPActiveStepUp().OtpSend` and `OtpVerify`, setting
`StepUp.Purpose` to `identity.mfa.recovery-regenerate`. Deliver through the selected
worker. The returned OTP proof retains its actual original signed action,
session, audience, issuer and validity. It cannot be substituted with enrollment,
login, TOTP or factor-update evidence.

Pass that original proof and session/CSRF to
`features.MFAOTPRecoveryRegeneration().RecoveryRegenerate`. The native coordinator
locks current account/factor/recipient authority and the original unused proof;
it retires every predecessor set, installs one replacement set, consumes the exact
proof, advances factor authority, revokes subject sessions and emits required events
in one transaction. A rollback preserves all predecessor authority and material.

Only a fresh known commit returns owned `RecoveryCodes`; destroy every returned
secret after delivery. Retries, unknown outcomes and
`RecoverRecoveryRegenerate` never reveal codes again. Sign in again after successful
replacement. Metadata-only historical recovery does not restore session access.
