# Selected phone OTP primary and MFA continuation

The phone-only `identity.phone.signin` profile can retain a consuming OTP attempt
and one non-final MFA continuation in the existing command journal. Its distinct
`identity-phone-otp-mfa-challenge-v1` envelope binds the complete attempt and
original continuation. Existing phone single-factor and generic OTP plan bytes
are unchanged. A declaration is neither checked OTP nor factor authority.

The native feature must implement `PhoneOTPMFAChallengeContributor`, including
the existing OTP counted, reservation, protected consumption and recovery phases
on the same exact comparable instance. Original recipient/browser/remember and
current enrolled-TOTP checks belong to that native owner and must run before
comparison/debit, during protected execution and before final commitment.

Each of `OTPAttemptWork`, `OTPReservationWork`, `OTPApplyWork` and
`OTPFinalizeWork` exposes a phone-only `PhoneOTPMFAChallenge(owner, user,
factorVersion)` projection. It borrows the original frozen continuation only
after the existing phase-specific exact-owner guard and an exact user/version
match. Ordinary phone-SFA plans have no selected continuation and deny. MFA's
factor fences must use this discriminator before querying current authority;
the shared phone operation/schema alone cannot select the enrolled-factor arm.
These methods expose no general Work or independent factor authority.

`PrepareOTPReservationPlan` admits child capability issuance only for this exact
complete phone-MFA shape. A check-only attempt, other operation, session event,
additional or reusable child and substituted subject deny. No generic issuance
exception exists. The native owner must exhaustively authenticate its complete
command custody through `ValidatePhoneOTPMFAChallenge`.

In protected Apply, `Work.PhoneOTPMFAChallenge` requires the checked OTP
reservation and exact current generation before returning the original scope.
The existing capability staging owner independently checks the signed child
against that same scope and original deadline. Continuation persistence, original
pre-auth transition, audit, outbox, OTP finalization and child issuance must commit
or roll back in the same Work. No session effect is selected by this profile.

Recovery retains original code-free scope and never issues proof. The public
`QueryPhoneOTPMFAChallenge` uses existing journal disclosure policy and exposes
continuation metadata only for committed history; it does not reconcile or renew
the original authentication.

This prerequisite adds no native phone service selection, TOTP enrollment/factor
fence, standalone transaction, session issuer or HTTP endpoint. Native composition
and actual PostgreSQL atomicity remain separate acceptance work.
