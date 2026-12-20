# OTP sign-in CAPTCHA admission

The risk core exposes an opt-in profile for exactly `identity.otp.signin`.
This is not an enabled Reference feature or a replacement for the native OTP
sign-in command. No new HTTP route or configuration flag is installed.

## Core adoption

At trusted startup, call `Policy.WithOTPSigninCaptcha` on the selected deployment
policy. Use that exact returned policy for both `NewCounterCoordinator` and
`NewEvaluator`; independently constructed equivalent policies are not the same
counter authority. Retain the existing durable counter adapter, required audit
delivery and source versions. There are no additional counter limits, storage
tables or rate authorities to configure.

Before credential work, the native owner supplies its original trusted
`FlowContext`, complete `EvaluateRequest` and bounded scoped-use reader to
`Evaluator.EvaluateOTPSigninWithCaptcha`. The reader must return opaque
`CaptchaEvidenceUse` authenticated by the existing CAPTCHA issuer for that exact
tenant, canonical operation, original pre-auth/browser/challenge/fingerprint
and consuming command. A request-provided normalized signal or provider response
cannot stand in for this one-use custody.

Use `RequireAuthenticationAdmission` only on the same evaluator's original
counted/audited result and trusted counter dimensions. If the existing native
preparation journal retains that result, use
`NewAuthenticationAdmissionCustody` with the current selected evaluator and
original versioned configuration. Restart restoration does not repeat counters,
sources or audit and cannot renew original evidence validity. Generic historic
OTP sign-in admission cannot restore into this stricter selection. Other
operations keep their original policy and retained configuration.

## Remaining native consumer

The current `otp/postgres/signin_feature.go` deliberately rejects command plans
with `CaptchaEvidence`. Adding only a Reference flag would therefore advertise
an unsupported flow. The next consumer task must add an explicit native OTP
sign-in CAPTCHA selection through that existing owner, not a second issuer,
counter engine or journal.

Its concrete acceptance witness should be
`TestReferencePostgresOTPSigninCaptchaHTTPS`: opt in at startup, issue CAPTCHA
through the existing durable contributor, complete the original OTP/browser
flow over HTTPS, and verify exactly one OTP consumption, one CAPTCHA consumption
and one session in the same native command. The main denial must present proof
from another original flow and verify no OTP/CAPTCHA consumption or session
creation. Matching retries must retain the original terminal outcome and must
not reissue credentials. Keep that test absent until the native opt-in exists;
this document does not claim PostgreSQL, HTTP or replay acceptance for it.

The executable risk-core example is `ExamplePolicy_WithOTPSigninCaptcha`.
Root tests exercise exact matching proof, foreign/missing/expired/unavailable
denial, unchanged counter identity, threshold/audit failure and restart custody.
