# Original-flow OTP signin with CAPTCHA

Select `ComposeStoresWithOTPSigninCaptcha` instead of `ComposeStores`, supplying
the existing OTP Send, Signin and PreAuth configuration plus an
`OTPSigninCaptchaConfiguration`. Leave `Replay.Policy`, `Issuer.Replay` and
`Issuer.Executor` unset. Supply a bounded native verifier callback, retained
replay/evidence keys and envelope keys; the graph supplies the selected policy,
evidence repository and sole command executor. This selects no provider driver.

Install the selected migration catalog, compose providers/workers/features and
initialize the graph normally. The catalog includes CAPTCHA replay, original
issuance and consuming-use histories in the dedicated configured schema.

Use the normal original-flow issuer and OTP Send owner, then deliver the code
through the selected delivery worker. Obtain `features.OTPSigninCaptcha()` and
call `SigninWithCaptcha(ctx, originalSigninRequest, providerResponse)`. The native
owner verifies possession of the exact original pre-auth flow before admitting
CAPTCHA. It binds evidence to the newly allocated consuming command, original
Send, flow nonce and selected deployment configuration. Wrong, foreign or
expired facts deny; there is no generic CAPTCHA or ordinary signin fallback.

With `HTTPEmailSignin` selected, POST `/v1/otp/signin` additionally requires the
write-only `captchaToken` member alongside `flowID`, `sendCommandID` and `code`.
The original HTTPS host, Origin and flow cookie remain required. Send and
recovery wire contracts do not change. Only a fresh committed result delivers a
session cookie and CSRF header. Retain the code-free recovery metadata for an
ambiguous result; do not resubmit the code or provider response to recover.

`RecoverSignin` reads only the original outcome and never repeats verification
or issues another credential. The selected owner rejects plain `Signin`.
The opt-in covers anonymous email OTP only, not phone or MFA continuation.

Focused consumer proof:
`TestReferencePostgresOTPSigninCaptchaAtomicConsumer` uses real PostgreSQL,
native original-flow issuance, Send/delivery and one-use CAPTCHA custody with a
synthetic normalized verifier callback. It performs no external provider calls.
