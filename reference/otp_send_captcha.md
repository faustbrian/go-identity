# Anonymous email OTP send with CAPTCHA

Select `ComposeStoresWithOTPSendCaptcha` instead of `ComposeStores`, supplying
the existing OTP Send and PreAuth configuration plus an
`OTPSendCaptchaConfiguration`. Leave `Replay.Policy`, `Issuer.Replay` and
`Issuer.Executor` unset. Supply a bounded native verifier callback, retained
replay/evidence keys and envelope keys; the graph supplies
the selected policy, evidence repository and sole command executor. The OTP
coordinator must name an explicit `QueryPolicy` with the admission policy's
version; composition refuses it otherwise. This selects no provider driver.

Install the selected migration catalog, compose providers/workers/features and
initialize the graph normally. The catalog includes CAPTCHA replay, original
issuance and consuming-use histories in the dedicated configured schema, which
other selected CAPTCHA profiles share; a managed site is all-or-none.

Obtain `features.OTPSendCaptcha()` and call
`SendWithLocalesAndCaptcha(ctx, request, locales, providerResponse)`. Plain
`Send` fails closed. The native owner verifies the provider response during
admission, before the generation start marker, under a fresh issuance and
velocity attempt, and consumes its one-use evidence atomically with the send.
Issued and suppressed (absent-recipient) sends make the same provider call,
issue and finalize the same evidence and return the same wire response.

With `HTTPEmailSignin` selected, POST `/v1/otp/send` additionally requires the
write-only `captchaToken` member alongside `flowID` and `email`.
- A missing token is 400 and reaches no provider.
- A provider rejection is 403 `captcha_rejected` with `not_committed`; the
  same Idempotency-Key is admitted again at once with a new token. Other
  refusals keep their own outcome.
- A provider outage is 503 and keeps its lease, so the same key is in progress
  until the lease expires.
- A committed same-key retry returns the original result without a provider
  call, evidence or delivery. A consumed provider response is refused.
Each admission attempt is counted by the send velocity profile. Select
`identity.otp.send.captcha_rejected` in localized Send catalogs.

Consuming signin, check and recovery read the CAPTCHA send's challenge
unchanged; the delivered code signs in through `/v1/otp/signin`.

Rollout: selecting or deselecting this profile changes the send configuration
digest, so codes already sent in the other mode stop verifying until they
expire (at most the OTP lifetime).

Focused consumer proof: `TestReferencePostgresOTPSendCaptchaHTTPS` uses real
PostgreSQL over HTTPS with a synthetic normalized verifier callback. It
performs no external provider calls.
