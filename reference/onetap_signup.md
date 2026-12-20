# Neutral One Tap first-account signup

Set `OneTap.DirectAssertion: true`, supply the original `Start` and
`Completion` configurations, then set:

```go
Signup: &reference.OneTapSignupConfiguration{PolicyVersion: 1},
```

Nil keeps existing-linked-account behavior. This opt-in cannot combine with
Google/default or redirect selection, hosted-domain policy, or start-only
configuration. No named-provider client, browser driver or token exchange is
installed. Configure the borrowed strict generic issuer with selected signed
`email` and `email_verified` claims. Version the signup policy when its permission
or mailbox policy changes.

The required PasswordSignup owner supplies the exact address normalization,
comparison and retained retirement-key policy. The selected migration catalog
reuses directory history and installs the MFA owner's bounded purpose expansion
and separate validation after narrower signup histories. Run both before serving
this graph. Do not install older narrowing suffixes afterward. Existing factor
generations are not inferred, reset or backfilled; code rollback leaves schema.

Use the existing public preauth/device flow and One Tap Start/callback routes
described in [direct assertions](onetap_assertion.md). Signup is not a new route
or an email-based fallback. Original signed issuer/subject/audience/nonce and
tenant/browser/Origin/CSRF remain bound to the exact original One Tap command.
Only signed verified mail can create a new account. Pending or occupied mail
denies without selecting its incumbent. Explicit signed unverified mail settles
terminal refusal with no session or new identity.

A fresh callback commits the new user/mail/account/credential, known-empty MFA,
authorization and session with original browser/grant consumption and required
audit/lifecycle. Its cookies authenticate through the shared session getter.
Retry returns no bearer/CSRF and changes no effects. The dedicated native PG and
Reference HTTPS tests use a generic local test issuer, not an external provider.
Account linking, step-up and complete One Tap catalog closure are separate.
