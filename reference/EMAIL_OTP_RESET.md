# Selected email OTP password reset

`StoreConfiguration.EmailOTPReset` explicitly selects the published native
sessionless email-code reset owner. It borrows this graph's existing
`PasswordReset`, `PasswordSignin`, `Session`, `OTP` and `Delivery` configuration;
it does not supply another store, issuer or coordinator. Nil selects nothing.
The original browser is mailbox-bound, has no callback or Remember choice, and
never becomes a signed-in session through reset.

Configure the exact code policy, delivery template/provider, mailbox-binding
key, attempt-key version and `PreAuth` policy. `CallbackURL` must be a destination
already allowed by the underlying reset owner; it belongs to its hidden reset
capability, not a browser redirect. The graph supplies the actual OTP codec and
store, delivery, authorization, policy and retained flow keys. Every selected
owner must describe the same session/browser namespace.

## Progressive activation

1. Select `EmailOTPResetExpand` with `HTTPEmailOTPReset` nil. Use the existing
   `ReferenceMigrationPlan` and `ReferenceMigrationApply` operator commands to
   install compatible expansion and all selected owning histories.
2. In a separately composed graph select `EmailOTPResetValidate`. Plan and apply
   validation in a new migration command. The existing activation boundary
   rejects combining expansion and validation in one transaction.
3. Check every selected module and initialize the graph. Runtime initialization
   requires the actual Kernel, password and session receipt constraints plus
   native OTP, MFA pending-factor, capability and delivery histories.

Expansion exposes neither runtime handles nor HTTP. Validation selection alone
does not bypass migration checks or initialization. Keep `EmailOTPReset`
selected when disabling only its HTTP surface so its native history is retained.
These are the existing native forward migrations, not replacement SQL or a
second migration ledger.

## Optional HTTPS

Independently select `HTTPEmailOTPReset` with the original preauth actor, policy
revision and bounded mailbox address policy. Existing `HTTPPreAuth` must have
the same Origin, signed device, cookie and five-minute original flow. Shared
HTTP rate admission remains required. This profile conflicts with other
selected email OTP Send profiles at `/v1/otp/send`; it does not replace them.

The named `/v1/session/preauth-issue` method `email-reset` binds the supplied
`identifier` without account lookup. The published feature mounts only:

| POST | Body | Idempotency-Key |
| --- | --- | --- |
| `/v1/otp/send` | `flowID`, `email` | Required |
| `/v1/otp/password-reset` | `flowID`, `sendCommandID`, `code`, `newPassword` | Forbidden |
| `/v1/otp/password-reset/recover` | `flowID`, `recovery` | Forbidden |

All three require the exact HTTPS Origin and original flow cookie; Send and
completion also require the original signed device. This is the existing
preauth CSRF profile, not a session synchronizer: Authorization and
X-CSRF-Token are rejected. Responses emit no session, cookie or CSRF token.
A Send202 is enumeration-safe acknowledgment, not proof of a recipient or
committed delivery.

The native owner consumes the code, hidden capability and original browser,
screens/replaces the password and atomically invalidates predecessor sessions.
Recovery is code-free and outcome-only, with no comparison, password hash,
renewed delivery or completion attempt. Recovered committed metadata does not
claim a new completion. Only a genuine later signin issues a session. Disposed
source output remains unavailable rather than being recreated by recovery.
An original counted wrong-code denial returns409/conflict with NotCommitted;
its original historical denial returns403/denied with that same NotCommitted
receipt. Neither is a successful completion or permission to repeat execution.

## Consumer verification

`TestReferencePostgresEmailOTPPasswordResetHTTPS` uses actual signup, verified
email and password signin, separate real expansion/validation commands, queued
encrypted delivery and the published HTTPS handlers. It checks wrong Origin,
missing device, stable Send replay, original code-free recovery,
successful reset, persisted predecessor session revocation and old/new password
signin. The independent `TestReferencePostgresEmailOTPPasswordResetWrongCodeHTTPS`
checks one failed native debit, unchanged password/session authority and stable
code-free denied recovery without another comparison or screening. Only declared
application authorization and external sender/HIBP seams are supplied.

With an authorized task-owned PostgreSQL18 fixture, run from this module:

```sh
go test -p=1 -tags=integration -count=1 -run '^TestReferencePostgresEmailOTPPasswordResetHTTPS$' .
go test -p=1 -tags=integration -count=1 -run '^TestReferencePostgresEmailOTPPasswordResetWrongCodeHTTPS$' .
```

Use the existing `IDENTITY_REFERENCE_POSTGRES_PORT` fixture input and
task-owned Go caches, then remove the fixture. The test is selected composition
proof, not real-provider delivery, a UI, deployment or platform qualification.
