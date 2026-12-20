# Native refresh after password/recovery-code completion

Use the existing original `session.SessionService` that admits the completed
password/MFA record. Its native profile must match the password owner used by
the rotation executor. Select only the recovery-code variant explicitly:

```go
native, err := sessionpg.NewPasswordRecoveryRotationExecutor(pool, sessionpg.RotationExecutorConfig{
    Execution: execution,
    Sessions:  originalReader,
})
if err != nil {
    return err
}
rotator, err := session.NewSessionRotatorWithCSRF(originalReader, native, rotation, csrfKey)
if err != nil {
    return err
}
```

`execution`, `rotation` and `csrfKey` are the same trusted native policy,
repository, retained lookup and cookie/synchronizer composition used by the
original session owner. Install its existing MFA and rotation migrations first.
No alternate factor proof, application store or independent transaction belongs
in this composition.

Authenticate the actual original cookie, retain its opaque Get result and wait
until its configured refresh interval. Prepare through the rotator, retaining
the exact request before execution. Only a new committed result may reveal the
new token and synchronizer; HTTP delivery must preserve the original cookie
scope and enforce its existing origin/CSRF policy. This constructor does not
enable a Reference HTTP refresh selector or route automatically.

The original recovery code remains consumed and its set metadata remains
historical. Refresh instead checks current password, directory/policy, confirmed
TOTP enrollment, factor generation and session/family authority. It changes only
the permitted successor/digest/activity/version state. Original authentication,
remember choice and absolute lifetime do not restart. Default/TOTP/secondary-OTP
rotation cannot substitute for explicit recovery selection.

`TestReferencePostgresPasswordRecoveryRotationFromOriginalHTTPS` in
[the native acceptance consumer](session_password_recovery_rotation_integration_test.go)
starts from real registration, factor enrollment and password/recovery HTTPS
completion. It checks deferred/default-denied refresh, native successor and
audit/lifecycle effects, unchanged factor/recovery/sibling state, retired source
credentials and credential-free recovery. It uses the original refresh interval,
not manufactured authentication timestamps or reusable recovery codes.
