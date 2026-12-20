# Clear one test-owned OTP capture

`NewOTPCapture(t, delivery.CaptureConfig{...})` owns one bounded native
`delivery.CaptureSender` until test cleanup. `Sender()` returns that original
concrete pointer for an explicitly non-production native delivery worker; it
does not wrap away the production-rejection marker. This fixture owns no queue,
database, mailbox, authentication bypass or replacement lifecycle engine.

After the native worker has handed it rendered attempts, obtain `InstanceID()`
and call `IdentitytestOtpClear` on that same fixture:

```go
capture, err := identitytest.NewOTPCapture(t, delivery.CaptureConfig{
    TenantID: "disposable-tenant", MaxAttempts: 16, MaxBytes: 8192,
})
// Check err and compose capture.Sender() with the already-owned native queue
// in explicit non-production test mode. Never print captured attempts.
instanceID, err := capture.InstanceID()
// Check err after the native worker has processed the selected test messages.
result, err := capture.IdentitytestOtpClear(ctx, identitytest.IdentitytestOtpClearRequest{
    InstanceID: instanceID,
})
// A successful result contains its actual positive ClearedCount. An empty
// repeat returns delivery.ErrNotFound with a zero result, never a fake count.
```

Only the seven exact existing `otp-` purposes are cleared: sign-in, email
verification, phone verification, password reset, email change, MFA and step-up.
Selection uses `Attempt.MessagePurpose` from the native queue's original
authenticated immutable intent, never a subject, digit pattern, recipient,
rendered body or arbitrary `otp-` prefix. Unknown, unclassified and non-OTP
attempts remain in their original order. Another capture's content is unaffected.

The capture limit bounds the cleared count to1024, below the catalog ceiling
of10000. Wrong instance IDs, cancellation and closed/zero captures fail closed.
Cleanup closes the original native sender and invalidates the fixture. No
caller-owned files, persisted OTP challenges, queue records, already returned
snapshots or credentials are removed or revoked. Clearing capture content is
not cancellation, provider delivery evidence or a production data repair.

Calls are concurrency-safe through the existing native capture mutex; the
fixture mutex owns only identity and closure. Result/attempt snapshots are
explicit sensitive outputs and remain the caller's responsibility. The fixture
is unavailable outside tests and does not register routes or global instances.

The separate [Reference/native-boundary walkthrough](../reference/toolkit_otp_clear.md)
describes the genuine PostgreSQL provenance check and the public dependency pins
needed before standalone consumption.
