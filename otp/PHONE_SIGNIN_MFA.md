# OTP primary authentication followed by MFA

`SigninResult.Continuation` is an explicit non-final outcome, not a session.
The sealed `MFASigninContinuation` variant retains the MFA owner's
`PartialAuthContinuation` and capability owner's one-shot `Proof` custody.
Nil preserves existing no-factor session and denial results and proves neither
success nor current authentication.

A selected native owner calls `NewMFASigninResult` only after OTP consumption,
original pre-auth consumption and continuation creation commit atomically.
The continuation's `PrimaryProofID` is the original consuming command ID,
not the Send ID. Its tenant must match the original recovery identity. The
native owner authenticates the subject, original browser, factor generation,
policy, capability and durable command; structural construction proves none
of those facts and creates no workflow authority.

Trusted consumers distinguish the result explicitly:

```go
switch next := result.Continuation.(type) {
case otp.MFASigninContinuation:
    if err := result.ValidateMFAContinuation(); err != nil {
        return err
    }
    continuation, proof, err := next.Bindings()
    if err != nil {
        return err
    }
    // Use the MFA owner's original continuation and capability custody.
    // Transfer proof only for an original error-free uncancelled commit.
    _ = continuation
    _ = proof
}
```

The selected result rejects any session, session identity, bearer, CSRF token,
cookie metadata, delivery lease, retry delay or noncommitted outcome. Replay
and recovery retain only the original frozen continuation metadata and zero
proof; they do not renew its lifetime or original remember policy. Native
error/cancellation handling must likewise withhold proof. Copies share the
capability owner's one-shot transfer permission; ordinary diagnostics and
serialization cannot reveal it.

This root contract does not enable a native OTP/phone MFA transaction, factor
completion, HTTP route, or session issuance. Existing single-factor native
profiles continue to deny enrolled factors until a distinct native profile is
implemented and selected.
