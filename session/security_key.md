# Password MFA with an enrolled security key

`MFAAuthenticationSpec{Method: "security-key", ...}` retains the independent
factor enrollment, factor-authority generation, original password command,
continuation and resolved remember policy. It is historical metadata, not
authentication. Only password-primary reconstruction accepts this selected
profile; it does not enable magic-link or primary-passkey completion.

Prepare the session through `NewMFAPasswordSessionIssuer` (or its CSRF variant)
and `PrepareMFAPassword`. Bind the exact original pre-auth-cookie command using
`BindMFASecurityKey`, then invoke `Issue`. The command operation must be
`identity.mfa.security-key-assert-verify`, schema
`mfa-security-key-assert-verify` version 1, with anonymous-flow subject and
omitted record. Ordinary `BindMFA` remains the OTP/recovery-code path.

The configured native executor must authenticate the public WebAuthn owner's
opaque verified assertion, exact enrolled credential and original
password/browser/child. It must fence current authority and complete protocol,
factor, continuation, one-use child and session effects in the same Work. This
package neither verifies assertions nor interprets a cookie as authentication.
Structural preparation or binding cannot issue a usable session on its own.

The original remember choice, password freshness and continuation deadline
cannot change at factor completion. Only a fresh exact acknowledged commit
reveals the prepared bearer and synchronizer; replay, recovery, unknown,
substitution, failure and expired delivery reveal no credential.
