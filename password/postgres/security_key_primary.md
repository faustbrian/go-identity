# Security-key enrollment primary admission

`NewSecurityKeyEnrollmentPrimarySource` selects only the identified,
cookie-authenticated `identity.mfa.security-key-register-options` command owned
by `identity/mfa/postgres` (`identity.mfa`, version 1), with schema
`mfa-security-key-register-options`, version 1, and
`factor.enrollment-created.v1`, version 0 to 1. This is a second-factor
enrollment prerequisite, not a primary passkey or completed enrollment service.

Configure the existing `ReauthenticationService` with the exact startup target:

```go
ReauthenticationTarget{
    Purpose: "identity.password.verify",
    Action: "identity.mfa.security-key-register-options",
    Audience: "your-fixed-enrollment-audience",
}
```

Issue the original proof through that owner. An `identity.mfa.enable` proof
cannot be relabeled or reused. Construct this source with that same fixed
audience, existing freshness bounds, and 1 to 4 retained synchronizer keys.
Missing or mismatched CSRF denies; there is no bearer-only fallback.

`Prepare` uses the existing signed-evidence validator and original session
lookup. `MFAEnableAdmission.Command` freezes the original bearer commitment,
session fields and signed-record digest under the dedicated command/factor
binding. The actual MFA owner must call `Admit` before protected preparation,
`Consume` in its sole coordinator Work, and `Check` after waits and in its
registered final-commit check. Consumption repeats current directory,
credential, authorization, exact session/family and CSRF gates, then atomically
uses the original password-owned proof once. No new verifier, proof signature,
replay marker, transaction, clock renewal or session is introduced.

For retry, `Snapshot` contains sensitive correlated original evidence. Only
the native owner's existing authenticated encrypted preparation may retain it;
clear the plaintext bytes after sealing. `Restore` accepts the same original
proof, bearer and synchronizer without renewing time. A naked snapshot grants
no authority. Protected consumption compares the original signed record with
its real committed password-owned row and rejects a previously consumed proof.

## Migration and rollback

Append `SecurityKeyReauthenticationMigrationSource` after the complete installed
native password history. Allocate permanent, ordered `AddVersion`,
`ValidateVersion` and `CutoverVersion` values. It authenticates predecessor
bytes, preserves their actual consumption predicate, and adds only
`identity.mfa.security-key-register-options`. Unknown, changed or partial
histories deny. No register-verify or generic MFA purpose is added.

The separate expansion and validation phases leave the old guard effective;
the new writer remains unavailable until validated cutover. Each metadata lock
uses a five-second lock timeout. Existing signed rows, consuming-command
foreign keys and unique one-use identity remain unchanged. On code rollback,
disable the selected writer and retain all migration history; there is no
destructive down migration.

## Evidence boundary

`TestSecurityKeyPrimaryConsumptionPostgres` uses genuine native signup,
password signin, target-specific reauthentication, current session/CSRF gates
and the real coordinator. It proves denial before cutover, final-check rollback,
one successful exact-action consumption and replay denial with unchanged signed
record bytes. Its controlled MFA participant has no factor or protocol effect;
it does not prove security-key registration, activation or MFA session issuance.
Those effects must use their actual owners in the same Work. No SQL read/write
shape was added to the existing password proof engine by this adapter.
