# Revoke an imported USER key as an administrator

Configure the existing modern API-key graph and its separately named verify-only
legacy profile, canonical key-ID policy and native migration. Then explicitly
select both the native and exclusive HTTP administrator profile:

```go
keys := *config.APIKey
keys.LegacyConfiguration = legacy
keys.LegacyAdministrativeRevocation = true
config.APIKey = &keys
config.HTTPAPIKey = &reference.HTTPAPIKeyConfiguration{
    Revoke: true,
    AdministrativeRevocation: true,
    LegacyAdministrativeRevocation: true,
    SecretNamespace: existingSecretNamespace,
    SecretKey: existingSecretKey,
}
```

Keep the original shared secret-rate namespace/key and normal native password
session, HTTPS host/client-IP and migration owners. Run the existing selected
legacy migration before graph initialization. This profile adds no schema or
new route and cannot coexist on that route with self, organization or metadata
management. Missing native selection rejects HTTP composition. Omission retains
ordinary modern administrator behavior; it never falls back to a legacy key.

The application policy must authorize the actual active administrator separately
for `identity.apikey.delete` on `api-key-user` with the exact target ID, `api-key`
with the configured legacy ID and the existing native target/recovery admission.
The target may be suspended. Neither a normal owner's self permission nor an
organization creator identity is administrator authority.

```http
POST /v1/apikey/delete
Authorization: Bearer <actual administrator password-session bearer>
Content-Type: application/json
Idempotency-Key: imported-key-original-revoke

{"userID":"<actual user owner>","keyID":"<imported stable ID>","expectedVersion":3}
```

No digest, secret, configuration or algorithm input is accepted. A modern,
foreign-owner or organization-owned key cannot be substituted. The native owner
retains the original imported identity, digest, dates, blank/unchanged name and
lineage while committing its deny-all tombstone, epochs, audit/outbox and receipt
in one Work. The response is safe original status, never credential material.

Retain the exact request and idempotency key for retry/reconciliation after
uncertainty. Matching retries cannot repeat mutation; changed CAS/intent conflicts.
Withdrawal of administrator or configuration permission denies original receipt
disclosure. An unbanned user cannot recover a revoked key.

Native Reference consumers use `APIKeyService.RevokeLegacyForUser` with the same
`apikey.AdministrativeRevocation`; startup, tenant and close guards apply. Without
the native opt-in it is unavailable. Direct PostgreSQL consumers may construct
`apikeypg.NewLegacyAdministrativeRevoker(primary)`. Ordinary `RevokeForUser`,
digest-only import, self/organization management and bare-key verification stay
unchanged; no legacy issuance or cache authority is introduced.
