# Administrator API-key revocation

Select the existing native modern unlimited USER `APIKey`, `Session` and
`HTTPRate` owners. Retain the deployment's original shared secret namespace and
key when selecting only:

```go
configuration.HTTPAPIKey = &reference.HTTPAPIKeyConfiguration{
    Revoke: true, AdministrativeRevocation: true,
    SecretNamespace: originalNamespace, SecretKey: originalKey,
}
```

This selection cannot coexist with self, organization, metadata, issuance,
rotation or update routes. Native selection alone exposes no HTTP route. No new
migration is needed. Direct callers use `features.APIKeys().RevokeForUser` with
`apikey.AdministrativeRevocation`; graph tenant, startup and shutdown guards apply.

Authorize the actual active human for `identity.apikey.delete` on resource type
`api-key-user` with the exact target user ID, the selected `api-key`
configuration, and the coordinator's exact `identity.user` target and original
request-admission policy. Role names or knowledge of key IDs are not permission.
The target may be suspended; the actual administrator must remain active.

Send a native fresh password bearer, one original `Idempotency-Key`, and strict
JSON without organization/actor overrides:

```text
POST /v1/apikey/delete
{"userID":"TARGET","keyID":"KEY","expectedVersion":1}
```

The command retains target `userID` and actual human `actorID` separately.
The existing primary Work fences original bearer/actor authority, configuration,
tenant, exact owner and key version. It commits the terminal deny-all tombstone,
key/root/configuration epochs, required audit, lifecycle outbox and command
together. It does not erase the key, change ownership or disclose a credential.
Retry the identical request with its original key: current administrator policy
still applies and only the original receipt can return. Changed intent conflicts;
historical receipt recovery cannot reexecute old work.

This finite profile does not select legacy credentials, organizations, quota
updates/debits, cache authority, bulk revocation or deletion cascades. Existing
self and organization management remains unchanged.

`TestReferencePostgresAPIKeyAdministrativeRevocationHTTPS` uses genuine
registration/password bearers and HTTPS, including suspended target success,
exact replay and wrong actor/target/realm/version/current-actor denials.
