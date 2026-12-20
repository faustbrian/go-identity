# Administrator API-key metadata

Select the existing native `APIKey` graph, `Session` and `HTTPRate`, with
`APIKey.MetadataPaging = true`, then set:

```go
configuration.HTTPAPIKey = &reference.HTTPAPIKeyConfiguration{
    Get: true, List: true, AdministrativeMetadata: true,
}
```

Apply the selected owned metadata paging migration before initialization.
Reuse the graph's shared safe-read limiter; only select `StandaloneRate` when
no other safe HTTP reader exists. Administrative selection cannot coexist with
organization or mutation flags. Native selection alone exposes no HTTP route.

Authorize the actual human for `identity.apikey.get` / `identity.apikey.list`
on resource type `api-key-user` and the target's exact user ID, as well as the
existing `api-key` configuration permission. Neither role naming nor knowing a
key/target ID grants access. Both actor and target must currently be active in
the authenticated tenant. Missing and unauthorized targets both deny.

Send a genuine native password bearer without ambient-cookie fallback:

```text
GET /v1/apikey/get?userID=TARGET&keyID=KEY
GET /v1/apikey/list?userID=TARGET&limit=1
```

Every page reauthorizes the actual actor and target; cursors are positions,
not authority. Direct Go callers use `features.APIKeys()` and the distinct
`GetForUser` / `ListForUser` methods with typed administrative requests.
They retain graph startup, tenant and shutdown guards.

The profile returns only safe stored metadata, including historical stored
permission ceilings, never credential material or fresh effective authority.
It performs no key verification, quota debit, issuance, mutation or cascade.
Existing self and organization read selections are unchanged.

`TestReferencePostgresAPIKeyAdministratorMetadataHTTPS` exercises real registered
users and bearer signin, opt-in routes, explicit target success and administrator,
tenant-routing and inactive-owner denials against disposable PostgreSQL.
