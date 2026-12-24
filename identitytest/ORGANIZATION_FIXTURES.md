# Organization fixture lifecycle

The test-only `IdentitytestOrganizationSave` implements the catalog's
`identity.identitytest.organization-save` operation through the existing public
organization update operation. It is not an upsert or a storage adapter.

Use an ordinary disposable Reference session and verified loopback HTTPS
client. Obtain the exact organization ID and current version from public
create/read results, then supply the explicit replacement fields and a native
request key:

```go
response, err := identitytest.IdentitytestOrganizationSave(t, ctx, identitytest.OrganizationUpdateRequest{
    Client: fixtureHTTPSClient, Origin: referenceOrigin, Bearer: fixtureBearer,
    OrganizationID: organizationID, OrganizationVersion: currentVersion,
    Name: "Saved test organization", Slug: "saved-test-organization",
    RequestKey: originalSaveKey,
})
if err != nil {
    t.Fatal("organization save did not return a response")
}
defer response.Body.Close()
// Decode and assert the native commit outcome before using the update.
```

The existing update owner checks current authority and versions. The helper
returns the untouched response, including ordinary denials and conflicts; HTTP
completion alone does not establish a persisted update. It does not look up a
new version, create another request key, follow redirects, retry an uncertain
submission or use ambient cookies. An intentional same-input retry must retain
the exact key, ID, version, name and slug. Do not log the response Request.

The owning test closes the body promptly. Test cleanup also closes remaining
response IO and its cloned transport, but does not delete server records or
replace the disposable runtime's existing cleanup ownership.

## Organization deletion

`IdentitytestOrganizationDelete` deletes one isolated organization fixture by
its exact native ID through a borrowed `OrganizationFixtureDeleter`:

```go
result, err := identitytest.IdentitytestOrganizationDelete(t, t.Context(), deleter,
    identitytest.OrganizationDeleteRequest{OrganizationID: organizationID})
```

It is repeat-safe and takes no idempotency key. `OrganizationDeleteCompleted`
means this call or an earlier one finished the native deletion;
`OrganizationDeleteAbsent` means the fixture store has no such organization,
or none the deleter may see. An error carries no outcome; while native
closure still waits on lifecycle consumers the deleter returns an error and
a later call resumes it. A deleter answer without a valid outcome is refused.

The deleter is the boundary. It must drive the fixture's own native owners
through the real lifecycle: archive, legal hold, deletion plan, admission with
a fresh action proof, consumer acknowledgements and closure. It must never
write deletion state or storage directly or skip an owner's check; the only
fixture-only work allowed is moving time the owners read, such as the
restoration window. The helper itself adds no SQL, route, authority or retry.
The Reference graph's test deleter is the worked example
(`reference/organization_fixture_delete_integration_test.go`).
