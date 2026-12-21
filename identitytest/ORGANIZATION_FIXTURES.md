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

## Organization deletion prerequisite

The catalog's separate `identity.identitytest.organization-delete` operation is
not implemented. The current public organization owner provides archive and
restore, but no ordinary organization hard-delete operation. Archive is not a
deletion result; team/member/role deletion does not delete the organization.
The toolkit must not fill this boundary by changing storage directly or by
inventing cleanup authority.

Implementing that operation first needs a public organization deletion owner
with defined authorization, repeat behavior, retained-data/cascade outcomes and
bounded lifecycle semantics. Until then, removal of task-owned server data
remains with the existing isolated runtime's lifecycle owner, not a per-record
organization-delete helper.
