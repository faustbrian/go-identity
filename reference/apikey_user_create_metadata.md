# USER-owned API-key creation metadata

Select the existing native `APIKey` graph and `HTTPAPIKey.Create`, then explicitly
set `HTTPAPIKey.UserCreateMetadata`. The existing HTTPS route accepts:

```json
{
  "name": "self automation",
  "permissions": ["invoice.read"],
  "expiresAt": "2027-01-20T12:00:00Z",
  "metadata": {"label": "self automation", "cost_center": "engineering"}
}
```

The actor must use a genuine current password bearer session. The native owner
creates a USER key for that actor; metadata selects neither an owner nor a grant.
The existing graph lifetime, tenant, policy, freshness and native commit fences
remain mandatory. No alternate store, transaction, engine or route is added.

Metadata uses the immutable flat string-object contract: at most 16 fields,
ASCII token keys of 1..64 bytes, control-free UTF-8 string values of at most
256 bytes, and at most 4096 canonical JSON bytes. Explicit `{}` binds empty
metadata. Omission retains historical creation intent and response bytes.
Null, nested values, duplicate keys and invalid bounds deny before admission.
The selected HTTP decoder needs at least 84 fields for the four root members,
64 permission elements and 16 metadata members; other transport bounds remain.

Retain the original body and Idempotency-Key. Original native create Work
atomically persists the version-1 record and metadata with its required effects.
Only the first invocation can reveal the committed secret. Identical retries
return the original record and metadata without another secret. Changed metadata
under that key conflicts, including changing omission to `{}` or the reverse.
Unknown outcomes retain original native recovery; they do not authorize a new
key, a new command, or reconstruction of the original secret.

The ordinary USER HTTP route still rejects metadata unless selected. Organization
metadata requires its separate `HTTPAPIKey.OrganizationCreateMetadata` selection
and explicit organization ID, as described in the
[organization walkthrough](apikey_organization_create_metadata.md).
The two metadata selections may coexist without broadening either owner arm.

`TestReferencePostgresUserAPIKeyCreationMetadataHTTPS` uses genuine registration
and bearer signin, actual HTTPS and an isolated PostgreSQL fixture. It covers
omitted, empty and populated metadata, original replay without rereveal, changed
intent conflicts, persisted USER ownership, default and malformed-input denials,
foreign-tenant and unselected-organization denial, and graph shutdown.
