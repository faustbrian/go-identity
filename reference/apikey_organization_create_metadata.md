# Organization-owned creation metadata

Select the existing native `APIKey.OrganizationOwned` composition and explicitly
set `HTTPAPIKey.Create`, `HTTPAPIKey.OrganizationOwned` and
`HTTPAPIKey.OrganizationCreateMetadata`. The selected HTTPS create body may add:

```json
{
  "organizationID": "existing-organization-id",
  "name": "organization automation",
  "permissions": ["invoice.read"],
  "expiresAt": "2027-01-20T12:00:00Z",
  "metadata": {"label": "organization automation", "cost_center": "engineering"}
}
```

Retain the original body and Idempotency-Key. The existing native create Work
atomically persists these bounded private fields with the version1 record,
digest, required audit and lifecycle effects; there is no later Update. The
original invocation reveals the modern secret once. Identical retries return
the original record/metadata without another secret; a different metadata value
under the original key conflicts. Unknown outcomes retain original native status
recovery and never authorize replacement issuance or secret reconstruction.

Metadata uses the existing immutable flat string-object contract: at most 16
fields, ASCII token keys of 1..64 bytes, control-free UTF-8 string values of at
most 256 bytes and at most 4096 canonical JSON bytes. Explicit `{}` binds empty
metadata. Absent metadata preserves historical intent, record and wire bytes.
Null, nested values, duplicate keys and invalid bounds deny before authority or
effects. The HTTP field budget must be at least 85 for all 64 permission elements,
all 16 metadata members and the five root members. Other ordinary transport bounds
remain mandatory.

The genuine active human manager and tenant stay independent of the organization
credential owner. Current membership/permission and the original authority
fences apply, including after observation and before commit. Removing the
creator denies their next management/replay, but does not revoke the independent
organization key or prevent another current authorized owner from issuing one.
Metadata is private management data, never a permission or credential claim.

`TestReferencePostgresOrganizationAPIKeyCreationMetadataHTTPS` proves genuine
signup, organization/second-owner creation, explicit selection and real HTTPS
issuance against task-owned PostgreSQL, including original retry/conflict,
persisted metadata, malformed input, wrong tenant, removed creator and unchanged
organization verification. `TestGenuineOrganizationCreationMetadataBoundToOriginalWork`
also exercises the native stale-membership fence and required-effect rollback.
The new field is not enabled on USER HTTP creation, legacy import or verification.
