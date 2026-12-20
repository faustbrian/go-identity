# Employment-aware native Bulk

Configure the existing `StoreConfiguration.SCIMBulk` graph, migrations, native
connection and quota owner normally. Before composing stores, select
`SCIMBulk.UserEmployment = true` and leave `UserAddresses` false. This enables
the fixed address-and-employment User core through the existing
`POST /scim/v2/Bulk` route; it creates no route, credential or authority grant.
Both flags false retain the original core, and `UserAddresses` alone retains
the earlier address core. Setting both is invalid configuration.

Send the existing connection bearer, `Content-Type: application/scim+json`, and
an exact optional `Idempotency-Key` with a request such as:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
  "Operations": [{
    "method": "POST",
    "path": "/Users",
    "bulkId": "employee",
    "data": {
      "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
      "userName": "EmploymentExample",
      "title": "Engineer",
      "userType": "Employee"
    }
  }]
}
```

Retain the successful child location and version. PUT, PATCH and DELETE still
require that exact resource version; title/userType do not grant memberships,
roles, credentials or identity-field mappings. The existing native transaction,
operation authority, quota admission, limits and conditional writes remain the
owners. A malformed employment value fails that child without partial mutation.
Group schemas and managed Bulk variants are unchanged.

Fresh selected requests retain sealed Schema5 custody. Upgrade all readers and
adopt the matching SCIM root/native modules before enabling this flag. Older or
unselected readers refuse Schema5. Enabling the new profile does not reinterpret
earlier Schema1/2/3/4 paths, results, allocations or bounds: an original invalid
employment path remains invalid on retry. Retain exact requests and keys for
recovery; no storage migration or additional journal is introduced.

`TestReferencePostgresSCIMBulkUserEmploymentHTTPS` proves local TLS execution
against genuine PostgreSQL owners, ordinary native persistence, typed malformed
value and credential denial, exact selected restart, and retained address-only
denial across selection. No external directory interoperability is claimed.
