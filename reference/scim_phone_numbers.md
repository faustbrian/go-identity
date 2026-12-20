# SCIM User phone numbers

Select the existing managed User HTTP create/get/replace/PATCH/delete/list/search
configurations to expose `phoneNumbers`; no new route or implicit mount is added.
The [PostgreSQL and HTTPS consumer](scim_phone_numbers_integration_test.go) uses a
genuinely issued connection bearer and the real native projection owner.

Create a User with ordinary core schema input:

```json
{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"directory-user","phoneNumbers":[{"value":"tel:+1-201-555-0123","type":"work","primary":true}]}
```

Use the returned ETag as `If-Match` for PATCH or replacement. The path
`phoneNumbers[type eq "work"].value` selects a phone value; the same value-path
expression can filter `Users/.search`, and `sortBy: "phoneNumbers"` selects the
primary number (the first value when no primary is supplied). Projection can
request `phoneNumbers.value` without exposing type or primary metadata.

Omitting phone numbers in replacement removes them. Values remain unverified
connection-local directory data, never phone sign-in identifiers or factors.
