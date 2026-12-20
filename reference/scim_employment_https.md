# Employment descriptors through managed SCIM HTTPS

The integration-tagged
[`TestReferencePostgresSCIMEmploymentHTTPS`](scim_employment_https_integration_test.go)
selects the existing managed User HTTP create/get/PATCH/search/replace/delete
configurations with PostgreSQL-only signup and the real organization owner.
It issues actual scoped connection bearers through the existing native service;
no HTTP authorization or route implementation is replaced.

The journey creates `title` and a custom `userType`, reads their persisted
projection, conditionally changes both, filters Employee case-insensitively,
sorts by title and projects only title. Replacement removes omitted userType;
deletion makes the User absent. Missing credentials and a genuine second
connection are denied. Stale and malformed PATCH requests leave the accepted
employment values and ETag unchanged. Responses retain SCIM media types,
no-store/no-cookie policy and credential redaction.

Use the exact published root and native module versions in the Reference module
before running this consumer against a fresh task-owned PostgreSQL fixture.
The test adds no Bulk selection. A stored User carrying either employment field
remains outside the frozen existing Bulk profiles, even for later old-field
PUT/PATCH/DELETE input. Employment-aware Bulk remains a separate required profile.
