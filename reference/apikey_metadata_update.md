# Bounded API-key metadata updates

Select the existing Reference API-key configuration and set
`StoreConfiguration.HTTPAPIKey.Update` to `true`. Supply the normal native
PostgreSQL store, password-session and shared keyed-rate dependencies; this
profile creates no additional store, transaction, cache or route. An organization
target additionally requires `HTTPAPIKey.OrganizationOwned` and current native
membership/management authority.

After creating a key, retain its latest safe record and use its exact version,
name and permissions. Send one original `Idempotency-Key` and the real native
password-session bearer over HTTPS:

```http
POST /v1/apikey/update
Content-Type: application/json
Authorization: Bearer <native password-session bearer>
Idempotency-Key: metadata-update-original

{"keyID":"<retained key ID>","expectedVersion":1,"name":"automation","permissions":["invoice.read"],"metadata":{"label":"nightly automation"}}
```

Include the exact `organizationID` only when that owner profile is selected.
Omitting `metadata` preserves existing fields; `{}` clears them. Present fields
replace the entire object. Direct callers construct the same value using
`apikey.NewMetadata(map[string]string{"label": "nightly automation"})` and pass
its address in `apikey.UpdateRequest.Metadata`; all existing required update
fields remain mandatory.

The immutable value permits at most 16 flat string fields with ASCII token keys
of 1–64 bytes, control-free UTF-8 values up to 256 bytes each and at most 4096
canonical JSON bytes. Null, nested and non-string values deny before authority
lookup. Metadata is private management data, not a credential or permission;
never put secrets in it or log its fields. Only authorized update/get/list
responses explicitly project stored fields.

Keep the exact original input and idempotency key for retry. A matching replay
returns the original snapshot; changed metadata under that key conflicts.
Metadata-only changes advance the record version without changing the existing
key, owner, scopes, expiry, lineage or credential/configuration epochs. Lost or
unknown responses do not authorize a new key, secret disclosure or an automatic
retry. Current owner authorization, version fencing and terminal revocation
remain native responsibilities.

`TestReferencePostgresOrganizationAPIKeyUpdateHTTPS/fresh` exercises this profile
through the opt-in Reference HTTPS graph with real PostgreSQL, including a
removed manager's denial, replacement/preservation/clear, original-command
conflict and unchanged credential verification. This local source walkthrough
does not establish an independently published module release.
