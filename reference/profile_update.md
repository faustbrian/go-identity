# Update the current browser profile

Select `StoreConfiguration.HTTPProfileUpdate` together with the native
password signup, ordinary password-cookie session and `HTTPSession` profiles.
Keep `HTTPSession.AccountSessions` disabled. Supply the same immutable field
schema used at registration, a `FieldWriteSelf` policy for each input-enabled
additional field, allowed HTTPS image origins and a current redaction policy.
The selected session's synchronizer key ring, trusted origins and shared safe
rate limiter are required. Leaving `HTTPProfileUpdate` nil mounts nothing.

Use the original session cookie and its `X-CSRF-Token` from password signin.
Send the current profile version as a decimal string, with a new command ID
in the `Idempotency-Key` header:

```http
POST /v1/profile/update
Origin: https://accounts.example.test
Content-Type: application/json
Idempotency-Key: AAAAAAAAAAAAAAAAAAAAAQ
X-CSRF-Token: <original session synchronizer>
Cookie: __Host-session=<original session cookie>

{"expectedVersion":"1","name":"Updated name","image":"https://images.example.test/avatar.png","additionalFields":[{"name":"display_tag","kind":"string","value":"member"}]}
```

The no-store response contains `user` and the decimal-string
`invalidationVersion`. It never returns a credential or sets a cookie.
Empty name/image mean omitted; omitted additional fields keep their values.
Email, status, roles and credentials are not profile inputs. Keep the exact
command ID and payload for a retry after an uncertain result. A matching
retry returns the original projected result; a changed payload or stale
expected version conflicts without a second write.

For native callers, construct `session/postgres.ProfileUpdateService` with
`NewProfileUpdateService` and pass `session.ProfileUpdateRequest` containing
the original cookie credential and synchronizer. The native service derives
the subject itself and checks the original session, credential, directory and
authorization authority on the mutation transaction. Caller-supplied subject
IDs or a raw `identity.ProfileService` are not substitutes for that boundary.
