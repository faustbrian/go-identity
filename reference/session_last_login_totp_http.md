# Current password/TOTP privacy over the existing HTTP routes

Select the existing `Session.LastLoginMethod` password/TOTP policy and retained
history described in [the tracking profile](session_last_login_totp.md), then
explicitly configure `HTTPSession.DurableLastLoginMethod.RequestKeys` with the
application's deployed request-key namespace. Keep the existing cookie transport,
trusted origins and rate policy. This mounts no new endpoint or authentication
method; ordinary password-only HTTP preferences keep their original factory.

The exact selected password/TOTP graph uses the public native keyed TOTP
preference factory. The original owner validates current primary cookie, self
policy and state-named synchronizer before resolving command history. Its
original transaction retains current directory/password/user authorization,
confirmed TOTP enrollment/generation, session/family, CSRF, audit/lifecycle and
final database-time checks. No transport proof grants independent authority.

Use the four existing routes:

| Route | Request |
| --- | --- |
| `GET /v1/session/last-method-durable-read?method=totp` | Current original session cookie; advisory read/check only. |
| `POST /v1/session/last-method-durable-opt-in` | Current cookie, trusted Origin, X-CSRF-Token, Idempotency-Key, JSON `{}`. |
| `POST /v1/session/last-method-durable-clear` | Same protected shape; clear observation while retaining consent. |
| `POST /v1/session/last-method-durable-withdraw` | Same protected shape; remove the scoped privacy row. |

No request supplies a user, actor, method to record, namespace, notice or policy.
Consent must precede successful configured authentication; opt-in does not record
an earlier login. Reads carry no authentication meaning. Every response is
no-store and supplies no session credential, renewed proof or synchronizer.

The existing keyed owner binds original cookie/session/family and privacy scope.
Changed source cookies conflict in the same request-key action scope; different
actions retain independent scope. Exact opt-in/clear/withdraw retries acknowledge
the original command identity and do not duplicate audit/lifecycle effects or
restore consent after withdrawal. Required native audit failure rolls back the
privacy mutation. Wrong Origin, missing/foreign CSRF and missing keys retain the
existing HTTP denial policy. Unselected routes/default configuration are unchanged.

`TestReferencePostgresPasswordTOTPHTTPDurablePreferencesHTTPS` reuses real signup,
initial HTTP consent, ordinary fallback, enrollment and password/TOTP completion.
It retains the existing unsuccessful authentication/rollback/replay observation
checks, then exercises all four routes with the actual current TOTP cookie,
protected privacy changes, denial, original-key replay and audit rollback. The
test uses only its explicit private PG18 fixture, not an external provider,
Valkey, a new policy authority or another replay/store owner.
