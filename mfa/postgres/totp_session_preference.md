# Current TOTP authority for native last-method preferences

`RequireTOTPSessionFactor` accepts the original native
`session.last-login-method-preference` contributor only for its three exact
self-bound durable opt-in, clear and withdrawal operations and unchanged
version-one lifecycle. The original password/TOTP preference executor must
explicitly select this profile; this gate alone grants no preference authority.

The original Work still requires current active user, exact confirmed TOTP
enrollment and account-wide factor generation. Password, directory and user
authorization must already be fenced; the preference owner must then fence the
exact current session/family and cookie synchronizer proof. Nothing issues or
renews authentication, reads a factor secret, or changes the replay counter.

Legacy revoke/refresh, authenticated MFA and audit-export allowlists remain
unchanged. Other contributors, operations, actor scopes, schemas, record/version
policies or lifecycle values do not acquire factor eligibility. No SQL or
persistence schema changes are required by this additive owner selection.
