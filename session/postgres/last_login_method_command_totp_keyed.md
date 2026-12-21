# Keyed password/TOTP last-method preferences

Select `NewPasswordTOTPLastLoginMethodPreferenceCommand` only for an explicitly
enabled password/TOTP cookie preference transport. Pass the original
`LastLoginMethodPreferenceCommandConfig`: exact primary reader, trusted password
profile, privacy namespace/notice, self-policy, state-named synchronizer keys and
the deployed durable request-key namespace. Retain the existing request-key,
last-method, erasure and preference histories. Construction performs no I/O.

The factory uses `NewPasswordTOTPLastLoginMethodPreferenceExecutor` and exactly
the original immutable command-coordinator assembly. It adds no route, parser,
signer, policy, store, replay authority or application callback. All current
primary-cookie, user/action/revision-policy and CSRF checks still precede request
history. Protected execution requires the original current directory, password,
user authorization, confirmed TOTP enrollment/generation, exact session/family,
CSRF and final database-time checks in the original Work.

Ordinary password fallback remains supported. Other MFA profiles remain denied.
`NewLastLoginMethodPreferenceCommand` keeps ordinary behavior and rejects MFA.
The selected factory neither records a successful login nor issues or renews
authentication. Tracking and successful-session issuance remain separate owners.

Transport code must keep its existing Origin/body/key/CSRF/rate policy. The
factory supplies no HTTP authority and mounts no route. Exact current-cookie
retries acknowledge the original outcome; operation scopes remain independent.
Replaying opt-in or clear after withdrawal cannot restore removed consent or
observations, duplicate lifecycle effects or reveal a credential. Required-audit
failure rolls the original preference mutation back. Existing command intent,
key framing, record schemas, SQL and recovery behavior remain unchanged.
