# Discord existing-account OAuth2 profile

```go
provider, err := providers.NewDiscord(providers.DiscordConfig{
    Version: 1,
    ClientID: clientID,
    ClientSecret: loadedSecret,
    RedirectURI: "https://application.example/discord/callback",
})
if err != nil {
    return err
}
// Clear loadedSecret; the provider owns its copied credentials.
defer provider.Close()
```

## Exact selection and native composition

`NewDiscord` returns the existing `*oauth.OAuth2UserInfoProvider`, not an SDK or
another workflow. It fixes ID `discord`, issuer `https://discord.com`,
authorization `https://discord.com/api/oauth2/authorize`, token
`https://discord.com/api/oauth2/token`, bearer current-user resource
`https://discord.com/api/v10/users/@me`, `client_secret_post`, code/query/S256
and exactly `identify`. No endpoint, scope, API-version or policy override is
exposed. The metadata authorization endpoint intentionally differs from the
shorter alternate endpoint shown in Discord's prose examples.

The stable subject is required `id`: an exact canonical positive uint64 decimal
JSON string. JSON numbers, zero, signed/leading-zero decimals, out-of-range
strings, missing, null and duplicate IDs deny. Values above int64 remain exact;
there is no numeric coercion, trimming or case folding. Usernames, email and
all other current-user fields are not projected into identity metadata or used
to select an account. No email-verification rule or OIDC identity is invented.

Supply the provider to the native `oauth/postgres.NewLinkService`,
`NewSigninService` and `NewSigninCompletionService`. Linking requires the
existing user's real password-session/CSRF and current authority. Signin
requires an explicitly linked existing account and original native pre-auth
browser. Native owners retain single-use state, PKCE, account/authority checks,
rollback, replay and session issuance. The builder grants none of that authority
by itself, and the optional safe catalog is not a native provider registry.

Register one exact distinct HTTPS callback URI for this provider. At the trusted
actual route, parse with `oauth.ParseOAuth2QueryCallbackWithPolicy(ctx, rawQuery,
receivedRoute, provider.OAuth2Profile(), provider.OAuth2TokenPolicy())`.
`receivedRoute` excludes the query and must not come from callback parameters or
untrusted forwarded Host. Both success and denial require exactly one
`iss=https://discord.com`; missing, changed, duplicate or differently spelled
issuers deny before code exchange. The registry also rejects shared callback
routes. Use the existing native callback/completion owners, not a second store
or callback workflow. Existing HTTP/Reference OIDC routes do not automatically
select this OAuth2 variant.

## Lifetime, ownership and limits

Discord's ordinary positive `expires_in` remains required. Its token expiry
does not become authentication time or an ID-token timestamp. Original
UserInfo evidence lasts at most twenty seconds from the start of its authoritative
read, capped by token expiry; this is not the lifetime of a native session.
This profile does not select GitHub's absent-expiry exception.

Construction does no IO. The caller clears the input secret and owns the
concurrent-safe clock and verified standard HTTP transport collaborators. The
provider owns copied credentials and its cloned transport; close it only after
admitted calls finish. Calls use bounded contexts and responses, prohibit
redirects, do not automatically retry consumed codes, and redact errors and
secrets. Ambiguous post-send failures remain `Unknown`. API requests retain the
root owner's Discord-compatible User-Agent.

## Unsupported behavior and evidence boundary

There is no email or other claim projection, signup, implicit linking, direct
native ID/access-token signin, refresh operation, revocation/unlink operation,
enterprise routing, HTTP/Reference wiring or remote logout. Receiving token
custody does not advertise any of those operations. Local logout remains the
native session owner's concern and does not revoke Discord authorization.

Configured safe enumeration admits the exact concrete native Discord profile
and emits only ID `discord`, display name `Discord` and mode
`authorization_code`. Generic providers labeled `discord` and wrappers deny.
No endpoints, scopes, client identity, credentials or subject details are exposed.

Focused deterministic tests exercise the real builder, authorization output,
issuer-bound parser, defensive profile copies, startup validation/redaction and
safe catalog projection. The OAuth owner's controlled TLS tests cover the
token/current-user wire and Snowflake rejection; native integration proof is
owned by its consumer. Neither controlled fixtures nor official source checks
are live Discord authorization or complete provider-catalog qualification.
See [source pins, digests and update procedure](discord-sources.md).
