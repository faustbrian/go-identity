# Discord selected protocol sources

Reviewed on 2026-12-13. No complete official documentation corpus is vendored.
The immutable official `discord/discord-api-docs` snapshot is
`38e22fabbdb2e72ef4274f80db6ab8d6a1fdfd02`:

| Source | Raw SHA-256 | Selected facts |
| --- | --- | --- |
| [OAuth2](https://github.com/discord/discord-api-docs/blob/38e22fabbdb2e72ef4274f80db6ab8d6a1fdfd02/developers/topics/oauth2.mdx) | `b5d32f7ac8a25735f7cda23af09c127197a2edc59fe70d9017b0952943cdbb3e` | Code grant, form POST credentials, S256, state, exact response issuer, identify-only scope and positive token expiry |
| [User resource](https://github.com/discord/discord-api-docs/blob/38e22fabbdb2e72ef4274f80db6ab8d6a1fdfd02/developers/resources/user.mdx) | `13cb7d08e88c573aca182b640d052fea715842b174c0dfa3148b99fb1d59a4c9` | GET `/users/@me`, required Snowflake `id`, identify without email, and the official string-ID user example |
| [API reference](https://github.com/discord/discord-api-docs/blob/38e22fabbdb2e72ef4274f80db6ab8d6a1fdfd02/developers/reference.mdx) | `48f6a5fc5c7a3cec8057ba997b463a5281b9cf8ad06d80039de50a6884ea4b6c` | HTTPS API base, explicit available v10, bearer authentication, uint64 Snowflakes returned as strings, and DiscordBot-format User-Agent |

The official [authorization-server metadata](https://discord.com/.well-known/oauth-authorization-server)
was also retrieved read-only on the reviewed date. Its exact raw response SHA-256
was `d8ced2fd12936a4703e146f1637be018de3b78fa867a28be636c8ad7fc11a461`.
Unlike the documentation commit, this URL is mutable: the digest identifies the
reviewed response, not an immutable future retrieval promise. No runtime
discovery or network lookup is selected by this builder. The reviewed metadata
declares issuer `https://discord.com`, authorization endpoint
`https://discord.com/api/oauth2/authorize`, token endpoint
`https://discord.com/api/oauth2/token`, S256, `client_secret_post` and
`authorization_response_iss_parameter_supported=true`.

## Explicit decisions and deviations

- The exact metadata authorization endpoint is selected rather than the
  shorter `/oauth2/authorize` alternate used by prose examples. The current-user
  resource pins HTTPS API v10, never Discord's unversioned default.
- The provider's canonical positive uint64 decimal string boundary is stricter
  than a generic nonempty string and does not infer a Snowflake timestamp or
  coerce a JSON number. The API reference's malformed-input serialization
  caveat is not permission to accept alternate IDs in authoritative user data.
- Only `identify` is requested. The documented `email` scope and all non-subject
  fields are deliberately unselected; no verified-email or display-claim
  projection follows from the wider user schema.
- Success and denial require the exact RFC 9207 issuer, in addition to the
  native owner's distinct-route and original-state checks. Positive token
  expiry and bounded original UserInfo observation validity are separate.
- Documented refresh and revocation endpoints do not establish implemented
  refresh, revocation, unlink or logout support. Those operations remain
  unsupported by this finite profile.

## Maintenance and proof limits

For updates, resolve a new immutable official documentation revision, review
the exact selected sections and recompute each raw-file digest. Recheck the
metadata bytes and endpoint/issuer/authentication/S256 facts explicitly; do not
silently replace the closed policy when the mutable response changes. Review
the resource API version, string-ID semantics and absence of email projection.
Rerun the affected root protocol, builder/catalog and native-consumer tests, then
the repository's independent review and delivery checks. A source digest proves
the selected input, not interoperability.

The root owner's deterministic controlled TLS tests exercise official response
shapes, token POST/bearer binding, required issuer, positive expiry and exact
Snowflake subjects. The leaf tests exercise actual public builder/parser and
catalog boundaries. Controlled responses are not an independent Discord server,
and this document makes no live Discord flow, user, credential, consent-screen,
sandbox or whole-43-provider-catalog qualification claim.
